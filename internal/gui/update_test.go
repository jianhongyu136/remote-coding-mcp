package gui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/headless"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
)

func testReleaseTagURL(tag string) string {
	return githubReleasesURL + "/tag/" + tag
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func newMockGitHubClient(h http.HandlerFunc) *http.Client {
	return &http.Client{Transport: handlerRoundTripper{handler: h}}
}

func TestCompareSemVer(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.0.1", "v0.0.1", 0},
		{"0.0.2", "v0.0.1", 1},
		{"v0.1.0", "v0.2.0", -1},
		{"v1.0.0", "v0.9.9", 1},
		{"v0.0.1", "v0.0.1-alpha", 1},
		{"v0.0.1-alpha", "v0.0.1", -1},
		{"v0.0.1-alpha.1", "v0.0.1-alpha.2", -1},
		{"v0.0.1-alpha.10", "v0.0.1-alpha.2", 1},
		{"v0.0.1-beta", "v0.0.1-alpha", 1},
		{"v0.0.1-alpha.1", "v0.0.1-alpha", 1},
		{"v0.0.1+build.1", "v0.0.1+build.2", 0},
	}
	for _, tc := range cases {
		sa, okA := parseSemVer(tc.a)
		sb, okB := parseSemVer(tc.b)
		if !okA || !okB {
			t.Fatalf("parseSemVer(%q, %q) failed: okA=%v okB=%v", tc.a, tc.b, okA, okB)
		}
		if got := compareSemVer(sa, sb); got != tc.want {
			t.Errorf("compareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	for _, bad := range []string{"", "dev", "v1.0", "vV1.0.0", "v1.0.0-", "v1.0.0-alpha..1", "v1.a.0", "v+1.0.0"} {
		if _, ok := parseSemVer(bad); ok {
			t.Errorf("parseSemVer(%q) unexpectedly succeeded", bad)
		}
	}

	// SemVer 2.0.0: negative-looking prerelease identifiers are non-numeric, not < 0
	svNeg, ok1 := parseSemVer("v1.0.0--1")
	svNum, ok2 := parseSemVer("v1.0.0-1")
	if !ok1 || !ok2 {
		t.Fatalf("expected prerelease parse ok: ok1=%v ok2=%v", ok1, ok2)
	}
	if compareSemVer(svNum, svNeg) >= 0 {
		t.Fatalf("expected numeric prerelease '1' < non-numeric '-1'")
	}
}

func TestSanitizeReleaseURLRejectsTraversalAndUserinfo(t *testing.T) {
	checker := &updateChecker{} // empty owner/name must fall back to official defaults
	wantTag := testReleaseTagURL("v1.2.3")
	badURLs := []string{
		"https://github.com/jianhongyu136/remote-coding-mcp/releases/../../evil/repo",
		"https://github.com/jianhongyu136/remote-coding-mcp/releases/%2e%2e/%2e%2e/evil/repo",
		"https://evil@github.com/jianhongyu136/remote-coding-mcp/releases/tag/v1.2.3",
		"https://github.com/evil/repo/releases/tag/v1.2.3",
		"http://github.com/jianhongyu136/remote-coding-mcp/releases/tag/v1.2.3",
		"https://untrusted.invalid/phish",
	}
	for _, raw := range badURLs {
		if got := checker.sanitizeReleaseURL(raw, "v1.2.3"); got != wantTag {
			t.Errorf("sanitizeReleaseURL(%q) = %q, want fallback %q", raw, got, wantTag)
		}
	}
	if got := checker.sanitizeReleaseURL(wantTag+"?foo=bar#frag", "v1.2.3"); got != wantTag {
		t.Errorf("sanitizeReleaseURL with query/frag = %q, want clean %q", got, wantTag)
	}
}

func TestUpdateCheckerStableAndPrereleaseAndURLSanitization(t *testing.T) {
	t.Run("stable newer release via latest endpoint", func(t *testing.T) {
		wantURL := testReleaseTagURL("v0.2.0")
		client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/jianhongyu136/remote-coding-mcp/releases/latest" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(githubReleaseDTO{
				TagName: "v0.2.0",
				Name:    "v0.2.0",
				HTMLURL: wantURL,
			})
		})

		checker := &updateChecker{
			apiBaseURL:     githubAPIBaseURL,
			repoOwner:      githubRepoOwner,
			repoName:       githubRepoName,
			httpClient:     client,
			currentVersion: func() string { return "v0.1.0" },
		}
		res, err := checker.Check(context.Background())
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if !res.HasUpdate || res.IsDevBuild {
			t.Fatalf("expected HasUpdate=true IsDevBuild=false, got %+v", res)
		}
		if res.LatestVersion != "v0.2.0" {
			t.Fatalf("unexpected latest version: %q", res.LatestVersion)
		}
		if res.ReleaseURL != wantURL {
			t.Fatalf("unexpected release url: %q", res.ReleaseURL)
		}
	})

	t.Run("stable up to date", func(t *testing.T) {
		client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(githubReleaseDTO{
				TagName: "v0.2.0",
				HTMLURL: testReleaseTagURL("v0.2.0"),
			})
		})

		checker := &updateChecker{
			apiBaseURL:     githubAPIBaseURL,
			repoOwner:      githubRepoOwner,
			repoName:       githubRepoName,
			httpClient:     client,
			currentVersion: func() string { return "v0.2.0" },
		}
		res, err := checker.Check(context.Background())
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if res.HasUpdate {
			t.Fatalf("expected HasUpdate=false when versions match, got %+v", res)
		}
	})

	t.Run("prerelease checks releases list and skips drafts", func(t *testing.T) {
		client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/jianhongyu136/remote-coding-mcp/releases" {
				t.Errorf("unexpected path: %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]githubReleaseDTO{
				{TagName: "v9.9.9", Draft: true, HTMLURL: testReleaseTagURL("v9.9.9")},
				{TagName: "v0.0.1-alpha", Prerelease: true, HTMLURL: testReleaseTagURL("v0.0.1-alpha")},
				{TagName: "v0.0.2-beta", Prerelease: true, HTMLURL: "https://untrusted.invalid/phish"},
			})
		})

		checker := &updateChecker{
			apiBaseURL:     githubAPIBaseURL,
			repoOwner:      githubRepoOwner,
			repoName:       githubRepoName,
			httpClient:     client,
			currentVersion: func() string { return "v0.0.1-alpha" },
		}
		res, err := checker.Check(context.Background())
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if !res.HasUpdate || res.LatestVersion != "v0.0.2-beta" {
			t.Fatalf("expected update to v0.0.2-beta, got %+v", res)
		}
		// 异常 html_url 必须被拦截并回退为官方仓库 Release URL
		wantURL := testReleaseTagURL("v0.0.2-beta")
		if res.ReleaseURL != wantURL {
			t.Fatalf("expected sanitized URL %q, got %q", wantURL, res.ReleaseURL)
		}
	})

	t.Run("stable falls back to list when latest returns 404", func(t *testing.T) {
		client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/releases/latest") {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Not Found"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]githubReleaseDTO{
				{TagName: "v0.1.1-alpha", Prerelease: true, HTMLURL: testReleaseTagURL("v0.1.1-alpha")},
			})
		})

		checker := &updateChecker{
			apiBaseURL:     githubAPIBaseURL,
			repoOwner:      githubRepoOwner,
			repoName:       githubRepoName,
			httpClient:     client,
			currentVersion: func() string { return "v0.1.0" },
		}
		res, err := checker.Check(context.Background())
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if !res.HasUpdate || res.LatestVersion != "v0.1.1-alpha" {
			t.Fatalf("expected fallback update v0.1.1-alpha, got %+v", res)
		}
	})

	t.Run("no releases returns errNoReleases", func(t *testing.T) {
		client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		})

		checker := &updateChecker{
			apiBaseURL:     githubAPIBaseURL,
			repoOwner:      githubRepoOwner,
			repoName:       githubRepoName,
			httpClient:     client,
			currentVersion: func() string { return "dev" },
		}
		_, err := checker.Check(context.Background())
		if !errors.Is(err, errNoReleases) {
			t.Fatalf("expected errNoReleases, got %v", err)
		}
	})
}

func TestTitlebarGitHubLinkAndCheckUpdateHeadless(t *testing.T) {
	prevLang := i18n.CurrentLang()
	t.Cleanup(func() { i18n.SetLanguage(prevLang) })

	wantRelease := testReleaseTagURL("v0.5.0")
	client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(githubReleaseDTO{
			TagName: "v0.5.0",
			Name:    "v0.5.0",
			HTMLURL: wantRelease,
		})
	})

	cfg := config.Default()
	cfg.UI.Language = i18n.LangZH
	ctrl := NewController(ControllerOptions{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		InitialCfg: cfg,
		StartHTTP:  false,
	})

	var delivery app.Delivery
	invalidator := new(app.Invalidator)
	view := NewView(ctrl, &delivery, invalidator, nil)
	view.updater = &updateChecker{
		apiBaseURL:     githubAPIBaseURL,
		repoOwner:      githubRepoOwner,
		repoName:       githubRepoName,
		httpClient:     client,
		currentVersion: func() string { return "v0.1.0" },
	}

	var openedMu sync.Mutex
	var openedURLs []string
	openedCh := make(chan string, 4)
	view.openURL = func(target string) error {
		openedMu.Lock()
		openedURLs = append(openedURLs, target)
		openedMu.Unlock()
		openedCh <- target
		return nil
	}

	page := ui.NewPage(view.PageConfig())
	winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))
	sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
	if err != nil {
		t.Fatalf("headless.Open failed: %v", err)
	}
	defer sess.Close()
	sess.Frame()

	// 1. 点击标题栏 GitHub 链接图标，应跳转到项目主页
	if err := sess.ClickLabel(tr("titlebar.github.tip")); err != nil {
		t.Fatalf("click GitHub icon failed: %v", err)
	}
	select {
	case got := <-openedCh:
		if got != githubRepoURL {
			t.Fatalf("GitHub button opened %q, want %q", got, githubRepoURL)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GitHub URL open")
	}

	// 2. 点击标题栏检查更新按钮，发现新版本后应直接跳转到 GitHub Release 页面并展示标题栏更新胶囊
	checkBtnName := trf("titlebar.update.check_tip", "v0.1.0")
	if err := sess.ClickLabel(checkBtnName); err != nil {
		t.Fatalf("click check-update button failed: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	var releaseOpened string
	for releaseOpened == "" && time.Now().Before(deadline) {
		sess.Frame()
		select {
		case got := <-openedCh:
			releaseOpened = got
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
	if releaseOpened != wantRelease {
		t.Fatalf("update check opened %q, want %q", releaseOpened, wantRelease)
	}

	// 推进帧让标题栏显示新版本胶囊与 Toast
	for i := 0; i < 4; i++ {
		sess.Frame()
		time.Sleep(10 * time.Millisecond)
	}
	if err := sess.Expect("text", trf("titlebar.update.available_btn", "v0.5.0")); err != nil {
		t.Fatalf("expected titlebar update badge after check: %v", err)
	}

	// 3. 再次点击标题栏新版本胶囊也应直接打开 GitHub Release 页面
	availTip := trf("titlebar.update.available_tip", "v0.5.0", "v0.1.0")
	if err := sess.ClickLabel(availTip); err != nil {
		t.Fatalf("click update badge failed: %v", err)
	}
	select {
	case got := <-openedCh:
		if got != wantRelease {
			t.Fatalf("update badge opened %q, want %q", got, wantRelease)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for update badge URL open")
	}
}

func TestStartupSilentUpdateCheck(t *testing.T) {
	prevLang := i18n.CurrentLang()
	t.Cleanup(func() { i18n.SetLanguage(prevLang) })

	t.Run("silent check shows titlebar badge without auto opening browser or toast", func(t *testing.T) {
		wantRelease := testReleaseTagURL("v0.6.0")
		client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(githubReleaseDTO{
				TagName: "v0.6.0",
				Name:    "v0.6.0",
				HTMLURL: wantRelease,
			})
		})

		cfg := config.Default()
		cfg.UI.Language = i18n.LangZH
		ctrl := NewController(ControllerOptions{
			ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
			InitialCfg: cfg,
			StartHTTP:  false,
		})

		var delivery app.Delivery
		invalidator := new(app.Invalidator)
		view := NewView(ctrl, &delivery, invalidator, nil)
		view.updater = &updateChecker{
			apiBaseURL:     githubAPIBaseURL,
			repoOwner:      githubRepoOwner,
			repoName:       githubRepoName,
			httpClient:     client,
			currentVersion: func() string { return "v0.1.0" },
		}

		openedCh := make(chan string, 2)
		view.openURL = func(target string) error {
			openedCh <- target
			return nil
		}

		page := ui.NewPage(view.PageConfig())
		winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))
		sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
		if err != nil {
			t.Fatalf("headless.Open failed: %v", err)
		}
		defer sess.Close()
		sess.Frame()

		// 触发启动静默检查
		delivery.Post(func() {
			view.checkForUpdatesAsync(true)
		})

		wantBadge := trf("titlebar.update.available_btn", "v0.6.0")
		deadline := time.Now().Add(3 * time.Second)
		foundBadge := false
		for time.Now().Before(deadline) {
			sess.Frame()
			if sess.HasText(wantBadge) {
				foundBadge = true
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !foundBadge {
			t.Fatalf("expected silent check to show titlebar badge %q", wantBadge)
		}

		// 确认不会自动打开浏览器，也没有弹出 Toast
		select {
		case got := <-openedCh:
			t.Fatalf("silent check must NOT auto-open browser, opened %q", got)
		default:
		}
		if len(view.toasts) != 0 {
			t.Fatalf("silent check must NOT push toast, got %+v", view.toasts)
		}

		// 用户手动点击标题栏新版本胶囊后再跳转到 GitHub Release
		availTip := trf("titlebar.update.available_tip", "v0.6.0", "v0.1.0")
		if err := sess.ClickLabel(availTip); err != nil {
			t.Fatalf("click silent update badge failed: %v", err)
		}
		select {
		case got := <-openedCh:
			if got != wantRelease {
				t.Fatalf("update badge opened %q, want %q", got, wantRelease)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for Release URL open after clicking badge")
		}
	})

	t.Run("silent check suppresses errors and up-to-date toasts", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{
				name:   "up to date",
				status: http.StatusOK,
				body:   `{"tag_name":"v0.1.0","html_url":"` + testReleaseTagURL("v0.1.0") + `"}`,
			},
			{
				name:   "network or server error",
				status: http.StatusServiceUnavailable,
				body:   `{"message":"service unavailable"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reqDone := make(chan struct{}, 1)
				client := newMockGitHubClient(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
					select {
					case reqDone <- struct{}{}:
					default:
					}
				})

				cfg := config.Default()
				cfg.UI.Language = i18n.LangZH
				ctrl := NewController(ControllerOptions{
					ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
					InitialCfg: cfg,
					StartHTTP:  false,
				})

				var delivery app.Delivery
				invalidator := new(app.Invalidator)
				view := NewView(ctrl, &delivery, invalidator, nil)
				view.updater = &updateChecker{
					apiBaseURL:     githubAPIBaseURL,
					repoOwner:      githubRepoOwner,
					repoName:       githubRepoName,
					httpClient:     client,
					currentVersion: func() string { return "v0.1.0" },
				}
				view.openURL = func(target string) error {
					t.Errorf("unexpected openURL(%q) during silent check", target)
					return nil
				}

				page := ui.NewPage(view.PageConfig())
				winCfg := desktop.Configure(page, BuildWindowConfig(view, invalidator, &delivery, nil))
				sess, err := headless.Open(winCfg, nil, headless.Options{Scale: 1})
				if err != nil {
					t.Fatalf("headless.Open failed: %v", err)
				}
				defer sess.Close()
				sess.Frame()

				delivery.Post(func() {
					view.checkForUpdatesAsync(true)
				})
				sess.Frame()
				select {
				case <-reqDone:
				case <-time.After(2 * time.Second):
					t.Fatal("timed out waiting for silent update HTTP request")
				}

				deadline := time.Now().Add(2 * time.Second)
				for view.updateChecking && time.Now().Before(deadline) {
					sess.Frame()
					time.Sleep(10 * time.Millisecond)
				}
				if view.updateChecking {
					t.Fatal("silent update check did not finish")
				}
				if view.updateAvailable != nil {
					t.Fatalf("expected no updateAvailable, got %+v", view.updateAvailable)
				}
				if len(view.toasts) != 0 {
					t.Fatalf("expected silent check to emit zero toasts, got %+v", view.toasts)
				}
			})
		}
	})
}
