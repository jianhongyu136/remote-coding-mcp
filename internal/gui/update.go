package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/vivaui/viva/app"

	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
)

const (
	githubRepoOwner    = "jianhongyu136"
	githubRepoName     = "remote-coding-mcp"
	githubRepoURL      = "https://github.com/" + githubRepoOwner + "/" + githubRepoName
	githubReleasesURL  = githubRepoURL + "/releases"
	githubAPIBaseURL   = "https://api.github.com"
	updateCheckTimeout = 10 * time.Second
	maxReleaseAPIBytes = 512 * 1024
)

var errNoReleases = errors.New("no published releases found")

// UpdateCheckResult 描述一次 GitHub Release 更新检查结果（仅校验版本与跳转链接，不执行任何下载）。
type UpdateCheckResult struct {
	CurrentVersion string
	LatestVersion  string
	ReleaseURL     string
	ReleaseName    string
	Prerelease     bool
	HasUpdate      bool
	IsDevBuild     bool
	CheckedAt      time.Time
}

type githubReleaseDTO struct {
	TagName    string `json:"tag_name"`
	Name       string `json:"name"`
	HTMLURL    string `json:"html_url"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

type updateChecker struct {
	apiBaseURL     string
	repoOwner      string
	repoName       string
	httpClient     *http.Client
	currentVersion func() string
}

func newDefaultUpdateChecker() *updateChecker {
	return &updateChecker{
		apiBaseURL: githubAPIBaseURL,
		repoOwner:  githubRepoOwner,
		repoName:   githubRepoName,
		httpClient: &http.Client{Timeout: updateCheckTimeout},
		currentVersion: func() string {
			return buildinfo.Current().Version
		},
	}
}

func (u *updateChecker) effectiveOwnerRepo() (string, string) {
	owner := strings.TrimSpace(u.repoOwner)
	name := strings.TrimSpace(u.repoName)
	if owner == "" {
		owner = githubRepoOwner
	}
	if name == "" {
		name = githubRepoName
	}
	return owner, name
}

func (u *updateChecker) repoBaseURL() string {
	owner, name := u.effectiveOwnerRepo()
	return "https://github.com/" + owner + "/" + name
}

func (u *updateChecker) Check(ctx context.Context) (UpdateCheckResult, error) {
	if u == nil {
		u = newDefaultUpdateChecker()
	}
	curVer := "dev"
	if u.currentVersion != nil {
		if v := strings.TrimSpace(u.currentVersion()); v != "" {
			curVer = v
		}
	}
	curSV, curValid := parseSemVer(curVer)
	includePrerelease := !curValid || len(curSV.prerelease) > 0

	var rel *githubReleaseDTO
	var err error
	if !includePrerelease {
		rel, err = u.fetchLatestStableRelease(ctx, curVer)
		if errors.Is(err, errNoReleases) {
			// 若仓库尚未发布正式版，回退查询列表以兼容仅包含预发布的仓库状态。
			rel, err = u.fetchNewestReleaseFromList(ctx, curVer)
		}
	} else {
		rel, err = u.fetchNewestReleaseFromList(ctx, curVer)
	}
	if err != nil {
		return UpdateCheckResult{}, err
	}
	if rel == nil || strings.TrimSpace(rel.TagName) == "" {
		return UpdateCheckResult{}, errNoReleases
	}

	latestTag := strings.TrimSpace(rel.TagName)
	releaseURL := u.sanitizeReleaseURL(rel.HTMLURL, latestTag)
	latestSV, latestValid := parseSemVer(latestTag)

	hasUpdate := false
	isDev := !curValid
	switch {
	case !curValid:
		// 本地 dev 构建无法严格比较版本号，但发现远端已有 Release 时允许跳转查看。
		hasUpdate = true
	case curValid && latestValid:
		hasUpdate = compareSemVer(latestSV, curSV) > 0
	default:
		hasUpdate = !strings.EqualFold(stripSingleVPrefix(latestTag), stripSingleVPrefix(curVer))
	}

	return UpdateCheckResult{
		CurrentVersion: curVer,
		LatestVersion:  latestTag,
		ReleaseURL:     releaseURL,
		ReleaseName:    strings.TrimSpace(rel.Name),
		Prerelease:     rel.Prerelease,
		HasUpdate:      hasUpdate,
		IsDevBuild:     isDev,
		CheckedAt:      time.Now(),
	}, nil
}

func (u *updateChecker) doGitHubGET(ctx context.Context, endpoint, curVer string) (int, []byte, error) {
	client := u.httpClient
	if client == nil {
		client = &http.Client{Timeout: updateCheckTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "remote-coding-mcp-gui/"+strings.TrimSpace(curVer))

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseAPIBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func (u *updateChecker) fetchLatestStableRelease(ctx context.Context, curVer string) (*githubReleaseDTO, error) {
	base := strings.TrimRight(u.apiBaseURL, "/")
	owner, name := u.effectiveOwnerRepo()
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/latest", base, owner, name)
	status, body, err := u.doGitHubGET(ctx, endpoint, curVer)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, errNoReleases
	}
	if status != http.StatusOK {
		return nil, formatGitHubAPIError(status, body)
	}
	var rel githubReleaseDTO
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("invalid release metadata: %w", err)
	}
	if rel.Draft || strings.TrimSpace(rel.TagName) == "" {
		return nil, errNoReleases
	}
	return &rel, nil
}

func (u *updateChecker) fetchNewestReleaseFromList(ctx context.Context, curVer string) (*githubReleaseDTO, error) {
	base := strings.TrimRight(u.apiBaseURL, "/")
	owner, name := u.effectiveOwnerRepo()
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=15", base, owner, name)
	status, body, err := u.doGitHubGET(ctx, endpoint, curVer)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, errNoReleases
	}
	if status != http.StatusOK {
		return nil, formatGitHubAPIError(status, body)
	}
	var list []githubReleaseDTO
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("invalid releases list: %w", err)
	}

	var best *githubReleaseDTO
	var bestSV semVer
	bestValid := false

	for i := range list {
		item := list[i]
		if item.Draft || strings.TrimSpace(item.TagName) == "" {
			continue
		}
		sv, ok := parseSemVer(item.TagName)
		if best == nil {
			cp := item
			best = &cp
			bestSV = sv
			bestValid = ok
			continue
		}
		if ok && (!bestValid || compareSemVer(sv, bestSV) > 0) {
			cp := item
			best = &cp
			bestSV = sv
			bestValid = true
		}
	}
	if best == nil {
		return nil, errNoReleases
	}
	return best, nil
}

func formatGitHubAPIError(status int, body []byte) error {
	var apiErr struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &apiErr)
	msg := strings.TrimSpace(apiErr.Message)
	if msg != "" {
		return fmt.Errorf("GitHub API HTTP %d: %s", status, msg)
	}
	return fmt.Errorf("GitHub API HTTP %d", status)
}

// sanitizeReleaseURL 确保跳转目标始终位于当前项目 GitHub Releases 页面，防止路径穿越、userinfo 或异常元数据诱导打开任意外链。
func (u *updateChecker) sanitizeReleaseURL(rawURL, tag string) string {
	owner, name := u.effectiveOwnerRepo()
	releasesPrefix := "https://github.com/" + owner + "/" + name + "/releases"
	expectedPath := "/" + owner + "/" + name + "/releases"

	trimmed := strings.TrimSpace(rawURL)
	if trimmed != "" {
		if parsed, err := url.Parse(trimmed); err == nil &&
			strings.EqualFold(parsed.Scheme, "https") &&
			strings.EqualFold(parsed.Host, "github.com") &&
			parsed.User == nil &&
			parsed.Opaque == "" &&
			!strings.Contains(parsed.Path, "..") &&
			!strings.Contains(parsed.Path, "\\") &&
			!strings.Contains(strings.ToLower(parsed.EscapedPath()), "%2e") {
			cleaned := path.Clean(parsed.Path)
			if cleaned == expectedPath || strings.HasPrefix(cleaned, expectedPath+"/") {
				return "https://github.com" + cleaned
			}
		}
	}

	tag = strings.TrimSpace(tag)
	if tag != "" {
		return releasesPrefix + "/tag/" + url.PathEscape(tag)
	}
	return releasesPrefix
}

func stripSingleVPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		return s[1:]
	}
	return s
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareNumericIdent(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

type semVer struct {
	major      int
	minor      int
	patch      int
	prerelease []string
}

func parseSemVer(raw string) (semVer, bool) {
	s := stripSingleVPrefix(raw)
	if s == "" {
		return semVer{}, false
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preStr := s[idx+1:]
		s = s[:idx]
		if preStr == "" {
			return semVer{}, false
		}
		pre = strings.Split(preStr, ".")
		for _, part := range pre {
			if part == "" {
				return semVer{}, false
			}
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semVer{}, false
	}
	if !isASCIIDigits(parts[0]) || !isASCIIDigits(parts[1]) || !isASCIIDigits(parts[2]) {
		return semVer{}, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || major < 0 || minor < 0 || patch < 0 {
		return semVer{}, false
	}
	return semVer{
		major:      major,
		minor:      minor,
		patch:      patch,
		prerelease: pre,
	}, true
}

func compareSemVer(a, b semVer) int {
	if a.major != b.major {
		return cmpInt(a.major, b.major)
	}
	if a.minor != b.minor {
		return cmpInt(a.minor, b.minor)
	}
	if a.patch != b.patch {
		return cmpInt(a.patch, b.patch)
	}
	if len(a.prerelease) == 0 && len(b.prerelease) == 0 {
		return 0
	}
	if len(a.prerelease) == 0 {
		return 1 // 正式版大于同主次修订号的预发布版
	}
	if len(b.prerelease) == 0 {
		return -1
	}
	n := min(len(a.prerelease), len(b.prerelease))
	for i := 0; i < n; i++ {
		pa, pb := a.prerelease[i], b.prerelease[i]
		if pa == pb {
			continue
		}
		numA := isASCIIDigits(pa)
		numB := isASCIIDigits(pb)
		switch {
		case numA && numB:
			return compareNumericIdent(pa, pb)
		case numA && !numB:
			return -1 // SemVer 2.0.0: 纯数字标识符优先级低于非数字标识符
		case !numA && numB:
			return 1
		default:
			if pa < pb {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(a.prerelease), len(b.prerelease))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func (v *View) currentVersionDisplay() string {
	if v.updater != nil && v.updater.currentVersion != nil {
		ver := strings.TrimSpace(v.updater.currentVersion())
		if ver != "" && ver != "dev" {
			return ver
		}
	}
	return buildinfo.Short()
}

// openExternalURL 在后台调用系统默认浏览器打开外部链接，保证绘制回调零阻塞。
func (v *View) openExternalURL(target, successTitle, successMsg string) {
	opener := v.openURL
	if opener == nil {
		opener = app.OpenURL
	}
	go func() {
		err := opener(target)
		v.postUI(func() {
			if err != nil {
				v.pushToast(toastError, tr("toast.open_url_failed"), trf("update.open_url_failed", target, err.Error()), true)
				return
			}
			if successMsg != "" {
				v.pushToast(toastSuccess, successTitle, successMsg, false)
			}
		})
	}()
}

// checkForUpdatesAsync 在后台查询 GitHub Releases（仅校验版本与跳转链接，不做下载）。
// silent=true 用于启动时静默检查：发现新版本仅在标题栏显示高亮胶囊、不自动弹出浏览器，最新或离线/报错时完全静默；
// silent=false 用于用户手动点击检查更新：发现新版本直接打开 GitHub Release 页面，并展示对应 Toast 反馈。
// 若静默检查尚在途时用户手动点击检查更新，会直接将本次在途请求升级为主动检查，避免重复发包。
func (v *View) checkForUpdatesAsync(silent bool) {
	if v.updateChecking {
		if !silent && v.updateSilentOnly {
			v.updateSilentOnly = false
			if v.invalidator != nil {
				v.invalidator.Invalidate()
			}
		}
		return
	}
	checker := v.updater
	if checker == nil {
		checker = newDefaultUpdateChecker()
		v.updater = checker
	}
	v.updateChecking = true
	v.updateSilentOnly = silent
	if !silent && v.invalidator != nil {
		v.invalidator.Invalidate()
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), updateCheckTimeout)
		defer cancel()
		res, err := checker.Check(ctx)
		v.postUI(func() {
			isSilent := v.updateSilentOnly
			v.updateChecking = false
			v.updateSilentOnly = false
			if err != nil {
				if isSilent {
					return
				}
				if errors.Is(err, errNoReleases) {
					v.updateAvailable = nil
					v.pushToast(toastInfo, tr("toast.update"), tr("update.no_releases"), false)
					return
				}
				v.pushToast(toastError, tr("toast.update_failed"), trf("update.check_failed", err.Error()), true)
				return
			}
			if res.HasUpdate {
				cp := res
				v.updateAvailable = &cp
				if isSilent {
					return
				}
				msg := trf("update.new_version_opened", res.LatestVersion, res.CurrentVersion)
				if res.IsDevBuild {
					msg = trf("update.dev_release_opened", res.LatestVersion)
				}
				v.openExternalURL(res.ReleaseURL, tr("toast.update_available"), msg)
				return
			}
			v.updateAvailable = nil
			if isSilent {
				return
			}
			v.pushToast(toastSuccess, tr("toast.update"), trf("update.up_to_date", res.CurrentVersion), false)
		})
	}()
}
