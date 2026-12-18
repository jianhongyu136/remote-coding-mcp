package transport_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

type testHarness struct {
	t         *testing.T
	dir       string
	rt        *runtime.Runtime
	mcpSrv    *transport.MCPServer
	client    *mcp.Client
	session   *mcp.ClientSession
	auditBuf  *bytes.Buffer
	cancelSrv context.CancelFunc
}

func newTestHarness(t *testing.T, modifyCfg func(cfg *config.Config, dir string)) *testHarness {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStdio
	cfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Name: "App", Path: dir},
	}
	if modifyCfg != nil {
		modifyCfg(&cfg, dir)
	}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		AuditOptions: &audit.Options{
			Stderr:            true,
			StderrWriter:      &auditBuf,
			DefaultQueryLimit: 5000,
		},
	})
	if err != nil {
		t.Fatalf("runtime.New failed: %v", err)
	}
	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)

	tClient, tServer := mcp.NewInMemoryTransports()
	srvCtx, cancelSrv := context.WithCancel(transport.WithCallMeta(context.Background(), "test-principal", "inmem", "inmem"))
	go func() {
		_ = mcpSrv.Server().Run(srvCtx, tServer)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
	session, err := client.Connect(context.Background(), tClient, nil)
	if err != nil {
		cancelSrv()
		_ = rt.Shutdown()
		t.Fatalf("client.Connect failed: %v", err)
	}

	h := &testHarness{
		t:         t,
		dir:       dir,
		rt:        rt,
		mcpSrv:    mcpSrv,
		client:    client,
		session:   session,
		auditBuf:  &auditBuf,
		cancelSrv: cancelSrv,
	}
	t.Cleanup(func() {
		_ = session.Close()
		cancelSrv()
		mcpSrv.Close()
		_ = rt.Shutdown()
	})
	return h
}

func (h *testHarness) callJSON(tool string, args map[string]any) (map[string]any, bool) {
	h.t.Helper()
	res, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      tool,
		Arguments: args,
	})
	if err != nil {
		h.t.Fatalf("CallTool(%s) transport error: %v", tool, err)
	}
	if len(res.Content) == 0 {
		h.t.Fatalf("CallTool(%s) returned empty content", tool)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		h.t.Fatalf("CallTool(%s) first content is not text: %T", tool, res.Content[0])
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(tc.Text), &m); err != nil {
		h.t.Fatalf("CallTool(%s) invalid JSON text %q: %v", tool, tc.Text, err)
	}
	return m, res.IsError
}

func (h *testHarness) listToolNames() map[string]bool {
	h.t.Helper()
	res, err := h.session.ListTools(context.Background(), nil)
	if err != nil {
		h.t.Fatalf("ListTools failed: %v", err)
	}
	out := make(map[string]bool, len(res.Tools))
	for _, tl := range res.Tools {
		out[tl.Name] = true
	}
	return out
}

func TestEndToEndReadOnlySandboxDLPAndSideChannelResistance(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Security.Blacklist.ExtraPatterns = []string{"*.customsecret"}
		cfg.DLP.CustomValueRules = []config.CustomValueRule{
			{Name: "corp_code", Regex: `CORP-([A-Z0-9]{10})`},
		}
		// Seed files
		_ = os.WriteFile(filepath.Join(dir, ".env.example"), []byte("TOKEN=abc\n"), 0o600)
		_ = os.MkdirAll(filepath.Join(dir, "pkg", ".SSH"), 0o750)
		_ = os.WriteFile(filepath.Join(dir, "pkg", ".SSH", "id_rsa"), []byte("priv"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "leak.customsecret"), []byte("custom"), 0o600)
		// Sensitive filename must be hidden
		_ = os.WriteFile(filepath.Join(dir, "key_sk-proj-1234567890abcdefghij123456.txt"), []byte("hi"), 0o600)

		// Two files differing ONLY in hidden secret values -> side channel test
		_ = os.WriteFile(filepath.Join(dir, "s1.txt"), []byte("api_key = \"AlphaSecretValue999\"\nval = 1\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "s2.txt"), []byte("api_key = \"BetaDifferentValue888\"\nval = 1\n"), 0o600)

		// File with multiline PEM spanning pages
		pemHeader := "-----BEGIN RSA " + "PRIVATE KEY-----"
		pemFooter := "-----END RSA " + "PRIVATE KEY-----"
		pem := strings.Join([]string{"line1", pemHeader, "MIDLINE1", "MIDLINE2", pemFooter, "tail"}, "\n") + "\n"
		_ = os.WriteFile(filepath.Join(dir, "pem.txt"), []byte(pem), 0o600)
	})

	// 1. list_workspaces never leaks host path
	wsRes, isErr := h.callJSON("list_workspaces", nil)
	if isErr {
		t.Fatalf("list_workspaces error: %v", wsRes)
	}
	rawWS, _ := json.Marshal(wsRes)
	if strings.Contains(string(rawWS), h.dir) {
		t.Fatalf("list_workspaces leaked host dir: %s", rawWS)
	}

	// 2. list_dir and find_files omit blacklisted + sensitive-filename files
	ld, isErr := h.callJSON("list_dir", map[string]any{"path": "."})
	if isErr {
		t.Fatalf("list_dir failed: %v", ld)
	}
	rawLD, _ := json.Marshal(ld)
	for _, hidden := range []string{".env.example", ".SSH", "leak.customsecret", "sk-proj-"} {
		if strings.Contains(string(rawLD), hidden) {
			t.Fatalf("list_dir leaked %q: %s", hidden, rawLD)
		}
	}

	// 3. Direct access to blacklisted file denied
	stErr, isErr := h.callJSON("file_stat", map[string]any{"path": ".env.example"})
	if !isErr || stErr["error_code"] != "ERR_PERMISSION_DENIED" {
		t.Fatalf("expected ERR_PERMISSION_DENIED, got %v (isErr=%v)", stErr, isErr)
	}

	// 4. Mid-block PEM pagination still redacts every line without leaking raw body
	page, isErr := h.callJSON("read_file", map[string]any{"path": "pem.txt", "start_line": 3, "limit": 2})
	if isErr {
		t.Fatalf("read_file pem failed: %v", page)
	}
	content := page["content"].(string)
	if strings.Contains(content, "MIDLINE") || !strings.Contains(content, "3|[REDACTED:pem_block]") {
		t.Fatalf("mid-block PEM pagination failed: %q", content)
	}

	// 5. Side-channel test: searching hidden substring returns identical 0 matches for both files
	sr1, _ := h.callJSON("search_content", map[string]any{"path": "s1.txt", "query": "AlphaSecret"})
	sr2, _ := h.callJSON("search_content", map[string]any{"path": "s2.txt", "query": "AlphaSecret"})
	if len(sr1["matches"].([]any)) != 0 || len(sr2["matches"].([]any)) != 0 {
		t.Fatalf("hidden value leaked via search_content: sr1=%v sr2=%v", sr1, sr2)
	}

	// 6. Audit log must contain events and ZERO secret text
	auditText := h.auditBuf.String()
	for _, sec := range []string{"AlphaSecretValue999", "BetaDifferentValue888", "MIDLINE1", "sk-proj-1234567890"} {
		if strings.Contains(auditText, sec) {
			t.Fatalf("audit leaked secret %q", sec)
		}
	}
}

func TestEditFileRequiresExplicitReplacement(t *testing.T) {
	for _, hashline := range []bool{false, true} {
		h := newTestHarness(t, func(cfg *config.Config, dir string) {
			cfg.Editing.HashlineEnabled = hashline
			if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\nworld\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		read, _ := h.callJSON("read_file", map[string]any{"path": "a.txt"})
		args := map[string]any{"path": "a.txt", "expected_etag": read["file_etag"]}
		target, key := args, "new_string"
		if hashline {
			target = map[string]any{"op": "replace", "anchor": strings.SplitN(read["content"].(string), "|", 2)[0]}
			key = "content"
			args["edits"] = []any{target}
		} else {
			args["old_string"] = "hello"
		}
		for _, missing := range []bool{true, false} {
			if !missing {
				target[key] = nil
			}
			res, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "edit_file", Arguments: args})
			if err != nil || !res.IsError {
				t.Fatalf("missing or null %s accepted: %v", key, err)
			}
			after, failed := h.callJSON("read_file", map[string]any{"path": "a.txt"})
			if failed || after["file_etag"] != read["file_etag"] {
				t.Fatal("invalid edit changed file")
			}
		}
		target[key] = ""
		if out, failed := h.callJSON("edit_file", args); failed {
			t.Fatalf("explicit empty string rejected: %v", out)
		}
		if b, err := os.ReadFile(filepath.Join(h.dir, "a.txt")); err != nil || string(b) != "\nworld\n" {
			t.Fatalf("unexpected result %q, %v", b, err)
		}
	}
}

func TestEndToEndEditingConcurrencyHashlineReversibleMoveDeleteAndReadOnlyGate(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Editing.HashlineEnabled = true
		cfg.DLP.Mode = config.DLPModeReversible
		cfg.Workspaces[0].AllowDelete = true
		_ = os.WriteFile(filepath.Join(dir, "cfg.ini"), []byte("[net]\nendpoint = postgres://u:MyDBPass99@db:5432/app\ntimeout = 30\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("hello\nworld\n"), 0o600)
	})

	// 1. Read file in Hashline + Reversible mode
	rd, isErr := h.callJSON("read_file", map[string]any{"path": "cfg.ini"})
	if isErr {
		t.Fatalf("read_file failed: %v", rd)
	}
	etag := rd["file_etag"].(string)
	content := rd["content"].(string)
	lines := strings.Split(content, "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %q", content)
	}

	// Extract anchors from read_file and verify search_content produces IDENTICAL anchor without reversible tag
	anchor2 := strings.SplitN(lines[1], "|", 2)[0]
	anchor3 := strings.SplitN(lines[2], "|", 2)[0]
	sr, isErr := h.callJSON("search_content", map[string]any{"path": "cfg.ini", "query": "endpoint"})
	if isErr {
		t.Fatalf("search_content failed: %v", sr)
	}
	sm := sr["matches"].([]any)[0].(map[string]any)
	if sm["anchor"].(string) != anchor2 {
		t.Fatalf("search anchor %q != read_file anchor %q", sm["anchor"], anchor2)
	}
	if strings.Contains(sm["text"].(string), "[REDACTED:db_connection_uri:") {
		t.Fatalf("search_content must NOT contain reversible tag: %q", sm["text"])
	}

	// 2. Concurrent edits against same etag -> at most ONE succeeds
	var wg sync.WaitGroup
	var okCount, mismatchCount int
	var mu sync.Mutex
	for _, val := range []string{"timeout = 60", "timeout = 90"} {
		wg.Add(1)
		go func(newLine string) {
			defer wg.Done()
			res, errFlag := h.callJSON("edit_file", map[string]any{
				"path":          "cfg.ini",
				"expected_etag": etag,
				"edits": []map[string]any{
					{"op": "replace", "anchor": anchor3, "content": newLine},
				},
			})
			mu.Lock()
			defer mu.Unlock()
			if !errFlag {
				okCount++
			} else if res["error_code"] == editing.CodeETagMismatch {
				mismatchCount++
			} else {
				t.Errorf("unexpected edit_file error: %v", res)
			}
		}(val)
	}
	wg.Wait()
	if okCount != 1 || mismatchCount != 1 {
		t.Fatalf("concurrent edits expected 1 success + 1 ERR_ETAG_MISMATCH, got ok=%d mismatch=%d", okCount, mismatchCount)
	}

	// Original secret bytes intact on disk
	diskBytes, _ := os.ReadFile(filepath.Join(h.dir, "cfg.ini"))
	if !strings.Contains(string(diskBytes), "MyDBPass99") {
		t.Fatalf("secret bytes corrupted on disk: %q", string(diskBytes))
	}

	// 3. Cannot overwrite or delete protected file
	rd2, _ := h.callJSON("read_file", map[string]any{"path": "cfg.ini"})
	etag2 := rd2["file_etag"].(string)
	owErr, isErr := h.callJSON("write_file", map[string]any{
		"path":          "cfg.ini",
		"content":       "wiped\n",
		"create_only":   false,
		"expected_etag": etag2,
	})
	if !isErr || owErr["error_code"] != editing.CodeProtectedContent {
		t.Fatalf("expected ERR_PROTECTED_CONTENT on overwrite of protected file, got %v", owErr)
	}
	delErr, isErr := h.callJSON("delete_file", map[string]any{
		"path":          "cfg.ini",
		"expected_etag": etag2,
	})
	if !isErr || delErr["error_code"] != editing.CodeProtectedContent {
		t.Fatalf("expected ERR_PROTECTED_CONTENT on delete of protected file, got %v", delErr)
	}

	// 4. Move (no ETag required) and delete plain file
	mvRes, isErr := h.callJSON("move_files", map[string]any{
		"items": []map[string]any{
			{"from": "plain.txt", "to": "plain_moved.txt"},
		},
	})
	if isErr || mvRes["count"] != float64(1) {
		t.Fatalf("move_files failed: %v", mvRes)
	}
	delOK, isErr := h.callJSON("delete_file", map[string]any{
		"path": "plain_moved.txt",
	})
	if isErr || delOK["deleted"] != true {
		t.Fatalf("delete_file failed: %v", delOK)
	}

	// 5. Runtime temporary read-only hides write tools from catalog and blocks writes
	toolsBefore := h.listToolNames()
	if !toolsBefore["edit_file"] || !toolsBefore["write_file"] || !toolsBefore["delete_file"] || !toolsBefore["move_files"] {
		t.Fatalf("expected write tools visible before read-only: %v", toolsBefore)
	}
	if toolsBefore["move_file"] {
		t.Fatalf("legacy move_file must not be registered: %v", toolsBefore)
	}
	h.rt.SetTempReadOnly(true)
	toolsAfter := h.listToolNames()
	if toolsAfter["edit_file"] || toolsAfter["write_file"] || toolsAfter["write_image"] || toolsAfter["delete_file"] || toolsAfter["move_files"] || toolsAfter["create_dir"] {
		t.Fatalf("write tools must be hidden in temp read-only: %v", toolsAfter)
	}
}

func TestMoveFilesBatchAndRegex(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Workspaces[0].ReadOnly = false
		_ = os.MkdirAll(filepath.Join(dir, "docs", "arch"), 0o700)
		_ = os.MkdirAll(filepath.Join(dir, "assets"), 0o700)
		_ = os.WriteFile(filepath.Join(dir, "docs", "01-a.md"), []byte("# A\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "docs", "02-b.md"), []byte("# B\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "docs", "keep.md"), []byte("# Keep\n"), 0o600)
		// 最小合法 PNG 魔数头，验证可移动二进制图片文件
		_ = os.WriteFile(filepath.Join(dir, "shot.png"), []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}, 0o600)
		_ = os.WriteFile(filepath.Join(dir, "existing.txt"), []byte("occupied\n"), 0o600)
	})
	dir := h.dir

	// 1. Pre-validation atomicity: second item collides -> first item must NOT be moved
	conflictRes, isErr := h.callJSON("move_files", map[string]any{
		"items": []map[string]any{
			{"from": "shot.png", "to": "assets/shot.png"},
			{"from": "docs/keep.md", "to": "existing.txt"},
		},
	})
	if !isErr || conflictRes["error_code"] != "ERR_ALREADY_EXISTS" {
		t.Fatalf("expected ERR_ALREADY_EXISTS, got %v", conflictRes)
	}
	if _, err := os.Stat(filepath.Join(dir, "shot.png")); err != nil {
		t.Fatalf("first item should remain unmoved after pre-validation failure: %v", err)
	}

	// 2. Explicit move of binary image file without ETag
	imgRes, isErr := h.callJSON("move_files", map[string]any{
		"items": []map[string]any{
			{"from": "shot.png", "to": "assets/shot.png"},
		},
	})
	if isErr || imgRes["count"] != float64(1) {
		t.Fatalf("move_files image failed: %v", imgRes)
	}
	if _, err := os.Stat(filepath.Join(dir, "assets", "shot.png")); err != nil {
		t.Fatalf("expected moved image at assets/shot.png: %v", err)
	}

	// 3. Regex + to_dir with dry_run first
	dryRes, isErr := h.callJSON("move_files", map[string]any{
		"from_dir":    "docs",
		"match_regex": `^docs/0[1-9]-.*\.md$`,
		"to_dir":      "docs/arch",
		"dry_run":     true,
	})
	if isErr || dryRes["dry_run"] != true || dryRes["count"] != float64(2) {
		t.Fatalf("dry_run failed: %v", dryRes)
	}
	if _, err := os.Stat(filepath.Join(dir, "docs", "01-a.md")); err != nil {
		t.Fatalf("dry_run must not move files: %v", err)
	}

	// 4. Execute regex + to_dir
	mvRegexRes, isErr := h.callJSON("move_files", map[string]any{
		"from_dir":    "docs",
		"match_regex": `^docs/0[1-9]-.*\.md$`,
		"to_dir":      "docs/arch",
	})
	if isErr || mvRegexRes["count"] != float64(2) {
		t.Fatalf("regex to_dir move failed: %v", mvRegexRes)
	}
	for _, name := range []string{"01-a.md", "02-b.md"} {
		if _, err := os.Stat(filepath.Join(dir, "docs", "arch", name)); err != nil {
			t.Fatalf("expected %s in docs/arch: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "docs", "keep.md")); err != nil {
		t.Fatalf("unmatched keep.md should stay in docs/: %v", err)
	}

	// 5. Regex + replace capture group
	repRes, isErr := h.callJSON("move_files", map[string]any{
		"from_dir":    "docs/arch",
		"match_regex": `^docs/arch/0([1-9])-(.+)\.md$`,
		"replace":     `docs/arch/doc-$1-$2.md`,
	})
	if isErr || repRes["count"] != float64(2) {
		t.Fatalf("regex replace move failed: %v", repRes)
	}
	if _, err := os.Stat(filepath.Join(dir, "docs", "arch", "doc-1-a.md")); err != nil {
		t.Fatalf("expected renamed doc-1-a.md: %v", err)
	}

	// 6. Regex + replace skips no-op matches where dst == from
	noopRes, isErr := h.callJSON("move_files", map[string]any{
		"from_dir":    "docs/arch",
		"match_regex": `^docs/arch/doc-([1-9])-(.+)\.md$`,
		"replace":     `docs/arch/doc-1-$2.md`,
	})
	if isErr || noopRes["count"] != float64(1) {
		t.Fatalf("expected 1 moved (skipping no-op doc-1-a.md), got %v", noopRes)
	}
	if _, err := os.Stat(filepath.Join(dir, "docs", "arch", "doc-1-b.md")); err != nil {
		t.Fatalf("expected renamed doc-1-b.md: %v", err)
	}

	// 7. Invalid mutually exclusive parameters
	badRes, isErr := h.callJSON("move_files", map[string]any{
		"items":       []map[string]any{{"from": "docs/keep.md", "to": "keep2.md"}},
		"match_regex": `.*\.md$`,
		"to_dir":      "docs/arch",
	})
	if !isErr || badRes["error_code"] != "ERR_INVALID_PARAMS" {
		t.Fatalf("expected ERR_INVALID_PARAMS for mixed modes, got %v", badRes)
	}
}

func TestWriteImageValidationAndOverwrite(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Workspaces[0].ReadOnly = false
		_ = os.MkdirAll(filepath.Join(dir, "docs", "images"), 0o700)
	})

	// 生成一张 4x3 PNG 和一张 6x5 JPEG
	makePNG := func(w, h int, c color.RGBA) []byte {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				img.Set(x, y, c)
			}
		}
		var buf bytes.Buffer
		_ = png.Encode(&buf, img)
		return buf.Bytes()
	}
	makeJPEG := func(w, h int) []byte {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		var buf bytes.Buffer
		_ = jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80})
		return buf.Bytes()
	}

	pngBytes := makePNG(4, 3, color.RGBA{R: 255, G: 0, B: 0, A: 255})
	pngB64 := base64.StdEncoding.EncodeToString(pngBytes)

	// 1. 正常写入 PNG
	res, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/demo.png",
		"content_base64": pngB64,
	})
	if isErr {
		t.Fatalf("write_image failed: %v", res)
	}
	if res["mime_type"] != "image/png" || res["width"] != float64(4) || res["height"] != float64(3) {
		t.Fatalf("unexpected write_image result: %v", res)
	}
	written, err := os.ReadFile(filepath.Join(h.dir, "docs", "images", "demo.png"))
	if err != nil || !bytes.Equal(written, pngBytes) {
		t.Fatalf("written png mismatch: err=%v len=%d", err, len(written))
	}

	// 2. 默认禁止覆盖已有图片
	dupRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/demo.png",
		"content_base64": pngB64,
	})
	if !isErr || dupRes["error_code"] != "ERR_ALREADY_EXISTS" {
		t.Fatalf("expected ERR_ALREADY_EXISTS, got %v", dupRes)
	}

	// 3. overwrite=true 允许替换，无需 ETag
	pngBytes2 := makePNG(8, 6, color.RGBA{R: 0, G: 255, B: 0, A: 255})
	owRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/demo.png",
		"content_base64": base64.StdEncoding.EncodeToString(pngBytes2),
		"overwrite":      true,
	})
	if isErr || owRes["overwrote"] != true || owRes["width"] != float64(8) || owRes["height"] != float64(6) {
		t.Fatalf("overwrite write_image failed: %v", owRes)
	}

	// 4. 支持 data:image/jpeg;base64,... 前缀
	jpgBytes := makeJPEG(6, 5)
	jpgRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/photo.jpg",
		"content_base64": "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(jpgBytes),
	})
	if isErr || jpgRes["mime_type"] != "image/jpeg" || jpgRes["width"] != float64(6) {
		t.Fatalf("data URI jpeg write_image failed: %v", jpgRes)
	}

	// 5. 扩展名与真实图片签名不匹配时拒绝
	mismatchRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/fake.jpg",
		"content_base64": pngB64,
	})
	if !isErr || mismatchRes["error_code"] != "ERR_INVALID_PARAMS" {
		t.Fatalf("expected ERR_INVALID_PARAMS for ext mismatch, got %v", mismatchRes)
	}

	// 6. SVG 拒绝（引导走 write_file）
	svgRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/vec.png",
		"content_base64": base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)),
	})
	svgMsg, _ := svgRes["message"].(string)
	if !isErr || svgRes["error_code"] != "ERR_UNSUPPORTED_MEDIA" || !strings.Contains(svgMsg, "write_file") {
		t.Fatalf("expected ERR_UNSUPPORTED_MEDIA directing to write_file for SVG, got %v", svgRes)
	}

	// 7. 伪造二进制文件拒绝
	binRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/notimg.png",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("MZ\x90\x00not an image")),
	})
	if !isErr || binRes["error_code"] != "ERR_UNSUPPORTED_MEDIA" {
		t.Fatalf("expected ERR_UNSUPPORTED_MEDIA for non-image binary, got %v", binRes)
	}

	// 8. 仅有合法 PNG 头但正文截断损坏的图片拒绝
	corruptPNG := append([]byte(nil), pngBytes[:33]...) // 8-byte sig + 25-byte IHDR, no IDAT/IEND
	corruptRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/corrupt.png",
		"content_base64": base64.StdEncoding.EncodeToString(corruptPNG),
	})
	if !isErr || corruptRes["error_code"] != "ERR_UNSUPPORTED_MEDIA" {
		t.Fatalf("expected ERR_UNSUPPORTED_MEDIA for truncated PNG body, got %v", corruptRes)
	}

	// 9. overwrite=true 拒绝覆盖含受保护 DLP 内容的已有文本文件
	_ = os.WriteFile(filepath.Join(h.dir, "docs", "images", "protected.png"), []byte("token = \"ghp_1234567890abcdefghijklmnopqrstuvwx12\"\n"), 0o600)
	protRes, isErr := h.callJSON("write_image", map[string]any{
		"path":           "docs/images/protected.png",
		"content_base64": pngB64,
		"overwrite":      true,
	})
	if !isErr || protRes["error_code"] != "ERR_PROTECTED_CONTENT" {
		t.Fatalf("expected ERR_PROTECTED_CONTENT when overwriting protected file, got %v", protRes)
	}
}

func TestFindFilesAndSearchContentPathRegex(t *testing.T) {
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		_ = os.MkdirAll(filepath.Join(dir, "docs"), 0o700)
		_ = os.MkdirAll(filepath.Join(dir, "src"), 0o700)
		_ = os.WriteFile(filepath.Join(dir, "docs", "01-intro.md"), []byte("target_token in md\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "docs", "02-arch.md"), []byte("target_token in arch\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "docs", "notes.txt"), []byte("target_token in txt\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "src", "main.go"), []byte("package main // target_token\n"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "src", "main_test.go"), []byte("package main // target_token\n"), 0o600)
	})

	// 1. find_files with regex
	ffRes, isErr := h.callJSON("find_files", map[string]any{
		"regex": `^docs/0[1-9]-.*\.md$`,
	})
	if isErr {
		t.Fatalf("find_files regex failed: %v", ffRes)
	}
	files, _ := ffRes["files"].([]any)
	if len(files) != 2 || files[0] != "docs/01-intro.md" || files[1] != "docs/02-arch.md" {
		t.Fatalf("unexpected find_files regex result: %v", files)
	}

	// 2. find_files rejects glob + regex together
	bothRes, isErr := h.callJSON("find_files", map[string]any{
		"glob":  "*.md",
		"regex": `\.md$`,
	})
	if !isErr || bothRes["error_code"] != "ERR_INVALID_PARAMS" {
		t.Fatalf("expected ERR_INVALID_PARAMS for glob+regex, got %v", bothRes)
	}

	// 3. search_content with path_regex skips non-matching files before scanning
	scRes, isErr := h.callJSON("search_content", map[string]any{
		"query":      "target_token",
		"path_regex": `\.md$`,
	})
	if isErr {
		t.Fatalf("search_content path_regex failed: %v", scRes)
	}
	matches, _ := scRes["matches"].([]any)
	if len(matches) != 2 || scRes["files_scanned"] != float64(2) {
		t.Fatalf("expected 2 matches and 2 files_scanned, got matches=%d scanned=%v", len(matches), scRes["files_scanned"])
	}

	// 4. invalid path_regex returns ERR_INVALID_PARAMS
	badRe, isErr := h.callJSON("search_content", map[string]any{
		"query":      "target_token",
		"path_regex": `[unclosed`,
	})
	if !isErr || badRe["error_code"] != "ERR_INVALID_PARAMS" {
		t.Fatalf("expected ERR_INVALID_PARAMS for invalid path_regex, got %v", badRe)
	}
}

func TestHTTPAndSSEAuthOriginHostAndTokenRotation(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hi\n"), 0o600)

	mem := secretstore.NewMemoryStore()
	_ = mem.Set("auth/token", "initial-strong-token-value-12345")
	resolver := secretstore.NewResolver(mem)

	cfg := config.Default()
	cfg.Server.Transport = config.TransportHTTPDual
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/token"
	cfg.Server.HTTPSecurity.AllowedOrigins = []string{"https://trusted.example"}
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		Resolver: resolver,
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
	})
	if err != nil {
		t.Fatalf("runtime.New failed: %v", err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	boundAddr := "127.0.0.1:18080"
	handler := transport.NewHTTPHandler(rt, mcpSrv, boundAddr)
	inMemHTTP := &http.Client{
		Transport: handlerRoundTripper{handler: handler},
	}
	baseURL := "http://" + boundAddr

	preflight := httptest.NewRequest(http.MethodOptions, baseURL+"/mcp", nil)
	preflight.Header.Set("Origin", "https://trusted.example")
	preflight.Header.Set("Access-Control-Request-Headers", "Mcp-Method, Mcp-Name")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, preflight)
	allowed := w.Header().Get("Access-Control-Allow-Headers")
	if w.Code != http.StatusNoContent || !strings.Contains(allowed, "Mcp-Method") || !strings.Contains(allowed, "Mcp-Name") {
		t.Fatalf("MCP preflight failed: status=%d allowed=%s", w.Code, allowed)
	}

	// 1. Missing token -> 401 on both /mcp and /sse
	for _, ep := range []string{"/mcp", "/sse"} {
		resp, err := inMemHTTP.Get(baseURL + ep)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s without token expected 401, got %d", ep, resp.StatusCode)
		}
	}

	// 2. Query parameter token must NOT be accepted -> 401
	resp, err := inMemHTTP.Get(baseURL + "/mcp?token=initial-strong-token-value-12345")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query token must be rejected with 401, got %d", resp.StatusCode)
	}

	// 3. Disallowed Origin -> 403
	reqBadOrigin, _ := http.NewRequest("POST", baseURL+"/mcp", strings.NewReader("{}"))
	reqBadOrigin.Header.Set("Origin", "https://evil.example")
	reqBadOrigin.Header.Set("Authorization", "Bearer "+"initial-strong-token-value-12345")
	resp, err = inMemHTTP.Do(reqBadOrigin)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed Origin expected 403, got %d", resp.StatusCode)
	}

	// 4. Disallowed Host (including loopback wrong port) -> 403
	reqBadHost, _ := http.NewRequest("POST", baseURL+"/mcp", strings.NewReader("{}"))
	reqBadHost.Host = "evil.rebind.local:18080"
	reqBadHost.Header.Set("Authorization", "Bearer "+"initial-strong-token-value-12345")
	resp, err = inMemHTTP.Do(reqBadHost)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed Host expected 403, got %d", resp.StatusCode)
	}
	reqWrongPort, _ := http.NewRequest("POST", baseURL+"/mcp", strings.NewReader("{}"))
	reqWrongPort.Host = "localhost:9999"
	reqWrongPort.Header.Set("Authorization", "Bearer "+"initial-strong-token-value-12345")
	resp, err = inMemHTTP.Do(reqWrongPort)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong-port loopback Host expected 403, got %d", resp.StatusCode)
	}

	// 5. Real Streamable HTTP MCP client succeeds with Bearer token, and fails after token rotation
	authClient := &http.Client{
		Transport: &bearerRoundTripper{
			base:  handlerRoundTripper{handler: handler},
			token: "initial-strong-token-value-12345",
		},
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "http-test", Version: "0.1"}, nil)
	sess, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             baseURL + "/mcp",
		HTTPClient:           authClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport connect failed: %v", err)
	}
	defer sess.Close()

	res, err := sess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_workspaces"})
	if err != nil || res.IsError {
		t.Fatalf("authorized CallTool failed: res=%+v err=%v", res, err)
	}
	stale, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`))
	stale.Header.Set("Mcp-Session-Id", "stale-test-session-id")
	stale.Header.Set("Content-Type", "application/json")
	stale.Header.Set("Accept", "application/json, text/event-stream")
	stale.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	staleResp, err := authClient.Do(stale)
	if err != nil {
		t.Fatal(err)
	}
	staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusNotFound || !strings.Contains(auditBuf.String(), "session_not_found") || strings.Contains(auditBuf.String(), "stale-test-session-id") {
		t.Fatal("stale session was not safely diagnosed")
	}

	// 6. Legacy SSE handshake + message also enforces auth and succeeds with valid Bearer token
	reqSSEBad, _ := http.NewRequest("GET", baseURL+"/sse", nil)
	reqSSEBad.Header.Set("Authorization", "Bearer wrong-token")
	respSSEBad, err := inMemHTTP.Do(reqSSEBad)
	if err != nil {
		t.Fatal(err)
	}
	respSSEBad.Body.Close()
	if respSSEBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SSE wrong token expected 401, got %d", respSSEBad.StatusCode)
	}

	// Rotate token -> subsequent call with old token MUST fail
	if err := rt.RotateBearerToken("rotated-new-token-value-67890"); err != nil {
		t.Fatal(err)
	}
	ctxShort, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := sess.CallTool(ctxShort, &mcp.CallToolParams{Name: "list_workspaces"}); err == nil {
		t.Fatalf("expected old token session to fail after rotation")
	}

	// Audit log must NEVER contain either token value
	if strings.Contains(auditBuf.String(), "initial-strong-token") || strings.Contains(auditBuf.String(), "rotated-new-token") {
		t.Fatalf("audit leaked bearer token!")
	}
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (h handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	if req.RemoteAddr == "" {
		req.RemoteAddr = "127.0.0.1:54321"
	}
	h.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

type bearerRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (b *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(clone)
}

func TestReadImageAuthorizationSanitizationAndErrors(t *testing.T) {
	// 1. Explicitly disabled: read_image not listed and direct call denied + audited
	hDisabled := newTestHarness(t, func(cfg *config.Config, dir string) {
		cfg.Workspaces[0].ImageReadEnabled = new(false)
		writeSamplePNG(t, filepath.Join(dir, "pic.png"), 64, 64)
	})
	if hDisabled.listToolNames()["read_image"] {
		t.Fatalf("read_image must be hidden when no workspace enables image_read_enabled")
	}
	resHidden, err := hDisabled.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_image",
		Arguments: map[string]any{"path": "pic.png"},
	})
	if err != nil || !resHidden.IsError {
		t.Fatalf("expected hidden read_image call to return structured error, got res=%+v err=%v", resHidden, err)
	}
	if !strings.Contains(hDisabled.auditBuf.String(), `"tool":"read_image"`) || !strings.Contains(hDisabled.auditBuf.String(), `"outcome":"denied"`) {
		t.Fatalf("hidden tool direct call must be audited as denied: %s", hDisabled.auditBuf.String())
	}

	// 2. Enabled by default: verify PNG, GIF (first frame), JPEG (strips EXIF), SVG rejection, bad signature
	h := newTestHarness(t, func(cfg *config.Config, dir string) {
		writeSamplePNG(t, filepath.Join(dir, "big.png"), 2000, 1000)
		writeSampleGIF(t, filepath.Join(dir, "anim.gif"), 32, 32)
		writeSampleJPEGWithEXIFMarker(t, filepath.Join(dir, "gps.jpg"), 40, 40)
		_ = os.WriteFile(filepath.Join(dir, "vec.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "fake.png"), []byte("not really a png"), 0o600)
	})

	// PNG downscaled proportionally to <= 800px
	res, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_image",
		Arguments: map[string]any{"path": "big.png", "max_dimension": 800},
	})
	if err != nil || res.IsError || len(res.Content) != 2 {
		t.Fatalf("read_image big.png failed: res=%+v err=%v", res, err)
	}
	meta := map[string]any{}
	_ = json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &meta)
	if int(meta["width"].(float64)) != 800 || int(meta["height"].(float64)) != 400 {
		t.Fatalf("expected 800x400 proportional resize, got %v", meta)
	}

	// JPEG re-encoded strips EXIF GPS marker bytes
	resJPG, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_image",
		Arguments: map[string]any{"path": "gps.jpg"},
	})
	if err != nil || resJPG.IsError {
		t.Fatalf("read_image gps.jpg failed: %v", err)
	}
	imgContent := resJPG.Content[1].(*mcp.ImageContent)
	if bytes.Contains(imgContent.Data, []byte("FAKE_GPS_EXIF_PAYLOAD")) {
		t.Fatalf("re-encoded JPEG retained EXIF metadata")
	}

	// GIF succeeds
	resGIF, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_image",
		Arguments: map[string]any{"path": "anim.gif"},
	})
	if err != nil || resGIF.IsError {
		t.Fatalf("read_image anim.gif failed: %v", err)
	}

	// SVG rejected -> instructs read_file
	svgErr, isErr := h.callJSON("read_image", map[string]any{"path": "vec.svg"})
	if !isErr || !strings.Contains(svgErr["message"].(string), "read_file") {
		t.Fatalf("expected SVG rejection pointing to read_file, got %v", svgErr)
	}

	// Fake PNG signature rejected
	fakeErr, isErr := h.callJSON("read_image", map[string]any{"path": "fake.png"})
	if !isErr || fakeErr["error_code"] != "ERR_UNSUPPORTED_MEDIA" {
		t.Fatalf("expected ERR_UNSUPPORTED_MEDIA for fake png, got %v", fakeErr)
	}

	// Audit records media_unscanned: true
	if !strings.Contains(h.auditBuf.String(), `"media_unscanned":true`) {
		t.Fatalf("expected media_unscanned:true in audit output:\n%s", h.auditBuf.String())
	}
}

func writeSamplePNG(t *testing.T, p string, w, h int) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x % 255), G: uint8(y % 255), B: 120, A: 255})
		}
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
	}
}

func writeSampleGIF(t *testing.T, p string, w, h int) {
	t.Helper()
	pal := color.Palette{color.Black, color.White}
	f1 := image.NewPaletted(image.Rect(0, 0, w, h), pal)
	f2 := image.NewPaletted(image.Rect(0, 0, w, h), pal)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := gif.EncodeAll(f, &gif.GIF{
		Image: []*image.Paletted{f1, f2},
		Delay: []int{10, 10},
	}); err != nil {
		t.Fatal(err)
	}
}

func writeSampleJPEGWithEXIFMarker(t *testing.T, p string, w, h int) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	var raw bytes.Buffer
	if err := jpeg.Encode(&raw, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatal(err)
	}
	b := raw.Bytes()
	// Inject a synthetic APP1 (EXIF) segment immediately after SOI (0xFF 0xD8)
	payload := []byte("Exif\x00\x00FAKE_GPS_EXIF_PAYLOAD")
	segLen := len(payload) + 2
	var out bytes.Buffer
	out.Write(b[:2])
	out.Write([]byte{0xFF, 0xE1, byte(segLen >> 8), byte(segLen & 0xFF)})
	out.Write(payload)
	out.Write(b[2:])
	if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAllowedHostsExtendsLoopbackAndSyncTLSLoadAndEditFileDisabledWorkspace(t *testing.T) {
	wsEnabled := t.TempDir()
	wsDisabled := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsEnabled, "hello.txt"), []byte("hello world\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. AllowedHosts extends (does not replace) default loopback hosts
	var auditBuf bytes.Buffer
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18080"
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Server.HTTPSecurity.AllowedHosts = []string{"mcp.internal.local"}
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsEnabled}}
	hostRT, err := runtime.New(cfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer hostRT.Shutdown()
	hostSrv := transport.NewMCPServer(hostRT, config.TransportStreamableHTTP)
	defer hostSrv.Close()
	handler := transport.NewHTTPHandler(hostRT, hostSrv, "127.0.0.1:18080")

	for _, allowedHost := range []string{"mcp.internal.local", "127.0.0.1:18080", "localhost:18080"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "http://"+allowedHost+"/mcp", strings.NewReader("{}"))
		req.Host = allowedHost
		req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusForbidden {
			t.Fatalf("expected host %q to be allowed, got 403 (%s)", allowedHost, rec.Body.String())
		}
	}
	recEvil := httptest.NewRecorder()
	reqEvil := httptest.NewRequest(http.MethodPost, "http://evil.example/mcp", strings.NewReader("{}"))
	reqEvil.Host = "evil.example"
	reqEvil.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	handler.ServeHTTP(recEvil, reqEvil)
	if recEvil.Code != http.StatusForbidden {
		t.Fatalf("expected evil.example host to return 403, got %d", recEvil.Code)
	}

	// 2. StartHTTPServer synchronously fails on invalid TLS certificate/key files
	tlsCfg := config.Default()
	tlsCfg.Server.Transport = config.TransportStreamableHTTP
	tlsCfg.Server.Listen = "127.0.0.1:0"
	tlsCfg.Server.Auth.AllowLocalNoAuth = true
	tlsCfg.Server.HTTPSecurity.TLSCertFile = filepath.Join(t.TempDir(), "missing.crt")
	tlsCfg.Server.HTTPSecurity.TLSKeyFile = filepath.Join(t.TempDir(), "missing.key")
	tlsCfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: wsEnabled}}
	tlsRT, err := runtime.New(tlsCfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsRT.Shutdown()
	tlsSrv := transport.NewMCPServer(tlsRT, config.TransportStreamableHTTP)
	defer tlsSrv.Close()
	if _, err := transport.StartHTTPServer(tlsRT, tlsSrv); err == nil {
		t.Fatal("expected StartHTTPServer to fail synchronously when TLS cert/key files are missing")
	}

	// 3. edit_file allows omitting workspace when 1 enabled + 1 disabled workspace are configured
	disabled := false
	edCfg := config.Default()
	edCfg.Server.Transport = config.TransportStdio
	edCfg.Workspaces = []config.WorkspaceConfig{
		{ID: "app", Path: wsEnabled},
		{ID: "off", Path: wsDisabled, Enabled: &disabled},
	}
	edRT, err := runtime.New(edCfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer edRT.Shutdown()
	edSrv := transport.NewMCPServer(edRT, config.TransportStdio)
	defer edSrv.Close()

	cTr, sTr := mcp.NewInMemoryTransports()
	if _, err := edSrv.Server().Connect(context.Background(), sTr, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0.1"}, nil)
	sess, err := client.Connect(context.Background(), cTr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	readRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "hello.txt"},
	})
	if err != nil || readRes.IsError {
		t.Fatalf("read_file without workspace failed: res=%+v err=%v", readRes, err)
	}
	var readOut map[string]any
	_ = json.Unmarshal([]byte(readRes.Content[0].(*mcp.TextContent).Text), &readOut)
	etag, _ := readOut["file_etag"].(string)

	editRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "edit_file",
		Arguments: map[string]any{
			"path":          "hello.txt",
			"expected_etag": etag,
			"old_string":    "hello",
			"new_string":    "hi",
		},
	})
	if err != nil || editRes.IsError {
		t.Fatalf("edit_file without workspace should succeed with 1 enabled + 1 disabled workspace: res=%+v err=%v", editRes, err)
	}
}

func TestStreamableHTTPJSONResponse(t *testing.T) {
	ws := t.TempDir()
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}`

	cases := []struct {
		name         string
		stateless    bool
		jsonResponse bool
		wantCT       string
	}{
		{name: "stateful_sse_default", stateless: false, jsonResponse: false, wantCT: "text/event-stream"},
		{name: "stateful_json", stateless: false, jsonResponse: true, wantCT: "application/json"},
		{name: "stateless_json", stateless: true, jsonResponse: true, wantCT: "application/json"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Server.Transport = config.TransportStreamableHTTP
			cfg.Server.Listen = "127.0.0.1:18080"
			cfg.Server.StatelessHTTP = tc.stateless
			cfg.Server.JSONResponse = tc.jsonResponse
			cfg.Server.Auth.AllowLocalNoAuth = true
			cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: ws}}

			var auditBuf bytes.Buffer
			rt, err := runtime.New(cfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Shutdown()
			srv := transport.NewMCPServer(rt, config.TransportStreamableHTTP)
			defer srv.Close()

			h := transport.NewHTTPHandler(rt, srv, "127.0.0.1:18080")
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/mcp", strings.NewReader(initBody))
			req.Host = "127.0.0.1:18080"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Mcp-Protocol-Version", "2025-11-25")

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			gotCT := rec.Header().Get("Content-Type")
			if !strings.Contains(gotCT, tc.wantCT) {
				t.Fatalf("Content-Type=%q, want substring %q (body=%s)", gotCT, tc.wantCT, rec.Body.String())
			}
		})
	}
}
