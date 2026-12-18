package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
)

// 稳定工具错误码（对齐 docs/03 与 docs/04）。
const (
	CodePermissionDenied   = "ERR_PERMISSION_DENIED"
	CodeInvalidParams      = "ERR_INVALID_PARAMS"
	CodeNotFound           = "ERR_NOT_FOUND"
	CodeAlreadyExists      = "ERR_ALREADY_EXISTS"
	CodeReadOnly           = "ERR_READ_ONLY"
	CodeFileTooLarge       = "ERR_FILE_TOO_LARGE"
	CodeBinaryFile         = "ERR_BINARY_FILE"
	CodeLineTooLong        = "ERR_LINE_TOO_LONG"
	CodeFeatureDisabled    = "ERR_FEATURE_DISABLED"
	CodeCommitUncertain    = "ERR_COMMIT_UNCERTAIN"
	CodeUnsupportedMedia   = "ERR_UNSUPPORTED_MEDIA"
	CodeMediaLimitExceeded = "ERR_MEDIA_LIMIT_EXCEEDED"
)

// ToolError 表示面向 Agent 的安全可区分错误，不含宿主绝对路径或敏感原文。
type ToolError struct {
	Code    string
	Message string
}

func (e *ToolError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// ErrorCode 提取任意错误对应的稳定机器错误码。
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var te *ToolError
	if errors.As(err, &te) {
		return te.Code
	}
	var ee *editing.Error
	if errors.As(err, &ee) {
		return ee.Code
	}
	switch {
	case errors.Is(err, sandbox.ErrPermissionDenied):
		return CodePermissionDenied
	case errors.Is(err, sandbox.ErrInvalidPath):
		return CodeInvalidParams
	case errors.Is(err, sandbox.ErrNotFound):
		return CodeNotFound
	case errors.Is(err, sandbox.ErrAlreadyExists):
		return CodeAlreadyExists
	case errors.Is(err, sandbox.ErrFileTooLarge):
		return CodeFileTooLarge
	case errors.Is(err, sandbox.ErrCommitUncertain):
		return CodeCommitUncertain
	default:
		return "ERR_INTERNAL"
	}
}

// ReadOnlyChecker 供 workspace 在写入准备期与提交前实时检查全局/临时只读状态，并追踪正在提交中的写入。
type ReadOnlyChecker interface {
	IsGlobalOrTempReadOnly() bool
	BeginCommit(workspaceID string) (done func(), err error)
}

// Service 编排沙箱、DLP、编辑、搜索并发预算与图片单图解码预算。
// 所有内置工作区工具均经由本服务执行，禁止直接操作宿主路径。
type Service struct {
	workspaces     map[string]*sandbox.WorkspaceRoot
	workspaceOrder []string
	dlp            *dlp.Engine
	edit           *editing.Engine
	cfg            config.Config
	roChecker      ReadOnlyChecker

	// 实例级共享预算：最多 4 文件并行扫描，每次最多解码 1 张图片
	searchSem chan struct{}
	imageMu   sync.Mutex

	// 可选诊断计数（供 docs/06 性能验证观测单请求扫描/提交次数）
	scanCalls   atomic.Int64
	commitCalls atomic.Int64
}

// NewService 按配置打开所有工作区根并组装核心服务。任一步失败立即释放已打开的句柄。
func NewService(cfg config.Config, dlpEng *dlp.Engine, editEng *editing.Engine, roChecker ReadOnlyChecker) (*Service, error) {
	wsMap := make(map[string]*sandbox.WorkspaceRoot, len(cfg.Workspaces))
	order := make([]string, 0, len(cfg.Workspaces))

	cleanup := func() {
		for _, w := range wsMap {
			_ = w.Close()
		}
	}

	for _, wc := range cfg.EnabledWorkspaces() {
		root, err := sandbox.OpenWorkspace(wc, cfg.Security.Blacklist.ExtraPatterns)
		if err != nil {
			cleanup()
			return nil, err
		}
		wsMap[wc.ID] = root
		order = append(order, wc.ID)
	}

	return &Service{
		workspaces:     wsMap,
		workspaceOrder: order,
		dlp:            dlpEng,
		edit:           editEng,
		cfg:            cfg,
		roChecker:      roChecker,
		searchSem:      make(chan struct{}, config.DefaultSearchMaxFilesParallel),
	}, nil
}

// Close 释放所有工作区 os.Root 句柄。
func (s *Service) Close() error {
	var firstErr error
	for _, id := range s.workspaceOrder {
		if err := s.workspaces[id].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MetricsSnapshot 返回累计扫描与文件提交次数（供性能测试观测预算行为）。
func (s *Service) MetricsSnapshot() (scans, commits int64) {
	return s.scanCalls.Load(), s.commitCalls.Load()
}

// DLPEngine 返回底层只读脱敏引擎。
func (s *Service) DLPEngine() *dlp.Engine {
	return s.dlp
}

// WorkspaceRoots 返回已打开的工作区根句柄映射与顺序副本（供内部受控子系统如 skills 复用沙箱，避免重复打开 os.Root）。
func (s *Service) WorkspaceRoots() (map[string]*sandbox.WorkspaceRoot, []string) {
	roots := make(map[string]*sandbox.WorkspaceRoot, len(s.workspaces))
	for k, v := range s.workspaces {
		roots[k] = v
	}
	return roots, append([]string(nil), s.workspaceOrder...)
}

// HashlineEnabled 返回是否开启 Hashline 模式。
func (s *Service) HashlineEnabled() bool {
	return s.cfg.Editing.HashlineEnabled
}

// HasAnyWritableWorkspace 返回当前是否至少存在一个允许写入的工作区（结合全局/临时只读状态）。
func (s *Service) HasAnyWritableWorkspace() bool {
	if s.roChecker != nil && s.roChecker.IsGlobalOrTempReadOnly() {
		return false
	}
	if s.cfg.Server.ReadOnly {
		return false
	}
	for _, id := range s.workspaceOrder {
		if !s.workspaces[id].ReadOnly {
			return true
		}
	}
	return false
}

// HasAnyDeletableWorkspace 返回当前是否至少存在一个允许删除的工作区。
func (s *Service) HasAnyDeletableWorkspace() bool {
	if !s.HasAnyWritableWorkspace() {
		return false
	}
	for _, id := range s.workspaceOrder {
		ws := s.workspaces[id]
		if !ws.ReadOnly && ws.AllowDelete {
			return true
		}
	}
	return false
}

// HasAnyImageWorkspace 返回当前是否至少存在一个允许图片读取的工作区。
func (s *Service) HasAnyImageWorkspace() bool {
	for _, id := range s.workspaceOrder {
		if s.workspaces[id].ImageReadEnabled {
			return true
		}
	}
	return false
}

// IsWorkspaceReadOnly 返回指定单一工作区当前的有效只读状态。
// 当全局/临时只读开启，或工作区 ID 为空/已停用/不存在时，严格 fail-closed 返回 true。
func (s *Service) IsWorkspaceReadOnly(wsID string) bool {
	if s.cfg.Server.ReadOnly || (s.roChecker != nil && s.roChecker.IsGlobalOrTempReadOnly()) {
		return true
	}
	ws, ok := s.workspaces[strings.TrimSpace(wsID)]
	if !ok {
		return true
	}
	return ws.ReadOnly
}

// IsWorkspacesReadOnly 返回一组工作区作用域（["*"] 或工作区 ID 列表）的有效只读状态。
// 当全局/临时只读开启，或作用域为空、全部已停用/不存在或全部只读时，严格 fail-closed 返回 true。
func (s *Service) IsWorkspacesReadOnly(wsIDs []string) bool {
	if s.cfg.Server.ReadOnly || (s.roChecker != nil && s.roChecker.IsGlobalOrTempReadOnly()) {
		return true
	}
	if len(wsIDs) == 0 {
		return true
	}
	for _, raw := range wsIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if id == config.UpstreamWorkspaceAll {
			return !s.HasAnyWritableWorkspace()
		}
		if ws, ok := s.workspaces[id]; ok && !ws.ReadOnly {
			return false
		}
	}
	return true
}

// HasAnyEnabledWorkspace 返回指定作用域（["*"] 或工作区 ID 列表）内是否至少包含一个当前已启用的工作区。
func (s *Service) HasAnyEnabledWorkspace(wsIDs []string) bool {
	if len(wsIDs) == 0 {
		return false
	}
	for _, raw := range wsIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if id == config.UpstreamWorkspaceAll {
			return len(s.workspaceOrder) > 0
		}
		if _, ok := s.workspaces[id]; ok {
			return true
		}
	}
	return false
}

// HasAnyExecWorkspace 返回当前是否至少存在一个可写且开启了受控命令执行的工作区。
func (s *Service) HasAnyExecWorkspace() bool {
	if !s.cfg.Exec.Enabled || !s.HasAnyWritableWorkspace() {
		return false
	}
	for _, wc := range s.cfg.Workspaces {
		if !wc.ExecEnabled {
			continue
		}
		if ws, ok := s.workspaces[wc.ID]; ok && !ws.ReadOnly {
			return true
		}
	}
	return false
}

// SelectWorkspace 按工作区 ID 解析工作区根（单工作区省略时自动选择唯一根）。
func (s *Service) SelectWorkspace(wsID string) (*sandbox.WorkspaceRoot, error) {
	return s.selectWorkspace(wsID)
}

func (s *Service) selectWorkspace(wsID string) (*sandbox.WorkspaceRoot, error) {
	wsID = strings.TrimSpace(wsID)
	if wsID == "" {
		if len(s.workspaceOrder) == 1 {
			return s.workspaces[s.workspaceOrder[0]], nil
		}
		return nil, &ToolError{Code: CodeInvalidParams, Message: "workspace is required when multiple workspaces are configured"}
	}
	ws, ok := s.workspaces[wsID]
	if !ok {
		return nil, &ToolError{Code: CodePermissionDenied, Message: "unknown workspace"}
	}
	return ws, nil
}

func (s *Service) checkWritable(ws *sandbox.WorkspaceRoot) error {
	if s.cfg.Server.ReadOnly || (s.roChecker != nil && s.roChecker.IsGlobalOrTempReadOnly()) || ws.ReadOnly {
		return &ToolError{Code: CodeReadOnly, Message: "write operations are disabled in read-only mode"}
	}
	return nil
}

// safeNameFilter 过滤含需脱敏片段的路径名（docs/02: 文件路径包含需脱敏片段时隐藏该条目）。
func (s *Service) safeNameFilter(relSlash string) bool {
	return !s.dlp.HasSensitiveFragment(relSlash)
}

func (s *Service) scanFileOnce(raw []byte) *dlp.ScanResult {
	s.scanCalls.Add(1)
	return s.dlp.ScanBytes(raw)
}

// WorkspaceInfo 描述对外展示的工作区摘要（绝不含宿主绝对路径）。
type WorkspaceInfo struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ReadOnly         bool   `json:"read_only"`
	ImageReadEnabled bool   `json:"image_read_enabled"`
	AllowDelete      bool   `json:"allow_delete"`
}

// ListWorkspaces 返回所有已配置工作区及当前有效权限。
func (s *Service) ListWorkspaces() []WorkspaceInfo {
	globalRO := s.cfg.Server.ReadOnly || (s.roChecker != nil && s.roChecker.IsGlobalOrTempReadOnly())
	out := make([]WorkspaceInfo, 0, len(s.workspaceOrder))
	for _, id := range s.workspaceOrder {
		ws := s.workspaces[id]
		out = append(out, WorkspaceInfo{
			ID:               ws.ID,
			Name:             ws.Name,
			ReadOnly:         globalRO || ws.ReadOnly,
			ImageReadEnabled: ws.ImageReadEnabled,
			AllowDelete:      !(globalRO || ws.ReadOnly) && ws.AllowDelete,
		})
	}
	return out
}

// ListDirResult 返回单层目录列表结果。
type ListDirResult struct {
	Workspace string             `json:"workspace"`
	Path      string             `json:"path"`
	Entries   []sandbox.DirEntry `json:"entries"`
	Truncated bool               `json:"truncated"`
}

// ListDir 列出指定目录的单层允许条目。
func (s *Service) ListDir(wsID, rawPath string, limit int) (*ListDirResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(rawPath) == "" {
		rawPath = "."
	}
	if limit <= 0 {
		limit = 200
	}
	limit = min(limit, 1000)
	rp, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if rp.RelSlash != "." && !s.safeNameFilter(rp.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}
	entries, truncated, err := ws.ListDir(rp.RelSlash, limit, s.safeNameFilter)
	if err != nil {
		return nil, rp.RelSlash, mapSandboxErr(err)
	}
	return &ListDirResult{
		Workspace: ws.ID,
		Path:      rp.RelSlash,
		Entries:   entries,
		Truncated: truncated,
	}, rp.RelSlash, nil
}

// FindFilesResult 返回递归查找结果。
type FindFilesResult struct {
	Workspace string   `json:"workspace"`
	Path      string   `json:"path"`
	Files     []string `json:"files"`
	Truncated bool     `json:"truncated"`
}

// FindFiles 递归查找匹配 glob 或 regex 的文件，命中黑名单自动剪枝，隐藏含敏路径。
func (s *Service) FindFiles(ctx context.Context, wsID, rawPath, glob, pathRegex string, limit int) (*FindFilesResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(rawPath) == "" {
		rawPath = "."
	}
	if limit <= 0 {
		limit = 200
	}
	limit = min(limit, 1000)
	rp, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if rp.RelSlash != "." && !s.safeNameFilter(rp.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}
	glob = strings.TrimSpace(glob)
	pathRegex = strings.TrimSpace(pathRegex)
	if glob != "" && pathRegex != "" {
		return nil, rp.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "cannot specify both glob and regex"}
	}
	if glob != "" {
		// 验证 glob 语法合法性
		if _, err := path.Match(glob, "test"); err != nil {
			return nil, rp.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "invalid glob pattern"}
		}
	}
	pathRE, err := compilePathRegex(pathRegex, "regex")
	if err != nil {
		return nil, rp.RelSlash, err
	}

	files := make([]string, 0)
	truncated := false
	err = ws.WalkFiles(rp.RelSlash, s.safeNameFilter, func(relSlash string, _ fs.FileInfo) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if glob != "" && !matchGlob(glob, relSlash) {
			return nil
		}
		if pathRE != nil && !pathRE.MatchString(relSlash) {
			return nil
		}
		if len(files) >= limit {
			truncated = true
			return sandbox.ErrStopWalk
		}
		files = append(files, relSlash)
		return nil
	})
	if err != nil && !errors.Is(err, sandbox.ErrStopWalk) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, rp.RelSlash, err
		}
		return nil, rp.RelSlash, mapSandboxErr(err)
	}
	return &FindFilesResult{
		Workspace: ws.ID,
		Path:      rp.RelSlash,
		Files:     files,
		Truncated: truncated,
	}, rp.RelSlash, nil
}

func matchGlob(glob, relSlash string) bool {
	if strings.Contains(glob, "/") {
		if ok, _ := path.Match(glob, relSlash); ok {
			return true
		}
		if strings.Contains(glob, "**") {
			return matchDoubleStarGlob(glob, relSlash)
		}
		return false
	}
	ok, _ := path.Match(glob, path.Base(relSlash))
	return ok
}

func matchDoubleStarGlob(glob, relSlash string) bool {
	pSegs := strings.Split(strings.Trim(strings.ReplaceAll(glob, "\\", "/"), "/"), "/")
	sSegs := strings.Split(strings.Trim(relSlash, "/"), "/")
	return matchSegRec(pSegs, sSegs)
}

func matchSegRec(pat, segs []string) bool {
	if len(pat) == 0 {
		return len(segs) == 0
	}
	if pat[0] == "**" {
		for len(pat) > 1 && pat[1] == "**" {
			pat = pat[1:]
		}
		if len(pat) == 1 {
			return true
		}
		for i := 0; i <= len(segs); i++ {
			if matchSegRec(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	if err != nil || !ok {
		return false
	}
	return matchSegRec(pat[1:], segs[1:])
}

// FileStat 仅查询元数据，不读取正文计算版本。
func (s *Service) FileStat(wsID, rawPath string) (*sandbox.StatInfo, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	rp, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if rp.RelSlash != "." && !s.safeNameFilter(rp.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}
	info, err := ws.Stat(rp.RelSlash, true)
	if err != nil {
		return nil, rp.RelSlash, mapSandboxErr(err)
	}
	return &info, rp.RelSlash, nil
}

// ReadFileResult 对应 docs/03 与 docs/04 的 read_file 返回结构。
type ReadFileResult struct {
	Workspace     string      `json:"workspace"`
	Path          string      `json:"path"`
	FileETag      string      `json:"file_etag"`
	Content       string      `json:"content"`
	TotalLines    int         `json:"total_lines"`
	StartLine     int         `json:"start_line"`
	EndLine       int         `json:"end_line"`
	Truncated     bool        `json:"truncated"`
	NextStartLine int         `json:"next_start_line,omitempty"`
	EOL           string      `json:"eol"`
	RedactedLines []int       `json:"redacted_lines"`
	Hashline      bool        `json:"hashline"`
	DLPMode       string      `json:"dlp_mode"`
	DLPSummary    dlp.Summary `json:"-"`
}

// ReadFile 整份读取并单次脱敏后再执行分页切片，返回统一格式行、完整文件版本和本页脱敏行号。
func (s *Service) ReadFile(wsID, rawPath, principal string, startLine, limit int) (*ReadFileResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if startLine <= 0 {
		startLine = 1
	}
	if limit <= 0 {
		limit = config.DefaultReadLines
	}
	if limit > config.DefaultMaxReadLines {
		limit = config.DefaultMaxReadLines
	}

	rpCheck, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if !s.safeNameFilter(rpCheck.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}
	rp, raw, err := ws.ReadFileBytes(rpCheck.RelSlash, s.cfg.Security.MaxFileBytes)
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if dlp.IsBinaryOrInvalidUTF8(raw) {
		return nil, rp.RelSlash, &ToolError{Code: CodeBinaryFile, Message: "file is binary or invalid UTF-8"}
	}

	// 单请求整份完整脱敏一次，后续分页和锚点都由此视图衍生
	scan := s.scanFileOnce(raw)
	etag := s.edit.FileETag(ws.ID, rp.RelSlash, raw)
	_, _, _, eolLabel := editing.SplitLines(raw)

	canonLines := editing.SplitRedactedLines(scan.Redacted)
	readView := s.dlp.RenderReadView(scan, principal, etag)
	visLines := editing.SplitRedactedLines(readView)
	if len(visLines) != len(canonLines) {
		return nil, rp.RelSlash, &ToolError{Code: "ERR_DLP_MAPPING", Message: "unable to build consistent redacted view"}
	}

	totalLines := len(visLines)
	if totalLines == 0 {
		return &ReadFileResult{
			Workspace:     ws.ID,
			Path:          rp.RelSlash,
			FileETag:      etag,
			Content:       "",
			TotalLines:    0,
			StartLine:     0,
			EndLine:       0,
			Truncated:     false,
			EOL:           eolLabel,
			RedactedLines: []int{},
			Hashline:      s.cfg.Editing.HashlineEnabled,
			DLPMode:       s.dlp.Mode(),
			DLPSummary:    scan.Summary,
		}, rp.RelSlash, nil
	}

	if startLine > totalLines {
		return &ReadFileResult{
			Workspace:     ws.ID,
			Path:          rp.RelSlash,
			FileETag:      etag,
			Content:       "",
			TotalLines:    totalLines,
			StartLine:     startLine,
			EndLine:       totalLines,
			Truncated:     false,
			EOL:           eolLabel,
			RedactedLines: []int{},
			Hashline:      s.cfg.Editing.HashlineEnabled,
			DLPMode:       s.dlp.Mode(),
			DLPSummary:    scan.Summary,
		}, rp.RelSlash, nil
	}

	maxEnd := min(totalLines, startLine+limit-1)
	var out strings.Builder
	redactedInPage := make([]int, 0)
	actualEnd := startLine - 1
	truncated := false

	for ln := startLine; ln <= maxEnd; ln++ {
		var formatted string
		if s.cfg.Editing.HashlineEnabled {
			anchor := editing.FormatAnchor(etag, ln, canonLines[ln-1])
			formatted = anchor + "|" + visLines[ln-1]
		} else {
			formatted = fmt.Sprintf("%d|%s", ln, visLines[ln-1])
		}

		addBytes := len(formatted)
		if actualEnd >= startLine {
			addBytes++ // '\n'
		}
		if out.Len()+addBytes > config.DefaultMaxReadBytes {
			if actualEnd < startLine {
				// docs/05: 单行过长则明确报错
				return nil, rp.RelSlash, &ToolError{Code: CodeLineTooLong, Message: fmt.Sprintf("line %d exceeds maximum page size of %d bytes", ln, config.DefaultMaxReadBytes)}
			}
			truncated = true
			break
		}
		if actualEnd >= startLine {
			out.WriteByte('\n')
		}
		out.WriteString(formatted)
		actualEnd = ln
		if scan.RedactedLine[ln] {
			redactedInPage = append(redactedInPage, ln)
		}
	}

	if actualEnd < totalLines {
		truncated = true
	}
	nextStart := 0
	if truncated {
		nextStart = actualEnd + 1
	}

	return &ReadFileResult{
		Workspace:     ws.ID,
		Path:          rp.RelSlash,
		FileETag:      etag,
		Content:       out.String(),
		TotalLines:    totalLines,
		StartLine:     startLine,
		EndLine:       actualEnd,
		Truncated:     truncated,
		NextStartLine: nextStart,
		EOL:           eolLabel,
		RedactedLines: redactedInPage,
		Hashline:      s.cfg.Editing.HashlineEnabled,
		DLPMode:       s.dlp.Mode(),
		DLPSummary:    scan.Summary,
	}, rp.RelSlash, nil
}

// SearchMatch 表示单条脱敏后的搜索命中。
type SearchMatch struct {
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Anchor string `json:"anchor,omitempty"`
	Text   string `json:"text"`
}

// SearchSkippedSummary 是不含文件名的跳过文件计数摘要。
type SearchSkippedSummary struct {
	Oversized  int `json:"oversized"`
	Binary     int `json:"binary"`
	Unreadable int `json:"unreadable"`
}

// SearchResult 返回 search_content 结果。
type SearchResult struct {
	Workspace    string               `json:"workspace"`
	Path         string               `json:"path"`
	Matches      []SearchMatch        `json:"matches"`
	Truncated    bool                 `json:"truncated"`
	FilesScanned int                  `json:"files_scanned"`
	Skipped      SearchSkippedSummary `json:"skipped"`
	DLPSummary   dlp.Summary          `json:"-"`
}

// SearchContent 先过滤路径（含可选 path_regex）与大小，按实例级 4 文件并行预算整文件脱敏后仅匹配可见文本（不含前缀与可逆标签）。
func (s *Service) SearchContent(ctx context.Context, wsID, rawPath, pathRegex, query string, useRegex bool, limit int) (*SearchResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if query == "" {
		return nil, "", &ToolError{Code: CodeInvalidParams, Message: "query must not be empty"}
	}
	if strings.TrimSpace(rawPath) == "" {
		rawPath = "."
	}
	if limit <= 0 || limit > config.DefaultSearchMaxMatches {
		limit = config.DefaultSearchMaxMatches
	}

	var re *regexp.Regexp
	if useRegex {
		// 用户正则每次请求只编译一次（docs/04）
		re, err = regexp.Compile(query)
		if err != nil {
			return nil, "", &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("invalid regex: %v", err)}
		}
	}
	pathRE, err := compilePathRegex(pathRegex, "path_regex")
	if err != nil {
		return nil, "", err
	}

	rp, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if rp.RelSlash != "." && !s.safeNameFilter(rp.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	searchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// WalkFiles 已按目录排序。保持至多 4 个在途结果，按遍历顺序合并后再截断。
	// 文件扫描共享实例级槽位，只有当前调用的遍历协程修改汇总结果。
	result := &SearchResult{Workspace: ws.ID, Path: rp.RelSlash, Matches: []SearchMatch{}}
	pending := make([]<-chan SearchResult, 0, cap(s.searchSem))
	totalBytes := 0
	mergeNext := func() {
		file := <-pending[0]
		pending = slices.Delete(pending, 0, 1)
		if result.Truncated {
			return
		}
		result.FilesScanned += file.FilesScanned
		result.Skipped.Oversized += file.Skipped.Oversized
		result.Skipped.Binary += file.Skipped.Binary
		result.Skipped.Unreadable += file.Skipped.Unreadable
		result.DLPSummary.Merge(file.DLPSummary)
		for _, m := range file.Matches {
			totalBytes += len(m.Path) + len(m.Text) + len(m.Anchor) + 32
			if totalBytes > config.DefaultSearchMaxBytes {
				result.Truncated = true
				break
			}
			result.Matches = append(result.Matches, m)
			if len(result.Matches) == limit || totalBytes == config.DefaultSearchMaxBytes {
				result.Truncated = true
				break
			}
		}
		if file.Truncated || result.Truncated {
			result.Truncated = true
			cancel()
		}
	}

	walkErr := ws.WalkFiles(rp.RelSlash, s.safeNameFilter, func(rel string, info fs.FileInfo) error {
		if len(pending) == cap(pending) {
			mergeNext()
		}
		if searchCtx.Err() != nil {
			return sandbox.ErrStopWalk
		}
		if pathRE != nil && !pathRE.MatchString(rel) {
			return nil
		}
		if info.Size() > s.cfg.Security.MaxFileBytes {
			var skipped SearchResult
			skipped.Skipped.Oversized = 1
			ready := make(chan SearchResult, 1)
			ready <- skipped
			pending = append(pending, ready)
			return nil
		}
		select {
		case s.searchSem <- struct{}{}:
		case <-searchCtx.Done():
			return sandbox.ErrStopWalk
		}
		ready := make(chan SearchResult, 1)
		pending = append(pending, ready)
		remaining := limit - len(result.Matches)
		go func() {
			file := s.searchFile(searchCtx, ws, rel, query, re, remaining)
			<-s.searchSem
			ready <- file
		}()
		return nil
	})
	for len(pending) > 0 {
		mergeNext()
	}
	if ctx.Err() != nil {
		return nil, rp.RelSlash, ctx.Err()
	}
	if walkErr != nil && !errors.Is(walkErr, sandbox.ErrStopWalk) {
		return nil, rp.RelSlash, mapSandboxErr(walkErr)
	}

	sort.Slice(result.Matches, func(i, j int) bool {
		a, b := result.Matches[i], result.Matches[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
	return result, rp.RelSlash, nil
}

func (s *Service) searchFile(ctx context.Context, ws *sandbox.WorkspaceRoot, rel, query string, re *regexp.Regexp, limit int) SearchResult {
	var result SearchResult
	if ctx.Err() != nil {
		return result
	}
	_, raw, err := ws.ReadFileBytes(rel, s.cfg.Security.MaxFileBytes)
	if err != nil {
		if errors.Is(err, sandbox.ErrFileTooLarge) {
			result.Skipped.Oversized++
		} else {
			result.Skipped.Unreadable++
		}
		return result
	}
	if dlp.IsBinaryOrInvalidUTF8(raw) {
		result.Skipped.Binary++
		return result
	}
	scan := s.scanFileOnce(raw)
	result.FilesScanned, result.DLPSummary = 1, scan.Summary
	var etag string
	// 整文件脱敏后逐行匹配，达到本次剩余配额即停止。
	text := strings.TrimPrefix(scan.Redacted, "\ufeff")
	for lineNo := 1; text != "" && ctx.Err() == nil; lineNo++ {
		line, rest, newline := strings.Cut(text, "\n")
		text = rest
		if newline {
			line = strings.TrimSuffix(line, "\r")
		}
		pos := -1
		if re == nil {
			pos = strings.Index(line, query)
		} else if match := re.FindStringIndex(line); match != nil {
			pos = match[0]
		}
		if pos < 0 {
			continue
		}
		m := SearchMatch{Path: rel, Line: lineNo, Text: searchSnippet(line, pos)}
		if s.cfg.Editing.HashlineEnabled {
			if etag == "" {
				etag = s.edit.FileETag(ws.ID, rel, raw)
			}
			m.Anchor = editing.FormatAnchor(etag, lineNo, line)
		}
		result.Matches = append(result.Matches, m)
		if len(result.Matches) == limit {
			result.Truncated = true
			break
		}
	}
	return result
}

func searchSnippet(line string, pos int) string {
	const width = 512
	if len(line) <= width {
		// 不让一个短片段保留整份脱敏文件。
		return strings.Clone(line)
	}
	start := max(0, min(pos-width/4, len(line)-width))
	end := start + width
	for start > 0 && (line[start]&0xc0) == 0x80 {
		start--
	}
	for end < len(line) && (line[end]&0xc0) == 0x80 {
		end--
	}
	var prefix, suffix string
	if start > 0 {
		prefix = "..."
	}
	if end < len(line) {
		suffix = "..."
	}
	return prefix + line[start:end] + suffix
}

// CreateDirResult 返回目录创建结果。
type CreateDirResult struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	Created   bool   `json:"created"`
}

// CreateDir 按段校验并创建目录，遵循只读门控。
func (s *Service) CreateDir(wsID, rawPath string) (*CreateDirResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkWritable(ws); err != nil {
		return nil, "", err
	}
	rpCheck, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{ForWrite: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if !s.safeNameFilter(rpCheck.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	unlock := ws.LockPath(rpCheck.RelSlash)
	defer unlock()

	doneCommit, err := s.beginCommitGate(ws)
	if err != nil {
		return nil, rpCheck.RelSlash, err
	}
	defer doneCommit()

	rp, err := ws.CreateDir(rpCheck.RelSlash)
	if err != nil {
		return nil, rpCheck.RelSlash, mapSandboxErr(err)
	}
	return &CreateDirResult{
		Workspace: ws.ID,
		Path:      rp.RelSlash,
		Created:   true,
	}, rp.RelSlash, nil
}

// WriteFileResult 返回 write_file 结果。
type WriteFileResult struct {
	Workspace  string      `json:"workspace"`
	Path       string      `json:"path"`
	FileETag   string      `json:"file_etag"`
	Bytes      int         `json:"bytes"`
	Preview    string      `json:"preview"`
	DLPSummary dlp.Summary `json:"-"`
}

// WriteFile 创建新文本文件（默认 create_only=true）或带 expected_etag 覆盖已有普通文本文件（严禁覆盖含敏感内容的文件）。
func (s *Service) WriteFile(wsID, rawPath, content string, createOnly bool, expectedETag string) (*WriteFileResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkWritable(ws); err != nil {
		return nil, "", err
	}
	rpCheck, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{ForWrite: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if !s.safeNameFilter(rpCheck.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	data := []byte(content)
	if int64(len(data)) > s.cfg.Security.MaxFileBytes {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeFileTooLarge, Message: "content exceeds max_file_bytes limit"}
	}
	if dlp.IsBinaryOrInvalidUTF8(data) {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeBinaryFile, Message: "content must be valid UTF-8 text"}
	}
	if dlp.ContainsForgedMarker(content) {
		return nil, rpCheck.RelSlash, &ToolError{Code: editing.CodeProtectedContent, Message: "content must not contain redaction markers"}
	}

	unlock := ws.LockPath(rpCheck.RelSlash)
	defer unlock()

	candScan := s.scanFileOnce(data)

	if createOnly {
		curRP, cerr := ws.ResolvePath(rpCheck.RelSlash, sandbox.ResolveOptions{ForWrite: true})
		if cerr != nil {
			return nil, rpCheck.RelSlash, mapSandboxErr(cerr)
		}
		if curRP.Exists {
			return nil, rpCheck.RelSlash, &ToolError{Code: CodeAlreadyExists, Message: "file already exists; set create_only=false with expected_etag to overwrite"}
		}
		var doneCommit func()
		preCheck := func() error {
			var cerr error
			doneCommit, cerr = s.beginCommitGate(ws)
			return cerr
		}
		rp, err := ws.CreateFileExclusive(rpCheck.RelSlash, data, preCheck)
		if doneCommit != nil {
			doneCommit()
		}
		if err != nil {
			return nil, rpCheck.RelSlash, mapSandboxErr(err)
		}
		s.commitCalls.Add(1)
		newETag := s.edit.FileETag(ws.ID, rp.RelSlash, data)
		return &WriteFileResult{
			Workspace:  ws.ID,
			Path:       rp.RelSlash,
			FileETag:   newETag,
			Bytes:      len(data),
			Preview:    buildSimplePreview(candScan.Redacted, 20),
			DLPSummary: candScan.Summary,
		}, rp.RelSlash, nil
	}

	// 显式关闭 create_only：仅覆盖已存在的普通文本文件，必须提供匹配的 expected_etag，且拒绝覆盖含敏感内容的文件（docs/03 & docs/04）
	if strings.TrimSpace(expectedETag) == "" {
		return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeETagRequired, Message: "expected_etag is required when create_only=false"}
	}
	_, origRaw, err := ws.ReadFileBytes(rpCheck.RelSlash, s.cfg.Security.MaxFileBytes)
	if err != nil {
		return nil, rpCheck.RelSlash, mapSandboxErr(err)
	}
	if dlp.IsBinaryOrInvalidUTF8(origRaw) {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeBinaryFile, Message: "cannot overwrite binary or non-UTF-8 file"}
	}
	origETag := s.edit.FileETag(ws.ID, rpCheck.RelSlash, origRaw)
	if expectedETag != origETag {
		return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeETagMismatch, Message: "file has changed since last read; re-read the file"}
	}
	origScan := s.scanFileOnce(origRaw)
	if len(origScan.Spans) > 0 {
		return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeProtectedContent, Message: "full-file overwrite is forbidden on files containing protected content; use edit_file"}
	}

	rp, err := s.replaceVersion(ws, rpCheck.RelSlash, origRaw, data)
	if err != nil {
		return nil, rpCheck.RelSlash, err
	}
	newETag := s.edit.FileETag(ws.ID, rp.RelSlash, data)
	return &WriteFileResult{
		Workspace:  ws.ID,
		Path:       rp.RelSlash,
		FileETag:   newETag,
		Bytes:      len(data),
		Preview:    buildSimplePreview(candScan.Redacted, 20),
		DLPSummary: candScan.Summary,
	}, rp.RelSlash, nil
}

// EditFileRequest 统一承载常规编辑与 Hashline 编辑入参（不可混用）。
type EditFileRequest struct {
	Workspace    string               `json:"workspace,omitempty" jsonschema:"Workspace ID (required when multiple workspaces are configured)"`
	Path         string               `json:"path" jsonschema:"Relative file path inside the workspace"`
	ExpectedETag string               `json:"expected_etag" jsonschema:"Latest file_etag returned by read_file, edit_file, or write_file for this file"`
	OldString    string               `json:"old_string,omitempty" jsonschema:"Exact text to replace (without LINE| display prefixes from read_file)"`
	NewString    string               `json:"new_string,omitempty" jsonschema:"Replacement text (without LINE| display prefixes); pass empty string '' to delete old_string"`
	StartLine    int                  `json:"start_line,omitempty" jsonschema:"Optional 1-based inclusive start line to narrow matching scope"`
	EndLine      int                  `json:"end_line,omitempty" jsonschema:"Optional 1-based inclusive end line to narrow matching scope"`
	ReplaceAll   bool                 `json:"replace_all,omitempty" jsonschema:"Replace all non-overlapping occurrences of old_string instead of requiring a unique match (default false)"`
	Edits        []editing.HashlineOp `json:"edits,omitempty" jsonschema:"Non-empty list of non-overlapping Hashline edit operations applied atomically"`
}

// EditFileResult 返回 edit_file 提交结果。
type EditFileResult struct {
	Workspace     string      `json:"workspace"`
	Path          string      `json:"path"`
	FileETag      string      `json:"file_etag"`
	LinesChanged  int         `json:"lines_changed"`
	EditsApplied  int         `json:"edits_applied"`
	Preview       string      `json:"preview"`
	SensitiveKept bool        `json:"-"`
	DLPSummary    dlp.Summary `json:"-"`
}

// EditFile 执行串行协调的局部编辑，按当前模式分派精确替换或 Hashline 批量编辑，统一单次提交。
func (s *Service) EditFile(req EditFileRequest, principal string) (*EditFileResult, string, error) {
	ws, err := s.selectWorkspace(req.Workspace)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkWritable(ws); err != nil {
		return nil, "", err
	}
	rpCheck, err := ws.ResolvePath(req.Path, sandbox.ResolveOptions{ForWrite: true, MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if !s.safeNameFilter(rpCheck.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	hasExactFields := req.OldString != "" || req.NewString != "" || req.StartLine != 0 || req.EndLine != 0 || req.ReplaceAll
	hasHashlineFields := len(req.Edits) > 0
	if hasExactFields && hasHashlineFields {
		return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeInvalidParams, Message: "cannot mix exact replacement fields with hashline edits"}
	}
	if s.cfg.Editing.HashlineEnabled {
		if hasExactFields {
			return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeInvalidParams, Message: "hashline mode is enabled; provide edits array instead of old_string/new_string"}
		}
		if !hasHashlineFields {
			return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeInvalidParams, Message: "edits array is required in hashline mode"}
		}
	} else {
		if hasHashlineFields {
			return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeInvalidParams, Message: "hashline mode is disabled; provide old_string/new_string instead of edits"}
		}
	}

	if strings.TrimSpace(req.ExpectedETag) == "" {
		return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeETagRequired, Message: "expected_etag is required"}
	}

	// 同工作区+规范路径串行协调修改
	unlock := ws.LockPath(rpCheck.RelSlash)
	defer unlock()

	// 重新读取原文件并核验版本（不在跨请求间缓存明文）
	_, origRaw, err := ws.ReadFileBytes(rpCheck.RelSlash, s.cfg.Security.MaxFileBytes)
	if err != nil {
		return nil, rpCheck.RelSlash, mapSandboxErr(err)
	}
	if dlp.IsBinaryOrInvalidUTF8(origRaw) {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeBinaryFile, Message: "cannot edit binary or invalid UTF-8 file"}
	}

	origETag := s.edit.FileETag(ws.ID, rpCheck.RelSlash, origRaw)
	if req.ExpectedETag != origETag {
		return nil, rpCheck.RelSlash, &editing.Error{Code: editing.CodeETagMismatch, Message: "file has changed since last read; re-read the file"}
	}

	// 原版本完整扫描一次，候选版本由 editing 内部完整扫描一次（共 2 次，满足 docs/06 第 5 节预算）
	origScan := s.scanFileOnce(origRaw)

	var outcome *editing.EditOutcome
	if s.cfg.Editing.HashlineEnabled {
		outcome, err = s.edit.ApplyHashlineEdits(
			s.dlp, ws.ID, rpCheck.RelSlash, principal,
			origRaw, origScan, origETag, req.ExpectedETag,
			req.Edits, s.cfg.Security.MaxFileBytes,
		)
	} else {
		outcome, err = s.edit.ApplyExactEdit(
			s.dlp, ws.ID, rpCheck.RelSlash, principal,
			origRaw, origScan, origETag, req.ExpectedETag,
			editing.ExactEditParams{
				OldString:  req.OldString,
				NewString:  req.NewString,
				StartLine:  req.StartLine,
				EndLine:    req.EndLine,
				ReplaceAll: req.ReplaceAll,
			},
			s.cfg.Security.MaxFileBytes,
		)
	}
	if err != nil {
		return nil, rpCheck.RelSlash, err
	}
	// Apply* 内部调用了 dlpEng.ScanBytes 对候选版本扫描了一次，计入性能指标
	s.scanCalls.Add(1)

	if _, err := s.replaceVersion(ws, rpCheck.RelSlash, origRaw, outcome.Candidate); err != nil {
		return nil, rpCheck.RelSlash, err
	}

	return &EditFileResult{
		Workspace:     ws.ID,
		Path:          rpCheck.RelSlash,
		FileETag:      outcome.NewETag,
		LinesChanged:  outcome.LinesChanged,
		EditsApplied:  outcome.EditsApplied,
		Preview:       outcome.Preview,
		SensitiveKept: outcome.SensitiveKept,
		DLPSummary:    outcome.NewScan.Summary,
	}, rpCheck.RelSlash, nil
}

// versionGuard 在提交门内做最后一次字节比较。即使删除时省略 ETag，也只允许
// 提交本次调用已校验的版本。调用方持有路径锁并在提交完成或失败时释放提交门。
func (s *Service) versionGuard(ws *sandbox.WorkspaceRoot, rel string, original []byte) (check func() error, release func()) {
	var done func()
	check = func() error {
		var err error
		done, err = s.beginCommitGate(ws)
		if err != nil {
			return err
		}
		_, latest, err := ws.ReadFileBytes(rel, s.cfg.Security.MaxFileBytes)
		if err != nil {
			return mapSandboxErr(err)
		}
		if !bytes.Equal(original, latest) {
			return &editing.Error{Code: editing.CodeETagMismatch, Message: "file changed before commit; re-read the file"}
		}
		return nil
	}
	release = func() {
		if done != nil {
			done()
		}
	}
	return check, release
}

func (s *Service) replaceVersion(ws *sandbox.WorkspaceRoot, rel string, original, data []byte) (sandbox.ResolvedPath, error) {
	check, release := s.versionGuard(ws, rel, original)
	defer release()
	rp, err := ws.ReplaceFileControlled(rel, data, check)
	if err != nil {
		return rp, mapSandboxErr(err)
	}
	s.commitCalls.Add(1)
	return rp, nil
}

const maxBatchMoveItems = 100

// MoveFileItem 描述单条显式移动项。
type MoveFileItem struct {
	From string `json:"from" jsonschema:"Relative source file path"`
	To   string `json:"to" jsonschema:"Relative destination file path (must not already exist)"`
}

// MoveFilesRequest 描述批量或正则移动文件请求。
// 支持两种互斥模式：
// 1. 显式列表：提供 items（1..100 条）。
// 2. 正则匹配：提供 match_regex（Go RE2，匹配工作区相对路径），配合 to_dir 或 replace（二选一），可选 from_dir（默认 "."）。
type MoveFilesRequest struct {
	Workspace  string         `json:"workspace,omitempty"`
	Items      []MoveFileItem `json:"items,omitempty"`
	FromDir    string         `json:"from_dir,omitempty"`
	MatchRegex string         `json:"match_regex,omitempty"`
	ToDir      string         `json:"to_dir,omitempty"`
	Replace    string         `json:"replace,omitempty"`
	DryRun     bool           `json:"dry_run,omitempty"`
}

// MovedFileResult 描述单条移动结果（或 dry_run 计划项）。
type MovedFileResult struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// MoveFilesResult 返回 move_files 批量移动结果。
type MoveFilesResult struct {
	Workspace string            `json:"workspace"`
	DryRun    bool              `json:"dry_run,omitempty"`
	Count     int               `json:"count"`
	Moved     []MovedFileResult `json:"moved"`
}

// MoveFiles 在同一工作区内批量移动普通文件（支持显式列表或正则匹配，纯路径操作不校验 ETag），
// 两阶段预检全部通过后再执行，禁止覆盖目标、跨根与目录移动。
func (s *Service) MoveFiles(ctx context.Context, req MoveFilesRequest) (*MoveFilesResult, string, error) {
	ws, err := s.selectWorkspace(req.Workspace)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkWritable(ws); err != nil {
		return nil, "", err
	}

	rawItems, err := s.resolveMoveItems(ctx, ws, req)
	if err != nil {
		return nil, "", err
	}

	type plannedMove struct {
		from string
		to   string
	}
	plan := make([]plannedMove, 0, len(rawItems))
	seenFrom := make(map[string]struct{}, len(rawItems))
	seenTo := make(map[string]struct{}, len(rawItems))

	// 第一阶段：全部预检通过后再执行任何移动，避免部分失败。
	for _, item := range rawItems {
		fromRP, err := ws.ResolvePath(item.From, sandbox.ResolveOptions{ForWrite: true, MustExist: true})
		if err != nil {
			return nil, "", mapSandboxErr(err)
		}
		if fromRP.IsDir {
			return nil, fromRP.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "move_files only supports regular files, not directories"}
		}
		toRP, err := ws.ResolvePath(item.To, sandbox.ResolveOptions{ForWrite: true})
		if err != nil {
			return nil, fromRP.RelSlash, mapSandboxErr(err)
		}
		if !s.safeNameFilter(fromRP.RelSlash) || !s.safeNameFilter(toRP.RelSlash) {
			return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
		}
		fromKey := normPathKey(fromRP.RelSlash)
		toKey := normPathKey(toRP.RelSlash)
		if fromKey == toKey {
			return nil, fromRP.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "source and destination paths are identical"}
		}
		if toRP.Exists {
			return nil, toRP.RelSlash, &ToolError{Code: CodeAlreadyExists, Message: fmt.Sprintf("destination already exists: %s", toRP.RelSlash)}
		}
		if parentSlash := path.Dir(toRP.RelSlash); parentSlash != "." {
			parentRP, perr := ws.ResolvePath(parentSlash, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
			if perr != nil {
				return nil, toRP.RelSlash, mapSandboxErr(perr)
			}
			if !parentRP.IsDir {
				return nil, toRP.RelSlash, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("destination parent is not a directory: %s", parentSlash)}
			}
		}
		if _, dup := seenFrom[fromKey]; dup {
			return nil, fromRP.RelSlash, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("duplicate source path in batch: %s", fromRP.RelSlash)}
		}
		if _, dup := seenTo[toKey]; dup {
			return nil, toRP.RelSlash, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("duplicate destination path in batch: %s", toRP.RelSlash)}
		}
		seenFrom[fromKey] = struct{}{}
		seenTo[toKey] = struct{}{}
		plan = append(plan, plannedMove{from: fromRP.RelSlash, to: toRP.RelSlash})
	}

	auditTarget := plan[0].to
	if len(plan) > 1 {
		auditTarget = fmt.Sprintf("%s (+%d)", plan[0].to, len(plan)-1)
	}

	if req.DryRun {
		planned := make([]MovedFileResult, len(plan))
		for i, p := range plan {
			planned[i] = MovedFileResult{From: p.from, To: p.to}
		}
		return &MoveFilesResult{
			Workspace: ws.ID,
			DryRun:    true,
			Count:     len(planned),
			Moved:     planned,
		}, auditTarget, nil
	}

	// 第二阶段：逐项按固定序加锁并原子无覆盖移动。
	moved := make([]MovedFileResult, 0, len(plan))
	for _, p := range plan {
		unlock := ws.LockTwoPaths(p.from, p.to)
		var doneCommit func()
		preCheck := func() error {
			if err := s.checkWritable(ws); err != nil {
				return err
			}
			var cerr error
			doneCommit, cerr = s.beginCommitGate(ws)
			return cerr
		}
		_, finalTo, err := ws.MoveFileNoOverwrite(p.from, p.to, preCheck)
		if doneCommit != nil {
			doneCommit()
		}
		unlock()
		if err != nil {
			mapped := mapSandboxErr(err)
			if len(moved) > 0 {
				var te *ToolError
				code := CodeCommitUncertain
				msg := mapped.Error()
				if errors.As(mapped, &te) {
					code = te.Code
					msg = te.Message
				}
				movedPaths := make([]string, len(moved))
				for i, m := range moved {
					movedPaths[i] = m.From + "->" + m.To
				}
				return nil, p.from, &ToolError{
					Code:    code,
					Message: fmt.Sprintf("batch move failed at %s after moving %d file(s) [%s]: %s", p.from, len(moved), strings.Join(movedPaths, ", "), msg),
				}
			}
			return nil, p.from, mapped
		}
		s.commitCalls.Add(1)
		moved = append(moved, MovedFileResult{
			From: p.from,
			To:   finalTo.RelSlash,
		})
	}

	return &MoveFilesResult{
		Workspace: ws.ID,
		Count:     len(moved),
		Moved:     moved,
	}, auditTarget, nil
}

func (s *Service) resolveMoveItems(ctx context.Context, ws *sandbox.WorkspaceRoot, req MoveFilesRequest) ([]MoveFileItem, error) {
	hasItems := len(req.Items) > 0
	matchRegex := strings.TrimSpace(req.MatchRegex)
	hasRegex := matchRegex != ""

	if hasItems && hasRegex {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "cannot specify both items and match_regex"}
	}
	if !hasItems && !hasRegex {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "either items or match_regex is required"}
	}

	if hasItems {
		if strings.TrimSpace(req.FromDir) != "" || strings.TrimSpace(req.ToDir) != "" || strings.TrimSpace(req.Replace) != "" {
			return nil, &ToolError{Code: CodeInvalidParams, Message: "from_dir, to_dir, and replace can only be used with match_regex"}
		}
		if len(req.Items) > maxBatchMoveItems {
			return nil, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("too many items: %d (maximum %d)", len(req.Items), maxBatchMoveItems)}
		}
		return req.Items, nil
	}

	toDir := strings.TrimSpace(req.ToDir)
	replace := strings.TrimSpace(req.Replace)
	if (toDir == "") == (replace == "") {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "with match_regex, specify exactly one of to_dir or replace"}
	}
	re, err := regexp.Compile(matchRegex)
	if err != nil {
		return nil, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("invalid match_regex: %v", err)}
	}

	fromDir := strings.TrimSpace(req.FromDir)
	if fromDir == "" {
		fromDir = "."
	}
	fromDirRP, err := ws.ResolvePath(fromDir, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return nil, mapSandboxErr(err)
	}
	if !fromDirRP.IsDir {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "from_dir must be an existing directory"}
	}
	if fromDirRP.RelSlash != "." && !s.safeNameFilter(fromDirRP.RelSlash) {
		return nil, &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	var toDirSlash string
	if toDir != "" {
		toDirRP, err := ws.ResolvePath(toDir, sandbox.ResolveOptions{AllowRootDot: true, MustExist: true})
		if err != nil {
			return nil, mapSandboxErr(err)
		}
		if !toDirRP.IsDir {
			return nil, &ToolError{Code: CodeInvalidParams, Message: "to_dir must be an existing directory"}
		}
		if toDirRP.RelSlash != "." && !s.safeNameFilter(toDirRP.RelSlash) {
			return nil, &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
		}
		toDirSlash = toDirRP.RelSlash
	}

	items := make([]MoveFileItem, 0)
	tooMany := false
	err = ws.WalkFiles(fromDirRP.RelSlash, s.safeNameFilter, func(relSlash string, _ fs.FileInfo) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !re.MatchString(relSlash) {
			return nil
		}
		var dst string
		if toDirSlash != "" {
			if toDirSlash == "." {
				dst = path.Base(relSlash)
			} else {
				dst = path.Join(toDirSlash, path.Base(relSlash))
			}
		} else {
			dst = re.ReplaceAllString(relSlash, replace)
		}
		if normPathKey(dst) == normPathKey(relSlash) {
			return nil
		}
		if len(items) >= maxBatchMoveItems {
			tooMany = true
			return sandbox.ErrStopWalk
		}
		items = append(items, MoveFileItem{From: relSlash, To: dst})
		return nil
	})
	if err != nil && !errors.Is(err, sandbox.ErrStopWalk) {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, mapSandboxErr(err)
	}
	if tooMany {
		return nil, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("match_regex matched more than %d files; narrow from_dir or match_regex", maxBatchMoveItems)}
	}
	if len(items) == 0 {
		return nil, &ToolError{Code: CodeNotFound, Message: "no files matched match_regex"}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].From < items[j].From })
	return items, nil
}

// DeleteFileResult 返回 delete_file 结果。
type DeleteFileResult struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	Deleted   bool   `json:"deleted"`
}

// DeleteFile 仅在工作区显式开启 allow_delete 时删除单个不含敏感内容的普通文本文件，禁止递归删除与删根。
// expected_etag 为可选参数：提供时校验版本一致，省略时仍执行提交前文件变更与 DLP 受保护内容复核。
func (s *Service) DeleteFile(wsID, rawPath, expectedETag string) (*DeleteFileResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkWritable(ws); err != nil {
		return nil, "", err
	}
	if !ws.AllowDelete {
		return nil, "", &ToolError{Code: CodeFeatureDisabled, Message: "delete_file is disabled for this workspace"}
	}
	expectedETag = strings.TrimSpace(expectedETag)

	rp, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{ForWrite: true, MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if rp.RelSlash == "." || rp.IsDir {
		return nil, rp.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "delete_file only supports a single regular text file"}
	}
	if !s.safeNameFilter(rp.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	unlock := ws.LockPath(rp.RelSlash)
	defer unlock()

	_, raw, err := ws.ReadFileBytes(rp.RelSlash, s.cfg.Security.MaxFileBytes)
	if err != nil {
		return nil, rp.RelSlash, mapSandboxErr(err)
	}
	if dlp.IsBinaryOrInvalidUTF8(raw) {
		return nil, rp.RelSlash, &ToolError{Code: CodeBinaryFile, Message: "delete_file only supports valid UTF-8 text files"}
	}
	if expectedETag != "" && s.edit.FileETag(ws.ID, rp.RelSlash, raw) != expectedETag {
		return nil, rp.RelSlash, &editing.Error{Code: editing.CodeETagMismatch, Message: "file has changed since last read; re-read the file"}
	}
	// docs/architecture/04: 删除含受保护内容的文件一律拒绝
	scan := s.scanFileOnce(raw)
	if len(scan.Spans) > 0 {
		return nil, rp.RelSlash, &editing.Error{Code: editing.CodeProtectedContent, Message: "deleting a file containing protected content is forbidden"}
	}

	check, release := s.versionGuard(ws, rp.RelSlash, raw)
	defer release()
	_, err = ws.DeleteFile(rp.RelSlash, check)
	if err != nil {
		return nil, rp.RelSlash, mapSandboxErr(err)
	}
	s.commitCalls.Add(1)
	return &DeleteFileResult{
		Workspace: ws.ID,
		Path:      rp.RelSlash,
		Deleted:   true,
	}, rp.RelSlash, nil
}

func normPathKey(relSlash string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(relSlash)
	}
	return relSlash
}

func compilePathRegex(pattern, fieldName string) (*regexp.Regexp, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return nil, nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, &ToolError{Code: CodeInvalidParams, Message: fmt.Sprintf("invalid %s: %v", fieldName, err)}
	}
	return re, nil
}

// TestPath 供 GUI 工作区页测试相对路径是否允许访问及命中的黑名单规则（不暴露宿主路径）。
func (s *Service) TestPath(wsID, rawPath string) (allowed bool, reason string) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return false, err.Error()
	}
	rp, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{AllowRootDot: true})
	if err != nil {
		if hit, rule := ws.IsBlacklisted(rawPath); hit {
			return false, fmt.Sprintf("blocked by blacklist rule: %s", rule)
		}
		return false, mapSandboxErr(err).Error()
	}
	if rp.RelSlash != "." && !s.safeNameFilter(rp.RelSlash) {
		return false, "hidden: path contains sensitive DLP fragment"
	}
	return true, fmt.Sprintf("allowed (%s)", rp.RelSlash)
}

func (s *Service) beginCommitGate(ws *sandbox.WorkspaceRoot) (func(), error) {
	if err := s.checkWritable(ws); err != nil {
		return nil, err
	}
	if s.roChecker == nil {
		return func() {}, nil
	}
	done, err := s.roChecker.BeginCommit(ws.ID)
	if err != nil {
		return nil, &ToolError{Code: CodeReadOnly, Message: err.Error()}
	}
	return done, nil
}

func mapSandboxErr(err error) error {
	if err == nil {
		return nil
	}
	var te *ToolError
	if errors.As(err, &te) {
		return err
	}
	var ee *editing.Error
	if errors.As(err, &ee) {
		return err
	}
	switch {
	case errors.Is(err, sandbox.ErrPermissionDenied):
		return &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	case errors.Is(err, sandbox.ErrInvalidPath):
		return &ToolError{Code: CodeInvalidParams, Message: "invalid path"}
	case errors.Is(err, sandbox.ErrNotFound):
		return &ToolError{Code: CodeNotFound, Message: "path not found"}
	case errors.Is(err, sandbox.ErrAlreadyExists):
		return &ToolError{Code: CodeAlreadyExists, Message: "target already exists"}
	case errors.Is(err, sandbox.ErrNotRegularFile):
		return &ToolError{Code: CodeInvalidParams, Message: "target is not a regular file"}
	case errors.Is(err, sandbox.ErrNotDirectory):
		return &ToolError{Code: CodeInvalidParams, Message: "target is not a directory"}
	case errors.Is(err, sandbox.ErrFileTooLarge):
		return &ToolError{Code: CodeFileTooLarge, Message: "file exceeds max_file_bytes limit"}
	case errors.Is(err, sandbox.ErrCommitUncertain):
		return &ToolError{Code: CodeCommitUncertain, Message: "commit outcome uncertain; re-read file to verify"}
	default:
		return &ToolError{Code: "ERR_IO", Message: "file operation failed"}
	}
}

func buildSimplePreview(redacted string, maxLines int) string {
	lines := editing.SplitRedactedLines(redacted)
	if len(lines) == 0 {
		return ""
	}
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	var b strings.Builder
	for i, ln := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d|%s", i+1, ln)
	}
	return b.String()
}
