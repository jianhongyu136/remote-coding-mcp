package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Outcome 定义审计事件执行结果。
type Outcome string

const (
	OutcomeAllowed   Outcome = "allowed"
	OutcomeDenied    Outcome = "denied"
	OutcomeError     Outcome = "error"
	OutcomeCancelled Outcome = "cancelled"
)

// Event 表示一条脱敏后的结构化审计事件；严禁承载任何文件正文、敏感明文、原始工具参数、上游错误正文或 Authorization 请求头。
type Event struct {
	Timestamp       time.Time `json:"ts"`
	RequestID       string    `json:"request_id,omitempty"`
	SessionID       string    `json:"session_id,omitempty"`
	ClientRef       string    `json:"client_ref,omitempty"`
	GrantType       string    `json:"grant_type,omitempty"`
	HTTPStatus      int       `json:"http_status,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	Transport       string    `json:"transport,omitempty"`
	ClientAddr      string    `json:"client_addr,omitempty"`
	Tool            string    `json:"tool"`
	Source          string    `json:"source"` // "builtin" | "upstream:<id>" | "http_auth" | "runtime"
	WorkspaceID     string    `json:"workspace_id,omitempty"`
	TargetPath      string    `json:"target_path,omitempty"` // 仅记录安全相对路径，无合法路径时省略
	Outcome         Outcome   `json:"outcome"`
	DenyReason      string    `json:"deny_reason,omitempty"`
	DLPTriggered    bool      `json:"dlp_triggered"`
	DLPRules        []string  `json:"dlp_rules,omitempty"`
	DLPMatchCount   int       `json:"dlp_match_count,omitempty"`
	MediaUnscanned  bool      `json:"media_unscanned,omitempty"`
	SensitiveEdit   bool      `json:"sensitive_line_modified,omitempty"`
	Command         string    `json:"command,omitempty"`
	ArgCount        int       `json:"arg_count,omitempty"`
	ArgsRedacted    bool      `json:"args_redacted,omitempty"`
	ExecutionResult string    `json:"execution_result,omitempty"`
	ApprovalWaitMS  int64     `json:"approval_wait_ms,omitempty"`
	RunMS           int64     `json:"run_ms,omitempty"`
	ExecMode        string    `json:"exec_mode,omitempty"`
	DecisionSource  string    `json:"decision_source,omitempty"`
	ApprovalScope   string    `json:"approval_scope,omitempty"`
	ExitCode        *int      `json:"exit_code,omitempty"`
	OutputOmitted   bool      `json:"output_omitted,omitempty"`
	CleanupFailed   bool      `json:"cleanup_failed,omitempty"`
	DurationMS      int64     `json:"duration_ms"`
}

// 只在当前进程中关联事件，不持久化原始客户端或会话标识。
var referenceKey = []byte(rand.Text())

func Reference(kind, id string) string {
	if id == "" {
		return ""
	}
	mac := hmac.New(sha256.New, referenceKey)
	mac.Write([]byte(kind + "\x00" + id))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// Filter 用于 GUI 或诊断接口过滤历史审计事件。
type Filter struct {
	Tool         string
	Outcome      Outcome
	DLPOnly      bool
	DLPRule      string
	SourcePrefix string
	Query        string
	Limit        int
}

// Options 配置审计日志输出目标。
// 至少保留一个主输出（Stderr 或 FilePath）；审计事件实时写入按日期滚动的 JSONL 文件，不在内存常驻历史事件。
type Options struct {
	Stderr            bool
	StderrWriter      io.Writer        // 测试注入用，nil 时回退 os.Stderr
	FilePath          string           // 基础审计日志路径（如 logs/audit.jsonl），实际按日滚动为 logs/audit-YYYY-MM-DD.jsonl
	DefaultQueryLimit int              // Filter.Limit 未指定时单次查询的默认条数
	Now               func() time.Time // 测试注入时钟，nil 时使用 time.Now
}

// Logger 是并发安全的结构化审计模块：实时写入按日期滚动的 JSONL 审计文件（及可选 stderr），不在内存中缓存历史事件。
type Logger struct {
	mu                sync.RWMutex
	writeMu           sync.Mutex // 串行化主输出写入、跨日滚动与 Close，杜绝并发写已关闭文件
	stderrLogger      *slog.Logger
	file              *os.File
	baseDir           string
	baseStem          string
	baseExt           string
	currentDay        string
	activeFilePath    string
	closed            bool
	fileWriteFailed   bool
	defaultQueryLimit int
	now               func() time.Time
	subscribers       map[uint64]chan Event
	nextSubID         uint64

	totalCount  int64
	deniedCount int64
	dlpCount    int64

	// 纯 stderr 模式（未配置 audit.file）下的有界内存环形缓冲（docs/01 & docs/02：满时覆盖最早记录）
	memRing  []Event
	memHead  int
	memCount int
}

// Stats 汇总运行期审计指标。
type Stats struct {
	TotalRequests int64
	DeniedCount   int64
	DLPHits       int64
}

// ErrNoPrimarySink 表示未启用任何主审计输出（stderr 和 file 同时为空/关闭）。
var ErrNoPrimarySink = errors.New("audit requires at least one primary sink (stderr or file)")

const (
	defaultQueryLimit = 5000
	defaultMemRingCap = 2048
	tailReadChunkSize = 64 * 1024
	maxCarryLineBytes = 2 * 1024 * 1024
	rollDateLayout    = "2006-01-02"
)

// New 创建审计日志实例。审计事件不受应用诊断级别过滤，实时写入按日期滚动的目标文件/stderr。
func New(opts Options) (*Logger, error) {
	if !opts.Stderr && strings.TrimSpace(opts.FilePath) == "" {
		return nil, ErrNoPrimarySink
	}
	queryLimit := opts.DefaultQueryLimit
	if queryLimit <= 0 {
		queryLimit = defaultQueryLimit
	}
	clock := opts.Now
	if clock == nil {
		clock = time.Now
	}
	// 审计事件不可被诊断级别过滤，固定开放全部审计等级。
	handlerOpts := &slog.HandlerOptions{Level: slog.LevelDebug}

	l := &Logger{
		defaultQueryLimit: queryLimit,
		now:               clock,
		subscribers:       make(map[uint64]chan Event),
	}

	if opts.Stderr {
		w := opts.StderrWriter
		if w == nil {
			w = os.Stderr
		}
		l.stderrLogger = slog.New(slog.NewJSONHandler(w, handlerOpts))
	}

	if strings.TrimSpace(opts.FilePath) != "" {
		cleanPath := filepath.Clean(opts.FilePath)
		dir := filepath.Dir(cleanPath)
		if dir == "" {
			dir = "."
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create audit log directory: %w", err)
		}
		base := filepath.Base(cleanPath)
		ext := filepath.Ext(base)
		stem := strings.TrimSuffix(base, ext)
		if stem == "" {
			stem = "audit"
		}
		if ext == "" {
			ext = ".jsonl"
		}
		l.baseDir = dir
		l.baseStem = stem
		l.baseExt = ext

		if err := l.ensureFileLocked(clock()); err != nil {
			return nil, err
		}
		l.loadFileStats()
	}

	return l, nil
}

// FilePath 返回当前实时写入的按日滚动 JSONL 审计文件路径（未启用文件输出时为空）。
func (l *Logger) FilePath() string {
	if l == nil {
		return ""
	}
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	return l.activeFilePath
}

func (l *Logger) rotatedPathForDay(day string) string {
	return filepath.Join(l.baseDir, fmt.Sprintf("%s-%s%s", l.baseStem, day, l.baseExt))
}

// ensureFileLocked 确保句柄指向目标日期对应的滚动文件；跨日时自动关闭旧文件并打开新日期文件。
func (l *Logger) ensureFileLocked(ts time.Time) error {
	if l.baseDir == "" || l.closed {
		return nil
	}
	day := ts.Local().Format(rollDateLayout)
	if l.file != nil && l.currentDay == day {
		return nil
	}
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	if err := os.MkdirAll(l.baseDir, 0o750); err != nil {
		return fmt.Errorf("create audit log directory: %w", err)
	}
	target := l.rotatedPathForDay(day)
	f, err := os.OpenFile(target, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log file: %w", err)
	}
	l.file = f
	l.currentDay = day
	l.activeFilePath = target
	return nil
}

// Record 记录一条净化后的审计事件：实时追加写入当日滚动审计文件/stderr，并向 GUI 订阅者发送非阻塞通知。
func (l *Logger) Record(ev Event) {
	if l == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = l.now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	ev.RequestID = sanitizeField(ev.RequestID, 128)
	ev.SessionID = Reference("session", ev.SessionID)
	ev.ClientRef = sanitizeField(ev.ClientRef, 32)
	ev.GrantType = sanitizeField(ev.GrantType, 32)
	ev.Reason = sanitizeField(ev.Reason, 64)
	ev.Transport = sanitizeField(ev.Transport, 64)
	ev.ClientAddr = sanitizeField(ev.ClientAddr, 128)
	ev.Tool = sanitizeField(ev.Tool, 128)
	ev.Source = sanitizeField(ev.Source, 64)
	ev.WorkspaceID = sanitizeField(ev.WorkspaceID, 128)
	ev.TargetPath = sanitizeField(ev.TargetPath, 512)
	ev.DenyReason = sanitizeField(ev.DenyReason, 128)
	ev.Command = sanitizeField(ev.Command, 512)
	ev.ExecutionResult = sanitizeField(ev.ExecutionResult, 32)
	ev.ExecMode = sanitizeField(ev.ExecMode, 32)
	ev.DecisionSource = sanitizeField(ev.DecisionSource, 64)
	ev.ApprovalScope = sanitizeField(ev.ApprovalScope, 32)
	if len(ev.DLPRules) > 0 {
		rules := make([]string, len(ev.DLPRules))
		for i, r := range ev.DLPRules {
			rules[i] = sanitizeField(r, 64)
		}
		ev.DLPRules = rules
	}

	var jsonLine []byte
	if l.baseDir != "" {
		if raw, err := json.Marshal(ev); err == nil {
			jsonLine = append(raw, '\n')
		}
	}

	l.writeMu.Lock()
	if l.baseDir != "" && !l.closed && len(jsonLine) > 0 {
		err := l.ensureFileLocked(ev.Timestamp)
		if err == nil && l.file != nil {
			_, err = l.file.Write(jsonLine)
		}
		if err != nil && !l.fileWriteFailed {
			if l.stderrLogger != nil {
				l.stderrLogger.Error("audit_file_write_failed")
			} else {
				fmt.Fprintln(os.Stderr, "audit_file_write_failed")
			}
		}
		l.fileWriteFailed = err != nil
	}
	if l.stderrLogger != nil {
		attrs := buildSlogAttrs(ev)
		switch ev.Outcome {
		case OutcomeDenied:
			l.stderrLogger.Warn("mcp_audit", attrs...)
		case OutcomeError:
			l.stderrLogger.Error("mcp_audit", attrs...)
		case OutcomeCancelled:
			l.stderrLogger.Warn("mcp_audit", attrs...)
		default:
			l.stderrLogger.Info("mcp_audit", attrs...)
		}
	}
	l.writeMu.Unlock()

	l.mu.Lock()
	l.totalCount++
	if ev.Outcome == OutcomeDenied {
		l.deniedCount++
	}
	if ev.DLPTriggered {
		l.dlpCount++
	}
	if l.baseDir == "" {
		if len(l.memRing) == 0 {
			l.memRing = make([]Event, defaultMemRingCap)
		}
		evCopy := ev
		if len(ev.DLPRules) > 0 {
			evCopy.DLPRules = append([]string(nil), ev.DLPRules...)
		}
		l.memRing[l.memHead] = evCopy
		l.memHead = (l.memHead + 1) % len(l.memRing)
		if l.memCount < len(l.memRing) {
			l.memCount++
		}
	}
	// 非阻塞广播给 GUI 订阅者：拥塞时允许丢弃刷新通知，不能阻塞请求或丢弃主审计输出。
	for _, ch := range l.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
	l.mu.Unlock()
}

func buildSlogAttrs(ev Event) []any {
	attrs := []any{
		slog.String("ts", ev.Timestamp.Format(time.RFC3339Nano)),
		slog.String("tool", ev.Tool),
		slog.String("source", ev.Source),
		slog.String("outcome", string(ev.Outcome)),
		slog.Bool("dlp_triggered", ev.DLPTriggered),
		slog.Int64("duration_ms", ev.DurationMS),
	}
	if ev.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", ev.RequestID))
	}
	if ev.SessionID != "" {
		attrs = append(attrs, slog.String("session_id", ev.SessionID))
	}
	if ev.ClientRef != "" {
		attrs = append(attrs, slog.String("client_ref", ev.ClientRef))
	}
	if ev.GrantType != "" {
		attrs = append(attrs, slog.String("grant_type", ev.GrantType))
	}
	if ev.HTTPStatus != 0 {
		attrs = append(attrs, slog.Int("http_status", ev.HTTPStatus))
	}
	if ev.Reason != "" {
		attrs = append(attrs, slog.String("reason", ev.Reason))
	}
	if ev.Transport != "" {
		attrs = append(attrs, slog.String("transport", ev.Transport))
	}
	if ev.ClientAddr != "" {
		attrs = append(attrs, slog.String("client_addr", ev.ClientAddr))
	}
	if ev.WorkspaceID != "" {
		attrs = append(attrs, slog.String("workspace_id", ev.WorkspaceID))
	}
	if ev.TargetPath != "" {
		attrs = append(attrs, slog.String("target_path", ev.TargetPath))
	}
	if ev.DenyReason != "" {
		attrs = append(attrs, slog.String("deny_reason", ev.DenyReason))
	}
	if len(ev.DLPRules) > 0 {
		attrs = append(attrs, slog.Any("dlp_rules", ev.DLPRules))
		attrs = append(attrs, slog.Int("dlp_match_count", ev.DLPMatchCount))
	}
	if ev.MediaUnscanned {
		attrs = append(attrs, slog.Bool("media_unscanned", true))
	}
	if ev.SensitiveEdit {
		attrs = append(attrs, slog.Bool("sensitive_line_modified", true))
	}
	if ev.Command != "" {
		attrs = append(attrs, slog.String("command", ev.Command))
	}
	if ev.ExecutionResult != "" {
		attrs = append(attrs, slog.String("execution_result", ev.ExecutionResult),
			slog.Int("arg_count", ev.ArgCount), slog.Bool("args_redacted", ev.ArgsRedacted),
			slog.Int64("approval_wait_ms", ev.ApprovalWaitMS), slog.Int64("run_ms", ev.RunMS))
	}
	if ev.ExecMode != "" {
		attrs = append(attrs, slog.String("exec_mode", ev.ExecMode))
	}
	if ev.DecisionSource != "" {
		attrs = append(attrs, slog.String("decision_source", ev.DecisionSource))
	}
	if ev.ApprovalScope != "" {
		attrs = append(attrs, slog.String("approval_scope", ev.ApprovalScope))
	}
	if ev.ExitCode != nil {
		attrs = append(attrs, slog.Int("exit_code", *ev.ExitCode))
	}
	if ev.OutputOmitted {
		attrs = append(attrs, slog.Bool("output_omitted", true))
	}
	if ev.CleanupFailed {
		attrs = append(attrs, slog.Bool("cleanup_failed", true))
	}
	return attrs
}

// Subscribe 注册实时审计事件订阅，返回只读通道与取消函数。
func (l *Logger) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 128)
	l.mu.Lock()
	id := l.nextSubID
	l.nextSubID++
	l.subscribers[id] = ch
	l.mu.Unlock()

	cancel := func() {
		l.mu.Lock()
		if sub, ok := l.subscribers[id]; ok {
			delete(l.subscribers, id)
			close(sub)
		}
		l.mu.Unlock()
	}
	return ch, cancel
}

// listLogFiles 按时间从旧到新列出所有按日滚动的审计日志文件。
func (l *Logger) listLogFiles() []string {
	if l == nil || l.baseDir == "" {
		return nil
	}
	entries, err := os.ReadDir(l.baseDir)
	if err != nil {
		return nil
	}
	prefix := l.baseStem + "-"
	var dated []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, l.baseExt) {
			datePart := strings.TrimSuffix(strings.TrimPrefix(name, prefix), l.baseExt)
			if _, err := time.Parse(rollDateLayout, datePart); err == nil {
				dated = append(dated, name)
			}
		}
	}
	sort.Strings(dated)
	files := make([]string, 0, len(dated))
	for _, name := range dated {
		files = append(files, filepath.Join(l.baseDir, name))
	}
	return files
}

// Recent 从按日滚动的审计文件尾部反向流式读取匹配条件的最近事件（按时间从新到旧排列）；
// 未配置审计文件（纯 stderr 模式）时回退读取有界内存环形缓冲（docs/01 & docs/02）。
func (l *Logger) Recent(f Filter) []Event {
	if l == nil {
		return nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = l.defaultQueryLimit
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))
	toolFilter := strings.ToLower(strings.TrimSpace(f.Tool))
	ruleFilter := strings.ToLower(strings.TrimSpace(f.DLPRule))

	if l.baseDir == "" {
		l.mu.RLock()
		defer l.mu.RUnlock()
		if l.memCount == 0 || len(l.memRing) == 0 {
			return nil
		}
		out := make([]Event, 0, min(limit, l.memCount))
		ringLen := len(l.memRing)
		for i := 0; i < l.memCount && len(out) < limit; i++ {
			idx := (l.memHead - 1 - i + ringLen) % ringLen
			ev := l.memRing[idx]
			if matchFilter(ev, f, toolFilter, ruleFilter, q) {
				if len(ev.DLPRules) > 0 {
					ev.DLPRules = append([]string(nil), ev.DLPRules...)
				}
				out = append(out, ev)
			}
		}
		return out
	}

	files := l.listLogFiles()
	if len(files) == 0 {
		return nil
	}

	out := make([]Event, 0, min(limit, 128))

	for i := len(files) - 1; i >= 0 && len(out) < limit; i-- {
		out = appendRecentFromFile(files[i], f, toolFilter, ruleFilter, q, limit, out)
	}
	return out
}

func appendRecentFromFile(path string, f Filter, toolFilter, ruleFilter, lowerQuery string, limit int, out []Event) []Event {
	rf, err := os.Open(path)
	if err != nil {
		return out
	}
	defer rf.Close()

	info, err := rf.Stat()
	if err != nil || info.Size() == 0 {
		return out
	}

	emitLine := func(line []byte) bool {
		ev, ok := parseAuditLine(line)
		if !ok {
			return false
		}
		if !matchFilter(ev, f, toolFilter, ruleFilter, lowerQuery) {
			return false
		}
		out = append(out, ev)
		return len(out) >= limit
	}

	pos := info.Size()
	var carry []byte
	for pos > 0 && len(out) < limit {
		chunkSize := int64(tailReadChunkSize)
		if pos < chunkSize {
			chunkSize = pos
		}
		pos -= chunkSize

		buf := make([]byte, chunkSize)
		n, rerr := rf.ReadAt(buf, pos)
		if n <= 0 {
			if rerr != nil {
				break
			}
			continue
		}
		data := buf[:n]
		if len(carry) > 0 {
			combined := make([]byte, len(data)+len(carry))
			copy(combined, data)
			copy(combined[len(data):], carry)
			data = combined
			carry = nil
		}

		if pos > 0 {
			firstNL := bytes.IndexByte(data, '\n')
			if firstNL < 0 {
				if len(data) <= maxCarryLineBytes {
					carry = append([]byte(nil), data...)
				}
				continue
			}
			carry = append([]byte(nil), data[:firstNL]...)
			data = data[firstNL+1:]
		}

		// 从后向前按行解析，保证最新事件优先返回
		end := len(data)
		for end > 0 && len(out) < limit {
			nl := bytes.LastIndexByte(data[:end], '\n')
			var line []byte
			if nl < 0 {
				line = data[:end]
				end = 0
			} else {
				line = data[nl+1 : end]
				end = nl
			}
			if emitLine(line) {
				break
			}
		}
	}
	return out
}

// Stats 返回累计审计计数快照。
func (l *Logger) Stats() Stats {
	if l == nil {
		return Stats{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return Stats{
		TotalRequests: l.totalCount,
		DeniedCount:   l.deniedCount,
		DLPHits:       l.dlpCount,
	}
}

// ExportJSONL 将滚动审计文件中的全部历史以 JSONL 格式流式导出到指定 Writer（按时间从旧到新）。
func (l *Logger) ExportJSONL(w io.Writer) error {
	return l.ExportFilteredJSONL(w, Filter{})
}

// ExportFilteredJSONL 按条件从滚动审计文件流式导出过滤后的历史（按时间从旧到新）。
func (l *Logger) ExportFilteredJSONL(w io.Writer, f Filter) error {
	if l == nil || l.baseDir == "" {
		return nil
	}
	files := l.listLogFiles()
	if len(files) == 0 {
		return nil
	}

	q := strings.ToLower(strings.TrimSpace(f.Query))
	toolFilter := strings.ToLower(strings.TrimSpace(f.Tool))
	ruleFilter := strings.ToLower(strings.TrimSpace(f.DLPRule))
	enc := json.NewEncoder(w)

	for _, path := range files {
		rf, err := os.Open(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		reader := bufio.NewReaderSize(rf, 64*1024)
		for {
			line, rerr := reader.ReadBytes('\n')
			if len(line) > 0 {
				if ev, ok := parseAuditLine(line); ok && matchFilter(ev, f, toolFilter, ruleFilter, q) {
					if err := enc.Encode(ev); err != nil {
						_ = rf.Close()
						return err
					}
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				_ = rf.Close()
				return rerr
			}
		}
		_ = rf.Close()
	}
	return nil
}

// Close 关闭底层审计文件句柄与所有订阅者通道。
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	for id, ch := range l.subscribers {
		delete(l.subscribers, id)
		close(ch)
	}
	l.mu.Unlock()

	l.writeMu.Lock()
	l.closed = true
	f := l.file
	l.file = nil
	l.stderrLogger = nil
	var err error
	if f != nil {
		err = f.Close()
	}
	l.writeMu.Unlock()
	return err
}

func (l *Logger) loadFileStats() {
	files := l.listLogFiles()
	if len(files) == 0 {
		return
	}
	var total, denied, dlp int64
	for _, path := range files {
		rf, err := os.Open(path)
		if err != nil {
			continue
		}
		reader := bufio.NewReaderSize(rf, 64*1024)
		for {
			line, rerr := reader.ReadBytes('\n')
			if len(line) > 0 {
				if ev, ok := parseAuditLine(line); ok {
					total++
					if ev.Outcome == OutcomeDenied {
						denied++
					}
					if ev.DLPTriggered {
						dlp++
					}
				}
			}
			if rerr != nil {
				break
			}
		}
		_ = rf.Close()
	}
	l.totalCount = total
	l.deniedCount = denied
	l.dlpCount = dlp
}

func parseAuditLine(line []byte) (Event, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return Event{}, false
	}
	var ev Event
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		return Event{}, false
	}
	if ev.Tool == "" && ev.Source == "" && ev.Outcome == "" && ev.Timestamp.IsZero() {
		return Event{}, false
	}
	return ev, true
}

func matchFilter(ev Event, f Filter, toolFilter, ruleFilter, lowerQuery string) bool {
	if toolFilter != "" && !strings.Contains(strings.ToLower(ev.Tool), toolFilter) {
		return false
	}
	if f.Outcome != "" && ev.Outcome != f.Outcome {
		return false
	}
	if f.DLPOnly && !ev.DLPTriggered {
		return false
	}
	if ruleFilter != "" {
		found := false
		for _, r := range ev.DLPRules {
			if strings.EqualFold(r, ruleFilter) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.SourcePrefix != "" && !strings.HasPrefix(ev.Source, f.SourcePrefix) {
		return false
	}
	if lowerQuery != "" {
		matched := strings.Contains(strings.ToLower(ev.Tool), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.Command), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.ExecutionResult), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.ClientRef), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.SessionID), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.GrantType), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.Reason), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.TargetPath), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.DenyReason), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.Source), lowerQuery) ||
			strings.Contains(strings.ToLower(ev.WorkspaceID), lowerQuery)
		if !matched {
			for _, r := range ev.DLPRules {
				if strings.Contains(strings.ToLower(r), lowerQuery) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func sanitizeField(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > maxLen {
		cut := maxLen
		for cut > 0 && (s[cut]&0xc0) == 0x80 {
			cut--
		}
		return s[:cut]
	}
	return s
}
