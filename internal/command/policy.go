package command

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
)

// 稳定机器错误码（与 docs/07-command-execution.md 第 6 节完全一致）。
const (
	CodeFeatureDisabled   = "ERR_FEATURE_DISABLED"
	CodeInsufficientScope = "ERR_INSUFFICIENT_SCOPE"
	CodeReadOnlyMode      = "ERR_READONLY_MODE"
	CodeInvalidParams     = "ERR_INVALID_PARAMS"
	CodeExecNotFound      = "ERR_EXEC_NOT_FOUND"
	CodeExecDenied        = "ERR_EXEC_DENIED"
	CodeApprovalRequired  = "ERR_APPROVAL_REQUIRED"
	CodeApprovalTimeout   = "ERR_APPROVAL_TIMEOUT"
	CodeExecBusy          = "ERR_EXEC_BUSY"
	CodeExecStart         = "ERR_EXEC_START"
	CodeTimeout           = "ERR_TIMEOUT"
	CodeExecCleanup       = "ERR_EXEC_CLEANUP"
	CodeJobNotFound       = "ERR_JOB_NOT_FOUND"
)

// Error 表示面向调用方的安全错误，绝不泄露宿主绝对路径或敏感原文。
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Decision 表示策略评估结果。
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionAsk   Decision = "ask"
	DecisionDeny  Decision = "deny"
)

// ApprovalScope 表示本地审批范围。
type ApprovalScope string

const (
	ApprovalDeny      ApprovalScope = "deny"
	ApprovalOnce      ApprovalScope = "once"
	ApprovalSession   ApprovalScope = "session"
	ApprovalWorkspace ApprovalScope = "workspace"
)

// AuthKind 区分调用来源的鉴权方式。
type AuthKind string

const (
	AuthOAuth       AuthKind = "oauth"
	AuthStaticToken AuthKind = "static_token"
	AuthStdio       AuthKind = "stdio"
	AuthLocalNoAuth AuthKind = "local_no_auth"
	AuthUnknown     AuthKind = "unknown"
)

// Caller 描述发起 run_command 的已验证调用者上下文。
type Caller struct {
	Principal       string
	AuthKind        AuthKind
	Transport       string
	ClientAddr      string
	ClientRef       string
	SessionID       string
	StatefulSession bool // 仅当存在已认证有状态会话（Mcp-Session-Id / SSE / stdio）时为 true
	HasExecScope    bool // OAuth 令牌是否显式携带 mcp:exec
	RequestID       string
}

// JobStatus 表示后台命令任务的当前状态。
type JobStatus string

const (
	JobStatusRunning   JobStatus = "running"
	JobStatusCompleted JobStatus = "completed"
	JobStatusFailed    JobStatus = "failed"
	JobStatusTimedOut  JobStatus = "timed_out"
	JobStatusCancelled JobStatus = "cancelled"
)

// Request 描述单次受控命令执行请求（与 docs/07 第 2 节调用契约对齐）。
type Request struct {
	Workspace  string   `json:"workspace,omitempty"`
	Command    string   `json:"command"`
	Args       []string `json:"args,omitempty"`
	CWD        string   `json:"cwd,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
	Background bool     `json:"background,omitempty"`
	WaitSec    int      `json:"wait_sec,omitempty"`
}

// Result 描述命令执行的结构化安全结果。
type Result struct {
	JobID           string    `json:"job_id,omitempty"`
	Status          JobStatus `json:"status,omitempty"`
	Workspace       string    `json:"workspace"`
	Command         string    `json:"command"`
	CWD             string    `json:"cwd"`
	ExitCode        *int      `json:"exit_code,omitempty"`
	DurationMS      int64     `json:"duration_ms"`
	OutputOmitted   bool      `json:"output_omitted"`
	OutputBytesRead int       `json:"output_bytes_read,omitempty"`
	Stdout          string    `json:"stdout,omitempty"`
	Stderr          string    `json:"stderr,omitempty"`
	ErrorCode       string    `json:"error_code,omitempty"`
	ErrorMessage    string    `json:"error_message,omitempty"`
}

// ExecutableIdentity 记录已解析程序的真实路径与文件指纹，用于启动复核与授权绑定。
type ExecutableIdentity struct {
	Command        string   `json:"command"`
	RealPath       string   `json:"real_path"`
	Size           int64    `json:"size"`
	ModTimeUnix    int64    `json:"mod_time_unix"`
	IsBatchWrapper bool     `json:"is_batch_wrapper,omitempty"`
	PrependArgs    []string `json:"prepend_args,omitempty"`
	ScriptPath     string   `json:"script_path,omitempty"`
	ScriptSize     int64    `json:"script_size,omitempty"`
	ScriptModUnix  int64    `json:"script_mod_time_unix,omitempty"`
}

// Equal 检查两次解析的程序身份是否完全一致。
func (a ExecutableIdentity) Equal(b ExecutableIdentity) bool {
	if !sameHostPath(a.RealPath, b.RealPath) || a.Size != b.Size || a.ModTimeUnix != b.ModTimeUnix {
		return false
	}
	if a.IsBatchWrapper != b.IsBatchWrapper {
		return false
	}
	if !slices.Equal(a.PrependArgs, b.PrependArgs) {
		return false
	}
	if a.ScriptPath != "" || b.ScriptPath != "" {
		return sameHostPath(a.ScriptPath, b.ScriptPath) && a.ScriptSize == b.ScriptSize && a.ScriptModUnix == b.ScriptModUnix
	}
	return true
}

// PolicyDecision 记录策略评估的完整结论。
type PolicyDecision struct {
	Decision       Decision
	EffectiveMode  string
	DecisionSource string
	CanRemember    bool
	Reason         string
}

type argValidatorKind int

const (
	argValExact argValidatorKind = iota
	argValWorkspacePaths
)

// Rule 表示一条已编译的命令匹配规则（用户规则与内置预设共用同一套匹配结构）。
type Rule struct {
	Raw          string
	Command      string
	Args         []string
	Wildcard     bool
	ArgValidator argValidatorKind
}

// ParseRule 将单条规则字符串编译为 Rule。
func ParseRule(raw string) (Rule, error) {
	if err := config.ValidateExecRule(raw); err != nil {
		return Rule{}, err
	}
	tokens := strings.Fields(raw)
	r := Rule{
		Raw:     strings.TrimSpace(raw),
		Command: normalizeCommandKey(tokens[0]),
	}
	if len(tokens) > 1 {
		if tokens[len(tokens)-1] == "*" {
			r.Wildcard = true
			r.Args = tokens[1 : len(tokens)-1]
		} else {
			r.Args = tokens[1:]
		}
	}
	return r, nil
}

// Match 判断规则是否匹配给定程序名与参数数组。
func (r Rule) Match(cmd string, args []string, ws *sandbox.WorkspaceRoot, cwdRel string) bool {
	if normalizeCommandKey(cmd) != r.Command {
		return false
	}
	args = effectiveRuleMatchArgs(r.Command, args)
	if r.Wildcard {
		if len(args) < len(r.Args) {
			return false
		}
		for i, tok := range r.Args {
			if args[i] != tok {
				return false
			}
		}
		return true
	}
	switch r.ArgValidator {
	case argValWorkspacePaths:
		if len(args) < len(r.Args) {
			return false
		}
		for i, tok := range r.Args {
			if args[i] != tok {
				return false
			}
		}
		for _, extra := range args[len(r.Args):] {
			if !isSafeWorkspaceRelPath(extra, ws, cwdRel) {
				return false
			}
		}
		return true
	default:
		if len(args) != len(r.Args) {
			return false
		}
		for i, tok := range r.Args {
			if args[i] != tok {
				return false
			}
		}
		return true
	}
}

// builtinPresetSpec 声明式内置预设条目（数据驱动，与用户规则共用同一套匹配引擎）。
type builtinPresetSpec struct {
	rule         string
	argValidator argValidatorKind
}

// builtinAutoAllowPresets 对应 docs/07 第 3 节 9 大生态的自动执行预设表。
var builtinAutoAllowPresets = []builtinPresetSpec{
	// Git（只读查询支持常用参数；git branch 仅精确只读形式，避免放行 git branch -D）
	{rule: "git status *"},
	{rule: "git diff *"},
	{rule: "git log *"},
	{rule: "git show *"},
	{rule: "git branch"},
	{rule: "git branch --show-current"},
	{rule: "git rev-parse *"},

	// Go
	{rule: "go version"},
	{rule: "go env *"},
	{rule: "go list *"},
	{rule: "go test *"},
	{rule: "go build *"},
	{rule: "go vet *"},
	{rule: "go fmt *"},
	{rule: "gofmt -l", argValidator: argValWorkspacePaths},
	{rule: "golangci-lint *"},

	// Node / TS / Deno / Biome / Vitest / Jest / Vite / ESLint / Prettier
	{rule: "npm --version"},
	{rule: "npm -v"},
	{rule: "npm test *"},
	{rule: "npm run *"},
	{rule: "pnpm --version"},
	{rule: "pnpm test *"},
	{rule: "pnpm run *"},
	{rule: "yarn --version"},
	{rule: "yarn test *"},
	{rule: "yarn run *"},
	{rule: "yarn build *"},
	{rule: "yarn lint *"},
	{rule: "yarn typecheck *"},
	{rule: "bun --version"},
	{rule: "bun test *"},
	{rule: "bun run *"},
	{rule: "deno --version"},
	{rule: "deno test *"},
	{rule: "deno check *"},
	{rule: "deno lint *"},
	{rule: "deno fmt *"},
	{rule: "tsc *"},
	{rule: "vite *"},
	{rule: "vitest *"},
	{rule: "jest *"},
	{rule: "eslint *"},
	{rule: "prettier *"},
	{rule: "biome *"},

	// Python
	{rule: "pytest *"},
	{rule: "ruff *"},
	{rule: "mypy *"},
	{rule: "uv --version"},
	{rule: "uv run pytest *"},
	{rule: "uv run ruff *"},
	{rule: "uv run mypy *"},
	{rule: "poetry --version"},
	{rule: "poetry run pytest *"},
	{rule: "poetry run ruff *"},
	{rule: "poetry run mypy *"},

	// Rust
	{rule: "rustc --version"},
	{rule: "cargo --version"},
	{rule: "cargo check *"},
	{rule: "cargo test *"},
	{rule: "cargo build *"},
	{rule: "cargo clippy *"},
	{rule: "cargo fmt *"},
	{rule: "cargo doc *"},

	// Java / Kotlin
	{rule: "java -version"},
	{rule: "javac -version"},
	{rule: "mvn --version"},
	{rule: "mvn test *"},
	{rule: "mvn compile *"},
	{rule: "mvn verify *"},
	{rule: "gradle --version"},
	{rule: "gradle test *"},
	{rule: "gradle check *"},
	{rule: "gradle build *"},

	// C / C++ / Make
	{rule: "cmake --version"},
	{rule: "cmake --build *"},
	{rule: "ctest *"},
	{rule: "ninja *"},
	{rule: "make --version"},

	// .NET / C#
	{rule: "dotnet --version"},
	{rule: "dotnet test *"},
	{rule: "dotnet build *"},
	{rule: "dotnet format *"},

	// Swift / Dart / Flutter / PHP / Ruby
	{rule: "swift --version"},
	{rule: "swift test *"},
	{rule: "swift build *"},
	{rule: "dart --version"},
	{rule: "dart test *"},
	{rule: "dart analyze *"},
	{rule: "dart format *"},
	{rule: "flutter --version"},
	{rule: "flutter test *"},
	{rule: "flutter build *"},
	{rule: "flutter analyze *"},
	{rule: "phpunit *"},
	{rule: "bundle exec rspec *"},

	// Container / Cloud (read-only)
	{rule: "docker --version"},
	{rule: "docker ps *"},
	{rule: "docker images *"},
	{rule: "kubectl version --client"},
}

// builtinAlwaysAskPresets 是 L1 强确认预设表（外发发布、破坏性丢数据、工作区外全局安装）。
// 无论在 development 还是 trusted 模式下均优先于允许规则并强制每次确认（不可记住）。
var builtinAlwaysAskPresets = []string{
	// Git（远端推送、重写历史或丢弃工作区数据）
	"git push *",
	"git reset *",
	"git clean *",
	"git rebase *",

	// 远端发布 / 部署
	"npm publish *",
	"cargo publish *",
	"mvn deploy *",
	"gradle publish *",
	"dotnet nuget push *",

	// 工作区外全局安装
	"go install *",
	"cargo install *",
	"cmake --install *",
}

// builtinDevAskPresets 是 L2 开发模式确认预设表（联网依赖安装、远端拉取/合并、显式运行与代码生成）。
// 仅在 development 模式下触发每次确认，可被显式 allow 规则覆盖，在 trusted 模式下默认自动放行。
var builtinDevAskPresets = []string{
	// Git（远端拉取与跨分支合并/检出）
	"git pull *",
	"git fetch *",
	"git checkout *",
	"git merge *",

	// Go
	"go get *",
	"go generate *",
	"go run *",

	// Node / TS
	"npm install *",
	"npm ci *",
	"pnpm install *",
	"pnpm add *",
	"yarn install *",
	"yarn add *",
	"bun install *",
	"bun add *",

	// Python
	"pip install *",
	"uv sync *",
	"uv add *",
	"poetry install *",
	"poetry add *",

	// Rust
	"cargo add *",
	"cargo update *",

	// Java / Kotlin
	"mvn install *",

	// .NET / C#
	"dotnet add *",
	"dotnet restore *",

	// Swift / Dart / Flutter / PHP / Ruby
	"swift package update *",
	"dart pub get *",
	"flutter pub get *",
	"composer install *",
	"bundle install *",
}

// forbiddenExecutables 禁止直接请求的 Shell、通用脚本解释器、提权程序与批处理包装器。
var forbiddenExecutables = map[string]struct{}{
	// Shells
	"sh": {}, "bash": {}, "zsh": {}, "fish": {}, "dash": {}, "ash": {},
	"csh": {}, "tcsh": {}, "ksh": {}, "cmd": {}, "powershell": {}, "pwsh": {}, "wsl": {},
	// Script interpreters
	"python": {}, "python2": {}, "python3": {}, "pythonw": {}, "pythonw2": {}, "pythonw3": {}, "py": {},
	"node": {}, "perl": {}, "ruby": {}, "php": {}, "lua": {},
	"awk": {}, "gawk": {}, "mawk": {}, "nawk": {}, "sed": {},
	"osascript": {}, "wscript": {}, "cscript": {}, "mshta": {},
	// Privilege escalation & generic command launchers
	"sudo": {}, "su": {}, "doas": {}, "pkexec": {}, "runas": {}, "gsudo": {},
	"env": {}, "xargs": {}, "nohup": {}, "timeout": {}, "stdbuf": {}, "setsid": {},
	"chroot": {}, "nsenter": {},
}

// forbiddenExtensions Windows 批处理与脚本包装扩展名（禁止自动改走 cmd /c）。
var forbiddenExtensions = []string{".cmd", ".bat", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".com"}

// forbiddenInterpreterPrefixes 拦截带版本号的脚本解释器与 Shell（如 python3.12、ruby3.2、php8.3、node20）。
var forbiddenInterpreterPrefixes = []string{
	"python", "pythonw", "ruby", "php", "perl", "node", "lua", "bash", "zsh", "ksh", "pwsh",
}

func isForbiddenExecutable(base string) bool {
	key := strings.ToLower(strings.TrimSpace(base))
	if _, banned := forbiddenExecutables[key]; banned {
		return true
	}
	for _, prefix := range forbiddenInterpreterPrefixes {
		if strings.HasPrefix(key, prefix) && len(key) > len(prefix) {
			rest := key[len(prefix):]
			if rest[0] >= '0' && rest[0] <= '9' {
				allVer := true
				for i := 0; i < len(rest); i++ {
					c := rest[i]
					if !((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
						allVer = false
						break
					}
				}
				if allVer {
					return true
				}
			}
		}
	}
	return false
}

// Grant 表示一条精确绑定的会话授权或工作区长期授权。
type Grant struct {
	ID            string             `json:"id"`
	Scope         ApprovalScope      `json:"scope"`
	CallerKey     string             `json:"caller_key"`
	WorkspaceID   string             `json:"workspace_id"`
	WorkspaceRoot string             `json:"workspace_root"`
	CWD           string             `json:"cwd"`
	Mode          string             `json:"mode"`
	Executable    ExecutableIdentity `json:"executable"`
	Args          []string           `json:"args"`
	CreatedAt     time.Time          `json:"created_at"`
}

func (g Grant) matches(callerKey, wsID, wsRoot, cwd, mode string, execID ExecutableIdentity, args []string) bool {
	if g.CallerKey != callerKey || g.WorkspaceID != wsID || !sameHostPath(g.WorkspaceRoot, wsRoot) {
		return false
	}
	if g.CWD != cwd || g.Mode != mode {
		return false
	}
	if !g.Executable.Equal(execID) {
		return false
	}
	return slices.Equal(g.Args, args)
}

type workspacePolicy struct {
	enabled bool
	mode    string
	root    string
	allow   []Rule
	ask     []Rule
	deny    []Rule
}

// PolicyEngine 负责规则编译、程序来源解析、参数校验、四级优先级决策与授权记忆管理。
type PolicyEngine struct {
	cfg             config.ExecConfig
	globalAllow     []Rule
	globalAsk       []Rule
	globalDeny      []Rule
	workspaces      map[string]*workspacePolicy
	workspaceRoots  []string
	autoAllowPreset []Rule
	alwaysAskPreset []Rule
	devAskPreset    []Rule
	dlp             *dlp.Engine
	audit           *audit.Logger
	grantsPath      string

	mu              sync.RWMutex
	sessionGrants   map[string][]Grant // sessionKey -> grants
	workspaceGrants []Grant
}

// SetAuditLogger 绑定审计记录器，用于记录授权保存与撤销等管理事件。
func (p *PolicyEngine) SetAuditLogger(l *audit.Logger) {
	p.mu.Lock()
	p.audit = l
	p.mu.Unlock()
}

// NewPolicyEngine 按配置预编译全局规则、工作区规则与内置 9 大生态预设，并加载可选持久化授权文件。
func NewPolicyEngine(cfg config.Config, dlpEng *dlp.Engine, grantsPath string) (*PolicyEngine, error) {
	p := &PolicyEngine{
		cfg:           cfg.Exec,
		workspaces:    make(map[string]*workspacePolicy, len(cfg.Workspaces)),
		dlp:           dlpEng,
		grantsPath:    strings.TrimSpace(grantsPath),
		sessionGrants: make(map[string][]Grant),
	}

	var err error
	if p.globalAllow, err = compileRules(cfg.Exec.Allow); err != nil {
		return nil, fmt.Errorf("exec.allow: %w", err)
	}
	if p.globalAsk, err = compileRules(cfg.Exec.Ask); err != nil {
		return nil, fmt.Errorf("exec.ask: %w", err)
	}
	if p.globalDeny, err = compileRules(cfg.Exec.Deny); err != nil {
		return nil, fmt.Errorf("exec.deny: %w", err)
	}

	for _, spec := range builtinAutoAllowPresets {
		r, err := ParseRule(spec.rule)
		if err != nil {
			return nil, fmt.Errorf("builtin auto preset %q: %w", spec.rule, err)
		}
		r.ArgValidator = spec.argValidator
		p.autoAllowPreset = append(p.autoAllowPreset, r)
	}
	for _, raw := range builtinAlwaysAskPresets {
		r, err := ParseRule(raw)
		if err != nil {
			return nil, fmt.Errorf("builtin ask preset %q: %w", raw, err)
		}
		p.alwaysAskPreset = append(p.alwaysAskPreset, r)
	}
	for _, raw := range builtinDevAskPresets {
		r, err := ParseRule(raw)
		if err != nil {
			return nil, fmt.Errorf("builtin dev ask preset %q: %w", raw, err)
		}
		p.devAskPreset = append(p.devAskPreset, r)
	}

	defaultMode := cfg.Exec.Mode
	if defaultMode == "" {
		defaultMode = config.ExecModeRestricted
	}
	for _, ws := range cfg.EnabledWorkspaces() {
		var wsRootCanon string
		if canon, err := config.CanonicalizeRootPath(ws.Path); err == nil {
			wsRootCanon = canon
			p.workspaceRoots = append(p.workspaceRoots, canon)
		}
		mode := strings.TrimSpace(ws.ExecMode)
		if mode == "" {
			mode = defaultMode
		}
		wp := &workspacePolicy{
			enabled: ws.ExecEnabled,
			mode:    mode,
			root:    wsRootCanon,
		}
		if wp.allow, err = compileRules(ws.ExecAllow); err != nil {
			return nil, fmt.Errorf("workspace %q exec_allow: %w", ws.ID, err)
		}
		if wp.ask, err = compileRules(ws.ExecAsk); err != nil {
			return nil, fmt.Errorf("workspace %q exec_ask: %w", ws.ID, err)
		}
		if wp.deny, err = compileRules(ws.ExecDeny); err != nil {
			return nil, fmt.Errorf("workspace %q exec_deny: %w", ws.ID, err)
		}
		p.workspaces[ws.ID] = wp
	}

	if p.grantsPath != "" {
		if err := p.loadWorkspaceGrants(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load workspace grants: %w", err)
		}
	}

	return p, nil
}

func compileRules(raws []string) ([]Rule, error) {
	out := make([]Rule, 0, len(raws))
	for _, raw := range raws {
		r, err := ParseRule(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// CheckCallerAuthorization 校验调用者是否具备独立执行权（与 docs/07 第 3 节表格一致）。
func (p *PolicyEngine) CheckCallerAuthorization(caller Caller) error {
	switch caller.AuthKind {
	case AuthOAuth:
		if !caller.HasExecScope {
			return &Error{Code: CodeInsufficientScope, Message: "OAuth token lacks required scope mcp:exec"}
		}
		return nil
	case AuthStaticToken:
		if !p.cfg.AllowStaticToken {
			return &Error{Code: CodeInsufficientScope, Message: "static bearer token is not authorized for command execution (exec.allow_static_token is false)"}
		}
		return nil
	case AuthStdio:
		if !p.cfg.AllowStdio {
			return &Error{Code: CodeInsufficientScope, Message: "stdio command execution is disabled (exec.allow_stdio is false)"}
		}
		return nil
	case AuthLocalNoAuth, AuthUnknown:
		return &Error{Code: CodeInsufficientScope, Message: "unauthenticated or local no-auth requests cannot execute commands"}
	default:
		return &Error{Code: CodeInsufficientScope, Message: "caller is not authorized for command execution"}
	}
}

// ValidateCommandName 校验 command 字段仅包含合法裸程序名，拒绝路径、空白、控制字符、Shell 与脚本解释器。
func ValidateCommandName(raw string) (string, error) {
	if raw == "" {
		return "", &Error{Code: CodeInvalidParams, Message: "command is required"}
	}
	if strings.TrimSpace(raw) != raw {
		return "", &Error{Code: CodeInvalidParams, Message: "command must not contain leading or trailing whitespace"}
	}
	for _, r := range raw {
		if r == 0 || r < 0x20 || r == 0x7f || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return "", &Error{Code: CodeInvalidParams, Message: "command must be a bare program name without whitespace or control characters"}
		}
	}
	if strings.ContainsAny(raw, `/\`) || filepath.VolumeName(raw) != "" || raw == "." || raw == ".." {
		return "", &Error{Code: CodeInvalidParams, Message: "command must be a bare program name without path separators"}
	}
	lower := strings.ToLower(raw)
	for _, ext := range forbiddenExtensions {
		if strings.HasSuffix(lower, ext) {
			return "", &Error{Code: CodeExecDenied, Message: "batch or script wrapper executables are not allowed"}
		}
	}
	base := normalizeCommandKey(raw)
	if isForbiddenExecutable(base) {
		return "", &Error{Code: CodeExecDenied, Message: fmt.Sprintf("command %q is forbidden for direct execution", raw)}
	}
	return raw, nil
}

// ValidateArgs 校验参数数量、长度、NUL、路径越界/黑名单与敏感内容。
func (p *PolicyEngine) ValidateArgs(args []string, ws *sandbox.WorkspaceRoot, cwdRel string) error {
	if len(args) > config.DefaultExecMaxArgs {
		return &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("too many arguments (max %d)", config.DefaultExecMaxArgs)}
	}
	for i, arg := range args {
		if len(arg) > config.DefaultExecMaxArgBytes {
			return &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("argument %d exceeds maximum size of %d bytes", i, config.DefaultExecMaxArgBytes)}
		}
		if strings.ContainsRune(arg, 0) {
			return &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("argument %d contains NUL byte", i)}
		}
		if p.dlp != nil && arg != "" {
			if res := p.dlp.ScanBytes([]byte(arg)); res.Summary.Triggered {
				return &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("argument %d contains sensitive content", i)}
			}
		}
		if err := validateArgPathSafety(arg, ws, cwdRel); err != nil {
			return &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("argument %d: %v", i, err)}
		}
	}
	return nil
}

// validateArgPathSafety 检查参数中显式出现的路径片段，防止越界或触及黑名单。
func validateArgPathSafety(arg string, ws *sandbox.WorkspaceRoot, cwdRel string) error {
	return validateArgPathSafetyDepth(arg, ws, cwdRel, 0)
}

func validateArgPathSafetyDepth(arg string, ws *sandbox.WorkspaceRoot, cwdRel string, depth int) error {
	if arg == "" || ws == nil || depth > 4 {
		return nil
	}
	candidate := arg
	if strings.HasPrefix(candidate, "-") {
		// 提取 --flag=value 形式的 value，以及 -C/path、-f../x 等紧贴短选项值
		if eq := strings.IndexByte(candidate, '='); eq > 0 && eq < len(candidate)-1 {
			candidate = candidate[eq+1:]
		} else if !strings.HasPrefix(candidate, "--") && len(candidate) > 2 {
			attached := candidate[2:]
			if strings.ContainsAny(attached, `/\:._@`) {
				candidate = attached
			} else {
				return nil
			}
		} else {
			return nil
		}
	}
	// 处理 @file 响应文件语法（含独立 @file 以及 --flag=@file / -f@file）
	if strings.HasPrefix(candidate, "@") && len(candidate) > 1 {
		candidate = candidate[1:]
	}
	if candidate == "" {
		return nil
	}
	// 仅放过明确的 http(s) URL，禁止 file:// 等本地 URI 绕过
	lowerCand := strings.ToLower(candidate)
	if strings.HasPrefix(lowerCand, "http://") || strings.HasPrefix(lowerCand, "https://") {
		return nil
	}
	if strings.HasPrefix(lowerCand, "file://") {
		return errors.New("file:// URIs are not allowed in arguments")
	}
	// 检查绝对路径、盘符、UNC、Windows 单反斜杠盘根相对路径或上跳段
	if filepath.IsAbs(candidate) || filepath.VolumeName(candidate) != "" || strings.HasPrefix(candidate, `\`) || strings.HasPrefix(candidate, "/") {
		return errors.New("absolute paths are not allowed in arguments")
	}
	// 拦截 Git 对象路径语法（如 HEAD:.env、:0:.ssh/id_rsa、HEAD:.env..HEAD~1:.env）绕过黑名单与路径越界检查
	if colon := strings.IndexByte(candidate, ':'); colon >= 0 && !strings.HasPrefix(candidate[colon:], "://") {
		if strings.Contains(candidate, "..") {
			for _, part := range strings.Split(candidate, "..") {
				if part != "" && strings.Contains(part, ":") {
					if err := validateArgPathSafetyDepth(part, ws, cwdRel, depth+1); err != nil {
						return err
					}
				}
			}
		}
		if after := candidate[colon+1:]; after != "" {
			if err := validateArgPathSafetyDepth(after, ws, cwdRel, depth+1); err != nil {
				return err
			}
		}
	}
	norm := strings.ReplaceAll(candidate, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return errors.New("parent directory traversal ('..') is not allowed in arguments")
		}
	}
	// 同时按工作区根与当前相对工作目录检查黑名单（含顶层裸文件名与未规范化 ./ 段）
	trimmed := strings.TrimSuffix(norm, "/...")
	trimmed = path.Clean(trimmed)
	trimmed = strings.TrimPrefix(trimmed, "./")
	if trimmed != "" && trimmed != "." && trimmed != "..." {
		if hit, _ := ws.IsBlacklisted(trimmed); hit {
			return errors.New("argument references a blacklisted path")
		}
		if joined := joinWorkspaceRel(cwdRel, trimmed); joined != trimmed {
			if hit, _ := ws.IsBlacklisted(joined); hit {
				return errors.New("argument references a blacklisted path")
			}
		}
	}
	return nil
}

// workspaceStandardBinRelDirs 定义允许在 development/trusted 模式下扫描的项目标准本地工具目录。
var workspaceStandardBinRelDirs = []string{
	filepath.Join("node_modules", ".bin"),
	filepath.Join(".venv", "Scripts"),
	filepath.Join(".venv", "bin"),
	filepath.Join("venv", "Scripts"),
	filepath.Join("venv", "bin"),
	filepath.Join("vendor", "bin"),
}

// workspaceLocalBinDirs 返回当前工作区允许扫描的标准本地工具目录（均已做 EvalSymlinks 且严格限制在工作区根内）。
// 仅在 development / trusted 模式且开启 allow_workspace_bins 时生效，绝不在 restricted 模式启用。
func (p *PolicyEngine) workspaceLocalBinDirs(wsID string) (wsRoot string, binDirs []string) {
	if wsID == "" || !p.cfg.ShouldAllowWorkspaceBins() {
		return "", nil
	}
	wp, ok := p.workspaces[wsID]
	if !ok || wp.root == "" {
		return "", nil
	}
	if wp.mode != config.ExecModeDevelopment && wp.mode != config.ExecModeTrusted {
		return "", nil
	}
	seen := make(map[string]struct{}, len(workspaceStandardBinRelDirs))
	for _, rel := range workspaceStandardBinRelDirs {
		cand := filepath.Join(wp.root, rel)
		realDir, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		realDir = filepath.Clean(realDir)
		info, err := os.Stat(realDir)
		if err != nil || !info.IsDir() {
			continue
		}
		if !isSubpath(wp.root, realDir) {
			continue
		}
		key := realDir
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		binDirs = append(binDirs, realDir)
	}
	return wp.root, binDirs
}

func normalizeHostPathKey(p string) string {
	clean := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

// WorkspaceLocalBinDirs 返回当前工作区允许扫描的标准本地工具目录列表（外部只读视图，供子进程 PATH 拼接）。
func (p *PolicyEngine) WorkspaceLocalBinDirs(wsID string) []string {
	_, dirs := p.workspaceLocalBinDirs(wsID)
	return dirs
}

// batchWrapperPathUnsafeChars 允许 '(' 与 ')'（兼容 C:\Program Files (x86)\...），并补充 Ctrl+Z (\x1a)。
const batchWrapperPathUnsafeChars = "&|<>^%!\"`;\r\n\x00\x1a"

// batchWrapperArgUnsafeChars 定义 Windows cmd.exe 参数注入高危元字符集合（禁用 () 并补充 \x1a）。
const batchWrapperArgUnsafeChars = "&|<>^%!\"();`\r\n\x00\x1a"

func hasBatchWrapperPathUnsafeChars(s string) bool {
	return strings.ContainsAny(s, batchWrapperPathUnsafeChars)
}

func hasBatchWrapperUnsafeChars(s string) bool {
	return strings.ContainsAny(s, batchWrapperArgUnsafeChars)
}

// validateBatchWrapperArgs 是 Windows .cmd/.bat 包装器执行前的元字符防火墙，
// 严格拒绝任何可触发 cmd.exe 命令拼接、重定向、转义或延迟变量展开的参数。
func validateBatchWrapperArgs(args []string) error {
	for i, arg := range args {
		if hasBatchWrapperUnsafeChars(arg) {
			return &Error{
				Code:    CodeExecDenied,
				Message: fmt.Sprintf("argument %d contains forbidden cmd.exe metacharacter for batch wrapper execution", i),
			}
		}
	}
	return nil
}

func isInsideAnyDir(dirs []string, target string) bool {
	for _, d := range dirs {
		if sameHostPath(d, target) || isSubpath(d, target) {
			return true
		}
	}
	return false
}

func hasForbiddenExtension(lowerPath string) bool {
	for _, ext := range forbiddenExtensions {
		if strings.HasSuffix(lowerPath, ext) {
			return true
		}
	}
	return false
}

// ResolveExecutable 仅从管理员信任且位于工作区之外的目录解析程序，拒绝歧义与工作区内程序。
func (p *PolicyEngine) ResolveExecutable(cmd string) (ExecutableIdentity, error) {
	return p.ResolveExecutableForWorkspace("", cmd)
}

// ResolveExecutableForWorkspace 按指定工作区的生效执行模式，依 4 级安全顺序解析可执行程序：
//   - Tier 1：外部受信目录中的原生可执行文件（优先于工作区 bin，防止仓库通过 node_modules/.bin 劫持系统命令）
//   - Tier 2（Windows）：受信目录中的受控 Node CLI 桥接（直连 node.exe <entry.js>，零 cmd.exe）
//   - Tier 3（development/trusted 且开启 allow_workspace_bins）：工作区标准本地 bin 目录中的原生可执行文件
//   - Tier 4（Windows 且 development/trusted）：受元字符防火墙保护的 .cmd / .bat 包装器兜底解析
func (p *PolicyEngine) ResolveExecutableForWorkspace(wsID, cmd string) (ExecutableIdentity, error) {
	if _, err := ValidateCommandName(cmd); err != nil {
		return ExecutableIdentity{}, err
	}
	mode := p.WorkspaceMode(wsID)
	dirs := p.EffectiveToolDirsForWorkspace(wsID)
	wsRoot, wsBinDirs := p.workspaceLocalBinDirs(wsID)
	if len(dirs) == 0 && len(wsBinDirs) == 0 {
		return ExecutableIdentity{}, &Error{Code: CodeExecNotFound, Message: "no trusted tool directories configured or available"}
	}

	cwdCanon, _ := os.Getwd()
	if cwdCanon != "" {
		if realCWD, err := filepath.EvalSymlinks(cwdCanon); err == nil {
			cwdCanon = filepath.Clean(realCWD)
		}
	}

	cleanTrustedDirs := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		cleanDir := filepath.Clean(dir)
		if !filepath.IsAbs(cleanDir) {
			continue
		}
		if realDir, err := filepath.EvalSymlinks(cleanDir); err == nil {
			cleanDir = filepath.Clean(realDir)
		}
		if cwdCanon != "" && sameHostPath(cleanDir, cwdCanon) {
			continue
		}
		if p.overlapsWorkspace(cleanDir) {
			continue
		}
		cleanTrustedDirs = append(cleanTrustedDirs, cleanDir)
	}

	candidates := candidateFilenames(cmd)

	customDirKeys := make(map[string]struct{}, len(p.cfg.ToolDirs))
	for _, rawDir := range p.cfg.ToolDirs {
		s := strings.TrimSpace(rawDir)
		if s == "" {
			continue
		}
		cleanCustom := filepath.Clean(s)
		if realCustom, err := filepath.EvalSymlinks(cleanCustom); err == nil {
			cleanCustom = filepath.Clean(realCustom)
		}
		customDirKeys[normalizeHostPathKey(cleanCustom)] = struct{}{}
	}

	// Tier 1: 外部受信目录中的原生可执行文件
	var matches []ExecutableIdentity
	customMatches := 0
	seenReal := make(map[string]struct{})
	for _, cleanDir := range cleanTrustedDirs {
		_, isCustomDir := customDirKeys[normalizeHostPathKey(cleanDir)]
		for _, cand := range candidates {
			full := filepath.Join(cleanDir, cand)
			realPath, err := filepath.EvalSymlinks(full)
			if err != nil {
				continue
			}
			realPath = filepath.Clean(realPath)
			if p.overlapsWorkspace(realPath) {
				continue
			}
			// Unix 的 npm/npx 通常是指向带可执行位的 Node CLI 入口的符号链接。
			nodeCLI := runtime.GOOS != "windows" && ((cmd == "npm" && filepath.Base(realPath) == "npm-cli.js") ||
				(cmd == "npx" && filepath.Base(realPath) == "npx-cli.js"))
			if !nodeCLI && hasForbiddenExtension(strings.ToLower(realPath)) {
				continue
			}
			// 拒绝符号链接指向被禁止的 Shell/解释器目标
			if isForbiddenExecutable(normalizeCommandKey(filepath.Base(realPath))) {
				continue
			}

			info, err := os.Stat(realPath)
			if err != nil || info.IsDir() || !info.Mode().IsRegular() {
				continue
			}
			if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
				continue
			}

			key := normalizeHostPathKey(realPath)
			if _, dup := seenReal[key]; dup {
				continue
			}
			seenReal[key] = struct{}{}
			if isCustomDir {
				customMatches++
			}
			matches = append(matches, ExecutableIdentity{
				Command:     cmd,
				RealPath:    realPath,
				Size:        info.Size(),
				ModTimeUnix: info.ModTime().UnixNano(),
			})
		}
	}
	if len(matches) > 0 {
		if customMatches > 1 {
			return ExecutableIdentity{}, &Error{Code: CodeExecNotFound, Message: fmt.Sprintf("ambiguous executable %q matched multiple custom tool directories", cmd)}
		}
		// 唯一自定义工具目录命中时优先于系统默认目录（docs/05：显式 exec.tool_dirs 优先）
		if customMatches == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			// 仅使用自定义白名单（关闭系统默认目录）或处于 restricted 模式且无自定义命中时严格拒绝默认目录间歧义；
			// 在 development / trusted 模式且启用系统默认目录时，按目录顺序选用首个命中。
			if !p.cfg.ShouldUseDefaultToolDirs() || (mode != config.ExecModeDevelopment && mode != config.ExecModeTrusted) {
				return ExecutableIdentity{}, &Error{Code: CodeExecNotFound, Message: fmt.Sprintf("ambiguous executable %q matched multiple trusted tool directories", cmd)}
			}
		}
		return matches[0], nil
	}

	// Tier 2 (Windows): 直连 node.exe <entry.js>（零 cmd.exe）
	if runtime.GOOS == "windows" {
		if bridged, ok := p.resolveWindowsNodeCLI(cmd, cleanTrustedDirs); ok {
			return bridged, nil
		}
	}

	// Tier 3 (development/trusted 且开启 allow_workspace_bins): 工作区标准本地 bin 目录中的原生可执行文件
	if len(wsBinDirs) > 0 {
		for _, binDir := range wsBinDirs {
			for _, cand := range candidates {
				full := filepath.Join(binDir, cand)
				realPath, err := filepath.EvalSymlinks(full)
				if err != nil {
					continue
				}
				realPath = filepath.Clean(realPath)
				// 真实路径必须位于当前工作区内部，或位于任一外部受信目录内部（防止符号链接逃逸）
				inWS := isSubpath(wsRoot, realPath)
				inTrusted := !p.overlapsWorkspace(realPath) && isInsideAnyDir(cleanTrustedDirs, realPath)
				if !inWS && !inTrusted {
					continue
				}
				// 指向外部受信目录的符号链接必须同名，防止异名劫持（如 pytest -> System32/certutil.exe）
				if !inWS && normalizeCommandKey(filepath.Base(realPath)) != normalizeCommandKey(cmd) {
					continue
				}
				// 仅在 Windows 上拦截批处理/WSH 脚本扩展名；类 Unix 下 node_modules/.bin/* 软链指向带 +x shebang 的 .js 是标准形态
				if runtime.GOOS == "windows" && hasForbiddenExtension(strings.ToLower(realPath)) {
					continue
				}
				if isForbiddenExecutable(normalizeCommandKey(filepath.Base(realPath))) {
					continue
				}
				info, err := os.Stat(realPath)
				if err != nil || info.IsDir() || !info.Mode().IsRegular() {
					continue
				}
				if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
					continue
				}
				return ExecutableIdentity{
					Command:     cmd,
					RealPath:    realPath,
					Size:        info.Size(),
					ModTimeUnix: info.ModTime().UnixNano(),
				}, nil
			}
		}
	}

	// Tier 4 (Windows 且 development/trusted): 安全 .cmd / .bat 包装器兜底解析
	if runtime.GOOS == "windows" && (mode == config.ExecModeDevelopment || mode == config.ExecModeTrusted) &&
		!strings.HasSuffix(strings.ToLower(cmd), ".exe") {
		if id, ok := resolveBatchWrapperInDirs(cmd, cleanTrustedDirs, func(rp string) bool {
			return !p.overlapsWorkspace(rp) && isInsideAnyDir(cleanTrustedDirs, rp)
		}); ok {
			return id, nil
		}
		if len(wsBinDirs) > 0 {
			if id, ok := resolveBatchWrapperInDirs(cmd, wsBinDirs, func(rp string) bool {
				return isSubpath(wsRoot, rp)
			}); ok {
				return id, nil
			}
		}
	}

	return ExecutableIdentity{}, &Error{Code: CodeExecNotFound, Message: fmt.Sprintf("executable %q not found in trusted tool directories", cmd)}
}

func resolveBatchWrapperInDirs(cmd string, searchDirs []string, validateBoundary func(realPath string) bool) (ExecutableIdentity, bool) {
	batchCandidates := []string{cmd + ".cmd", cmd + ".bat"}
	for _, dir := range searchDirs {
		for _, cand := range batchCandidates {
			full := filepath.Join(dir, cand)
			realPath, err := filepath.EvalSymlinks(full)
			if err != nil {
				continue
			}
			realPath = filepath.Clean(realPath)
			lowerReal := strings.ToLower(realPath)
			if !strings.HasSuffix(lowerReal, ".cmd") && !strings.HasSuffix(lowerReal, ".bat") {
				continue
			}
			baseNoExt := strings.ToLower(filepath.Base(realPath))
			baseNoExt = strings.TrimSuffix(baseNoExt, ".cmd")
			baseNoExt = strings.TrimSuffix(baseNoExt, ".bat")
			if isForbiddenExecutable(normalizeCommandKey(baseNoExt)) {
				continue
			}
			if hasBatchWrapperPathUnsafeChars(realPath) {
				continue
			}
			if validateBoundary != nil && !validateBoundary(realPath) {
				continue
			}
			info, err := os.Stat(realPath)
			if err != nil || info.IsDir() || !info.Mode().IsRegular() {
				continue
			}
			return ExecutableIdentity{
				Command:        cmd,
				RealPath:       realPath,
				Size:           info.Size(),
				ModTimeUnix:    info.ModTime().UnixNano(),
				IsBatchWrapper: true,
			}, true
		}
	}
	return ExecutableIdentity{}, false
}

// windowsNodeCLIScripts 定义 Windows 下允许通过原生 node.exe 直接执行的受控 Node CLI 入口脚本，
// 彻底绕开 .cmd 批处理包装与 cmd.exe /c，避免 Shell 元字符注入。
var windowsNodeCLIScripts = map[string][]string{
	"npm": {
		filepath.Join("node_modules", "npm", "bin", "npm-cli.js"),
	},
	"npx": {
		filepath.Join("node_modules", "npm", "bin", "npx-cli.js"),
	},
	"corepack": {
		filepath.Join("node_modules", "corepack", "dist", "corepack.js"),
	},
	"pnpm": {
		filepath.Join("node_modules", "pnpm", "bin", "pnpm.cjs"),
		filepath.Join("node_modules", "corepack", "shims", "pnpm.cjs"),
	},
	"yarn": {
		filepath.Join("node_modules", "yarn", "bin", "yarn.js"),
		filepath.Join("node_modules", "corepack", "shims", "yarn.cjs"),
	},
	"tsc": {
		filepath.Join("node_modules", "typescript", "bin", "tsc"),
	},
}

// resolveWindowsNodeCLI 在 Windows 上将受控 Node CLI 命令安全解析为「原生 node.exe + 官方 JS 入口脚本」，
// 不依赖 .cmd/.bat 包装器，也不放行对 node 解释器的直接调用。
func (p *PolicyEngine) resolveWindowsNodeCLI(cmd string, cleanTrustedDirs []string) (ExecutableIdentity, bool) {
	relScripts, ok := windowsNodeCLIScripts[normalizeCommandKey(cmd)]
	if !ok || len(relScripts) == 0 {
		return ExecutableIdentity{}, false
	}

	var (
		nodeReal   string
		nodeInfo   os.FileInfo
		scriptReal string
		scriptInfo os.FileInfo
	)

	// 1. 解析受信目录中的原生 node.exe
	for _, dir := range cleanTrustedDirs {
		cand := filepath.Join(dir, "node.exe")
		rp, err := filepath.EvalSymlinks(cand)
		if err != nil {
			continue
		}
		rp = filepath.Clean(rp)
		if p.overlapsWorkspace(rp) {
			continue
		}
		info, err := os.Stat(rp)
		if err != nil || info.IsDir() || !info.Mode().IsRegular() {
			continue
		}
		nodeReal = rp
		nodeInfo = info
		break
	}
	if nodeReal == "" {
		return ExecutableIdentity{}, false
	}

	// 2. 在受信目录中定位官方 JS/CJS 入口脚本（绝不指向工作区内部）
	for _, dir := range cleanTrustedDirs {
		for _, rel := range relScripts {
			cand := filepath.Join(dir, rel)
			rp, err := filepath.EvalSymlinks(cand)
			if err != nil {
				continue
			}
			rp = filepath.Clean(rp)
			if p.overlapsWorkspace(rp) {
				continue
			}
			info, err := os.Stat(rp)
			if err != nil || info.IsDir() || !info.Mode().IsRegular() {
				continue
			}
			scriptReal = rp
			scriptInfo = info
			break
		}
		if scriptReal != "" {
			break
		}
	}
	if scriptReal == "" {
		return ExecutableIdentity{}, false
	}

	return ExecutableIdentity{
		Command:       cmd,
		RealPath:      nodeReal,
		Size:          nodeInfo.Size(),
		ModTimeUnix:   nodeInfo.ModTime().UnixNano(),
		PrependArgs:   []string{scriptReal},
		ScriptPath:    scriptReal,
		ScriptSize:    scriptInfo.Size(),
		ScriptModUnix: scriptInfo.ModTime().UnixNano(),
	}, true
}

// EffectiveToolDirs 返回当前全局生效的受信工具目录列表。
func (p *PolicyEngine) EffectiveToolDirs() []string {
	return p.EffectiveToolDirsForWorkspace("")
}

// EffectiveToolDirsForWorkspace 返回指定工作区生效的受信工具目录列表。
// 编辑框中的 tool_dirs 始终作为附加目录优先加入；是否叠加系统默认受信目录由 use_default_tool_dirs 开关控制。
func (p *PolicyEngine) EffectiveToolDirsForWorkspace(wsID string) []string {
	seen := make(map[string]struct{}, len(p.cfg.ToolDirs)+16)
	out := make([]string, 0, len(p.cfg.ToolDirs)+16)
	addDir := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		clean := filepath.Clean(s)
		key := normalizeHostPathKey(clean)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}

	// 1. 管理员附加的自定义目录优先
	for _, d := range p.cfg.ToolDirs {
		addDir(d)
	}

	// 2. 开启「系统默认工具目录」开关时，追加平台默认目录（restricted 仅含系统级目录；development/trusted 再叠加用户工具目录与宿主安全 PATH）
	//    同时剔除相对路径、当前进程目录、临时目录与任意工作区重叠目录（docs/05 & docs/07）。
	if p.cfg.ShouldUseDefaultToolDirs() {
		mode := p.WorkspaceMode(wsID)
		defaults := defaultTrustedToolDirsForMode(mode)
		if mode == config.ExecModeDevelopment || mode == config.ExecModeTrusted {
			defaults = appendSafeEnvPathDirs(defaults, p.overlapsWorkspace)
		}
		defaults = filterSafeDefaultToolDirs(defaults, p.overlapsWorkspace)
		for _, d := range defaults {
			addDir(d)
		}
	}

	return out
}

func currentCanonicalDir() string {
	cwd, err := os.Getwd()
	if err != nil || strings.TrimSpace(cwd) == "" {
		return ""
	}
	clean := filepath.Clean(cwd)
	if realDir, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(realDir)
	}
	return clean
}

func canonicalTempDir() string {
	tmpDir := filepath.Clean(os.TempDir())
	if realTmp, err := filepath.EvalSymlinks(tmpDir); err == nil {
		return filepath.Clean(realTmp)
	}
	return tmpDir
}

// filterSafeDefaultToolDirs 过滤默认工具目录与宿主 PATH 吸收结果：剔除相对路径、当前工作目录、临时目录及与工作区重叠的目录。
func filterSafeDefaultToolDirs(dirs []string, overlapsWorkspace func(string) bool) []string {
	if len(dirs) == 0 {
		return nil
	}
	tmpDir := canonicalTempDir()
	cwdDir := currentCanonicalDir()
	out := make([]string, 0, len(dirs))
	for _, raw := range dirs {
		clean := filepath.Clean(strings.TrimSpace(raw))
		if clean == "" || !filepath.IsAbs(clean) {
			continue
		}
		resolved := clean
		if realDir, err := filepath.EvalSymlinks(clean); err == nil {
			resolved = filepath.Clean(realDir)
		}
		if tmpDir != "" && (sameHostPath(resolved, tmpDir) || isSubpath(tmpDir, resolved)) {
			continue
		}
		if cwdDir != "" && sameHostPath(resolved, cwdDir) {
			continue
		}
		if overlapsWorkspace != nil && overlapsWorkspace(resolved) {
			continue
		}
		out = append(out, clean)
	}
	return out
}

// appendSafeEnvPathDirs 在开启系统默认工具目录且处于 development/trusted 模式时，
// 安全吸收系统 PATH 中已存在的绝对目录（剔除相对路径、当前目录、临时目录与任何工作区目录）。
func appendSafeEnvPathDirs(base []string, overlapsWorkspace func(string) bool) []string {
	seen := make(map[string]struct{}, len(base))
	out := make([]string, 0, len(base)+16)
	add := func(raw string) {
		clean := filepath.Clean(strings.TrimSpace(raw))
		if clean == "" || !filepath.IsAbs(clean) {
			return
		}
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}
	for _, d := range base {
		add(d)
	}

	tmpDir := canonicalTempDir()
	cwdDir := currentCanonicalDir()

	for _, entry := range filepath.SplitList(os.Getenv("PATH")) {
		clean := filepath.Clean(strings.TrimSpace(entry))
		if clean == "" || !filepath.IsAbs(clean) {
			continue
		}
		st, err := os.Stat(clean)
		if err != nil || !st.IsDir() {
			continue
		}
		resolved := clean
		if realDir, err := filepath.EvalSymlinks(clean); err == nil {
			resolved = filepath.Clean(realDir)
		}
		if tmpDir != "" && (sameHostPath(resolved, tmpDir) || isSubpath(tmpDir, resolved)) {
			continue
		}
		if cwdDir != "" && sameHostPath(resolved, cwdDir) {
			continue
		}
		if overlapsWorkspace != nil && overlapsWorkspace(resolved) {
			continue
		}
		add(clean)
	}
	return out
}

func defaultTrustedToolDirs() []string {
	return defaultTrustedToolDirsForMode(config.ExecModeDevelopment)
}

func defaultTrustedToolDirsForMode(mode string) []string {
	includeUserDirs := mode == config.ExecModeDevelopment || mode == config.ExecModeTrusted
	homeDir, _ := os.UserHomeDir()
	addExisting := func(candidates []string) []string {
		seen := make(map[string]struct{}, len(candidates))
		existing := make([]string, 0, len(candidates))
		for _, raw := range candidates {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			clean := filepath.Clean(s)
			key := normalizeHostPathKey(clean)
			if _, dup := seen[key]; dup {
				continue
			}
			if st, err := os.Stat(clean); err == nil && st.IsDir() {
				seen[key] = struct{}{}
				existing = append(existing, clean)
			}
		}
		return existing
	}

	appendEnvToolDirs := func(dst []string, specs []struct {
		envKey string
		subDir string
	}) []string {
		for _, spec := range specs {
			raw := strings.TrimSpace(os.Getenv(spec.envKey))
			if raw == "" {
				continue
			}
			// GOPATH 等变量支持列表分隔（Windows ';' / Unix ':'），逐项展开
			entries := []string{raw}
			if spec.envKey == "GOPATH" {
				entries = filepath.SplitList(raw)
			}
			for _, v := range entries {
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				if spec.subDir != "" {
					dst = append(dst, filepath.Join(v, spec.subDir))
				} else {
					dst = append(dst, v)
				}
			}
		}
		return dst
	}
	userEnvBinSpecs := []struct {
		envKey string
		subDir string
	}{
		{"GOPATH", "bin"},
		{"CARGO_HOME", "bin"},
		{"JAVA_HOME", "bin"},
		{"MAVEN_HOME", "bin"},
		{"M2_HOME", "bin"},
		{"GRADLE_HOME", "bin"},
		{"FLUTTER_ROOT", "bin"},
		{"VOLTA_HOME", "bin"},
		{"PNPM_HOME", ""},
	}

	if runtime.GOOS == "windows" {
		var candidates []string
		// 系统级受信工具目录（所有模式共享）
		if goroot := strings.TrimSpace(os.Getenv("GOROOT")); goroot != "" {
			candidates = append(candidates, filepath.Join(goroot, "bin"))
		}
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			candidates = append(candidates,
				filepath.Join(pf, "Go", "bin"),
				filepath.Join(pf, "Git", "cmd"),
				filepath.Join(pf, "nodejs"),
				filepath.Join(pf, "dotnet"),
				filepath.Join(pf, "CMake", "bin"),
				filepath.Join(pf, "LLVM", "bin"),
				filepath.Join(pf, "Docker", "Docker", "resources", "bin"),
			)
		}
		if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
			candidates = append(candidates,
				filepath.Join(pf86, "Git", "cmd"),
			)
		}
		if programData := os.Getenv("ProgramData"); programData != "" {
			candidates = append(candidates,
				filepath.Join(programData, "chocolatey", "bin"),
			)
		}
		// 仅在 development / trusted 模式下追加用户可写或环境变量推导目录，保持 restricted 模式最小信任面
		if includeUserDirs {
			candidates = appendEnvToolDirs(candidates, userEnvBinSpecs)
			if nvmSym := strings.TrimSpace(os.Getenv("NVM_SYMLINK")); nvmSym != "" {
				candidates = append(candidates, nvmSym)
			}
			if appData := os.Getenv("APPDATA"); appData != "" {
				candidates = append(candidates,
					filepath.Join(appData, "npm"),
				)
			}
			if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
				candidates = append(candidates,
					filepath.Join(localApp, "Programs", "Git", "cmd"),
					filepath.Join(localApp, "Programs", "Go", "bin"),
					filepath.Join(localApp, "pnpm"),
					filepath.Join(localApp, "Pub", "Cache", "bin"),
					filepath.Join(localApp, "Microsoft", "WinGet", "Links"),
				)
			}
			if homeDir != "" {
				candidates = append(candidates,
					filepath.Join(homeDir, "go", "bin"),
					filepath.Join(homeDir, ".cargo", "bin"),
					filepath.Join(homeDir, ".local", "bin"),
					filepath.Join(homeDir, ".bun", "bin"),
					filepath.Join(homeDir, ".deno", "bin"),
					filepath.Join(homeDir, ".volta", "bin"),
					filepath.Join(homeDir, "scoop", "shims"),
				)
			}
		}
		if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
			candidates = append(candidates, filepath.Join(sysRoot, "System32"))
		}
		return addExisting(candidates)
	}

	candidates := []string{
		"/usr/local/go/bin",
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/usr/bin",
		"/bin",
	}
	if goroot := strings.TrimSpace(os.Getenv("GOROOT")); goroot != "" {
		candidates = append([]string{filepath.Join(goroot, "bin")}, candidates...)
	}
	if includeUserDirs {
		candidates = appendEnvToolDirs(candidates, userEnvBinSpecs)
		if homeDir != "" {
			candidates = append(candidates,
				filepath.Join(homeDir, "go", "bin"),
				filepath.Join(homeDir, ".cargo", "bin"),
				filepath.Join(homeDir, ".local", "bin"),
				filepath.Join(homeDir, ".bun", "bin"),
				filepath.Join(homeDir, ".deno", "bin"),
				filepath.Join(homeDir, ".volta", "bin"),
				filepath.Join(homeDir, ".pub-cache", "bin"),
			)
		}
	}
	return addExisting(candidates)
}

func candidateFilenames(cmd string) []string {
	if runtime.GOOS == "windows" {
		if strings.HasSuffix(strings.ToLower(cmd), ".exe") {
			return []string{cmd}
		}
		return []string{cmd + ".exe"}
	}
	return []string{cmd}
}

func (p *PolicyEngine) overlapsWorkspace(target string) bool {
	for _, root := range p.workspaceRoots {
		if sameHostPath(target, root) || isSubpath(root, target) || isSubpath(target, root) {
			return true
		}
	}
	return false
}

// Evaluate 按 docs/07 第 3 节四级优先级评估命令请求。
func (p *PolicyEngine) Evaluate(caller Caller, ws *sandbox.WorkspaceRoot, cwdRel string, execID ExecutableIdentity, args []string) PolicyDecision {
	wp, ok := p.workspaces[ws.ID]
	if !ok || !p.cfg.Enabled || !wp.enabled {
		return PolicyDecision{
			Decision:       DecisionDeny,
			DecisionSource: "feature_disabled",
			Reason:         "command execution is disabled for this workspace",
		}
	}
	mode := wp.mode
	cmd := execID.Command

	// deno 仅允许受控开发子命令（--version/-V/test/check/lint/fmt），禁止退化为通用脚本解释器（eval/repl/run/裸调用）
	if normalizeCommandKey(cmd) == "deno" && !isAllowedDenoSubcommand(args) {
		return PolicyDecision{
			Decision:       DecisionDeny,
			EffectiveMode:  mode,
			DecisionSource: "forbidden_interpreter_subcommand",
			Reason:         "deno is restricted to --version/test/check/lint/fmt subcommands; arbitrary script execution is forbidden",
		}
	}

	// 1. 拒绝：全局或工作区命中 deny 直接拒绝（对多子命令工具剥离前置全局选项后再复核，防止前缀偏移绕过）
	if matchRestrictiveRule(p.globalDeny, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionDeny, EffectiveMode: mode, DecisionSource: "global_deny", Reason: "matched global deny rule"}
	}
	if matchRestrictiveRule(wp.deny, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionDeny, EffectiveMode: mode, DecisionSource: "workspace_deny", Reason: "matched workspace deny rule"}
	}

	// 严格模式还要求精确匹配该工作区的 exec_allow 或 exec_ask，否则直接拒绝（docs/07：严格模式下通配规则只能收紧权限）
	if mode == config.ExecModeRestricted {
		wsAskExact := matchExactRule(wp.ask, cmd, args, ws, cwdRel)
		wsAllowExact := matchExactRule(wp.allow, cmd, args, ws, cwdRel)
		if !wsAskExact && !wsAllowExact {
			return PolicyDecision{
				Decision:       DecisionDeny,
				EffectiveMode:  mode,
				DecisionSource: "restricted_default_deny",
				Reason:         "restricted mode requires an explicit workspace exec_allow or exec_ask rule",
			}
		}
		// 严格模式仍受全局 ask、工作区 ask（通配规则可收紧）与可疑前置选项约束
		if matchRestrictiveRule(p.globalAsk, cmd, args, ws, cwdRel) {
			return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "global_ask", CanRemember: false, Reason: "matched global ask rule"}
		}
		if wsAskExact || matchRestrictiveRule(wp.ask, cmd, args, ws, cwdRel) {
			return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "workspace_ask", CanRemember: false, Reason: "matched workspace ask rule"}
		}
		if hasSuspiciousFlags(cmd, args) {
			return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "suspicious_flags", CanRemember: false, Reason: "suspicious leading or override flags require per-call approval"}
		}
		return PolicyDecision{Decision: DecisionAllow, EffectiveMode: mode, DecisionSource: "workspace_allow", Reason: "matched exact workspace allow rule"}
	}

	// 2. 每次确认（development / trusted）：全局 ask、工作区 ask、内置每次确认预设、可疑前置选项，均优先于允许规则
	if matchRestrictiveRule(p.globalAsk, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "global_ask", CanRemember: false, Reason: "matched global ask rule"}
	}
	if matchRestrictiveRule(wp.ask, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "workspace_ask", CanRemember: false, Reason: "matched workspace ask rule"}
	}
	if matchRestrictiveRule(p.alwaysAskPreset, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "builtin_ask_preset", CanRemember: false, Reason: "matched built-in always-ask preset"}
	}
	if hasSuspiciousFlags(cmd, args) {
		return PolicyDecision{Decision: DecisionAsk, EffectiveMode: mode, DecisionSource: "suspicious_flags", CanRemember: false, Reason: "suspicious leading or override flags require per-call approval"}
	}

	// 3. 已有授权：全局 allow、工作区 allow、本会话授权、工作区长期授权
	if matchAnyRule(p.globalAllow, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionAllow, EffectiveMode: mode, DecisionSource: "global_allow", Reason: "matched global allow rule"}
	}
	if matchAnyRule(wp.allow, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionAllow, EffectiveMode: mode, DecisionSource: "workspace_allow", Reason: "matched workspace allow rule"}
	}
	if source, ok := p.matchStoredGrant(caller, ws.ID, ws.CanonHostPath(), cwdRel, mode, execID, args); ok {
		return PolicyDecision{Decision: DecisionAllow, EffectiveMode: mode, DecisionSource: source, Reason: "matched remembered approval"}
	}

	// 4. 模式预设
	if matchAnyRule(p.autoAllowPreset, cmd, args, ws, cwdRel) {
		return PolicyDecision{Decision: DecisionAllow, EffectiveMode: mode, DecisionSource: "builtin_auto_preset", Reason: "matched built-in auto-allow preset"}
	}
	if mode == config.ExecModeTrusted {
		return PolicyDecision{Decision: DecisionAllow, EffectiveMode: mode, DecisionSource: "trusted_mode_default", Reason: "allowed by trusted workspace mode"}
	}
	if matchAnyRule(p.devAskPreset, cmd, args, ws, cwdRel) {
		return PolicyDecision{
			Decision:       DecisionAsk,
			EffectiveMode:  mode,
			DecisionSource: "builtin_dev_ask_preset",
			CanRemember:    false,
			Reason:         "matched built-in development ask preset",
		}
	}
	return PolicyDecision{
		Decision:       DecisionAsk,
		EffectiveMode:  mode,
		DecisionSource: "development_mode_ask",
		CanRemember:    true,
		Reason:         "unrecognized command in development mode requires approval",
	}
}

// WorkspaceExecEnabled 返回指定工作区是否开启命令执行。
func (p *PolicyEngine) WorkspaceExecEnabled(wsID string) bool {
	wp, ok := p.workspaces[wsID]
	return p.cfg.Enabled && ok && wp.enabled
}

// WorkspaceMode 返回指定工作区生效的执行模式。
func (p *PolicyEngine) WorkspaceMode(wsID string) string {
	if wp, ok := p.workspaces[wsID]; ok {
		return wp.mode
	}
	return p.cfg.Mode
}

// SaveGrant 记录本会话授权或工作区长期授权。
func (p *PolicyEngine) SaveGrant(caller Caller, scope ApprovalScope, ws *sandbox.WorkspaceRoot, cwdRel, mode string, execID ExecutableIdentity, args []string) (Grant, error) {
	if scope != ApprovalSession && scope != ApprovalWorkspace {
		return Grant{}, errors.New("only session or workspace grants can be saved")
	}
	if scope == ApprovalSession && !caller.StatefulSession {
		return Grant{}, errors.New("session grant requires a stateful authenticated session")
	}
	callerKey := callerGrantKey(caller)
	g := Grant{
		ID:            computeGrantID(scope, callerKey, ws.ID, cwdRel, execID, args),
		Scope:         scope,
		CallerKey:     callerKey,
		WorkspaceID:   ws.ID,
		WorkspaceRoot: ws.CanonHostPath(),
		CWD:           cwdRel,
		Mode:          mode,
		Executable:    execID,
		Args:          append([]string(nil), args...),
		CreatedAt:     time.Now().UTC(),
	}

	p.mu.Lock()
	auditLog := p.audit
	if scope == ApprovalSession {
		sk := sessionGrantKey(caller)
		list := p.sessionGrants[sk]
		replaced := false
		for i, existing := range list {
			if existing.ID == g.ID {
				if existing.matches(g.CallerKey, g.WorkspaceID, g.WorkspaceRoot, g.CWD, g.Mode, g.Executable, g.Args) {
					p.mu.Unlock()
					return existing, nil
				}
				list[i] = g
				p.sessionGrants[sk] = list
				replaced = true
				break
			}
		}
		if !replaced {
			p.sessionGrants[sk] = append(list, g)
		}
		p.mu.Unlock()
		if auditLog != nil {
			auditLog.Record(audit.Event{
				Tool:          "exec_grant_save",
				Source:        "runtime",
				WorkspaceID:   ws.ID,
				TargetPath:    cwdRel,
				Command:       execID.Command,
				ExecMode:      mode,
				ApprovalScope: string(scope),
				Outcome:       audit.OutcomeAllowed,
			})
		}
		return g, nil
	}

	next := make([]Grant, len(p.workspaceGrants))
	copy(next, p.workspaceGrants)
	replaced := false
	for i, existing := range next {
		if existing.ID == g.ID {
			if existing.matches(g.CallerKey, g.WorkspaceID, g.WorkspaceRoot, g.CWD, g.Mode, g.Executable, g.Args) {
				p.mu.Unlock()
				return existing, nil
			}
			next[i] = g
			replaced = true
			break
		}
	}
	if !replaced {
		next = append(next, g)
	}
	if p.grantsPath != "" {
		if err := persistGrantsAtomically(p.grantsPath, next); err != nil {
			p.mu.Unlock()
			if auditLog != nil {
				auditLog.Record(audit.Event{
					Tool:          "exec_grant_save",
					Source:        "runtime",
					WorkspaceID:   ws.ID,
					TargetPath:    cwdRel,
					Command:       execID.Command,
					ExecMode:      mode,
					ApprovalScope: string(scope),
					Outcome:       audit.OutcomeError,
					DenyReason:    "ERR_GRANT_PERSIST",
				})
			}
			return Grant{}, fmt.Errorf("persist workspace grant: %w", err)
		}
	}
	p.workspaceGrants = next
	p.mu.Unlock()
	if auditLog != nil {
		auditLog.Record(audit.Event{
			Tool:          "exec_grant_save",
			Source:        "runtime",
			WorkspaceID:   ws.ID,
			TargetPath:    cwdRel,
			Command:       execID.Command,
			ExecMode:      mode,
			ApprovalScope: string(scope),
			Outcome:       audit.OutcomeAllowed,
		})
	}
	return g, nil
}

// ClearSessionGrants 清空全部内存会话授权（切换只读、停止实例或凭据轮换时调用）。
func (p *PolicyEngine) ClearSessionGrants() {
	p.mu.Lock()
	p.sessionGrants = make(map[string][]Grant)
	p.mu.Unlock()
}

// ListGrants 返回当前有效的会话授权和工作区长期授权副本（供 GUI 查看与撤销）。
func (p *PolicyEngine) ListGrants(wsID string) (session []Grant, persistent []Grant) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, list := range p.sessionGrants {
		for _, g := range list {
			if wsID == "" || g.WorkspaceID == wsID {
				session = append(session, g)
			}
		}
	}
	for _, g := range p.workspaceGrants {
		if wsID == "" || g.WorkspaceID == wsID {
			persistent = append(persistent, g)
		}
	}
	return session, persistent
}

// RevokeGrant 按 ID 撤销一条会话或工作区长期授权。
func (p *PolicyEngine) RevokeGrant(grantID string) (bool, error) {
	p.mu.Lock()
	auditLog := p.audit

	for sk, list := range p.sessionGrants {
		for i, g := range list {
			if g.ID == grantID {
				p.sessionGrants[sk] = append(list[:i], list[i+1:]...)
				p.mu.Unlock()
				if auditLog != nil {
					auditLog.Record(audit.Event{
						Tool:          "exec_grant_revoke",
						Source:        "runtime",
						WorkspaceID:   g.WorkspaceID,
						TargetPath:    g.CWD,
						Command:       g.Executable.Command,
						ExecMode:      g.Mode,
						ApprovalScope: string(g.Scope),
						Outcome:       audit.OutcomeAllowed,
					})
				}
				return true, nil
			}
		}
	}
	for i, g := range p.workspaceGrants {
		if g.ID == grantID {
			next := append(append([]Grant(nil), p.workspaceGrants[:i]...), p.workspaceGrants[i+1:]...)
			if p.grantsPath != "" {
				if err := persistGrantsAtomically(p.grantsPath, next); err != nil {
					p.mu.Unlock()
					return false, fmt.Errorf("persist workspace grants after revoke: %w", err)
				}
			}
			p.workspaceGrants = next
			p.mu.Unlock()
			if auditLog != nil {
				auditLog.Record(audit.Event{
					Tool:          "exec_grant_revoke",
					Source:        "runtime",
					WorkspaceID:   g.WorkspaceID,
					TargetPath:    g.CWD,
					Command:       g.Executable.Command,
					ExecMode:      g.Mode,
					ApprovalScope: string(g.Scope),
					Outcome:       audit.OutcomeAllowed,
				})
			}
			return true, nil
		}
	}
	p.mu.Unlock()
	return false, nil
}

// RevokeGrantsByAuthKind 撤销指定鉴权类型（如 AuthOAuth / AuthStaticToken）的全部会话与工作区长期授权。
func (p *PolicyEngine) RevokeGrantsByAuthKind(kind AuthKind) (int, error) {
	prefix := string(kind) + ":"
	p.mu.Lock()
	auditLog := p.audit
	removed := 0

	for sk, list := range p.sessionGrants {
		kept := list[:0]
		for _, g := range list {
			if strings.HasPrefix(g.CallerKey, prefix) {
				removed++
				continue
			}
			kept = append(kept, g)
		}
		if len(kept) == 0 {
			delete(p.sessionGrants, sk)
		} else {
			p.sessionGrants[sk] = kept
		}
	}

	nextWS := make([]Grant, 0, len(p.workspaceGrants))
	wsRemoved := 0
	for _, g := range p.workspaceGrants {
		if strings.HasPrefix(g.CallerKey, prefix) {
			wsRemoved++
			removed++
			continue
		}
		nextWS = append(nextWS, g)
	}
	var persistErr error
	if wsRemoved > 0 {
		// 先在内存中立即撤销，防止落盘失败时已吊销凭据仍继续命中内存工作区授权
		p.workspaceGrants = nextWS
		if p.grantsPath != "" {
			if err := persistGrantsAtomically(p.grantsPath, nextWS); err != nil {
				persistErr = fmt.Errorf("persist workspace grants after auth revoke: %w", err)
			}
		}
	}
	p.mu.Unlock()
	if persistErr != nil {
		return removed, persistErr
	}

	if removed > 0 && auditLog != nil {
		auditLog.Record(audit.Event{
			Tool:    "exec_grant_revoke",
			Source:  "runtime",
			Outcome: audit.OutcomeAllowed,
		})
	}
	return removed, nil
}

func (p *PolicyEngine) matchStoredGrant(caller Caller, wsID, wsRoot, cwdRel, mode string, execID ExecutableIdentity, args []string) (string, bool) {
	callerKey := callerGrantKey(caller)
	p.mu.RLock()
	defer p.mu.RUnlock()

	if caller.StatefulSession {
		sk := sessionGrantKey(caller)
		for _, g := range p.sessionGrants[sk] {
			if g.matches(callerKey, wsID, wsRoot, cwdRel, mode, execID, args) {
				return "session_grant", true
			}
		}
	}
	for _, g := range p.workspaceGrants {
		if g.matches(callerKey, wsID, wsRoot, cwdRel, mode, execID, args) {
			return "workspace_grant", true
		}
	}
	return "", false
}

// GrantsFilePath 返回指定授权目录下的工作区长期命令授权文件路径。
func GrantsFilePath(authsDir string) string {
	dir := strings.TrimSpace(authsDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "exec-grants.json")
}

// ListStoredGrants 从持久化授权目录读取工作区长期命令授权（供停机态或离线检查复用，不泄露文件格式细节）。
func ListStoredGrants(authsDir, wsID string) ([]Grant, error) {
	grantsPath := GrantsFilePath(authsDir)
	if grantsPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(grantsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var loaded []Grant
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, err
	}
	var out []Grant
	for _, g := range loaded {
		if wsID == "" || g.WorkspaceID == wsID {
			out = append(out, g)
		}
	}
	return out, nil
}

// RevokeStoredGrant 从持久化授权文件中按 ID 撤销一条工作区长期授权并原子落盘。
func RevokeStoredGrant(authsDir, grantID string) (*Grant, bool, error) {
	grantsPath := GrantsFilePath(authsDir)
	if grantsPath == "" {
		return nil, false, os.ErrNotExist
	}
	raw, err := os.ReadFile(grantsPath)
	if err != nil {
		return nil, false, err
	}
	var loaded []Grant
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, false, err
	}
	next := make([]Grant, 0, len(loaded))
	var revoked *Grant
	for _, g := range loaded {
		if g.ID == grantID {
			gc := g
			revoked = &gc
			continue
		}
		next = append(next, g)
	}
	if revoked == nil {
		return nil, false, nil
	}
	if err := persistGrantsAtomically(grantsPath, next); err != nil {
		return nil, false, err
	}
	return revoked, true, nil
}

func (p *PolicyEngine) loadWorkspaceGrants() error {
	raw, err := os.ReadFile(p.grantsPath)
	if err != nil {
		return err
	}
	var loaded []Grant
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	p.mu.Lock()
	p.workspaceGrants = loaded
	p.mu.Unlock()
	return nil
}

func persistGrantsAtomically(targetPath string, grants []Grant) error {
	data, err := json.MarshalIndent(grants, "", "  ")
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(targetPath, ".exec-grants-*.tmp", data, 0o700, 0o600)
}

func callerGrantKey(caller Caller) string {
	return fmt.Sprintf("%s:%s", caller.AuthKind, caller.Principal)
}

func sessionGrantKey(caller Caller) string {
	return fmt.Sprintf("%s:%s:%s", caller.AuthKind, caller.Principal, caller.SessionID)
}

func computeGrantID(scope ApprovalScope, callerKey, wsID, cwdRel string, execID ExecutableIdentity, args []string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(string(scope) + "\x00" + callerKey + "\x00" + wsID + "\x00" + cwdRel + "\x00" + execID.RealPath))
	if execID.IsBatchWrapper {
		_, _ = h.Write([]byte("\x00batch:1"))
	} else {
		_, _ = h.Write([]byte("\x00batch:0"))
	}
	if execID.ScriptPath != "" {
		_, _ = h.Write([]byte("\x00script:" + execID.ScriptPath))
	}
	for _, pa := range execID.PrependArgs {
		_, _ = h.Write([]byte("\x00pre:" + pa))
	}
	for _, a := range args {
		_, _ = h.Write([]byte("\x00" + a))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func matchAnyRule(rules []Rule, cmd string, args []string, ws *sandbox.WorkspaceRoot, cwdRel string) bool {
	for _, r := range rules {
		if r.Match(cmd, args, ws, cwdRel) {
			return true
		}
	}
	return false
}

// matchRestrictiveRule 用于 deny / ask / L1 强确认等收紧性规则匹配：
// 除直接匹配原始参数外，对多子命令工具还会剥离前置全局选项（含带值全局标志与工具链选择器）后复核，
// 防止通过 `git -C . push`、`cargo -q publish`、`cargo +stable publish`、`cmake --log-level=ERROR --install` 等绕过。
func matchRestrictiveRule(rules []Rule, cmd string, args []string, ws *sandbox.WorkspaceRoot, cwdRel string) bool {
	if matchAnyRule(rules, cmd, args, ws, cwdRel) {
		return true
	}
	subArgs := stripLeadingGlobalOptions(normalizeCommandKey(cmd), args)
	if len(subArgs) > 0 && len(subArgs) != len(args) {
		return matchAnyRule(rules, cmd, subArgs, ws, cwdRel)
	}
	return false
}

func matchExactRule(rules []Rule, cmd string, args []string, ws *sandbox.WorkspaceRoot, cwdRel string) bool {
	for _, r := range rules {
		if r.Wildcard {
			continue
		}
		if r.Match(cmd, args, ws, cwdRel) {
			return true
		}
	}
	return false
}

// isBenignGitGlobalBoolFlag 返回在 git 子命令之前出现、不改变配置/仓库路径且不消费额外参数的布尔全局选项。
func isBenignGitGlobalBoolFlag(a string) bool {
	switch a {
	case "--no-pager", "-p", "--paginate", "--no-optional-locks",
		"--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
		"--bare", "--no-replace-objects":
		return true
	default:
		return false
	}
}

// gitGlobalFlagTakesValue 判断 git 子命令之前的全局选项是否需要消费下一个独立参数作为其值。
func gitGlobalFlagTakesValue(a string) bool {
	switch a {
	case "-c", "-C", "--git-dir", "--work-tree", "--exec-path", "--config-env",
		"--namespace", "--super-prefix", "--list-cmds", "--attr-source":
		return true
	default:
		return false
	}
}

func leadingFlagTakesValue(cmdKey, flag string) bool {
	if strings.Contains(flag, "=") {
		return false
	}
	switch cmdKey {
	case "git":
		return gitGlobalFlagTakesValue(flag)
	case "cargo":
		switch flag {
		case "-C", "--manifest-path", "--config", "--color", "--target-dir", "-Z":
			return true
		}
	case "npm", "pnpm", "yarn", "bun":
		switch flag {
		case "-C", "--cwd", "--prefix", "--userconfig", "--globalconfig", "--registry", "--cache", "--loglevel":
			return true
		}
	case "mvn":
		switch flag {
		case "-f", "--file", "-s", "--settings", "-gs", "--global-settings", "-P", "--activate-profiles",
			"-pl", "--projects", "-T", "--threads", "-l", "--log-file":
			return true
		}
	case "gradle":
		switch flag {
		case "-b", "--build-file", "-I", "--init-script", "-p", "--project-dir", "-c", "--settings-file",
			"-g", "--gradle-user-home", "--console", "-x", "--exclude-task":
			return true
		}
	case "dotnet":
		switch flag {
		case "--additional-deps", "--additionalprobingpath", "--fx-version", "--roll-forward", "--depsfile", "--runtimeconfig":
			return true
		}
	case "uv", "poetry":
		switch flag {
		case "-C", "--directory", "--project", "--config-file", "--cache-dir":
			return true
		}
	case "swift", "dart", "flutter", "composer", "bundle":
		switch flag {
		case "-C", "--directory", "--working-dir", "-d", "--package-path", "--gemfile":
			return true
		}
	}
	return false
}

// stripLeadingGlobalOptions 剥离多子命令工具在真实子命令之前的前置全局选项，仅用于收紧性规则复核。
func stripLeadingGlobalOptions(cmdKey string, args []string) []string {
	if len(args) == 0 {
		return args
	}
	if cmdKey == "cmake" {
		for i, a := range args {
			if a == "--" {
				break
			}
			if a == "--install" {
				return args[i:]
			}
		}
		return args
	}
	switch cmdKey {
	case "git", "go", "cargo", "npm", "pnpm", "yarn", "bun",
		"mvn", "gradle", "dotnet", "uv", "poetry",
		"swift", "dart", "flutter", "composer", "bundle":
	default:
		return args
	}
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return args
		}
		if cmdKey == "cargo" && strings.HasPrefix(a, "+") {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			if leadingFlagTakesValue(cmdKey, a) {
				i += 2
			} else {
				i++
			}
			continue
		}
		return args[i:]
	}
	return args
}

// effectiveRuleMatchArgs 在规则前缀匹配前剥离 git 子命令前的已知无害布尔全局选项，
// 防止通过 `git --no-pager reset --hard` 等前缀偏移绕过 deny/ask/内置高危预设。
func effectiveRuleMatchArgs(cmdKey string, args []string) []string {
	if cmdKey != "git" || len(args) == 0 {
		return args
	}
	i := 0
	for i < len(args) && isBenignGitGlobalBoolFlag(args[i]) {
		i++
	}
	if i == 0 || i >= len(args) {
		return args
	}
	return args[i:]
}

// hasSuspiciousFlags 识别无法可靠判定子命令或切换配置/目录/执行器的前置选项，强制走每次确认。
func hasSuspiciousFlags(cmd string, args []string) bool {
	if len(args) == 0 {
		return false
	}
	key := normalizeCommandKey(cmd)
	switch key {
	case "git":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
			return false
		}
		seenSubcmd := false
		expectVal := false
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "--git-dir" || a == "--work-tree" || a == "--exec-path" || a == "--config-env" ||
				a == "--ext-diff" || a == "--textconv" || a == "--output" ||
				strings.HasPrefix(a, "--git-dir=") || strings.HasPrefix(a, "--work-tree=") ||
				strings.HasPrefix(a, "--exec-path=") || strings.HasPrefix(a, "--config-env=") ||
				strings.HasPrefix(a, "--output=") {
				return true
			}
			if !seenSubcmd {
				if expectVal {
					expectVal = false
					continue
				}
				if a == "-c" || a == "-C" || strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "-C") {
					return true
				}
				if strings.HasPrefix(a, "-") {
					if gitGlobalFlagTakesValue(a) {
						expectVal = true
						return true
					}
					if !isBenignGitGlobalBoolFlag(a) {
						return true
					}
					continue
				}
				seenSubcmd = true
			}
		}
	case "go":
		if strings.HasPrefix(args[0], "-") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			normFlag := a
			if strings.HasPrefix(normFlag, "--") {
				normFlag = normFlag[1:]
			}
			if normFlag == "-C" || strings.HasPrefix(normFlag, "-C=") ||
				normFlag == "-exec" || strings.HasPrefix(normFlag, "-exec=") ||
				normFlag == "-toolexec" || strings.HasPrefix(normFlag, "-toolexec=") ||
				normFlag == "-vettool" || strings.HasPrefix(normFlag, "-vettool=") ||
				normFlag == "-overlay" || strings.HasPrefix(normFlag, "-overlay=") {
				return true
			}
		}
	case "cargo":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-V") {
			return false
		}
		if strings.HasPrefix(args[0], "-") || strings.HasPrefix(args[0], "+") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-C" || strings.HasPrefix(a, "-C=") || (strings.HasPrefix(a, "-C") && len(a) > 2) ||
				a == "--manifest-path" || strings.HasPrefix(a, "--manifest-path=") ||
				a == "--config" || strings.HasPrefix(a, "--config=") {
				return true
			}
		}
	case "npm", "pnpm", "yarn", "bun":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
			return false
		}
		if strings.HasPrefix(args[0], "-") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-C" || strings.HasPrefix(a, "-C") || a == "--cwd" || strings.HasPrefix(a, "--cwd=") ||
				a == "--prefix" || strings.HasPrefix(a, "--prefix=") ||
				a == "--userconfig" || strings.HasPrefix(a, "--userconfig=") ||
				a == "--globalconfig" || strings.HasPrefix(a, "--globalconfig=") {
				return true
			}
		}
	case "cmake":
		if len(args) == 1 && args[0] == "--version" {
			return false
		}
		if strings.HasPrefix(args[0], "-") && args[0] != "--build" {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-P" || strings.HasPrefix(a, "-P") || a == "--toolchain" || strings.HasPrefix(a, "--toolchain=") {
				return true
			}
		}
	case "ninja":
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-C" || a == "-f" || strings.HasPrefix(a, "-C") || strings.HasPrefix(a, "-f") {
				return true
			}
		}
	case "mvn":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
			return false
		}
		if strings.HasPrefix(args[0], "-") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-f" || strings.HasPrefix(a, "-f") || a == "--file" ||
				a == "-s" || strings.HasPrefix(a, "-s") || a == "--settings" ||
				strings.HasPrefix(a, "--file=") || strings.HasPrefix(a, "--settings=") {
				return true
			}
		}
	case "gradle":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
			return false
		}
		if strings.HasPrefix(args[0], "-") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-b" || strings.HasPrefix(a, "-b") || a == "--build-file" ||
				a == "-I" || strings.HasPrefix(a, "-I") || a == "--init-script" ||
				a == "-p" || strings.HasPrefix(a, "-p") || a == "--project-dir" ||
				strings.HasPrefix(a, "--build-file=") || strings.HasPrefix(a, "--init-script=") || strings.HasPrefix(a, "--project-dir=") {
				return true
			}
		}
	case "dotnet":
		if len(args) == 1 && args[0] == "--version" {
			return false
		}
		if strings.HasPrefix(args[0], "-") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "--additional-deps" || strings.HasPrefix(a, "--additional-deps=") {
				return true
			}
		}
	case "deno":
		if len(args) == 1 && (args[0] == "--version" || args[0] == "-V") {
			return false
		}
		if strings.HasPrefix(args[0], "-") {
			return true
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "-A" || a == "--allow-all" ||
				a == "-c" || a == "--config" || strings.HasPrefix(a, "--config=") ||
				a == "--import-map" || strings.HasPrefix(a, "--import-map=") ||
				a == "--preload" || strings.HasPrefix(a, "--preload=") ||
				a == "--v8-flags" || strings.HasPrefix(a, "--v8-flags=") ||
				a == "--allow-run" || strings.HasPrefix(a, "--allow-run=") ||
				a == "--allow-ffi" || strings.HasPrefix(a, "--allow-ffi=") ||
				a == "--allow-sys" || strings.HasPrefix(a, "--allow-sys=") ||
				a == "--allow-net" || strings.HasPrefix(a, "--allow-net=") ||
				a == "--allow-write" || strings.HasPrefix(a, "--allow-write=") ||
				a == "--allow-env" || strings.HasPrefix(a, "--allow-env=") {
				return true
			}
		}
	case "uv", "poetry", "swift", "dart", "flutter", "composer", "bundle":
		if len(args) == 1 && args[0] == "--version" {
			return false
		}
		if strings.HasPrefix(args[0], "-") {
			return true
		}
	}
	return false
}

func isAllowedDenoSubcommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "--version", "-V":
		return len(args) == 1
	case "test", "check", "lint", "fmt":
		return true
	default:
		return false
	}
}

func joinWorkspaceRel(cwdRel, rel string) string {
	c := strings.Trim(strings.ReplaceAll(strings.TrimSpace(cwdRel), `\`, "/"), "/")
	r := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/"), "./")
	if c == "" || c == "." {
		return r
	}
	if r == "" || r == "." {
		return c
	}
	return path.Join(c, r)
}

func isSafeWorkspaceRelPath(arg string, ws *sandbox.WorkspaceRoot, cwdRel string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") {
		return false
	}
	if ws == nil {
		norm := strings.ReplaceAll(arg, `\`, "/")
		return !strings.HasPrefix(norm, "/") && !strings.Contains(norm, "..")
	}
	target := joinWorkspaceRel(cwdRel, arg)
	_, err := ws.ResolvePath(target, sandbox.ResolveOptions{
		AllowRootDot: true,
		ForWrite:     false,
		MustExist:    false,
	})
	return err == nil
}

func normalizeCommandKey(cmd string) string {
	s := strings.TrimSpace(cmd)
	if runtime.GOOS == "windows" {
		s = strings.ToLower(s)
		s = strings.TrimSuffix(s, ".exe")
	}
	return s
}

func sameHostPath(a, b string) bool {
	return config.SamePath(a, b)
}

func isSubpath(parent, child string) bool {
	return config.IsSubpath(parent, child)
}
