package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"gopkg.in/yaml.v3"
)

const (
	TransportStdio          = "stdio"
	TransportStreamableHTTP = "streamable_http"
	TransportLegacySSE      = "legacy_sse"
	TransportHTTPDual       = "http_dual"

	DLPModeStrict     = "strict"
	DLPModeReversible = "reversible"

	ToolAccessRead  = "read"
	ToolAccessWrite = "write"
	ToolAccessAuto  = "auto" // 仅用于 default_tool_access：依据上游 readOnlyHint 自动区分 read/write

	UpstreamWorkspaceAll = "*" // 外部 MCP 作用域：适用于所有工作区/项目

	ExecModeRestricted  = "restricted"
	ExecModeDevelopment = "development"
	ExecModeTrusted     = "trusted"

	DefaultMinProtocolVersion      = "2025-11-25"
	OAuthModeBuiltin               = "builtin"
	OAuthModeExternal              = "external"
	DefaultOAuthAccessTokenTTL     = time.Hour
	DefaultOAuthRefreshTokenTTL    = 24 * time.Hour
	DefaultOAuthClockSkew          = 30 * time.Second
	DefaultExecDefaultTimeoutSec   = 120
	DefaultExecMaxTimeoutSec       = 180
	DefaultExecMaxConcurrent       = 4
	DefaultExecMaxPendingApprovals = 3
	DefaultExecApprovalTimeoutSec  = 60
	DefaultExecMaxOutputBytes      = 256 * 1024 // 256 KiB
	DefaultExecMaxArgs             = 64
	DefaultExecMaxArgBytes         = 4 * 1024 // 4 KiB

	DefaultListen                 = "127.0.0.1:18080"
	DefaultMaxFileBytes           = 2 * 1024 * 1024  // 2 MiB
	DefaultReadLines              = 200
	DefaultMaxReadLines           = 1000
	DefaultMaxReadBytes           = 256 * 1024 // 256 KiB
	DefaultSearchMaxFilesParallel = 4
	DefaultSearchMaxMatches       = 100
	DefaultSearchMaxBytes         = 256 * 1024 // 256 KiB
	DefaultImageMaxSourceBytes    = 15 * 1024 * 1024
	DefaultImageMaxPixels         = 36_000_000
	DefaultImageDefaultDimension  = 1600
	DefaultImageMaxOutputBytes    = 1536 * 1024 // 1.5 MiB
	DefaultUpstreamMaxConcurrency = 4
	DefaultUpstreamTimeout        = 120 * time.Second
	DefaultUpstreamMaxRespBytes   = 8 * 1024 * 1024 // 8 MiB
	DefaultAuditQueryLimit        = 5000
	DefaultMaxSkillBytes          = 256 * 1024 // 256 KiB
	DefaultSkillDescMaxBytes      = 8192       // 8 KiB
)

// Config 描述 Remote Coding MCP 的完整配置（与 docs/05 对齐）。
type Config struct {
	Version    int               `yaml:"version" json:"version"`
	UI         UIConfig          `yaml:"ui,omitempty" json:"ui,omitempty"`
	Server     ServerConfig      `yaml:"server" json:"server"`
	Workspaces []WorkspaceConfig `yaml:"workspaces" json:"workspaces"`
	Editing    EditingConfig     `yaml:"editing" json:"editing"`
	Media      MediaConfig       `yaml:"media" json:"media"`
	Security   SecurityConfig    `yaml:"security" json:"security"`
	DLP        DLPConfig         `yaml:"dlp" json:"dlp"`
	Exec       ExecConfig        `yaml:"exec,omitempty" json:"exec,omitempty"`
	Skills     SkillsConfig      `yaml:"skills,omitempty" json:"skills,omitempty"`
	Upstreams  []UpstreamConfig  `yaml:"upstreams" json:"upstreams"`
	Audit      AuditConfig       `yaml:"audit" json:"audit"`
}

// SkillsConfig 描述渐进式披露 Skills（SKILL.md）的目录来源、工作区审批锁定与预算配置。
type SkillsConfig struct {
	Enabled             *bool             `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	GlobalDir           string            `yaml:"global_dir,omitempty" json:"global_dir,omitempty"`
	AllowWorkspace      bool              `yaml:"allow_workspace,omitempty" json:"allow_workspace,omitempty"`
	ApprovedWorkspace   map[string]string `yaml:"approved_workspace,omitempty" json:"approved_workspace,omitempty"` // "<workspace_id>/<skill_name>" -> sha256
	DisabledSkills      []string          `yaml:"disabled_skills,omitempty" json:"disabled_skills,omitempty"`
	MaxSkillBytes       int64             `yaml:"max_skill_bytes,omitempty" json:"max_skill_bytes,omitempty"`
	MaxDescriptionBytes int               `yaml:"max_description_bytes,omitempty" json:"max_description_bytes,omitempty"`
}

// IsEnabled 返回 Skills 功能是否启用（未显式配置时默认开启，仅在发现有效 Skill 后对外注册工具）。
func (s SkillsConfig) IsEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

// UIConfig 描述桌面界面与交互页的本地化及更新检查配置（修改语言不触发 MCP 服务重启）。
type UIConfig struct {
	Language     string `yaml:"language,omitempty" json:"language,omitempty"`           // auto | zh-CN | en
	CheckUpdates *bool  `yaml:"check_updates,omitempty" json:"check_updates,omitempty"` // nil/true=启动静默检查更新，false=禁用自动外联检查
}

// CheckUpdatesEnabled 返回桌面端启动时是否静默检查 GitHub Release 更新（未设置时默认为 true）。
func (u UIConfig) CheckUpdatesEnabled() bool {
	return u.CheckUpdates == nil || *u.CheckUpdates
}

type ServerConfig struct {
	Transport          string             `yaml:"transport" json:"transport"`
	Listen             string             `yaml:"listen" json:"listen"`
	ReadOnly           bool               `yaml:"readonly" json:"readonly"`
	MinProtocolVersion string             `yaml:"min_protocol_version,omitempty" json:"min_protocol_version,omitempty"`
	StatelessHTTP      bool               `yaml:"stateless_http,omitempty" json:"stateless_http,omitempty"`
	JSONResponse       bool               `yaml:"json_response" json:"json_response"`
	Auth               AuthConfig         `yaml:"auth" json:"auth"`
	HTTPSecurity       HTTPSecurityConfig `yaml:"http_security" json:"http_security"`
}

type AuthConfig struct {
	BearerTokenRef   string      `yaml:"bearer_token_ref" json:"bearer_token_ref"`
	AllowLocalNoAuth bool        `yaml:"allow_local_no_auth" json:"allow_local_no_auth"`
	OAuth            OAuthConfig `yaml:"oauth,omitempty" json:"oauth,omitempty"`
}

// OAuthConfig 配置 MCP 2025-11-25+ OAuth 2.0 / 2.1 授权与受保护资源元数据（RFC 9728 / RFC 8414 / RFC 8707 / PKCE S256）。
type OAuthConfig struct {
	Enabled                      bool                `yaml:"enabled" json:"enabled"`
	Mode                         string              `yaml:"mode,omitempty" json:"mode,omitempty"` // builtin | external
	ResourceURL                  string              `yaml:"resource_url,omitempty" json:"resource_url,omitempty"`
	Issuer                       string              `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	AuthorizationServers         []string            `yaml:"authorization_servers,omitempty" json:"authorization_servers,omitempty"`
	ScopesSupported              []string            `yaml:"scopes_supported,omitempty" json:"scopes_supported,omitempty"`
	RequiredScopes               []string            `yaml:"required_scopes,omitempty" json:"required_scopes,omitempty"`
	AllowDynamicRegistration     *bool               `yaml:"allow_dynamic_registration,omitempty" json:"allow_dynamic_registration,omitempty"`
	AllowClientMetadataDoc       *bool               `yaml:"allow_client_metadata_doc,omitempty" json:"allow_client_metadata_doc,omitempty"`
	AccessTokenTTL               string              `yaml:"access_token_ttl,omitempty" json:"access_token_ttl,omitempty"`
	RefreshTokenTTL              string              `yaml:"refresh_token_ttl,omitempty" json:"refresh_token_ttl,omitempty"`
	Clients                      []OAuthClientConfig `yaml:"clients,omitempty" json:"clients,omitempty"`
	IntrospectionEndpoint        string              `yaml:"introspection_endpoint,omitempty" json:"introspection_endpoint,omitempty"`
	IntrospectionClientID        string              `yaml:"introspection_client_id,omitempty" json:"introspection_client_id,omitempty"`
	IntrospectionClientSecretRef string              `yaml:"introspection_client_secret_ref,omitempty" json:"introspection_client_secret_ref,omitempty"`
	JWKSURL                      string              `yaml:"jwks_url,omitempty" json:"jwks_url,omitempty"`
	ExpectedAudience             string              `yaml:"expected_audience,omitempty" json:"expected_audience,omitempty"`
	ClockSkew                    string              `yaml:"clock_skew,omitempty" json:"clock_skew,omitempty"`
}

// OAuthClientConfig 描述预注册 OAuth 2.0 客户端（凭据仅允许使用引用，严禁明文）。
type OAuthClientConfig struct {
	ClientID        string   `yaml:"client_id" json:"client_id"`
	ClientSecretRef string   `yaml:"client_secret_ref,omitempty" json:"client_secret_ref,omitempty"`
	ClientName      string   `yaml:"client_name,omitempty" json:"client_name,omitempty"`
	RedirectURIs    []string `yaml:"redirect_uris,omitempty" json:"redirect_uris,omitempty"`
	GrantTypes      []string `yaml:"grant_types,omitempty" json:"grant_types,omitempty"`
	Scopes          []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
}

// UpstreamOAuthConfig 描述出站外部 MCP 上游使用的 OAuth 2.0 Client Credentials 配置。
type UpstreamOAuthConfig struct {
	TokenURL        string   `yaml:"token_url" json:"token_url"`
	ClientID        string   `yaml:"client_id" json:"client_id"`
	ClientSecretRef string   `yaml:"client_secret_ref" json:"client_secret_ref"`
	Scopes          []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	Resource        string   `yaml:"resource,omitempty" json:"resource,omitempty"`
}

type HTTPSecurityConfig struct {
	PublicURL      string   `yaml:"public_url,omitempty" json:"public_url,omitempty"`
	AllowedOrigins []string `yaml:"allowed_origins" json:"allowed_origins"`
	AllowedHosts   []string `yaml:"allowed_hosts" json:"allowed_hosts"`
	TLSCertFile    string   `yaml:"tls_cert_file" json:"tls_cert_file"`
	TLSKeyFile     string   `yaml:"tls_key_file" json:"tls_key_file"`
}

type WorkspaceConfig struct {
	ID               string   `yaml:"id" json:"id"`
	Name             string   `yaml:"name,omitempty" json:"name,omitempty"`
	Path             string   `yaml:"path" json:"path"`
	Enabled          *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	ReadOnly         bool     `yaml:"read_only" json:"read_only"`
	ImageReadEnabled *bool    `yaml:"image_read_enabled,omitempty" json:"image_read_enabled,omitempty"`
	AllowDelete      bool     `yaml:"allow_delete" json:"allow_delete"`
	ExtraBlacklist   []string `yaml:"extra_blacklist" json:"extra_blacklist"`
	ExecEnabled      bool     `yaml:"exec_enabled,omitempty" json:"exec_enabled,omitempty"`
	ExecMode         string   `yaml:"exec_mode,omitempty" json:"exec_mode,omitempty"`
	ExecAllow        []string `yaml:"exec_allow,omitempty" json:"exec_allow,omitempty"`
	ExecAsk          []string `yaml:"exec_ask,omitempty" json:"exec_ask,omitempty"`
	ExecDeny         []string `yaml:"exec_deny,omitempty" json:"exec_deny,omitempty"`
}

// IsEnabled 返回该工作区是否处于启用状态（未设置时默认为 true）。
func (w WorkspaceConfig) IsEnabled() bool {
	return w.Enabled == nil || *w.Enabled
}

// IsImageReadEnabled 返回该工作区是否允许读取图片（未设置时默认为 true）。
func (w WorkspaceConfig) IsImageReadEnabled() bool {
	return w.ImageReadEnabled == nil || *w.ImageReadEnabled
}

// EnabledWorkspaces 返回当前处于启用状态的工作区配置切片。
func (c Config) EnabledWorkspaces() []WorkspaceConfig {
	out := make([]WorkspaceConfig, 0, len(c.Workspaces))
	for _, w := range c.Workspaces {
		if w.IsEnabled() {
			out = append(out, w)
		}
	}
	return out
}

// ExecConfig 描述受控命令执行（run_command）的全局开关、模式、工具来源目录、规则与资源预算（docs/05 & docs/07）。
type ExecConfig struct {
	Enabled             bool     `yaml:"enabled" json:"enabled"`
	AllowStaticToken    bool     `yaml:"allow_static_token,omitempty" json:"allow_static_token,omitempty"`
	AllowStdio          bool     `yaml:"allow_stdio,omitempty" json:"allow_stdio,omitempty"`
	Mode                string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	UseDefaultToolDirs  *bool    `yaml:"use_default_tool_dirs,omitempty" json:"use_default_tool_dirs,omitempty"`
	AllowWorkspaceBins  *bool    `yaml:"allow_workspace_bins,omitempty" json:"allow_workspace_bins,omitempty"`
	ToolDirs            []string `yaml:"tool_dirs,omitempty" json:"tool_dirs,omitempty"`
	Allow               []string `yaml:"allow,omitempty" json:"allow,omitempty"`
	Ask                 []string `yaml:"ask,omitempty" json:"ask,omitempty"`
	Deny                []string `yaml:"deny,omitempty" json:"deny,omitempty"`
	DefaultTimeoutSec   int      `yaml:"default_timeout_sec,omitempty" json:"default_timeout_sec,omitempty"`
	MaxTimeoutSec       int      `yaml:"max_timeout_sec,omitempty" json:"max_timeout_sec,omitempty"`
	MaxConcurrent       int      `yaml:"max_concurrent,omitempty" json:"max_concurrent,omitempty"`
	MaxPendingApprovals int      `yaml:"max_pending_approvals,omitempty" json:"max_pending_approvals,omitempty"`
	ApprovalTimeoutSec  int      `yaml:"approval_timeout_sec,omitempty" json:"approval_timeout_sec,omitempty"`
	MaxOutputBytes      int      `yaml:"max_output_bytes,omitempty" json:"max_output_bytes,omitempty"`
}

// ShouldUseDefaultToolDirs 返回是否启用系统默认受信工具目录（未配置时默认为 true）。
func (e ExecConfig) ShouldUseDefaultToolDirs() bool {
	if e.UseDefaultToolDirs == nil {
		return true
	}
	return *e.UseDefaultToolDirs
}

// ShouldAllowWorkspaceBins 返回是否允许解析工作区标准依赖工具目录（如 node_modules/.bin、.venv/Scripts 等；未配置时默认为 true）。
func (e ExecConfig) ShouldAllowWorkspaceBins() bool {
	if e.AllowWorkspaceBins == nil {
		return true
	}
	return *e.AllowWorkspaceBins
}

type EditingConfig struct {
	HashlineEnabled bool `yaml:"hashline_enabled" json:"hashline_enabled"`
}

type MediaConfig struct {
	MaxSourceBytes      int64 `yaml:"max_source_bytes" json:"max_source_bytes"`
	MaxPixels           int64 `yaml:"max_pixels" json:"max_pixels"`
	DefaultMaxDimension int   `yaml:"default_max_dimension" json:"default_max_dimension"`
	MaxOutputBytes      int64 `yaml:"max_output_bytes" json:"max_output_bytes"`
}

type SecurityConfig struct {
	MaxFileBytes int64           `yaml:"max_file_bytes" json:"max_file_bytes"`
	Blacklist    BlacklistConfig `yaml:"blacklist" json:"blacklist"`
}

type BlacklistConfig struct {
	ExtraPatterns []string `yaml:"extra_patterns" json:"extra_patterns"`
}

type DLPConfig struct {
	Mode             string            `yaml:"mode" json:"mode"`
	CustomFieldRules []CustomFieldRule `yaml:"custom_field_rules" json:"custom_field_rules"`
	CustomValueRules []CustomValueRule `yaml:"custom_value_rules" json:"custom_value_rules"`
}

type CustomFieldRule struct {
	Name  string `yaml:"name" json:"name"`
	Regex string `yaml:"regex" json:"regex"`
}

type CustomValueRule struct {
	Name  string `yaml:"name" json:"name"`
	Regex string `yaml:"regex" json:"regex"`
}

type UpstreamConfig struct {
	ID                  string               `yaml:"id" json:"id"`
	Enabled             bool                 `yaml:"enabled" json:"enabled"`
	Workspaces          []string             `yaml:"workspaces" json:"workspaces"`
	Transport           string               `yaml:"transport" json:"transport"` // stdio | streamable_http | legacy_sse
	Command           string            `yaml:"command,omitempty" json:"command,omitempty"`
	Args              []string          `yaml:"args,omitempty" json:"args,omitempty"`
	WorkingDir        string            `yaml:"working_dir,omitempty" json:"working_dir,omitempty"`
	EnvPassthrough    []string          `yaml:"env_passthrough,omitempty" json:"env_passthrough,omitempty"`
	Env               map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	URL               string               `yaml:"url,omitempty" json:"url,omitempty"`
	BearerTokenRef    string               `yaml:"bearer_token_ref,omitempty" json:"bearer_token_ref,omitempty"`
	OAuth             *UpstreamOAuthConfig `yaml:"oauth,omitempty" json:"oauth,omitempty"`
	Headers           map[string]string    `yaml:"headers,omitempty" json:"headers,omitempty"`
	Timeout           string            `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	MaxConcurrency    int               `yaml:"max_concurrency,omitempty" json:"max_concurrency,omitempty"`
	MaxResponseBytes  int64             `yaml:"max_response_bytes,omitempty" json:"max_response_bytes,omitempty"`
	AllowTools          []string          `yaml:"allow_tools,omitempty" json:"allow_tools,omitempty"`
	DenyTools           []string          `yaml:"deny_tools,omitempty" json:"deny_tools,omitempty"`
	ToolAccess          map[string]string `yaml:"tool_access,omitempty" json:"tool_access,omitempty"`
	DefaultToolAccess   string            `yaml:"default_tool_access,omitempty" json:"default_tool_access,omitempty"` // "" | auto | read | write
	ApprovedToolSchemas map[string]string `yaml:"approved_tool_schemas,omitempty" json:"approved_tool_schemas,omitempty"`
	AllowBinaryOutput   *bool             `yaml:"allow_binary_output,omitempty" json:"allow_binary_output,omitempty"`
}

// Clone 为界面草稿和网关连接提供互不影响的配置副本。
func (u UpstreamConfig) Clone() UpstreamConfig {
	u.Workspaces = slices.Clone(u.Workspaces)
	u.Args = slices.Clone(u.Args)
	u.EnvPassthrough = slices.Clone(u.EnvPassthrough)
	u.AllowTools = slices.Clone(u.AllowTools)
	u.DenyTools = slices.Clone(u.DenyTools)
	u.Env = maps.Clone(u.Env)
	u.Headers = maps.Clone(u.Headers)
	u.ToolAccess = maps.Clone(u.ToolAccess)
	u.ApprovedToolSchemas = maps.Clone(u.ApprovedToolSchemas)
	if u.OAuth != nil {
		oc := *u.OAuth
		oc.Scopes = slices.Clone(oc.Scopes)
		u.OAuth = &oc
	}
	if u.AllowBinaryOutput != nil {
		u.AllowBinaryOutput = new(*u.AllowBinaryOutput)
	}
	return u
}

// AllowsBinaryOutput 返回该外部 MCP 上游是否允许返回图片/音频等二进制内容（未设置时默认为 true）。
func (u UpstreamConfig) AllowsBinaryOutput() bool {
	return u.AllowBinaryOutput == nil || *u.AllowBinaryOutput
}

type AuditConfig struct {
	Stderr            bool   `yaml:"stderr" json:"stderr"`
	File              string `yaml:"file" json:"file"`
	DefaultQueryLimit int    `yaml:"default_query_limit" json:"default_query_limit"`
}

// CLIOverrides 表示显式传入的命令行参数（指针 nil 表示未设置，显式 false 可覆盖下层 true）。
type CLIOverrides struct {
	ConfigPath         string
	Transport          *string
	Listen             *string
	Roots              []string // 重复的 --root 组成完整根列表，替代下层 workspaces
	ReadOnly           *bool
	MinProtocolVersion *string
	StatelessHTTP      *bool
	JSONResponse       *bool
	OAuthMode          *string
	PublicURL          *string
	Hashline           *bool
	AllowLocalNoAuth   *bool
	BearerTokenRef     *string
	DLPMode            *string
	AuditFile          *string
	AuditStderr        *bool
}

// LoadMeta 记录配置加载来源和被 CLI/环境变量覆盖的字段路径（供 GUI 展示）。
type LoadMeta struct {
	ConfigPath string
	Overrides  map[string]string // field -> "cli" | "env"
}

// ValidationError 指向具体的配置项错误，不含任何凭据值。
type ValidationError struct {
	Field   string
	Message string
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("config %s: %s", e.Field, e.Message)
}

// Default 返回符合 docs/05 的安全默认配置。
func Default() Config {
	return Config{
		Version: 1,
		UI: UIConfig{
			Language: i18n.LangAuto,
		},
		Server: ServerConfig{
			Transport:          TransportStreamableHTTP,
			Listen:             DefaultListen,
			ReadOnly:           false,
			MinProtocolVersion: DefaultMinProtocolVersion,
			JSONResponse:       true,
			Auth: AuthConfig{
				AllowLocalNoAuth: false,
				OAuth: OAuthConfig{
					Enabled:         false,
					Mode:            OAuthModeBuiltin,
					ScopesSupported: []string{"mcp:read", "mcp:write"},
					RequiredScopes:  []string{"mcp:read"},
					AccessTokenTTL:  DefaultOAuthAccessTokenTTL.String(),
					RefreshTokenTTL: DefaultOAuthRefreshTokenTTL.String(),
					ClockSkew:       DefaultOAuthClockSkew.String(),
				},
			},
		},
		Editing: EditingConfig{
			HashlineEnabled: false,
		},
		Media: MediaConfig{
			MaxSourceBytes:      DefaultImageMaxSourceBytes,
			MaxPixels:           DefaultImageMaxPixels,
			DefaultMaxDimension: DefaultImageDefaultDimension,
			MaxOutputBytes:      DefaultImageMaxOutputBytes,
		},
		Security: SecurityConfig{
			MaxFileBytes: DefaultMaxFileBytes,
		},
		DLP: DLPConfig{
			Mode: DLPModeReversible,
		},
		Exec: ExecConfig{
			Enabled:             false,
			AllowStaticToken:    false,
			AllowStdio:          false,
			Mode:                ExecModeRestricted,
			DefaultTimeoutSec:   DefaultExecDefaultTimeoutSec,
			MaxTimeoutSec:       DefaultExecMaxTimeoutSec,
			MaxConcurrent:       DefaultExecMaxConcurrent,
			MaxPendingApprovals: DefaultExecMaxPendingApprovals,
			ApprovalTimeoutSec:  DefaultExecApprovalTimeoutSec,
			MaxOutputBytes:      DefaultExecMaxOutputBytes,
		},
		Audit: AuditConfig{
			Stderr:            true,
			DefaultQueryLimit: DefaultAuditQueryLimit,
		},
	}
}

// LoadOptions 控制加载与校验行为。
type LoadOptions struct {
	CLI             CLIOverrides
	LookupEnv       func(string) (string, bool)
	Resolver        *secretstore.Resolver // 若提供则在校验 HTTP/上游凭据时解析引用
	AllowEmptyRoots bool                  // GUI 首次启动打开设置页时允许暂未配置根目录
	SkipAuthResolve bool                  // 仅校验配置结构与引用格式（如 GUI 编辑保存阶段）
	IsGUI           bool                  // stdio 仅供 CLI，GUI 拒绝 stdio 传输
}

const (
	// DefaultAuthsDirName 是应用可执行文件目录下的授权与凭据状态子目录名（OAuth、命令授权等）。
	DefaultAuthsDirName = "auths"
	// DefaultLogsDirName 是应用可执行文件目录下的审计日志子目录名。
	DefaultLogsDirName = "logs"
	// DefaultSkillsDirName 是应用可执行文件目录下的全局 Skills 子目录名。
	DefaultSkillsDirName = "skills"
)

// DefaultAppDir 返回应用默认数据目录：
// 便携式部署默认使用可执行文件所在目录（解析符号链接后）；
// 若在类 Unix 系统上安装于只读系统二进制目录（如 /usr/bin）且同目录无现存 config.yaml，
// 自动回退到用户配置目录（<UserConfigDir>/remote-coding-mcp），避免非 root 启动无法写入。
func DefaultAppDir() string {
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		if realExe, err := filepath.EvalSymlinks(exe); err == nil && strings.TrimSpace(realExe) != "" {
			exe = realExe
		}
		return resolveDefaultAppDir(runtime.GOOS, filepath.Dir(exe), os.UserConfigDir, fileExists)
	}
	if wd, err := os.Getwd(); err == nil && strings.TrimSpace(wd) != "" {
		return wd
	}
	return "."
}

func resolveDefaultAppDir(goos, exeDir string, userConfigDir func() (string, error), hasFile func(string) bool) string {
	cleanExeDir := filepath.Clean(exeDir)
	if goos != "windows" && isSystemInstallBinDir(cleanExeDir) {
		if hasFile == nil || !hasFile(filepath.Join(cleanExeDir, "config.yaml")) {
			if userConfigDir != nil {
				if cfgDir, err := userConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
					return filepath.Join(filepath.Clean(cfgDir), "remote-coding-mcp")
				}
			}
		}
	}
	return cleanExeDir
}

func isSystemInstallBinDir(dir string) bool {
	s := filepath.ToSlash(filepath.Clean(dir))
	switch s {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec", "/opt/homebrew/bin":
		return true
	}
	return strings.HasPrefix(s, "/snap/")
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// DefaultAuthsDir 返回应用目录下的授权状态子目录路径（<exe_dir>/auths）。
func DefaultAuthsDir() string {
	return filepath.Join(DefaultAppDir(), DefaultAuthsDirName)
}

// DefaultLogsDir 返回应用目录下的审计日志子目录路径（<exe_dir>/logs）。
func DefaultLogsDir() string {
	return filepath.Join(DefaultAppDir(), DefaultLogsDirName)
}

// DefaultSkillsDir 返回应用目录下的全局 Skills 子目录路径（<exe_dir>/skills）。
func DefaultSkillsDir() string {
	return filepath.Join(DefaultAppDir(), DefaultSkillsDirName)
}

// AuthsDirForConfig 根据配置文件路径解析授权状态目录（<config_dir>/auths）。
func AuthsDirForConfig(cfgPath string) string {
	if p := strings.TrimSpace(cfgPath); p != "" {
		return filepath.Join(filepath.Dir(filepath.Clean(p)), DefaultAuthsDirName)
	}
	return DefaultAuthsDir()
}

// LogsDirForConfig 根据配置文件路径解析审计日志目录（<config_dir>/logs）。
func LogsDirForConfig(cfgPath string) string {
	if p := strings.TrimSpace(cfgPath); p != "" {
		return filepath.Join(filepath.Dir(filepath.Clean(p)), DefaultLogsDirName)
	}
	return DefaultLogsDir()
}

// SkillsDirForConfig 根据配置文件路径解析全局 Skills 目录（<config_dir>/skills）。
func SkillsDirForConfig(cfgPath string) string {
	if p := strings.TrimSpace(cfgPath); p != "" {
		return filepath.Join(filepath.Dir(filepath.Clean(p)), DefaultSkillsDirName)
	}
	return DefaultSkillsDir()
}

// DefaultAdjacentConfigPath 返回当前可执行文件同目录下的默认配置文件路径（<exe_dir>/config.yaml）。
func DefaultAdjacentConfigPath() string {
	return filepath.Join(DefaultAppDir(), "config.yaml")
}

// ResolveDefaultConfigPath 按 --config > RCM_CONFIG > defaultPath（可执行文件同目录 config.yaml）解析配置文件路径。
// 返回 (解析出的目标路径, 是否应加载该文件, 是否为用户显式指定)。
func ResolveDefaultConfigPath(explicitPath string, lookupEnv func(string) (string, bool), defaultPath string) (path string, shouldLoad bool, explicit bool) {
	if p := strings.TrimSpace(explicitPath); p != "" {
		return filepath.Clean(p), true, true
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if v, ok := lookupEnv("RCM_CONFIG"); ok && strings.TrimSpace(v) != "" {
		return filepath.Clean(strings.TrimSpace(v)), true, true
	}
	def := strings.TrimSpace(defaultPath)
	if def == "" {
		return "", false, false
	}
	def = filepath.Clean(def)
	if info, err := os.Stat(def); err == nil && !info.IsDir() {
		return def, true, false
	}
	return def, false, false
}

// Load 按 CLI > RCM_ 环境变量 > 配置文件 > 默认值 顺序加载并校验配置。
func Load(opts LoadOptions) (Config, LoadMeta, error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	cfg := Default()
	meta := LoadMeta{
		Overrides: make(map[string]string),
	}

	configPath := strings.TrimSpace(opts.CLI.ConfigPath)
	if configPath == "" {
		if v, ok := lookupEnv("RCM_CONFIG"); ok && strings.TrimSpace(v) != "" {
			configPath = strings.TrimSpace(v)
		}
	}
	meta.ConfigPath = configPath

	// 1. 配置文件（YAML 或 JSON，严格拒绝未知字段）
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return Config{}, meta, fmt.Errorf("read config file %q: %w", configPath, err)
		}
		if err := decodeStrict(configPath, raw, &cfg); err != nil {
			return Config{}, meta, err
		}
	}

	// 2. RCM_ 环境变量覆盖（仅覆盖显式设置的字段）
	if err := applyEnv(&cfg, &meta, lookupEnv); err != nil {
		return Config{}, meta, err
	}

	// 3. CLI 参数覆盖（最高优先级）
	applyCLI(&cfg, &meta, opts.CLI)

	// 4. 补全缺省的子项数值预算（仅在 0 值时回填）
	applySubDefaults(&cfg)

	// 5. 严格校验
	if err := Validate(&cfg, ValidateOptions{
		Resolver:        opts.Resolver,
		AllowEmptyRoots: opts.AllowEmptyRoots,
		SkipAuthResolve: opts.SkipAuthResolve,
		IsGUI:           opts.IsGUI,
	}); err != nil {
		return Config{}, meta, err
	}

	return cfg, meta, nil
}

// WriteFileAtomic 通过同目录临时文件 -> 权限收敛 -> Write -> Sync -> Close -> 重命名的方式原子落盘，
// 避免写入中途崩溃或异常中断留下截断/损坏文件。
func WriteFileAtomic(path, tmpPattern string, data []byte, dirPerm, filePerm os.FileMode) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
	}
	if strings.TrimSpace(tmpPattern) == "" {
		tmpPattern = ".rcm-tmp-*.tmp"
	}
	tmp, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(filePerm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// SaveYAML 保留原有调用接口。与读取一致，.json 文件始终使用 JSON。
func SaveYAML(path string, cfg Config) error {
	return saveFile(path, cfg, false)
}

// SaveGUI 允许与 GUI 加载时相同的未完成配置，启动服务时仍会校验。
func SaveGUI(path string, cfg Config) error {
	return saveFile(path, cfg, true)
}

func saveFile(path string, cfg Config, isGUI bool) error {
	if err := Validate(&cfg, ValidateOptions{
		AllowEmptyRoots: true,
		SkipAuthResolve: true,
		IsGUI:           isGUI,
	}); err != nil {
		return err
	}
	if strings.EqualFold(filepath.Ext(path), ".json") {
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return fmt.Errorf("encode config json: %w", err)
		}
		return WriteFileAtomic(path, ".rcm-config-*.tmp", append(raw, '\n'), 0o750, 0o600)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return fmt.Errorf("encode config yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("close yaml encoder: %w", err)
	}
	return WriteFileAtomic(path, ".rcm-config-*.tmp", buf.Bytes(), 0o750, 0o600)
}

func decodeStrict(path string, data []byte, cfg *Config) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" || trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(cfg); err != nil {
			return ValidationError{Field: "config", Message: fmt.Sprintf("invalid JSON: %v", err)}
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return ValidationError{Field: "config", Message: "trailing data after JSON object"}
		}
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return ValidationError{Field: "config", Message: fmt.Sprintf("invalid YAML: %v", err)}
	}
	return nil
}

func applyEnv(cfg *Config, meta *LoadMeta, lookup func(string) (string, bool)) error {
	if v, ok := lookup("RCM_TRANSPORT"); ok {
		cfg.Server.Transport = strings.TrimSpace(v)
		meta.Overrides["server.transport"] = "env"
	}
	if v, ok := lookup("RCM_LISTEN"); ok {
		cfg.Server.Listen = strings.TrimSpace(v)
		meta.Overrides["server.listen"] = "env"
	}
	if v, ok := lookup("RCM_READONLY"); ok {
		b, err := parseBoolEnv("RCM_READONLY", v)
		if err != nil {
			return err
		}
		cfg.Server.ReadOnly = b
		meta.Overrides["server.readonly"] = "env"
	}
	if v, ok := lookup("RCM_HASHLINE"); ok {
		b, err := parseBoolEnv("RCM_HASHLINE", v)
		if err != nil {
			return err
		}
		cfg.Editing.HashlineEnabled = b
		meta.Overrides["editing.hashline_enabled"] = "env"
	}
	if v, ok := lookup("RCM_ALLOW_LOCAL_NO_AUTH"); ok {
		b, err := parseBoolEnv("RCM_ALLOW_LOCAL_NO_AUTH", v)
		if err != nil {
			return err
		}
		cfg.Server.Auth.AllowLocalNoAuth = b
		meta.Overrides["server.auth.allow_local_no_auth"] = "env"
	}
	if v, ok := lookup("RCM_BEARER_TOKEN_REF"); ok {
		cfg.Server.Auth.BearerTokenRef = strings.TrimSpace(v)
		meta.Overrides["server.auth.bearer_token_ref"] = "env"
	}
	if v, ok := lookup("RCM_MIN_PROTOCOL_VERSION"); ok {
		cfg.Server.MinProtocolVersion = strings.TrimSpace(v)
		meta.Overrides["server.min_protocol_version"] = "env"
	}
	if v, ok := lookup("RCM_STATELESS_HTTP"); ok {
		b, err := parseBoolEnv("RCM_STATELESS_HTTP", v)
		if err != nil {
			return err
		}
		cfg.Server.StatelessHTTP = b
		meta.Overrides["server.stateless_http"] = "env"
	}
	if v, ok := lookup("RCM_JSON_RESPONSE"); ok {
		b, err := parseBoolEnv("RCM_JSON_RESPONSE", v)
		if err != nil {
			return err
		}
		cfg.Server.JSONResponse = b
		meta.Overrides["server.json_response"] = "env"
	}
	if v, ok := lookup("RCM_OAUTH_MODE"); ok {
		mode := strings.ToLower(strings.TrimSpace(v))
		if mode == "" || mode == "off" || mode == "disabled" || mode == "false" {
			cfg.Server.Auth.OAuth.Enabled = false
		} else {
			cfg.Server.Auth.OAuth.Enabled = true
			cfg.Server.Auth.OAuth.Mode = mode
		}
		meta.Overrides["server.auth.oauth.mode"] = "env"
	}
	if v, ok := lookup("RCM_PUBLIC_URL"); ok {
		cfg.Server.HTTPSecurity.PublicURL = strings.TrimSpace(v)
		meta.Overrides["server.http_security.public_url"] = "env"
	}
	if v, ok := lookup("RCM_DLP_MODE"); ok {
		cfg.DLP.Mode = strings.TrimSpace(v)
		meta.Overrides["dlp.mode"] = "env"
	}
	if v, ok := lookup("RCM_AUDIT_FILE"); ok {
		cfg.Audit.File = strings.TrimSpace(v)
		meta.Overrides["audit.file"] = "env"
	}
	if v, ok := lookup("RCM_AUDIT_STDERR"); ok {
		b, err := parseBoolEnv("RCM_AUDIT_STDERR", v)
		if err != nil {
			return err
		}
		cfg.Audit.Stderr = b
		meta.Overrides["audit.stderr"] = "env"
	}
	if v, ok := lookup("RCM_LANG"); ok && strings.TrimSpace(v) != "" {
		cfg.UI.Language = strings.TrimSpace(v)
		meta.Overrides["ui.language"] = "env"
	}
	if v, ok := lookup("RCM_ROOTS"); ok && strings.TrimSpace(v) != "" {
		roots := parseRootSpecs(filepath.SplitList(v))
		cfg.Workspaces = roots
		meta.Overrides["workspaces"] = "env"
	}
	return nil
}

func parseBoolEnv(name, v string) (bool, error) {
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return false, ValidationError{Field: name, Message: fmt.Sprintf("invalid boolean %q", v)}
	}
	return b, nil
}

func applyCLI(cfg *Config, meta *LoadMeta, cli CLIOverrides) {
	if cli.Transport != nil {
		cfg.Server.Transport = strings.TrimSpace(*cli.Transport)
		meta.Overrides["server.transport"] = "cli"
	}
	if cli.Listen != nil {
		cfg.Server.Listen = strings.TrimSpace(*cli.Listen)
		meta.Overrides["server.listen"] = "cli"
	}
	if cli.ReadOnly != nil {
		cfg.Server.ReadOnly = *cli.ReadOnly
		meta.Overrides["server.readonly"] = "cli"
	}
	if cli.Hashline != nil {
		cfg.Editing.HashlineEnabled = *cli.Hashline
		meta.Overrides["editing.hashline_enabled"] = "cli"
	}
	if cli.AllowLocalNoAuth != nil {
		cfg.Server.Auth.AllowLocalNoAuth = *cli.AllowLocalNoAuth
		meta.Overrides["server.auth.allow_local_no_auth"] = "cli"
	}
	if cli.BearerTokenRef != nil {
		cfg.Server.Auth.BearerTokenRef = strings.TrimSpace(*cli.BearerTokenRef)
		meta.Overrides["server.auth.bearer_token_ref"] = "cli"
	}
	if cli.MinProtocolVersion != nil {
		cfg.Server.MinProtocolVersion = strings.TrimSpace(*cli.MinProtocolVersion)
		meta.Overrides["server.min_protocol_version"] = "cli"
	}
	if cli.StatelessHTTP != nil {
		cfg.Server.StatelessHTTP = *cli.StatelessHTTP
		meta.Overrides["server.stateless_http"] = "cli"
	}
	if cli.JSONResponse != nil {
		cfg.Server.JSONResponse = *cli.JSONResponse
		meta.Overrides["server.json_response"] = "cli"
	}
	if cli.OAuthMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*cli.OAuthMode))
		if mode == "" || mode == "off" || mode == "disabled" || mode == "false" {
			cfg.Server.Auth.OAuth.Enabled = false
		} else {
			cfg.Server.Auth.OAuth.Enabled = true
			cfg.Server.Auth.OAuth.Mode = mode
		}
		meta.Overrides["server.auth.oauth.mode"] = "cli"
	}
	if cli.PublicURL != nil {
		cfg.Server.HTTPSecurity.PublicURL = strings.TrimSpace(*cli.PublicURL)
		meta.Overrides["server.http_security.public_url"] = "cli"
	}
	if cli.DLPMode != nil {
		cfg.DLP.Mode = strings.TrimSpace(*cli.DLPMode)
		meta.Overrides["dlp.mode"] = "cli"
	}
	if cli.AuditFile != nil {
		cfg.Audit.File = strings.TrimSpace(*cli.AuditFile)
		meta.Overrides["audit.file"] = "cli"
	}
	if cli.AuditStderr != nil {
		cfg.Audit.Stderr = *cli.AuditStderr
		meta.Overrides["audit.stderr"] = "cli"
	}
	if len(cli.Roots) > 0 {
		// 重复的 --root 组成完整根列表，替代较低优先级的工作区列表，禁止隐式合并。
		cfg.Workspaces = parseRootSpecs(cli.Roots)
		meta.Overrides["workspaces"] = "cli"
	}
}

// parseRootSpecs 支持 "--root id=path" 或 "--root path"（自动从目录名生成不重复 ID）。
func parseRootSpecs(specs []string) []WorkspaceConfig {
	out := make([]WorkspaceConfig, 0, len(specs))
	usedIDs := make(map[string]int)
	for i, raw := range specs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var id, p string
		if eq := strings.IndexByte(raw, '='); eq > 0 && !strings.ContainsAny(raw[:eq], `/\`) && !(len(raw) >= 2 && raw[1] == ':') {
			id = strings.TrimSpace(raw[:eq])
			p = strings.TrimSpace(raw[eq+1:])
		} else {
			p = raw
			base := filepath.Base(filepath.Clean(p))
			id = sanitizeWorkspaceID(base)
			if id == "" {
				id = fmt.Sprintf("ws%d", i+1)
			}
			if cnt := usedIDs[id]; cnt > 0 {
				usedIDs[id] = cnt + 1
				id = fmt.Sprintf("%s-%d", id, cnt+1)
			} else {
				usedIDs[id] = 1
			}
		}
		out = append(out, WorkspaceConfig{
			ID:   id,
			Name: id,
			Path: p,
		})
	}
	return out
}

func sanitizeWorkspaceID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' || r == '.' {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-_")
}

func applySubDefaults(cfg *Config) {
	if cfg.Server.Transport == "" {
		cfg.Server.Transport = TransportStreamableHTTP
	}
	if cfg.Server.Listen == "" {
		cfg.Server.Listen = DefaultListen
	}
	if strings.TrimSpace(cfg.Server.MinProtocolVersion) == "" {
		cfg.Server.MinProtocolVersion = DefaultMinProtocolVersion
	}
	if cfg.Server.Auth.OAuth.Enabled {
		if strings.TrimSpace(cfg.Server.Auth.OAuth.Mode) == "" {
			cfg.Server.Auth.OAuth.Mode = OAuthModeBuiltin
		}
		if len(cfg.Server.Auth.OAuth.ScopesSupported) == 0 {
			cfg.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read", "mcp:write"}
		}
		if len(cfg.Server.Auth.OAuth.RequiredScopes) == 0 {
			cfg.Server.Auth.OAuth.RequiredScopes = []string{"mcp:read"}
		}
		if strings.TrimSpace(cfg.Server.Auth.OAuth.AccessTokenTTL) == "" {
			cfg.Server.Auth.OAuth.AccessTokenTTL = DefaultOAuthAccessTokenTTL.String()
		}
		if strings.TrimSpace(cfg.Server.Auth.OAuth.RefreshTokenTTL) == "" {
			cfg.Server.Auth.OAuth.RefreshTokenTTL = DefaultOAuthRefreshTokenTTL.String()
		}
		if strings.TrimSpace(cfg.Server.Auth.OAuth.ClockSkew) == "" {
			cfg.Server.Auth.OAuth.ClockSkew = DefaultOAuthClockSkew.String()
		}
	}
	if cfg.DLP.Mode == "" {
		cfg.DLP.Mode = DLPModeStrict
	}
	if cfg.Security.MaxFileBytes <= 0 {
		cfg.Security.MaxFileBytes = DefaultMaxFileBytes
	}
	if cfg.Media.MaxSourceBytes <= 0 {
		cfg.Media.MaxSourceBytes = DefaultImageMaxSourceBytes
	}
	if cfg.Media.MaxPixels <= 0 {
		cfg.Media.MaxPixels = DefaultImageMaxPixels
	}
	if cfg.Media.DefaultMaxDimension <= 0 {
		cfg.Media.DefaultMaxDimension = DefaultImageDefaultDimension
	}
	if cfg.Media.MaxOutputBytes <= 0 {
		cfg.Media.MaxOutputBytes = DefaultImageMaxOutputBytes
	}
	if strings.TrimSpace(cfg.Exec.Mode) == "" {
		cfg.Exec.Mode = ExecModeRestricted
	}
	if cfg.Exec.DefaultTimeoutSec == 0 {
		cfg.Exec.DefaultTimeoutSec = DefaultExecDefaultTimeoutSec
	}
	if cfg.Exec.MaxTimeoutSec == 0 {
		cfg.Exec.MaxTimeoutSec = DefaultExecMaxTimeoutSec
	}
	if cfg.Exec.MaxConcurrent == 0 {
		cfg.Exec.MaxConcurrent = DefaultExecMaxConcurrent
	}
	if cfg.Exec.MaxPendingApprovals == 0 {
		cfg.Exec.MaxPendingApprovals = DefaultExecMaxPendingApprovals
	}
	if cfg.Exec.ApprovalTimeoutSec == 0 {
		cfg.Exec.ApprovalTimeoutSec = DefaultExecApprovalTimeoutSec
	}
	if cfg.Exec.MaxOutputBytes == 0 {
		cfg.Exec.MaxOutputBytes = DefaultExecMaxOutputBytes
	}
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		if u.MaxConcurrency <= 0 {
			u.MaxConcurrency = DefaultUpstreamMaxConcurrency
		}
		if u.MaxResponseBytes <= 0 {
			u.MaxResponseBytes = DefaultUpstreamMaxRespBytes
		}
		if strings.TrimSpace(u.Timeout) == "" {
			u.Timeout = DefaultUpstreamTimeout.String()
		}
	}
}

// ValidateOptions 控制校验参数。
type ValidateOptions struct {
	Resolver        *secretstore.Resolver
	AllowEmptyRoots bool
	SkipAuthResolve bool
	IsGUI           bool
}

var validIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Validate 执行完整配置校验，拒绝不安全监听、非法工作区根、重叠根、无效规则等。
func Validate(cfg *Config, opts ValidateOptions) error {
	if cfg.Version != 1 {
		return ValidationError{Field: "version", Message: fmt.Sprintf("unsupported config version %d (expected 1)", cfg.Version)}
	}

	// UI language
	if !i18n.IsValidConfigLanguage(cfg.UI.Language) {
		return ValidationError{Field: "ui.language", Message: fmt.Sprintf("invalid language %q (expected auto, zh-CN, or en)", cfg.UI.Language)}
	}

	// MinProtocolVersion 校验（默认要求 >= 2025-11-25）
	if err := validateProtocolVersion(cfg.Server.MinProtocolVersion); err != nil {
		return err
	}

	// Transport
	switch cfg.Server.Transport {
	case TransportStdio:
		if opts.IsGUI {
			return ValidationError{Field: "server.transport", Message: "stdio transport is only supported by the CLI binary"}
		}
	case TransportStreamableHTTP, TransportLegacySSE, TransportHTTPDual:
		if err := validateHTTPServer(cfg, opts); err != nil {
			return err
		}
	default:
		return ValidationError{Field: "server.transport", Message: fmt.Sprintf("invalid transport %q", cfg.Server.Transport)}
	}

	// Audit primary sink
	if !cfg.Audit.Stderr && strings.TrimSpace(cfg.Audit.File) == "" {
		return ValidationError{Field: "audit", Message: "at least one primary audit output (audit.stderr or audit.file) must be enabled"}
	}

	// DLP mode & custom rules
	if cfg.DLP.Mode != DLPModeStrict && cfg.DLP.Mode != DLPModeReversible {
		return ValidationError{Field: "dlp.mode", Message: fmt.Sprintf("invalid mode %q (expected strict or reversible)", cfg.DLP.Mode)}
	}
	seenRule := make(map[string]struct{})
	for i, r := range cfg.DLP.CustomValueRules {
		if err := validateCustomRule(fmt.Sprintf("dlp.custom_value_rules[%d]", i), r.Name, r.Regex, seenRule); err != nil {
			return err
		}
	}
	for i, r := range cfg.DLP.CustomFieldRules {
		if err := validateCustomRule(fmt.Sprintf("dlp.custom_field_rules[%d]", i), r.Name, r.Regex, seenRule); err != nil {
			return err
		}
	}

	// Workspaces
	wsSet, err := validateWorkspaces(cfg.Workspaces, opts.AllowEmptyRoots)
	if err != nil {
		return err
	}

	// Upstreams
	if err := validateUpstreams(cfg.Upstreams, wsSet); err != nil {
		return err
	}

	// Exec
	if err := validateExecConfig(cfg); err != nil {
		return err
	}

	// Skills
	if err := validateSkillsConfig(cfg.Skills); err != nil {
		return err
	}

	// Resource budgets sanity
	if cfg.Security.MaxFileBytes <= 0 {
		return ValidationError{Field: "security.max_file_bytes", Message: "must be positive"}
	}
	if cfg.Media.MaxSourceBytes <= 0 || cfg.Media.MaxPixels <= 0 || cfg.Media.DefaultMaxDimension <= 0 || cfg.Media.MaxOutputBytes <= 0 {
		return ValidationError{Field: "media", Message: "media limits must be positive"}
	}
	if cfg.Audit.DefaultQueryLimit <= 0 {
		return ValidationError{Field: "audit.default_query_limit", Message: "must be positive"}
	}

	return nil
}

func validateSkillsConfig(s SkillsConfig) error {
	if s.MaxSkillBytes < 0 || s.MaxSkillBytes > 16*1024*1024 {
		return ValidationError{Field: "skills.max_skill_bytes", Message: "must be between 0 and 16777216 bytes"}
	}
	if s.MaxDescriptionBytes < 0 || (s.MaxDescriptionBytes > 0 && s.MaxDescriptionBytes < 256) || s.MaxDescriptionBytes > 64*1024 {
		return ValidationError{Field: "skills.max_description_bytes", Message: "must be 0 (default) or between 256 and 65536 bytes"}
	}
	if dir := strings.TrimSpace(s.GlobalDir); dir != "" {
		if strings.ContainsRune(dir, 0) {
			return ValidationError{Field: "skills.global_dir", Message: "must not contain NUL byte"}
		}
		if filepath.IsAbs(dir) && IsVolumeRoot(filepath.Clean(dir)) {
			return ValidationError{Field: "skills.global_dir", Message: "volume root is not allowed"}
		}
	}
	for k, v := range s.ApprovedWorkspace {
		wsID, name, ok := strings.Cut(strings.TrimSpace(k), "/")
		if !ok || strings.TrimSpace(wsID) == "" || strings.TrimSpace(name) == "" {
			return ValidationError{Field: "skills.approved_workspace", Message: fmt.Sprintf("invalid approval key %q (expected '<workspace_id>/<skill_name>')", k)}
		}
		hash := strings.TrimSpace(v)
		if len(hash) != 64 {
			return ValidationError{Field: "skills.approved_workspace." + k, Message: "expected 64-char hex SHA-256 hash"}
		}
		for _, r := range hash {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return ValidationError{Field: "skills.approved_workspace." + k, Message: "expected 64-char hex SHA-256 hash"}
			}
		}
	}
	return nil
}

func validateCustomRule(field, name, pattern string, seen map[string]struct{}) error {
	name = strings.TrimSpace(name)
	if name == "" || !validIDPattern.MatchString(name) {
		return ValidationError{Field: field + ".name", Message: fmt.Sprintf("invalid rule name %q", name)}
	}
	if _, dup := seen[strings.ToLower(name)]; dup {
		return ValidationError{Field: field + ".name", Message: fmt.Sprintf("duplicate rule name %q", name)}
	}
	seen[strings.ToLower(name)] = struct{}{}
	if strings.TrimSpace(pattern) == "" {
		return ValidationError{Field: field + ".regex", Message: fmt.Sprintf("rule %q regex must not be empty", name)}
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return ValidationError{Field: field + ".regex", Message: fmt.Sprintf("rule %q invalid regex: %v", name, err)}
	}
	return nil
}

func validateHTTPServer(cfg *Config, opts ValidateOptions) error {
	host, portStr, err := net.SplitHostPort(cfg.Server.Listen)
	if err != nil {
		return ValidationError{Field: "server.listen", Message: fmt.Sprintf("invalid host:port %q", cfg.Server.Listen)}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return ValidationError{Field: "server.listen", Message: fmt.Sprintf("invalid port %q", portStr)}
	}

	isLoopback127 := isStrictIPv4Loopback(host)
	isLoopback := IsLoopbackHost(host)

	cert := strings.TrimSpace(cfg.Server.HTTPSecurity.TLSCertFile)
	key := strings.TrimSpace(cfg.Server.HTTPSecurity.TLSKeyFile)
	if (cert == "") != (key == "") {
		return ValidationError{Field: "server.http_security", Message: "tls_cert_file and tls_key_file must both be set or both empty"}
	}

	// 非环回 HTTP 监听必须配置有效令牌或 OAuth 2.0（TLS 证书可选，支持反向代理终止 TLS 或内网明文监听）
	if !isLoopback {
		if cfg.Server.Auth.AllowLocalNoAuth {
			return ValidationError{Field: "server.auth.allow_local_no_auth", Message: "allow_local_no_auth is only permitted when listening on 127.0.0.1"}
		}
		if strings.TrimSpace(cfg.Server.Auth.BearerTokenRef) == "" && !cfg.Server.Auth.OAuth.Enabled {
			return ValidationError{Field: "server.auth.bearer_token_ref", Message: "non-loopback HTTP listen requires bearer_token_ref or server.auth.oauth.enabled"}
		}
	}

	// 本机免鉴权仅允许显式绑定 127.0.0.1
	tokenRef := strings.TrimSpace(cfg.Server.Auth.BearerTokenRef)
	if cfg.Server.Auth.AllowLocalNoAuth && !isLoopback127 {
		return ValidationError{Field: "server.auth.allow_local_no_auth", Message: "allow_local_no_auth is only permitted when listen binds 127.0.0.1"}
	}

	if tokenRef != "" {
		if err := secretstore.ValidateReferenceFormat(tokenRef); err != nil {
			return ValidationError{Field: "server.auth.bearer_token_ref", Message: err.Error()}
		}
		// 显式指定凭据引用时，若解析失败禁止退回免鉴权！
		if !opts.SkipAuthResolve && opts.Resolver != nil {
			res, err := opts.Resolver.Resolve(tokenRef)
			if err != nil {
				return ValidationError{Field: "server.auth.bearer_token_ref", Message: fmt.Sprintf("failed to resolve bearer token reference: %v", err)}
			}
			if res.Value == "" {
				return ValidationError{Field: "server.auth.bearer_token_ref", Message: "resolved bearer token is empty"}
			}
		}
	} else if !cfg.Server.Auth.AllowLocalNoAuth && !cfg.Server.Auth.OAuth.Enabled && !(opts.IsGUI && opts.SkipAuthResolve) {
		// 默认无有效凭据且未启用 OAuth2 时禁止监听（GUI 首次启动加载草稿配置时跳过，由界面引导创建或配置；真正启动服务时仍严格校验）
		return ValidationError{Field: "server.auth.bearer_token_ref", Message: "bearer_token_ref or server.auth.oauth.enabled is required unless allow_local_no_auth is explicitly enabled on 127.0.0.1"}
	}

	if cfg.Server.Auth.OAuth.Enabled {
		if err := validateOAuthConfig(cfg.Server.Auth.OAuth, opts); err != nil {
			return err
		}
	}

	// PublicURL 校验（Cloudflare 隧道 / 反向代理公网地址）
	if pub := strings.TrimSpace(cfg.Server.HTTPSecurity.PublicURL); pub != "" {
		if err := validateHTTPSOrLoopbackURL("server.http_security.public_url", pub); err != nil {
			return err
		}
	}

	// AllowedOrigins 格式校验
	for i, origin := range cfg.Server.HTTPSecurity.AllowedOrigins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return ValidationError{Field: fmt.Sprintf("server.http_security.allowed_origins[%d]", i), Message: fmt.Sprintf("invalid origin %q", origin)}
		}
	}

	return nil
}

func validateWorkspaces(workspaces []WorkspaceConfig, allowEmpty bool) (map[string]struct{}, error) {
	wsSet := make(map[string]struct{}, len(workspaces))
	if len(workspaces) == 0 {
		if allowEmpty {
			return wsSet, nil
		}
		return nil, ValidationError{Field: "workspaces", Message: "at least one workspace root must be configured"}
	}

	type resolvedRoot struct {
		id   string
		path string
		idx  int
	}
	resolved := make([]resolvedRoot, 0, len(workspaces))
	enabledCount := 0

	for i, ws := range workspaces {
		field := fmt.Sprintf("workspaces[%d]", i)
		id := strings.TrimSpace(ws.ID)
		if id == "" || !validIDPattern.MatchString(id) {
			return nil, ValidationError{Field: field + ".id", Message: fmt.Sprintf("invalid workspace id %q", ws.ID)}
		}
		if _, dup := wsSet[id]; dup {
			return nil, ValidationError{Field: field + ".id", Message: fmt.Sprintf("duplicate workspace id %q", id)}
		}
		wsSet[id] = struct{}{}
		if ws.IsEnabled() {
			enabledCount++
		}

		if strings.TrimSpace(ws.Path) == "" {
			return nil, ValidationError{Field: field + ".path", Message: "workspace path must not be empty"}
		}

		canon, err := CanonicalizeRootPath(ws.Path)
		if err != nil {
			return nil, ValidationError{Field: field + ".path", Message: err.Error()}
		}
		if IsVolumeRoot(canon) {
			return nil, ValidationError{Field: field + ".path", Message: "volume root is not allowed as a workspace root"}
		}
		resolved = append(resolved, resolvedRoot{id: id, path: canon, idx: i})
	}

	// 检查重复根和父子重叠根
	sort.Slice(resolved, func(i, j int) bool {
		return len(resolved[i].path) < len(resolved[j].path)
	})
	for i := 0; i < len(resolved); i++ {
		for j := i + 1; j < len(resolved); j++ {
			a := resolved[i]
			b := resolved[j]
			if samePath(a.path, b.path) {
				return nil, ValidationError{
					Field:   fmt.Sprintf("workspaces[%d].path", b.idx),
					Message: fmt.Sprintf("duplicate workspace root with %q", a.id),
				}
			}
			if isSubpath(a.path, b.path) {
				return nil, ValidationError{
					Field:   fmt.Sprintf("workspaces[%d].path", b.idx),
					Message: fmt.Sprintf("workspace root %q overlaps with %q", b.id, a.id),
				}
			}
		}
	}

	if !allowEmpty && enabledCount == 0 {
		return nil, ValidationError{Field: "workspaces", Message: "at least one enabled workspace root must be configured"}
	}

	return wsSet, nil
}

// EffectiveWorkspaces 返回外部 MCP 上游去重且清理空白后的绑定工作区列表；未配置时返回 nil（绝不静默放宽为 "*"）。
func (u UpstreamConfig) EffectiveWorkspaces() []string {
	if len(u.Workspaces) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(u.Workspaces))
	out := make([]string, 0, len(u.Workspaces))
	for _, raw := range u.Workspaces {
		w := strings.TrimSpace(raw)
		if w == "" {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// IsAllWorkspaces 判断外部 MCP 上游是否显式绑定到所有项目（["*"]）。
func (u UpstreamConfig) IsAllWorkspaces() bool {
	eff := u.EffectiveWorkspaces()
	return len(eff) == 1 && eff[0] == UpstreamWorkspaceAll
}

// WorkspaceScopeString 返回外部 MCP 上游的规范化作用域摘要字符串（"*"、"ws1" 或 "ws1,ws2"）。
func (u UpstreamConfig) WorkspaceScopeString() string {
	return strings.Join(u.EffectiveWorkspaces(), ",")
}

// NormalizeUpstreamWorkspaces 规范化外部 MCP 上游的 Workspaces 列表（去空白与去重）。
func NormalizeUpstreamWorkspaces(u *UpstreamConfig) {
	if u == nil {
		return
	}
	u.Workspaces = u.EffectiveWorkspaces()
}

func validateUpstreams(upstreams []UpstreamConfig, wsSet map[string]struct{}) error {
	seenID := make(map[string]struct{}, len(upstreams))
	for i, u := range upstreams {
		field := fmt.Sprintf("upstreams[%d]", i)
		id := strings.TrimSpace(u.ID)
		if id == "" || !validIDPattern.MatchString(id) || strings.Contains(id, "__") {
			return ValidationError{Field: field + ".id", Message: fmt.Sprintf("invalid upstream id %q (must match identifier pattern and must not contain '__')", u.ID)}
		}
		if _, dup := seenID[id]; dup {
			return ValidationError{Field: field + ".id", Message: fmt.Sprintf("duplicate upstream id %q", id)}
		}
		seenID[id] = struct{}{}

		if len(u.Workspaces) == 0 {
			if u.Enabled {
				return ValidationError{Field: field + ".workspaces", Message: `upstream must bind to at least one workspace or ["*"]`}
			}
		}
		hasAll := false
		hasSpecific := false
		for _, rawWS := range u.Workspaces {
			wsID := strings.TrimSpace(rawWS)
			if wsID == "" {
				return ValidationError{Field: field + ".workspaces", Message: "workspace entry must not be empty"}
			}
			if wsID == UpstreamWorkspaceAll {
				hasAll = true
				continue
			}
			hasSpecific = true
			if _, ok := wsSet[wsID]; !ok {
				return ValidationError{Field: field + ".workspaces", Message: fmt.Sprintf("unknown workspace %q", wsID)}
			}
		}
		if hasAll && hasSpecific {
			return ValidationError{Field: field + ".workspaces", Message: `cannot mix "*" with specific workspace IDs`}
		}

		switch u.Transport {
		case TransportStdio:
			if strings.TrimSpace(u.Command) == "" {
				return ValidationError{Field: field + ".command", Message: "stdio upstream requires command"}
			}
		case TransportStreamableHTTP, TransportLegacySSE:
			parsed, err := url.Parse(strings.TrimSpace(u.URL))
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				return ValidationError{Field: field + ".url", Message: "HTTP/SSE upstream requires valid http(s) url"}
			}
		default:
			return ValidationError{Field: field + ".transport", Message: fmt.Sprintf("invalid upstream transport %q", u.Transport)}
		}

		if u.BearerTokenRef != "" {
			if err := secretstore.ValidateReferenceFormat(u.BearerTokenRef); err != nil {
				return ValidationError{Field: field + ".bearer_token_ref", Message: err.Error()}
			}
		}
		if u.OAuth != nil {
			if u.Transport == TransportStdio {
				return ValidationError{Field: field + ".oauth", Message: "oauth is only supported for HTTP/SSE upstreams"}
			}
			if err := validateHTTPSOrLoopbackURL(field+".oauth.token_url", u.OAuth.TokenURL); err != nil {
				return err
			}
			if strings.TrimSpace(u.OAuth.ClientID) == "" {
				return ValidationError{Field: field + ".oauth.client_id", Message: "client_id must not be empty"}
			}
			secretRef := strings.TrimSpace(u.OAuth.ClientSecretRef)
			if secretRef == "" {
				return ValidationError{Field: field + ".oauth.client_secret_ref", Message: "client_secret_ref must not be empty"}
			}
			if err := secretstore.ValidateReferenceFormat(secretRef); err != nil {
				return ValidationError{Field: field + ".oauth.client_secret_ref", Message: err.Error()}
			}
		}

		if strings.TrimSpace(u.Timeout) != "" {
			d, err := time.ParseDuration(u.Timeout)
			if err != nil || d <= 0 {
				return ValidationError{Field: field + ".timeout", Message: fmt.Sprintf("invalid duration %q", u.Timeout)}
			}
		}

		if da := strings.TrimSpace(u.DefaultToolAccess); da != "" {
			if da != ToolAccessAuto && da != ToolAccessRead && da != ToolAccessWrite {
				return ValidationError{Field: field + ".default_tool_access", Message: fmt.Sprintf("invalid default_tool_access %q (expected auto, read, or write)", u.DefaultToolAccess)}
			}
		}

		for toolName, access := range u.ToolAccess {
			if strings.TrimSpace(toolName) == "" {
				return ValidationError{Field: field + ".tool_access", Message: "tool name must not be empty"}
			}
			if access != ToolAccessRead && access != ToolAccessWrite {
				return ValidationError{Field: field + ".tool_access." + toolName, Message: fmt.Sprintf("invalid access %q (expected read or write)", access)}
			}
		}
	}
	return nil
}

// IsValidExecMode 检查命令执行模式名是否合法。
func IsValidExecMode(mode string) bool {
	switch mode {
	case ExecModeRestricted, ExecModeDevelopment, ExecModeTrusted:
		return true
	default:
		return false
	}
}

// ValidateExecRule 校验单条命令规则文本：按空白分项，首项必须为纯程序名，通配符 '*' 仅允许作为末尾独立项出现。
func ValidateExecRule(raw string) error {
	if strings.ContainsRune(raw, 0) {
		return errors.New("rule must not contain NUL byte")
	}
	for _, r := range raw {
		if r < 0x20 && r != ' ' && r != '\t' {
			return errors.New("rule must not contain control characters")
		}
		if r == 0x7f {
			return errors.New("rule must not contain control characters")
		}
	}
	tokens := strings.Fields(raw)
	if len(tokens) == 0 {
		return errors.New("rule must not be empty")
	}
	cmd := tokens[0]
	if cmd == "*" || strings.Contains(cmd, "*") {
		return errors.New("command name in rule must not contain wildcard '*'")
	}
	if strings.ContainsAny(cmd, `/\`) || filepath.VolumeName(cmd) != "" || cmd == "." || cmd == ".." {
		return fmt.Errorf("command name %q in rule must be a bare executable name", cmd)
	}
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "*" {
			if i != len(tokens)-1 {
				return errors.New("wildcard '*' is only allowed as the final standalone token")
			}
			continue
		}
		if strings.Contains(tok, "*") {
			return fmt.Errorf("inline wildcard in token %q is not supported; use trailing standalone '*'", tok)
		}
	}
	return nil
}

func validateExecConfig(cfg *Config) error {
	e := &cfg.Exec
	if strings.TrimSpace(e.Mode) == "" {
		e.Mode = ExecModeRestricted
	}
	if !IsValidExecMode(e.Mode) {
		return ValidationError{Field: "exec.mode", Message: fmt.Sprintf("invalid exec mode %q (expected restricted, development, or trusted)", e.Mode)}
	}
	if e.DefaultTimeoutSec == 0 {
		e.DefaultTimeoutSec = DefaultExecDefaultTimeoutSec
	}
	if e.MaxTimeoutSec == 0 {
		e.MaxTimeoutSec = DefaultExecMaxTimeoutSec
	}
	if e.MaxConcurrent == 0 {
		e.MaxConcurrent = DefaultExecMaxConcurrent
	}
	if e.MaxPendingApprovals == 0 {
		e.MaxPendingApprovals = DefaultExecMaxPendingApprovals
	}
	if e.ApprovalTimeoutSec == 0 {
		e.ApprovalTimeoutSec = DefaultExecApprovalTimeoutSec
	}
	if e.MaxOutputBytes == 0 {
		e.MaxOutputBytes = DefaultExecMaxOutputBytes
	}

	if e.DefaultTimeoutSec < 0 {
		return ValidationError{Field: "exec.default_timeout_sec", Message: "must be positive"}
	}
	if e.MaxTimeoutSec < 0 {
		return ValidationError{Field: "exec.max_timeout_sec", Message: "must be positive"}
	}
	if e.DefaultTimeoutSec > e.MaxTimeoutSec {
		return ValidationError{Field: "exec.default_timeout_sec", Message: "must not exceed exec.max_timeout_sec"}
	}
	if e.MaxConcurrent < 0 {
		return ValidationError{Field: "exec.max_concurrent", Message: "must be positive"}
	}
	if e.MaxPendingApprovals < 0 {
		return ValidationError{Field: "exec.max_pending_approvals", Message: "must be positive"}
	}
	if e.ApprovalTimeoutSec < 0 {
		return ValidationError{Field: "exec.approval_timeout_sec", Message: "must be positive"}
	}
	if e.MaxOutputBytes < 0 {
		return ValidationError{Field: "exec.max_output_bytes", Message: "must be positive"}
	}

	for i, r := range e.Allow {
		if err := ValidateExecRule(r); err != nil {
			return ValidationError{Field: fmt.Sprintf("exec.allow[%d]", i), Message: err.Error()}
		}
	}
	for i, r := range e.Ask {
		if err := ValidateExecRule(r); err != nil {
			return ValidationError{Field: fmt.Sprintf("exec.ask[%d]", i), Message: err.Error()}
		}
	}
	for i, r := range e.Deny {
		if err := ValidateExecRule(r); err != nil {
			return ValidationError{Field: fmt.Sprintf("exec.deny[%d]", i), Message: err.Error()}
		}
	}

	// 收集工作区规范路径和当前目录，禁止 tool_dirs 指向当前目录或与任一工作区重叠
	var wsCanon []string
	for _, ws := range cfg.Workspaces {
		if c, err := CanonicalizeRootPath(ws.Path); err == nil {
			wsCanon = append(wsCanon, c)
		}
	}
	cwdCanon, _ := os.Getwd()
	if cwdCanon != "" {
		if realCWD, err := filepath.EvalSymlinks(cwdCanon); err == nil {
			cwdCanon = filepath.Clean(realCWD)
		}
	}

	for i, rawDir := range e.ToolDirs {
		field := fmt.Sprintf("exec.tool_dirs[%d]", i)
		trimmed := strings.TrimSpace(rawDir)
		if trimmed == "" || trimmed == "." || trimmed == ".." {
			return ValidationError{Field: field, Message: "tool_dir must be an absolute directory path"}
		}
		if !filepath.IsAbs(trimmed) {
			return ValidationError{Field: field, Message: fmt.Sprintf("tool_dir %q must be an absolute path", rawDir)}
		}
		cleanDir := filepath.Clean(trimmed)
		if realDir, err := filepath.EvalSymlinks(cleanDir); err == nil {
			cleanDir = filepath.Clean(realDir)
		}
		if cwdCanon != "" && samePath(cleanDir, cwdCanon) {
			return ValidationError{Field: field, Message: "tool_dir must not be the current working directory"}
		}
		for _, root := range wsCanon {
			if samePath(cleanDir, root) || isSubpath(root, cleanDir) || isSubpath(cleanDir, root) {
				return ValidationError{Field: field, Message: "tool_dir must not overlap any configured workspace root"}
			}
		}
	}

	for i, ws := range cfg.Workspaces {
		prefix := fmt.Sprintf("workspaces[%d]", i)
		if strings.TrimSpace(ws.ExecMode) != "" && !IsValidExecMode(ws.ExecMode) {
			return ValidationError{Field: prefix + ".exec_mode", Message: fmt.Sprintf("invalid exec_mode %q (expected restricted, development, or trusted)", ws.ExecMode)}
		}
		for j, r := range ws.ExecAllow {
			if err := ValidateExecRule(r); err != nil {
				return ValidationError{Field: fmt.Sprintf("%s.exec_allow[%d]", prefix, j), Message: err.Error()}
			}
		}
		for j, r := range ws.ExecAsk {
			if err := ValidateExecRule(r); err != nil {
				return ValidationError{Field: fmt.Sprintf("%s.exec_ask[%d]", prefix, j), Message: err.Error()}
			}
		}
		for j, r := range ws.ExecDeny {
			if err := ValidateExecRule(r); err != nil {
				return ValidationError{Field: fmt.Sprintf("%s.exec_deny[%d]", prefix, j), Message: err.Error()}
			}
		}
	}

	return nil
}

// CanonicalizeRootPath 解析工作区根目录为真实存在的规范目录绝对路径。
func CanonicalizeRootPath(raw string) (string, error) {
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path: %w", err)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("workspace root does not exist or cannot be resolved: %w", err)
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("stat workspace root: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("workspace root must be a directory")
	}
	return filepath.Clean(real), nil
}

// IsVolumeRoot 判断规范路径是否为卷根或系统根（如 "/"、"C:\"、"\\server\share"）。
func IsVolumeRoot(cleanAbs string) bool {
	if cleanAbs == "" {
		return true
	}
	cleanAbs = filepath.Clean(cleanAbs)
	if cleanAbs == string(filepath.Separator) {
		return true
	}
	vol := filepath.VolumeName(cleanAbs)
	if vol != "" {
		rest := strings.TrimPrefix(cleanAbs, vol)
		if rest == "" || rest == string(filepath.Separator) {
			return true
		}
	}
	parent := filepath.Dir(cleanAbs)
	return samePath(parent, cleanAbs)
}

// SamePath 比较两个宿主机路径是否指向同一位置（Windows 下忽略大小写）。
func SamePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// RelSubpath 判断 child 是否位于 parent 目录之下（含相等），返回相对路径（Windows 下忽略大小写）。
func RelSubpath(parent, child string) (string, bool) {
	if strings.TrimSpace(parent) == "" || strings.TrimSpace(child) == "" {
		return "", false
	}
	p := filepath.Clean(parent)
	c := filepath.Clean(child)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
		c = strings.ToLower(c)
	}
	rel, err := filepath.Rel(p, c)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return ".", true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

// IsSubpath 判断 child 是否等于 parent 或为其子路径（Windows 下忽略大小写）。
func IsSubpath(parent, child string) bool {
	_, ok := RelSubpath(parent, child)
	return ok
}

func samePath(a, b string) bool {
	return SamePath(a, b)
}

func isSubpath(parent, child string) bool {
	return IsSubpath(parent, child)
}

func isStrictIPv4Loopback(host string) bool {
	return host == "127.0.0.1"
}

// IsLoopbackHost 判断监听主机名是否仅绑定本机环回地址。
func IsLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// EffectiveTimeout 解析上游配置超时时间，解析失败回退默认值。
func (u UpstreamConfig) EffectiveTimeout() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(u.Timeout)); err == nil && d > 0 {
		return d
	}
	return DefaultUpstreamTimeout
}

// EffectiveAccessTokenTTL 返回内置 OAuth 2.1 访问令牌有效期。
func (o OAuthConfig) EffectiveAccessTokenTTL() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(o.AccessTokenTTL)); err == nil && d > 0 {
		return d
	}
	return DefaultOAuthAccessTokenTTL
}

// EffectiveRefreshTokenTTL 返回内置 OAuth 2.1 刷新令牌有效期。
func (o OAuthConfig) EffectiveRefreshTokenTTL() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(o.RefreshTokenTTL)); err == nil && d > 0 {
		return d
	}
	return DefaultOAuthRefreshTokenTTL
}

// EffectiveClockSkew 返回 OAuth 2.0 令牌校验时钟偏移容忍。
func (o OAuthConfig) EffectiveClockSkew() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(o.ClockSkew)); err == nil && d >= 0 {
		return d
	}
	return DefaultOAuthClockSkew
}

// DynamicRegistrationEnabled 返回内置 OAuth 2.1 是否允许 RFC 7591 动态客户端注册（默认开启）。
func (o OAuthConfig) DynamicRegistrationEnabled() bool {
	if o.AllowDynamicRegistration == nil {
		return true
	}
	return *o.AllowDynamicRegistration
}

// ClientMetadataDocEnabled 返回内置 OAuth 2.1 是否允许 MCP 2025-11-25 Client ID Metadata Document（默认开启）。
func (o OAuthConfig) ClientMetadataDocEnabled() bool {
	if o.AllowClientMetadataDoc == nil {
		return true
	}
	return *o.AllowClientMetadataDoc
}

var validMCPProtocolVersions = map[string]struct{}{
	"2024-11-05": {},
	"2025-03-26": {},
	"2025-06-18": {},
	"2025-11-25": {},
	"2026-07-28": {},
}

func validateProtocolVersion(ver string) error {
	v := strings.TrimSpace(ver)
	if v == "" {
		return nil
	}
	if _, ok := validMCPProtocolVersions[v]; !ok {
		return ValidationError{
			Field:   "server.min_protocol_version",
			Message: fmt.Sprintf("unsupported MCP protocol version %q (supported: 2025-11-25, 2026-07-28, or legacy 2024-11-05/2025-03-26/2025-06-18)", v),
		}
	}
	return nil
}

func validateHTTPSOrLoopbackURL(field, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ValidationError{Field: field, Message: "URL must not be empty"}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ValidationError{Field: field, Message: fmt.Sprintf("invalid URL %q", raw)}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return ValidationError{Field: field, Message: fmt.Sprintf("non-loopback URL %q must use https", raw)}
	default:
		return ValidationError{Field: field, Message: fmt.Sprintf("unsupported URL scheme %q (expected https or loopback http)", u.Scheme)}
	}
}

func validateOAuthConfig(o OAuthConfig, opts ValidateOptions) error {
	mode := strings.ToLower(strings.TrimSpace(o.Mode))
	if mode == "" {
		mode = OAuthModeBuiltin
	}
	if mode != OAuthModeBuiltin && mode != OAuthModeExternal {
		return ValidationError{Field: "server.auth.oauth.mode", Message: fmt.Sprintf("invalid oauth mode %q (expected builtin or external)", o.Mode)}
	}
	if strings.TrimSpace(o.ResourceURL) != "" {
		if err := validateHTTPSOrLoopbackURL("server.auth.oauth.resource_url", o.ResourceURL); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.Issuer) != "" {
		if err := validateHTTPSOrLoopbackURL("server.auth.oauth.issuer", o.Issuer); err != nil {
			return err
		}
	}
	for i, srv := range o.AuthorizationServers {
		if err := validateHTTPSOrLoopbackURL(fmt.Sprintf("server.auth.oauth.authorization_servers[%d]", i), srv); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.AccessTokenTTL) != "" {
		if d, err := time.ParseDuration(strings.TrimSpace(o.AccessTokenTTL)); err != nil || d <= 0 {
			return ValidationError{Field: "server.auth.oauth.access_token_ttl", Message: fmt.Sprintf("invalid duration %q", o.AccessTokenTTL)}
		}
	}
	if strings.TrimSpace(o.RefreshTokenTTL) != "" {
		if d, err := time.ParseDuration(strings.TrimSpace(o.RefreshTokenTTL)); err != nil || d <= 0 {
			return ValidationError{Field: "server.auth.oauth.refresh_token_ttl", Message: fmt.Sprintf("invalid duration %q", o.RefreshTokenTTL)}
		}
	}
	if strings.TrimSpace(o.ClockSkew) != "" {
		if d, err := time.ParseDuration(strings.TrimSpace(o.ClockSkew)); err != nil || d < 0 {
			return ValidationError{Field: "server.auth.oauth.clock_skew", Message: fmt.Sprintf("invalid duration %q", o.ClockSkew)}
		}
	}

	if mode == OAuthModeExternal {
		if len(o.AuthorizationServers) == 0 && strings.TrimSpace(o.Issuer) == "" {
			return ValidationError{Field: "server.auth.oauth.authorization_servers", Message: "external OAuth mode requires at least one authorization_servers URL or issuer"}
		}
		if strings.TrimSpace(o.JWKSURL) != "" {
			if err := validateHTTPSOrLoopbackURL("server.auth.oauth.jwks_url", o.JWKSURL); err != nil {
				return err
			}
		}
		if strings.TrimSpace(o.IntrospectionEndpoint) != "" {
			if err := validateHTTPSOrLoopbackURL("server.auth.oauth.introspection_endpoint", o.IntrospectionEndpoint); err != nil {
				return err
			}
			if ref := strings.TrimSpace(o.IntrospectionClientSecretRef); ref != "" {
				if err := secretstore.ValidateReferenceFormat(ref); err != nil {
					return ValidationError{Field: "server.auth.oauth.introspection_client_secret_ref", Message: err.Error()}
				}
				if !opts.SkipAuthResolve && opts.Resolver != nil {
					res, err := opts.Resolver.Resolve(ref)
					if err != nil {
						return ValidationError{Field: "server.auth.oauth.introspection_client_secret_ref", Message: fmt.Sprintf("failed to resolve introspection client secret: %v", err)}
					}
					if res.Value == "" {
						return ValidationError{Field: "server.auth.oauth.introspection_client_secret_ref", Message: "resolved introspection client secret is empty"}
					}
				}
			}
		}
	}

	seenClients := make(map[string]struct{}, len(o.Clients))
	for i, c := range o.Clients {
		field := fmt.Sprintf("server.auth.oauth.clients[%d]", i)
		cid := strings.TrimSpace(c.ClientID)
		if cid == "" {
			return ValidationError{Field: field + ".client_id", Message: "client_id must not be empty"}
		}
		if _, dup := seenClients[cid]; dup {
			return ValidationError{Field: field + ".client_id", Message: fmt.Sprintf("duplicate client_id %q", cid)}
		}
		seenClients[cid] = struct{}{}
		if ref := strings.TrimSpace(c.ClientSecretRef); ref != "" {
			if err := secretstore.ValidateReferenceFormat(ref); err != nil {
				return ValidationError{Field: field + ".client_secret_ref", Message: err.Error()}
			}
			if !opts.SkipAuthResolve && opts.Resolver != nil {
				res, err := opts.Resolver.Resolve(ref)
				if err != nil {
					return ValidationError{Field: field + ".client_secret_ref", Message: fmt.Sprintf("failed to resolve oauth client secret: %v", err)}
				}
				if res.Value == "" {
					return ValidationError{Field: field + ".client_secret_ref", Message: "resolved oauth client secret is empty"}
				}
			}
		}
		for j, ru := range c.RedirectURIs {
			if err := validateHTTPSOrLoopbackURL(fmt.Sprintf("%s.redirect_uris[%d]", field, j), ru); err != nil {
				return err
			}
		}
	}
	return nil
}
