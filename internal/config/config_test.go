package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
)

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }

func TestUpstreamCloneHasIndependentSettings(t *testing.T) {
	src := UpstreamConfig{
		AllowBinaryOutput: new(true),
		ToolAccess:        map[string]string{"list": "read"},
		OAuth:             &UpstreamOAuthConfig{Scopes: []string{"read"}},
	}
	copied := src.Clone()
	*copied.AllowBinaryOutput = false
	copied.ToolAccess["list"] = "write"
	copied.OAuth.Scopes[0] = "write"
	if !src.AllowsBinaryOutput() || src.ToolAccess["list"] != "read" || src.OAuth.Scopes[0] != "read" {
		t.Fatal("changing the copy affected upstream settings")
	}
}

func TestConfigPrecedenceAndExplicitFalse(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	dirC := t.TempDir()

	cfgFile := filepath.Join(t.TempDir(), "config.yaml")
	yamlContent := `version: 1
server:
  transport: streamable_http
  listen: "127.0.0.1:19000"
  readonly: true
  auth:
    bearer_token_ref: "env://RCM_TEST_TOKEN"
workspaces:
  - id: fromfile
    path: "` + filepath.ToSlash(dirA) + `"
editing:
  hashline_enabled: true
`
	if err := os.WriteFile(cfgFile, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	envMap := map[string]string{
		"RCM_TEST_TOKEN": "tok-1234567890",
		"RCM_LISTEN":     "127.0.0.1:19001",
		"RCM_HASHLINE":   "false",
		"RCM_ROOTS":      dirB,
	}
	lookup := func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}
	resolver := secretstore.NewResolver(nil)
	resolver.SetLookupEnv(lookup)

	cfg, meta, err := Load(LoadOptions{
		CLI: CLIOverrides{
			ConfigPath: cfgFile,
			ReadOnly:   boolPtr(false), // 显式 false 覆盖文件中的 true
			Roots:      []string{"cliws=" + dirC},
		},
		LookupEnv: lookup,
		Resolver:  resolver,
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if cfg.Server.ReadOnly {
		t.Fatalf("expected CLI readonly=false to override file true")
	}
	if cfg.Server.Listen != "127.0.0.1:19001" {
		t.Fatalf("expected env listen override, got %q", cfg.Server.Listen)
	}
	if cfg.Editing.HashlineEnabled {
		t.Fatalf("expected env RCM_HASHLINE=false to override file true")
	}
	if len(cfg.Workspaces) != 1 || cfg.Workspaces[0].ID != "cliws" {
		t.Fatalf("expected CLI --root to replace lower-priority roots without merging, got %+v", cfg.Workspaces)
	}
	if meta.Overrides["server.readonly"] != "cli" || meta.Overrides["server.listen"] != "env" {
		t.Fatalf("unexpected override metadata: %+v", meta.Overrides)
	}
}

func TestConfigValidationRejectsUnsafeAndInvalidCases(t *testing.T) {
	parent := t.TempDir()
	child := filepath.Join(parent, "sub")
	if err := os.MkdirAll(child, 0o750); err != nil {
		t.Fatal(err)
	}

	t.Run("reject unknown yaml field", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "bad.yaml")
		content := "version: 1\nunknown_field: true\n"
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(LoadOptions{CLI: CLIOverrides{ConfigPath: p}}); err == nil {
			t.Fatalf("expected unknown field error")
		}
	})

	t.Run("reject empty workspaces", func(t *testing.T) {
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		if err := Validate(&cfg, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "workspaces") {
			t.Fatalf("expected workspaces error, got %v", err)
		}
	})

	t.Run("reject volume root", func(t *testing.T) {
		vol := filepath.VolumeName(parent)
		root := vol + string(filepath.Separator)
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		cfg.Workspaces = []WorkspaceConfig{{ID: "disk", Path: root}}
		if err := Validate(&cfg, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "volume root") {
			t.Fatalf("expected volume root rejection, got %v", err)
		}
	})

	t.Run("reject duplicate and overlapping roots", func(t *testing.T) {
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		cfg.Workspaces = []WorkspaceConfig{
			{ID: "a", Path: parent},
			{ID: "b", Path: parent},
		}
		if err := Validate(&cfg, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate root rejection, got %v", err)
		}

		cfg.Workspaces = []WorkspaceConfig{
			{ID: "a", Path: parent},
			{ID: "b", Path: child, ReadOnly: true},
		}
		if err := Validate(&cfg, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Fatalf("expected overlapping root rejection, got %v", err)
		}
	})

	t.Run("non-loopback allows HTTP without TLS when auth is configured, still requires auth and paired TLS", func(t *testing.T) {
		// 0.0.0.0 without TLS succeeds when bearer_token_ref is configured
		cfg := Default()
		cfg.Workspaces = []WorkspaceConfig{{ID: "app", Path: parent}}
		cfg.Server.Listen = "0.0.0.0:18080"
		cfg.Server.Auth.BearerTokenRef = "env://RCM_REMOTE_TOKEN"
		if err := Validate(&cfg, ValidateOptions{}); err != nil {
			t.Fatalf("expected non-loopback 0.0.0.0 without TLS to succeed when bearer_token_ref is set, got %v", err)
		}

		// 0.0.0.0 without TLS succeeds when OAuth is enabled
		cfgOAuth := Default()
		cfgOAuth.Workspaces = []WorkspaceConfig{{ID: "app", Path: parent}}
		cfgOAuth.Server.Listen = "0.0.0.0:18080"
		cfgOAuth.Server.Auth.OAuth.Enabled = true
		cfgOAuth.Server.Auth.OAuth.Mode = OAuthModeBuiltin
		if err := Validate(&cfgOAuth, ValidateOptions{}); err != nil {
			t.Fatalf("expected non-loopback 0.0.0.0 without TLS to succeed when OAuth is enabled, got %v", err)
		}

		// Partial TLS config (cert without key) must still fail
		cfgPartialTLS := cfg
		cfgPartialTLS.Server.HTTPSecurity.TLSCertFile = "/tmp/server.crt"
		if err := Validate(&cfgPartialTLS, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "tls_cert_file") {
			t.Fatalf("expected partial TLS rejection, got %v", err)
		}

		// 0.0.0.0 without auth must still fail
		cfgNoAuth := Default()
		cfgNoAuth.Workspaces = []WorkspaceConfig{{ID: "app", Path: parent}}
		cfgNoAuth.Server.Listen = "0.0.0.0:18080"
		if err := Validate(&cfgNoAuth, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "bearer_token_ref") {
			t.Fatalf("expected auth rejection for non-loopback without token or OAuth, got %v", err)
		}

		// 0.0.0.0 with allow_local_no_auth=true must still fail
		cfgNoAuth.Server.Auth.AllowLocalNoAuth = true
		if err := Validate(&cfgNoAuth, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "allow_local_no_auth") {
			t.Fatalf("expected allow_local_no_auth rejection for non-loopback, got %v", err)
		}

		// Local 127.0.0.1 with explicit broken token ref + allow_local_no_auth=true MUST FAIL (no silent fallback)
		cfg2 := Default()
		cfg2.Workspaces = []WorkspaceConfig{{ID: "app", Path: parent}}
		cfg2.Server.Listen = "127.0.0.1:18080"
		cfg2.Server.Auth.AllowLocalNoAuth = true
		cfg2.Server.Auth.BearerTokenRef = "env://RCM_DOES_NOT_EXIST"
		resolver := secretstore.NewResolver(nil)
		resolver.SetLookupEnv(func(string) (string, bool) { return "", false })
		if err := Validate(&cfg2, ValidateOptions{Resolver: resolver}); err == nil {
			t.Fatalf("expected failure when explicit bearer_token_ref fails to resolve even if allow_local_no_auth=true")
		}

		// Local 127.0.0.1 with empty token ref + allow_local_no_auth=true succeeds
		cfg2.Server.Auth.BearerTokenRef = ""
		if err := Validate(&cfg2, ValidateOptions{Resolver: resolver}); err != nil {
			t.Fatalf("expected local debug no-auth on 127.0.0.1 to succeed, got %v", err)
		}
	})

	t.Run("reject invalid custom regex naming rule", func(t *testing.T) {
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		cfg.Workspaces = []WorkspaceConfig{{ID: "app", Path: parent}}
		cfg.DLP.CustomValueRules = []CustomValueRule{{Name: "broken_rule", Regex: "[unclosed"}}
		err := Validate(&cfg, ValidateOptions{})
		if err == nil || !strings.Contains(err.Error(), "broken_rule") {
			t.Fatalf("expected rule name in error, got %v", err)
		}
	})

	t.Run("reject upstream ID containing double underscore", func(t *testing.T) {
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		cfg.Workspaces = []WorkspaceConfig{{ID: "app", Path: parent}}
		cfg.Upstreams = []UpstreamConfig{{ID: "bad__id", Workspaces: []string{"app"}, Transport: TransportStdio, Command: "git"}}
		if err := Validate(&cfg, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "__") {
			t.Fatalf("expected __ rejection, got %v", err)
		}
	})
}

func TestConfigAcceptsCurrentAuditSettingsOnly(t *testing.T) {
	for _, tc := range []struct {
		name      string
		data      string
		wantError string
	}{
		{"current", "version: 1\naudit:\n  default_query_limit: 37\n", ""},
		{"invalid limit", "audit:\n  default_query_limit: 0\n", "default_query_limit"},
		{"unsupported version", "version: 0\n", "version"},
		{"unknown audit field", "audit:\n  max_memory_events: 37\n", "max_memory_events"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, _, err := Load(LoadOptions{
				CLI:             CLIOverrides{ConfigPath: path, Transport: strPtr(TransportStdio)},
				AllowEmptyRoots: true,
				LookupEnv:       func(string) (string, bool) { return "", false },
			})
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("expected error for %s, got %v", tc.wantError, err)
				}
				return
			}
			if err != nil || cfg.Audit.DefaultQueryLimit != 37 {
				t.Fatalf("query limit %d, err %v", cfg.Audit.DefaultQueryLimit, err)
			}
		})
	}
}

func TestDefaultValuesMatchDoc05(t *testing.T) {
	d := Default()
	if d.DLP.Mode != DLPModeReversible {
		t.Fatalf("default dlp.mode must be reversible, got %q", d.DLP.Mode)
	}
	if !d.Server.JSONResponse {
		t.Fatalf("default server.json_response must be true")
	}
	if d.Editing.HashlineEnabled {
		t.Fatalf("default hashline must be false")
	}
	if d.Server.Auth.AllowLocalNoAuth {
		t.Fatalf("default allow_local_no_auth must be false")
	}
	if d.Server.MinProtocolVersion != DefaultMinProtocolVersion {
		t.Fatalf("default min_protocol_version must be %q, got %q", DefaultMinProtocolVersion, d.Server.MinProtocolVersion)
	}
	if !d.Audit.Stderr || d.Audit.DefaultQueryLimit != 5000 {
		t.Fatalf("unexpected audit defaults: %+v", d.Audit)
	}
}

func TestOAuthAndProtocolVersionValidation(t *testing.T) {
	wsDir := t.TempDir()

	// 1. Reject invalid min_protocol_version
	cfgBadVer := Default()
	cfgBadVer.Server.Transport = TransportStdio
	cfgBadVer.Server.MinProtocolVersion = "2020-01-01"
	cfgBadVer.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
	if err := Validate(&cfgBadVer, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "min_protocol_version") {
		t.Fatalf("expected invalid protocol version error, got %v", err)
	}

	// 2. Builtin OAuth allows empty bearer_token_ref on loopback
	cfgBuiltin := Default()
	cfgBuiltin.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
	cfgBuiltin.Server.Auth.OAuth.Enabled = true
	cfgBuiltin.Server.Auth.OAuth.Mode = OAuthModeBuiltin
	if err := Validate(&cfgBuiltin, ValidateOptions{}); err != nil {
		t.Fatalf("expected builtin OAuth config to validate, got %v", err)
	}

	// 3. External OAuth requires authorization_servers or issuer and rejects non-https remote URLs
	cfgExtMissing := Default()
	cfgExtMissing.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
	cfgExtMissing.Server.Auth.OAuth.Enabled = true
	cfgExtMissing.Server.Auth.OAuth.Mode = OAuthModeExternal
	if err := Validate(&cfgExtMissing, ValidateOptions{}); err == nil {
		t.Fatalf("expected external OAuth without authorization_servers to fail")
	}

	cfgExtInsecure := cfgExtMissing
	cfgExtInsecure.Server.Auth.OAuth.AuthorizationServers = []string{"http://idp.example.com"}
	if err := Validate(&cfgExtInsecure, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected non-loopback http authorization_server rejection, got %v", err)
	}

	cfgExtOK := cfgExtMissing
	cfgExtOK.Server.Auth.OAuth.AuthorizationServers = []string{"https://idp.example.com"}
	cfgExtOK.Server.Auth.OAuth.JWKSURL = "https://idp.example.com/.well-known/jwks.json"
	if err := Validate(&cfgExtOK, ValidateOptions{}); err != nil {
		t.Fatalf("expected valid external OAuth config, got %v", err)
	}

	// 4. Reject plaintext client_secret_ref on OAuth client
	cfgPlainSecret := cfgBuiltin
	cfgPlainSecret.Server.Auth.OAuth.Clients = []OAuthClientConfig{
		{ClientID: "c1", ClientSecretRef: "raw-plaintext-not-a-ref"},
	}
	if err := Validate(&cfgPlainSecret, ValidateOptions{}); err == nil {
		t.Fatalf("expected plaintext client_secret_ref rejection")
	}
}

func TestResolveDefaultConfigPath(t *testing.T) {
	dir := t.TempDir()
	adj := filepath.Join(dir, "config.yaml")
	noEnv := func(string) (string, bool) { return "", false }

	// 1. 文件尚未存在时：仍返回默认同目录路径，但 shouldLoad=false（允许 GUI 首次保存创建）
	p, load, explicit := ResolveDefaultConfigPath("", noEnv, adj)
	if p != adj || load || explicit {
		t.Fatalf("missing adjacent file: got (%q, %v, %v), want (%q, false, false)", p, load, explicit, adj)
	}

	// 2. 同目录 config.yaml 存在时：自动加载
	if err := os.WriteFile(adj, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, load, explicit = ResolveDefaultConfigPath("", noEnv, adj)
	if p != adj || !load || explicit {
		t.Fatalf("existing adjacent file: got (%q, %v, %v), want (%q, true, false)", p, load, explicit, adj)
	}

	// 3. RCM_CONFIG 优先于同目录默认文件
	envPath := filepath.Join(dir, "from-env.yaml")
	withEnv := func(k string) (string, bool) {
		if k == "RCM_CONFIG" {
			return envPath, true
		}
		return "", false
	}
	p, load, explicit = ResolveDefaultConfigPath("", withEnv, adj)
	if p != envPath || !load || !explicit {
		t.Fatalf("env override: got (%q, %v, %v), want (%q, true, true)", p, load, explicit, envPath)
	}

	// 4. CLI --config 优先于 RCM_CONFIG 与同目录默认文件
	cliPath := filepath.Join(dir, "from-cli.yaml")
	p, load, explicit = ResolveDefaultConfigPath(cliPath, withEnv, adj)
	if p != cliPath || !load || !explicit {
		t.Fatalf("cli override: got (%q, %v, %v), want (%q, true, true)", p, load, explicit, cliPath)
	}
}

func TestDefaultStorageDirs(t *testing.T) {
	if got := filepath.Base(DefaultAuthsDir()); got != DefaultAuthsDirName {
		t.Fatalf("expected DefaultAuthsDir base %q, got %q", DefaultAuthsDirName, got)
	}
	if got := filepath.Base(DefaultLogsDir()); got != DefaultLogsDirName {
		t.Fatalf("expected DefaultLogsDir base %q, got %q", DefaultLogsDirName, got)
	}
	if got := filepath.Dir(DefaultAdjacentConfigPath()); got != DefaultAppDir() {
		t.Fatalf("expected config.yaml adjacent to app dir %q, got %q", DefaultAppDir(), got)
	}

	appDir := t.TempDir()
	cfgPath := filepath.Join(appDir, "config.yaml")
	if got, want := AuthsDirForConfig(cfgPath), filepath.Join(appDir, "auths"); got != want {
		t.Fatalf("AuthsDirForConfig: got %q, want %q", got, want)
	}
	if got, want := LogsDirForConfig(cfgPath), filepath.Join(appDir, "logs"); got != want {
		t.Fatalf("LogsDirForConfig: got %q, want %q", got, want)
	}
}

func TestUILanguageConfigAndEnvOverride(t *testing.T) {
	wsDir := t.TempDir()

	// 1. Default ui.language is "auto"
	def := Default()
	if def.UI.Language != "auto" {
		t.Fatalf("expected default ui.language=auto, got %q", def.UI.Language)
	}

	// 2. Valid ui.language values pass validation
	for _, lang := range []string{"", "auto", "zh-CN", "en"} {
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		cfg.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
		cfg.UI.Language = lang
		if err := Validate(&cfg, ValidateOptions{}); err != nil {
			t.Fatalf("expected ui.language=%q to validate, got %v", lang, err)
		}
	}

	// 3. Invalid ui.language is rejected
	bad := Default()
	bad.Server.Transport = TransportStdio
	bad.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
	bad.UI.Language = "fr-FR"
	if err := Validate(&bad, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "ui.language") {
		t.Fatalf("expected ui.language validation error, got %v", err)
	}

	// 4. RCM_LANG env overrides config file ui.language
	cfgFile := filepath.Join(t.TempDir(), "config.yaml")
	yamlContent := "version: 1\nserver:\n  transport: stdio\nui:\n  language: zh-CN\nworkspaces:\n  - id: app\n    path: \"" + filepath.ToSlash(wsDir) + "\"\n"
	if err := os.WriteFile(cfgFile, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, meta, err := Load(LoadOptions{
		CLI: CLIOverrides{ConfigPath: cfgFile},
		LookupEnv: func(k string) (string, bool) {
			if k == "RCM_LANG" {
				return "en", true
			}
			return "", false
		},
	})
	if err != nil {
		t.Fatalf("Load with RCM_LANG failed: %v", err)
	}
	if cfg.UI.Language != "en" {
		t.Fatalf("expected RCM_LANG=en override, got %q", cfg.UI.Language)
	}
	if meta.Overrides["ui.language"] != "env" {
		t.Fatalf("expected ui.language override metadata=env, got %+v", meta.Overrides)
	}
}

func TestValidateSkillsConfig(t *testing.T) {
	wsDir := t.TempDir()
	base := func() Config {
		c := Default()
		c.Server.Transport = TransportStdio
		c.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
		return c
	}

	// Valid config passes
	valid := base()
	valid.Skills.MaxSkillBytes = 512 * 1024
	valid.Skills.MaxDescriptionBytes = 2048
	valid.Skills.ApprovedWorkspace = map[string]string{
		"app/my-skill": strings.Repeat("a", 64),
	}
	if err := Validate(&valid, ValidateOptions{}); err != nil {
		t.Fatalf("expected valid skills config, got %v", err)
	}

	// Negative max_skill_bytes rejected
	badSize := base()
	badSize.Skills.MaxSkillBytes = -1
	if err := Validate(&badSize, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "skills.max_skill_bytes") {
		t.Fatalf("expected skills.max_skill_bytes error, got %v", err)
	}

	// Too-small max_description_bytes rejected
	badDesc := base()
	badDesc.Skills.MaxDescriptionBytes = 64
	if err := Validate(&badDesc, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "skills.max_description_bytes") {
		t.Fatalf("expected skills.max_description_bytes error, got %v", err)
	}

	// Invalid approval key rejected
	badKey := base()
	badKey.Skills.ApprovedWorkspace = map[string]string{"no-slash": strings.Repeat("a", 64)}
	if err := Validate(&badKey, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "skills.approved_workspace") {
		t.Fatalf("expected skills.approved_workspace key error, got %v", err)
	}

	// Invalid approval hash rejected
	badHash := base()
	badHash.Skills.ApprovedWorkspace = map[string]string{"app/demo": "not-a-sha256"}
	if err := Validate(&badHash, ValidateOptions{}); err == nil || !strings.Contains(err.Error(), "skills.approved_workspace") {
		t.Fatalf("expected skills.approved_workspace hash error, got %v", err)
	}
}

func TestAtomicSaveYAMLSubpathAndLinuxDefaultAppDir(t *testing.T) {
	// 1. SaveYAML writes atomically and leaves no temp artifacts
	dir := t.TempDir()
	wsDir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := Default()
	cfg.Server.Transport = TransportStdio
	cfg.Workspaces = []WorkspaceConfig{{ID: "app", Path: wsDir}}
	if err := SaveYAML(cfgPath, cfg); err != nil {
		t.Fatalf("SaveYAML failed: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.yaml" {
		t.Fatalf("expected only config.yaml after atomic save, got %d entries", len(entries))
	}

	// 2. IsSubpath / RelSubpath handles Windows case-insensitivity for non-existent paths
	if runtime.GOOS == "windows" {
		if !IsSubpath(`D:\Project\App`, `d:\project\app\tools`) {
			t.Fatal("expected Windows IsSubpath to match case-insensitively")
		}
		if rel, ok := RelSubpath(`D:\Project\App`, `d:\project\app\logs`); !ok || rel != "logs" {
			t.Fatalf("expected RelSubpath=logs, got (%q, %v)", rel, ok)
		}
		if IsSubpath(`D:\Project\App`, `d:\project\app2\tools`) {
			t.Fatal("expected sibling prefix NOT to match IsSubpath")
		}
	}

	// 3. Linux /usr/bin install falls back to UserConfigDir/remote-coding-mcp when no adjacent config.yaml exists
	gotLinux := resolveDefaultAppDir("linux", "/usr/bin", func() (string, error) {
		return "/home/alice/.config", nil
	}, func(string) bool { return false })
	if want := filepath.Join(filepath.Clean("/home/alice/.config"), "remote-coding-mcp"); gotLinux != want {
		t.Fatalf("linux /usr/bin fallback: got %q, want %q", gotLinux, want)
	}
	// Portable directory keeps adjacent layout
	gotPortable := resolveDefaultAppDir("linux", "/home/alice/tools/rcm", func() (string, error) {
		return "/home/alice/.config", nil
	}, func(string) bool { return false })
	if want := filepath.Clean("/home/alice/tools/rcm"); gotPortable != want {
		t.Fatalf("linux portable dir: got %q, want %q", gotPortable, want)
	}
}

func TestValidateUpstreamWorkspaceAllOrMulti(t *testing.T) {
	wsDir1 := t.TempDir()
	wsDir2 := t.TempDir()
	baseCfg := func(multi []string) Config {
		cfg := Default()
		cfg.Server.Transport = TransportStdio
		cfg.Workspaces = []WorkspaceConfig{
			{ID: "app", Path: wsDir1},
			{ID: "web", Path: wsDir2},
		}
		cfg.Upstreams = []UpstreamConfig{
			{
				ID:         "ext1",
				Enabled:    true,
				Workspaces: multi,
				Transport:  TransportStdio,
				Command:    "echo",
			},
		}
		return cfg
	}

	// Valid: explicit ["*"], single ["app"], multi-select ["app", "web"], deduplication
	validCases := []struct {
		multi []string
		want  string
	}{
		{multi: []string{UpstreamWorkspaceAll}, want: "*"},
		{multi: []string{"app"}, want: "app"},
		{multi: []string{"app", "web"}, want: "app,web"},
		{multi: []string{"app", "app", "web"}, want: "app,web"},
	}
	for _, tc := range validCases {
		cfg := baseCfg(tc.multi)
		if err := Validate(&cfg, ValidateOptions{}); err != nil {
			t.Fatalf("expected %v to be valid, got error: %v", tc.multi, err)
		}
		if got := cfg.Upstreams[0].WorkspaceScopeString(); got != tc.want {
			t.Fatalf("WorkspaceScopeString(%v) = %q, want %q", tc.multi, got, tc.want)
		}
	}

	// Normalization check
	uMulti := UpstreamConfig{Workspaces: []string{" app ", "app", "web"}}
	NormalizeUpstreamWorkspaces(&uMulti)
	if len(uMulti.Workspaces) != 2 || uMulti.Workspaces[0] != "app" || uMulti.Workspaces[1] != "web" {
		t.Fatalf("unexpected normalized multi upstream: %+v", uMulti)
	}
	uAll := UpstreamConfig{Workspaces: []string{" * "}}
	NormalizeUpstreamWorkspaces(&uAll)
	if !uAll.IsAllWorkspaces() || len(uAll.Workspaces) != 1 || uAll.Workspaces[0] != "*" {
		t.Fatalf("unexpected normalized all upstream: %+v", uAll)
	}

	// Invalid: empty workspaces (must NOT silently widen to "*"), empty element, mixed "*" + specific, unknown workspace
	invalidCases := [][]string{
		nil,
		{},
		{""},
		{"*", "app"},
		{"missing-ws"},
		{"app", "missing-ws"},
	}
	for _, inv := range invalidCases {
		cfg := baseCfg(inv)
		if err := Validate(&cfg, ValidateOptions{}); err == nil {
			t.Fatalf("expected workspaces %v to fail validation", inv)
		}
	}

	// Disabled upstream with empty workspaces is allowed (e.g. after bound workspace removal)
	// and must still fail closed (EffectiveWorkspaces() == nil, never widened to "*").
	disabledEmpty := baseCfg(nil)
	disabledEmpty.Upstreams[0].Enabled = false
	if err := Validate(&disabledEmpty, ValidateOptions{}); err != nil {
		t.Fatalf("expected disabled upstream with empty workspaces to pass validation, got %v", err)
	}
	if eff := disabledEmpty.Upstreams[0].EffectiveWorkspaces(); len(eff) != 0 || disabledEmpty.Upstreams[0].IsAllWorkspaces() {
		t.Fatalf("disabled empty upstream must stay empty and never widen to '*': got %v", eff)
	}

	// All workspaces disabled must fail validation unless AllowEmptyRoots is set
	disabled := false
	allDisabled := Default()
	allDisabled.Server.Transport = TransportStdio
	allDisabled.Workspaces = []WorkspaceConfig{
		{ID: "app", Path: wsDir1, Enabled: &disabled},
	}
	if err := Validate(&allDisabled, ValidateOptions{}); err == nil {
		t.Fatal("expected all-disabled workspaces to fail validation when AllowEmptyRoots=false")
	}
	if err := Validate(&allDisabled, ValidateOptions{AllowEmptyRoots: true}); err != nil {
		t.Fatalf("expected all-disabled workspaces to pass when AllowEmptyRoots=true, got %v", err)
	}
}
