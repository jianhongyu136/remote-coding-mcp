package gui

import (
	"errors"
	"os"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func loadDiskConfig(path string) (config.Config, error) {
	cfg, _, err := config.Load(config.LoadOptions{
		CLI:             config.CLIOverrides{ConfigPath: path},
		LookupEnv:       func(string) (string, bool) { return "", false },
		AllowEmptyRoots: true,
		SkipAuthResolve: true,
		IsGUI:           true,
	})
	return cfg, err
}

// writeConfig 仅把用户主动改过的覆盖项写入磁盘。SavedCfg 始终保留界面看到的生效值，
// 否则单纯加载环境变量也会被标记为未保存修改。
func (c *Controller) writeConfig(path string, cfg config.Config) error {
	c.mu.Lock()
	overrides := c.Overrides
	if len(overrides) == 0 {
		c.mu.Unlock()
		return config.SaveGUI(path, cfg)
	}
	base := cloneConfig(c.SavedCfg)
	c.mu.Unlock()

	disk, err := loadDiskConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		disk = config.Default()
	} else if err != nil {
		return err
	}

	keepOverride(overrides, "server.transport", &cfg.Server.Transport, base.Server.Transport, disk.Server.Transport)
	keepOverride(overrides, "server.listen", &cfg.Server.Listen, base.Server.Listen, disk.Server.Listen)
	keepOverride(overrides, "server.readonly", &cfg.Server.ReadOnly, base.Server.ReadOnly, disk.Server.ReadOnly)
	keepOverride(overrides, "editing.hashline_enabled", &cfg.Editing.HashlineEnabled, base.Editing.HashlineEnabled, disk.Editing.HashlineEnabled)
	keepOverride(overrides, "server.auth.allow_local_no_auth", &cfg.Server.Auth.AllowLocalNoAuth, base.Server.Auth.AllowLocalNoAuth, disk.Server.Auth.AllowLocalNoAuth)
	keepOverride(overrides, "server.auth.bearer_token_ref", &cfg.Server.Auth.BearerTokenRef, base.Server.Auth.BearerTokenRef, disk.Server.Auth.BearerTokenRef)
	keepOverride(overrides, "server.min_protocol_version", &cfg.Server.MinProtocolVersion, base.Server.MinProtocolVersion, disk.Server.MinProtocolVersion)
	keepOverride(overrides, "server.stateless_http", &cfg.Server.StatelessHTTP, base.Server.StatelessHTTP, disk.Server.StatelessHTTP)
	keepOverride(overrides, "server.json_response", &cfg.Server.JSONResponse, base.Server.JSONResponse, disk.Server.JSONResponse)
	keepOverride(overrides, "server.auth.oauth.mode", &cfg.Server.Auth.OAuth.Mode, base.Server.Auth.OAuth.Mode, disk.Server.Auth.OAuth.Mode)
	keepOverride(overrides, "server.auth.oauth.mode", &cfg.Server.Auth.OAuth.Enabled, base.Server.Auth.OAuth.Enabled, disk.Server.Auth.OAuth.Enabled)
	keepOverride(overrides, "server.http_security.public_url", &cfg.Server.HTTPSecurity.PublicURL, base.Server.HTTPSecurity.PublicURL, disk.Server.HTTPSecurity.PublicURL)
	keepOverride(overrides, "dlp.mode", &cfg.DLP.Mode, base.DLP.Mode, disk.DLP.Mode)
	keepOverride(overrides, "audit.file", &cfg.Audit.File, base.Audit.File, disk.Audit.File)
	keepOverride(overrides, "audit.stderr", &cfg.Audit.Stderr, base.Audit.Stderr, disk.Audit.Stderr)
	keepOverride(overrides, "ui.language", &cfg.UI.Language, base.UI.Language, disk.UI.Language)
	keepOverride(overrides, "workspaces", &cfg.Workspaces, base.Workspaces, disk.Workspaces)
	return config.SaveGUI(path, cfg)
}

func keepOverride[T any](overrides map[string]string, key string, value *T, base, disk T) {
	if overrides[key] != "" && deepEqualNormalized(*value, base) {
		*value = disk
	}
}
