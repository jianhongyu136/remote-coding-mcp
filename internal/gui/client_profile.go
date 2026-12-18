package gui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

// ClientMCPConfigJSON 生成可直接粘贴到第三方 MCP 客户端（Cursor / Claude / VS Code / Cline / Cherry Studio 等）的标准 mcpServers JSON。
// includeSecret=false 时仅输出安全占位符（供界面预览或脱敏模板复制）；includeSecret=true 时按需填入真实 Bearer 令牌供剪贴板直拷。
// authVariant 支持 "auto" | "bearer" | "oauth2"。
func (c *Controller) ClientMCPConfigJSON(includeSecret bool, authVariant string) (string, error) {
	snap := c.RuntimeSnapshot()
	c.mu.Lock()
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	tlsCert := strings.TrimSpace(c.DraftCfg.Server.HTTPSecurity.TLSCertFile)
	publicURL := strings.TrimRight(strings.TrimSpace(c.DraftCfg.Server.HTTPSecurity.PublicURL), "/")
	oauthEnabled := c.DraftCfg.Server.Auth.OAuth.Enabled
	c.mu.Unlock()

	endpoint := "/mcp"
	clientType := "streamable-http"
	if snap.Transport == config.TransportLegacySSE {
		endpoint = "/sse"
		clientType = "sse"
	}
	var serverURL string
	if publicURL != "" {
		if strings.HasSuffix(publicURL, "/mcp") || strings.HasSuffix(publicURL, "/sse") {
			serverURL = publicURL
		} else {
			serverURL = publicURL + endpoint
		}
	} else {
		scheme := "http"
		if tlsCert != "" {
			scheme = "https"
		}
		serverURL = fmt.Sprintf("%s://%s%s", scheme, snap.ListenAddr, endpoint)
	}

	mode := strings.ToLower(strings.TrimSpace(authVariant))
	if mode == "" || mode == "auto" {
		if oauthEnabled && ref == "" {
			mode = "oauth2"
		} else if ref != "" {
			mode = "bearer"
		} else {
			mode = "none"
		}
	}

	// 客户端应发送协商后的版本，服务端最低版本不能作为固定请求头。
	headers := make(map[string]string)
	switch mode {
	case "bearer":
		if includeSecret {
			tok, err := c.ResolveBearerSecretForCopy()
			if err != nil {
				return "", err
			}
			headers["Authorization"] = "Bearer " + tok
		} else {
			placeholder := "<YOUR_BEARER_TOKEN>"
			if ref != "" {
				placeholder = "<resolved from " + ref + ">"
			}
			headers["Authorization"] = "Bearer " + placeholder
		}
	case "oauth2":
		// OAuth 2.1 客户端通过 RFC 9728 /.well-known/oauth-protected-resource/mcp 自动完成发现与授权，无需静态 Authorization 头
	}

	type mcpServerEntry struct {
		Type    string            `json:"type"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers,omitempty"`
	}
	doc := struct {
		MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	}{
		MCPServers: map[string]mcpServerEntry{
			"remote-coding-mcp": {
				Type:    clientType,
				URL:     serverURL,
				Headers: headers,
			},
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// ConnectionGuide 生成使用凭据引用与 OAuth 2.1 发现信息的连接说明，绝不包含任何明文令牌。
func (c *Controller) ConnectionGuide() string {
	snap := c.RuntimeSnapshot()
	c.mu.Lock()
	ref := strings.TrimSpace(c.DraftCfg.Server.Auth.BearerTokenRef)
	tlsCert := c.DraftCfg.Server.HTTPSecurity.TLSCertFile
	publicURL := strings.TrimRight(strings.TrimSpace(c.DraftCfg.Server.HTTPSecurity.PublicURL), "/")
	oauthCfg := c.DraftCfg.Server.Auth.OAuth
	minVer := strings.TrimSpace(c.DraftCfg.Server.MinProtocolVersion)
	c.mu.Unlock()

	if minVer == "" {
		minVer = config.DefaultMinProtocolVersion
	}
	endpoint := "/mcp"
	if snap.Transport == config.TransportLegacySSE {
		endpoint = "/sse"
	}
	var base string
	if publicURL != "" {
		base = strings.TrimSuffix(strings.TrimSuffix(publicURL, "/mcp"), "/sse")
	} else {
		scheme := "http"
		if strings.TrimSpace(tlsCert) != "" {
			scheme = "https"
		}
		base = fmt.Sprintf("%s://%s", scheme, snap.ListenAddr)
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("Endpoint:  %s%s", base, endpoint))
	lines = append(lines, fmt.Sprintf("Transport: %s  (Mcp-Protocol-Version >= %s)", snap.Transport, minVer))
	if oauthCfg.Enabled {
		mode := oauthCfg.Mode
		if mode == "" {
			mode = config.OAuthModeBuiltin
		}
		lines = append(lines, fmt.Sprintf("OAuth 2.1: enabled (%s)", mode))
		lines = append(lines, fmt.Sprintf("Metadata:  %s/.well-known/oauth-protected-resource%s", base, endpoint))
		if mode == config.OAuthModeBuiltin {
			lines = append(lines, fmt.Sprintf("Auth Srv:  %s/.well-known/oauth-authorization-server", base))
		}
	}
	if ref != "" {
		lines = append(lines, "Bearer:    Authorization: Bearer <resolved from "+ref+">")
	} else if !oauthCfg.Enabled {
		lines = append(lines, "Bearer:    (no auth — local 127.0.0.1 debug only)")
	}
	return strings.Join(lines, "\n")
}
