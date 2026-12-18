package transport

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"html/template"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
)

const (
	maxOAuthBodyBytes   = 64 * 1024
	maxDynamicClients   = 256
	maxPendingAuthCodes = 512
	maxPendingConsents  = 512
	maxRefreshTokens    = 4096
	maxRevokedJTIs      = 8192
	maxClientMetaCache  = 256
	clientMetaCacheTTL  = 5 * time.Minute
	authCodeTTL         = 5 * time.Minute
	consentNonceTTL     = 10 * time.Minute
	jwksCacheTTL        = 15 * time.Minute
	jwksMinRefreshWait  = 30 * time.Second
)

// OAuthProvider 实现遵循 MCP 2025-11-25+ 规范的 OAuth 2.0 / 2.1 能力：
//   - RFC 9728 受保护资源元数据（/.well-known/oauth-protected-resource 及路径级端点）
//   - 内置 OAuth 2.1 授权服务器（RFC 8414 元数据、JWKS ES256、RFC 7591 动态注册、
//     Client ID Metadata Document、强制 PKCE S256、RFC 8707 resource 绑定、RFC 9207 iss、
//     Refresh Token 轮换、Client Credentials 授权与 RFC 7009 撤销）
//   - 外部 IdP 资源服务器模式（JWKS RS256/ES256/EdDSA 验签 + RFC 7662 Token Introspection）
type OAuthProvider struct {
	rt         *runtime.Runtime
	cfg        config.OAuthConfig
	boundAddr  string
	useTLS     bool
	httpClient *http.Client

	// 内置模式 ES256 签名密钥
	signingKey *ecdsa.PrivateKey
	signingKID string

	// 本地操作员审批码（用于内置授权同意页防 CSRF / 防越权，绝不写入审计日志）
	consentCode string

	// 外部自省凭据（启动时通过 secretstore.Resolver 解析）
	introspectClientID     string
	introspectClientSecret string

	mu                sync.Mutex
	clientsPath       string
	signingKeyPath    string
	sessionStatePath  string
	clients           map[string]*oauthClientRecord
	dynamicOrder      []string
	consents          map[string]*pendingConsent
	authCodes         map[string]*authCodeRecord
	refreshTokens     map[string]*refreshTokenRecord
	revokedJTIs       map[string]time.Time
	revokedGen        uint64
	clientMetaCache   map[string]*cachedClientMeta

	// 外部 JWKS 缓存
	jwksMu          sync.Mutex
	jwksURL         string
	jwksKeys        map[string]crypto.PublicKey
	jwksFallbackKey []crypto.PublicKey
	jwksFetchedAt   time.Time
	jwksLastTryAt   time.Time
}

type oauthClientRecord struct {
	ClientID                string
	ClientSecretHash        [32]byte
	HasSecret               bool
	ClientName              string
	RedirectURIs            []string
	GrantTypes              []string
	Scopes                  []string
	TokenEndpointAuthMethod string
	Dynamic                 bool
}

type pendingConsent struct {
	ClientID            string
	ClientName          string
	ClientAllowedScopes []string
	RedirectURI         string
	State               string
	Scope               string
	Scopes              []string
	ExplicitScope       bool
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	Issuer              string
	ExpiresAt           time.Time
}

type consentScopeOption struct {
	Name     string
	Label    string
	Checked  bool
	Required bool
}

type authCodeRecord struct {
	ClientID      string
	RedirectURI   string
	Scopes        []string
	CodeChallenge string
	Resource      string
	Subject       string
	ExpiresAt     time.Time
}

type refreshTokenRecord struct {
	ClientID  string
	Subject   string
	Scopes    []string
	Resource  string
	ExpiresAt time.Time
}

type cachedClientMeta struct {
	rec       *oauthClientRecord
	expiresAt time.Time
}

// NewOAuthProvider 根据运行期配置初始化 OAuth 2.0 / 2.1 提供者。
func NewOAuthProvider(rt *runtime.Runtime, boundAddr string) (*OAuthProvider, error) {
	fullCfg := rt.Config()
	ocfg := fullCfg.Server.Auth.OAuth
	if ocfg.Mode == "" {
		ocfg.Mode = config.OAuthModeBuiltin
	}
	if len(ocfg.ScopesSupported) == 0 {
		ocfg.ScopesSupported = []string{"mcp:read", "mcp:write"}
	}
	if len(ocfg.RequiredScopes) == 0 {
		ocfg.RequiredScopes = []string{"mcp:read"}
	}

	useTLS := strings.TrimSpace(fullCfg.Server.HTTPSecurity.TLSCertFile) != "" &&
		strings.TrimSpace(fullCfg.Server.HTTPSecurity.TLSKeyFile) != ""

	p := &OAuthProvider{
		rt:        rt,
		cfg:       ocfg,
		boundAddr: boundAddr,
		useTLS:    useTLS,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		clients:         make(map[string]*oauthClientRecord),
		consents:        make(map[string]*pendingConsent),
		authCodes:       make(map[string]*authCodeRecord),
		refreshTokens:   make(map[string]*refreshTokenRecord),
		revokedJTIs:     make(map[string]time.Time),
		clientMetaCache: make(map[string]*cachedClientMeta),
		jwksURL:         strings.TrimSpace(ocfg.JWKSURL),
		jwksKeys:        make(map[string]crypto.PublicKey),
	}

	if ocfg.Mode == config.OAuthModeBuiltin {
		storage := "memory"
		if dir := rt.AuthsDir(); dir != "" {
			p.clientsPath = filepath.Join(dir, "oauth-clients.json")
			p.signingKeyPath = filepath.Join(dir, "oauth-signing-key.json")
			p.sessionStatePath = filepath.Join(dir, "oauth-sessions.json")
			storage = "auths"
		}
		if err := p.loadPersistedDynamicClients(); err != nil {
			return nil, fmt.Errorf("load OAuth client registrations: %w", err)
		}
		if err := p.loadPersistedOAuthState(); err != nil {
			return nil, fmt.Errorf("load OAuth sessions: %w", err)
		}
		if err := p.loadOrCreateSigningKey(); err != nil {
			return nil, fmt.Errorf("load OAuth signing key: %w", err)
		}

		// 从 Runtime 获取本地操作员 OAuth 同意审批码（若已初始化则复用，否则生成并同步到 Runtime）
		p.consentCode = rt.EnsureOAuthConsentCode()

		rt.Audit().Record(audit.Event{
			Tool: "oauth_start", Source: "oauth", Transport: "oauth", Outcome: audit.OutcomeAllowed,
			TargetPath: fmt.Sprintf("storage=%s clients=%d refresh=%d", storage, len(p.dynamicOrder), len(p.refreshTokens)),
		})

		// 加载预注册客户端（配置文件中的显式预注册条目始终覆盖同 ID 动态记录）
		for _, c := range ocfg.Clients {
			rec := &oauthClientRecord{
				ClientID:     strings.TrimSpace(c.ClientID),
				ClientName:   strings.TrimSpace(c.ClientName),
				RedirectURIs: append([]string(nil), c.RedirectURIs...),
				GrantTypes:   append([]string(nil), c.GrantTypes...),
				Scopes:       append([]string(nil), c.Scopes...),
			}
			if rec.ClientName == "" {
				rec.ClientName = rec.ClientID
			}
			if len(rec.GrantTypes) == 0 {
				rec.GrantTypes = []string{"authorization_code", "refresh_token"}
			}
			if ref := strings.TrimSpace(c.ClientSecretRef); ref != "" {
				res, err := rt.Resolver().Resolve(ref)
				if err != nil {
					return nil, fmt.Errorf("resolve oauth client %q secret: %w", rec.ClientID, err)
				}
				rec.ClientSecretHash = sha256.Sum256([]byte(res.Value))
				rec.HasSecret = true
				rec.TokenEndpointAuthMethod = "client_secret_basic"
			} else {
				rec.TokenEndpointAuthMethod = "none"
			}
			p.clients[rec.ClientID] = rec
		}
	} else {
		// external 模式：若配置了自省客户端密钥引用，启动时解析
		p.introspectClientID = strings.TrimSpace(ocfg.IntrospectionClientID)
		if ref := strings.TrimSpace(ocfg.IntrospectionClientSecretRef); ref != "" {
			res, err := rt.Resolver().Resolve(ref)
			if err != nil {
				return nil, fmt.Errorf("resolve oauth introspection client secret: %w", err)
			}
			p.introspectClientSecret = res.Value
		}
	}

	return p, nil
}

// ConsentCode 返回内置 OAuth 2.1 授权同意页使用的本地审批码（供桌面提示或测试使用）。
func (p *OAuthProvider) ConsentCode() string {
	return p.consentCode
}

// SetHTTPClient 替换 OAuthProvider 访问外部 JWKS / 自省 / Client ID Metadata Document 所用的 HTTP 客户端（供测试或自定义 TLS 使用）。
func (p *OAuthProvider) SetHTTPClient(c *http.Client) {
	if c != nil {
		p.httpClient = c
	}
}

// DynamicClientInfo 描述通过 RFC 7591 动态注册的 OAuth 客户端摘要（不含任何密钥哈希或明文）。
type DynamicClientInfo struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	Scopes                  []string `json:"scopes,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
}

// ListDynamicClients 返回当前已注册并生效的动态 OAuth 客户端列表。
func (p *OAuthProvider) ListDynamicClients() []DynamicClientInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]DynamicClientInfo, 0, len(p.dynamicOrder))
	for _, cid := range p.dynamicOrder {
		rec, ok := p.clients[cid]
		if !ok || !rec.Dynamic {
			continue
		}
		out = append(out, DynamicClientInfo{
			ClientID:                rec.ClientID,
			ClientName:              rec.ClientName,
			RedirectURIs:            append([]string(nil), rec.RedirectURIs...),
			GrantTypes:              append([]string(nil), rec.GrantTypes...),
			Scopes:                  append([]string(nil), rec.Scopes...),
			TokenEndpointAuthMethod: rec.TokenEndpointAuthMethod,
		})
	}
	return out
}

// RemoveDynamicClient 移除指定的动态注册 OAuth 客户端、撤销其刷新令牌与待处理授权并持久化。
func (p *OAuthProvider) RemoveDynamicClient(clientID string) bool {
	cid := strings.TrimSpace(clientID)
	if cid == "" {
		return false
	}
	p.mu.Lock()
	rec, ok := p.clients[cid]
	if !ok || !rec.Dynamic {
		p.mu.Unlock()
		return false
	}
	delete(p.clients, cid)
	kept := make([]string, 0, len(p.dynamicOrder))
	for _, id := range p.dynamicOrder {
		if id != cid {
			kept = append(kept, id)
		}
	}
	p.dynamicOrder = kept
	for k, rt := range p.refreshTokens {
		if rt != nil && rt.ClientID == cid {
			delete(p.refreshTokens, k)
		}
	}
	for k, ac := range p.authCodes {
		if ac != nil && ac.ClientID == cid {
			delete(p.authCodes, k)
		}
	}
	for k, c := range p.consents {
		if c != nil && c.ClientID == cid {
			delete(p.consents, k)
		}
	}
	clientsErr := p.savePersistedDynamicClientsLocked()
	stateErr := p.savePersistedOAuthStateLocked()
	p.mu.Unlock()
	if clientsErr != nil || stateErr != nil {
		p.recordStorageError("oauth_remove_client")
		return false
	}
	return true
}

// RevokeAll 撤销所有已签发的内置访问令牌与刷新令牌（用于令牌轮换或主动注销）。
func (p *OAuthProvider) RevokeAll() {
	p.mu.Lock()
	p.revokedGen++
	p.refreshTokens = make(map[string]*refreshTokenRecord)
	p.authCodes = make(map[string]*authCodeRecord)
	p.consents = make(map[string]*pendingConsent)
	err := p.savePersistedOAuthStateLocked()
	p.mu.Unlock()
	if err != nil {
		p.recordStorageError("oauth_revoke_all")
	}
}

// ResourceURLForRequest 返回规范的受保护资源 URI（RFC 9728 & RFC 8707）。
func (p *OAuthProvider) ResourceURLForRequest(req *http.Request, endpointPath string) string {
	if configured := strings.TrimSpace(p.cfg.ResourceURL); configured != "" {
		return strings.TrimRight(configured, "/")
	}
	base := p.requestOrigin(req)
	ep := endpointPath
	if ep == "" {
		if p.rt.Config().Server.Transport == config.TransportLegacySSE {
			ep = "/sse"
		} else {
			ep = "/mcp"
		}
	}
	if !strings.HasPrefix(ep, "/") {
		ep = "/" + ep
	}
	return base + ep
}

// ResourceMetadataURLForRequest 返回受保护资源元数据发现端点 URL（用于 WWW-Authenticate 头）。
func (p *OAuthProvider) ResourceMetadataURLForRequest(req *http.Request, endpointPath string) string {
	base := p.requestOrigin(req)
	if endpointPath == "/sse" || strings.HasPrefix(endpointPath, "/sse/") {
		return base + "/.well-known/oauth-protected-resource/sse"
	}
	return base + "/.well-known/oauth-protected-resource/mcp"
}

// IssuerForRequest 返回授权服务器 Issuer URI。
func (p *OAuthProvider) IssuerForRequest(req *http.Request) string {
	if configured := strings.TrimSpace(p.cfg.Issuer); configured != "" {
		return strings.TrimRight(configured, "/")
	}
	if p.cfg.Mode == config.OAuthModeExternal && len(p.cfg.AuthorizationServers) > 0 {
		return strings.TrimRight(strings.TrimSpace(p.cfg.AuthorizationServers[0]), "/")
	}
	return p.requestOrigin(req)
}

func (p *OAuthProvider) requestOrigin(req *http.Request) string {
	// 1. 若配置了公网反代 / Cloudflare 隧道域名（server.http_security.public_url），始终以此生成对外 HTTPS 元数据地址
	if pub := normalizePublicOrigin(p.rt.Config().Server.HTTPSecurity.PublicURL); pub != "" {
		return pub
	}
	scheme := "http"
	if p.useTLS || (req != nil && req.TLS != nil) {
		scheme = "https"
	} else if req != nil && isRemoteLoopback(req.RemoteAddr) && strings.EqualFold(strings.TrimSpace(req.Header.Get("X-Forwarded-Proto")), "https") {
		// 本机环回反向代理（如 cloudflared）转发的 HTTPS 协议标记
		scheme = "https"
	}
	host := p.boundAddr
	if req != nil && strings.TrimSpace(req.Host) != "" {
		host = strings.TrimSpace(req.Host)
	}
	if host == "" {
		host = p.rt.Config().Server.Listen
	}
	return scheme + "://" + host
}

// ServeOAuthRoute 处理所有 OAuth 2.0 / 2.1 发现、注册、授权、令牌与撤销路由。
// 返回 true 表示已处理该请求；返回 false 表示继续走常规 MCP 鉴权与路由。
func (p *OAuthProvider) ServeOAuthRoute(w http.ResponseWriter, req *http.Request) bool {
	path := req.URL.Path
	switch path {
	case "/.well-known/oauth-protected-resource":
		p.serveProtectedResourceMetadata(w, req, "")
		return true
	case "/.well-known/oauth-protected-resource/mcp":
		p.serveProtectedResourceMetadata(w, req, "/mcp")
		return true
	case "/.well-known/oauth-protected-resource/sse":
		p.serveProtectedResourceMetadata(w, req, "/sse")
		return true
	}

	if p.cfg.Mode != config.OAuthModeBuiltin {
		return false
	}

	switch path {
	case "/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/mcp",
		"/.well-known/openid-configuration":
		p.serveAuthServerMetadata(w, req)
		return true
	case "/.well-known/jwks.json":
		p.serveJWKS(w, req)
		return true
	case "/oauth/register":
		p.serveDynamicRegistration(w, req)
		return true
	case "/oauth/authorize":
		p.serveAuthorize(w, req)
		return true
	case "/oauth/token":
		p.serveToken(w, req)
		return true
	case "/oauth/revoke":
		p.serveRevoke(w, req)
		return true
	default:
		return false
	}
}

// EffectiveScopesSupported 返回当前生效的 OAuth Scope 列表；
// 当服务端启用全局只读（server.readonly=true）时自动过滤 mcp:write 与 mcp:exec；
// mcp:exec 仅在同时启用命令执行（exec.enabled=true）且配置/GUI 显式将 mcp:exec 放入 scopes_supported（或 required_scopes）时才开放。
func (p *OAuthProvider) EffectiveScopesSupported() []string {
	base := p.cfg.ScopesSupported
	if len(base) == 0 {
		base = []string{"mcp:read", "mcp:write"}
	}
	readOnly := p.rt != nil && p.rt.Config().Server.ReadOnly
	execEnabled := p.rt != nil && p.rt.Config().Exec.Enabled && !readOnly
	out := make([]string, 0, len(base)+1)
	for _, s := range base {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if readOnly && (s == "mcp:write" || s == "mcp:exec") {
			continue
		}
		if !execEnabled && s == "mcp:exec" {
			continue
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if execEnabled && slices.Contains(p.cfg.RequiredScopes, "mcp:exec") && !slices.Contains(out, "mcp:exec") {
		out = append(out, "mcp:exec")
	}
	if len(out) == 0 {
		return []string{"mcp:read"}
	}
	return out
}

// AdvertisedScopes 返回首次 401 WWW-Authenticate 挑战头通告的 Scope 集合。
// 当操作员显式开启了 exec.enabled 与 OAuth mcp:exec 支持时，将其一并通告给客户端申请，
// 而在浏览器同意页默认仍不勾选 mcp:exec——这样批准时无论勾选与否，签发的 scope 永远是客户端所请求范围的子集，
// 严格遵循 RFC 6749 §3.3 / §5.1，避免严格客户端（如 Gemini）因收到未请求的额外 scope 而拒收令牌。
func (p *OAuthProvider) AdvertisedScopes() []string {
	out := p.EffectiveScopesSupported()
	readOnly := p.rt != nil && p.rt.Config().Server.ReadOnly
	for _, reqSc := range p.cfg.RequiredScopes {
		reqSc = strings.TrimSpace(reqSc)
		if reqSc == "" || (readOnly && (reqSc == "mcp:write" || reqSc == "mcp:exec")) {
			continue
		}
		if !slices.Contains(out, reqSc) {
			out = append(out, reqSc)
		}
	}
	if len(out) == 0 {
		return []string{"mcp:read"}
	}
	return out
}

func (p *OAuthProvider) serveProtectedResourceMetadata(w http.ResponseWriter, req *http.Request, endpointPath string) {
	authServers := append([]string(nil), p.cfg.AuthorizationServers...)
	if p.cfg.Mode == config.OAuthModeBuiltin || len(authServers) == 0 {
		authServers = []string{p.IssuerForRequest(req)}
	}
	meta := &oauthex.ProtectedResourceMetadata{
		Resource:               p.ResourceURLForRequest(req, endpointPath),
		AuthorizationServers:   authServers,
		ScopesSupported:        p.EffectiveScopesSupported(),
		BearerMethodsSupported: []string{"header"},
		ResourceName:           i18n.T("app.name"),
	}
	auth.ProtectedResourceMetadataHandler(meta).ServeHTTP(w, req)
}

func (p *OAuthProvider) serveAuthServerMetadata(w http.ResponseWriter, req *http.Request) {
	setPublicDiscoveryCORS(w)
	if req.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuer := p.IssuerForRequest(req)
	meta := &oauthex.AuthServerMeta{
		Issuer:                                     issuer,
		AuthorizationEndpoint:                      issuer + "/oauth/authorize",
		TokenEndpoint:                              issuer + "/oauth/token",
		JWKSURI:                                    issuer + "/.well-known/jwks.json",
		RevocationEndpoint:                         issuer + "/oauth/revoke",
		ScopesSupported:                            p.EffectiveScopesSupported(),
		ResponseTypesSupported:                     []string{"code"},
		GrantTypesSupported:                        []string{"authorization_code", "refresh_token", "client_credentials"},
		TokenEndpointAuthMethodsSupported:          []string{"none", "client_secret_basic", "client_secret_post"},
		CodeChallengeMethodsSupported:              []string{"S256"},
		ClientIDMetadataDocumentSupported:          p.cfg.ClientMetadataDocEnabled(),
		AuthorizationResponseIssParameterSupported: true,
	}
	if p.cfg.DynamicRegistrationEnabled() {
		meta.RegistrationEndpoint = issuer + "/oauth/register"
	}
	writeJSON(w, http.StatusOK, meta)
}

func (p *OAuthProvider) serveJWKS(w http.ResponseWriter, req *http.Request) {
	setPublicDiscoveryCORS(w)
	if req.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pub := p.signingKey.PublicKey
	coordLen := (pub.Curve.Params().BitSize + 7) / 8
	xBytes := make([]byte, coordLen)
	yBytes := make([]byte, coordLen)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)

	jwks := map[string]any{
		"keys": []map[string]any{
			{
				"kty": "EC",
				"crv": "P-256",
				"use": "sig",
				"alg": "ES256",
				"kid": p.signingKID,
				"x":   base64.RawURLEncoding.EncodeToString(xBytes),
				"y":   base64.RawURLEncoding.EncodeToString(yBytes),
			},
		},
	}
	writeJSON(w, http.StatusOK, jwks)
}

func (p *OAuthProvider) serveDynamicRegistration(w http.ResponseWriter, req *http.Request) {
	if !p.cfg.DynamicRegistrationEnabled() {
		writeOAuthError(w, http.StatusForbidden, "invalid_request", "dynamic client registration is disabled")
		return
	}
	if req.Method == http.MethodOptions {
		setOAuthEndpointCORS(w, req, p.rt.Config().Server.HTTPSecurity.AllowedOrigins)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	setOAuthEndpointCORS(w, req, p.rt.Config().Server.HTTPSecurity.AllowedOrigins)

	body, err := io.ReadAll(io.LimitReader(req.Body, maxOAuthBodyBytes+1))
	if err != nil || len(body) > maxOAuthBodyBytes {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "request body too large or unreadable")
		return
	}
	var meta oauthex.ClientRegistrationMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON metadata")
		return
	}
	if len(meta.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris must not be empty")
		return
	}
	for _, ru := range meta.RedirectURIs {
		if err := validateOAuthRedirectURI(ru); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", err.Error())
			return
		}
	}

	authMethod := strings.TrimSpace(meta.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = "none"
	}
	if authMethod != "none" && authMethod != "client_secret_basic" && authMethod != "client_secret_post" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}
	grants := meta.GrantTypes
	if len(grants) == 0 {
		grants = []string{"authorization_code", "refresh_token"}
	}
	// 动态注册客户端不允许自动获得 client_credentials（高权限机器授权仅允许预注册）
	for _, g := range grants {
		if g != "authorization_code" && g != "refresh_token" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported grant_type for dynamic registration")
			return
		}
	}
	respTypes := meta.ResponseTypes
	if len(respTypes) == 0 {
		respTypes = []string{"code"}
	}

	clientID := "rcm_dyn_" + randomHex(12)
	var clientSecret string
	rec := &oauthClientRecord{
		ClientID:                clientID,
		ClientName:              strings.TrimSpace(meta.ClientName),
		RedirectURIs:            append([]string(nil), meta.RedirectURIs...),
		GrantTypes:              append([]string(nil), grants...),
		Scopes:                  strings.Fields(meta.Scope),
		TokenEndpointAuthMethod: authMethod,
		Dynamic:                 true,
	}
	if rec.ClientName == "" {
		rec.ClientName = clientID
	}
	if authMethod != "none" {
		clientSecret = randomHex(24)
		rec.ClientSecretHash = sha256.Sum256([]byte(clientSecret))
		rec.HasSecret = true
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now())
	var evicted *oauthClientRecord
	evictedIdx := -1
	if len(p.dynamicOrder) >= maxDynamicClients {
		activeClients := make(map[string]struct{}, len(p.refreshTokens))
		for _, rt := range p.refreshTokens {
			if rt.ClientID != "" {
				activeClients[rt.ClientID] = struct{}{}
			}
		}
		for i, cid := range p.dynamicOrder {
			if _, hasActive := activeClients[cid]; !hasActive {
				evictedIdx = i
				evicted = p.clients[cid]
				p.dynamicOrder = append(p.dynamicOrder[:i], p.dynamicOrder[i+1:]...)
				delete(p.clients, cid)
				break
			}
		}
		if evictedIdx < 0 {
			p.mu.Unlock()
			writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "dynamic client registration capacity reached")
			return
		}
	}
	p.clients[clientID] = rec
	p.dynamicOrder = append(p.dynamicOrder, clientID)
	if err := p.savePersistedDynamicClientsLocked(); err != nil {
		delete(p.clients, clientID)
		p.dynamicOrder = p.dynamicOrder[:len(p.dynamicOrder)-1]
		if evicted != nil {
			p.dynamicOrder = append(p.dynamicOrder[:evictedIdx], append([]string{evicted.ClientID}, p.dynamicOrder[evictedIdx:]...)...)
			p.clients[evicted.ClientID] = evicted
		}
		p.mu.Unlock()
		p.recordStorageError("oauth_register")
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to save client registration")
		return
	}
	p.mu.Unlock()

	p.rt.Audit().Record(audit.Event{
		RequestID:  newRequestID(),
		Transport:  "oauth",
		ClientAddr: req.RemoteAddr,
		Tool:       "oauth_register",
		ClientRef:  audit.Reference("client", clientID),
		Source:     "oauth",
		Outcome:    audit.OutcomeAllowed,
	})

	resp := oauthex.ClientRegistrationResponse{
		ClientRegistrationMetadata: oauthex.ClientRegistrationMetadata{
			RedirectURIs:            rec.RedirectURIs,
			TokenEndpointAuthMethod: authMethod,
			GrantTypes:              grants,
			ResponseTypes:           respTypes,
			ClientName:              rec.ClientName,
			Scope:                   strings.Join(rec.Scopes, " "),
		},
		ClientID:         clientID,
		ClientSecret:     clientSecret,
		ClientIDIssuedAt: time.Now(),
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, &resp)
}

var consentPageTmpl = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.T.Title}}</title>
<style>
  body{font-family:"Segoe UI","Microsoft YaHei UI",system-ui,sans-serif;background:#f6f7f9;color:#111827;margin:0;padding:40px 16px;display:flex;justify-content:center}
  .panel{background:#fff;border:1px solid #e2e6ec;border-radius:10px;max-width:460px;width:100%;padding:28px;box-sizing:border-box}
  .head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:8px}
  h1{font-size:18px;margin:0;font-weight:600}
  .lang-switch{font-size:12px;color:#1d4ed8;text-decoration:none;border:1px solid #cbd5e1;border-radius:5px;padding:3px 8px;white-space:nowrap}
  .lang-switch:hover{background:#eff6ff}
  p{font-size:13px;color:#5b6576;line-height:1.5;margin:0 0 18px}
  .meta{background:#f6f7f9;border:1px solid #e2e6ec;border-radius:6px;padding:12px 14px;margin-bottom:18px;font-size:12px}
  .meta div{margin:4px 0;word-break:break-all}
  .meta code{font-family:Consolas,monospace;color:#111827}
  label{display:block;font-size:13px;font-weight:500;margin-bottom:6px}
  .scopes{border:1px solid #e2e6ec;border-radius:6px;padding:10px 12px;margin-bottom:16px;background:#fafbfc}
  .scopes-title{font-size:12px;font-weight:600;color:#334155;margin-bottom:8px}
  .scope-item{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:400;margin:6px 0;cursor:pointer}
  .scope-item input[type=checkbox]{width:15px;height:15px;margin:0}
  input[type=password]{width:100%;box-sizing:border-box;padding:9px 11px;border:1px solid #cbd5e1;border-radius:6px;font-size:13px;margin-bottom:16px}
  .err{color:#be123c;font-size:12px;margin-bottom:12px}
  .actions{display:flex;gap:10px}
  button{flex:1;padding:9px 14px;border-radius:6px;font-size:13px;font-weight:500;cursor:pointer;border:1px solid transparent}
  .approve{background:#1d4ed8;color:#fff}
  .deny{background:#fff;color:#111827;border-color:#cbd5e1}
</style>
</head>
<body>
<div class="panel">
  <div class="head">
    <h1>{{.T.Heading}}</h1>
    {{if .SwitchLangURL}}<a class="lang-switch" href="{{.SwitchLangURL}}">{{.SwitchLangLabel}}</a>{{end}}
  </div>
  <p>{{.T.Intro}}</p>
  <div class="meta">
    <div><strong>{{.T.Client}}</strong> <code>{{.ClientName}}</code> ({{.ClientID}})</div>
    <div><strong>{{.T.Resource}}</strong> <code>{{.Resource}}</code></div>
    <div><strong>{{.T.RequestedScope}}</strong> <code>{{.Scope}}</code></div>
    <div><strong>{{.T.RedirectURI}}</strong> <code>{{.RedirectURI}}</code></div>
  </div>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="nonce" value="{{.Nonce}}">
    <input type="hidden" name="lang" value="{{.Lang}}">
    <input type="hidden" name="scope_selection" value="1">
    {{if .ScopeOptions}}
    <div class="scopes">
      <div class="scopes-title">{{.T.ScopesTitle}}</div>
      {{range .ScopeOptions}}
      <label class="scope-item">
        {{if .Required}}
        <input type="checkbox" checked disabled>
        <input type="hidden" name="granted_scope" value="{{.Name}}">
        {{else}}
        <input type="checkbox" name="granted_scope" value="{{.Name}}"{{if .Checked}} checked{{end}}>
        {{end}}
        <span>{{.Label}}</span>
      </label>
      {{end}}
    </div>
    {{end}}
    <label for="approval_code">{{.T.ApprovalLabel}}</label>
    <input id="approval_code" name="approval_code" type="password" autocomplete="off" placeholder="{{.T.ApprovalPlaceholder}}">
    <div class="actions">
      <button class="deny" type="submit" name="decision" value="deny">{{.T.Deny}}</button>
      <button class="approve" type="submit" name="decision" value="approve">{{.T.Approve}}</button>
    </div>
  </form>
</div>
</body>
</html>`))

type consentPageStrings struct {
	Title               string
	Heading             string
	Intro               string
	Client              string
	Resource            string
	RequestedScope      string
	RedirectURI         string
	ScopesTitle         string
	ApprovalLabel       string
	ApprovalPlaceholder string
	Deny                string
	Approve             string
}

func (p *OAuthProvider) consentBundleForRequest(req *http.Request) *i18n.Bundle {
	if qLang := strings.TrimSpace(req.URL.Query().Get("lang")); qLang != "" {
		if norm, ok := i18n.Normalize(qLang); ok {
			return i18n.For(norm)
		}
	}
	if pLang := strings.TrimSpace(req.PostFormValue("lang")); pLang != "" {
		if norm, ok := i18n.Normalize(pLang); ok {
			return i18n.For(norm)
		}
	}
	fallback := ""
	if p.rt != nil {
		fallback = p.rt.Config().UI.Language
	}
	return i18n.For(i18n.MatchAcceptLanguage(req.Header.Get("Accept-Language"), fallback))
}

func consentStrings(tr *i18n.Bundle) consentPageStrings {
	return consentPageStrings{
		Title:               tr.T("oauth.consent.title"),
		Heading:             tr.T("oauth.consent.heading"),
		Intro:               tr.T("oauth.consent.intro"),
		Client:              tr.T("oauth.consent.client"),
		Resource:            tr.T("oauth.consent.resource"),
		RequestedScope:      tr.T("oauth.consent.requested_scope"),
		RedirectURI:         tr.T("oauth.consent.redirect_uri"),
		ScopesTitle:         tr.T("oauth.consent.scopes_title"),
		ApprovalLabel:       tr.T("oauth.consent.approval_label"),
		ApprovalPlaceholder: tr.T("oauth.consent.approval_placeholder"),
		Deny:                tr.T("oauth.consent.deny"),
		Approve:             tr.T("oauth.consent.approve"),
	}
}

func consentSwitchLangLink(req *http.Request, curLang string) (urlStr, label string) {
	if req == nil || req.Method != http.MethodGet || req.URL == nil {
		return "", ""
	}
	target := i18n.LangEN
	label = "English"
	if curLang == i18n.LangEN {
		target = i18n.LangZH
		label = "中文"
	}
	u := *req.URL
	qv := u.Query()
	qv.Set("lang", target)
	u.RawQuery = qv.Encode()
	return u.RequestURI(), label
}

func (p *OAuthProvider) serveAuthorize(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodPost {
		p.handleAuthorizeDecision(w, req)
		return
	}
	if req.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	q := req.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	state := q.Get("state")
	scopeParam := strings.TrimSpace(q.Get("scope"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	resourceParam := strings.TrimSpace(q.Get("resource"))

	client, err := p.resolveClient(req.Context(), clientID)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client", err.Error())
		return
	}
	if redirectURI == "" || !slices.Contains(client.RedirectURIs, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uri is not registered for this client")
		return
	}

	issuer := p.IssuerForRequest(req)
	redirectError := func(code, desc string) {
		u, _ := url.Parse(redirectURI)
		qv := u.Query()
		qv.Set("error", code)
		qv.Set("error_description", desc)
		if state != "" {
			qv.Set("state", state)
		}
		qv.Set("iss", issuer)
		u.RawQuery = qv.Encode()
		http.Redirect(w, req, u.String(), http.StatusFound)
	}

	if responseType != "code" {
		redirectError("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if !slices.Contains(client.GrantTypes, "authorization_code") {
		redirectError("unauthorized_client", "authorization_code is not allowed for this client")
		return
	}
	// OAuth 2.1 & MCP 2025-11-25 强制要求 PKCE S256
	if codeChallenge == "" || codeChallengeMethod != "S256" {
		redirectError("invalid_request", "PKCE S256 code_challenge is required")
		return
	}

	canonicalResource := p.ResourceURLForRequest(req, "")
	effectiveResource := canonicalResource
	if resourceParam != "" {
		if !p.matchesConfiguredResource(req, resourceParam) {
			redirectError("invalid_target", "resource parameter does not match this MCP server")
			return
		}
		effectiveResource = resourceParam
	}

	scopes, err := p.negotiateScopes(scopeParam, client.Scopes)
	if err != nil {
		redirectError("invalid_scope", err.Error())
		return
	}

	nonce := randomHex(16)
	consent := &pendingConsent{
		ClientID:            client.ClientID,
		ClientName:          client.ClientName,
		ClientAllowedScopes: append([]string(nil), client.Scopes...),
		RedirectURI:         redirectURI,
		State:               state,
		Scope:               strings.Join(scopes, " "),
		Scopes:              scopes,
		ExplicitScope:       scopeParam != "",
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		Resource:            effectiveResource,
		Issuer:              issuer,
		ExpiresAt:           time.Now().Add(consentNonceTTL),
	}

	p.mu.Lock()
	p.pruneExpiredLocked(time.Now())
	if len(p.consents) >= maxPendingConsents {
		p.mu.Unlock()
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many pending authorization requests")
		return
	}
	p.consents[nonce] = consent
	p.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	// 注意：OAuth 2.1 表单 POST 审批后需 302 跨源跳转到客户端 redirect_uri；
	// Chromium 会把 CSP form-action 'self' 应用到表单提交后的重定向目标并拦截跳转，因此此处严禁设置 form-action 'self'。
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	tr := p.consentBundleForRequest(req)
	switchURL, switchLabel := consentSwitchLangLink(req, tr.Lang())
	_ = consentPageTmpl.Execute(w, map[string]any{
		"Lang":            tr.Lang(),
		"T":               consentStrings(tr),
		"SwitchLangURL":   switchURL,
		"SwitchLangLabel": switchLabel,
		"Nonce":           nonce,
		"ClientID":        consent.ClientID,
		"ClientName":      consent.ClientName,
		"RedirectURI":     consent.RedirectURI,
		"Resource":        consent.Resource,
		"Scope":           consent.Scope,
		"ScopeOptions":    p.consentScopeOptions(tr, consent.Scopes, consent.ClientAllowedScopes, consent.ExplicitScope),
	})
}

func (p *OAuthProvider) handleAuthorizeDecision(w http.ResponseWriter, req *http.Request) {
	req.Body = http.MaxBytesReader(w, req.Body, maxOAuthBodyBytes)
	if err := req.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	nonce := strings.TrimSpace(req.PostFormValue("nonce"))
	decision := strings.TrimSpace(req.PostFormValue("decision"))
	approvalCode := strings.TrimSpace(req.PostFormValue("approval_code"))

	p.mu.Lock()
	consent, ok := p.consents[nonce]
	if ok && time.Now().After(consent.ExpiresAt) {
		delete(p.consents, nonce)
		ok = false
	}
	p.mu.Unlock()

	if !ok {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authorization request expired or unknown")
		return
	}

	if decision != "approve" {
		p.mu.Lock()
		delete(p.consents, nonce)
		p.mu.Unlock()

		p.rt.Audit().Record(audit.Event{
			RequestID:  newRequestID(),
			Transport:  "oauth",
			ClientAddr: req.RemoteAddr,
			Tool:       "oauth_authorize",
			Source:     "oauth",
			Outcome:    audit.OutcomeDenied,
			DenyReason: "ERR_OAUTH_USER_DENIED",
		})

		u, _ := url.Parse(consent.RedirectURI)
		qv := u.Query()
		qv.Set("error", "access_denied")
		if consent.State != "" {
			qv.Set("state", consent.State)
		}
		qv.Set("iss", consent.Issuer)
		u.RawQuery = qv.Encode()
		http.Redirect(w, req, u.String(), http.StatusFound)
		return
	}

	grantedScopes := p.resolveConsentGrantedScopes(req, consent)

	if !p.verifyApprovalCode(approvalCode) {
		p.rt.Audit().Record(audit.Event{
			RequestID:  newRequestID(),
			Transport:  "oauth",
			ClientAddr: req.RemoteAddr,
			Tool:       "oauth_authorize",
			Source:     "oauth",
			Outcome:    audit.OutcomeDenied,
			DenyReason: "ERR_OAUTH_INVALID_APPROVAL_CODE",
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		w.WriteHeader(http.StatusForbidden)
		tr := p.consentBundleForRequest(req)
		_ = consentPageTmpl.Execute(w, map[string]any{
			"Lang":         tr.Lang(),
			"T":            consentStrings(tr),
			"Nonce":        nonce,
			"ClientID":     consent.ClientID,
			"ClientName":   consent.ClientName,
			"RedirectURI":  consent.RedirectURI,
			"Resource":     consent.Resource,
			"Scope":        consent.Scope,
			"ScopeOptions": p.consentScopeOptions(tr, grantedScopes, consent.ClientAllowedScopes, consent.ExplicitScope),
			"Error":        tr.T("oauth.consent.invalid_code"),
		})
		return
	}

	// 批准成功：消费 nonce，签发一次性授权码
	code := randomHex(24)
	p.mu.Lock()
	if p.consents[nonce] != consent || !time.Now().Before(consent.ExpiresAt) {
		p.mu.Unlock()
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "authorization request expired or unknown")
		return
	}
	delete(p.consents, nonce)
	if len(p.authCodes) >= maxPendingAuthCodes {
		p.pruneExpiredLocked(time.Now())
	}
	p.authCodes[code] = &authCodeRecord{
		ClientID:      consent.ClientID,
		RedirectURI:   consent.RedirectURI,
		Scopes:        append([]string(nil), grantedScopes...),
		CodeChallenge: consent.CodeChallenge,
		Resource:      consent.Resource,
		Subject:       "local-owner:" + shortHash(consent.ClientID),
		ExpiresAt:     time.Now().Add(authCodeTTL),
	}
	p.mu.Unlock()

	p.rt.Audit().Record(audit.Event{
		RequestID:  newRequestID(),
		Transport:  "oauth",
		ClientAddr: req.RemoteAddr,
		Tool:       "oauth_authorize",
		Source:     "oauth",
		Outcome:    audit.OutcomeAllowed,
		ClientRef:  audit.Reference("client", consent.ClientID),
	})

	u, _ := url.Parse(consent.RedirectURI)
	qv := u.Query()
	qv.Set("code", code)
	if consent.State != "" {
		qv.Set("state", consent.State)
	}
	qv.Set("iss", consent.Issuer)
	u.RawQuery = qv.Encode()
	http.Redirect(w, req, u.String(), http.StatusFound)
}

func (p *OAuthProvider) verifyApprovalCode(provided string) bool {
	if provided == "" {
		return false
	}
	if p.consentCode != "" && constantTimeTokenEqual(provided, p.consentCode) {
		return true
	}
	if bearer, _ := p.rt.CurrentBearerToken(); bearer != "" && constantTimeTokenEqual(provided, bearer) {
		return true
	}
	return false
}

func (p *OAuthProvider) serveToken(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodOptions {
		setOAuthEndpointCORS(w, req, p.rt.Config().Server.HTTPSecurity.AllowedOrigins)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if req.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	setOAuthEndpointCORS(w, req, p.rt.Config().Server.HTTPSecurity.AllowedOrigins)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	ev := audit.Event{
		RequestID: newRequestID(), Transport: "oauth", ClientAddr: req.RemoteAddr,
		Tool: "oauth_token", Source: "oauth", Outcome: audit.OutcomeAllowed, HTTPStatus: http.StatusOK,
	}
	defer func() { p.rt.Audit().Record(ev) }()
	fail := func(status int, code, reason, desc string) {
		ev.HTTPStatus, ev.Reason = status, reason
		ev.Outcome = audit.OutcomeDenied
		if status >= 500 {
			ev.Outcome = audit.OutcomeError
		}
		ev.DenyReason = "ERR_OAUTH_TOKEN_" + strings.ToUpper(code)
		writeOAuthError(w, status, code, desc)
	}

	req.Body = http.MaxBytesReader(w, req.Body, maxOAuthBodyBytes)
	if err := req.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "invalid_request", "invalid_form", "invalid form body")
		return
	}
	switch grant := strings.TrimSpace(req.PostFormValue("grant_type")); grant {
	case "authorization_code", "refresh_token", "client_credentials":
		ev.GrantType = grant
	default:
		fail(http.StatusBadRequest, "unsupported_grant_type", "unsupported_grant_type", "unsupported grant type")
		return
	}

	clientID, clientSecret := extractClientCredentials(req)
	var oldHash string
	var previous *refreshTokenRecord
	if ev.GrantType == "refresh_token" {
		raw := strings.TrimSpace(req.PostFormValue("refresh_token"))
		if raw == "" {
			fail(http.StatusBadRequest, "invalid_request", "refresh_missing", "refresh_token is required")
			return
		}
		oldHash = hashRefreshToken(raw)
		p.mu.Lock()
		previous = p.refreshTokens[oldHash]
		p.mu.Unlock()
		// 仅未提交认证信息的公开客户端可从有效刷新记录恢复身份。机密客户端仍须认证。
		if clientID == "" && !req.PostForm.Has("client_id") && !req.PostForm.Has("client_secret") && req.Header.Get("Authorization") == "" {
			if previous == nil || !time.Now().Before(previous.ExpiresAt) {
				fail(http.StatusBadRequest, "invalid_grant", "refresh_invalid", "refresh_token is invalid or expired")
				return
			}
			clientID = previous.ClientID
		}
	}
	ev.ClientRef = audit.Reference("client", clientID)
	if ids := req.PostForm["client_id"]; len(ids) > 1 || (len(ids) == 1 && strings.TrimSpace(ids[0]) != clientID) {
		fail(http.StatusBadRequest, "invalid_request", "client_id_conflict", "conflicting client identity")
		return
	}
	if clientID == "" {
		fail(http.StatusUnauthorized, "invalid_client", "client_id_missing", "client authentication failed")
		return
	}
	client, err := p.resolveClient(req.Context(), clientID)
	if err != nil {
		fail(http.StatusUnauthorized, "invalid_client", "client_unknown", "client authentication failed")
		return
	}
	if client.Dynamic && client.HasSecret {
		_, _, basic := req.BasicAuth()
		wantBasic := client.TokenEndpointAuthMethod == "client_secret_basic"
		if wantBasic != basic || (basic && req.PostForm.Has("client_secret")) {
			fail(http.StatusUnauthorized, "invalid_client", "client_auth_failed", "client authentication failed")
			return
		}
	}
	if client.HasSecret {
		if clientSecret == "" || !constantTimeHashEqual(clientSecret, client.ClientSecretHash) {
			fail(http.StatusUnauthorized, "invalid_client", "client_auth_failed", "client authentication failed")
			return
		}
	}
	if !slices.Contains(client.GrantTypes, ev.GrantType) || (ev.GrantType == "client_credentials" && !client.HasSecret) {
		fail(http.StatusBadRequest, "unauthorized_client", "grant_not_allowed", "grant type is not allowed for this client")
		return
	}

	p.mu.Lock()
	revokedGen := p.revokedGen
	p.mu.Unlock()
	var subject, audience string
	var scopes, refreshScopes []string
	resource := strings.TrimSpace(req.PostFormValue("resource"))
	scopeParam := strings.TrimSpace(req.PostFormValue("scope"))
	switch ev.GrantType {
	case "authorization_code":
		code := strings.TrimSpace(req.PostFormValue("code"))
		verifier := strings.TrimSpace(req.PostFormValue("code_verifier"))
		if code == "" || verifier == "" {
			fail(http.StatusBadRequest, "invalid_request", "code_or_verifier_missing", "code and code_verifier are required")
			return
		}
		p.mu.Lock()
		rec := p.authCodes[code]
		delete(p.authCodes, code)
		p.mu.Unlock()
		if rec == nil || !time.Now().Before(rec.ExpiresAt) {
			fail(http.StatusBadRequest, "invalid_grant", "code_invalid", "authorization code is invalid or expired")
			return
		}
		// OAuth 2.1 的 PKCE 换码可省略 redirect_uri，若按 OAuth 2.0 提交则须与授权时完全一致。
		if rec.ClientID != clientID || (req.PostForm.Has("redirect_uri") && rec.RedirectURI != req.PostFormValue("redirect_uri")) {
			fail(http.StatusBadRequest, "invalid_grant", "code_binding_mismatch", "client_id or redirect_uri mismatch")
			return
		}
		if !verifyPKCES256(verifier, rec.CodeChallenge) {
			fail(http.StatusBadRequest, "invalid_grant", "pkce_failed", "PKCE verification failed")
			return
		}
		subject, audience = rec.Subject, rec.Resource
		scopes = p.limitScopes(rec.Scopes, client.Scopes)
		if slices.Contains(client.GrantTypes, "refresh_token") {
			refreshScopes = scopes
		}

	case "refresh_token":
		if previous == nil || !time.Now().Before(previous.ExpiresAt) || previous.ClientID != clientID {
			fail(http.StatusBadRequest, "invalid_grant", "refresh_invalid", "refresh_token is invalid or expired")
			return
		}
		subject, audience = previous.Subject, previous.Resource
		refreshScopes = p.limitScopes(previous.Scopes, client.Scopes)
		scopes = refreshScopes
		if scopeParam != "" {
			scopes = strings.Fields(scopeParam)
			for _, scope := range scopes {
				if !slices.Contains(refreshScopes, scope) {
					fail(http.StatusBadRequest, "invalid_scope", "scope_exceeded", "requested scope exceeds current grant")
					return
				}
			}
		}
	case "client_credentials":
		subject, audience = "client:"+shortHash(clientID), resource
		if audience == "" {
			audience = p.ResourceURLForRequest(req, "")
		}
		scopes, err = p.negotiateScopes(scopeParam, client.Scopes)
		if err != nil {
			fail(http.StatusBadRequest, "invalid_scope", "scope_invalid", err.Error())
			return
		}
	}
	if len(scopes) == 0 {
		fail(http.StatusBadRequest, "invalid_grant", "grant_disabled", "authorization no longer permitted")
		return
	}
	if !p.matchesConfiguredResource(req, audience) || (resource != "" && !oauthex.MatchesResource([]string{resource}, audience)) {
		fail(http.StatusBadRequest, "invalid_target", "audience_mismatch", "resource mismatch")
		return
	}

	now := time.Now()
	ttl := p.cfg.EffectiveAccessTokenTTL()
	accessToken, err := p.signJWT(map[string]any{
		"iss":       p.IssuerForRequest(req),
		"sub":       subject,
		"aud":       audience,
		"client_id": clientID,
		"scope":     strings.Join(scopes, " "),
		"iat":       now.Unix(),
		"nbf":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
		"jti":       randomHex(16),
		"rvk":       revokedGen,
	})
	if err != nil {
		fail(http.StatusInternalServerError, "server_error", "sign_failed", "failed to mint access token")
		return
	}
	resp := map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int64(ttl.Seconds()),
		"scope":        strings.Join(scopes, " "),
	}
	if refreshScopes != nil {
		rtVal := "rcm_rt_" + randomHex(24)
		next := &refreshTokenRecord{
			ClientID: clientID, Subject: subject, Scopes: refreshScopes, Resource: audience,
			ExpiresAt: now.Add(p.cfg.EffectiveRefreshTokenTTL()),
		}
		ok, err := p.commitRefresh(oldHash, hashRefreshToken(rtVal), previous, next, revokedGen)
		if err != nil {
			fail(http.StatusInternalServerError, "server_error", "state_write_failed", "unable to persist authorization")
			return
		}
		if !ok {
			fail(http.StatusBadRequest, "invalid_grant", "grant_consumed", "authorization is no longer valid")
			return
		}
		resp["refresh_token"] = rtVal
	}
	writeJSON(w, http.StatusOK, resp)
}

// 签名与参数校验都在锁外进行。提交时再次确认旧记录仍然有效，整次轮换只写一次磁盘。
func (p *OAuthProvider) commitRefresh(oldHash, newHash string, previous, next *refreshTokenRecord, generation uint64) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneExpiredLocked(time.Now())
	if generation != p.revokedGen || (previous != nil && p.refreshTokens[oldHash] != previous) {
		return false, nil
	}
	if previous == nil && len(p.refreshTokens) >= maxRefreshTokens {
		for key, rec := range p.refreshTokens {
			if previous == nil || rec.ExpiresAt.Before(previous.ExpiresAt) {
				oldHash, previous = key, rec
			}
		}
	}
	delete(p.refreshTokens, oldHash)
	p.refreshTokens[newHash] = next
	if err := p.savePersistedOAuthStateLocked(); err != nil {
		delete(p.refreshTokens, newHash)
		if previous != nil {
			p.refreshTokens[oldHash] = previous
		}
		return false, err
	}
	return true, nil
}

func (p *OAuthProvider) serveRevoke(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req.Body = http.MaxBytesReader(w, req.Body, maxOAuthBodyBytes)
	if err := req.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	// RFC 7009 §2.1: 若提供了机密客户端凭据或客户端已注册密钥，必须先完成客户端鉴权并核验令牌归属
	callerClientID, callerSecret := extractClientCredentials(req)
	if callerClientID != "" {
		client, err := p.resolveClient(req.Context(), callerClientID)
		if err != nil {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
			return
		}
		if client.HasSecret {
			if callerSecret == "" || !constantTimeHashEqual(callerSecret, client.ClientSecretHash) {
				writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "invalid client credentials")
				return
			}
		}
	}

	var storageErr error
	tok := strings.TrimSpace(req.PostFormValue("token"))
	if tok != "" {
		now := time.Now()
		tokHash := hashRefreshToken(tok)
		p.mu.Lock()
		p.pruneExpiredLocked(now)
		canRevokeFor := func(ownerClientID string) bool {
			if ownerClientID == "" {
				return true
			}
			if callerClientID != "" {
				return ownerClientID == callerClientID
			}
			// 未提供客户端身份时，机密客户端的令牌不允许匿名吊销（RFC 7009 §2.1）
			if owner, ok := p.clients[ownerClientID]; ok && owner.HasSecret {
				return false
			}
			return true
		}
		if rec, ok := p.refreshTokens[tokHash]; ok {
			if canRevokeFor(rec.ClientID) {
				delete(p.refreshTokens, tokHash)
				storageErr = p.savePersistedOAuthStateLocked()
			}
		}
		p.mu.Unlock()
		if claims, err := p.verifyBuiltinJWT(tok); err == nil {
			tokClientID, _ := claims["client_id"].(string)
			p.mu.Lock()
			allowed := canRevokeFor(tokClientID)
			if allowed {
				if jti, _ := claims["jti"].(string); jti != "" {
					expTime := now.Add(p.cfg.EffectiveAccessTokenTTL())
					if expFloat, ok := claims["exp"].(float64); ok {
						expTime = time.Unix(int64(expFloat), 0)
					}
					p.pruneExpiredLocked(now)
					if len(p.revokedJTIs) >= maxRevokedJTIs {
						var oldestKey string
						var oldestExp time.Time
						for k, exp := range p.revokedJTIs {
							if oldestKey == "" || exp.Before(oldestExp) {
								oldestKey = k
								oldestExp = exp
							}
						}
						if oldestKey != "" {
							delete(p.revokedJTIs, oldestKey)
						}
					}
					p.revokedJTIs[jti] = expTime
					storageErr = p.savePersistedOAuthStateLocked()
				}
			}
			p.mu.Unlock()
		}
	}
	if storageErr != nil {
		p.recordStorageError("oauth_revoke")
		writeOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "unable to persist revocation")
		return
	}
	p.rt.Audit().Record(audit.Event{
		RequestID:  newRequestID(),
		Transport:  "oauth",
		ClientAddr: req.RemoteAddr,
		Tool:       "oauth_revoke",
		Source:     "oauth",
		Outcome:    audit.OutcomeAllowed,
	})
	w.WriteHeader(http.StatusOK)
}

// VerifyBearerToken 校验入站 OAuth 2.0 / 2.1 Bearer 令牌并返回 SDK auth.TokenInfo。
func (p *OAuthProvider) VerifyBearerToken(ctx context.Context, token string, req *http.Request) (*auth.TokenInfo, error) {
	if p.cfg.Mode == config.OAuthModeBuiltin {
		return p.verifyBuiltinToken(token, req)
	}
	return p.verifyExternalToken(ctx, token, req)
}

func (p *OAuthProvider) verifyBuiltinToken(token string, req *http.Request) (*auth.TokenInfo, error) {
	claims, err := p.verifyBuiltinJWT(token)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
	}

	now := time.Now()
	skew := p.cfg.EffectiveClockSkew()
	exp, ok := claimInt64(claims, "exp")
	if !ok {
		return nil, fmt.Errorf("%w: missing exp", auth.ErrInvalidToken)
	}
	expTime := time.Unix(exp, 0)
	if expTime.Add(skew).Before(now) {
		return nil, fmt.Errorf("%w: token expired", auth.ErrInvalidToken)
	}
	if nbf, ok := claimInt64(claims, "nbf"); ok && time.Unix(nbf, 0).Add(-skew).After(now) {
		return nil, fmt.Errorf("%w: token not yet valid", auth.ErrInvalidToken)
	}

	// 检查全局撤销代次与单令牌 JTI 撤销（避免秒级时间戳引起的 1 秒新令牌误杀窗口）
	tokGen, hasGen := claimInt64(claims, "rvk")
	jti, _ := claims["jti"].(string)
	clientID, _ := claims["client_id"].(string)
	sub, _ := claims["sub"].(string)
	if !hasGen || tokGen < 0 || jti == "" || clientID == "" || sub == "" {
		return nil, fmt.Errorf("%w: incomplete built-in token", auth.ErrInvalidToken)
	}
	p.mu.Lock()
	curGen := p.revokedGen
	_, jtiRevoked := p.revokedJTIs[jti]
	client := p.clients[clientID]
	p.mu.Unlock()
	if jtiRevoked || uint64(tokGen) != curGen {
		return nil, fmt.Errorf("%w: token revoked", auth.ErrInvalidToken)
	}

	// 校验 Issuer 与 RFC 8707 Audience
	iss, _ := claims["iss"].(string)
	expectedIss := p.IssuerForRequest(req)
	if !strings.EqualFold(strings.TrimRight(iss, "/"), strings.TrimRight(expectedIss, "/")) {
		return nil, fmt.Errorf("%w: issuer mismatch", auth.ErrInvalidToken)
	}
	expectedAud := p.expectedAudienceForRequest(req)
	audClaims := claimStringSlice(claims, "aud")
	if !oauthex.MatchesResource(audClaims, expectedAud) {
		return nil, fmt.Errorf("%w: audience mismatch", auth.ErrInvalidToken)
	}

	// 已删除的本地注册立即失效。元数据文档客户端不在本地注册表中，验签时不发起网络请求。
	var allowed []string
	if client != nil {
		allowed = client.Scopes
	} else if !p.cfg.ClientMetadataDocEnabled() || (!strings.HasPrefix(clientID, "https://") && !strings.HasPrefix(clientID, "http://")) {
		return nil, fmt.Errorf("%w: client removed", auth.ErrInvalidToken)
	}
	scopes := p.limitScopes(extractScopesFromClaims(claims), allowed)
	return &auth.TokenInfo{
		UserID:     sub,
		Scopes:     scopes,
		Expiration: expTime,
		Extra: map[string]any{
			"auth_type": "oauth2_builtin",
			"client_id": claims["client_id"],
		},
	}, nil
}

func (p *OAuthProvider) verifyExternalToken(ctx context.Context, token string, req *http.Request) (*auth.TokenInfo, error) {
	// 1. 若令牌是三段式 JWT 且存在 JWKS（显式配置或自动发现），先走离线 JWKS 验签
	if strings.Count(token, ".") == 2 && (strings.TrimSpace(p.cfg.JWKSURL) != "" || len(p.cfg.AuthorizationServers) > 0 || strings.TrimSpace(p.cfg.Issuer) != "") {
		ti, err := p.verifyExternalJWT(ctx, token, req)
		if err == nil {
			return ti, nil
		}
		// 若未配置自省端点，直接返回验签失败
		if strings.TrimSpace(p.cfg.IntrospectionEndpoint) == "" {
			return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
		}
	}

	// 2. RFC 7662 Token Introspection（支持不透明令牌或兜底校验）
	if strings.TrimSpace(p.cfg.IntrospectionEndpoint) != "" {
		return p.verifyViaIntrospection(ctx, token, req)
	}
	return nil, fmt.Errorf("%w: unable to verify oauth token", auth.ErrInvalidToken)
}

func (p *OAuthProvider) verifyExternalJWT(ctx context.Context, token string, req *http.Request) (*auth.TokenInfo, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid jwt header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("invalid jwt header json")
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return nil, errors.New("unsupported jwt alg")
	}

	pubKeys, err := p.lookupExternalPublicKeys(ctx, hdr.KID)
	if err != nil {
		return nil, err
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid jwt signature encoding")
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	var lastSigErr error
	verified := false
	for _, pubKey := range pubKeys {
		if err := verifyJWTSignature(hdr.Alg, pubKey, signingInput, sigBytes); err == nil {
			verified = true
			break
		} else {
			lastSigErr = err
		}
	}
	if !verified {
		if lastSigErr != nil {
			return nil, lastSigErr
		}
		return nil, errors.New("jwt signature verification failed")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid jwt payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid jwt claims json")
	}

	now := time.Now()
	skew := p.cfg.EffectiveClockSkew()
	exp, ok := claimInt64(claims, "exp")
	if !ok {
		return nil, errors.New("jwt missing exp")
	}
	expTime := time.Unix(exp, 0)
	if expTime.Add(skew).Before(now) {
		return nil, errors.New("jwt expired")
	}
	if nbf, ok := claimInt64(claims, "nbf"); ok && time.Unix(nbf, 0).Add(-skew).After(now) {
		return nil, errors.New("jwt not yet valid")
	}

	// 校验 Issuer 必须在配置的 AuthorizationServers 或 Issuer 中
	iss, _ := claims["iss"].(string)
	if !p.isAllowedExternalIssuer(iss) {
		return nil, errors.New("jwt issuer not trusted")
	}

	// 校验 Audience（RFC 8707 资源绑定）
	expectedAud := p.expectedAudienceForRequest(req)
	audClaims := claimStringSlice(claims, "aud")
	if !oauthex.MatchesResource(audClaims, expectedAud) {
		return nil, errors.New("jwt audience mismatch")
	}

	sub, _ := claims["sub"].(string)
	if sub == "" {
		sub, _ = claims["client_id"].(string)
	}
	if sub == "" {
		sub = "oauth-external"
	}
	return &auth.TokenInfo{
		UserID:     sub,
		Scopes:     extractScopesFromClaims(claims),
		Expiration: expTime,
		Extra: map[string]any{
			"auth_type": "oauth2_jwks",
			"client_id": claims["client_id"],
		},
	}, nil
}

func (p *OAuthProvider) verifyViaIntrospection(ctx context.Context, token string, req *http.Request) (*auth.TokenInfo, error) {
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "access_token")

	iReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.IntrospectionEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	iReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	iReq.Header.Set("Accept", "application/json")
	if p.introspectClientID != "" {
		iReq.SetBasicAuth(p.introspectClientID, p.introspectClientSecret)
	}

	resp, err := p.httpClient.Do(iReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("introspection status %d", resp.StatusCode)
	}
	var res struct {
		Active   bool   `json:"active"`
		Scope    string `json:"scope"`
		Exp      int64  `json:"exp"`
		Sub      string `json:"sub"`
		ClientID string `json:"client_id"`
		Iss      string `json:"iss"`
		Aud      any    `json:"aud"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthBodyBytes)).Decode(&res); err != nil {
		return nil, err
	}
	if !res.Active {
		return nil, auth.ErrInvalidToken
	}
	if res.Iss != "" && !p.isAllowedExternalIssuer(res.Iss) {
		return nil, fmt.Errorf("%w: introspection issuer not trusted", auth.ErrInvalidToken)
	}
	if !oauthex.MatchesResource(anyToStringSlice(res.Aud), p.expectedAudienceForRequest(req)) {
		return nil, fmt.Errorf("%w: introspection audience mismatch", auth.ErrInvalidToken)
	}
	var expTime time.Time
	if res.Exp > 0 {
		expTime = time.Unix(res.Exp, 0)
		if expTime.Add(p.cfg.EffectiveClockSkew()).Before(time.Now()) {
			return nil, fmt.Errorf("%w: introspection token expired", auth.ErrInvalidToken)
		}
	} else {
		expTime = time.Now().Add(5 * time.Minute)
	}
	sub := res.Sub
	if sub == "" {
		sub = res.ClientID
	}
	if sub == "" {
		sub = "oauth-introspected"
	}
	return &auth.TokenInfo{
		UserID:     sub,
		Scopes:     strings.Fields(res.Scope),
		Expiration: expTime,
		Extra: map[string]any{
			"auth_type": "oauth2_introspection",
			"client_id": res.ClientID,
		},
	}, nil
}

func (p *OAuthProvider) matchesConfiguredResource(req *http.Request, candidate string) bool {
	if oauthex.MatchesResource([]string{candidate}, p.ResourceURLForRequest(req, "")) {
		return true
	}
	tr := p.rt.Config().Server.Transport
	if (tr == config.TransportStreamableHTTP || tr == config.TransportHTTPDual) &&
		oauthex.MatchesResource([]string{candidate}, p.ResourceURLForRequest(req, "/mcp")) {
		return true
	}
	if (tr == config.TransportLegacySSE || tr == config.TransportHTTPDual) &&
		oauthex.MatchesResource([]string{candidate}, p.ResourceURLForRequest(req, "/sse")) {
		return true
	}
	return false
}

func (p *OAuthProvider) expectedAudienceForRequest(req *http.Request) string {
	if aud := strings.TrimSpace(p.cfg.ExpectedAudience); p.cfg.Mode == config.OAuthModeExternal && aud != "" {
		return strings.TrimRight(aud, "/")
	}
	ep := "/mcp"
	if req != nil && strings.HasPrefix(req.URL.Path, "/sse") {
		ep = "/sse"
	}
	return p.ResourceURLForRequest(req, ep)
}

func (p *OAuthProvider) isAllowedExternalIssuer(iss string) bool {
	issNorm := strings.TrimRight(strings.TrimSpace(iss), "/")
	if issNorm == "" {
		return false
	}
	if cfgIss := strings.TrimRight(strings.TrimSpace(p.cfg.Issuer), "/"); cfgIss != "" && strings.EqualFold(issNorm, cfgIss) {
		return true
	}
	for _, s := range p.cfg.AuthorizationServers {
		if strings.EqualFold(issNorm, strings.TrimRight(strings.TrimSpace(s), "/")) {
			return true
		}
	}
	return false
}

func (p *OAuthProvider) lookupExternalPublicKeys(ctx context.Context, kid string) ([]crypto.PublicKey, error) {
	findInCache := func(keys map[string]crypto.PublicKey, fallback []crypto.PublicKey) []crypto.PublicKey {
		if kid != "" {
			if k, ok := keys[kid]; ok {
				return []crypto.PublicKey{k}
			}
			return nil
		}
		if len(fallback) > 0 {
			return append([]crypto.PublicKey(nil), fallback...)
		}
		return nil
	}

	p.jwksMu.Lock()
	if time.Since(p.jwksFetchedAt) < jwksCacheTTL {
		if ks := findInCache(p.jwksKeys, p.jwksFallbackKey); len(ks) > 0 {
			p.jwksMu.Unlock()
			return ks, nil
		}
		if time.Since(p.jwksLastTryAt) < jwksMinRefreshWait {
			p.jwksMu.Unlock()
			return nil, errors.New("unknown jwk kid")
		}
	}
	p.jwksLastTryAt = time.Now()
	jwksURI := p.jwksURL
	p.jwksMu.Unlock()

	if jwksURI == "" {
		issuer := strings.TrimSpace(p.cfg.Issuer)
		if issuer == "" && len(p.cfg.AuthorizationServers) > 0 {
			issuer = strings.TrimSpace(p.cfg.AuthorizationServers[0])
		}
		if issuer != "" {
			meta, err := auth.GetAuthServerMetadata(ctx, issuer, p.httpClient)
			if err != nil {
				return nil, fmt.Errorf("discover authorization server metadata: %w", err)
			}
			jwksURI = strings.TrimSpace(meta.JWKSURI)
			if jwksURI != "" {
				p.jwksMu.Lock()
				p.jwksURL = jwksURI
				p.jwksMu.Unlock()
			}
		}
	}
	if jwksURI == "" {
		return nil, errors.New("jwks_uri not configured or discovered")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch failed: status %d", resp.StatusCode)
	}
	var jwks struct {
		Keys []jwkKey `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&jwks); err != nil {
		return nil, err
	}

	keyMap := make(map[string]crypto.PublicKey, len(jwks.Keys))
	var allKeys []crypto.PublicKey
	for _, k := range jwks.Keys {
		pub, err := k.toPublicKey()
		if err != nil {
			continue
		}
		if k.KID != "" {
			keyMap[k.KID] = pub
		}
		allKeys = append(allKeys, pub)
	}

	p.jwksMu.Lock()
	p.jwksKeys = keyMap
	p.jwksFallbackKey = allKeys
	p.jwksFetchedAt = time.Now()
	p.jwksMu.Unlock()

	if ks := findInCache(keyMap, allKeys); len(ks) > 0 {
		return ks, nil
	}
	return nil, errors.New("matching jwk not found")
}

// resolveClient 查找预注册/动态注册客户端；若启用 MCP 2025-11-25 Client ID Metadata Document，
// 则支持拉取以 https:// 或环回 http:// URL 作为 client_id 的元数据文档。
func (p *OAuthProvider) resolveClient(ctx context.Context, clientID string) (*oauthClientRecord, error) {
	if clientID == "" {
		return nil, errors.New("client_id is required")
	}
	p.mu.Lock()
	if rec, ok := p.clients[clientID]; ok {
		p.mu.Unlock()
		return rec, nil
	}
	p.mu.Unlock()

	if !p.cfg.ClientMetadataDocEnabled() {
		return nil, errors.New("unknown client_id")
	}
	u, err := url.Parse(clientID)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && config.IsLoopbackHost(u.Hostname()))) || u.Path == "" || u.Path == "/" {
		return nil, errors.New("unknown client_id")
	}

	if u.Scheme == "http" && u.Port() == "" {
		return nil, errors.New("loopback client metadata URL must specify an explicit port")
	}

	now := time.Now()
	p.mu.Lock()
	if cached, ok := p.clientMetaCache[clientID]; ok && now.Before(cached.expiresAt) {
		p.mu.Unlock()
		return cached.rec, nil
	}
	p.mu.Unlock()

	if u.Scheme == "https" {
		if err := validatePublicMetadataHost(ctx, u.Hostname()); err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return nil, errors.New("invalid client metadata URL")
	}
	req.Header.Set("Accept", "application/json")
	client := p.httpClient
	if client == nil || client.Transport == nil {
		client = newPinnedMetadataHTTPClient(u.Scheme == "http")
	}
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return nil, errors.New("failed to fetch client id metadata document")
	}
	defer resp.Body.Close()

	var doc struct {
		ClientID                string   `json:"client_id"`
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		Scope                   string   `json:"scope"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxOAuthBodyBytes)).Decode(&doc); err != nil {
		return nil, errors.New("invalid client id metadata document json")
	}
	if doc.ClientID != clientID || len(doc.RedirectURIs) == 0 {
		return nil, errors.New("client id metadata document mismatch")
	}
	for _, ru := range doc.RedirectURIs {
		if err := validateOAuthRedirectURI(ru); err != nil {
			return nil, err
		}
	}
	rec := &oauthClientRecord{
		ClientID:                clientID,
		ClientName:              doc.ClientName,
		RedirectURIs:            doc.RedirectURIs,
		GrantTypes:              doc.GrantTypes,
		Scopes:                  strings.Fields(doc.Scope),
		TokenEndpointAuthMethod: "none",
	}
	if rec.ClientName == "" {
		rec.ClientName = clientID
	}
	if len(rec.GrantTypes) == 0 {
		rec.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	p.mu.Lock()
	for k, c := range p.clientMetaCache {
		if !now.Before(c.expiresAt) {
			delete(p.clientMetaCache, k)
		}
	}
	if len(p.clientMetaCache) >= maxClientMetaCache {
		var oldestKey string
		var oldestExp time.Time
		for k, c := range p.clientMetaCache {
			if oldestKey == "" || c.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = c.expiresAt
			}
		}
		if oldestKey != "" {
			delete(p.clientMetaCache, oldestKey)
		}
	}
	p.clientMetaCache[clientID] = &cachedClientMeta{
		rec:       rec,
		expiresAt: now.Add(clientMetaCacheTTL),
	}
	p.mu.Unlock()
	return rec, nil
}

// validatePublicMetadataHost 拦截解析到私网、环回、链路本地或未指定地址的 https 元数据 URL，降低 SSRF 风险。
func validatePublicMetadataHost(ctx context.Context, host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("invalid client metadata host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedMetadataIP(ip) {
			return errors.New("client metadata host resolves to non-public address")
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return errors.New("failed to resolve client metadata host")
	}
	for _, addr := range addrs {
		if isBlockedMetadataIP(addr.IP) {
			return errors.New("client metadata host resolves to non-public address")
		}
	}
	return nil
}

func isBlockedMetadataIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// newPinnedMetadataHTTPClient 构造在 DialContext 阶段单次解析并校验 IP 后直接拨号的 HTTP 客户端，
// 消除预校验 DNS 与实际连接之间的 TOCTOU（DNS Rebinding）窗口。
func newPinnedMetadataHTTPClient(allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: -1,
	}
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errors.New("invalid client metadata address")
			}
			var ips []net.IP
			if ip := net.ParseIP(host); ip != nil {
				ips = []net.IP{ip}
			} else {
				resolved, rerr := net.DefaultResolver.LookupIPAddr(ctx, host)
				if rerr != nil || len(resolved) == 0 {
					return nil, errors.New("failed to resolve client metadata host")
				}
				ips = make([]net.IP, 0, len(resolved))
				for _, r := range resolved {
					ips = append(ips, r.IP)
				}
			}
			for _, ip := range ips {
				if allowLoopback {
					if !ip.IsLoopback() {
						return nil, errors.New("loopback client metadata host resolved to non-loopback address")
					}
				} else if isBlockedMetadataIP(ip) {
					return nil, errors.New("client metadata host resolves to non-public address")
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("failed to dial client metadata host")
		},
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// 只收窄已有授权。刷新记录由多个请求共享，不能就地改写。
func (p *OAuthProvider) limitScopes(granted, clientAllowed []string) []string {
	supported := p.EffectiveScopesSupported()
	out := make([]string, 0, len(granted))
	for _, scope := range granted {
		if slices.Contains(supported, scope) && (len(clientAllowed) == 0 || slices.Contains(clientAllowed, scope)) {
			out = append(out, scope)
		}
	}
	return out
}

func (p *OAuthProvider) consentSelectableScopes(clientAllowed []string) []string {
	supported := p.EffectiveScopesSupported()
	if len(clientAllowed) == 0 {
		return supported
	}
	out := make([]string, 0, len(supported))
	for _, s := range supported {
		if slices.Contains(clientAllowed, s) {
			out = append(out, s)
		}
	}
	return out
}

func (p *OAuthProvider) consentScopeOptions(tr *i18n.Bundle, selected, clientAllowed []string, explicitScope bool) []consentScopeOption {
	if tr == nil {
		tr = i18n.Current()
	}
	selectable := p.consentSelectableScopes(clientAllowed)
	// 若客户端显式指定了 scope，严格限制同意页选项为客户端请求范围的子集（符合 RFC 6749 §3.3 / §5.1，不向客户端返回未请求的 scope）
	if explicitScope && len(selected) > 0 {
		narrowed := make([]string, 0, len(selectable))
		for _, s := range selectable {
			if slices.Contains(selected, s) || slices.Contains(p.cfg.RequiredScopes, s) {
				narrowed = append(narrowed, s)
			}
		}
		selectable = narrowed
	}
	opts := make([]consentScopeOption, 0, len(selectable))
	for _, s := range selectable {
		reqd := slices.Contains(p.cfg.RequiredScopes, s)
		label := s
		switch s {
		case "mcp:read":
			label = tr.T("oauth.consent.scope.read")
		case "mcp:write":
			label = tr.T("oauth.consent.scope.write")
		case "mcp:exec":
			label = tr.T("oauth.consent.scope.exec")
		}
		checked := reqd || slices.Contains(selected, s)
		if s == "mcp:exec" && !reqd {
			// docs/07: mcp:exec 在同意页默认不选，必须由本地操作员显式勾选
			checked = false
		}
		opts = append(opts, consentScopeOption{
			Name:     s,
			Label:    label,
			Checked:  checked,
			Required: reqd,
		})
	}
	return opts
}

func (p *OAuthProvider) resolveConsentGrantedScopes(req *http.Request, consent *pendingConsent) []string {
	if req.PostFormValue("scope_selection") != "1" {
		return append([]string(nil), consent.Scopes...)
	}
	allowed := p.consentSelectableScopes(consent.ClientAllowedScopes)
	if consent.ExplicitScope && len(consent.Scopes) > 0 {
		narrowed := make([]string, 0, len(allowed))
		for _, s := range allowed {
			if slices.Contains(consent.Scopes, s) || slices.Contains(p.cfg.RequiredScopes, s) {
				narrowed = append(narrowed, s)
			}
		}
		allowed = narrowed
	}
	var granted []string
	for _, raw := range req.PostForm["granted_scope"] {
		s := strings.TrimSpace(raw)
		if s == "" || !slices.Contains(allowed, s) || slices.Contains(granted, s) {
			continue
		}
		granted = append(granted, s)
	}
	for _, reqSc := range p.cfg.RequiredScopes {
		if slices.Contains(allowed, reqSc) && !slices.Contains(granted, reqSc) {
			granted = append(granted, reqSc)
		}
	}
	if len(granted) == 0 {
		return append([]string(nil), consent.Scopes...)
	}
	return granted
}

func (p *OAuthProvider) negotiateScopes(scopeParam string, clientAllowed []string) ([]string, error) {
	supported := p.EffectiveScopesSupported()
	if scopeParam == "" {
		// 客户端未显式指定 scope 时，默认授予非高危的推荐 Scope（mcp:exec 永不自动授予，除非列入 required_scopes）
		defaults := p.AdvertisedScopes()
		out := make([]string, 0, len(defaults))
		for _, s := range defaults {
			if s == "mcp:exec" && !slices.Contains(p.cfg.RequiredScopes, s) {
				continue
			}
			if !slices.Contains(supported, s) {
				continue
			}
			if len(clientAllowed) > 0 && !slices.Contains(clientAllowed, s) {
				continue
			}
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return append([]string(nil), p.cfg.RequiredScopes...), nil
		}
		return out, nil
	}
	requested := strings.Fields(scopeParam)
	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if !slices.Contains(supported, s) {
			return nil, fmt.Errorf("unsupported scope %q", s)
		}
		if len(clientAllowed) > 0 && !slices.Contains(clientAllowed, s) {
			return nil, fmt.Errorf("scope %q not permitted for client", s)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), p.cfg.RequiredScopes...), nil
	}
	return out, nil
}

func (p *OAuthProvider) signJWT(claims map[string]any) (string, error) {
	hdrJSON, err := json.Marshal(map[string]any{
		"alg": "ES256",
		"typ": "at+jwt",
		"kid": p.signingKID,
	})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, p.signingKey, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (p *OAuthProvider) verifyBuiltinJWT(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid jwt header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "ES256" || hdr.KID != p.signingKID {
		return nil, errors.New("unrecognized jwt header")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return nil, errors.New("invalid jwt signature")
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSignature("ES256", &p.signingKey.PublicKey, signingInput, sigBytes); err != nil {
		return nil, err
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid jwt payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid jwt claims")
	}
	return claims, nil
}

type persistedOAuthClientsFile struct {
	Version int                    `json:"version"`
	Clients []persistedOAuthClient `json:"clients"`
}

type persistedOAuthClient struct {
	DynamicClientInfo
	ClientSecretHashHex string `json:"client_secret_hash,omitempty"`
	HasSecret           bool   `json:"has_secret,omitempty"`
}

func (p *OAuthProvider) recordStorageError(tool string) {
	p.rt.Audit().Record(audit.Event{
		Tool: tool, Source: "oauth", Transport: "oauth", Outcome: audit.OutcomeError,
		DenyReason: "ERR_OAUTH_STORAGE", Reason: "state_write_failed",
	})
}

func readOAuthClients(path string) ([]persistedOAuthClient, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc persistedOAuthClientsFile
	if json.Unmarshal(raw, &doc) != nil || doc.Version != 1 || doc.Clients == nil || len(doc.Clients) > maxDynamicClients {
		return nil, errors.New("invalid or unsupported OAuth registration file")
	}
	seen := make(map[string]bool, len(doc.Clients))
	for _, c := range doc.Clients {
		if c.ClientID == "" || seen[c.ClientID] || c.ClientName == "" || len(c.RedirectURIs) == 0 || len(c.GrantTypes) == 0 {
			return nil, errors.New("invalid OAuth client record")
		}
		seen[c.ClientID] = true
		for _, ru := range c.RedirectURIs {
			if err := validateOAuthRedirectURI(ru); err != nil {
				return nil, errors.New("invalid registered redirect URI")
			}
		}
		for _, grant := range c.GrantTypes {
			if grant != "authorization_code" && grant != "refresh_token" {
				return nil, errors.New("invalid registered grant type")
			}
		}
		switch c.TokenEndpointAuthMethod {
		case "none":
			if c.HasSecret || c.ClientSecretHashHex != "" {
				return nil, errors.New("unexpected credentials for public client")
			}
		case "client_secret_basic", "client_secret_post":
			if !c.HasSecret || len(c.ClientSecretHashHex) != 2*sha256.Size {
				return nil, errors.New("invalid client credentials in registration file")
			}
		default:
			return nil, errors.New("invalid registered client authentication method")
		}
	}
	return doc.Clients, nil
}

// ListStoredOAuthClients 供停机时查看注册信息，密钥哈希仅在传输层内部使用。
func ListStoredOAuthClients(authsDir string) []DynamicClientInfo {
	clients, err := readOAuthClients(filepath.Join(authsDir, "oauth-clients.json"))
	if err != nil {
		return nil
	}
	out := make([]DynamicClientInfo, 0, len(clients))
	for _, c := range clients {
		out = append(out, c.DynamicClientInfo)
	}
	return out
}

// RemoveStoredOAuthClient 供停机时移除注册，和运行中的服务共用校验与原子写入。
func RemoveStoredOAuthClient(authsDir, clientID string) error {
	path := filepath.Join(authsDir, "oauth-clients.json")
	clients, err := readOAuthClients(path)
	if err != nil {
		return err
	}
	for i, c := range clients {
		if c.ClientID == clientID {
			return writeOAuthClients(path, slices.Delete(clients, i, i+1))
		}
	}
	return fmt.Errorf("%s", i18n.Tf("oauth.client_not_found", clientID))
}

func (p *OAuthProvider) loadPersistedDynamicClients() error {
	if p.clientsPath == "" {
		return nil
	}
	clients, err := readOAuthClients(p.clientsPath)
	if err != nil {
		return err
	}
	for _, c := range clients {
		rec := &oauthClientRecord{
			ClientID:                c.ClientID,
			ClientName:              c.ClientName,
			RedirectURIs:            c.RedirectURIs,
			GrantTypes:              c.GrantTypes,
			Scopes:                  c.Scopes,
			TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
			Dynamic:                 true,
		}
		if c.HasSecret {
			if _, err := hex.Decode(rec.ClientSecretHash[:], []byte(c.ClientSecretHashHex)); err != nil {
				return errors.New("invalid client credentials in registration file")
			}
			rec.HasSecret = true
		}
		p.clients[c.ClientID] = rec
		p.dynamicOrder = append(p.dynamicOrder, c.ClientID)
	}
	return nil
}

func (p *OAuthProvider) savePersistedDynamicClientsLocked() error {
	if p.clientsPath == "" {
		return nil
	}
	list := make([]persistedOAuthClient, 0, len(p.dynamicOrder))
	for _, cid := range p.dynamicOrder {
		rec, ok := p.clients[cid]
		if !ok || !rec.Dynamic {
			continue
		}
		item := persistedOAuthClient{
			DynamicClientInfo: DynamicClientInfo{
				ClientID: rec.ClientID, ClientName: rec.ClientName,
				RedirectURIs: rec.RedirectURIs, GrantTypes: rec.GrantTypes,
				Scopes: rec.Scopes, TokenEndpointAuthMethod: rec.TokenEndpointAuthMethod,
			},
			HasSecret: rec.HasSecret,
		}
		if rec.HasSecret {
			item.ClientSecretHashHex = hex.EncodeToString(rec.ClientSecretHash[:])
		}
		list = append(list, item)
	}
	return writeOAuthClients(p.clientsPath, list)
}

func writeOAuthClients(path string, list []persistedOAuthClient) error {
	payload, err := json.Marshal(persistedOAuthClientsFile{Version: 1, Clients: list})
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(path, ".oauth-clients-*.tmp", payload)
}

type persistedSigningKeyFile struct {
	Version int    `json:"version"`
	KID     string `json:"kid"`
	DERB64  string `json:"der_b64"`
}

type persistedOAuthStateFile struct {
	Version       int                          `json:"version"`
	RevokedGen    uint64                       `json:"revoked_gen"`
	RefreshTokens []persistedRefreshTokenEntry `json:"refresh_tokens,omitempty"`
	RevokedJTIs   map[string]int64             `json:"revoked_jtis,omitempty"`
}

type persistedRefreshTokenEntry struct {
	Hash      string   `json:"hash"`
	ClientID  string   `json:"client_id"`
	Subject   string   `json:"subject"`
	Scopes    []string `json:"scopes,omitempty"`
	Resource  string   `json:"resource,omitempty"`
	ExpiresAt int64    `json:"expires_at"`
}

func hashRefreshToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func writePrivateFileAtomic(targetPath, tmpPattern string, payload []byte) error {
	if targetPath == "" {
		return nil
	}
	return config.WriteFileAtomic(targetPath, tmpPattern, payload, 0o700, 0o600)
}

func (p *OAuthProvider) loadOrCreateSigningKey() error {
	if p.signingKeyPath != "" {
		raw, err := os.ReadFile(p.signingKeyPath)
		switch {
		case err == nil:
			var doc persistedSigningKeyFile
			if json.Unmarshal(raw, &doc) != nil || doc.Version != 1 || strings.TrimSpace(doc.KID) == "" {
				return errors.New("invalid or unsupported signing key file")
			}
			der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(doc.DERB64))
			if err != nil {
				return errors.New("invalid signing key encoding")
			}
			key, err := x509.ParseECPrivateKey(der)
			if err != nil || key.Curve != elliptic.P256() {
				return errors.New("invalid signing key")
			}
			p.signingKey, p.signingKID = key, strings.TrimSpace(doc.KID)
			return nil
		case !errors.Is(err, os.ErrNotExist):
			return err
		case len(p.dynamicOrder) != 0 || len(p.refreshTokens) != 0 || len(p.revokedJTIs) != 0 || p.revokedGen != 0:
			return errors.New("existing OAuth state is missing its signing key")
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	p.signingKey, p.signingKID = priv, randomHex(8)
	if p.signingKeyPath == "" {
		return nil
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(persistedSigningKeyFile{
		Version: 1, KID: p.signingKID, DERB64: base64.StdEncoding.EncodeToString(der),
	})
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(p.signingKeyPath, ".oauth-signing-key-*.tmp", payload)
}

func (p *OAuthProvider) loadPersistedOAuthState() error {
	if p.sessionStatePath == "" {
		return nil
	}
	raw, err := os.ReadFile(p.sessionStatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc persistedOAuthStateFile
	if json.Unmarshal(raw, &doc) != nil || doc.Version != 1 || len(doc.RefreshTokens) > maxRefreshTokens || len(doc.RevokedJTIs) > maxRevokedJTIs {
		return errors.New("invalid or unsupported OAuth session file")
	}
	now := time.Now()
	p.revokedGen = doc.RevokedGen
	for _, entry := range doc.RefreshTokens {
		if len(entry.Hash) != 2*sha256.Size || entry.ClientID == "" || entry.Subject == "" ||
			len(entry.Scopes) == 0 || entry.Resource == "" || entry.ExpiresAt <= 0 {
			return errors.New("invalid stored OAuth refresh grant")
		}
		exp := time.Unix(entry.ExpiresAt, 0)
		if now.After(exp) {
			continue
		}
		p.refreshTokens[entry.Hash] = &refreshTokenRecord{
			ClientID:  entry.ClientID,
			Subject:   entry.Subject,
			Scopes:    entry.Scopes,
			Resource:  entry.Resource,
			ExpiresAt: exp,
		}
	}
	for jti, expUnix := range doc.RevokedJTIs {
		if jti == "" || expUnix <= 0 {
			return errors.New("invalid stored OAuth revocation")
		}
		exp := time.Unix(expUnix, 0)
		if now.After(exp) {
			continue
		}
		p.revokedJTIs[jti] = exp
	}
	return nil
}

func (p *OAuthProvider) savePersistedOAuthStateLocked() error {
	if p.sessionStatePath == "" {
		return nil
	}
	now := time.Now()
	rts := make([]persistedRefreshTokenEntry, 0, len(p.refreshTokens))
	for h, rec := range p.refreshTokens {
		if now.After(rec.ExpiresAt) {
			continue
		}
		rts = append(rts, persistedRefreshTokenEntry{
			Hash:      h,
			ClientID:  rec.ClientID,
			Subject:   rec.Subject,
			Scopes:    rec.Scopes,
			Resource:  rec.Resource,
			ExpiresAt: rec.ExpiresAt.Unix(),
		})
	}
	jtis := make(map[string]int64, len(p.revokedJTIs))
	for jti, exp := range p.revokedJTIs {
		if now.After(exp) {
			continue
		}
		jtis[jti] = exp.Unix()
	}
	payload, err := json.Marshal(persistedOAuthStateFile{
		Version:       1,
		RevokedGen:    p.revokedGen,
		RefreshTokens: rts,
		RevokedJTIs:   jtis,
	})
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(p.sessionStatePath, ".oauth-sessions-*.tmp", payload)
}

func (p *OAuthProvider) pruneExpiredLocked(now time.Time) {
	for k, c := range p.consents {
		if now.After(c.ExpiresAt) {
			delete(p.consents, k)
		}
	}
	for k, c := range p.authCodes {
		if now.After(c.ExpiresAt) {
			delete(p.authCodes, k)
		}
	}
	for k, rt := range p.refreshTokens {
		if now.After(rt.ExpiresAt) {
			delete(p.refreshTokens, k)
		}
	}
	for k, exp := range p.revokedJTIs {
		if now.After(exp) {
			delete(p.revokedJTIs, k)
		}
	}
}

// --- JWK 与 JWT 验签工具（纯 Go 标准库，零外部依赖） ---

type jwkKey struct {
	Kty string `json:"kty"`
	KID string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (k jwkKey) toPublicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, errors.New("unsupported ec curve")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}, nil
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		eVal := int(new(big.Int).SetBytes(eb).Int64())
		if eVal <= 1 {
			return nil, errors.New("invalid rsa exponent")
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nb),
			E: eVal,
		}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, errors.New("unsupported okp curve")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("invalid ed25519 key")
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, errors.New("unsupported jwk kty")
	}
}

func verifyJWTSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for ECDSA")
		}
		var h hash.Hash
		var keySize int
		var wantCurve elliptic.Curve
		switch alg {
		case "ES256":
			h, keySize, wantCurve = sha256.New(), 32, elliptic.P256()
		case "ES384":
			h, keySize, wantCurve = sha512.New384(), 48, elliptic.P384()
		case "ES512":
			h, keySize, wantCurve = sha512.New(), 66, elliptic.P521()
		}
		if ecPub.Curve != wantCurve {
			return errors.New("ecdsa curve mismatch for jwt alg")
		}
		if len(sig) != 2*keySize {
			return errors.New("invalid ecdsa signature length")
		}
		h.Write(signingInput)
		r := new(big.Int).SetBytes(sig[:keySize])
		s := new(big.Int).SetBytes(sig[keySize:])
		if !ecdsa.Verify(ecPub, h.Sum(nil), r, s) {
			return errors.New("invalid ecdsa signature")
		}
		return nil

	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RSA")
		}
		var ch crypto.Hash
		switch alg {
		case "RS256":
			ch = crypto.SHA256
		case "RS384":
			ch = crypto.SHA384
		case "RS512":
			ch = crypto.SHA512
		}
		h := ch.New()
		h.Write(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, ch, h.Sum(nil), sig)

	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch for Ed25519")
		}
		if !ed25519.Verify(edPub, signingInput, sig) {
			return errors.New("invalid ed25519 signature")
		}
		return nil

	default:
		return fmt.Errorf("unsupported jwt alg %q", alg)
	}
}

// --- 辅助函数 ---

func validateOAuthRedirectURI(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("invalid redirect_uri %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if config.IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("non-loopback redirect_uri %q must use https", raw)
	default:
		return fmt.Errorf("unsupported redirect_uri scheme %q", u.Scheme)
	}
}

func verifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func extractClientCredentials(req *http.Request) (clientID, clientSecret string) {
	if u, p, ok := req.BasicAuth(); ok && strings.TrimSpace(u) != "" {
		if decU, err := url.QueryUnescape(u); err == nil {
			u = decU
		}
		if decP, err := url.QueryUnescape(p); err == nil {
			p = decP
		}
		return strings.TrimSpace(u), p
	}
	return strings.TrimSpace(req.PostFormValue("client_id")), req.PostFormValue("client_secret")
}

func constantTimeHashEqual(provided string, expectedHash [32]byte) bool {
	sum := sha256.Sum256([]byte(provided))
	return subtle.ConstantTimeCompare(sum[:], expectedHash[:]) == 1
}

func claimInt64(claims map[string]any, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		iv, err := n.Int64()
		return iv, err == nil
	default:
		return 0, false
	}
}

func claimStringSlice(claims map[string]any, key string) []string {
	return anyToStringSlice(claims[key])
}

func anyToStringSlice(v any) []string {
	switch val := v.(type) {
	case string:
		if strings.TrimSpace(val) == "" {
			return nil
		}
		return []string{val}
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), val...)
	default:
		return nil
	}
}

func extractScopesFromClaims(claims map[string]any) []string {
	if s, ok := claims["scope"].(string); ok && strings.TrimSpace(s) != "" {
		return strings.Fields(s)
	}
	if scp := anyToStringSlice(claims["scp"]); len(scp) > 0 {
		return scp
	}
	return nil
}

func setPublicDiscoveryCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Protocol-Version")
}

func setOAuthEndpointCORS(w http.ResponseWriter, req *http.Request, allowedOrigins []string) {
	origin := strings.TrimSpace(req.Header.Get("Origin"))
	if origin == "" {
		return
	}
	if slices.Contains(allowedOrigins, origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", corsAllowedHeaders)
		w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}
