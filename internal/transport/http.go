package transport

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
)

const (
	protocolVersionHeaderName = "Mcp-Protocol-Version"
	sessionIDHeaderName       = "Mcp-Session-Id"
	statelessThresholdVersion = "2026-07-28"
	corsAllowedHeaders        = "Content-Type, Authorization, Mcp-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name, Last-Event-ID"
)

// HTTPTransport 封装 Streamable HTTP (/mcp)、Legacy SSE (/sse)、OAuth 2.0/2.1 端点及统一鉴权/Host/Origin/版本中间件。
type HTTPTransport struct {
	rt         *runtime.Runtime
	mcpServer  *MCPServer
	oauth      *OAuthProvider
	httpServer *http.Server
	handler    http.Handler
	listener   net.Listener
	unsubRot   func()
}

// NewHTTPHandler 构建带有统一鉴权（Bearer + OAuth 2.0/2.1）、MCP >= 2025-11-25 协议版本路由、
// Host/Origin 校验与令牌轮换断链能力的 http.Handler（可直接用于 httptest.Server）。
func NewHTTPHandler(rt *runtime.Runtime, mcpServer *MCPServer, boundAddr string) http.Handler {
	h, _, _, err := buildHTTPHandler(rt, mcpServer, boundAddr)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		})
	}
	return h
}

// NewHTTPHandlerWithOAuth 同时返回底层 OAuthProvider（供测试与诊断读取审批码或发现元数据）。
func NewHTTPHandlerWithOAuth(rt *runtime.Runtime, mcpServer *MCPServer, boundAddr string) (http.Handler, *OAuthProvider, error) {
	h, p, _, err := buildHTTPHandler(rt, mcpServer, boundAddr)
	return h, p, err
}

func buildHTTPHandler(rt *runtime.Runtime, mcpServer *MCPServer, boundAddr string) (http.Handler, *OAuthProvider, func(), error) {
	cfg := rt.Config()
	var oauthProv *OAuthProvider
	var unsubOAuthRot func()
	if cfg.Server.Auth.OAuth.Enabled {
		var err error
		oauthProv, err = NewOAuthProvider(rt, boundAddr)
		if err != nil {
			return nil, nil, nil, err
		}
		unsubOAuthRot = rt.OnTokenRotated(oauthProv.RevokeAll)
	}

	mux := http.NewServeMux()
	registerStreamable := cfg.Server.Transport == config.TransportStreamableHTTP || cfg.Server.Transport == config.TransportHTTPDual
	registerSSE := cfg.Server.Transport == config.TransportLegacySSE || cfg.Server.Transport == config.TransportHTTPDual

	minProtoVer := strings.TrimSpace(cfg.Server.MinProtocolVersion)
	if minProtoVer == "" {
		minProtoVer = config.DefaultMinProtocolVersion
	}
	supportedVers := mcpServer.SupportedVersions()

	if registerStreamable {
		// Host 白名单（含本机 DNS Rebinding 防护与公网反代/Cloudflare 隧道 public_url 域名放行）
		// 已由外层 isHostAllowed 统一严格校验并写入审计日志；此处关闭 go-sdk 内置仅允许环回 Host 的重复检查，
		// 避免反向代理/隧道转发公网 Host 到 127.0.0.1 时在 /mcp 阶段误报 403 Forbidden。
		statefulStream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
			return mcpServer.Server()
		}, &mcp.StreamableHTTPOptions{
			Stateless:                  false,
			JSONResponse:               cfg.Server.JSONResponse,
			DisableLocalhostProtection: true,
		})
		statelessStream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
			return mcpServer.Server()
		}, &mcp.StreamableHTTPOptions{
			Stateless:                  true,
			JSONResponse:               cfg.Server.JSONResponse,
			DisableLocalhostProtection: true,
		})
		streamRouter := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			reqVer := strings.TrimSpace(req.Header.Get(protocolVersionHeaderName))
			hasSession := strings.TrimSpace(req.Header.Get(sessionIDHeaderName)) != ""
			// 协议 >= 2026-07-28 在官方 Go SDK 中运行于无状态 HTTP 模式；2025-11-25 保留有状态会话与 SSE 推送
			if cfg.Server.StatelessHTTP || (reqVer >= statelessThresholdVersion && !hasSession) {
				statelessStream.ServeHTTP(w, req)
				return
			}
			statefulStream.ServeHTTP(w, req)
		})
		mux.Handle("/mcp", streamRouter)
		mux.Handle("/mcp/", streamRouter)
	}
	if registerSSE {
		sseHandler := scopedSSEHandler(mcpServer.Server())
		mux.Handle("/sse", sseHandler)
		mux.Handle("/sse/", sseHandler)
	}

	allowedOrigins := make(map[string]struct{}, len(cfg.Server.HTTPSecurity.AllowedOrigins))
	for _, o := range cfg.Server.HTTPSecurity.AllowedOrigins {
		allowedOrigins[strings.TrimSpace(o)] = struct{}{}
	}
	allowedHosts := buildAllowedHosts(cfg, boundAddr)
	publicOrigin := normalizePublicOrigin(cfg.Server.HTTPSecurity.PublicURL)
	useTLS := strings.TrimSpace(cfg.Server.HTTPSecurity.TLSCertFile) != "" &&
		strings.TrimSpace(cfg.Server.HTTPSecurity.TLSKeyFile) != ""

	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		trName := cfg.Server.Transport
		endpointPath := "/mcp"
		if strings.HasPrefix(req.URL.Path, "/sse") {
			trName = config.TransportLegacySSE
			endpointPath = "/sse"
		} else if strings.HasPrefix(req.URL.Path, "/mcp") {
			trName = config.TransportStreamableHTTP
			endpointPath = "/mcp"
		}

		var clientID string
		recordDeny := func(status int, code, reason, detail string) {
			sid := req.Header.Get(sessionIDHeaderName)
			if endpointPath == "/sse" {
				sid = req.URL.Query().Get("sessionid")
			}
			rt.Audit().Record(audit.Event{
				RequestID: newRequestID(), SessionID: sid, ClientRef: audit.Reference("client", clientID),
				Transport: trName, ClientAddr: req.RemoteAddr, HTTPStatus: status,
				Tool: "http_auth", Source: "http_auth", TargetPath: detail,
				Outcome: audit.OutcomeDenied, DenyReason: code, Reason: reason,
				DurationMS: time.Since(start).Milliseconds(),
			})
		}
		// 1. Host 白名单检查（未获准则返回 403，审计记录被拒 Host 便于排查反向代理/Cloudflare 隧道域名）
		if !isHostAllowed(req.Host, allowedHosts) {
			recordDeny(http.StatusForbidden, "ERR_HOST_DENIED", "host_denied", "host="+sanitizeHeaderForAudit(req.Host))
			http.Error(w, "Forbidden: host not allowed", http.StatusForbidden)
			return
		}

		// 2. 公开 OAuth 发现端点先于 Origin 拦截放行（RFC 9728 §3.1 允许跨源客户端发现）
		if oauthProv != nil && isPublicOAuthDiscoveryPath(req.URL.Path) {
			if oauthProv.ServeOAuthRoute(w, req) {
				return
			}
		}

		// 3. Origin 精确匹配检查：存在 Origin 头时必须在白名单中；
		//    例外：本机同源浏览器提交 /oauth/authorize 同意页表单自动放行（仍严格防跨站 CSRF）
		origin := strings.TrimSpace(req.Header.Get("Origin"))
		if origin != "" {
			_, explicitlyAllowed := allowedOrigins[origin]
			sameOriginAuthorize := req.URL.Path == "/oauth/authorize" && isSameServerOrigin(origin, publicOrigin, req, useTLS)
			if !explicitlyAllowed && !sameOriginAuthorize {
				recordDeny(http.StatusForbidden, "ERR_ORIGIN_DENIED", "origin_denied", "origin="+sanitizeHeaderForAudit(origin))
				http.Error(w, "Forbidden: origin not allowed", http.StatusForbidden)
				return
			}
			if explicitlyAllowed {
				// 已通过 Origin 白名单检查，为浏览器客户端设置精确 CORS 响应头
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", corsAllowedHeaders)
				w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate")
				if req.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
		}

		// 4. OAuth 2.1 注册 / 授权 / 令牌 / 撤销端点（位于 MCP Bearer 保护之前）
		if oauthProv != nil && oauthProv.ServeOAuthRoute(w, req) {
			return
		}

		// 5. MCP 协议版本校验（支持标准 Mcp-Protocol-Version 请求头与可选 ?mcpVer= 查询参数，默认要求 >= 2025-11-25）
		if errMsg := validateAndNormalizeProtocolVersion(req, minProtoVer, supportedVers); errMsg != "" {
			w.Header().Set("Mcp-Supported-Versions", strings.Join(supportedVers, ", "))
			gotVer := strings.TrimSpace(req.Header.Get(protocolVersionHeaderName))
			if gotVer == "" {
				gotVer = strings.TrimSpace(req.URL.Query().Get("mcpVer"))
			}
			recordDeny(http.StatusBadRequest, "ERR_UNSUPPORTED_PROTOCOL_VERSION", "unsupported_version", "ver="+sanitizeHeaderForAudit(gotVer))
			http.Error(w, errMsg, http.StatusBadRequest)
			return
		}

		// 6. 鉴权：支持静态 Bearer 令牌与 OAuth 2.0 / 2.1 Bearer 令牌（禁用 URL 参数、会话 ID 或转发头替代令牌）
		expectedTok, gen := rt.CurrentBearerToken()
		oauthEnabled := oauthProv != nil

		if expectedTok != "" || oauthEnabled {
			var (
				principal    string
				authHandled  bool
				verifyReason string
			)
			// 借助官方 SDK auth.RequireBearerToken 注入 TokenInfo 到请求上下文（启用 SDK 防会话劫持校验），
			// 同时统一输出符合 RFC 9728 / MCP 2025-11-25 的 WWW-Authenticate 挑战头与审计日志。
			verifier := func(ctx context.Context, provided string, r *http.Request) (*auth.TokenInfo, error) {
				if expectedTok != "" && constantTimeTokenEqual(provided, expectedTok) {
					sum := sha256.Sum256([]byte(expectedTok))
					uid := "bearer:" + hex.EncodeToString(sum[:8])
					principal = uid
					var scopes []string
					if oauthProv != nil {
						scopes = oauthProv.EffectiveScopesSupported()
					} else {
						for _, s := range cfg.Server.Auth.OAuth.ScopesSupported {
							if cfg.Server.ReadOnly && (s == "mcp:write" || s == "mcp:exec") {
								continue
							}
							if !cfg.Exec.Enabled && s == "mcp:exec" {
								continue
							}
							scopes = append(scopes, s)
						}
					}
					for _, reqSc := range cfg.Server.Auth.OAuth.RequiredScopes {
						if cfg.Server.ReadOnly && (reqSc == "mcp:write" || reqSc == "mcp:exec") {
							continue
						}
						if !slices.Contains(scopes, reqSc) {
							scopes = append(scopes, reqSc)
						}
					}
					return &auth.TokenInfo{
						UserID: uid,
						Scopes: scopes,
						Extra:  map[string]any{"auth_type": "static_bearer"},
					}, nil
				}
				if oauthProv != nil {
					ti, err := oauthProv.VerifyBearerToken(ctx, provided, r)
					if err != nil {
						verifyReason = classifyVerifyError(err)
						return nil, err
					}
					principal = "oauth:" + shortHash(ti.UserID)
					clientID, _ = ti.Extra["client_id"].(string)
					return ti, nil
				}
				verifyReason = "invalid_bearer_token"
				return nil, auth.ErrInvalidToken
			}

			opts := &auth.RequireBearerTokenOptions{
				AllowMissingExpiration: expectedTok != "", // 仅允许静态令牌省略 exp；OAuth 令牌在 VerifyBearerToken 中强制校验 exp
				ClockSkew:              cfg.Server.Auth.OAuth.EffectiveClockSkew(),
			}
			var (
				oauth401Challenge string
				oauth403Challenge string
			)
			if oauthProv != nil {
				prmURL := oauthProv.ResourceMetadataURLForRequest(req, endpointPath)
				opts.ResourceMetadataURL = prmURL
				// /mcp 入口仅强制校验最低必需 Scope（默认 mcp:read），保留只读令牌调用读工具的能力；
				// 而首次 401 发现挑战头通告完整推荐 Scope（非只读场景含 mcp:write），避免标准客户端仅申请只读权限。
				opts.Scopes = append([]string(nil), cfg.Server.Auth.OAuth.RequiredScopes...)
				oauth401Challenge = formatBearerChallenge(prmURL, oauthProv.AdvertisedScopes(), "")
				oauth403Challenge = formatBearerChallenge(prmURL, opts.Scopes, "insufficient_scope")
			}

			protected := auth.RequireBearerToken(verifier, opts)(http.HandlerFunc(func(rw http.ResponseWriter, authedReq *http.Request) {
				authHandled = true
				if principal == "" {
					if ti := auth.TokenInfoFromContext(authedReq.Context()); ti != nil && ti.UserID != "" {
						principal = "oauth:" + shortHash(ti.UserID)
					} else {
						principal = "authenticated"
					}
				}
				reqCtx, cancel := context.WithCancel(authedReq.Context())
				defer cancel()
				unregister := rt.RegisterTokenConnection(gen, cancel)
				defer unregister()

				reqCtx = WithCallMeta(reqCtx, principal, trName, authedReq.RemoteAddr)
				mux.ServeHTTP(rw, authedReq.WithContext(reqCtx))
			}))

			recW := &statusCaptureWriter{
				ResponseWriter:    w,
				authHandled:       &authHandled,
				oauth401Challenge: oauth401Challenge,
				oauth403Challenge: oauth403Challenge,
			}
			protected.ServeHTTP(recW, req)
			if !authHandled {
				reason := "ERR_UNAUTHORIZED"
				if recW.status == http.StatusForbidden {
					reason = "ERR_INSUFFICIENT_SCOPE"
				}
				if strings.TrimSpace(req.Header.Get("Authorization")) == "" {
					verifyReason = "no_bearer_token"
				} else if recW.status == http.StatusForbidden {
					verifyReason = "insufficient_scope"
				}
				recordDeny(recW.status, reason, verifyReason, req.Method+" "+endpointPath)
			} else if recW.status >= 400 {
				code := fmt.Sprintf("ERR_MCP_HTTP_%d", recW.status)
				if recW.status == http.StatusForbidden {
					code = "ERR_MCP_FORBIDDEN"
				}
				recordDeny(recW.status, code, recW.failureReason(), req.Method+" "+endpointPath)
			}
			return
		}

		// 免令牌模式：仅当显式开启 allow_local_no_auth 且实际绑定 127.0.0.1 时允许
		if !cfg.Server.Auth.AllowLocalNoAuth || !isBoundLoopback127(boundAddr, cfg.Server.Listen) {
			recordDeny(http.StatusUnauthorized, "ERR_UNAUTHORIZED", "auth_required", endpointPath)
			w.Header().Set("WWW-Authenticate", `Bearer realm="remote-coding-mcp"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		reqCtx, cancel := context.WithCancel(req.Context())
		defer cancel()
		unregister := rt.RegisterTokenConnection(gen, cancel)
		defer unregister()

		reqCtx = WithCallMeta(reqCtx, "local-no-auth", trName, req.RemoteAddr)
		mux.ServeHTTP(w, req.WithContext(reqCtx))
	})

	return handler, oauthProv, unsubOAuthRot, nil
}

// StartHTTPServer 按配置启动 HTTP/HTTPS 监听（支持 :0 临时端口；配置 TLS 证书与私钥时启用 HTTPS，否则以 HTTP 监听）。
func StartHTTPServer(rt *runtime.Runtime, mcpServer *MCPServer) (*HTTPTransport, error) {
	cfg := rt.Config()
	cert := strings.TrimSpace(cfg.Server.HTTPSecurity.TLSCertFile)
	key := strings.TrimSpace(cfg.Server.HTTPSecurity.TLSKeyFile)
	useTLS := cert != "" && key != ""
	var tlsCfg *tls.Config
	if useTLS {
		// 同步加载并校验证书与私钥，避免后台 ServeTLS 瞬间报错退出却对外误报启动成功
		tlsCert, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("load TLS key pair: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{tlsCert},
		}
	}
	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", cfg.Server.Listen, err)
	}
	boundAddr := ln.Addr().String()
	rt.SetActiveListenAddr(boundAddr)

	handler, oauthProv, unsubRot, err := buildHTTPHandler(rt, mcpServer, boundAddr)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ht := &HTTPTransport{
		rt:         rt,
		mcpServer:  mcpServer,
		oauth:      oauthProv,
		httpServer: srv,
		handler:    handler,
		listener:   ln,
		unsubRot:   unsubRot,
	}

	go func() {
		var serveErr error
		if useTLS {
			serveErr = srv.ServeTLS(ln, "", "")
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			rt.Audit().Record(audit.Event{
				Tool:       "http_server",
				Source:     "runtime",
				Outcome:    audit.OutcomeError,
				DenyReason: "ERR_HTTP_SERVE",
			})
		}
	}()

	return ht, nil
}

// Addr 返回实际监听地址。
func (h *HTTPTransport) Addr() string {
	if h.listener == nil {
		return ""
	}
	return h.listener.Addr().String()
}

// OAuth 返回当前挂载的 OAuth 2.0/2.1 提供者（未启用时为 nil）。
func (h *HTTPTransport) OAuth() *OAuthProvider {
	return h.oauth
}

// Close 优雅关闭 HTTP 服务（停止接收新连接并等待活跃请求退出）。
func (h *HTTPTransport) Close(ctx context.Context) error {
	if h == nil {
		return nil
	}
	if h.unsubRot != nil {
		h.unsubRot()
	}
	if h.httpServer == nil {
		return nil
	}
	return h.httpServer.Shutdown(ctx)
}

func isPublicOAuthDiscoveryPath(path string) bool {
	switch path {
	case "/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-protected-resource/sse",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/mcp",
		"/.well-known/openid-configuration",
		"/.well-known/jwks.json":
		return true
	default:
		return false
	}
}

func validateAndNormalizeProtocolVersion(req *http.Request, minVer string, supported []string) string {
	hdrVer := strings.TrimSpace(req.Header.Get(protocolVersionHeaderName))
	queryVer := strings.TrimSpace(req.URL.Query().Get("mcpVer"))

	if hdrVer != "" && queryVer != "" && hdrVer != queryVer {
		return fmt.Sprintf("Bad Request: conflicting Mcp-Protocol-Version (%q) and mcpVer (%q)", hdrVer, queryVer)
	}
	ver := hdrVer
	if ver == "" && queryVer != "" {
		ver = queryVer
		req.Header.Set(protocolVersionHeaderName, ver)
	}
	if ver == "" {
		return ""
	}
	if ver < minVer || !slices.Contains(supported, ver) {
		return fmt.Sprintf("Bad Request: Unsupported MCP protocol version %q (minimum required: %s; supported: %s)", ver, minVer, strings.Join(supported, ", "))
	}
	return ""
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status            int
	authHandled       *bool
	oauth401Challenge string
	oauth403Challenge string
	errBody           []byte
}

// 仅分类 SDK 固定错误，禁止把可能回显客户端数据的 HTTP 正文写入日志。
func (s *statusCaptureWriter) failureReason() string {
	switch strings.TrimSpace(string(s.errBody)) {
	case "session not found":
		return "session_not_found"
	case "session user mismatch":
		return "session_user_mismatch"
	case "sessionid must be provided":
		return "session_id_missing"
	default:
		return "mcp_http_error"
	}
}

func (s *statusCaptureWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	inAuthGate := s.authHandled == nil || !*s.authHandled
	if inAuthGate {
		if code == http.StatusUnauthorized {
			if s.oauth401Challenge != "" {
				s.Header().Set("WWW-Authenticate", s.oauth401Challenge)
			} else if s.Header().Get("WWW-Authenticate") == "" {
				s.Header().Set("WWW-Authenticate", `Bearer realm="remote-coding-mcp"`)
			}
		} else if code == http.StatusForbidden && s.oauth403Challenge != "" {
			s.Header().Set("WWW-Authenticate", s.oauth403Challenge)
		}
	}
	s.ResponseWriter.WriteHeader(code)
}

func formatBearerChallenge(resourceMetadataURL string, scopes []string, errCode string) string {
	var params []string
	if errCode != "" {
		params = append(params, fmt.Sprintf("error=%q", errCode))
	}
	if resourceMetadataURL != "" {
		params = append(params, fmt.Sprintf("resource_metadata=%q", resourceMetadataURL))
	}
	if len(scopes) > 0 {
		params = append(params, fmt.Sprintf("scope=%q", strings.Join(scopes, " ")))
	}
	if len(params) == 0 {
		return `Bearer realm="remote-coding-mcp"`
	}
	return "Bearer " + strings.Join(params, ", ")
}

func (s *statusCaptureWriter) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	if s.status >= 400 && len(s.errBody) < 96 {
		remain := 96 - len(s.errBody)
		if len(p) < remain {
			remain = len(p)
		}
		s.errBody = append(s.errBody, p[:remain]...)
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusCaptureWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

func constantTimeTokenEqual(provided, expected string) bool {
	// 固定长度 SHA-256 摘要 + 恒定时间比较，避免长度侧信道
	a := sha256.Sum256([]byte(provided))
	b := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func buildAllowedHosts(cfg config.Config, boundAddr string) map[string]struct{} {
	allowed := make(map[string]struct{})
	// 若配置了公网反代/Cloudflare 隧道地址（public_url），自动放行该域名 Host
	if pub := strings.TrimSpace(cfg.Server.HTTPSecurity.PublicURL); pub != "" {
		if u, err := url.Parse(pub); err == nil && u.Host != "" {
			allowed[strings.ToLower(strings.TrimSpace(u.Host))] = struct{}{}
			if hn := strings.ToLower(strings.TrimSpace(u.Hostname())); hn != "" {
				allowed[hn] = struct{}{}
			}
		}
	}
	// 额外允许的 Host 头白名单（追加到默认本机监听地址与 public_url 域名之上）
	for _, h := range cfg.Server.HTTPSecurity.AllowedHosts {
		if clean := strings.ToLower(strings.TrimSpace(h)); clean != "" {
			allowed[clean] = struct{}{}
		}
	}
	// 默认接受明确的本机监听地址（含实际绑定端口）以及 public_url 域名
	addHostPort := func(addr string) {
		if addr == "" {
			return
		}
		allowed[strings.ToLower(addr)] = struct{}{}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return
		}
		if host == "127.0.0.1" || host == "localhost" || host == "::1" {
			allowed["127.0.0.1:"+port] = struct{}{}
			allowed["localhost:"+port] = struct{}{}
			allowed["[::1]:"+port] = struct{}{}
		}
	}
	addHostPort(cfg.Server.Listen)
	addHostPort(boundAddr)
	return allowed
}

func normalizePublicOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

func isRemoteLoopback(remoteAddr string) bool {
	if remoteAddr == "" {
		return false
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	return config.IsLoopbackHost(host)
}

func isSameServerOrigin(origin, publicOrigin string, req *http.Request, useTLS bool) bool {
	if publicOrigin != "" && strings.EqualFold(strings.TrimRight(origin, "/"), publicOrigin) {
		return true
	}
	scheme := "http"
	if useTLS || (req != nil && req.TLS != nil) {
		scheme = "https"
	} else if req != nil && isRemoteLoopback(req.RemoteAddr) && strings.EqualFold(strings.TrimSpace(req.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	if req != nil && strings.TrimSpace(req.Host) != "" {
		self := scheme + "://" + strings.TrimSpace(req.Host)
		if strings.EqualFold(strings.TrimRight(origin, "/"), self) {
			return true
		}
	}
	return false
}

func sanitizeHeaderForAudit(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 120 {
		v = v[:120]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}

func isHostAllowed(reqHost string, allowed map[string]struct{}) bool {
	h := strings.ToLower(strings.TrimSpace(reqHost))
	if h == "" {
		return false
	}
	if _, ok := allowed[h]; ok {
		return true
	}
	// 若配置中指定了不含端口的域名，也允许匹配主机名部分
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		if _, ok := allowed[hostOnly]; ok {
			return true
		}
	}
	return false
}

func isBoundLoopback127(boundAddr, configuredListen string) bool {
	addr := boundAddr
	if addr == "" {
		addr = configuredListen
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return host == "127.0.0.1"
}

func classifyVerifyError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "token revoked"):
		return "token_revoked"
	case strings.Contains(msg, "client removed"):
		return "client_removed"
	case strings.Contains(msg, "expired"):
		return "token_expired"
	case strings.Contains(msg, "not yet valid"):
		return "token_nbf"
	case strings.Contains(msg, "issuer mismatch"), strings.Contains(msg, "issuer not trusted"):
		return "issuer_mismatch"
	case strings.Contains(msg, "audience mismatch"):
		return "audience_mismatch"
	case strings.Contains(msg, "unrecognized jwt header"):
		return "kid_or_alg_mismatch"
	case strings.Contains(msg, "signature"):
		return "invalid_signature"
	case strings.Contains(msg, "malformed jwt"):
		return "malformed_jwt"
	default:
		return "invalid_token"
	}
}

// 旧 SSE 的消息只携带 GET 建连时的上下文。按身份与权限隔离 SDK 的会话表，
// 令牌刷新且权限相同时仍可发送消息，权限变化后必须重新建连。
func scopedSSEHandler(server *mcp.Server) http.Handler {
	type identity struct{ user, client, scopes string }
	type group struct {
		handler *mcp.SSEHandler
		streams int
	}
	var mu sync.Mutex
	groups := make(map[identity]*group)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var key identity
		if ti := auth.TokenInfoFromContext(req.Context()); ti != nil {
			key.user = ti.UserID
			key.client, _ = ti.Extra["client_id"].(string)
			scopes := slices.Clone(ti.Scopes)
			slices.Sort(scopes)
			key.scopes = strings.Join(scopes, " ")
		}
		mu.Lock()
		g := groups[key]
		if req.Method == http.MethodGet {
			if g == nil {
				g = &group{handler: mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return server },
					&mcp.SSEOptions{DisableLocalhostProtection: true})}
				groups[key] = g
			}
			g.streams++
			defer func() {
				mu.Lock()
				g.streams--
				if g.streams == 0 {
					delete(groups, key)
				}
				mu.Unlock()
			}()
		}
		mu.Unlock()
		if g == nil && req.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if g == nil {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		g.handler.ServeHTTP(w, req)
	})
}
