package transport_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

func TestMCPProtocolVersion20251125AndAboveRouting(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("version-ok\n"), 0o600)

	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/tok", "proto-ver-token-123456")

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18190"
	cfg.Server.MinProtocolVersion = "2025-11-25"
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/tok"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		Resolver: secretstore.NewResolver(memStore),
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	handler := transport.NewHTTPHandler(rt, mcpSrv, cfg.Server.Listen)
	baseURL := "http://" + cfg.Server.Listen
	rtStream := newStreamingHandlerRoundTripper(handler)
	rawClient := &http.Client{Transport: rtStream}
	authedClient := &http.Client{Transport: &bearerRoundTripper{base: rtStream, token: "proto-ver-token-123456"}}

	// 1. 拒绝低于 2025-11-25 的 Mcp-Protocol-Version 头和 ?mcpVer= 参数
	for _, tc := range []struct {
		name   string
		url    string
		header string
	}{
		{"old header 2025-03-26", baseURL + "/mcp", "2025-03-26"},
		{"old header 2024-11-05", baseURL + "/mcp", "2024-11-05"},
		{"old query mcpVer=2025-06-18", baseURL + "/mcp?mcpVer=2025-06-18", ""},
		{"conflicting header and query", baseURL + "/mcp?mcpVer=2025-11-25", "2026-07-28"},
	} {
		req, _ := http.NewRequest(http.MethodPost, tc.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer proto-ver-token-123456")
		if tc.header != "" {
			req.Header.Set("Mcp-Protocol-Version", tc.header)
		}
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: expected 400 Bad Request, got %d", tc.name, resp.StatusCode)
		}
	}

	// 2. 使用 MCP 2025-11-25（有状态 Streamable HTTP）连接并调用工具
	client25 := mcp.NewClient(&mcp.Implementation{Name: "cli-2025", Version: "1.0"}, nil)
	sess25, err := client25.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   baseURL + "/mcp",
		HTTPClient: authedClient,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("connect 2025-11-25 failed: %v", err)
	}
	defer sess25.Close()
	if got := sess25.InitializeResult().ProtocolVersion; got != "2025-11-25" {
		t.Fatalf("expected negotiated 2025-11-25, got %q", got)
	}
	res25, err := sess25.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "hello.txt"},
	})
	if err != nil || res25.IsError {
		t.Fatalf("2025-11-25 read_file failed: res=%+v err=%v", res25, err)
	}

	// 3. 使用 MCP 2026-07-28（>= 2025-11-25 无状态路由）连接同一 /mcp 端点并调用工具
	client26 := mcp.NewClient(&mcp.Implementation{Name: "cli-2026", Version: "1.0"}, nil)
	sess26, err := client26.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   baseURL + "/mcp",
		HTTPClient: authedClient,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatalf("connect 2026-07-28 failed: %v", err)
	}
	defer sess26.Close()
	if got := sess26.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("expected negotiated 2026-07-28, got %q", got)
	}
	res26, err := sess26.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "hello.txt"},
	})
	if err != nil || res26.IsError {
		t.Fatalf("2026-07-28 read_file failed: res=%+v err=%v", res26, err)
	}

	// 4. 支持通过 ?mcpVer=2025-11-25 请求初始化
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"q","version":"1"}}}`
	reqQ, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp?mcpVer=2025-11-25", strings.NewReader(initBody))
	reqQ.Header.Set("Content-Type", "application/json")
	reqQ.Header.Set("Accept", "application/json, text/event-stream")
	reqQ.Header.Set("Authorization", "Bearer proto-ver-token-123456")
	respQ, err := rawClient.Do(reqQ)
	if err != nil {
		t.Fatal(err)
	}
	bodyQ, _ := io.ReadAll(respQ.Body)
	respQ.Body.Close()
	if respQ.StatusCode != http.StatusOK || !strings.Contains(string(bodyQ), "2025-11-25") {
		t.Fatalf("?mcpVer=2025-11-25 initialize failed: status=%d body=%s", respQ.StatusCode, bodyQ)
	}
}

func TestBuiltinOAuth21FullFlowWithOfficialSDKClientAndScopeGate(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "doc.txt"), []byte("oauth-protected-doc\n"), 0o600)

	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("oauth/m2m_secret", "m2m-client-secret-998877")

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18191"
	cfg.Server.MinProtocolVersion = "2025-11-25"
	cfg.Server.Auth.BearerTokenRef = "" // 纯 OAuth 2.1 模式
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfg.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read", "mcp:write"}
	cfg.Server.Auth.OAuth.RequiredScopes = []string{"mcp:read"}
	cfg.Server.Auth.OAuth.Clients = []config.OAuthClientConfig{
		{
			ClientID:        "ci-bot",
			ClientSecretRef: secretstore.PrefixSecret + "oauth/m2m_secret",
			ClientName:      "CI Bot",
			GrantTypes:      []string{"client_credentials"},
			Scopes:          []string{"mcp:read"},
		},
	}
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		Resolver: secretstore.NewResolver(memStore),
		AuditOptions: &audit.Options{
			Stderr:       true,
			StderrWriter: &auditBuf,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	handler, oauthProv, err := transport.NewHTTPHandlerWithOAuth(rt, mcpSrv, cfg.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + cfg.Server.Listen
	rtStream := newStreamingHandlerRoundTripper(handler)
	inMemClient := &http.Client{
		Transport: rtStream,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. 未授权访问 /mcp 返回 401 并带 RFC 9728 resource_metadata
	req401, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{}`))
	resp401, err := inMemClient.Do(req401)
	if err != nil {
		t.Fatal(err)
	}
	resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp401.StatusCode)
	}
	wwwAuth := resp401.Header.Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, "resource_metadata=") || !strings.Contains(wwwAuth, "/.well-known/oauth-protected-resource/mcp") {
		t.Fatalf("expected RFC 9728 resource_metadata in WWW-Authenticate, got %q", wwwAuth)
	}
	if !strings.Contains(wwwAuth, `scope="mcp:read mcp:write"`) {
		t.Fatalf("expected initial 401 WWW-Authenticate to advertise default writable scopes (mcp:read mcp:write), got %q", wwwAuth)
	}

	// 2. 使用官方 go-sdk auth.AuthorizationCodeHandler（不设置自定义 ScopeFilter）执行完整 DCR + PKCE S256 + RFC 8707 + RFC 9207 授权流程
	nonceRe := regexp.MustCompile(`name="nonce"\s+value="([a-f0-9]+)"`)
	oauthHandler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		Client:      inMemClient,
		RedirectURL: "http://127.0.0.1:9999/callback",
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:              "SDK Integration Test Client",
				RedirectURIs:            []string{"http://127.0.0.1:9999/callback"},
				TokenEndpointAuthMethod: "none",
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				ResponseTypes:           []string{"code"},
			},
		},
		AuthorizationCodeFetcher: func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			// GET 授权同意页
			getReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, args.URL, nil)
			getResp, err := inMemClient.Do(getReq)
			if err != nil {
				return nil, err
			}
			htmlBytes, _ := io.ReadAll(getResp.Body)
			getResp.Body.Close()
			if getResp.StatusCode != http.StatusOK {
				t.Fatalf("GET /oauth/authorize status=%d body=%s", getResp.StatusCode, htmlBytes)
			}
			m := nonceRe.FindStringSubmatch(string(htmlBytes))
			if len(m) != 2 {
				t.Fatalf("consent nonce not found in HTML: %s", htmlBytes)
			}
			// POST 批准并提交本机审批码
			form := url.Values{
				"nonce":         {m[1]},
				"decision":      {"approve"},
				"approval_code": {oauthProv.ConsentCode()},
			}
			postReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/oauth/authorize", strings.NewReader(form.Encode()))
			postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			postResp, err := inMemClient.Do(postReq)
			if err != nil {
				return nil, err
			}
			postResp.Body.Close()
			if postResp.StatusCode != http.StatusFound {
				t.Fatalf("POST /oauth/authorize expected 302, got %d", postResp.StatusCode)
			}
			loc, err := url.Parse(postResp.Header.Get("Location"))
			if err != nil {
				return nil, err
			}
			return &auth.AuthorizationResult{
				Code:  loc.Query().Get("code"),
				State: loc.Query().Get("state"),
				Iss:   loc.Query().Get("iss"),
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewAuthorizationCodeHandler failed: %v", err)
	}

	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "oauth-sdk-client", Version: "1.0"}, nil)
	sess, err := mcpClient.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:     baseURL + "/mcp",
		HTTPClient:   inMemClient,
		OAuthHandler: oauthHandler,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("OAuth MCP connect failed: %v", err)
	}
	defer sess.Close()

	// 具备 mcp:read + mcp:write 的令牌可读可写
	rdRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "doc.txt"},
	})
	if err != nil || rdRes.IsError {
		t.Fatalf("OAuth read_file failed: res=%+v err=%v", rdRes, err)
	}
	wrRes, err := sess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "write_file",
		Arguments: map[string]any{"path": "created.txt", "content": "by-oauth\n"},
	})
	if err != nil || wrRes.IsError {
		t.Fatalf("OAuth write_file with mcp:write failed: res=%+v err=%v", wrRes, err)
	}

	// 3. Client Credentials 获取仅含 mcp:read 的令牌 -> 允许读，但写工具必须被拒绝（ERR_INSUFFICIENT_SCOPE）
	ccForm := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"mcp:read"},
		"resource":   {baseURL + "/mcp"},
	}
	ccReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(ccForm.Encode()))
	ccReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ccReq.SetBasicAuth("ci-bot", "m2m-client-secret-998877")
	ccResp, err := inMemClient.Do(ccReq)
	if err != nil {
		t.Fatal(err)
	}
	var tokBody struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Scope       string `json:"scope"`
	}
	_ = json.NewDecoder(ccResp.Body).Decode(&tokBody)
	ccResp.Body.Close()
	if ccResp.StatusCode != http.StatusOK || tokBody.AccessToken == "" {
		t.Fatalf("client_credentials token request failed: status=%d body=%+v", ccResp.StatusCode, tokBody)
	}

	roClient := mcp.NewClient(&mcp.Implementation{Name: "m2m-ro", Version: "1.0"}, nil)
	roSess, err := roClient.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: baseURL + "/mcp",
		HTTPClient: &http.Client{
			Transport: &bearerRoundTripper{base: rtStream, token: tokBody.AccessToken},
		},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatalf("M2M 2026-07-28 connect failed: %v", err)
	}
	defer roSess.Close()

	roRead, err := roSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "doc.txt"},
	})
	if err != nil || roRead.IsError {
		t.Fatalf("M2M mcp:read read_file failed: res=%+v err=%v", roRead, err)
	}
	roWrite, err := roSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "write_file",
		Arguments: map[string]any{"path": "blocked.txt", "content": "nope"},
	})
	if err != nil || !roWrite.IsError || !strings.Contains(roWrite.Content[0].(*mcp.TextContent).Text, "ERR_INSUFFICIENT_SCOPE") {
		t.Fatalf("expected ERR_INSUFFICIENT_SCOPE for read-only OAuth token, got res=%+v err=%v", roWrite, err)
	}

	// 4. 主动撤销所有 OAuth 会话 -> 旧令牌立即失效
	rt.RevokeOAuthSessions()
	reqAfterRevoke, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqAfterRevoke.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	respAfterRevoke, err := inMemClient.Do(reqAfterRevoke)
	if err != nil {
		t.Fatal(err)
	}
	// 内存传输在写出响应头后即返回。读至 EOF，等待处理器完成拒绝审计。
	_, _ = io.Copy(io.Discard, respAfterRevoke.Body)
	respAfterRevoke.Body.Close()
	if respAfterRevoke.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after RevokeOAuthSessions, got %d", respAfterRevoke.StatusCode)
	}

	// 5. 审计日志绝不泄漏 OAuth 令牌、客户端密钥或审批码
	auditOut := auditBuf.String()
	for _, secret := range []string{tokBody.AccessToken, "m2m-client-secret-998877", oauthProv.ConsentCode()} {
		if strings.Contains(auditOut, secret) {
			t.Fatalf("audit log leaked OAuth secret!")
		}
	}
}

func TestExternalOAuth2JWKSAndIntrospection(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("ext-oauth\n"), 0o600)

	// 生成模拟外部 IdP 的 RSA 密钥对与 JWKS + 自省端点
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "ext-rsa-1"
	const opaqueToken = "opaque-idp-token-554433"

	var idpURL string
	idpURL = "https://idp.example.test"
	idpMux := http.NewServeMux()
	idpMux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		eBuf := big.NewInt(int64(rsaPriv.PublicKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": kid,
					"alg": "RS256",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBuf),
				},
			},
		})
	})
	idpMux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "rcm-rs" || p != "introspect-secret-77" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		if r.PostFormValue("token") == "no-audience" {
			_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "scope": "mcp:read", "sub": "alice"})
			return
		}
		if r.PostFormValue("token") == opaqueToken {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true,
				"sub":    "alice-opaque",
				"scope":  "mcp:read",
				"iss":    idpURL,
				"aud":    "http://127.0.0.1:18192/mcp",
				"exp":    time.Now().Add(time.Hour).Unix(),
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
	})

	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("oauth/introspect_secret", "introspect-secret-77")

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18192"
	cfg.Server.Auth.OAuth = config.OAuthConfig{
		Enabled:                      true,
		Mode:                         config.OAuthModeExternal,
		AuthorizationServers:         []string{idpURL},
		JWKSURL:                      idpURL + "/.well-known/jwks.json",
		IntrospectionEndpoint:        idpURL + "/introspect",
		IntrospectionClientID:        "rcm-rs",
		IntrospectionClientSecretRef: secretstore.PrefixSecret + "oauth/introspect_secret",
		ScopesSupported:              []string{"mcp:read", "mcp:write"},
		RequiredScopes:               []string{"mcp:read"},
	}
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		Resolver:     secretstore.NewResolver(memStore),
		AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	handler, oauthProv, err := transport.NewHTTPHandlerWithOAuth(rt, mcpSrv, cfg.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	oauthProv.SetHTTPClient(&http.Client{Transport: newStreamingHandlerRoundTripper(idpMux)})
	baseURL := "http://" + cfg.Server.Listen
	rtStream := newStreamingHandlerRoundTripper(handler)

	// 签发 RS256 JWT
	jwtToken := signTestRS256JWT(t, rsaPriv, kid, map[string]any{
		"iss":   idpURL,
		"sub":   "bob-jwt",
		"aud":   baseURL + "/mcp",
		"scope": "mcp:read",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})

	// 1. JWKS JWT 验证通过
	jwtClient := mcp.NewClient(&mcp.Implementation{Name: "ext-jwt", Version: "1.0"}, nil)
	jwtSess, err := jwtClient.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: baseURL + "/mcp",
		HTTPClient: &http.Client{
			Transport: &bearerRoundTripper{base: rtStream, token: jwtToken},
		},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("external JWKS JWT connect failed: %v", err)
	}
	defer jwtSess.Close()
	if res, err := jwtSess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_workspaces"}); err != nil || res.IsError {
		t.Fatalf("external JWKS call failed: res=%+v err=%v", res, err)
	}

	// 2. 不透明令牌通过 RFC 7662 自省验证通过
	opClient := mcp.NewClient(&mcp.Implementation{Name: "ext-opaque", Version: "1.0"}, nil)
	opSess, err := opClient.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: baseURL + "/mcp",
		HTTPClient: &http.Client{
			Transport: &bearerRoundTripper{base: rtStream, token: opaqueToken},
		},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("external introspection connect failed: %v", err)
	}
	defer opSess.Close()
	if res, err := opSess.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_workspaces"}); err != nil || res.IsError {
		t.Fatalf("external introspection call failed: res=%+v err=%v", res, err)
	}

	// 3. 错误 audience 的 JWT 被拒绝
	badAudJWT := signTestRS256JWT(t, rsaPriv, kid, map[string]any{
		"iss":   idpURL,
		"sub":   "bob-jwt",
		"aud":   "https://other-server.example/mcp",
		"scope": "mcp:read",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	rawHTTP := &http.Client{Transport: rtStream}
	reqBad, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{}`))
	reqBad.Header.Set("Authorization", "Bearer "+badAudJWT)
	respBad, err := rawHTTP.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for mismatched audience JWT, got %d", respBad.StatusCode)
	}
	if _, err := oauthProv.VerifyBearerToken(context.Background(), "no-audience", reqBad); err == nil {
		t.Fatal("introspection without audience accepted")
	}
}

func TestCloudflareTunnelReverseProxyHostHTTPSOAuthAndSameOriginConsent(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600)

	cfg := config.Default()
	cfg.Server.Transport = config.TransportHTTPDual
	cfg.Server.Listen = "127.0.0.1:18193"
	cfg.Server.HTTPSecurity.PublicURL = "https://mcp.tunnel.example"
	// 外部 IdP 切回内置模式后，旧发现地址及外部受众覆盖均不得生效。
	cfg.Server.Auth.OAuth.AuthorizationServers = []string{"https://previous-idp.example"}
	cfg.Server.Auth.OAuth.ExpectedAudience = "previous-idp-audience"
	cfg.Server.HTTPSecurity.AllowedOrigins = []string{"https://gemini.google.com"}
	cfg.Server.Auth.BearerTokenRef = secretstore.PrefixSecret + "auth/tunnel_tok"
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	memStore := secretstore.NewMemoryStore()
	_ = memStore.Set("auth/tunnel_tok", "tunnel-static-bearer-token-123456")

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		Resolver:     secretstore.NewResolver(memStore),
		AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	handler, oauthProv, err := transport.NewHTTPHandlerWithOAuth(rt, mcpSrv, cfg.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{
		Transport: newStreamingHandlerRoundTripper(handler),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. 模拟 cloudflared 转发：明文 HTTP 到达 127.0.0.1，但 Host 为公网域名 + X-Forwarded-Proto: https
	req401, _ := http.NewRequest(http.MethodPost, "http://mcp.tunnel.example/mcp", strings.NewReader(`{}`))
	req401.Header.Set("X-Forwarded-Proto", "https")
	req401.Header.Set("Origin", "https://gemini.google.com")
	resp401, err := c.Do(req401)
	if err != nil {
		t.Fatal(err)
	}
	resp401.Body.Close()
	if resp401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 (not 403 host/origin denied), got %d", resp401.StatusCode)
	}
	if www := resp401.Header.Get("WWW-Authenticate"); !strings.Contains(www, "https://mcp.tunnel.example/.well-known/oauth-protected-resource/mcp") {
		t.Fatalf("expected HTTPS public resource_metadata in WWW-Authenticate, got %q", www)
	}

	// 2. Protected Resource Metadata 与 Auth Server Metadata 均输出公网 HTTPS URL
	reqPRM, _ := http.NewRequest(http.MethodGet, "http://mcp.tunnel.example/.well-known/oauth-protected-resource/mcp", nil)
	respPRM, err := c.Do(reqPRM)
	if err != nil {
		t.Fatal(err)
	}
	var prm oauthex.ProtectedResourceMetadata
	_ = json.NewDecoder(respPRM.Body).Decode(&prm)
	respPRM.Body.Close()
	if prm.Resource != "https://mcp.tunnel.example/mcp" || len(prm.AuthorizationServers) != 1 || prm.AuthorizationServers[0] != "https://mcp.tunnel.example" {
		t.Fatalf("unexpected PRM behind tunnel: %+v", prm)
	}

	// 3. 动态注册 + 浏览器同源提交 POST /oauth/authorize（带 Origin: https://mcp.tunnel.example，即使未列入 allowed_origins）必须放行
	regReq, _ := http.NewRequest(http.MethodPost, "http://mcp.tunnel.example/oauth/register", strings.NewReader(`{"client_name":"Gemini","redirect_uris":["https://gemini.google.com/cb"],"token_endpoint_auth_method":"none"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := c.Do(regReq)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regOut)
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated || regOut.ClientID == "" {
		t.Fatalf("DCR behind tunnel failed: status=%d", regResp.StatusCode)
	}

	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authURL := "http://mcp.tunnel.example/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {regOut.ClientID},
		"redirect_uri":          {"https://gemini.google.com/cb"},
		"scope":                 {"mcp:read"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {"https://mcp.tunnel.example/mcp"},
		"state":                 {"st1"},
	}.Encode()
	getConsentReq, _ := http.NewRequest(http.MethodGet, authURL, nil)
	getConsentResp, err := c.Do(getConsentReq)
	if err != nil {
		t.Fatal(err)
	}
	if csp := getConsentResp.Header.Get("Content-Security-Policy"); strings.Contains(csp, "form-action") {
		t.Fatalf("OAuth consent CSP must not restrict form-action (Chromium blocks cross-origin 302 redirect): %q", csp)
	}
	htmlB, _ := io.ReadAll(getConsentResp.Body)
	getConsentResp.Body.Close()
	nonceMatch := regexp.MustCompile(`name="nonce"\s+value="([a-f0-9]+)"`).FindStringSubmatch(string(htmlB))
	if len(nonceMatch) != 2 {
		t.Fatalf("consent nonce missing: %s", htmlB)
	}

	// 模拟浏览器同源表单提交（携带 Origin: https://mcp.tunnel.example）
	postForm := url.Values{
		"nonce":         {nonceMatch[1]},
		"decision":      {"approve"},
		"approval_code": {oauthProv.ConsentCode()},
	}
	postConsentReq, _ := http.NewRequest(http.MethodPost, "http://mcp.tunnel.example/oauth/authorize", strings.NewReader(postForm.Encode()))
	postConsentReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postConsentReq.Header.Set("Origin", "https://mcp.tunnel.example")
	postConsentReq.Header.Set("X-Forwarded-Proto", "https")
	postConsentResp, err := c.Do(postConsentReq)
	if err != nil {
		t.Fatal(err)
	}
	postConsentResp.Body.Close()
	if postConsentResp.StatusCode != http.StatusFound {
		t.Fatalf("same-origin consent POST expected 302, got %d", postConsentResp.StatusCode)
	}
	locURL, err := url.Parse(postConsentResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse consent redirect location: %v", err)
	}
	authCode := locURL.Query().Get("code")
	if authCode == "" {
		t.Fatalf("expected authorization code in redirect location %q", locURL.String())
	}

	// 3.5 使用授权码换取 OAuth Access Token，再以公网隧道 Host 请求 /mcp（有状态 + 无状态）与 /sse；
	// 必须模拟真实 net/http.Server 注入的本机环回 LocalAddr(127.0.0.1:18080)，防止 go-sdk 内置 Host 检查误报 403。
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"redirect_uri":  {"https://gemini.google.com/cb"},
		"client_id":     {regOut.ClientID},
		"code_verifier": {verifier},
		"resource":      {"https://mcp.tunnel.example/mcp"},
	}
	tokReq, _ := http.NewRequest(http.MethodPost, "http://mcp.tunnel.example/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("X-Forwarded-Proto", "https")
	tokResp, err := c.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	var tokOut struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || tokOut.AccessToken == "" {
		t.Fatalf("token exchange behind tunnel failed: status=%d", tokResp.StatusCode)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gemini","version":"1.0"}}}`
	mcpReq, _ := http.NewRequest(http.MethodPost, "http://mcp.tunnel.example/mcp", strings.NewReader(initBody))
	mcpReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpReq.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	mcpReq.Header.Set("X-Forwarded-Proto", "https")
	mcpResp, err := c.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpBody, _ := io.ReadAll(mcpResp.Body)
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated POST /mcp (2025-11-25) behind tunnel expected 200, got %d: %s", mcpResp.StatusCode, string(mcpBody))
	}

	initBodyStateless := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"gemini","version":"1.0"}}}}`
	mcpStatelessReq, _ := http.NewRequest(http.MethodPost, "http://mcp.tunnel.example/mcp", strings.NewReader(initBodyStateless))
	mcpStatelessReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	mcpStatelessReq.Header.Set("Content-Type", "application/json")
	mcpStatelessReq.Header.Set("Accept", "application/json, text/event-stream")
	mcpStatelessReq.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	mcpStatelessReq.Header.Set("Mcp-Method", "tools/list")
	mcpStatelessReq.Header.Set("X-Forwarded-Proto", "https")
	mcpStatelessResp, err := c.Do(mcpStatelessReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpStatelessBody, _ := io.ReadAll(mcpStatelessResp.Body)
	mcpStatelessResp.Body.Close()
	if mcpStatelessResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated POST /mcp (2026-07-28) behind tunnel expected 200, got %d: %s", mcpStatelessResp.StatusCode, string(mcpStatelessBody))
	}

	// 验证 Legacy SSE 端点 (/sse) 在隧道反代下同样不会被 SDK 内置 Host 检查拦截为 403
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, "http://mcp.tunnel.example/sse", nil)
	sseReq.Header.Set("Authorization", "Bearer tunnel-static-bearer-token-123456")
	sseReq.Header.Set("Accept", "text/event-stream")
	sseReq.Header.Set("X-Forwarded-Proto", "https")
	sseResp, err := c.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	sseStatus := sseResp.StatusCode
	sseCancel()
	sseResp.Body.Close()
	if sseStatus != http.StatusOK {
		t.Fatalf("authenticated GET /sse behind tunnel expected 200, got %d", sseStatus)
	}

	// 4. 恶意未白名单 Host 仍返回 403 且审计日志明确记录被拒 Host
	badHostReq, _ := http.NewRequest(http.MethodGet, "http://evil.other.example/mcp", nil)
	badHostResp, err := c.Do(badHostReq)
	if err != nil {
		t.Fatal(err)
	}
	badHostResp.Body.Close()
	if badHostResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed host, got %d", badHostResp.StatusCode)
	}
	if !strings.Contains(auditBuf.String(), "host=evil.other.example") {
		t.Fatalf("audit log should record denied host for diagnostics: %s", auditBuf.String())
	}
}

func TestOAuthScopeNegotiationConsentDowngradeAndReadOnlyGate(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "note.txt"), []byte("hello\n"), 0o600)

	const listenAddr = "127.0.0.1:18194"
	const baseURL = "http://" + listenAddr

	// 场景 A & B: 默认可写配置（required_scopes=[mcp:read], scopes_supported=[mcp:read, mcp:write]）
	cfg := config.Default()
	cfg.Server.Transport = config.TransportHTTPDual
	cfg.Server.Listen = listenAddr
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfg.Server.Auth.OAuth.ResourceURL = baseURL + "/mcp"
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: dir}}

	rt, err := runtime.New(cfg, runtime.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	handler, oauthProv, err := transport.NewHTTPHandlerWithOAuth(rt, mcpSrv, listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	rtStream := newStreamingHandlerRoundTripper(handler)
	c := &http.Client{
		Transport: rtStream,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 动态注册客户端
	regReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/register", strings.NewReader(`{"client_name":"ScopeTest","redirect_uris":["http://127.0.0.1:9998/cb"],"token_endpoint_auth_method":"none"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := c.Do(regReq)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regOut)
	regResp.Body.Close()

	runAuthFlow := func(scopeParam string, scopeSelection bool, grantedScopes []string) (string, string, string) {
		t.Helper()
		verifier := "scope-test-verifier-abcdefghijklmnopqrstuvwxyz0123456789"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])

		qv := url.Values{
			"response_type":         {"code"},
			"client_id":             {regOut.ClientID},
			"redirect_uri":          {"http://127.0.0.1:9998/cb"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"resource":              {baseURL + "/mcp"},
			"state":                 {"s"},
		}
		if scopeParam != "" {
			qv.Set("scope", scopeParam)
		}
		getReq, _ := http.NewRequest(http.MethodGet, baseURL+"/oauth/authorize?"+qv.Encode(), nil)
		getResp, err := c.Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		htmlB, _ := io.ReadAll(getResp.Body)
		getResp.Body.Close()
		nonceMatch := regexp.MustCompile(`name="nonce"\s+value="([a-f0-9]+)"`).FindStringSubmatch(string(htmlB))
		if len(nonceMatch) != 2 {
			t.Fatalf("nonce missing in consent html: %s", htmlB)
		}

		postForm := url.Values{
			"nonce":         {nonceMatch[1]},
			"decision":      {"approve"},
			"approval_code": {oauthProv.ConsentCode()},
		}
		if scopeSelection {
			postForm.Set("scope_selection", "1")
			for _, gs := range grantedScopes {
				postForm.Add("granted_scope", gs)
			}
		}
		postReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/authorize", strings.NewReader(postForm.Encode()))
		postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		postResp, err := c.Do(postReq)
		if err != nil {
			t.Fatal(err)
		}
		postResp.Body.Close()
		if postResp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 from consent, got %d", postResp.StatusCode)
		}
		loc, _ := url.Parse(postResp.Header.Get("Location"))
		code := loc.Query().Get("code")

		tokForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"client_id":     {regOut.ClientID},
			"code_verifier": {verifier},
			"resource":      {baseURL + "/mcp"},
		}
		tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(tokForm.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokResp, err := c.Do(tokReq)
		if err != nil {
			t.Fatal(err)
		}
		var tokOut struct {
			AccessToken  string `json:"access_token"`
			Scope        string `json:"scope"`
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
		tokResp.Body.Close()
		if tokResp.StatusCode != http.StatusOK || tokOut.AccessToken == "" {
			t.Fatalf("token exchange failed: status=%d", tokResp.StatusCode)
		}
		return tokOut.AccessToken, tokOut.Scope, tokOut.RefreshToken
	}

	// A. 客户端省略 scope 参数 -> 默认授予 mcp:read mcp:write，写工具成功
	rwTok, rwScope, refresh := runAuthFlow("", false, nil)
	if !strings.Contains(rwScope, "mcp:read") || !strings.Contains(rwScope, "mcp:write") {
		t.Fatalf("expected empty scope param on writable server to grant mcp:read + mcp:write, got %q", rwScope)
	}
	rwClient := mcp.NewClient(&mcp.Implementation{Name: "rw", Version: "1.0"}, nil)
	rwSess, err := rwClient.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   baseURL + "/mcp",
		HTTPClient: &http.Client{Transport: &bearerRoundTripper{base: rtStream, token: rwTok}},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("connect rwSess failed: %v", err)
	}
	wrRes, err := rwSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "write_file",
		Arguments: map[string]any{"path": "ok.txt", "content": "writable\n"},
	})
	defer rwSess.Close()
	if err != nil || wrRes.IsError {
		t.Fatalf("expected write_file to succeed with empty-scope OAuth token, got res=%+v err=%v", wrRes, err)
	}

	// B. 本地操作员在同意页取消勾选 mcp:write -> 仅签发 mcp:read，读成功、写拒绝
	roTok, roScope, _ := runAuthFlow("mcp:read mcp:write", true, []string{"mcp:read"})
	if roScope != "mcp:read" {
		t.Fatalf("expected consent downgrade to yield scope=mcp:read, got %q", roScope)
	}
	t.Run("current token controls existing session", func(t *testing.T) {
		post := func(body string) string {
			t.Helper()
			req, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+roTok)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
			req.Header.Set("Mcp-Session-Id", rwSess.ID())
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("post status %d, err %v", resp.StatusCode, err)
			}
			return string(b)
		}
		got := post(`{"jsonrpc":"2.0","id":901,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"forbidden.txt","content":"no"}}}`)
		if !strings.Contains(got, "ERR_INSUFFICIENT_SCOPE") {
			t.Fatalf("write with downgraded token: %s", got)
		}
		got = post(`{"jsonrpc":"2.0","id":902,"method":"tools/list","params":{}}`)
		if strings.Contains(got, `"write_file"`) || !strings.Contains(got, `"read_file"`) {
			t.Fatal("tool list does not match current scopes")
		}
	})
	t.Run("SSE session is bound to scopes", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		get, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/sse", nil)
		get.Header.Set("Authorization", "Bearer "+rwTok)
		stream, err := c.Do(get)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Body.Close()
		scanner := bufio.NewScanner(stream.Body)
		var endpoint string
		for scanner.Scan() {
			if data, ok := strings.CutPrefix(scanner.Text(), "data:"); ok {
				endpoint = strings.TrimSpace(data)
				break
			}
		}
		if !strings.HasPrefix(endpoint, "/sse?sessionid=") {
			t.Fatalf("SSE handshake failed, status=%d", stream.StatusCode)
		}
		for _, tc := range []struct {
			bearer string
			want   int
		}{{roTok, http.StatusNotFound}, {rwTok, http.StatusAccepted}} {
			post, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+endpoint, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			post.Header.Set("Authorization", "Bearer "+tc.bearer)
			post.Header.Set("Content-Type", "application/json")
			resp, err := c.Do(post)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("SSE message status=%d, want %d", resp.StatusCode, tc.want)
			}
		}
	})
	t.Run("public refresh validates before rotation", func(t *testing.T) {
		type response struct {
			Scope   string `json:"scope"`
			Refresh string `json:"refresh_token"`
			Error   string `json:"error"`
		}
		exchange := func(form url.Values) response {
			form.Set("grant_type", "refresh_token")
			req := httptest.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			var result response
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Error(err)
			}
			return result
		}
		for _, tc := range []struct{ param, value, want string }{
			{"scope", "mcp:exec", "invalid_scope"},
			{"resource", baseURL + "/other", "invalid_target"},
			{"client_id", "unknown", "invalid_client"},
		} {
			form := url.Values{"refresh_token": {refresh}, "client_id": {regOut.ClientID}}
			form.Set(tc.param, tc.value)
			if out := exchange(form); out.Error != tc.want {
				t.Fatalf("%s: unexpected error %q", tc.param, out.Error)
			}
		}
		out := exchange(url.Values{"refresh_token": {refresh}, "scope": {"mcp:read"}})
		if out.Scope != "mcp:read" || out.Refresh == "" {
			t.Fatalf("public refresh without client_id: %s", out.Error)
		}
		if reused := exchange(url.Values{"refresh_token": {refresh}, "client_id": {regOut.ClientID}}); reused.Error != "invalid_grant" {
			t.Fatal("old refresh token accepted")
		}
		results := make(chan response, 8)
		for range cap(results) {
			go func() { results <- exchange(url.Values{"refresh_token": {out.Refresh}}) }()
		}
		success := 0
		for range cap(results) {
			full := <-results
			if full.Error == "invalid_grant" {
				continue
			}
			if full.Scope != rwScope || full.Refresh == "" {
				t.Errorf("original grant lost: %q", full.Scope)
			}
			success++
		}
		if success != 1 {
			t.Fatalf("%d concurrent rotations succeeded", success)
		}
	})
	roClient := mcp.NewClient(&mcp.Implementation{Name: "ro", Version: "1.0"}, nil)
	roSess, err := roClient.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   baseURL + "/mcp",
		HTTPClient: &http.Client{Transport: &bearerRoundTripper{base: rtStream, token: roTok}},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("connect roSess failed: %v", err)
	}
	rdRes, err := roSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "note.txt"},
	})
	if err != nil || rdRes.IsError {
		t.Fatalf("expected read_file to succeed after consent downgrade, got res=%+v err=%v", rdRes, err)
	}
	blockedRes, err := roSess.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "write_file",
		Arguments: map[string]any{"path": "denied.txt", "content": "nope"},
	})
	roSess.Close()
	if err != nil || !blockedRes.IsError || !strings.Contains(blockedRes.Content[0].(*mcp.TextContent).Text, "ERR_INSUFFICIENT_SCOPE") {
		t.Fatalf("expected ERR_INSUFFICIENT_SCOPE after consent downgrade, got res=%+v err=%v", blockedRes, err)
	}

	// C. 服务端在内置模式关闭 OAuth 写权限（scopes_supported=[mcp:read]）：401 仅通告 mcp:read，且写工具严格返回 ERR_INSUFFICIENT_SCOPE
	cfgRO := config.Default()
	cfgRO.Server.Transport = config.TransportStreamableHTTP
	cfgRO.Server.Listen = "127.0.0.1:18195"
	cfgRO.Server.Auth.OAuth.Enabled = true
	cfgRO.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfgRO.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read"}
	cfgRO.Server.Auth.OAuth.RequiredScopes = []string{"mcp:read"}
	cfgRO.Server.Auth.OAuth.Clients = []config.OAuthClientConfig{
		{
			ClientID:        "ro-only-bot",
			ClientSecretRef: secretstore.PrefixSecret + "oauth/ro_bot",
			GrantTypes:      []string{"client_credentials"},
		},
	}
	cfgRO.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: dir}}
	roStore := secretstore.NewMemoryStore()
	_ = roStore.Set("oauth/ro_bot", "ro-bot-secret-123456")

	rtRO, err := runtime.New(cfgRO, runtime.Options{Resolver: secretstore.NewResolver(roStore)})
	if err != nil {
		t.Fatal(err)
	}
	defer rtRO.Shutdown()
	srvRO := transport.NewMCPServer(rtRO, cfgRO.Server.Transport)
	defer srvRO.Close()
	hRO, _, err := transport.NewHTTPHandlerWithOAuth(rtRO, srvRO, cfgRO.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	roStream := newStreamingHandlerRoundTripper(hRO)
	cRO := &http.Client{Transport: roStream}

	r401, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18195/mcp", strings.NewReader(`{}`))
	respRO401, err := cRO.Do(r401)
	if err != nil {
		t.Fatal(err)
	}
	respRO401.Body.Close()
	if www := respRO401.Header.Get("WWW-Authenticate"); !strings.Contains(www, `scope="mcp:read"`) || strings.Contains(www, "mcp:write") {
		t.Fatalf("expected OAuth read-only server 401 to advertise only mcp:read, got %q", www)
	}

	ccReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18195/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"client_credentials"},
		"resource":   {"http://127.0.0.1:18195/mcp"},
	}.Encode()))
	ccReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ccReq.SetBasicAuth("ro-only-bot", "ro-bot-secret-123456")
	ccResp, err := cRO.Do(ccReq)
	if err != nil {
		t.Fatal(err)
	}
	var ccOut struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	_ = json.NewDecoder(ccResp.Body).Decode(&ccOut)
	ccResp.Body.Close()
	if ccResp.StatusCode != http.StatusOK || ccOut.Scope != "mcp:read" {
		t.Fatalf("expected mcp:read token from read-only OAuth server, got status=%d scope=%q", ccResp.StatusCode, ccOut.Scope)
	}

	cStrict := mcp.NewClient(&mcp.Implementation{Name: "strict-ro", Version: "1.0"}, nil)
	sStrict, err := cStrict.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   "http://127.0.0.1:18195/mcp",
		HTTPClient: &http.Client{Transport: &bearerRoundTripper{base: roStream, token: ccOut.AccessToken}},
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("connect strict-ro failed: %v", err)
	}
	wrDenied, err := sStrict.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "write_file",
		Arguments: map[string]any{"path": "should-fail.txt", "content": "x"},
	})
	sStrict.Close()
	if err != nil || !wrDenied.IsError || !strings.Contains(wrDenied.Content[0].(*mcp.TextContent).Text, "ERR_INSUFFICIENT_SCOPE") {
		t.Fatalf("expected ERR_INSUFFICIENT_SCOPE when mcp:write disabled in builtin scopes_supported, got res=%+v err=%v", wrDenied, err)
	}

	// D. 配置 required_scopes=[mcp:read, mcp:write] 时，仅含 mcp:read 的令牌返回 HTTP 403 且带 RFC 6750 error="insufficient_scope"
	cfgReqW := config.Default()
	cfgReqW.Server.Transport = config.TransportStreamableHTTP
	cfgReqW.Server.Listen = "127.0.0.1:18196"
	cfgReqW.Server.Auth.OAuth.Enabled = true
	cfgReqW.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfgReqW.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read", "mcp:write"}
	cfgReqW.Server.Auth.OAuth.RequiredScopes = []string{"mcp:read", "mcp:write"}
	cfgReqW.Server.Auth.OAuth.Clients = []config.OAuthClientConfig{
		{
			ClientID:        "stepup-bot",
			ClientSecretRef: secretstore.PrefixSecret + "oauth/stepup_bot",
			GrantTypes:      []string{"client_credentials"},
		},
	}
	cfgReqW.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: dir}}
	suStore := secretstore.NewMemoryStore()
	_ = suStore.Set("oauth/stepup_bot", "stepup-secret-123456")

	rtSU, err := runtime.New(cfgReqW, runtime.Options{Resolver: secretstore.NewResolver(suStore)})
	if err != nil {
		t.Fatal(err)
	}
	defer rtSU.Shutdown()
	srvSU := transport.NewMCPServer(rtSU, cfgReqW.Server.Transport)
	defer srvSU.Close()
	hSU, _, err := transport.NewHTTPHandlerWithOAuth(rtSU, srvSU, cfgReqW.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	cSU := &http.Client{Transport: newStreamingHandlerRoundTripper(hSU)}

	suTokReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18196/oauth/token", strings.NewReader(url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"mcp:read"},
		"resource":   {"http://127.0.0.1:18196/mcp"},
	}.Encode()))
	suTokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	suTokReq.SetBasicAuth("stepup-bot", "stepup-secret-123456")
	suTokResp, err := cSU.Do(suTokReq)
	if err != nil {
		t.Fatal(err)
	}
	var suTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(suTokResp.Body).Decode(&suTok)
	suTokResp.Body.Close()

	suMCPReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:18196/mcp", strings.NewReader(`{}`))
	suMCPReq.Header.Set("Authorization", "Bearer "+suTok.AccessToken)
	suMCPResp, err := cSU.Do(suMCPReq)
	if err != nil {
		t.Fatal(err)
	}
	suMCPResp.Body.Close()
	if suMCPResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 insufficient_scope, got %d", suMCPResp.StatusCode)
	}
	if www := suMCPResp.Header.Get("WWW-Authenticate"); !strings.Contains(www, `error="insufficient_scope"`) || !strings.Contains(www, `scope="mcp:read mcp:write"`) {
		t.Fatalf("expected RFC 6750 step-up WWW-Authenticate on 403, got %q", www)
	}
}

func TestOAuthDamagedStateIsNotOverwritten(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: t.TempDir()}}
	for _, name := range []string{"oauth-clients.json", "oauth-signing-key.json", "oauth-sessions.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
				t.Fatal(err)
			}
			rt, err := runtime.New(cfg, runtime.Options{AuthsDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Shutdown()
			if _, err := transport.NewOAuthProvider(rt, cfg.Server.Listen); err == nil {
				t.Fatal("expected a storage error")
			}
			if raw, err := os.ReadFile(path); err != nil || string(raw) != "damaged" {
				t.Fatal("existing state was overwritten")
			}
		})
	}
}

func TestOAuthDynamicClientRegistrationPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600)
	authsDir := config.AuthsDirForConfig(filepath.Join(t.TempDir(), "config.yaml"))
	clientsPath := filepath.Join(authsDir, "oauth-clients.json")

	const listenAddr = "127.0.0.1:18197"
	const baseURL = "http://" + listenAddr

	newStack := func() (*runtime.Runtime, *transport.MCPServer, *transport.OAuthProvider, *http.Client) {
		cfg := config.Default()
		cfg.Server.Transport = config.TransportStreamableHTTP
		cfg.Server.Listen = listenAddr
		cfg.Server.Auth.OAuth.Enabled = true
		cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
		cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: dir}}

		rt, err := runtime.New(cfg, runtime.Options{AuthsDir: authsDir})
		if err != nil {
			t.Fatal(err)
		}
		mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
		h, prov, err := transport.NewHTTPHandlerWithOAuth(rt, mcpSrv, listenAddr)
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{
			Transport: newStreamingHandlerRoundTripper(h),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		return rt, mcpSrv, prov, c
	}

	// 实例 1：动态注册一个公开客户端与一个机密客户端
	rt1, srv1, _, c1 := newStack()
	regPubReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/register", strings.NewReader(`{"client_name":"Gemini Public","redirect_uris":["https://gemini.google.com/cb"],"token_endpoint_auth_method":"none"}`))
	regPubReq.Header.Set("Content-Type", "application/json")
	regPubResp, err := c1.Do(regPubReq)
	if err != nil {
		t.Fatal(err)
	}
	var pubReg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(regPubResp.Body).Decode(&pubReg)
	regPubResp.Body.Close()
	if regPubResp.StatusCode != http.StatusCreated || pubReg.ClientID == "" {
		t.Fatalf("public DCR failed: status=%d", regPubResp.StatusCode)
	}

	regConfReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/register", strings.NewReader(`{"client_name":"Gemini Conf","redirect_uris":["https://gemini.google.com/cb2"],"token_endpoint_auth_method":"client_secret_basic"}`))
	regConfReq.Header.Set("Content-Type", "application/json")
	regConfResp, err := c1.Do(regConfReq)
	if err != nil {
		t.Fatal(err)
	}
	var confReg struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	_ = json.NewDecoder(regConfResp.Body).Decode(&confReg)
	regConfResp.Body.Close()
	if regConfResp.StatusCode != http.StatusCreated || confReg.ClientID == "" || confReg.ClientSecret == "" {
		t.Fatalf("confidential DCR failed: status=%d", regConfResp.StatusCode)
	}

	// 停止实例 1，验证落盘文件存在且绝不含明文 client_secret
	srv1.Close()
	_ = rt1.Shutdown()

	persistedBytes, err := os.ReadFile(clientsPath)
	if err != nil {
		t.Fatalf("expected persisted oauth clients file at %s: %v", clientsPath, err)
	}
	if strings.Contains(string(persistedBytes), confReg.ClientSecret) {
		t.Fatalf("persisted oauth clients file must not store plaintext client_secret!")
	}

	// GUI 停机管理与服务端共用同一份注册表，移除公开客户端不能损坏其他客户端的密钥哈希。
	if err := transport.RemoveStoredOAuthClient(authsDir, pubReg.ClientID); err != nil {
		t.Fatal(err)
	}
	if clients := transport.ListStoredOAuthClients(authsDir); len(clients) != 1 || clients[0].ClientID != confReg.ClientID {
		t.Fatal("unexpected stored clients after removal")
	}

	// 模拟重启，原机密客户端仍能通过认证并换码。
	rt2, srv2, prov2, c2 := newStack()
	defer func() {
		srv2.Close()
		_ = rt2.Shutdown()
	}()

	verifier := "restart-persistence-pkce-verifier-0123456789abcdefABCDEF"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authURL := baseURL + "/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {confReg.ClientID},
		"redirect_uri":          {"https://gemini.google.com/cb2"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {baseURL + "/mcp"},
		"state":                 {"after-restart"},
	}.Encode()
	getReq, _ := http.NewRequest(http.MethodGet, authURL, nil)
	getResp, err := c2.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	htmlB, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("expected persisted client_id to work after restart, got %d: %s", getResp.StatusCode, string(htmlB))
	}
	nonceMatch := regexp.MustCompile(`name="nonce"\s+value="([a-f0-9]+)"`).FindStringSubmatch(string(htmlB))
	if len(nonceMatch) != 2 {
		t.Fatalf("nonce missing after restart: %s", htmlB)
	}

	postReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/authorize", strings.NewReader(url.Values{
		"nonce":         {nonceMatch[1]},
		"decision":      {"approve"},
		"approval_code": {prov2.ConsentCode()},
	}.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResp, err := c2.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 after restart consent, got %d", postResp.StatusCode)
	}
	loc, _ := url.Parse(postResp.Header.Get("Location"))
	code := loc.Query().Get("code")

	tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/cb2"},
		"code_verifier": {verifier},
		"resource":      {baseURL + "/mcp"},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(confReg.ClientID, confReg.ClientSecret)
	tokResp, err := c2.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	var tokOut struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || tokOut.AccessToken == "" {
		t.Fatalf("token exchange with persisted confidential client failed after restart: status=%d", tokResp.StatusCode)
	}
}

func TestOAuthExecScopeOptInConsentDefaultUncheckedAndPersistence(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600)
	authsDir := config.AuthsDirForConfig(filepath.Join(t.TempDir(), "config.yaml"))

	const listenAddr = "127.0.0.1:18198"
	const pubURL = "https://mcp.exec-test.example"

	// 1. 仅开启 exec.enabled 但 scopes_supported 不含 mcp:exec 时，必须尊重 OAuth 开关（不暴露 mcp:exec）
	cfgNoOAuthExec := config.Default()
	cfgNoOAuthExec.Server.Transport = config.TransportHTTPDual
	cfgNoOAuthExec.Server.Listen = listenAddr
	cfgNoOAuthExec.Server.HTTPSecurity.PublicURL = pubURL
	cfgNoOAuthExec.Server.Auth.OAuth.Enabled = true
	cfgNoOAuthExec.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfgNoOAuthExec.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read", "mcp:write"}
	cfgNoOAuthExec.Exec.Enabled = true
	cfgNoOAuthExec.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: dir, ExecEnabled: true}}

	rtNoExec, err := runtime.New(cfgNoOAuthExec, runtime.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srvNoExec := transport.NewMCPServer(rtNoExec, cfgNoOAuthExec.Server.Transport)
	hNoExec, _, err := transport.NewHTTPHandlerWithOAuth(rtNoExec, srvNoExec, listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	cNoExec := &http.Client{Transport: newStreamingHandlerRoundTripper(hNoExec)}
	r401No, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/mcp", strings.NewReader(`{}`))
	resp401No, err := cNoExec.Do(r401No)
	if err != nil {
		t.Fatal(err)
	}
	resp401No.Body.Close()
	if www := resp401No.Header.Get("WWW-Authenticate"); strings.Contains(www, "mcp:exec") {
		t.Fatalf("mcp:exec must not be advertised when omitted from oauth.scopes_supported: %q", www)
	}
	srvNoExec.Close()
	_ = rtNoExec.Shutdown()

	// 2. 同时开启 exec.enabled 与 oauth.scopes_supported 含 mcp:exec：
	//    - 401 通告包含 mcp:exec，保证客户端请求的 scope 与用户勾选后签发的 scope 严格满足子集关系（RFC 6749 §5.1）
	//    - 同意页默认不勾选 mcp:exec（满足 docs/07）
	//    - 用户显式勾选 mcp:exec 换取令牌后，经持久化重启仍可直接调用 /mcp (initialize + tools/list) 与 refresh_token
	newExecStack := func() (*runtime.Runtime, *transport.MCPServer, *transport.OAuthProvider, *http.Client) {
		cfg := config.Default()
		cfg.Server.Transport = config.TransportHTTPDual
		cfg.Server.Listen = listenAddr
		cfg.Server.HTTPSecurity.PublicURL = pubURL
		cfg.Server.Auth.OAuth.Enabled = true
		cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
		cfg.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read", "mcp:write", "mcp:exec"}
		cfg.Server.Auth.OAuth.RequiredScopes = []string{"mcp:read"}
		cfg.Exec.Enabled = true
		cfg.Workspaces = []config.WorkspaceConfig{{ID: "ws", Path: dir, ExecEnabled: true}}

		rt, err := runtime.New(cfg, runtime.Options{AuthsDir: authsDir})
		if err != nil {
			t.Fatal(err)
		}
		srv := transport.NewMCPServer(rt, cfg.Server.Transport)
		h, prov, err := transport.NewHTTPHandlerWithOAuth(rt, srv, listenAddr)
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{
			Transport: newStreamingHandlerRoundTripper(h),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		return rt, srv, prov, c
	}

	rt1, srv1, prov1, c1 := newExecStack()

	r401, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/mcp", strings.NewReader(`{}`))
	resp401, err := c1.Do(r401)
	if err != nil {
		t.Fatal(err)
	}
	resp401.Body.Close()
	if www := resp401.Header.Get("WWW-Authenticate"); !strings.Contains(www, `scope="mcp:read mcp:write mcp:exec"`) {
		t.Fatalf("expected 401 WWW-Authenticate to advertise mcp:exec when explicitly enabled, got %q", www)
	}

	// 动态注册 Google 风格的 client_secret_post 客户端
	regReq, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/oauth/register", strings.NewReader(`{"client_name":"Google","redirect_uris":["https://oauth-redirect.googleusercontent.com/r/test"],"token_endpoint_auth_method":"client_secret_post"}`))
	regReq.Header.Set("Content-Type", "application/json")
	regResp, err := c1.Do(regReq)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regOut)
	regResp.Body.Close()

	verifier := "exec-scope-pkce-verifier-abcdefghijklmnopqrstuvwxyz0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	// 2a. 若客户端仅请求 mcp:read mcp:write，即使表单提交 granted_scope=mcp:exec 也不得越权扩权
	authURLNarrow := "http://mcp.exec-test.example/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {regOut.ClientID},
		"redirect_uri":          {"https://oauth-redirect.googleusercontent.com/r/test"},
		"scope":                 {"mcp:read mcp:write"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {pubURL + "/mcp"},
		"state":                 {"st-narrow"},
	}.Encode()
	gNarrow, _ := http.NewRequest(http.MethodGet, authURLNarrow, nil)
	gNarrowResp, err := c1.Do(gNarrow)
	if err != nil {
		t.Fatal(err)
	}
	narrowHTML, _ := io.ReadAll(gNarrowResp.Body)
	gNarrowResp.Body.Close()
	if strings.Contains(string(narrowHTML), `value="mcp:exec"`) {
		t.Fatalf("consent page must not offer unrequested mcp:exec when client explicitly requested narrower scopes")
	}

	// 2b. 客户端按 401 挑战申请 mcp:read mcp:write mcp:exec：同意页展示 mcp:exec 且默认未勾选
	authURLFull := "http://mcp.exec-test.example/oauth/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {regOut.ClientID},
		"redirect_uri":          {"https://oauth-redirect.googleusercontent.com/r/test"},
		"scope":                 {"mcp:read mcp:write mcp:exec"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {pubURL + "/mcp"},
		"state":                 {"st-full"},
	}.Encode()
	gFull, _ := http.NewRequest(http.MethodGet, authURLFull, nil)
	gFullResp, err := c1.Do(gFull)
	if err != nil {
		t.Fatal(err)
	}
	fullHTML, _ := io.ReadAll(gFullResp.Body)
	gFullResp.Body.Close()
	if !strings.Contains(string(fullHTML), `value="mcp:exec">`) || strings.Contains(string(fullHTML), `value="mcp:exec" checked`) {
		t.Fatalf("expected mcp:exec checkbox to appear unchecked by default in consent HTML: %s", string(fullHTML))
	}
	nonceMatch := regexp.MustCompile(`name="nonce"\s+value="([a-f0-9]+)"`).FindStringSubmatch(string(fullHTML))
	if len(nonceMatch) != 2 {
		t.Fatalf("nonce missing in consent HTML")
	}

	// 用户显式勾选 mcp:exec 并批准
	pForm := url.Values{
		"nonce":           {nonceMatch[1]},
		"scope_selection": {"1"},
		"granted_scope":   {"mcp:read", "mcp:write", "mcp:exec"},
		"decision":        {"approve"},
		"approval_code":   {prov1.ConsentCode()},
	}
	pReq, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/oauth/authorize", strings.NewReader(pForm.Encode()))
	pReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pReq.Header.Set("Origin", pubURL)
	pResp, err := c1.Do(pReq)
	if err != nil {
		t.Fatal(err)
	}
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from consent, got %d", pResp.StatusCode)
	}
	loc, _ := url.Parse(pResp.Header.Get("Location"))
	code := loc.Query().Get("code")

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://oauth-redirect.googleusercontent.com/r/test"},
		"client_id":     {regOut.ClientID},
		"client_secret": {regOut.ClientSecret},
		"code_verifier": {verifier},
		"resource":      {pubURL + "/mcp"},
	}
	tokReq, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokResp, err := c1.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	var tokOut struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || tokOut.AccessToken == "" || tokOut.Scope != "mcp:read mcp:write mcp:exec" {
		t.Fatalf("token exchange failed: status=%d out=%+v", tokResp.StatusCode, tokOut)
	}

	// 模拟服务重启：使用持久化签名密钥与会话状态恢复，验证旧 Access Token 仍可直接调用 /mcp
	srv1.Close()
	_ = rt1.Shutdown()

	// 相同签名材料在收紧配置后不得继续授予 mcp:exec。
	rtRestricted, err := runtime.New(cfgNoOAuthExec, runtime.Options{AuthsDir: authsDir})
	if err != nil {
		t.Fatal(err)
	}
	restricted, err := transport.NewOAuthProvider(rtRestricted, listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	info, err := restricted.VerifyBearerToken(context.Background(), tokOut.AccessToken, httptest.NewRequest(http.MethodPost, pubURL+"/mcp", nil))
	_ = rtRestricted.Shutdown()
	if err != nil || strings.Join(info.Scopes, " ") != "mcp:read mcp:write" {
		t.Fatalf("persisted token did not respect restricted scopes: %v", err)
	}

	rt2, srv2, prov2, c2 := newExecStack()
	defer func() {
		srv2.Close()
		_ = rt2.Shutdown()
	}()

	initReq, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gemini","version":"1.0"}}}`))
	initReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("Accept", "application/json, text/event-stream")
	initReq.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	initResp, err := c2.Do(initReq)
	if err != nil {
		t.Fatal(err)
	}
	initBody, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("initialize after restart with persisted signing key failed: status=%d body=%s", initResp.StatusCode, string(initBody))
	}
	sessID := initResp.Header.Get("Mcp-Session-Id")
	if sessID == "" {
		t.Fatalf("expected Mcp-Session-Id header from initialize")
	}

	listReq, _ := http.NewRequest(http.MethodPost, "http://mcp.exec-test.example/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`))
	listReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	listReq.Header.Set("Content-Type", "application/json")
	listReq.Header.Set("Accept", "application/json, text/event-stream")
	listReq.Header.Set("Mcp-Protocol-Version", "2025-11-25")
	listReq.Header.Set("Mcp-Session-Id", sessID)
	listResp, err := c2.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(listResp.Body)
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || !strings.Contains(string(listBody), `"run_command"`) {
		t.Fatalf("tools/list with run_command failed: status=%d body=%s", listResp.StatusCode, string(listBody))
	}

	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokOut.RefreshToken}}
	for _, want := range []int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusOK} {
		resp, err := c2.PostForm("http://mcp.exec-test.example/oauth/token", form)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("confidential refresh, got %d want %d", resp.StatusCode, want)
		}
		if form.Has("client_id") {
			form.Set("client_secret", regOut.ClientSecret)
		}
		form.Set("client_id", regOut.ClientID)
	}
	if !prov2.RemoveDynamicClient(regOut.ClientID) {
		t.Fatal("dynamic registration missing")
	}
	if _, err := prov2.VerifyBearerToken(context.Background(), tokOut.AccessToken, initReq); err == nil {
		t.Fatal("removed client retained access")
	}
}

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrB, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payB, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(payB)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// streamingHandlerRoundTripper 支持流式 SSE 长连接（GET /mcp）的内存 RoundTripper，无需绑定端口。
type streamingHandlerRoundTripper struct {
	handler http.Handler
}

func newStreamingHandlerRoundTripper(h http.Handler) http.RoundTripper {
	return &streamingHandlerRoundTripper{handler: h}
}

func (s *streamingHandlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	pr, pw := io.Pipe()
	headerReady := make(chan struct{})
	rw := &pipeResponseWriter{
		header:      make(http.Header),
		pw:          pw,
		headerReady: headerReady,
	}
	r2 := req.Clone(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 18080,
	}))
	if r2.RemoteAddr == "" {
		r2.RemoteAddr = "127.0.0.1:54321"
	}
	go func() {
		defer func() {
			rw.markReady()
			_ = pw.Close()
		}()
		s.handler.ServeHTTP(rw, r2)
	}()

	select {
	case <-headerReady:
	case <-req.Context().Done():
		_ = pr.Close()
		return nil, req.Context().Err()
	}

	status := rw.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     rw.header.Clone(),
		Body:       pr,
		Request:    req,
	}, nil
}

type pipeResponseWriter struct {
	header      http.Header
	status      int
	pw          *io.PipeWriter
	headerReady chan struct{}
	wroteHeader bool
}

func (p *pipeResponseWriter) Header() http.Header { return p.header }

func (p *pipeResponseWriter) markReady() {
	if !p.wroteHeader {
		p.wroteHeader = true
		if p.status == 0 {
			p.status = http.StatusOK
		}
		close(p.headerReady)
	}
}

func (p *pipeResponseWriter) WriteHeader(code int) {
	if p.wroteHeader {
		return
	}
	p.status = code
	p.wroteHeader = true
	close(p.headerReady)
}

func (p *pipeResponseWriter) Write(b []byte) (int, error) {
	p.markReady()
	return p.pw.Write(b)
}

func (p *pipeResponseWriter) Flush() {
	p.markReady()
}

func TestOAuthConsentPageLocalization(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18245"
	cfg.Server.Auth.BearerTokenRef = ""
	cfg.Server.Auth.OAuth.Enabled = true
	cfg.Server.Auth.OAuth.Mode = config.OAuthModeBuiltin
	cfg.Server.Auth.OAuth.ScopesSupported = []string{"mcp:read", "mcp:write"}
	cfg.Server.Auth.OAuth.RequiredScopes = []string{"mcp:read"}
	cfg.Server.Auth.OAuth.Clients = []config.OAuthClientConfig{{
		ClientID:     "i18n-client",
		ClientName:   "I18n Test Client",
		RedirectURIs: []string{"http://127.0.0.1:9999/cb"},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"mcp:read", "mcp:write"},
	}}
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{
		AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()
	handler := transport.NewHTTPHandler(rt, mcpSrv, cfg.Server.Listen)

	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	baseQuery := url.Values{
		"response_type":         {"code"},
		"client_id":             {"i18n-client"},
		"redirect_uri":          {"http://127.0.0.1:9999/cb"},
		"scope":                 {"mcp:read mcp:write"},
		"state":                 {"st-i18n"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {"http://127.0.0.1:18245/mcp"},
	}

	// 1. Accept-Language: en-US -> English consent page with Chinese toggle link
	reqEN := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18245/oauth/authorize?"+baseQuery.Encode(), nil)
	reqEN.Header.Set("Accept-Language", "en-US,en;q=0.9")
	recEN := httptest.NewRecorder()
	handler.ServeHTTP(recEN, reqEN)
	if recEN.Code != http.StatusOK {
		t.Fatalf("expected 200 for EN consent page, got %d: %s", recEN.Code, recEN.Body.String())
	}
	bodyEN := recEN.Body.String()
	if !strings.Contains(bodyEN, `lang="en"`) || !strings.Contains(bodyEN, "Authorize MCP Client Access") || !strings.Contains(bodyEN, "lang=zh-CN") {
		t.Fatalf("expected English consent page with zh-CN switch link, got:\n%s", bodyEN)
	}

	// 2. Accept-Language: zh-CN -> Chinese consent page with English toggle link
	reqZH := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18245/oauth/authorize?"+baseQuery.Encode(), nil)
	reqZH.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.5")
	recZH := httptest.NewRecorder()
	handler.ServeHTTP(recZH, reqZH)
	if recZH.Code != http.StatusOK {
		t.Fatalf("expected 200 for ZH consent page, got %d", recZH.Code)
	}
	bodyZH := recZH.Body.String()
	if !strings.Contains(bodyZH, `lang="zh-CN"`) || !strings.Contains(bodyZH, "授权 MCP 客户端访问") || !strings.Contains(bodyZH, "批准授权") || !strings.Contains(bodyZH, "lang=en") {
		t.Fatalf("expected Chinese consent page with en switch link, got:\n%s", bodyZH)
	}

	// 3. Explicit ?lang=en overrides Accept-Language: zh-CN
	qOverride := url.Values{}
	for k, vals := range baseQuery {
		qOverride[k] = vals
	}
	qOverride.Set("lang", "en")
	reqOverride := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18245/oauth/authorize?"+qOverride.Encode(), nil)
	reqOverride.Header.Set("Accept-Language", "zh-CN")
	recOverride := httptest.NewRecorder()
	handler.ServeHTTP(recOverride, reqOverride)
	if recOverride.Code != http.StatusOK || !strings.Contains(recOverride.Body.String(), "Authorize MCP Client Access") {
		t.Fatalf("expected ?lang=en to override Accept-Language, got status=%d", recOverride.Code)
	}
}

func TestExternalOAuth2MultiKeyJWKSWithoutKID(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("ok\n"), 0o600)

	rsaKey1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const idpURL = "https://idp-multi.example.test"
	idpMux := http.NewServeMux()
	idpMux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		e1 := big.NewInt(int64(rsaKey1.PublicKey.E)).Bytes()
		e2 := big.NewInt(int64(rsaKey2.PublicKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey1.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(e1),
				},
				{
					"kty": "RSA", "kid": "k2", "alg": "RS256", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(rsaKey2.PublicKey.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(e2),
				},
			},
		})
	})

	cfg := config.Default()
	cfg.Server.Transport = config.TransportStreamableHTTP
	cfg.Server.Listen = "127.0.0.1:18246"
	cfg.Server.Auth.OAuth = config.OAuthConfig{
		Enabled:              true,
		Mode:                 config.OAuthModeExternal,
		AuthorizationServers: []string{idpURL},
		JWKSURL:              idpURL + "/.well-known/jwks.json",
		ScopesSupported:      []string{"mcp:read"},
		RequiredScopes:       []string{"mcp:read"},
	}
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: dir}}

	var auditBuf bytes.Buffer
	rt, err := runtime.New(cfg, runtime.Options{AuditOptions: &audit.Options{Stderr: true, StderrWriter: &auditBuf}})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Shutdown()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()
	handler, oauthProv, err := transport.NewHTTPHandlerWithOAuth(rt, mcpSrv, cfg.Server.Listen)
	if err != nil {
		t.Fatal(err)
	}
	oauthProv.SetHTTPClient(&http.Client{Transport: newStreamingHandlerRoundTripper(idpMux)})

	// Sign JWT with the SECOND key and omit `kid`
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT"})
	claimsJSON, _ := json.Marshal(map[string]any{
		"iss":   idpURL,
		"sub":   "bob-nokid",
		"aud":   "http://127.0.0.1:18246/mcp",
		"scope": "mcp:read",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey2, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	tok := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	// Two consecutive requests (2nd hits JWKS cache within 30s cooldown) must BOTH succeed
	for i := range 2 {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18246/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2025-11-25")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected cached multi-key JWKS without kid to pass auth, got 401: %s", i+1, rec.Body.String())
		}
	}
}
