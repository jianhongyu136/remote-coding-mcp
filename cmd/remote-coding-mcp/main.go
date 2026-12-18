package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/singleinstance"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "remote-coding-mcp: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Println(buildinfo.Format("remote-coding-mcp"))
		return nil
	}

	fs := flag.NewFlagSet("remote-coding-mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		showVersion      bool
		cfgPath          string
		transportFlag    string
		listenFlag       string
		roots            multiStringFlag
		readonlyFlag       bool
		minProtoVerFlag    string
		statelessHTTPFlag  bool
		jsonResponseFlag   bool
		oauthModeFlag      string
		publicURLFlag      string
		hashlineFlag       bool
		allowLocalNoAuth bool
		bearerTokenRef   string
		dlpModeFlag      string
		auditFileFlag    string
		auditStderrFlag  bool
	)

	fs.BoolVar(&showVersion, "version", false, "Print build version information and exit")
	fs.BoolVar(&showVersion, "v", false, "Shorthand for --version")
	fs.StringVar(&cfgPath, "config", "", "Path to YAML or JSON config file")
	fs.StringVar(&transportFlag, "transport", "", "Transport: stdio | streamable_http | legacy_sse | http_dual")
	fs.StringVar(&listenFlag, "listen", "", "HTTP listen address (default 127.0.0.1:18080)")
	fs.Var(&roots, "root", "Workspace root path or id=path (repeatable; replaces lower-priority roots)")
	fs.BoolVar(&readonlyFlag, "readonly", false, "Enable global read-only mode")
	fs.StringVar(&minProtoVerFlag, "min-protocol-version", "", "Minimum MCP protocol version (default 2025-11-25)")
	fs.BoolVar(&statelessHTTPFlag, "stateless-http", false, "Force stateless HTTP mode for Streamable HTTP")
	fs.BoolVar(&jsonResponseFlag, "json-response", false, "Return application/json instead of SSE streams for Streamable HTTP POST responses")
	fs.StringVar(&oauthModeFlag, "oauth-mode", "", "OAuth 2.0/2.1 mode: builtin | external | off")
	fs.StringVar(&publicURLFlag, "public-url", "", "Public HTTPS base URL behind reverse proxy or Cloudflare Tunnel (e.g. https://mcp.example.com)")
	fs.BoolVar(&hashlineFlag, "hashline", false, "Enable Hashline anchor editing mode")
	fs.BoolVar(&allowLocalNoAuth, "allow-local-no-auth", false, "Allow unauthenticated local debug strictly on 127.0.0.1")
	fs.StringVar(&bearerTokenRef, "bearer-token-ref", "", "Bearer credential reference using env://VAR or OS store key")
	fs.StringVar(&dlpModeFlag, "dlp-mode", "", "DLP mode: strict | reversible")
	fs.StringVar(&auditFileFlag, "audit-file", "", "Optional JSONL audit log file path")
	fs.BoolVar(&auditStderrFlag, "audit-stderr", true, "Emit JSONL audit logs to stderr")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if showVersion {
		fmt.Println(buildinfo.Format("remote-coding-mcp"))
		return nil
	}

	// 记录显式设置的标志，以区分未设置与显式 false
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	// 未显式指定 --config / RCM_CONFIG 时，若可执行文件同目录存在 config.yaml 则自动加载
	resolvedCfgPath, shouldLoad, _ := config.ResolveDefaultConfigPath(cfgPath, os.LookupEnv, config.DefaultAdjacentConfigPath())
	loadCfgPath := ""
	if shouldLoad {
		loadCfgPath = resolvedCfgPath
	}

	cli := config.CLIOverrides{
		ConfigPath: loadCfgPath,
		Roots:      roots,
	}
	if visited["transport"] {
		cli.Transport = &transportFlag
	}
	if visited["listen"] {
		cli.Listen = &listenFlag
	}
	if visited["readonly"] {
		cli.ReadOnly = &readonlyFlag
	}
	if visited["min-protocol-version"] {
		cli.MinProtocolVersion = &minProtoVerFlag
	}
	if visited["stateless-http"] {
		cli.StatelessHTTP = &statelessHTTPFlag
	}
	if visited["json-response"] {
		cli.JSONResponse = &jsonResponseFlag
	}
	if visited["oauth-mode"] {
		cli.OAuthMode = &oauthModeFlag
	}
	if visited["public-url"] {
		cli.PublicURL = &publicURLFlag
	}
	if visited["hashline"] {
		cli.Hashline = &hashlineFlag
	}
	if visited["allow-local-no-auth"] {
		cli.AllowLocalNoAuth = &allowLocalNoAuth
	}
	if visited["bearer-token-ref"] {
		cli.BearerTokenRef = &bearerTokenRef
	}
	if visited["dlp-mode"] {
		cli.DLPMode = &dlpModeFlag
	}
	if visited["audit-file"] {
		cli.AuditFile = &auditFileFlag
	}
	if visited["audit-stderr"] {
		cli.AuditStderr = &auditStderrFlag
	}

	resolver := secretstore.NewResolver(nil)
	cfg, _, err := config.Load(config.LoadOptions{
		CLI:      cli,
		Resolver: resolver,
	})
	if err != nil {
		return err
	}
	i18n.SetLanguage(cfg.UI.Language)

	// 仅在 HTTP 服务模式下按配置文件路径加单实例锁；stdio 模式允许多个本地 MCP 客户端并发拉起。
	if cfg.Server.Transport != config.TransportStdio {
		guard, lockErr := singleinstance.Acquire(singleinstance.Options{
			ConfigPath:       resolvedCfgPath,
			EnableActivation: false,
		})
		if lockErr != nil {
			if errors.Is(lockErr, singleinstance.ErrAlreadyRunning) {
				return fmt.Errorf("another remote-coding-mcp instance is already running for config %q (use --config with a different file and --listen port to run multiple instances)", resolvedCfgPath)
			}
			fmt.Fprintf(os.Stderr, "single-instance lock warning: %v\n", lockErr)
		} else {
			defer func() {
				_ = guard.Close()
			}()
		}
	}

	logsDir := config.LogsDirForConfig(resolvedCfgPath)
	if strings.TrimSpace(cfg.Audit.File) == "" {
		cfg.Audit.File = filepath.Join(logsDir, "audit.jsonl")
	}
	rt, err := runtime.New(cfg, runtime.Options{
		Resolver:  resolver,
		AuthsDir:  config.AuthsDirForConfig(resolvedCfgPath),
		SkillsDir: config.SkillsDirForConfig(resolvedCfgPath),
	})
	if err != nil {
		return err
	}
	defer func() {
		_ = rt.Shutdown()
	}()

	mcpSrv := transport.NewMCPServer(rt, cfg.Server.Transport)
	defer mcpSrv.Close()

	// 挂载外部 MCP 网关并连接所有 enabled=true 的上游（可选上游失败只影响该上游自身）
	gw := gateway.NewManager(rt, nil)
	rt.SetGateway(gw)
	mcpSrv.SetExternalProvider(gw)
	gw.StartEnabled(rt.BaseContext())

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.Server.Transport == config.TransportStdio {
		// stdio: 标准输出仅写 MCP 协议消息，日志走 stderr 或文件
		callCtx := transport.WithCallMeta(sigCtx, "stdio", config.TransportStdio, "stdio")
		return mcpSrv.Server().Run(callCtx, &mcp.StdioTransport{})
	}

	httpTr, err := transport.StartHTTPServer(rt, mcpSrv)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "remote-coding-mcp %s listening on %s (%s, mcpVer>=%s, oauth=%v)\n",
		buildinfo.Short(), httpTr.Addr(), cfg.Server.Transport, cfg.Server.MinProtocolVersion, cfg.Server.Auth.OAuth.Enabled)
	if cfg.Server.Auth.OAuth.Enabled {
		scheme := "http"
		if strings.TrimSpace(cfg.Server.HTTPSecurity.TLSCertFile) != "" {
			scheme = "https"
		}
		fmt.Fprintf(os.Stderr, "OAuth 2.1 Protected Resource Metadata: %s://%s/.well-known/oauth-protected-resource/mcp\n", scheme, httpTr.Addr())
		if bearer, _ := rt.CurrentBearerToken(); bearer == "" {
			showLocalConsent(os.Stderr, rt.OAuthConsentCode(), openConsole)
		}
	}

	<-sigCtx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	httpCloseErrCh := make(chan error, 1)
	go func() {
		httpCloseErrCh <- httpTr.Close(shutdownCtx)
	}()
	// 立即触发 rt.Shutdown() 取消 BaseContext，使活跃 SSE/HTTP 长连接快速退出而非阻塞至 10s 超时
	if err := rt.Shutdown(); err != nil {
		fmt.Fprintf(os.Stderr, "runtime shutdown warning: %v\n", err)
	}
	if err := <-httpCloseErrCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "http server shutdown warning: %v\n", err)
	}
	return nil
}
