package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gateway"
	"github.com/jianhongyu136/remote-coding-mcp/internal/gui"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
	"github.com/jianhongyu136/remote-coding-mcp/internal/secretstore"
	"github.com/jianhongyu136/remote-coding-mcp/internal/singleinstance"
	"github.com/jianhongyu136/remote-coding-mcp/internal/transport"
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		cfgPath     string
		showVersion bool
	)
	flag.StringVar(&cfgPath, "config", "", "Optional path to YAML or JSON config file")
	flag.BoolVar(&showVersion, "version", false, "Print build version information and exit")
	flag.BoolVar(&showVersion, "v", false, "Shorthand for --version")
	flag.Parse()

	if showVersion {
		fmt.Println(buildinfo.Format("remote-coding-mcp-gui"))
		return 0
	}

	// 默认读写可执行文件同目录的 config.yaml（优先使用 --config 与 RCM_CONFIG）
	targetCfgPath, shouldLoad, _ := config.ResolveDefaultConfigPath(cfgPath, os.LookupEnv, config.DefaultAdjacentConfigPath())

	// 按配置文件路径粒度加单实例锁；若同配置已有 GUI 运行则直接唤起其窗口并静默退出。
	guard, lockErr := singleinstance.Acquire(singleinstance.Options{
		ConfigPath:       targetCfgPath,
		EnableActivation: true,
	})
	if lockErr != nil {
		if errors.Is(lockErr, singleinstance.ErrAlreadyRunning) {
			if singleinstance.SignalActivate(targetCfgPath) {
				return 0
			}
			i18n.SetLanguage(i18n.LangAuto)
			gui.NotifyAlreadyRunning(targetCfgPath)
			return 1
		}
		fmt.Fprintf(os.Stderr, "remote-coding-mcp-gui: single-instance lock warning: %v\n", lockErr)
	} else {
		defer func() {
			_ = guard.Close()
		}()
	}

	vivaStore := gui.NewVivaSecretStore()
	resolver := secretstore.NewResolver(vivaStore)

	loadCfgPath := ""
	if shouldLoad {
		loadCfgPath = targetCfgPath
	}

	cfg, meta, err := config.Load(config.LoadOptions{
		CLI:             config.CLIOverrides{ConfigPath: loadCfgPath},
		Resolver:        resolver,
		AllowEmptyRoots: true, // GUI 首次启动允许尚未配置根目录并打开工作区页
		SkipAuthResolve: true, // 凭据检查与缺失引导在界面上明确区分缺失/锁定/不可用
		IsGUI:           true,
	})
	if err != nil {
		i18n.SetLanguage(i18n.LangAuto)
		gui.NotifyStartupError(err)
		return 1
	}
	if meta.ConfigPath == "" {
		meta.ConfigPath = targetCfgPath
	}

	var registerActivate func(func())
	if guard != nil {
		registerActivate = guard.SetActivateHandler
	}

	ctrl := gui.NewController(gui.ControllerOptions{
		ConfigPath:              meta.ConfigPath,
		InitialCfg:              cfg,
		Overrides:               meta.Overrides,
		SecretStore:             vivaStore,
		StartHTTP:               true,
		RegisterActivateHandler: registerActivate,
		GatewayHook: func(rt *runtime.Runtime, _ *transport.MCPServer) gui.GatewayManagerHook {
			gw := gateway.NewManager(rt, nil)
			gw.StartEnabled(rt.BaseContext())
			return gw
		},
	})

	if err := gui.RunDesktop(ctrl); err != nil {
		gui.NotifyStartupError(err)
		return 1
	}
	return 0
}
