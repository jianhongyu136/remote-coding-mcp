package buildinfo

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// 以下变量在构建时通过 -ldflags "-X github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo.<Var>=..." 注入。
var (
	Version   = "dev"
	Commit    = ""
	BuildTime = ""
)

// Info 表示当前二进制的构建版本元数据。
type Info struct {
	Version   string
	Commit    string
	BuildTime string
	GoVersion string
	Platform  string
}

// Current 返回解析后的构建元数据：优先使用 -ldflags 注入值，缺失时回退 Go 内置 VCS / 模块版本信息。
func Current() Info {
	bi, _ := debug.ReadBuildInfo()
	return resolve(Version, Commit, BuildTime, bi)
}

func resolve(ver, commit, buildTime string, bi *debug.BuildInfo) Info {
	v := strings.TrimSpace(ver)
	c := strings.TrimSpace(commit)
	t := strings.TrimSpace(buildTime)

	if bi != nil {
		if (v == "" || v == "dev") && bi.Main.Version != "" && bi.Main.Version != "(devel)" && !strings.HasPrefix(bi.Main.Version, "v0.0.0-") {
			v = bi.Main.Version
		}
		var vcsRev, vcsTime string
		var vcsDirty bool
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				vcsRev = strings.TrimSpace(s.Value)
			case "vcs.time":
				vcsTime = strings.TrimSpace(s.Value)
			case "vcs.modified":
				vcsDirty = s.Value == "true"
			}
		}
		if c == "" && vcsRev != "" {
			if len(vcsRev) > 7 {
				vcsRev = vcsRev[:7]
			}
			if vcsDirty {
				vcsRev += "-dirty"
			}
			c = vcsRev
		}
		if t == "" && vcsTime != "" {
			t = vcsTime
		}
	}

	if v == "" {
		v = "dev"
	}
	if len(c) > 12 && !strings.HasSuffix(c, "-dirty") {
		c = c[:7]
	}

	return Info{
		Version:   v,
		Commit:    c,
		BuildTime: t,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// Short 返回适合在 UI 侧边栏与日志中展示的紧凑版本号（如 "v0.1.0" 或 "dev (43cc651)"）。
func Short() string {
	return Current().Short()
}

// Short 返回紧凑版本标签。
func (i Info) Short() string {
	if i.Version == "dev" && i.Commit != "" {
		return "dev (" + i.Commit + ")"
	}
	return i.Version
}

// ProtocolVersion 返回用于 MCP Implementation.Version 的规范版本字符串（去除前导 "v"）。
func ProtocolVersion() string {
	return Current().ProtocolVersion()
}

// ProtocolVersion 返回去除前导 "v" 的版本号。
func (i Info) ProtocolVersion() string {
	v := strings.TrimPrefix(strings.TrimSpace(i.Version), "v")
	if v == "" {
		return "dev"
	}
	return v
}

// Format 返回完整的单行版本信息（供 CLI --version、GUI 复制版本信息与故障排查使用）。
func Format(appName string) string {
	return Current().Format(appName)
}

// Format 格式化完整单行版本描述。
func (i Info) Format(appName string) string {
	details := make([]string, 0, 4)
	if i.Commit != "" {
		details = append(details, "commit "+i.Commit)
	}
	if i.BuildTime != "" {
		details = append(details, "built "+i.BuildTime)
	}
	if i.GoVersion != "" {
		details = append(details, i.GoVersion)
	}
	if i.Platform != "" {
		details = append(details, i.Platform)
	}
	name := strings.TrimSpace(appName)
	head := i.Version
	if name != "" {
		head = name + " " + i.Version
	}
	if len(details) == 0 {
		return head
	}
	return fmt.Sprintf("%s (%s)", head, strings.Join(details, ", "))
}
