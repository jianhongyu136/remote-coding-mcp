package sandbox

import (
	"path"
	"strings"
)

// BuiltinBlacklistPatterns 列出 docs/02 定义的强制内置敏感路径黑名单，不可绕过。
var BuiltinBlacklistPatterns = []string{
	// 环境变量
	".env",
	".env.*",
	// 密钥与证书
	"*.pem",
	"*.key",
	"*.p12",
	"*.pfx",
	"*.jks",
	"*.keystore",
	// 身份与云配置
	"id_rsa",
	"id_rsa.*",
	"id_ed25519",
	"id_ed25519.*",
	"id_ecdsa",
	".ssh/**",
	".aws/**",
	".kube/**",
	".gnupg/**",
	// 通用凭据与运行时鉴权产物
	"credentials.json",
	"secret",
	"secrets",
	"secrets/**",
	"*secret*.env",
	"*secret*.json",
	"*secret*.yaml",
	"*secret*.yml",
	"*secret*.toml",
	"*secret*.ini",
	"*secret*.conf",
	"*secret*.cfg",
	"*secret*.txt",
	"*secret*.key",
	"*secret*.pem",
	"*secret*.xml",
	"*secret*.properties",
	"oauth-signing-key.json",
	"oauth-sessions.json",
	"oauth-clients.json",
	"exec-grants.json",
	".npmrc",
	".pypirc",
	".netrc",
	"_netrc",
	".docker/config.json",
	// Git（保留 .git/HEAD 供读取分支状态，屏蔽凭据、日志、钩子与内部对象）
	".git/config",
	".git/fetch_head",
	".git/objects/**",
	".git/logs/**",
	".git/hooks/**",
	".git/refs/**",
	".git/info/**",
	".git/index",
	".git/packed-refs",
	".git-credentials",
}

// TempFilePrefix 用于同目录受控提交临时文件；工具目录与遍历一律隐藏此类文件。
const TempFilePrefix = ".rcm-tmp-"

type compiledRule struct {
	raw        string
	segments   []string
	hasSlash   bool
	dirSubtree bool // 以 /** 结尾，同时覆盖目录本身与整棵子树
}

// Blacklist 实现忽略大小写、逐段/任意子树匹配的敏感路径黑名单。
type Blacklist struct {
	rules []compiledRule
}

// NewBlacklist 合并内置强制规则、全局追加规则与工作区追加规则。
func NewBlacklist(globalExtra, workspaceExtra []string) *Blacklist {
	all := make([]string, 0, len(BuiltinBlacklistPatterns)+len(globalExtra)+len(workspaceExtra))
	all = append(all, BuiltinBlacklistPatterns...)
	all = append(all, globalExtra...)
	all = append(all, workspaceExtra...)

	rules := make([]compiledRule, 0, len(all))
	for _, raw := range all {
		r, ok := compilePattern(raw)
		if ok {
			rules = append(rules, r)
		}
	}
	return &Blacklist{rules: rules}
}

func compilePattern(raw string) (compiledRule, bool) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return compiledRule{}, false
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	p = strings.ToLower(p)
	if p == "" {
		return compiledRule{}, false
	}

	r := compiledRule{raw: raw}
	if strings.HasSuffix(p, "/**") {
		r.dirSubtree = true
		p = strings.TrimSuffix(p, "/**")
		p = strings.TrimSuffix(p, "/")
	} else if strings.HasSuffix(p, "/") {
		r.dirSubtree = true
		p = strings.TrimSuffix(p, "/")
	}
	if p == "" {
		return compiledRule{}, false
	}

	segs := splitNonEmpty(p)
	if len(segs) == 0 {
		return compiledRule{}, false
	}
	r.segments = segs
	r.hasSlash = len(segs) > 1 || strings.Contains(raw, "/") || strings.Contains(raw, "\\")
	return r, true
}

// Match检查规范相对路径（使用 `/` 分隔，"." 表示根）及其所有祖先段是否命中黑名单。
// 返回是否命中及命中的规则字符串。
func (b *Blacklist) Match(relSlash string) (bool, string) {
	if b == nil {
		return false, ""
	}
	clean := strings.TrimPrefix(strings.ReplaceAll(relSlash, "\\", "/"), "./")
	clean = strings.Trim(clean, "/")
	if clean == "" || clean == "." {
		return false, ""
	}
	segs := splitNonEmpty(strings.ToLower(clean))
	if len(segs) == 0 {
		return false, ""
	}

	// 检查隐藏提交临时文件
	for _, s := range segs {
		if strings.HasPrefix(s, TempFilePrefix) {
			return true, TempFilePrefix + "*"
		}
	}

	// 逐祖先前缀检查（保证目录规则和无斜杠目录名覆盖整棵子树）
	for prefixLen := 1; prefixLen <= len(segs); prefixLen++ {
		sub := segs[:prefixLen]
		last := sub[prefixLen-1]
		for _, r := range b.rules {
			if !r.hasSlash {
				// 无斜杠规则匹配任意层级的文件名和目录名
				if matchSegment(r.segments[0], last) {
					return true, r.raw
				}
				continue
			}
			// 带斜杠规则（含 .ssh/** 这类目录规则）可以从任意目录段开始匹配
			if matchSegmentsSuffix(r.segments, sub) {
				return true, r.raw
			}
		}
	}
	return false, ""
}

// MatchLeaf 仅检查路径的末端段及其完整后缀是否命中黑名单（适用于已确认父目录未命中的递归遍历）。
func (b *Blacklist) MatchLeaf(relSlash string) (bool, string) {
	if b == nil {
		return false, ""
	}
	clean := strings.TrimPrefix(strings.ReplaceAll(relSlash, "\\", "/"), "./")
	clean = strings.Trim(clean, "/")
	if clean == "" || clean == "." {
		return false, ""
	}
	segs := splitNonEmpty(strings.ToLower(clean))
	if len(segs) == 0 {
		return false, ""
	}
	last := segs[len(segs)-1]
	if strings.HasPrefix(last, TempFilePrefix) {
		return true, TempFilePrefix + "*"
	}
	for _, r := range b.rules {
		if !r.hasSlash {
			if matchSegment(r.segments[0], last) {
				return true, r.raw
			}
			continue
		}
		if matchSegmentsSuffix(r.segments, segs) {
			return true, r.raw
		}
	}
	return false, ""
}

// matchSegmentsSuffix 尝试从任意起始目录段匹配到 sub 末尾（支持 ** 跨零个或多个目录段）。
func matchSegmentsSuffix(pattern, pathSegs []string) bool {
	for start := 0; start < len(pathSegs); start++ {
		if matchSegSlice(pattern, pathSegs[start:]) {
			return true
		}
	}
	return false
}

func matchSegSlice(pattern, segs []string) bool {
	if len(pattern) == 0 {
		return len(segs) == 0
	}
	if pattern[0] == "**" {
		// 跳过连续 **
		for len(pattern) > 1 && pattern[1] == "**" {
			pattern = pattern[1:]
		}
		if len(pattern) == 1 {
			return true
		}
		// 匹配 0 个或多个目录段
		for i := 0; i <= len(segs); i++ {
			if matchSegSlice(pattern[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	if !matchSegment(pattern[0], segs[0]) {
		return false
	}
	return matchSegSlice(pattern[1:], segs[1:])
}

func matchSegment(pat, seg string) bool {
	matched, err := path.Match(pat, seg)
	if err != nil {
		return pat == seg
	}
	return matched
}

func splitNonEmpty(s string) []string {
	parts := strings.Split(s, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}
