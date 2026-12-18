package dlp

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

// Span 表示原文中的一个连续受保护字节区间 [Start, End)（半开区间）。
type Span struct {
	Start      int    // 原文起始字节偏移（含）
	End        int    // 原文结束字节偏移（不含）
	Rule       string // 命中的主规则名
	Multiline  bool   // 是否属于跨行块（如 PEM 私钥块）
	RedactedSt int    // 对应脱敏视图中的起始字节偏移
	RedactedEd int    // 对应脱敏视图中的结束字节偏移
}

// Summary 记录脱敏命中摘要（仅规则名和计数，绝不含任何原文片段）。
type Summary struct {
	Triggered  bool
	Rules      []string
	MatchCount int
}

// Merge 将另一份脱敏摘要并入当前摘要（规则名去重并按字典序稳定排序）。
func (s *Summary) Merge(other Summary) {
	if !other.Triggered {
		return
	}
	s.Triggered = true
	s.MatchCount += other.MatchCount
	if len(other.Rules) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(s.Rules)+len(other.Rules))
	for _, r := range s.Rules {
		seen[r] = struct{}{}
	}
	added := false
	for _, r := range other.Rules {
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			s.Rules = append(s.Rules, r)
			added = true
		}
	}
	if added {
		sort.Strings(s.Rules)
	}
}

// ScanResult 是一次完整扫描的结果，同时供读取分页、搜索、编辑与预览复用。
type ScanResult struct {
	Raw          []byte // 本次请求内的原始字节引用
	Redacted     string // 统一使用 [REDACTED:<RULE_NAME>] 的脱敏视图
	Spans        []Span // 按 Start 升序且互不重叠的受保护区间
	Summary      Summary
	RedactedLine map[int]bool // 1-based 含脱敏内容的行号集合
}

type compiledValueRule struct {
	// 规则定义：可选含快速关键字预筛（全小写的至少一个候选子串），在大文件上避免对不含任何可能前缀的 2 MiB 文件执行昂贵全量正则回溯
	name  string
	re    *regexp.Regexp
	order int
	hints [][]byte // 若非空，raw（或其 ASCII 小写视图）至少需命中一个子串才执行正则
}

type compiledFieldRule struct {
	name  string
	re    *regexp.Regexp
	order int
}

// Engine 是并发只读的预编译内容脱敏引擎。
type Engine struct {
	mode       string
	valueRules []compiledValueRule
	fieldRules []compiledFieldRule
	pemStartRe *regexp.Regexp
	pemEndRe   *regexp.Regexp
	tagKey     []byte // 进程随机密钥，用于 reversible 模式的无状态标签签名
}

// builtinValueRuleDef 定义内置值规则（数据驱动，顺序即同覆盖宽度时的优先级）。
type builtinValueRuleDef struct {
	name  string
	regex string
	hints []string // 小写快速预筛子串（命中任意一个即运行正则，不影响语义正确性）
}

var builtinValueRules = []builtinValueRuleDef{
	// 数据库连接串（含 SRV 及可能带凭据的查询参数）
	{
		name:  "db_connection_uri",
		regex: `(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|mssql|sqlserver)://[^\s"'` + "`" + `<>)\]]+`,
		hints: []string{"://"},
	},
	// 云与模型凭据（按非贪婪前置边界 + 推进偏移支持单分隔符相邻凭据；特异前缀 anthropic_key 排在 openai_key 之前避免同宽遮蔽）
	{
		name:  "anthropic_key",
		regex: `(?:^|[^A-Za-z0-9-])(sk-ant-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])`,
		hints: []string{"sk-ant-"},
	},
	{
		name:  "openai_key",
		regex: `(?:^|[^A-Za-z0-9-])(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])`,
		hints: []string{"sk-"},
	},
	{
		name:  "aws_access_key",
		regex: `(?:^|[^A-Za-z0-9])((?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16})(?:$|[^A-Za-z0-9])`,
		hints: []string{"akia", "asia", "aida", "aroa"},
	},
	{
		name:  "github_token",
		regex: `(?:^|[^A-Za-z0-9])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})(?:$|[^A-Za-z0-9_])`,
		hints: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
	},
	{
		name:  "google_api_key",
		regex: `(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?:$|[^A-Za-z0-9_-])`,
		hints: []string{"aiza"},
	},
	{
		name:  "slack_token",
		regex: `(?:^|[^A-Za-z0-9])(xox[baprs]-[0-9A-Za-z-]{10,})(?:$|[^A-Za-z0-9-])`,
		hints: []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"},
	},
	{
		name:  "stripe_key",
		regex: `(?:^|[^A-Za-z0-9])((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})(?:$|[^A-Za-z0-9])`,
		hints: []string{"sk_live_", "sk_test_", "rk_live_", "rk_test_"},
	},
	{
		name:  "jwt_token",
		regex: `(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})(?:$|[^A-Za-z0-9_-])`,
		hints: []string{"eyj"},
	},
	// Authorization Bearer / Basic 认证头（捕获组 1 仅遮盖凭据值，保留 "Bearer " 上下文）
	{
		name:  "auth_header",
		regex: `(?i)\b(?:Authorization\s*[:=]\s*["']?)?(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})`,
		hints: []string{"bearer", "basic"},
	},
	// 常见赋值与键值对（双引号/单引号/反引号含空格值，以及无引号连续值）
	// 捕获组 1..4 仅遮盖完整值（保留安全键名和分隔符）；支持引号内转义序列（如 JSON \"）
	{
		// 常见赋值与键值对：匹配前缀不再带无界 [A-Za-z0-9_.-]* 以消除 2 MiB 文件上的 O(N) 重试开销
		name:  "secret_assignment",
		regex: `(?i)(?:["']?[A-Za-z0-9_.-]{0,32}(?:password|passwd|pwd|api[_-]?key|apikey|secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|master[_-]?key|encryption[_-]?key|db[_-]?pass|token)["']?\s*(?:[:=]|:=)\s*)(?:"((?:[^"\\\r\n]|\\.){4,})"|'((?:[^'\\\r\n]|\\.){4,})'|` + "`" + `([^` + "`" + `\r\n]{4,})` + "`" + `|([^\s,;'"` + "`" + `}\])\r\n]{6,}))`,
		hints: []string{"password", "passwd", "pwd", "api_key", "api-key", "apikey", "secret", "token", "private_key", "private-key", "privatekey", "signing_key", "signing-key", "signingkey", "master_key", "master-key", "masterkey", "encryption_key", "encryption-key", "encryptionkey", "db_pass", "db-pass", "dbpass"},
	},
}

var builtinFieldRuleDefs = []builtinValueRuleDef{
	{
		name:  "secret_field",
		regex: `(?i)(?:password|passwd|pwd|api[_-]?key|apikey|secret|token|private[_-]?key|authorization|cookie|credential|connection[_-]?string|dsn)`,
	},
}

var (
	pemBeginPattern  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pemEndPattern    = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// forgedMarkerRe 检测新增文本中伪造脱敏标记（[REDACTED:...]）
	forgedMarkerRe   = regexp.MustCompile(`\[REDACTED:[A-Za-z0-9_.-]+(?::[A-Za-z0-9_-]+)?\]`)
	exactMarkerRe    = regexp.MustCompile(`^\[REDACTED:[A-Za-z0-9_.-]+(?::[A-Za-z0-9_-]+)?\]$`)
)

// New 编译全部内置及自定义脱敏规则，失败时指出出错规则名。
func New(cfg config.DLPConfig) (*Engine, error) {
	mode := cfg.Mode
	if mode == "" {
		mode = config.DLPModeStrict
	}
	if mode != config.DLPModeStrict && mode != config.DLPModeReversible {
		return nil, fmt.Errorf("dlp: invalid mode %q", mode)
	}

	tagKey := make([]byte, 32)
	if _, err := rand.Read(tagKey); err != nil {
		return nil, fmt.Errorf("dlp: generate tag key: %w", err)
	}

	e := &Engine{
		mode:       mode,
		pemStartRe: pemBeginPattern,
		pemEndRe:   pemEndPattern,
		tagKey:     tagKey,
	}

	order := 0
	for _, def := range builtinValueRules {
		re, err := regexp.Compile(def.regex)
		if err != nil {
			return nil, fmt.Errorf("dlp builtin rule %q: %w", def.name, err)
		}
		var hints [][]byte
		for _, h := range def.hints {
			hints = append(hints, []byte(h))
		}
		e.valueRules = append(e.valueRules, compiledValueRule{
			name:  def.name,
			re:    re,
			order: order,
			hints: hints,
		})
		order++
	}
	for _, r := range cfg.CustomValueRules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("dlp custom value rule %q: %w", r.Name, err)
		}
		e.valueRules = append(e.valueRules, compiledValueRule{
			name:  r.Name,
			re:    re,
			order: order,
		})
		order++
	}

	forder := 0
	for _, def := range builtinFieldRuleDefs {
		re, err := regexp.Compile(def.regex)
		if err != nil {
			return nil, fmt.Errorf("dlp builtin field rule %q: %w", def.name, err)
		}
		e.fieldRules = append(e.fieldRules, compiledFieldRule{
			name:  def.name,
			re:    re,
			order: forder,
		})
		forder++
	}
	for _, r := range cfg.CustomFieldRules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("dlp custom field rule %q: %w", r.Name, err)
		}
		e.fieldRules = append(e.fieldRules, compiledFieldRule{
			name:  r.Name,
			re:    re,
			order: forder,
		})
		forder++
	}

	return e, nil
}

// BuiltinValueRuleNames 返回所有内置内容脱敏值规则名列表（供 GUI 展示与审计筛选提示）。
func BuiltinValueRuleNames() []string {
	out := make([]string, 0, len(builtinValueRules)+1)
	out = append(out, "pem_block")
	for _, def := range builtinValueRules {
		out = append(out, def.name)
	}
	return out
}

// BuiltinFieldRuleNames 返回所有内置敏感字段名规则列表（供 GUI 展示）。
func BuiltinFieldRuleNames() []string {
	out := make([]string, 0, len(builtinFieldRuleDefs))
	for _, def := range builtinFieldRuleDefs {
		out = append(out, def.name)
	}
	return out
}

// Mode 返回引擎当前脱敏模式（strict 或 reversible）。
func (e *Engine) Mode() string {
	return e.mode
}

// IsBinaryOrInvalidUTF8 判定字节切片是否为无效 UTF-8 或含二进制特征（NUL / 密集不可打印控制符）。
func IsBinaryOrInvalidUTF8(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	if !utf8.Valid(data) {
		return true
	}
	// 检查是否包含大量非空白控制字节
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	ctrl := 0
	for _, b := range sample {
		if b < 0x09 || (b > 0x0D && b < 0x20 && b != 0x1B) {
			ctrl++
		}
	}
	return len(sample) > 0 && ctrl*10 > len(sample)
}

// HasSensitiveFragment 检查文件名或路径片段是否命中任何脱敏规则。
func (e *Engine) HasSensitiveFragment(pathOrName string) bool {
	if pathOrName == "" {
		return false
	}
	res := e.ScanBytes([]byte(pathOrName))
	return res.Summary.Triggered
}

// ContainsForgedMarker 判断文本中是否包含形如 [REDACTED:...] 的标记。
func ContainsForgedMarker(text string) bool {
	return forgedMarkerRe.MatchString(text)
}

// FindMarkers 查找文本中所有 [REDACTED:...] 标记及其位置。
func FindMarkers(text string) [][]int {
	return forgedMarkerRe.FindAllStringIndex(text, -1)
}

type rawCandidate struct {
	start     int
	end       int
	rule      string
	order     int
	multiline bool
}

// ScanBytes 对完整文本字节执行一次全量扫描，返回脱敏视图、合并后的受保护区间与命中摘要。
// 无命中时直接复用文本，不产生冗余替换。
func (e *Engine) ScanBytes(raw []byte) *ScanResult {
	res := &ScanResult{
		Raw:          raw,
		RedactedLine: make(map[int]bool),
	}
	if len(raw) == 0 {
		res.Redacted = ""
		return res
	}

	var candidates []rawCandidate

	// 预构造一次 ASCII 小写视图用于 O(N) 快速子串预筛（跳过绝无可能命中的内置规则，不改变任何匹配语义）
	lowerRaw := asciiToLowerCopy(raw)

	// 1. 优先识别跨行 PEM/OpenSSH 私钥块（缺失结束标记时保护到文件末尾）
	if bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		candidates = append(candidates, e.findPEMBlocks(raw)...)
	}

	// 2. 在原文上执行全部值规则（生成的标记绝不送回扫描器）
	// 对于带尾部边界消耗的规则，按捕获组终点推进游标以避免单分隔符相邻凭据被吞掉。
	for _, vr := range e.valueRules {
		if lowerRaw != nil && len(vr.hints) > 0 && !containsAnyBytes(lowerRaw, vr.hints) {
			continue
		}
		offset := 0
		for offset <= len(raw) {
			// 快速预定位下一次可能命中的前缀，避免无命中时对剩余数 MB 反复做正则匹配
			if lowerRaw != nil && len(vr.hints) > 0 && offset > 0 && !containsAnyBytes(lowerRaw[offset:], vr.hints) {
				break
			}
			m := vr.re.FindSubmatchIndex(raw[offset:])
			if m == nil {
				break
			}
			// 还原到 raw 的绝对偏移
			for i := range m {
				if m[i] >= 0 {
					m[i] += offset
				}
			}
			if len(m) < 2 || m[0] < 0 || m[1] <= m[0] {
				break
			}
			st, ed := selectTargetSpan(vr.name, m, raw)
			if ed > st {
				// 仅跳过本身就是单个精确 [REDACTED:...] 占位符的字面值，防止形如 "[REDACTED:x] real [REDACTED:y]" 绕过
				val := string(raw[st:ed])
				if !isPlaceholderLiteral(val) {
					candidates = append(candidates, rawCandidate{
						start: st,
						end:   ed,
						rule:  vr.name,
						order: vr.order,
					})
				}
			}
			// 若尾部边界多消费了分隔符，退回到目标捕获终点继续扫描，确保单字符分隔的相邻凭据都能命中
			nextOff := m[1]
			if ed > m[0] && ed < m[1] {
				nextOff = ed
			}
			if nextOff <= offset {
				nextOff = offset + 1
			}
			offset = nextOff
		}
	}

	if len(candidates) == 0 {
		res.Redacted = string(raw)
		return res
	}

	// 3. 合并重叠区间：覆盖范围更大者胜出，宽度相同时按声明顺序（PEM 块 order=-1 最优先）
	merged := mergeCandidates(candidates)

	// 4. 统一渲染脱敏视图并记录原区间 -> 脱敏区间映射及受影响行号
	var out strings.Builder
	out.Grow(len(raw))
	cursor := 0
	ruleSeen := make(map[string]struct{})
	ruleList := make([]string, 0, len(merged))

	// 预计算行号递增游标（1-based）
	lineNo := 1
	lineCursor := 0
	advanceLineTo := func(pos int) int {
		for lineCursor < pos && lineCursor < len(raw) {
			if raw[lineCursor] == '\n' {
				lineNo++
			}
			lineCursor++
		}
		return lineNo
	}

	for i := range merged {
		sp := &merged[i]
		if sp.Start > cursor {
			out.Write(raw[cursor:sp.Start])
		}
		sp.RedactedSt = out.Len()
		startLine := advanceLineTo(sp.Start)
		endLine := advanceLineTo(sp.End)
		// 若 End 正好在 '\n' 之后，不包含下一空行
		if sp.End > sp.Start && raw[sp.End-1] == '\n' && endLine > startLine {
			endLine--
		}

		if sp.Multiline || bytes.IndexByte(raw[sp.Start:sp.End], '\n') >= 0 {
			// 多行区间（尤其是 PEM 块）：每个受影响行均显示 [REDACTED:<rule>]，保留行号和原始换行符
			renderMultilineMarker(&out, raw[sp.Start:sp.End], sp.Rule)
			sp.Multiline = true
		} else {
			out.WriteString(Marker(sp.Rule))
		}
		sp.RedactedEd = out.Len()
		for ln := startLine; ln <= endLine; ln++ {
			res.RedactedLine[ln] = true
		}
		cursor = sp.End

		if _, ok := ruleSeen[sp.Rule]; !ok {
			ruleSeen[sp.Rule] = struct{}{}
			ruleList = append(ruleList, sp.Rule)
		}
	}
	if cursor < len(raw) {
		out.Write(raw[cursor:])
	}

	res.Redacted = out.String()
	res.Spans = merged
	res.Summary = Summary{
		Triggered:  len(merged) > 0,
		Rules:      ruleList,
		MatchCount: len(merged),
	}
	return res
}

// Marker 返回标准的不可逆脱敏标记 [REDACTED:<RULE_NAME>]。
func Marker(rule string) string {
	return "[REDACTED:" + rule + "]"
}

// TaggedMarker 返回 reversible 模式的无状态标签标记 [REDACTED:<RULE_NAME>:<tag>]。
func (e *Engine) TaggedMarker(principal, fileETag string, sp Span) string {
	tag := e.ComputeTag(principal, fileETag, sp)
	return fmt.Sprintf("[REDACTED:%s:%s]", sp.Rule, tag)
}

// ComputeTag 使用进程密钥对 (授权主体, file_etag, 规则名, 原始起止偏移) 计算 12 位十六进制短标签。
// file_etag 已绑定文件内容，无需建立跨请求明文库，写回时对本次重读原文重算核对。
func (e *Engine) ComputeTag(principal, fileETag string, sp Span) string {
	mac := hmac.New(sha256.New, e.tagKey)
	writeLenPrefixed(mac, []byte("rcm-dlp-tag-v1"))
	writeLenPrefixed(mac, []byte(principal))
	writeLenPrefixed(mac, []byte(fileETag))
	writeLenPrefixed(mac, []byte(sp.Rule))
	var offsets [16]byte
	binary.BigEndian.PutUint64(offsets[0:8], uint64(sp.Start))
	binary.BigEndian.PutUint64(offsets[8:16], uint64(sp.End))
	mac.Write(offsets[:])
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:6]) // 12 hex chars (48 bits) bound to file_etag & span
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lb [8]byte
	binary.BigEndian.PutUint64(lb[:], uint64(len(b)))
	_, _ = h.Write(lb[:])
	_, _ = h.Write(b)
}

// RenderReadView 为 read_file 生成可见文本：
// strict 模式直接返回统一脱敏视图；
// reversible 模式仅对单行受保护区间渲染带无状态标签的 [REDACTED:<rule>:<tag>]，多行块保持无标签。
func (e *Engine) RenderReadView(scan *ScanResult, principal, fileETag string) string {
	if e.mode != config.DLPModeReversible || len(scan.Spans) == 0 {
		return scan.Redacted
	}
	var out strings.Builder
	out.Grow(len(scan.Redacted) + len(scan.Spans)*16)
	cursor := 0
	for _, sp := range scan.Spans {
		if sp.Start > cursor {
			out.Write(scan.Raw[cursor:sp.Start])
		}
		if sp.Multiline {
			renderMultilineMarker(&out, scan.Raw[sp.Start:sp.End], sp.Rule)
		} else {
			out.WriteString(e.TaggedMarker(principal, fileETag, sp))
		}
		cursor = sp.End
	}
	if cursor < len(scan.Raw) {
		out.Write(scan.Raw[cursor:])
	}
	return out.String()
}

// RedactStructuredValue 递归对结构化对象（JSON map/slice/string）执行字段名 + 文本值脱敏。
// 字段名命中时保护整个值，包括嵌套对象和数组；类型变化由网关复核契约。
func (e *Engine) RedactStructuredValue(v any) (redacted any, summary Summary, typeChanged bool) {
	seen := make(map[string]struct{})
	var rules []string
	count := 0
	addRule := func(r string, n int) {
		if n <= 0 {
			return
		}
		count += n
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			rules = append(rules, r)
		}
	}

	var walk func(val any) any
	walk = func(val any) any {
		switch x := val.(type) {
		case map[string]any:
			out := make(map[string]any, len(x))
			for k, sub := range x {
				if rule, hit := e.matchFieldName(k); hit && sub != nil {
					out[k] = Marker(rule)
					addRule(rule, 1)
					if _, ok := sub.(string); !ok {
						typeChanged = true
					}
					continue
				}
				out[k] = walk(sub)
			}
			return out
		case []any:
			out := make([]any, len(x))
			for i, item := range x {
				out[i] = walk(item)
			}
			return out
		case string:
			sr := e.ScanBytes([]byte(x))
			if sr.Summary.Triggered {
				for _, r := range sr.Summary.Rules {
					addRule(r, 1)
				}
				// 精确累加匹配数差值
				if sr.Summary.MatchCount > len(sr.Summary.Rules) {
					count += sr.Summary.MatchCount - len(sr.Summary.Rules)
				}
				return sr.Redacted
			}
			return x
		default:
			return val
		}
	}

	res := walk(v)
	return res, Summary{
		Triggered:  count > 0,
		Rules:      rules,
		MatchCount: count,
	}, typeChanged
}

func (e *Engine) matchFieldName(key string) (string, bool) {
	for _, fr := range e.fieldRules {
		if fr.re.MatchString(key) {
			return fr.name, true
		}
	}
	return "", false
}

func (e *Engine) findPEMBlocks(raw []byte) []rawCandidate {
	starts := e.pemStartRe.FindAllIndex(raw, -1)
	if len(starts) == 0 {
		return nil
	}
	ends := e.pemEndRe.FindAllIndex(raw, -1)

	var out []rawCandidate
	endIdx := 0
	lastEnd := 0
	for _, st := range starts {
		if st[0] < lastEnd {
			continue
		}
		blockStart := st[0]
		// 若起始标记前同行为纯水平空白，则包含缩进使整行输出干净的 [REDACTED:pem_block]
		lineStart := blockStart
		for lineStart > 0 && raw[lineStart-1] != '\n' {
			lineStart--
		}
		onlyLeadingWS := true
		for i := lineStart; i < blockStart; i++ {
			if raw[i] != ' ' && raw[i] != '\t' {
				onlyLeadingWS = false
				break
			}
		}
		if onlyLeadingWS {
			blockStart = lineStart
		}

		for endIdx < len(ends) && ends[endIdx][0] < st[1] {
			endIdx++
		}
		blockEnd := len(raw) // 缺少结束标记时保护到文件末尾
		if endIdx < len(ends) {
			blockEnd = ends[endIdx][1]
			endIdx++
			// 若结束标记后至行尾仅为水平空白（含可选 \r），则吸收至行尾换行符之前
			lineEnd := blockEnd
			for lineEnd < len(raw) && raw[lineEnd] != '\n' {
				lineEnd++
			}
			onlyTrailingWS := true
			for i := blockEnd; i < lineEnd; i++ {
				if raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' {
					onlyTrailingWS = false
					break
				}
			}
			if onlyTrailingWS {
				blockEnd = lineEnd
			}
		}
		out = append(out, rawCandidate{
			start:     blockStart,
			end:       blockEnd,
			rule:      "pem_block",
			order:     -1,
			multiline: true,
		})
		lastEnd = blockEnd
	}
	return out
}

func selectTargetSpan(ruleName string, m []int, raw []byte) (int, int) {
	// 对内置 secret_assignment：可能有 3 个互斥捕获组（双引号/单引号/无引号），选取实际命中的非空捕获组
	if ruleName == "secret_assignment" {
		for g := 1; g < len(m)/2; g++ {
			st, ed := m[g*2], m[g*2+1]
			if st >= 0 && ed > st {
				return st, ed
			}
		}
		return m[0], m[1]
	}
	// docs/02: 没有捕获组替换完整匹配；有捕获组只替换第 1 组，若第 1 组未参与匹配或为空，则保护整个非空匹配
	if len(m) >= 4 {
		st, ed := m[2], m[3]
		if st >= 0 && ed > st {
			return st, ed
		}
	}
	return m[0], m[1]
}

func isPlaceholderLiteral(val string) bool {
	return exactMarkerRe.MatchString(val)
}

func asciiToLowerCopy(raw []byte) []byte {
	out := make([]byte, len(raw))
	for i, b := range raw {
		if b >= 'A' && b <= 'Z' {
			out[i] = b + ('a' - 'A')
		} else {
			out[i] = b
		}
	}
	return out
}

func containsAnyBytes(haystack []byte, needles [][]byte) bool {
	for _, n := range needles {
		if bytes.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func mergeCandidates(cands []rawCandidate) []Span {
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].start != cands[j].start {
			return cands[i].start < cands[j].start
		}
		li := cands[i].end - cands[i].start
		lj := cands[j].end - cands[j].start
		if li != lj {
			return li > lj
		}
		return cands[i].order < cands[j].order
	})

	var merged []Span
	type winner struct {
		rule      string
		width     int
		order     int
		multiline bool
	}

	curStart := cands[0].start
	curEnd := cands[0].end
	win := winner{
		rule:      cands[0].rule,
		width:     cands[0].end - cands[0].start,
		order:     cands[0].order,
		multiline: cands[0].multiline,
	}

	for _, c := range cands[1:] {
		if c.start < curEnd {
			// 重叠取并集；优先覆盖范围较大者，相同时按声明顺序
			if c.end > curEnd {
				curEnd = c.end
			}
			cw := c.end - c.start
			if c.multiline && !win.multiline {
				win = winner{rule: c.rule, width: cw, order: c.order, multiline: true}
			} else if cw > win.width || (cw == win.width && c.order < win.order) {
				win = winner{rule: c.rule, width: cw, order: c.order, multiline: win.multiline || c.multiline}
			} else if c.multiline {
				win.multiline = true
			}
		} else {
			merged = append(merged, Span{
				Start:     curStart,
				End:       curEnd,
				Rule:      win.rule,
				Multiline: win.multiline,
			})
			curStart = c.start
			curEnd = c.end
			win = winner{
				rule:      c.rule,
				width:     c.end - c.start,
				order:     c.order,
				multiline: c.multiline,
			}
		}
	}
	merged = append(merged, Span{
		Start:     curStart,
		End:       curEnd,
		Rule:      win.rule,
		Multiline: win.multiline,
	})
	return merged
}

func renderMultilineMarker(out *strings.Builder, chunk []byte, rule string) {
	marker := Marker(rule)
	i := 0
	for i < len(chunk) {
		nl := bytes.IndexByte(chunk[i:], '\n')
		if nl < 0 {
			// 最后一行（无 \n）
			if i < len(chunk) && chunk[len(chunk)-1] == '\r' {
				out.WriteString(marker)
				out.WriteByte('\r')
			} else {
				out.WriteString(marker)
			}
			break
		}
		lineEnd := i + nl
		hasCR := lineEnd > i && chunk[lineEnd-1] == '\r'
		out.WriteString(marker)
		if hasCR {
			out.WriteByte('\r')
		}
		out.WriteByte('\n')
		i = lineEnd + 1
	}
}
