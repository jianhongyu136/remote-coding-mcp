package editing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
)

// 稳定错误码（对齐 docs/03）。
const (
	CodeETagRequired     = "ERR_ETAG_REQUIRED"
	CodeETagMismatch     = "ERR_ETAG_MISMATCH"
	CodeNotFound         = "ERR_NOT_FOUND"
	CodeAmbiguousMatch   = "ERR_AMBIGUOUS_MATCH"
	CodeHashMismatch     = "ERR_HASH_MISMATCH"
	CodeOverlappingEdits = "ERR_OVERLAPPING_EDITS"
	CodeProtectedContent = "ERR_PROTECTED_CONTENT"
	CodeInvalidParams    = "ERR_INVALID_PARAMS"
)

// Error 携带稳定机器错误码与安全说明（绝不含敏感原文或宿主路径）。
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// IsCode 检查错误是否为指定编辑错误码。
func IsCode(err error, code string) bool {
	var ee *Error
	return errors.As(err, &ee) && ee.Code == code
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// Engine 负责计算确定性内容版本 file_etag、行锚点，以及将常规替换或 Hashline 批量编辑转换为完整候选字节。
// 本包只处理内存数据，不打开任何宿主路径。
type Engine struct{}

// NewEngine 创建编辑引擎。
func NewEngine() (*Engine, error) {
	return &Engine{}, nil
}

// FileETag 对 (workspaceID, canonicalRelPath, rawBytes) 计算域分隔、长度分隔的确定性 SHA-256，返回 160 位（40 hex）编码。
// 跨服务重启保持稳定，仅当路径或文件内容字节发生变化时改变。
func (e *Engine) FileETag(workspaceID, canonicalRelPath string, raw []byte) string {
	h := sha256.New()
	writeLP(h, []byte("rcm-etag-v1"))
	writeLP(h, []byte(workspaceID))
	writeLP(h, []byte(canonicalRelPath))
	writeLP(h, raw)
	sum := h.Sum(nil)
	// 返回 20 字节 = 160 位 (>= 128 位)
	return hex.EncodeToString(sum[:20])
}

// LineHash 对 (file_etag, 1-based lineNo, 统一脱敏正文) 计算 4 位十六进制短锚点。
// 计算时排除展示前缀、行尾换行符和可逆标签，使搜索和读取（包括 reversible 模式）共享完全一致的锚点。
func LineHash(fileETag string, lineNo int, canonicalRedactedLine string) string {
	h := sha256.New()
	writeLP(h, []byte("rcm-hashline-v1"))
	writeLP(h, []byte(fileETag))
	var lb [8]byte
	binary.BigEndian.PutUint64(lb[:], uint64(lineNo))
	h.Write(lb[:])
	writeLP(h, []byte(canonicalRedactedLine))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:2])
}

// FormatAnchor 返回标准 "LINE:HASH" 锚点字符串。
func FormatAnchor(fileETag string, lineNo int, canonicalRedactedLine string) string {
	return fmt.Sprintf("%d:%s", lineNo, LineHash(fileETag, lineNo, canonicalRedactedLine))
}

func writeLP(w interface{ Write([]byte) (int, error) }, b []byte) {
	var lb [8]byte
	binary.BigEndian.PutUint64(lb[:], uint64(len(b)))
	_, _ = w.Write(lb[:])
	_, _ = w.Write(b)
}

// LineRecord 表示按原文拆分的一行（保留原始换行符与原始字节偏移）。
type LineRecord struct {
	Number   int    // 1-based 行号
	RawStart int    // 含 BOM 之后的相对起始偏移（实际上直接存文件绝对字节偏移）
	RawEnd   int    // 行正文结束偏移（不含换行符）
	FullEnd  int    // 含换行符的结束偏移
	EOL      string // "", "\n", "\r\n"
	RawBody  []byte // 不含换行符与 BOM 的原始字节
}

// SplitLines 解析文本（自动记录并剥离文件头 UTF-8 BOM），返回行记录、是否含 BOM、主导换行符与 EOL 摘要。
func SplitLines(raw []byte) (lines []LineRecord, hasBOM bool, dominantEOL string, eolLabel string) {
	offset := 0
	if bytes.HasPrefix(raw, utf8BOM) {
		hasBOM = true
		offset = len(utf8BOM)
	}
	if offset == len(raw) {
		return nil, hasBOM, "\n", "none"
	}

	lfCount := 0
	crlfCount := 0
	lineNo := 1
	i := offset
	for i < len(raw) {
		nl := bytes.IndexByte(raw[i:], '\n')
		if nl < 0 {
			lines = append(lines, LineRecord{
				Number:   lineNo,
				RawStart: i,
				RawEnd:   len(raw),
				FullEnd:  len(raw),
				EOL:      "",
				RawBody:  raw[i:],
			})
			break
		}
		absNL := i + nl
		eol := "\n"
		bodyEnd := absNL
		if absNL > i && raw[absNL-1] == '\r' {
			eol = "\r\n"
			bodyEnd = absNL - 1
			crlfCount++
		} else {
			lfCount++
		}
		lines = append(lines, LineRecord{
			Number:   lineNo,
			RawStart: i,
			RawEnd:   bodyEnd,
			FullEnd:  absNL + 1,
			EOL:      eol,
			RawBody:  raw[i:bodyEnd],
		})
		lineNo++
		i = absNL + 1
	}

	// docs/03: 新增行沿用主导换行符，混合且数量相同时采用 LF
	switch {
	case crlfCount > 0 && lfCount == 0:
		dominantEOL = "\r\n"
		eolLabel = "crlf"
	case lfCount > 0 && crlfCount == 0:
		dominantEOL = "\n"
		eolLabel = "lf"
	case crlfCount > 0 && lfCount > 0:
		eolLabel = "mixed"
		if crlfCount > lfCount {
			dominantEOL = "\r\n"
		} else {
			dominantEOL = "\n"
		}
	default:
		dominantEOL = "\n"
		eolLabel = "none"
	}
	return lines, hasBOM, dominantEOL, eolLabel
}

// SplitRedactedLines 将脱敏视图（自动跳过前导 BOM）拆分为不含换行符的每行字符串（与 SplitLines 1-to-1 对齐）。
func SplitRedactedLines(redacted string) []string {
	s := strings.TrimPrefix(redacted, string(utf8BOM))
	if s == "" {
		return nil
	}
	var out []string
	i := 0
	for i < len(s) {
		nl := strings.IndexByte(s[i:], '\n')
		if nl < 0 {
			out = append(out, s[i:])
			break
		}
		end := i + nl
		if end > i && s[end-1] == '\r' {
			end--
		}
		out = append(out, s[i:end])
		i = i + nl + 1
	}
	return out
}

// ExactEditParams 描述常规精确替换参数。
type ExactEditParams struct {
	OldString  string
	NewString  string
	StartLine  int // 1-based 可选闭区间起点（0 表示不限）
	EndLine    int // 1-based 可选闭区间终点（0 表示不限）
	ReplaceAll bool
}

// HashlineOp 描述一条 Hashline 原子编辑操作。
type HashlineOp struct {
	Op        string `json:"op" jsonschema:"Edit operation: replace, delete, insert_before, or insert_after"`
	Anchor    string `json:"anchor" jsonschema:"Starting LINE:HASH anchor from read_file or search_content (e.g. '42:a1b2')"`
	EndAnchor string `json:"end_anchor,omitempty" jsonschema:"Optional inclusive ending LINE:HASH anchor for multi-line replace or delete"`
	Content   string `json:"content,omitempty" jsonschema:"New line content without LINE:HASH| display prefixes (required for replace, insert_before, insert_after; must be omitted for delete)"`
}

// EditOutcome 是内存构造候选文件后的输出（含新字节、新扫描结果与变更统计）。
type EditOutcome struct {
	Candidate     []byte
	NewScan       *dlp.ScanResult
	NewETag       string
	LinesChanged  int
	EditsApplied  int
	SensitiveKept bool // 是否在 reversible 模式下触发了原位敏感行保留
	Preview       string
}

var (
	anchorRe       = regexp.MustCompile(`^([1-9][0-9]*):([0-9a-fA-F]{4})$`)
	hashlinePrefRe = regexp.MustCompile(`^[1-9][0-9]*:[0-9a-fA-F]{4}\|`)
	taggedMarkerRe = regexp.MustCompile(`\[REDACTED:([A-Za-z0-9_.-]+):([0-9a-fA-F]{12})\]`)
)

// ApplyExactEdit 执行常规精确替换：
// 1. 验证 expected_etag
// 2. 在修改前的可见脱敏文本（reversible 模式为带标签读取视图，strict 模式为统一脱敏视图）中定位 old_string
// 3. 构造保留 BOM、原换行、末行换行与未改敏感字节的候选文件
// 4. 校验候选大小、UTF-8、禁止伪造标记与修改前后双脱敏保护
func (e *Engine) ApplyExactEdit(
	dlpEng *dlp.Engine,
	workspaceID, relPath, principal string,
	raw []byte,
	origScan *dlp.ScanResult,
	origETag string,
	expectedETag string,
	params ExactEditParams,
	maxFileBytes int64,
) (*EditOutcome, error) {
	if strings.TrimSpace(expectedETag) == "" {
		return nil, &Error{Code: CodeETagRequired, Message: "expected_etag is required"}
	}
	if expectedETag != origETag {
		return nil, &Error{Code: CodeETagMismatch, Message: "file has changed since last read; re-read the file"}
	}
	if params.OldString == "" {
		return nil, &Error{Code: CodeInvalidParams, Message: "old_string must not be empty"}
	}
	if params.StartLine < 0 || params.EndLine < 0 || (params.EndLine > 0 && params.StartLine > params.EndLine) {
		return nil, &Error{Code: CodeInvalidParams, Message: "invalid start_line / end_line range"}
	}

	origLines, hasBOM, dominantEOL, _ := SplitLines(raw)
	if len(origLines) == 0 {
		return nil, &Error{Code: CodeNotFound, Message: "file is empty; use write_file with expected_etag"}
	}

	// 计算可见行（strict 用统一脱敏视图；reversible 用 read_file 带标签视图）
	canonRedactedLines := SplitRedactedLines(origScan.Redacted)
	visibleView := dlpEng.RenderReadView(origScan, principal, origETag)
	visibleLines := SplitRedactedLines(visibleView)
	if len(visibleLines) != len(origLines) || len(canonRedactedLines) != len(origLines) {
		return nil, &Error{Code: CodeProtectedContent, Message: "unable to establish safe redaction line mapping"}
	}

	// 规范化用户输入的换行符为 '\n' 以便在统一视图中匹配，同时保留原始行映射
	normOld := normalizeNewlines(params.OldString)
	normNew := normalizeNewlines(params.NewString)

	// 确定搜索行范围（1-based 闭区间）
	startLn := 1
	endLn := len(origLines)
	if params.StartLine > 0 {
		startLn = params.StartLine
	}
	if params.EndLine > 0 && params.EndLine < endLn {
		endLn = params.EndLine
	}
	if startLn > len(origLines) || startLn > endLn {
		return nil, &Error{Code: CodeNotFound, Message: "no match in specified line range"}
	}

	// 构造搜索区间的统一可见文本（以 '\n' 连接）和每行在该串中的起止偏移
	var visBuf strings.Builder
	vSpans := make([]visLineSpan, 0, endLn-startLn+1)
	for ln := startLn; ln <= endLn; ln++ {
		if ln > startLn {
			visBuf.WriteByte('\n')
		}
		st := visBuf.Len()
		visBuf.WriteString(visibleLines[ln-1])
		ed := visBuf.Len()
		vSpans = append(vSpans, visLineSpan{lineIdx: ln - 1, start: st, end: ed})
	}
	visText := visBuf.String()

	// 先限制整体展开量，避免密集命中的 replace_all 在最终大小检查前耗尽内存。
	count := strings.Count(visText, normOld)
	if count == 0 {
		return nil, &Error{Code: CodeNotFound, Message: "old_string not found in visible content"}
	}
	// Count 只统计非重叠匹配，单次替换还必须排除相互重叠的候选位置。
	if !params.ReplaceAll && (count > 1 || strings.Index(visText, normOld) != strings.LastIndex(visText, normOld)) {
		return nil, &Error{Code: CodeAmbiguousMatch, Message: "old_string matched multiple locations; narrow line range or set replace_all=true"}
	}
	if maxFileBytes > 0 && int64(len(normNew)) > maxFileBytes/int64(count) {
		return nil, &Error{Code: CodeInvalidParams, Message: "edited candidate exceeds max_file_bytes limit"}
	}

	// 命中和行号都单调前进。对共享行的命中只构造一次替换块，避免反复扫描长行。
	var ops []resolvedBlockEdit
	line := 0
	for offset := 0; ; {
		idx := strings.Index(visText[offset:], normOld)
		if idx < 0 {
			break
		}
		start := offset + idx
		offset = start + len(normOld)
		for vSpans[line].end < start {
			line++
		}
		first := vSpans[line].lineIdx
		// 半开区间的结束位置属于后缀。命中以换行结束时，后缀从下一行开始。
		for vSpans[line].end < offset {
			line++
		}
		last := vSpans[line].lineIdx
		if n := len(ops); n > 0 && ops[n-1].endIdx == first {
			ops[n-1].endIdx = last
		} else {
			ops = append(ops, resolvedBlockEdit{kind: blockReplace, startIdx: first, endIdx: last})
		}
	}
	for i := range ops {
		op := &ops[i]
		left := vSpans[op.startIdx-startLn+1].start
		right := vSpans[op.endIdx-startLn+1].end
		op.newLines = strings.Split(strings.ReplaceAll(visText[left:right], normOld, normNew), "\n")
	}

	return e.buildAndVerifyCandidate(
		dlpEng, workspaceID, relPath, principal,
		raw, origScan, origETag,
		origLines, visibleLines, hasBOM, dominantEOL,
		ops, count, maxFileBytes,
	)
}

// ApplyHashlineEdits 执行 Hashline 批量原子编辑。
func (e *Engine) ApplyHashlineEdits(
	dlpEng *dlp.Engine,
	workspaceID, relPath, principal string,
	raw []byte,
	origScan *dlp.ScanResult,
	origETag string,
	expectedETag string,
	edits []HashlineOp,
	maxFileBytes int64,
) (*EditOutcome, error) {
	// 版本检查早于行锚点检查（docs/03）
	if strings.TrimSpace(expectedETag) == "" {
		return nil, &Error{Code: CodeETagRequired, Message: "expected_etag is required"}
	}
	if expectedETag != origETag {
		return nil, &Error{Code: CodeETagMismatch, Message: "file has changed since last read; re-read the file"}
	}
	if len(edits) == 0 {
		return nil, &Error{Code: CodeInvalidParams, Message: "edits must not be empty"}
	}

	origLines, hasBOM, dominantEOL, _ := SplitLines(raw)
	if len(origLines) == 0 {
		return nil, &Error{Code: CodeInvalidParams, Message: "empty file has no anchors; use write_file with expected_etag for initial content"}
	}

	canonRedactedLines := SplitRedactedLines(origScan.Redacted)
	visibleView := dlpEng.RenderReadView(origScan, principal, origETag)
	visibleLines := SplitRedactedLines(visibleView)
	if len(visibleLines) != len(origLines) || len(canonRedactedLines) != len(origLines) {
		return nil, &Error{Code: CodeProtectedContent, Message: "unable to establish safe redaction line mapping"}
	}

	// 1. 解析并逐条校验所有锚点与参数（不猜测相邻行）
	ops := make([]resolvedBlockEdit, 0, len(edits))
	for i, op := range edits {
		lineNo, err := verifyAnchor(op.Anchor, origETag, canonRedactedLines)
		if err != nil {
			return nil, err
		}
		switch op.Op {
		case "replace":
			if looksLikeAccidentalDisplayPrefix(op.Content) {
				return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d].content appears to include LINE:HASH| display prefix; omit prefixes", i)}
			}
			endNo := lineNo
			if strings.TrimSpace(op.EndAnchor) != "" {
				endNo, err = verifyAnchor(op.EndAnchor, origETag, canonRedactedLines)
				if err != nil {
					return nil, err
				}
				if endNo < lineNo {
					return nil, &Error{Code: CodeHashMismatch, Message: fmt.Sprintf("edits[%d]: end_anchor line %d precedes anchor line %d", i, endNo, lineNo)}
				}
			}
			// docs/03: replace 的空串表示保留一个空行
			newLines := splitContentLines(op.Content)
			ops = append(ops, resolvedBlockEdit{
				kind:     blockReplace,
				startIdx: lineNo - 1,
				endIdx:   endNo - 1,
				newLines: newLines,
			})

		case "delete":
			if op.Content != "" {
				return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d]: delete operation must not provide content", i)}
			}
			endNo := lineNo
			if strings.TrimSpace(op.EndAnchor) != "" {
				endNo, err = verifyAnchor(op.EndAnchor, origETag, canonRedactedLines)
				if err != nil {
					return nil, err
				}
				if endNo < lineNo {
					return nil, &Error{Code: CodeHashMismatch, Message: fmt.Sprintf("edits[%d]: end_anchor line %d precedes anchor line %d", i, endNo, lineNo)}
				}
			}
			ops = append(ops, resolvedBlockEdit{
				kind:     blockDelete,
				startIdx: lineNo - 1,
				endIdx:   endNo - 1,
			})

		case "insert_before":
			if looksLikeAccidentalDisplayPrefix(op.Content) {
				return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d].content appears to include LINE:HASH| display prefix; omit prefixes", i)}
			}
			if strings.TrimSpace(op.EndAnchor) != "" {
				return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d]: insert_before does not accept end_anchor", i)}
			}
			ops = append(ops, resolvedBlockEdit{
				kind:     blockInsertGap,
				gapIndex: lineNo - 1, // 空隙位于第 lineNo 行之前（0 表示文件首之前）
				newLines: splitContentLines(op.Content),
			})

		case "insert_after":
			if looksLikeAccidentalDisplayPrefix(op.Content) {
				return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d].content appears to include LINE:HASH| display prefix; omit prefixes", i)}
			}
			if strings.TrimSpace(op.EndAnchor) != "" {
				return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d]: insert_after does not accept end_anchor", i)}
			}
			ops = append(ops, resolvedBlockEdit{
				kind:     blockInsertGap,
				gapIndex: lineNo, // 空隙位于第 lineNo 行之后（len(origLines) 表示末行之后）
				newLines: splitContentLines(op.Content),
			})

		default:
			return nil, &Error{Code: CodeInvalidParams, Message: fmt.Sprintf("edits[%d]: unsupported op %q", i, op.Op)}
		}
	}

	// 2. 冲突检测：区间重叠、同一空隙重复插入、或向被替换/删除区间内部插入
	if err := checkOverlapConflicts(ops); err != nil {
		return nil, err
	}

	// 3. 按原始坐标一次构造候选文件并执行双脱敏与保护校验
	return e.buildAndVerifyCandidate(
		dlpEng, workspaceID, relPath, principal,
		raw, origScan, origETag,
		origLines, visibleLines, hasBOM, dominantEOL,
		ops, len(edits), maxFileBytes,
	)
}

type blockKind int

const (
	blockReplace blockKind = iota
	blockDelete
	blockInsertGap
)

type resolvedBlockEdit struct {
	kind     blockKind
	startIdx int // 0-based inclusive (for replace/delete)
	endIdx   int // 0-based inclusive (for replace/delete)
	gapIndex int // 0..len(origLines) (for insert)
	newLines []string
}

func checkOverlapConflicts(ops []resolvedBlockEdit) error {
	var ranges []resolvedBlockEdit
	seenGaps := make(map[int]struct{})

	for _, op := range ops {
		if op.kind == blockInsertGap {
			if _, dup := seenGaps[op.gapIndex]; dup {
				return &Error{Code: CodeOverlappingEdits, Message: "multiple insertions into the same gap"}
			}
			seenGaps[op.gapIndex] = struct{}{}
			continue
		}
		ranges = append(ranges, op)
	}

	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].startIdx != ranges[j].startIdx {
			return ranges[i].startIdx < ranges[j].startIdx
		}
		return ranges[i].endIdx < ranges[j].endIdx
	})
	for i := 1; i < len(ranges); i++ {
		if ranges[i].startIdx <= ranges[i-1].endIdx {
			return &Error{Code: CodeOverlappingEdits, Message: "overlapping replace/delete line ranges"}
		}
	}
	// 检查是否向被替换/删除区间内部插入（边界空隙 startIdx 或 endIdx+1 是区间之外的合法空隙；严格内部 (startIdx, endIdx] 非法）
	for gap := range seenGaps {
		for _, r := range ranges {
			if gap > r.startIdx && gap <= r.endIdx {
				return &Error{Code: CodeOverlappingEdits, Message: "insertion inside a replaced or deleted range"}
			}
		}
	}
	return nil
}

func (e *Engine) buildAndVerifyCandidate(
	dlpEng *dlp.Engine,
	workspaceID, relPath, principal string,
	raw []byte,
	origScan *dlp.ScanResult,
	origETag string,
	origLines []LineRecord,
	visibleLines []string,
	hasBOM bool,
	dominantEOL string,
	ops []resolvedBlockEdit,
	editsApplied int,
	maxFileBytes int64,
) (*EditOutcome, error) {
	// 建立每行的受保护元数据（origScan.Spans 与 origLines 均按字节偏移有序，使用双指针 O(spans+lines) 避免大文件退化）
	lineProtected := make([]bool, len(origLines))
	lineMultiline := make([]bool, len(origLines))
	lineSpans := make([][]dlp.Span, len(origLines))
	lineIdx := 0
	for _, sp := range origScan.Spans {
		for lineIdx < len(origLines) && origLines[lineIdx].FullEnd <= sp.Start {
			lineIdx++
		}
		for idx := lineIdx; idx < len(origLines); idx++ {
			lr := origLines[idx]
			if lr.RawStart >= sp.End {
				break
			}
			if sp.End <= lr.RawStart || sp.Start >= lr.FullEnd {
				continue
			}
			lineProtected[idx] = true
			if sp.Multiline {
				lineMultiline[idx] = true
			}
			lineSpans[idx] = append(lineSpans[idx], sp)
		}
	}

	// 将 ops 按位置索引：按空隙 map 和起始行 map，一次扫描 origLines 构造候选行列表
	gapInserts := make(map[int][]string)
	rangeAt := make(map[int]resolvedBlockEdit)
	for _, op := range ops {
		if op.kind == blockInsertGap {
			gapInserts[op.gapIndex] = op.newLines
		} else {
			rangeAt[op.startIdx] = op
		}
	}

	// 禁止向跨行私钥块内部插入（docs/03）
	for gap := range gapInserts {
		if gap > 0 && gap < len(origLines) && lineMultiline[gap-1] && lineMultiline[gap] {
			// 检查 gap 两侧是否属于同一个 multiline span
			if sharesMultilineSpan(lineSpans[gap-1], lineSpans[gap]) {
				return nil, &Error{Code: CodeProtectedContent, Message: "cannot insert inside a multiline protected block"}
			}
		}
	}

	// 全局检查：新增文本不得包含伪造/跨文件/重复的脱敏标记。
	// reversible 模式下允许原位保留或同行上下文编辑时按标记还原，其他任何位置出现的标记均拒绝。
	type restoredSpan struct {
		relSt int
		relEd int
	}
	type outLine struct {
		rawBytes      []byte
		origEOL       string // 仅当来自未修改或原位保留的原始行时使用
		useOrigEOL    bool
		restoredSpans []restoredSpan // 本行内需在二次脱敏扫描中被完整覆盖的敏感字节区间
	}

	var resultLines []outLine
	usedTags := make(map[string]struct{})
	sensitiveKept := false
	linesChanged := 0

	// 检查纯插入内容不含任何脱敏标记
	validateNoMarkers := func(lines []string) error {
		for _, ln := range lines {
			if dlp.ContainsForgedMarker(ln) {
				return &Error{Code: CodeProtectedContent, Message: "inserted or modified content must not contain redaction markers"}
			}
		}
		return nil
	}

	for idx := 0; idx <= len(origLines); {
		// 先处理当前行之前的空隙插入
		if ins, ok := gapInserts[idx]; ok {
			if err := validateNoMarkers(ins); err != nil {
				return nil, err
			}
			for _, ln := range ins {
				resultLines = append(resultLines, outLine{
					rawBytes:   []byte(ln),
					useOrigEOL: false,
				})
				linesChanged++
			}
		}
		if idx == len(origLines) {
			break
		}

		// 检查是否命中某个 replace / delete 区间
		if op, ok := rangeAt[idx]; ok {
			if op.kind == blockDelete {
				for j := op.startIdx; j <= op.endIdx; j++ {
					if lineProtected[j] {
						return nil, &Error{Code: CodeProtectedContent, Message: "cannot delete line containing protected content"}
					}
					linesChanged++
				}
				idx = op.endIdx + 1
				continue
			}

			// blockReplace: 检查区间内所有受保护行
			// 1. 若命中任何多行受保护块，一律拒绝
			var protectedInRange []int
			for j := op.startIdx; j <= op.endIdx; j++ {
				if lineMultiline[j] {
					return nil, &Error{Code: CodeProtectedContent, Message: "cannot modify or replace lines inside a multiline protected block"}
				}
				if lineProtected[j] {
					protectedInRange = append(protectedInRange, j)
				}
			}

			if len(protectedInRange) == 0 {
				// 区间内无受保护行：新内容中禁止出现任何脱敏标记
				if err := validateNoMarkers(op.newLines); err != nil {
					return nil, err
				}
				for k, ln := range op.newLines {
					ol := outLine{
						rawBytes: []byte(ln),
					}
					// 单行原位替换若恰好与原行同位置且原行有 EOL，可沿用原行 EOL（否则用 dominantEOL）
					if len(op.newLines) == (op.endIdx-op.startIdx+1) {
						origLine := origLines[op.startIdx+k]
						if origLine.EOL != "" {
							ol.origEOL = origLine.EOL
							ol.useOrigEOL = true
						}
					}
					resultLines = append(resultLines, ol)
				}
				linesChanged += max(len(op.newLines), op.endIdx-op.startIdx+1)
				idx = op.endIdx + 1
				continue
			}

			// 区间内包含受保护行：
			// strict 模式直接拒绝，提示拆分为不触及该行的局部修改（docs/03）
			if dlpEng.Mode() != config.DLPModeReversible {
				return nil, &Error{Code: CodeProtectedContent, Message: "strict mode forbids editing ranges containing protected content; split into edits outside protected lines"}
			}

			// reversible 模式：允许在不破坏脱敏保护的前提下继续编辑受保护行或其周边普通文本：
			// - 仅允许使用本次替换区间内对应主体与当前 file_etag 生成的合法带标签标记；
			// - 每个标记在整次提交中最多还原一次（禁止复制、跨主体、跨区间或伪造标记）；
			// - 允许修改同一行上的非敏感文本（保留合法标记原位还原），或将整行替换为不含标记的普通代码；
			// - 所有还原出来的敏感字节会在候选文件生成后经完整二次 DLP 扫描，若周边上下文变更导致原敏感字节暴露则立即拒绝。
			type protectedToken struct {
				tagKey     string
				origSecret []byte
			}
			rangeMarkers := make(map[string]protectedToken)
			exactProtectedLine := make(map[string][]int)
			for _, origRowIdx := range protectedInRange {
				origRow := origLines[origRowIdx]
				exactProtectedLine[visibleLines[origRowIdx]] = append(exactProtectedLine[visibleLines[origRowIdx]], origRowIdx)
				for _, sp := range lineSpans[origRowIdx] {
					relSt := max(0, sp.Start-origRow.RawStart)
					relEd := min(len(origRow.RawBody), sp.End-origRow.RawStart)
					if relEd <= relSt {
						continue
					}
					marker := dlpEng.TaggedMarker(principal, origETag, sp)
					tagKey := sp.Rule + ":" + dlpEng.ComputeTag(principal, origETag, sp)
					rangeMarkers[marker] = protectedToken{
						tagKey:     tagKey,
						origSecret: origRow.RawBody[relSt:relEd],
					}
				}
			}

			sameLineCount := len(op.newLines) == (op.endIdx - op.startIdx + 1)
			for pos, ln := range op.newLines {
				locs := taggedMarkerRe.FindAllStringIndex(ln, -1)
				if len(locs) == 0 {
					// 不含带标签标记的新行：同样禁止任何无标签或伪造脱敏标记
					if dlp.ContainsForgedMarker(ln) {
						return nil, &Error{Code: CodeProtectedContent, Message: "cannot copy, alter, or forge redaction markers"}
					}
					ol := outLine{
						rawBytes: []byte(ln),
					}
					if sameLineCount {
						origLine := origLines[op.startIdx+pos]
						if origLine.EOL != "" {
							ol.origEOL = origLine.EOL
							ol.useOrigEOL = true
						}
					}
					resultLines = append(resultLines, ol)
					linesChanged++
					continue
				}

				// 逐个校验并按原敏感字节还原该行中的合法 reversible 标记
				var buf bytes.Buffer
				var lineRestored []restoredSpan
				cursor := 0
				for _, loc := range locs {
					prefix := ln[cursor:loc[0]]
					if dlp.ContainsForgedMarker(prefix) {
						return nil, &Error{Code: CodeProtectedContent, Message: "cannot copy, alter, or forge redaction markers"}
					}
					buf.WriteString(prefix)

					marker := ln[loc[0]:loc[1]]
					tok, ok := rangeMarkers[marker]
					if !ok {
						return nil, &Error{Code: CodeProtectedContent, Message: "invalid, expired, cross-principal, or out-of-range reversible redaction tag"}
					}
					if _, dup := usedTags[tok.tagKey]; dup {
						return nil, &Error{Code: CodeProtectedContent, Message: "duplicate reversible tag detected"}
					}
					usedTags[tok.tagKey] = struct{}{}

					relSt := buf.Len()
					buf.Write(tok.origSecret)
					relEd := buf.Len()
					lineRestored = append(lineRestored, restoredSpan{relSt: relSt, relEd: relEd})
					cursor = loc[1]
				}
				suffix := ln[cursor:]
				if dlp.ContainsForgedMarker(suffix) {
					return nil, &Error{Code: CodeProtectedContent, Message: "cannot copy, alter, or forge redaction markers"}
				}
				buf.WriteString(suffix)

				ol := outLine{
					rawBytes:      buf.Bytes(),
					restoredSpans: lineRestored,
				}
				if idxs := exactProtectedLine[ln]; len(idxs) > 0 {
					origRowIdx := idxs[0]
					exactProtectedLine[ln] = idxs[1:]
					ol.origEOL = origLines[origRowIdx].EOL
					ol.useOrigEOL = true
				} else {
					if sameLineCount {
						origLine := origLines[op.startIdx+pos]
						if origLine.EOL != "" {
							ol.origEOL = origLine.EOL
							ol.useOrigEOL = true
						}
					}
					linesChanged++
				}
				sensitiveKept = true
				resultLines = append(resultLines, ol)
			}

			idx = op.endIdx + 1
			continue
		}

		// 未修改行：原样逐字节与原换行符保留
		var origRestored []restoredSpan
		if lineProtected[idx] {
			origRow := origLines[idx]
			for _, origSp := range lineSpans[idx] {
				relSt := max(0, origSp.Start-origRow.RawStart)
				relEd := min(len(origRow.RawBody), origSp.End-origRow.RawStart)
				if relEd > relSt {
					origRestored = append(origRestored, restoredSpan{relSt: relSt, relEd: relEd})
				}
			}
		}
		resultLines = append(resultLines, outLine{
			rawBytes:      origLines[idx].RawBody,
			origEOL:       origLines[idx].EOL,
			useOrigEOL:    true,
			restoredSpans: origRestored,
		})
		idx++
	}

	// 组装候选文件字节，严格保留：
	// - UTF-8 BOM
	// - 未修改行的原始换行
	// - 原文件末尾换行状态（删除全部行时得到空正文，不凭空添加换行）
	origHadTrailingNewline := len(origLines) > 0 && origLines[len(origLines)-1].EOL != ""
	var cand bytes.Buffer
	if hasBOM && len(resultLines) > 0 {
		cand.Write(utf8BOM)
	} else if hasBOM && len(resultLines) == 0 {
		// 删除全部行得到空正文（docs/03）
	}

	// 记录所有保留/还原下来的敏感字节区间，用于上下文变化后二次脱敏完整性验证
	type retainedByteRange struct {
		start int
		end   int
	}
	var retainedRanges []retainedByteRange

	for i, ol := range resultLines {
		isLast := i == len(resultLines)-1
		st := cand.Len()
		cand.Write(ol.rawBytes)
		for _, rsp := range ol.restoredSpans {
			retainedRanges = append(retainedRanges, retainedByteRange{
				start: st + rsp.relSt,
				end:   st + rsp.relEd,
			})
		}

		if isLast {
			if origHadTrailingNewline {
				if ol.useOrigEOL && ol.origEOL != "" {
					cand.WriteString(ol.origEOL)
				} else {
					cand.WriteString(dominantEOL)
				}
			}
		} else {
			if ol.useOrigEOL && ol.origEOL != "" {
				cand.WriteString(ol.origEOL)
			} else {
				cand.WriteString(dominantEOL)
			}
		}
	}

	candidateBytes := cand.Bytes()

	// 检查候选文件体积与 UTF-8 有效性
	if maxFileBytes > 0 && int64(len(candidateBytes)) > maxFileBytes {
		return nil, &Error{Code: CodeInvalidParams, Message: "edited candidate exceeds max_file_bytes limit"}
	}
	if dlp.IsBinaryOrInvalidUTF8(candidateBytes) {
		return nil, &Error{Code: CodeInvalidParams, Message: "edited candidate is not valid UTF-8 text"}
	}

	// 修改后完整脱敏扫描一次（同时用于保护完整性核验与成功预览）
	newScan := dlpEng.ScanBytes(candidateBytes)

	// 验证所有保留/还原下来的敏感字节在新文件中仍然完整处于受保护区间内（防止上下文改变导致旧敏感字节脱离保护）
	for _, r := range retainedRanges {
		if !isRangeCoveredBySpans(r.start, r.end, newScan.Spans) {
			return nil, &Error{Code: CodeProtectedContent, Message: "edit altered surrounding context and exposed previously protected bytes"}
		}
	}

	newETag := e.FileETag(workspaceID, relPath, candidateBytes)
	firstChange := len(origLines)
	for _, op := range ops {
		if op.kind == blockInsertGap {
			firstChange = min(firstChange, op.gapIndex)
		} else {
			firstChange = min(firstChange, op.startIdx)
		}
	}
	preview := buildRedactedPreview(newScan.Redacted, firstChange, 20)

	return &EditOutcome{
		Candidate:     candidateBytes,
		NewScan:       newScan,
		NewETag:       newETag,
		LinesChanged:  linesChanged,
		EditsApplied:  editsApplied,
		SensitiveKept: sensitiveKept,
		Preview:       preview,
	}, nil
}

func verifyAnchor(anchor, fileETag string, canonRedactedLines []string) (int, error) {
	m := anchorRe.FindStringSubmatch(strings.TrimSpace(anchor))
	if len(m) != 3 {
		return 0, &Error{Code: CodeHashMismatch, Message: fmt.Sprintf("invalid anchor format %q (expected LINE:HASH)", anchor)}
	}
	lineNo, err := strconv.Atoi(m[1])
	if err != nil || lineNo < 1 || lineNo > len(canonRedactedLines) {
		return 0, &Error{Code: CodeHashMismatch, Message: fmt.Sprintf("anchor line %d out of bounds (total %d)", lineNo, len(canonRedactedLines))}
	}
	expected := LineHash(fileETag, lineNo, canonRedactedLines[lineNo-1])
	if !strings.EqualFold(m[2], expected) {
		return 0, &Error{Code: CodeHashMismatch, Message: fmt.Sprintf("anchor hash mismatch at line %d; re-read the file", lineNo)}
	}
	return lineNo, nil
}

func sharesMultilineSpan(a, b []dlp.Span) bool {
	for _, sa := range a {
		if !sa.Multiline {
			continue
		}
		for _, sb := range b {
			if sb.Multiline && sa.Start == sb.Start && sa.End == sb.End {
				return true
			}
		}
	}
	return false
}

func isRangeCoveredBySpans(st, ed int, spans []dlp.Span) bool {
	// spans 已按 Start 升序且合并无重叠，因此只要存在一个 span 完整覆盖 [st, ed) 即满足保护
	for _, sp := range spans {
		if sp.Start <= st && sp.End >= ed {
			return true
		}
	}
	return false
}

func looksLikeAccidentalDisplayPrefix(content string) bool {
	if content == "" {
		return false
	}
	lines := splitContentLines(content)
	if len(lines) == 0 {
		return false
	}
	// docs/03: 若整段误带 LINE:HASH| 前缀，返回参数错误让客户端修正
	for _, ln := range lines {
		if !hashlinePrefRe.MatchString(ln) {
			return false
		}
	}
	return true
}

func splitContentLines(content string) []string {
	norm := normalizeNewlines(content)
	if norm == "" {
		return []string{""}
	}
	return strings.Split(norm, "\n")
}

func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

type visLineSpan struct {
	lineIdx int // 0-based into origLines
	start   int
	end     int // 不含 '\n'
}

func buildRedactedPreview(redacted string, firstChange, maxLines int) string {
	lines := SplitRedactedLines(redacted)
	if len(lines) == 0 {
		return ""
	}
	start := max(0, min(firstChange-3, len(lines)-maxLines))
	lines = lines[start:min(start+maxLines, len(lines))]
	var b strings.Builder
	for i, ln := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d|%s", start+i+1, ln)
	}
	return b.String()
}
