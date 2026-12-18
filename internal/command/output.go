package command

import (
	"bytes"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
)

// outputCollector 同时读取 stdout 和 stderr，合用一份字节预算。
// 一旦合计字节数超出预算，立即丢弃两路缓存正文并继续排空管道，避免子进程阻塞或截断凭据后做不完整脱敏。
type outputCollector struct {
	budget int

	mu        sync.Mutex
	totalRead int
	omitted   bool
	stdoutBuf bytes.Buffer
	stderrBuf bytes.Buffer
	readErr   bool
}

func newOutputCollector(maxBytes int) *outputCollector {
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	return &outputCollector{
		budget: maxBytes,
	}
}

func (c *outputCollector) drain(r io.Reader, isStderr bool) {
	if r == nil {
		return
	}
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			c.appendBytes(buf[:n], isStderr)
		}
		if err != nil {
			if err != io.EOF {
				c.mu.Lock()
				c.readErr = true
				c.omitted = true
				c.stdoutBuf.Reset()
				c.stderrBuf.Reset()
				c.mu.Unlock()
			}
			return
		}
	}
}

func (c *outputCollector) appendBytes(chunk []byte, isStderr bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.totalRead += len(chunk)
	if c.omitted {
		return
	}
	if c.totalRead > c.budget {
		c.omitted = true
		c.stdoutBuf.Reset()
		c.stderrBuf.Reset()
		return
	}
	if isStderr {
		_, _ = c.stderrBuf.Write(chunk)
	} else {
		_, _ = c.stdoutBuf.Write(chunk)
	}
}

// stats 返回当前已读取字节数与是否已触发省略标记（运行期只读，不暴露未闭合输出正文）。
func (c *outputCollector) stats() (bytesRead int, omitted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.totalRead, c.omitted || c.readErr
}

type finalizedOutput struct {
	stdout     string
	stderr     string
	omitted    bool
	dlpSummary dlp.Summary
}

// finalize 在确认两路输出完整且未超限后，执行 UTF-8/二进制校验、不可逆 DLP 脱敏、宿主路径隐藏与二次预算复核。
func (c *outputCollector) finalize(forceOmit bool, dlpEng *dlp.Engine, hostPaths []string) finalizedOutput {
	c.mu.Lock()
	omitted := forceOmit || c.omitted || c.readErr
	var rawOut, rawErr []byte
	if !omitted {
		rawOut = append([]byte(nil), c.stdoutBuf.Bytes()...)
		rawErr = append([]byte(nil), c.stderrBuf.Bytes()...)
	}
	c.mu.Unlock()

	if omitted {
		return finalizedOutput{omitted: true}
	}

	if (len(rawOut) > 0 && dlp.IsBinaryOrInvalidUTF8(rawOut)) ||
		(len(rawErr) > 0 && dlp.IsBinaryOrInvalidUTF8(rawErr)) {
		return finalizedOutput{omitted: true}
	}

	outStr := string(rawOut)
	errStr := string(rawErr)
	var mergedSummary dlp.Summary

	if dlpEng != nil {
		if len(rawOut) > 0 {
			res := dlpEng.ScanBytes(rawOut)
			outStr = res.Redacted
			mergedSummary.Merge(res.Summary)
		}
		if len(rawErr) > 0 {
			res := dlpEng.ScanBytes(rawErr)
			errStr = res.Redacted
			mergedSummary.Merge(res.Summary)
		}
	}

	outStr = scrubHostPaths(outStr, hostPaths)
	errStr = scrubHostPaths(errStr, hostPaths)

	if len(outStr)+len(errStr) > c.budget {
		return finalizedOutput{
			omitted:    true,
			dlpSummary: mergedSummary,
		}
	}

	return finalizedOutput{
		stdout:     outStr,
		stderr:     errStr,
		omitted:    false,
		dlpSummary: mergedSummary,
	}
}

// scrubHostPaths 隐藏输出中的宿主绝对路径（按长度降序替换，同时覆盖斜杠与反斜杠形式）。
func scrubHostPaths(text string, hostPaths []string) string {
	if text == "" || len(hostPaths) == 0 {
		return text
	}
	cleaned := make([]string, 0, len(hostPaths)*2)
	seen := make(map[string]struct{})
	for _, p := range hostPaths {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || p == "." || p == string(filepath.Separator) {
			continue
		}
		variants := []string{p}
		slashed := filepath.ToSlash(p)
		if slashed != p {
			variants = append(variants, slashed)
		}
		for _, v := range variants {
			key := v
			if runtime.GOOS == "windows" {
				key = strings.ToLower(v)
			}
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				cleaned = append(cleaned, v)
			}
		}
	}
	sort.Slice(cleaned, func(i, j int) bool {
		return len(cleaned[i]) > len(cleaned[j])
	})

	out := text
	for _, p := range cleaned {
		if runtime.GOOS == "windows" {
			out = replaceAllFold(out, p, "<host_path>")
		} else {
			out = strings.ReplaceAll(out, p, "<host_path>")
		}
	}
	return out
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func replaceAllFold(s, old, repl string) string {
	if old == "" || s == "" {
		return s
	}
	// 仅在纯 ASCII 场景使用字节索引快路径，避免混合变长 Unicode 大小写折叠导致字节偏移错位。
	if isASCIIString(s) && isASCIIString(old) {
		lowerS := strings.ToLower(s)
		lowerOld := strings.ToLower(old)
		idx := strings.Index(lowerS, lowerOld)
		if idx < 0 {
			return s
		}
		var b strings.Builder
		b.Grow(len(s))
		pos := 0
		for {
			b.WriteString(s[pos : pos+idx])
			b.WriteString(repl)
			pos += idx + len(old)
			next := strings.Index(lowerS[pos:], lowerOld)
			if next < 0 {
				b.WriteString(s[pos:])
				return b.String()
			}
			idx = next
		}
	}
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(old))
	if err != nil {
		return strings.ReplaceAll(s, old, repl)
	}
	return re.ReplaceAllLiteralString(s, repl)
}
