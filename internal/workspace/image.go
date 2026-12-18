package workspace

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math"
	"path"
	"strings"

	"golang.org/x/image/draw"
	"golang.org/x/image/webp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/editing"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
)

// ReadImageResult 返回经过安全校验、缩放、去元数据重编码后的 MCP 图片载荷。
type ReadImageResult struct {
	Workspace      string `json:"workspace"`
	Path           string `json:"path"`
	MIMEType       string `json:"mime_type"`
	Data           []byte `json:"-"`
	OriginalWidth  int    `json:"original_width"`
	OriginalHeight int    `json:"original_height"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	Bytes          int    `json:"bytes"`
	Warning        string `json:"warning"`
}

// ReadImage 执行 docs/04 与 docs/05 的图片安全读取流程：
// - 工作区显式授权检查 + 黑名单/沙箱检查
// - 输入体积（15 MiB）、文件签名、SVG 拒绝（引导走 read_file）、尺寸与 3,600 万像素预检
// - 每实例同时仅解码一张（s.imageMu）
// - 支持 PNG/JPEG/WebP/GIF（动图仅首帧），等比缩放、剥离原始元数据并重编码为 PNG 或 JPEG <= 1.5 MiB
func (s *Service) ReadImage(wsID, rawPath string, maxDimension int, format string) (*ReadImageResult, string, error) {
	ws, err := s.selectWorkspace(wsID)
	if err != nil {
		return nil, "", err
	}
	if !ws.ImageReadEnabled {
		return nil, "", &ToolError{Code: CodeFeatureDisabled, Message: "read_image is not enabled for this workspace"}
	}

	rpCheck, err := ws.ResolvePath(rawPath, sandbox.ResolveOptions{MustExist: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if !s.safeNameFilter(rpCheck.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}
	rp, raw, err := ws.ReadFileBytes(rpCheck.RelSlash, s.cfg.Media.MaxSourceBytes)
	if err != nil {
		if err == sandbox.ErrFileTooLarge {
			return nil, "", &ToolError{Code: CodeMediaLimitExceeded, Message: "image exceeds max_source_bytes limit"}
		}
		return nil, "", mapSandboxErr(err)
	}

	// 1-2. 识别真实文件签名并预检尺寸与像素总量（<= 36,000,000）—— 在分配像素缓冲区前执行
	srcKind, _, err := validateImageHeader(raw, s.cfg.Media.MaxPixels, false)
	if err != nil {
		return nil, rp.RelSlash, err
	}

	// 3. 确定目标编码格式（png 或 jpeg）与目标最长边
	outFormat := strings.ToLower(strings.TrimSpace(format))
	if outFormat == "" {
		if srcKind == "jpeg" {
			outFormat = "jpeg"
		} else {
			outFormat = "png"
		}
	}
	if outFormat == "jpg" {
		outFormat = "jpeg"
	}
	if outFormat != "png" && outFormat != "jpeg" {
		return nil, rp.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "output format must be png or jpeg"}
	}

	if maxDimension <= 0 {
		maxDimension = s.cfg.Media.DefaultMaxDimension
	}
	if maxDimension > s.cfg.Media.DefaultMaxDimension {
		maxDimension = s.cfg.Media.DefaultMaxDimension
	}

	// 4. 每实例串行单图解码与缩放重编码（剥离 EXIF/GPS/文本块等一切原始元数据）
	s.imageMu.Lock()
	defer s.imageMu.Unlock()

	img, err := decodeImageSingleFrame(srcKind, raw)
	if err != nil {
		return nil, rp.RelSlash, &ToolError{Code: CodeUnsupportedMedia, Message: "failed to decode image"}
	}

	origW := img.Bounds().Dx()
	origH := img.Bounds().Dy()
	if origW <= 0 || origH <= 0 || int64(origW)*int64(origH) > s.cfg.Media.MaxPixels {
		return nil, rp.RelSlash, &ToolError{Code: CodeMediaLimitExceeded, Message: "decoded image exceeds max_pixels limit"}
	}
	resized := resizeProportional(img, maxDimension)

	encoded, mimeType, err := encodeWithinLimit(resized, outFormat, s.cfg.Media.MaxOutputBytes)
	if err != nil {
		return nil, rp.RelSlash, err
	}

	return &ReadImageResult{
		Workspace:      ws.ID,
		Path:           rp.RelSlash,
		MIMEType:       mimeType,
		Data:           encoded,
		OriginalWidth:  origW,
		OriginalHeight: origH,
		Width:          resized.Bounds().Dx(),
		Height:         resized.Bounds().Dy(),
		Bytes:          len(encoded),
		Warning:        "Image pixels are not text-scanned by DLP and may contain sensitive information (media_unscanned).",
	}, rp.RelSlash, nil
}

// WriteImageRequest 描述 write_image 写入请求。
type WriteImageRequest struct {
	Workspace     string
	Path          string
	ContentBase64 string
	Overwrite     bool
}

// WriteImageResult 返回 write_image 结果。
type WriteImageResult struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	MIMEType  string `json:"mime_type"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Bytes     int    `json:"bytes"`
	Overwrote bool   `json:"overwrote,omitempty"`
}

// WriteImage 将 Base64 编码的合法图片（PNG/JPEG/WebP/GIF）安全写入工作区：
// - 校验沙箱/黑名单/只读状态、文件体积、真实魔数签名、扩展名一致性、像素上限与完整解码合法性
// - SVG 拒绝（引导走 write_file）
// - 默认禁止覆盖已有文件（overwrite=false）；设置 overwrite=true 时拒绝覆盖含受保护 DLP 内容的文本文件
func (s *Service) WriteImage(ctx context.Context, req WriteImageRequest) (*WriteImageResult, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	ws, err := s.selectWorkspace(req.Workspace)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkWritable(ws); err != nil {
		return nil, "", err
	}
	rpCheck, err := ws.ResolvePath(req.Path, sandbox.ResolveOptions{ForWrite: true})
	if err != nil {
		return nil, "", mapSandboxErr(err)
	}
	if !s.safeNameFilter(rpCheck.RelSlash) {
		return nil, "", &ToolError{Code: CodePermissionDenied, Message: "permission denied"}
	}

	raw, err := decodeImageBase64(req.ContentBase64, s.cfg.Media.MaxSourceBytes)
	if err != nil {
		return nil, rpCheck.RelSlash, err
	}

	srcKind, cfgImg, err := validateImageHeader(raw, s.cfg.Media.MaxPixels, true)
	if err != nil {
		return nil, rpCheck.RelSlash, err
	}
	ext := strings.ToLower(path.Ext(rpCheck.RelSlash))
	if !imageExtMatchesKind(ext, srcKind) {
		return nil, rpCheck.RelSlash, &ToolError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("file extension %q does not match detected image format %q", ext, srcKind),
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, rpCheck.RelSlash, err
	}

	// 完整解码验证图像正文合法性（受单实例解码锁保护，防止损坏/截断文件落盘）
	s.imageMu.Lock()
	img, decErr := decodeImageSingleFrame(srcKind, raw)
	s.imageMu.Unlock()
	if decErr != nil {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeUnsupportedMedia, Message: "failed to decode image body"}
	}
	decW := img.Bounds().Dx()
	decH := img.Bounds().Dy()
	if decW <= 0 || decH <= 0 || int64(decW)*int64(decH) > s.cfg.Media.MaxPixels {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeMediaLimitExceeded, Message: "decoded image exceeds max_pixels limit"}
	}

	unlock := ws.LockPath(rpCheck.RelSlash)
	defer unlock()

	curRP, cerr := ws.ResolvePath(rpCheck.RelSlash, sandbox.ResolveOptions{ForWrite: true})
	if cerr != nil {
		return nil, rpCheck.RelSlash, mapSandboxErr(cerr)
	}
	if curRP.IsDir {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeInvalidParams, Message: "destination path is a directory"}
	}
	if curRP.Exists && !req.Overwrite {
		return nil, rpCheck.RelSlash, &ToolError{Code: CodeAlreadyExists, Message: "file already exists; set overwrite=true to replace"}
	}
	if curRP.Exists {
		// 禁止借 overwrite=true 覆盖含受保护 DLP 内容的文本文件
		if _, existingRaw, rerr := ws.ReadFileBytes(rpCheck.RelSlash, s.cfg.Security.MaxFileBytes); rerr == nil {
			if !dlp.IsBinaryOrInvalidUTF8(existingRaw) && len(s.scanFileOnce(existingRaw).Spans) > 0 {
				return nil, rpCheck.RelSlash, &editing.Error{
					Code:    editing.CodeProtectedContent,
					Message: "overwriting a file containing protected content is forbidden",
				}
			}
		} else if !errors.Is(rerr, sandbox.ErrFileTooLarge) {
			return nil, rpCheck.RelSlash, mapSandboxErr(rerr)
		}
	}

	var doneCommit func()
	preCheck := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.checkWritable(ws); err != nil {
			return err
		}
		var gerr error
		doneCommit, gerr = s.beginCommitGate(ws)
		return gerr
	}

	var (
		rp        sandbox.ResolvedPath
		overwrote bool
	)
	if curRP.Exists {
		rp, err = ws.ReplaceFileControlled(rpCheck.RelSlash, raw, preCheck)
		overwrote = true
	} else {
		rp, err = ws.CreateFileExclusive(rpCheck.RelSlash, raw, preCheck)
	}
	if doneCommit != nil {
		doneCommit()
	}
	if err != nil {
		return nil, rpCheck.RelSlash, mapSandboxErr(err)
	}
	s.commitCalls.Add(1)

	return &WriteImageResult{
		Workspace: ws.ID,
		Path:      rp.RelSlash,
		MIMEType:  imageMIMEType(srcKind),
		Width:     cfgImg.Width,
		Height:    cfgImg.Height,
		Bytes:     len(raw),
		Overwrote: overwrote,
	}, rp.RelSlash, nil
}

func validateImageHeader(raw []byte, maxPixels int64, forWrite bool) (string, image.Config, error) {
	srcKind, err := sniffImageSignature(raw, forWrite)
	if err != nil {
		return "", image.Config{}, err
	}
	cfgImg, err := decodeImageConfig(srcKind, raw)
	if err != nil {
		return "", image.Config{}, &ToolError{Code: CodeUnsupportedMedia, Message: "invalid or corrupted image header"}
	}
	if cfgImg.Width <= 0 || cfgImg.Height <= 0 {
		return "", image.Config{}, &ToolError{Code: CodeUnsupportedMedia, Message: "invalid image dimensions"}
	}
	pixels := int64(cfgImg.Width) * int64(cfgImg.Height)
	if pixels <= 0 || pixels > maxPixels {
		return "", image.Config{}, &ToolError{Code: CodeMediaLimitExceeded, Message: fmt.Sprintf("image pixel count %d exceeds limit %d", pixels, maxPixels)}
	}
	return srcKind, cfgImg, nil
}

func decodeImageBase64(input string, maxBytes int64) ([]byte, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "content_base64 is required"}
	}
	// 兼容 data:image/...;base64, 前缀
	if strings.HasPrefix(strings.ToLower(s), "data:") {
		idx := strings.Index(s, ",")
		if idx < 0 {
			return nil, &ToolError{Code: CodeInvalidParams, Message: "invalid data URI in content_base64"}
		}
		meta := strings.ToLower(s[:idx])
		if !strings.Contains(meta, ";base64") {
			return nil, &ToolError{Code: CodeInvalidParams, Message: "data URI must be base64 encoded"}
		}
		s = s[idx+1:]
	}
	// 在分配清洗副本前做粗略长度上界预检，避免超大输入造成内存放大
	if int64(len(s)) > maxBytes*2+1024 {
		return nil, &ToolError{Code: CodeMediaLimitExceeded, Message: "image exceeds max_source_bytes limit"}
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "content_base64 is empty"}
	}
	if int64(base64.StdEncoding.DecodedLen(len(cleaned))) > maxBytes+3 {
		return nil, &ToolError{Code: CodeMediaLimitExceeded, Message: "image exceeds max_source_bytes limit"}
	}
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, &ToolError{Code: CodeInvalidParams, Message: "invalid base64 image content"}
	}
	if int64(len(raw)) > maxBytes {
		return nil, &ToolError{Code: CodeMediaLimitExceeded, Message: "image exceeds max_source_bytes limit"}
	}
	return raw, nil
}

func imageExtMatchesKind(ext, kind string) bool {
	switch kind {
	case "png":
		return ext == ".png"
	case "jpeg":
		return ext == ".jpg" || ext == ".jpeg"
	case "webp":
		return ext == ".webp"
	case "gif":
		return ext == ".gif"
	default:
		return false
	}
}

func imageMIMEType(kind string) string {
	switch kind {
	case "png":
		return "image/png"
	case "jpeg":
		return "image/jpeg"
	case "webp":
		return "image/webp"
	case "gif":
		return "image/gif"
	default:
		return "application/octet-stream"
	}
}

func sniffImageSignature(raw []byte, forWrite bool) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", &ToolError{Code: CodeUnsupportedMedia, Message: "empty image file"}
	}
	// 检查 SVG（按 docs/architecture/04 走文本工具，不作为二进制图片）
	prefix := strings.ToLower(string(trimmed[:min(len(trimmed), 256)]))
	if strings.Contains(prefix, "<svg") || (strings.HasPrefix(prefix, "<?xml") && strings.Contains(strings.ToLower(string(trimmed[:min(len(trimmed), 1024)])), "<svg")) {
		if forWrite {
			return "", &ToolError{Code: CodeUnsupportedMedia, Message: "SVG is text-based; use write_file instead of write_image"}
		}
		return "", &ToolError{Code: CodeUnsupportedMedia, Message: "SVG is text-based; use read_file instead of read_image"}
	}
	if len(raw) >= 8 && bytes.Equal(raw[:8], []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}) {
		return "png", nil
	}
	if len(raw) >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF {
		return "jpeg", nil
	}
	if len(raw) >= 6 && (bytes.Equal(raw[:6], []byte("GIF87a")) || bytes.Equal(raw[:6], []byte("GIF89a"))) {
		return "gif", nil
	}
	if len(raw) >= 12 && bytes.Equal(raw[:4], []byte("RIFF")) && bytes.Equal(raw[8:12], []byte("WEBP")) {
		return "webp", nil
	}
	return "", &ToolError{Code: CodeUnsupportedMedia, Message: "unsupported or mismatched image file signature (allowed: PNG, JPEG, WebP, GIF)"}
}

func decodeImageConfig(kind string, raw []byte) (image.Config, error) {
	r := bytes.NewReader(raw)
	switch kind {
	case "png":
		return png.DecodeConfig(r)
	case "jpeg":
		return jpeg.DecodeConfig(r)
	case "gif":
		return gif.DecodeConfig(r)
	case "webp":
		return webp.DecodeConfig(r)
	default:
		return image.Config{}, fmt.Errorf("unsupported kind %q", kind)
	}
}

func decodeImageSingleFrame(kind string, raw []byte) (image.Image, error) {
	r := bytes.NewReader(raw)
	switch kind {
	case "png":
		return png.Decode(r)
	case "jpeg":
		return jpeg.Decode(r)
	case "gif":
		// gif.Decode 仅解码首帧，不展开全部动画帧
		return gif.Decode(r)
	case "webp":
		return webp.Decode(r)
	default:
		return nil, fmt.Errorf("unsupported kind %q", kind)
	}
}

func resizeProportional(src image.Image, maxDim int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	// 始终重绘至干净的 RGBA 画布以保证任何源元数据/调色板附属信息不残留
	dstW, dstH := w, h
	if maxDim > 0 && (w > maxDim || h > maxDim) {
		if w >= h {
			dstW = maxDim
			dstH = max(1, int(math.Round(float64(h)*float64(maxDim)/float64(w))))
		} else {
			dstH = maxDim
			dstW = max(1, int(math.Round(float64(w)*float64(maxDim)/float64(h))))
		}
	}
	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, b, draw.Over, nil)
	return dst
}

func encodeWithinLimit(img image.Image, format string, maxBytes int64) ([]byte, string, error) {
	if format == "png" {
		var buf bytes.Buffer
		enc := png.Encoder{CompressionLevel: png.BestCompression}
		if err := enc.Encode(&buf, img); err != nil {
			return nil, "", &ToolError{Code: CodeUnsupportedMedia, Message: "failed to encode PNG"}
		}
		if int64(buf.Len()) <= maxBytes {
			return buf.Bytes(), "image/png", nil
		}
		return nil, "", &ToolError{Code: CodeMediaLimitExceeded, Message: fmt.Sprintf("encoded PNG size %d exceeds limit %d; try jpeg or smaller max_dimension", buf.Len(), maxBytes)}
	}

	// JPEG 尝试逐步降低质量满足体积上限，无法满足则明确拒绝
	for _, quality := range []int{85, 75, 60} {
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
			return nil, "", &ToolError{Code: CodeUnsupportedMedia, Message: "failed to encode JPEG"}
		}
		if int64(buf.Len()) <= maxBytes {
			return buf.Bytes(), "image/jpeg", nil
		}
	}
	return nil, "", &ToolError{Code: CodeMediaLimitExceeded, Message: "encoded JPEG exceeds max_output_bytes limit"}
}
