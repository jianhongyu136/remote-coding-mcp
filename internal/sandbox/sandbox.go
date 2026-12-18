package sandbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

var (
	// ErrPermissionDenied 统一用于黑名单、越界、符号链接逃逸等访问拒绝。
	ErrPermissionDenied = errors.New("permission denied")
	// ErrInvalidPath 表示路径格式非法（空路径、NUL、绝对路径、盘符、UNC、ADS、设备名、..）。
	ErrInvalidPath = errors.New("invalid path")
	// ErrNotFound 表示目标不存在。
	ErrNotFound = errors.New("not found")
	// ErrAlreadyExists 表示新建或移动目标已存在（禁止覆盖）。
	ErrAlreadyExists = errors.New("already exists")
	// ErrNotRegularFile 表示目标不是普通文件（如目录、符号链接或特殊文件）。
	ErrNotRegularFile = errors.New("not a regular file")
	// ErrNotDirectory 表示目标不是目录。
	ErrNotDirectory = errors.New("not a directory")
	// ErrFileTooLarge 表示超过单文件体积上限。
	ErrFileTooLarge = errors.New("file exceeds maximum allowed size")
	// ErrCommitUncertain 表示最终提交结果无法确认，需要重读核实。
	ErrCommitUncertain = errors.New("commit outcome uncertain")
)

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// WorkspaceRoot 持有一个授权工作区的规范路径、os.Root 句柄、黑名单和同路径写锁表。
type WorkspaceRoot struct {
	ID               string
	Name             string
	ReadOnly         bool
	ImageReadEnabled bool
	AllowDelete      bool

	canonHostPath string // 仅内部使用，绝不暴露给 MCP 响应或审计
	root          *os.Root
	blacklist     *Blacklist

	lockMu    sync.Mutex
	pathLocks map[string]*pathLockEntry
}

type pathLockEntry struct {
	mu   sync.Mutex
	refs int
}

// ResolvedPath 表示通过沙箱校验的合法相对路径。
type ResolvedPath struct {
	WorkspaceID string
	RelSlash    string // 使用 '/' 分隔，目录根为 "."
	RelOS       string // 使用 filepath.FromSlash 的相对路径
	Exists      bool
	IsDir       bool
}

// OpenWorkspace 打开并校验单个工作区根句柄。
func OpenWorkspace(ws config.WorkspaceConfig, globalExtraBlacklist []string) (*WorkspaceRoot, error) {
	canon, err := config.CanonicalizeRootPath(ws.Path)
	if err != nil {
		return nil, fmt.Errorf("workspace %q: %w", ws.ID, err)
	}
	if config.IsVolumeRoot(canon) {
		return nil, fmt.Errorf("workspace %q: volume root is not allowed", ws.ID)
	}
	root, err := os.OpenRoot(canon)
	if err != nil {
		return nil, fmt.Errorf("workspace %q open root: %w", ws.ID, err)
	}
	name := strings.TrimSpace(ws.Name)
	if name == "" {
		name = ws.ID
	}
	return &WorkspaceRoot{
		ID:               ws.ID,
		Name:             name,
		ReadOnly:         ws.ReadOnly,
		ImageReadEnabled: ws.IsImageReadEnabled(),
		AllowDelete:      ws.AllowDelete,
		canonHostPath:    canon,
		root:             root,
		blacklist:        NewBlacklist(globalExtraBlacklist, ws.ExtraBlacklist),
		pathLocks:        make(map[string]*pathLockEntry),
	}, nil
}

// Close 释放 os.Root 句柄。
func (w *WorkspaceRoot) Close() error {
	if w == nil || w.root == nil {
		return nil
	}
	return w.root.Close()
}

// CanonHostPath 返回工作区规范绝对路径（仅限内部沙箱/受控命令执行使用，严禁暴露给外部响应或审计）。
func (w *WorkspaceRoot) CanonHostPath() string {
	if w == nil {
		return ""
	}
	return w.canonHostPath
}

// ResolveDirHostPath 校验工作区相对目录（必须已存在、非符号链接/联接点、不在黑名单中），并返回规范相对路径与内部宿主目录路径。
func (w *WorkspaceRoot) ResolveDirHostPath(raw string) (relSlash string, hostDir string, err error) {
	if strings.TrimSpace(raw) == "" {
		raw = "."
	}
	rp, err := w.ResolvePath(raw, ResolveOptions{
		AllowRootDot: true,
		ForWrite:     true,
		MustExist:    true,
	})
	if err != nil {
		return "", "", err
	}
	if !rp.IsDir {
		return "", "", ErrNotDirectory
	}
	if rp.RelSlash == "." {
		return ".", w.canonHostPath, nil
	}
	return rp.RelSlash, filepath.Join(w.canonHostPath, rp.RelOS), nil
}

// LockPath 取得当前工作区内规范相对路径的串行写锁（同一实例内按工作区+规范路径串行协调修改）。
func (w *WorkspaceRoot) LockPath(relSlash string) func() {
	key := lockKey(relSlash)
	w.lockMu.Lock()
	entry, ok := w.pathLocks[key]
	if !ok {
		entry = &pathLockEntry{}
		w.pathLocks[key] = entry
	}
	entry.refs++
	w.lockMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		w.lockMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(w.pathLocks, key)
		}
		w.lockMu.Unlock()
	}
}

// LockTwoPaths 按固定规范序获取两个路径的写锁（避免并发移动死锁）。
func (w *WorkspaceRoot) LockTwoPaths(a, b string) func() {
	ka, kb := lockKey(a), lockKey(b)
	if ka == kb {
		return w.LockPath(a)
	}
	first, second := a, b
	if ka > kb {
		first, second = b, a
	}
	u1 := w.LockPath(first)
	u2 := w.LockPath(second)
	return func() {
		u2()
		u1()
	}
}

func lockKey(relSlash string) string {
	clean := strings.Trim(strings.ReplaceAll(relSlash, "\\", "/"), "/")
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

// IsBlacklisted 检查规范相对路径是否命中黑名单（含隐藏临时文件）。
func (w *WorkspaceRoot) IsBlacklisted(relSlash string) (bool, string) {
	return w.blacklist.Match(relSlash)
}

// ResolveOptions 控制路径校验规则。
type ResolveOptions struct {
	AllowRootDot bool // 仅目录查询（list_dir/find_files/search_content）允许 "."
	ForWrite     bool // 写入/创建/移动目标：严禁经过任何符号链接或目录联接点
	MustExist    bool // 要求目标必须已存在
}

// ResolvePath 执行 docs/02 第 2 节规定的五步路径与黑名单校验。
func (w *WorkspaceRoot) ResolvePath(raw string, opts ResolveOptions) (ResolvedPath, error) {
	// Step 1: 拒绝空路径、NUL、绝对路径、盘符、UNC、设备名、ADS、上跳段
	logicalSlash, err := normalizeLogicalRelPath(raw, opts.AllowRootDot)
	if err != nil {
		return ResolvedPath{}, err
	}

	// Step 2: 在访问文件内容前，对逻辑相对路径及其祖先逐段匹配黑名单
	if logicalSlash != "." {
		if hit, _ := w.blacklist.Match(logicalSlash); hit {
			return ResolvedPath{}, ErrPermissionDenied
		}
	}

	// Step 3: 拼接至选定根；检查符号链接、悬空链接与真实路径
	relOS := filepath.FromSlash(logicalSlash)
	joined := w.canonHostPath
	if logicalSlash != "." {
		joined = filepath.Join(w.canonHostPath, relOS)
	}

	// 写入或新建模式：逐段 Lstat 禁止穿过任何符号链接或目录联接点
	if opts.ForWrite && logicalSlash != "." {
		if err := w.verifyNoSymlinkSegments(logicalSlash); err != nil {
			return ResolvedPath{}, err
		}
	}

	var realTarget string
	var pendingSegments []string
	var exists bool
	var isDir bool

	linfo, lerr := os.Lstat(joined)
	if lerr == nil {
		// 目标条目存在（本身可能是 symlink/junction，EvalSymlinks 可发现悬空或越界链接）
		if isReparseOrSymlink(linfo) && opts.ForWrite {
			return ResolvedPath{}, ErrPermissionDenied
		}
		real, err := filepath.EvalSymlinks(joined)
		if err != nil {
			// 悬空链接、权限错误或无法解析一律拒绝
			return ResolvedPath{}, ErrPermissionDenied
		}
		st, err := os.Stat(real)
		if err != nil {
			return ResolvedPath{}, ErrPermissionDenied
		}
		// 仅处理普通文件和目录，拒绝设备/管道/socket 等特殊文件
		if !st.IsDir() && !st.Mode().IsRegular() {
			return ResolvedPath{}, ErrPermissionDenied
		}
		realTarget = filepath.Clean(real)
		exists = true
		isDir = st.IsDir()
	} else if errors.Is(lerr, os.ErrNotExist) {
		if opts.MustExist {
			return ResolvedPath{}, ErrNotFound
		}
		// 只有明确不存在才能向上回退寻找最近存在目录
		cur := joined
		for {
			parent := filepath.Dir(cur)
			base := filepath.Base(cur)
			pendingSegments = append([]string{base}, pendingSegments...)
			if sameHostPath(parent, w.canonHostPath) {
				realTarget = w.canonHostPath
				break
			}
			if sameHostPath(parent, cur) {
				return ResolvedPath{}, ErrPermissionDenied
			}
			pinfo, perr := os.Lstat(parent)
			if perr == nil {
				if isReparseOrSymlink(pinfo) && opts.ForWrite {
					return ResolvedPath{}, ErrPermissionDenied
				}
				realParent, err := filepath.EvalSymlinks(parent)
				if err != nil {
					return ResolvedPath{}, ErrPermissionDenied
				}
				pst, err := os.Stat(realParent)
				if err != nil || !pst.IsDir() {
					return ResolvedPath{}, ErrPermissionDenied
				}
				realTarget = filepath.Clean(realParent)
				break
			}
			if !errors.Is(perr, os.ErrNotExist) {
				return ResolvedPath{}, ErrPermissionDenied
			}
			cur = parent
		}
	} else {
		// 权限错误或其他无法确认状态一律拒绝
		return ResolvedPath{}, ErrPermissionDenied
	}

	// Step 4: 用 filepath.Rel 检查真实路径是否属于所选根，并对真实相对路径与待创建段复查黑名单
	relReal, err := filepath.Rel(w.canonHostPath, realTarget)
	if err != nil {
		return ResolvedPath{}, ErrPermissionDenied
	}
	if relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) || filepath.IsAbs(relReal) {
		return ResolvedPath{}, ErrPermissionDenied
	}
	realSlash := filepath.ToSlash(relReal)
	if realSlash == "" {
		realSlash = "."
	}
	fullRealSlash := realSlash
	if len(pendingSegments) > 0 {
		if fullRealSlash == "." {
			fullRealSlash = strings.Join(pendingSegments, "/")
		} else {
			fullRealSlash = fullRealSlash + "/" + strings.Join(pendingSegments, "/")
		}
	}
	if fullRealSlash != "." {
		if hit, _ := w.blacklist.Match(fullRealSlash); hit {
			return ResolvedPath{}, ErrPermissionDenied
		}
	}

	// Windows 路径别名防御：确认待创建/最终段不包含可疑短名或尾部点/空格
	if runtime.GOOS == "windows" && logicalSlash != "." {
		for _, seg := range strings.Split(logicalSlash, "/") {
			if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
				return ResolvedPath{}, ErrInvalidPath
			}
		}
	}

	return ResolvedPath{
		WorkspaceID: w.ID,
		RelSlash:    logicalSlash,
		RelOS:       filepath.FromSlash(logicalSlash),
		Exists:      exists,
		IsDir:       isDir,
	}, nil
}

// verifyNoSymlinkSegments 逐段通过 os.Root.Lstat（和宿主机 Lstat）确认路径中没有任何符号链接或联接点。
func (w *WorkspaceRoot) verifyNoSymlinkSegments(logicalSlash string) error {
	segs := strings.Split(logicalSlash, "/")
	curRel := ""
	for _, seg := range segs {
		if curRel == "" {
			curRel = seg
		} else {
			curRel = curRel + "/" + seg
		}
		info, err := w.root.Lstat(curRel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// 剩余待创建段尚不存在，停止检查
				return nil
			}
			return ErrPermissionDenied
		}
		if isReparseOrSymlink(info) {
			return ErrPermissionDenied
		}
	}
	return nil
}

func isReparseOrSymlink(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	// Go 在 Windows 上将目录联接点和符号链接统一映射为 ModeSymlink 或 ModeIrregular
	m := info.Mode()
	return m&os.ModeSymlink != 0 || m&os.ModeIrregular != 0
}

// normalizeLogicalRelPath 执行步骤 1 的严格相对路径规范化。
func normalizeLogicalRelPath(raw string, allowRootDot bool) (string, error) {
	if raw == "" {
		return "", ErrInvalidPath
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", ErrInvalidPath
	}
	// 拒绝 UNC / Windows 盘符 / 设备路径 / 备用数据流 (:)
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") {
		return "", ErrInvalidPath
	}
	if strings.ContainsRune(raw, ':') {
		return "", ErrInvalidPath
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return "", ErrInvalidPath
	}

	// 统一分隔符为 '/'，逐段拒绝上跳段 ".." 与 Windows 保留设备名
	unified := strings.ReplaceAll(raw, `\`, "/")
	rawSegs := strings.Split(unified, "/")
	cleanedSegs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", ErrPermissionDenied
		}
		if isReservedDeviceName(seg) {
			return "", ErrInvalidPath
		}
		cleanedSegs = append(cleanedSegs, seg)
	}

	if len(cleanedSegs) == 0 {
		if allowRootDot {
			return ".", nil
		}
		return "", ErrInvalidPath
	}
	return strings.Join(cleanedSegs, "/"), nil
}

func isReservedDeviceName(seg string) bool {
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	_, reserved := windowsReservedNames[strings.ToUpper(strings.TrimRight(base, " "))]
	return reserved
}

// DirEntry 是脱敏后的目录条目元数据（不含宿主机路径）。
type DirEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"` // "file" | "dir"
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

// StatInfo 是脱敏后的单条文件/目录元数据。
type StatInfo struct {
	Workspace string `json:"workspace"`
	Path      string `json:"path"`
	Type      string `json:"type"` // "file" | "dir"
	Size      int64  `json:"size"`
	ModTime   string `json:"mod_time"`
}

// Stat 查询文件或目录的元数据，不读取正文。
func (w *WorkspaceRoot) Stat(rawPath string, allowRootDot bool) (StatInfo, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{AllowRootDot: allowRootDot, MustExist: true})
	if err != nil {
		return StatInfo{}, err
	}
	info, err := w.root.Stat(rp.RelSlash)
	if err != nil {
		return StatInfo{}, mapRootErr(err)
	}
	typ := "file"
	if info.IsDir() {
		typ = "dir"
	} else if !info.Mode().IsRegular() {
		return StatInfo{}, ErrPermissionDenied
	}
	return StatInfo{
		Workspace: w.ID,
		Path:      rp.RelSlash,
		Type:      typ,
		Size:      info.Size(),
		ModTime:   info.ModTime().UTC().Format("2006-01-02T15:04:05Z07:00"),
	}, nil
}

// RawFileInfo 返回已规范化的工作区相对路径对应的底层 os.FileInfo（供内部同文件/纳秒级元数据快速核验，不对外暴露宿主路径）。
func (w *WorkspaceRoot) RawFileInfo(relSlash string) (os.FileInfo, error) {
	info, err := w.root.Stat(relSlash)
	if err != nil {
		return nil, mapRootErr(err)
	}
	if !info.Mode().IsRegular() {
		return nil, ErrPermissionDenied
	}
	return info, nil
}

// EntryFilter 可选用于隐藏含敏感片段的文件名（例如 DLP 文件名过滤）。
type EntryFilter func(relSlash string) bool

// ListDir 单层列出目录条目，跳过黑名单、隐藏临时文件、符号链接及 filter 返回 false 的项。
func (w *WorkspaceRoot) ListDir(rawPath string, limit int, filter EntryFilter) ([]DirEntry, bool, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return nil, false, err
	}
	if !rp.IsDir {
		return nil, false, ErrNotDirectory
	}
	f, err := w.root.Open(rp.RelSlash)
	if err != nil {
		return nil, false, mapRootErr(err)
	}
	defer f.Close()

	rawEntries, err := f.ReadDir(-1)
	if err != nil {
		return nil, false, mapRootErr(err)
	}
	sort.Slice(rawEntries, func(i, j int) bool {
		return rawEntries[i].Name() < rawEntries[j].Name()
	})

	if limit <= 0 {
		limit = 200
	}
	out := make([]DirEntry, 0, min(len(rawEntries), limit))
	truncated := false

	for _, de := range rawEntries {
		name := de.Name()
		childRel := name
		if rp.RelSlash != "." {
			childRel = rp.RelSlash + "/" + name
		}
		if hit, _ := w.blacklist.Match(childRel); hit {
			continue
		}
		if filter != nil && !filter(childRel) {
			continue
		}
		// 跳过符号链接/联接点及非常规文件（已确认非链接且已在当前合法目录内，无需重复 EvalSymlinks）
		linfo, err := w.root.Lstat(childRel)
		if err != nil || isReparseOrSymlink(linfo) {
			continue
		}
		if !linfo.IsDir() && !linfo.Mode().IsRegular() {
			continue
		}
		if len(out) >= limit {
			truncated = true
			break
		}
		typ := "file"
		if linfo.IsDir() {
			typ = "dir"
		}
		out = append(out, DirEntry{
			Name:    name,
			Path:    childRel,
			Type:    typ,
			Size:    linfo.Size(),
			ModTime: linfo.ModTime().UTC().Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	return out, truncated, nil
}

// WalkFiles 递归遍历工作区内允许访问的普通文件，不跟随目录链接，命中黑名单立即剪枝。
func (w *WorkspaceRoot) WalkFiles(rawPath string, filter EntryFilter, visit func(relSlash string, info fs.FileInfo) error) error {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{AllowRootDot: true, MustExist: true})
	if err != nil {
		return err
	}
	if !rp.IsDir {
		// 单文件直接访问
		if filter != nil && !filter(rp.RelSlash) {
			return nil
		}
		info, err := w.root.Lstat(rp.RelSlash)
		if err != nil {
			return mapRootErr(err)
		}
		if isReparseOrSymlink(info) || !info.Mode().IsRegular() {
			return nil
		}
		return visit(rp.RelSlash, info)
	}
	return w.walkDirRecursive(rp.RelSlash, filter, visit)
}

var errStopWalk = errors.New("stop walk")

// ErrStopWalk 可由 WalkFiles 回调返回以提前终止遍历。
var ErrStopWalk = errStopWalk

func (w *WorkspaceRoot) walkDirRecursive(dirRel string, filter EntryFilter, visit func(relSlash string, info fs.FileInfo) error) error {
	f, err := w.root.Open(dirRel)
	if err != nil {
		return nil // 跳过不可读子目录，不中止整个遍历
	}
	entries, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, de := range entries {
		name := de.Name()
		childRel := name
		if dirRel != "." {
			childRel = dirRel + "/" + name
		}
		if hit, _ := w.blacklist.MatchLeaf(childRel); hit {
			// 黑名单剪枝（目录则不进入）
			continue
		}
		if filter != nil && !filter(childRel) {
			continue
		}
		dt := de.Type()
		if dt&fs.ModeSymlink != 0 {
			// 遍历不跟随符号链接
			continue
		}
		// 非 Windows 上已知为普通目录且非符号链接时直接递归，避免冗余 Lstat
		if runtime.GOOS != "windows" && dt.IsDir() {
			if err := w.walkDirRecursive(childRel, filter, visit); err != nil {
				if errors.Is(err, ErrStopWalk) {
					return ErrStopWalk
				}
				return err
			}
			continue
		}
		linfo, err := w.root.Lstat(childRel)
		if err != nil || isReparseOrSymlink(linfo) {
			// 遍历不跟随符号链接或目录联接点
			continue
		}
		if linfo.IsDir() {
			if err := w.walkDirRecursive(childRel, filter, visit); err != nil {
				if errors.Is(err, ErrStopWalk) {
					return ErrStopWalk
				}
				return err
			}
			continue
		}
		if !linfo.Mode().IsRegular() {
			continue
		}
		if err := visit(childRel, linfo); err != nil {
			return err
		}
	}
	return nil
}

// ReadFileBytes 在预检大小和实际读取限额下，通过 os.Root 读取普通文件原始字节。
// 返回的错误经过净化，绝不暴露宿主机绝对路径。
func (w *WorkspaceRoot) ReadFileBytes(rawPath string, maxBytes int64) (ResolvedPath, []byte, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{MustExist: true})
	if err != nil {
		return ResolvedPath{}, nil, err
	}
	if rp.IsDir {
		return ResolvedPath{}, nil, ErrNotRegularFile
	}
	f, err := w.root.Open(rp.RelSlash)
	if err != nil {
		return ResolvedPath{}, nil, mapRootErr(err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return ResolvedPath{}, nil, mapRootErr(err)
	}
	if !info.Mode().IsRegular() {
		return ResolvedPath{}, nil, ErrNotRegularFile
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return ResolvedPath{}, nil, ErrFileTooLarge
	}

	// 读取过程中执行硬限制，防止文件在 Stat 后变大导致分配超大内存
	var data []byte
	if maxBytes > 0 {
		limited := io.LimitReader(f, maxBytes+1)
		data, err = io.ReadAll(limited)
		if err != nil {
			return ResolvedPath{}, nil, mapRootErr(err)
		}
		if int64(len(data)) > maxBytes {
			return ResolvedPath{}, nil, ErrFileTooLarge
		}
	} else {
		data, err = io.ReadAll(f)
		if err != nil {
			return ResolvedPath{}, nil, mapRootErr(err)
		}
	}
	return rp, data, nil
}

// CreateDir 按段校验并创建目录，不跟随符号链接/联接点；已存在同名目录视为成功。
func (w *WorkspaceRoot) CreateDir(rawPath string) (ResolvedPath, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{ForWrite: true})
	if err != nil {
		return ResolvedPath{}, err
	}
	segs := strings.Split(rp.RelSlash, "/")
	cur := ""
	for _, seg := range segs {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := w.root.Lstat(cur)
		if err == nil {
			if isReparseOrSymlink(info) {
				return ResolvedPath{}, ErrPermissionDenied
			}
			if !info.IsDir() {
				return ResolvedPath{}, ErrAlreadyExists
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return ResolvedPath{}, mapRootErr(err)
		}
		if err := w.root.Mkdir(cur, 0o750); err != nil {
			// 并发创建竞态复核
			if st, serr := w.root.Lstat(cur); serr == nil && !isReparseOrSymlink(st) && st.IsDir() {
				continue
			}
			return ResolvedPath{}, mapRootErr(err)
		}
	}
	rp.Exists = true
	rp.IsDir = true
	return rp, nil
}

// CreateFileExclusive 仅新建文件（使用 O_CREATE|O_EXCL 禁止覆盖），要求父目录已存在。
// 调用方应已持有 LockPath。
func (w *WorkspaceRoot) CreateFileExclusive(rawPath string, data []byte, preCommitCheck func() error) (ResolvedPath, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{ForWrite: true})
	if err != nil {
		return ResolvedPath{}, err
	}
	if rp.Exists {
		return ResolvedPath{}, ErrAlreadyExists
	}
	// 检查父目录必须已存在（docs/04: 父目录缺失时先调用 create_dir）
	parentSlash := pathDirSlash(rp.RelSlash)
	if parentSlash != "." {
		pinfo, err := w.root.Lstat(parentSlash)
		if err != nil {
			return ResolvedPath{}, mapRootErr(err)
		}
		if isReparseOrSymlink(pinfo) || !pinfo.IsDir() {
			return ResolvedPath{}, ErrPermissionDenied
		}
	}

	// 同目录隐藏临时文件写入并同步，随后硬链接/原子新建（不覆盖已有文件）
	tmpRel, err := w.writeTempFile(parentSlash, data, 0o640)
	if err != nil {
		return ResolvedPath{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = w.root.Remove(tmpRel)
		}
	}()

	// 提交前复核无符号链接并仅在提交瞬间调用一次 preCommitCheck（保证只读等待只覆盖真正提交窗口）
	if err := w.verifyNoSymlinkSegments(rp.RelSlash); err != nil {
		return ResolvedPath{}, err
	}
	if preCommitCheck != nil {
		if err := preCommitCheck(); err != nil {
			return ResolvedPath{}, err
		}
	}

	// 使用 os.Root 内 Link+Remove 实现无覆盖提交；不支持硬链接时退回 O_CREATE|O_EXCL 原子新建
	if err := w.root.Link(tmpRel, rp.RelSlash); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ResolvedPath{}, ErrAlreadyExists
		}
		f, oerr := w.root.OpenFile(rp.RelSlash, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		if oerr != nil {
			if errors.Is(oerr, os.ErrExist) {
				return ResolvedPath{}, ErrAlreadyExists
			}
			return ResolvedPath{}, mapRootErr(oerr)
		}
		if _, werr := f.Write(data); werr != nil {
			_ = f.Close()
			_ = w.root.Remove(rp.RelSlash)
			return ResolvedPath{}, mapRootErr(werr)
		}
		if serr := f.Sync(); serr != nil {
			_ = f.Close()
			_ = w.root.Remove(rp.RelSlash)
			return ResolvedPath{}, mapRootErr(serr)
		}
		if cerr := f.Close(); cerr != nil {
			return ResolvedPath{}, ErrCommitUncertain
		}
	} else {
		_ = w.root.Remove(tmpRel)
		cleanup = false
	}

	rp.Exists = true
	rp.IsDir = false
	return rp, nil
}

// ReplaceFileControlled 通过同目录隐藏临时文件受控覆盖已存在的普通文件。
// 提交前执行 preCommitCheck（用于复核只读门控、版本与身份）。调用方应已持有 LockPath。
func (w *WorkspaceRoot) ReplaceFileControlled(rawPath string, data []byte, preCommitCheck func() error) (ResolvedPath, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{ForWrite: true, MustExist: true})
	if err != nil {
		return ResolvedPath{}, err
	}
	if rp.IsDir {
		return ResolvedPath{}, ErrNotRegularFile
	}
	origInfo, err := w.root.Lstat(rp.RelSlash)
	if err != nil {
		return ResolvedPath{}, mapRootErr(err)
	}
	if isReparseOrSymlink(origInfo) || !origInfo.Mode().IsRegular() {
		return ResolvedPath{}, ErrPermissionDenied
	}

	perm := origInfo.Mode().Perm()
	if perm == 0 {
		perm = 0o640
	}
	parentSlash := pathDirSlash(rp.RelSlash)
	tmpRel, err := w.writeTempFile(parentSlash, data, perm)
	if err != nil {
		return ResolvedPath{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = w.root.Remove(tmpRel)
		}
	}()

	// 提交前重新核验目标身份、非链接状态、版本与写权限
	curInfo, err := w.root.Lstat(rp.RelSlash)
	if err != nil {
		return ResolvedPath{}, mapRootErr(err)
	}
	if isReparseOrSymlink(curInfo) || !curInfo.Mode().IsRegular() {
		return ResolvedPath{}, ErrPermissionDenied
	}
	if !os.SameFile(origInfo, curInfo) {
		return ResolvedPath{}, ErrPermissionDenied
	}
	if preCommitCheck != nil {
		if err := preCommitCheck(); err != nil {
			return ResolvedPath{}, err
		}
	}

	if err := w.root.Rename(tmpRel, rp.RelSlash); err != nil {
		// Windows 上 os.Root.Rename 在目标已存在时偶发访问拒绝/无法替换；
		// 在调用受限宿主机 MoveFileEx 前再次逐段核验路径无符号链接且目标身份一致，且绝不向外暴露宿主机路径。
		if runtime.GOOS == "windows" {
			if serr := w.verifyNoSymlinkSegments(rp.RelSlash); serr != nil {
				return ResolvedPath{}, serr
			}
			if serr := w.verifyNoSymlinkSegments(tmpRel); serr != nil {
				return ResolvedPath{}, serr
			}
			if rerr := replaceFileWindows(
				filepath.Join(w.canonHostPath, filepath.FromSlash(tmpRel)),
				filepath.Join(w.canonHostPath, rp.RelOS),
			); rerr == nil {
				cleanup = false
				return rp, nil
			}
		}
		return ResolvedPath{}, ErrCommitUncertain
	}
	cleanup = false
	return rp, nil
}

// MoveFileNoOverwrite 在同一工作区内移动普通文件，严禁覆盖已有目标。调用方应已持有 LockTwoPaths。
func (w *WorkspaceRoot) MoveFileNoOverwrite(fromRaw, toRaw string, preCommitCheck func() error) (ResolvedPath, ResolvedPath, error) {
	fromRP, err := w.ResolvePath(fromRaw, ResolveOptions{ForWrite: true, MustExist: true})
	if err != nil {
		return ResolvedPath{}, ResolvedPath{}, err
	}
	if fromRP.IsDir {
		return ResolvedPath{}, ResolvedPath{}, ErrNotRegularFile
	}
	toRP, err := w.ResolvePath(toRaw, ResolveOptions{ForWrite: true})
	if err != nil {
		return ResolvedPath{}, ResolvedPath{}, err
	}
	if toRP.Exists {
		return ResolvedPath{}, ResolvedPath{}, ErrAlreadyExists
	}
	parentSlash := pathDirSlash(toRP.RelSlash)
	if parentSlash != "." {
		pinfo, err := w.root.Lstat(parentSlash)
		if err != nil {
			return ResolvedPath{}, ResolvedPath{}, mapRootErr(err)
		}
		if isReparseOrSymlink(pinfo) || !pinfo.IsDir() {
			return ResolvedPath{}, ResolvedPath{}, ErrPermissionDenied
		}
	}

	if preCommitCheck != nil {
		if err := preCommitCheck(); err != nil {
			return ResolvedPath{}, ResolvedPath{}, err
		}
	}

	// 使用 Link + Remove 原子防覆盖移动（严禁对已存在目标静默覆盖）
	if err := w.root.Link(fromRP.RelSlash, toRP.RelSlash); err == nil {
		if rerr := w.root.Remove(fromRP.RelSlash); rerr != nil {
			return fromRP, toRP, ErrCommitUncertain
		}
		toRP.Exists = true
		return fromRP, toRP, nil
	} else if errors.Is(err, os.ErrExist) {
		return ResolvedPath{}, ResolvedPath{}, ErrAlreadyExists
	}

	// Windows 内核 MoveFileEx 不带 MOVEFILE_REPLACE_EXISTING 可实现原子无覆盖移动；
	// 在调用前再次逐段核验两端无符号链接/联接点。非 Windows 若连硬链接都不可用，则使用 O_CREATE|O_EXCL 拷贝+删除避免 Rename 覆盖竞态。
	if runtime.GOOS == "windows" {
		if serr := w.verifyNoSymlinkSegments(fromRP.RelSlash); serr != nil {
			return ResolvedPath{}, ResolvedPath{}, serr
		}
		if serr := w.verifyNoSymlinkSegments(toRP.RelSlash); serr != nil {
			return ResolvedPath{}, ResolvedPath{}, serr
		}
		if rerr := moveFileNoOverwriteWindows(
			filepath.Join(w.canonHostPath, fromRP.RelOS),
			filepath.Join(w.canonHostPath, toRP.RelOS),
		); rerr == nil {
			toRP.Exists = true
			return fromRP, toRP, nil
		} else if errors.Is(rerr, os.ErrExist) {
			return ResolvedPath{}, ResolvedPath{}, ErrAlreadyExists
		}
		return ResolvedPath{}, ResolvedPath{}, ErrCommitUncertain
	}

	// 非 Windows 兜底：通过 os.Root.OpenFile(O_CREATE|O_EXCL) 写入再移除源，保证绝不覆盖已有目标
	srcFile, oerr := w.root.Open(fromRP.RelSlash)
	if oerr != nil {
		return ResolvedPath{}, ResolvedPath{}, mapRootErr(oerr)
	}
	srcInfo, serr := srcFile.Stat()
	if serr != nil {
		_ = srcFile.Close()
		return ResolvedPath{}, ResolvedPath{}, mapRootErr(serr)
	}
	perm := srcInfo.Mode().Perm()
	if perm == 0 {
		perm = 0o640
	}
	dstFile, derr := w.root.OpenFile(toRP.RelSlash, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm&0o777)
	if derr != nil {
		_ = srcFile.Close()
		if errors.Is(derr, os.ErrExist) {
			return ResolvedPath{}, ResolvedPath{}, ErrAlreadyExists
		}
		return ResolvedPath{}, ResolvedPath{}, mapRootErr(derr)
	}
	if _, cerr := io.Copy(dstFile, srcFile); cerr != nil {
		_ = srcFile.Close()
		_ = dstFile.Close()
		_ = w.root.Remove(toRP.RelSlash)
		return ResolvedPath{}, ResolvedPath{}, ErrCommitUncertain
	}
	_ = srcFile.Close()
	if serr := dstFile.Sync(); serr != nil {
		_ = dstFile.Close()
		_ = w.root.Remove(toRP.RelSlash)
		return ResolvedPath{}, ResolvedPath{}, ErrCommitUncertain
	}
	copied, statErr := dstFile.Stat()
	if cerr := dstFile.Close(); cerr != nil || statErr != nil {
		return ResolvedPath{}, ResolvedPath{}, ErrCommitUncertain
	}
	if err := w.finishCopiedMove(fromRP.RelSlash, toRP.RelSlash, srcInfo, copied); err != nil {
		return fromRP, toRP, err
	}
	toRP.Exists = true
	return fromRP, toRP, nil
}

// finishCopiedMove 在慢速跨卷复制完成后复核两端。只删除移入临时路径并再次确认
// 身份的旧文件，避免在最后一次检查后删除编辑器原子保存到原路径的新版本。
func (w *WorkspaceRoot) finishCopiedMove(src, dst string, original, copied os.FileInfo) error {
	unchanged := func(rel string, want os.FileInfo) bool {
		got, err := w.root.Lstat(rel)
		return err == nil && os.SameFile(got, want) && got.Size() == want.Size() && got.ModTime().Equal(want.ModTime())
	}
	if copied.Size() != original.Size() || !unchanged(src, original) || !unchanged(dst, copied) {
		return ErrCommitUncertain
	}
	staged, err := w.writeTempFile(pathDirSlash(src), nil, 0o600)
	if err != nil {
		return ErrCommitUncertain
	}
	if err := w.root.Rename(src, staged); err != nil {
		_ = w.root.Remove(staged)
		return ErrCommitUncertain
	}
	if !unchanged(staged, original) || !unchanged(dst, copied) {
		// 原路径若已有新的保存，不覆盖，保留同目录临时副本以便恢复。
		if err := w.root.Link(staged, src); err == nil {
			_ = w.root.Remove(staged)
		}
		return ErrCommitUncertain
	}
	if err := w.root.Remove(staged); err != nil {
		return ErrCommitUncertain
	}
	return nil
}

// DeleteFile 删除单个普通文件（禁止目录与工作区根）。调用方应已持有 LockPath。
func (w *WorkspaceRoot) DeleteFile(rawPath string, preCommitCheck func() error) (ResolvedPath, error) {
	rp, err := w.ResolvePath(rawPath, ResolveOptions{ForWrite: true, MustExist: true})
	if err != nil {
		return ResolvedPath{}, err
	}
	if rp.RelSlash == "." || rp.IsDir {
		return ResolvedPath{}, ErrNotRegularFile
	}
	info, err := w.root.Lstat(rp.RelSlash)
	if err != nil {
		return ResolvedPath{}, mapRootErr(err)
	}
	if isReparseOrSymlink(info) || !info.Mode().IsRegular() {
		return ResolvedPath{}, ErrPermissionDenied
	}
	if preCommitCheck != nil {
		if err := preCommitCheck(); err != nil {
			return ResolvedPath{}, err
		}
	}
	if err := w.root.Remove(rp.RelSlash); err != nil {
		return ResolvedPath{}, mapRootErr(err)
	}
	return rp, nil
}

func (w *WorkspaceRoot) writeTempFile(parentSlash string, data []byte, perm os.FileMode) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	name := TempFilePrefix + hex.EncodeToString(rnd[:])
	tmpRel := name
	if parentSlash != "." && parentSlash != "" {
		tmpRel = parentSlash + "/" + name
	}
	f, err := w.root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm&0o777)
	if err != nil {
		return "", mapRootErr(err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = w.root.Remove(tmpRel)
		return "", ErrCommitUncertain
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = w.root.Remove(tmpRel)
		return "", ErrCommitUncertain
	}
	if err := f.Close(); err != nil {
		_ = w.root.Remove(tmpRel)
		return "", ErrCommitUncertain
	}
	return tmpRel, nil
}

func pathDirSlash(relSlash string) string {
	idx := strings.LastIndexByte(relSlash, '/')
	if idx < 0 {
		return "."
	}
	return relSlash[:idx]
}

func sameHostPath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func mapRootErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if errors.Is(err, os.ErrExist) {
		return ErrAlreadyExists
	}
	if errors.Is(err, os.ErrPermission) {
		return ErrPermissionDenied
	}
	// 屏蔽底层 os.PathError 中的宿主机路径，统一归口为受控错误
	return ErrPermissionDenied
}
