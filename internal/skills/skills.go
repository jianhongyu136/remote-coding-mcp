package skills

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/dlp"
	"github.com/jianhongyu136/remote-coding-mcp/internal/sandbox"
)

const (
	StatusActive          = "active"
	StatusPendingApproval = "pending_approval"
	StatusPausedChanged   = "paused_changed"
	StatusDisabled        = "disabled"

	SourceGlobal = "global"

	maxSkillResourcesPerSkill = 64
)

var (
	ErrSkillNotFound    = errors.New("skill not found")
	ErrSkillNotActive   = errors.New("skill is not active")
	ErrInvalidResource  = errors.New("invalid skill resource path")
	ErrResourceNotFound = errors.New("skill resource not found")
	ErrSkillTooLarge    = errors.New("skill file exceeds size limit")
	ErrSkillBinary      = errors.New("skill file must be valid UTF-8 text")

	validSkillNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

	workspaceSkillSearchRoots = []string{
		".agents/skills",
		".claude/skills",
	}
	allowedResourceDirs = map[string]bool{
		"references": true,
		"assets":     true,
		"templates":  true,
		"scripts":    true,
	}
)

// SkillSummary 描述对远端模型可见的单条已启用 Skill 摘要。
type SkillSummary struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Source      string   `json:"source"`
	WorkspaceID string   `json:"workspace_id,omitempty"`
	Resources   []string `json:"resources,omitempty"`
	ContentHash string   `json:"content_hash"`
}

// SkillRecord 描述包含审批与状态信息的完整 Skill 条目（供管理面/GUI 展示）。
type SkillRecord struct {
	SkillSummary
	Status      string `json:"status"`
	PauseReason string `json:"pause_reason,omitempty"`
}

// SkillContent 是 get_skill 返回的已脱敏 SKILL.md 正文与元数据。
type SkillContent struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Source      string      `json:"source"`
	WorkspaceID string      `json:"workspace_id,omitempty"`
	Body        string      `json:"body"`
	Resources   []string    `json:"resources,omitempty"`
	ContentHash string      `json:"content_hash"`
	DLPSummary  dlp.Summary `json:"dlp_summary"`
}

// SkillResourceContent 是 get_skill(name, resource) 返回的已脱敏附属资源文本。
type SkillResourceContent struct {
	Name        string      `json:"name"`
	Resource    string      `json:"resource"`
	Source      string      `json:"source"`
	WorkspaceID string      `json:"workspace_id,omitempty"`
	Content     string      `json:"content"`
	DLPSummary  dlp.Summary `json:"dlp_summary"`
}

type loadedSkill struct {
	record         SkillRecord
	globalDir      string // 全局 Skill 所在目录名（位于 globalRoot 内）
	wsRoot         *sandbox.WorkspaceRoot
	wsRelDir       string            // 工作区 Skill 相对路径（使用 /）
	bodyRaw        []byte
	resourceHashes map[string]string // relPath -> sha256 hex，用于 GetResource 读取前篡改校验
}

// Manager 负责发现、校验、审批锁定、DLP 脱敏与热重载 Skills。
type Manager struct {
	cfg              config.SkillsConfig
	globalDir        string
	globalBlacklist  *sandbox.Blacklist
	workspaces       map[string]*sandbox.WorkspaceRoot
	workspaceOrder   []string
	dlp              *dlp.Engine
	onCatalogChanged func()

	reloadMu         sync.Mutex
	mu               sync.RWMutex
	approvedWS       map[string]string // "<wsID>/<name>" -> sha256
	disabled         map[string]bool
	activeByName     map[string]*loadedSkill
	activeOrder      []string
	allRecords       []SkillRecord
	lastActiveDigest string
}

// NewManager 创建 Skills 管理器并立即执行首次目录扫描。
func NewManager(
	cfg config.SkillsConfig,
	defaultGlobalDir string,
	workspaces map[string]*sandbox.WorkspaceRoot,
	workspaceOrder []string,
	dlpEng *dlp.Engine,
	onCatalogChanged func(),
) *Manager {
	globalDir := strings.TrimSpace(cfg.GlobalDir)
	if globalDir == "" {
		globalDir = strings.TrimSpace(defaultGlobalDir)
	}
	approved := make(map[string]string, len(cfg.ApprovedWorkspace))
	for k, v := range cfg.ApprovedWorkspace {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(strings.ToLower(v))
		if k != "" && v != "" {
			approved[k] = v
		}
	}
	disabled := make(map[string]bool, len(cfg.DisabledSkills))
	for _, d := range cfg.DisabledSkills {
		if n := strings.ToLower(strings.TrimSpace(d)); n != "" {
			disabled[n] = true
		}
	}
	m := &Manager{
		cfg:              cfg,
		globalDir:        globalDir,
		globalBlacklist:  sandbox.NewBlacklist(nil, nil),
		workspaces:       workspaces,
		workspaceOrder:   append([]string(nil), workspaceOrder...),
		dlp:              dlpEng,
		onCatalogChanged: onCatalogChanged,
		approvedWS:       approved,
		disabled:         disabled,
		activeByName:     make(map[string]*loadedSkill),
	}
	m.Reload()
	return m
}

func (m *Manager) maxSkillBytes() int64 {
	if m.cfg.MaxSkillBytes > 0 {
		return m.cfg.MaxSkillBytes
	}
	return config.DefaultMaxSkillBytes
}

func (m *Manager) maxDescBytes() int {
	if m.cfg.MaxDescriptionBytes > 0 {
		return m.cfg.MaxDescriptionBytes
	}
	return config.DefaultSkillDescMaxBytes
}

// GlobalDir 返回当前生效的全局 Skills 目录路径。
func (m *Manager) GlobalDir() string {
	return m.globalDir
}

// Reload 重新扫描全局与工作区 Skills 目录；若对外可见列表发生变化，则触发目录变更通知。
func (m *Manager) Reload() {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()

	if !m.cfg.IsEnabled() {
		m.mu.Lock()
		changed := m.lastActiveDigest != ""
		m.activeByName = make(map[string]*loadedSkill)
		m.activeOrder = nil
		m.allRecords = nil
		m.lastActiveDigest = ""
		cb := m.onCatalogChanged
		m.mu.Unlock()
		if changed && cb != nil {
			cb()
		}
		return
	}

	m.mu.RLock()
	approvedSnapshot := make(map[string]string, len(m.approvedWS))
	for k, v := range m.approvedWS {
		approvedSnapshot[k] = v
	}
	disabledSnapshot := make(map[string]bool, len(m.disabled))
	for k, v := range m.disabled {
		disabledSnapshot[k] = v
	}
	m.mu.RUnlock()

	active := make(map[string]*loadedSkill)
	var all []SkillRecord

	// 1. 扫描全局受控 Skills 目录（操作员显式管理，默认可信）
	if m.globalDir != "" {
		for _, item := range m.scanGlobalDir() {
			nameKey := strings.ToLower(item.record.Name)
			if disabledSnapshot[nameKey] {
				item.record.Status = StatusDisabled
				all = append(all, item.record)
				continue
			}
			item.record.Status = StatusActive
			active[nameKey] = item
			all = append(all, item.record)
		}
	}

	// 2. 可选扫描工作区 Skills 目录（必须经显式哈希审批，防 Prompt Injection）
	if m.cfg.AllowWorkspace {
		for _, wsID := range m.workspaceOrder {
			wsRoot := m.workspaces[wsID]
			if wsRoot == nil {
				continue
			}
			for _, item := range m.scanWorkspaceSkills(wsRoot) {
				approvalKey := wsID + "/" + item.record.Name
				nameKey := strings.ToLower(item.record.Name)
				if disabledSnapshot[nameKey] || disabledSnapshot[strings.ToLower(approvalKey)] {
					item.record.Status = StatusDisabled
					all = append(all, item.record)
					continue
				}
				approvedHash, ok := approvedSnapshot[approvalKey]
				switch {
				case !ok:
					item.record.Status = StatusPendingApproval
					item.record.PauseReason = "workspace skill requires explicit approval"
					all = append(all, item.record)
				case approvedHash != item.record.ContentHash:
					item.record.Status = StatusPausedChanged
					item.record.PauseReason = "workspace skill content hash changed since approval"
					all = append(all, item.record)
				default:
					// 若与全局 Skill 重名，自动加工作区前缀避免覆盖全局受控 Skill
					if _, exists := active[nameKey]; exists {
						item.record.Name = wsID + "/" + item.record.Name
						nameKey = strings.ToLower(item.record.Name)
					}
					item.record.Status = StatusActive
					active[nameKey] = item
					all = append(all, item.record)
				}
			}
		}
	}

	order := make([]string, 0, len(active))
	for k := range active {
		order = append(order, k)
	}
	sort.Strings(order)
	sort.Slice(all, func(i, j int) bool {
		if all[i].Source != all[j].Source {
			return all[i].Source < all[j].Source
		}
		return all[i].Name < all[j].Name
	})

	// 计算活跃目录摘要以决定是否推送 tools/list_changed
	h := sha256.New()
	for _, k := range order {
		s := active[k].record
		_, _ = io.WriteString(h, s.Name+"|"+s.Description+"|"+s.ContentHash+"\n")
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if len(order) == 0 {
		digest = ""
	}

	m.mu.Lock()
	changed := digest != m.lastActiveDigest
	m.activeByName = active
	m.activeOrder = order
	m.allRecords = all
	m.lastActiveDigest = digest
	cb := m.onCatalogChanged
	m.mu.Unlock()

	if changed && cb != nil {
		cb()
	}
}

// HasActiveSkills 返回当前是否至少存在一个已启用的 Skill。
func (m *Manager) HasActiveSkills() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.activeOrder) > 0
}

// ListActive 返回全部对模型可见的已启用 Skill 摘要列表（按名称排序）。
func (m *Manager) ListActive() []SkillSummary {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SkillSummary, 0, len(m.activeOrder))
	for _, k := range m.activeOrder {
		rec := m.activeByName[k].record.SkillSummary
		rec.Resources = append([]string(nil), rec.Resources...)
		out = append(out, rec)
	}
	return out
}

// ListAll 返回包含待审批、已暂停与已停用条目在内的全部 Skill 记录。
func (m *Manager) ListAll() []SkillRecord {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SkillRecord, len(m.allRecords))
	for i, r := range m.allRecords {
		r.Resources = append([]string(nil), r.Resources...)
		out[i] = r
	}
	return out
}

// ApproveWorkspaceSkill 批准指定工作区 Skill 的当前内容哈希，并立即刷新对外目录。
func (m *Manager) ApproveWorkspaceSkill(wsID, name string) (string, error) {
	wsID = strings.TrimSpace(wsID)
	name = strings.TrimSpace(name)
	if wsID == "" || name == "" {
		return "", errors.New("workspace id and skill name are required")
	}
	name = strings.TrimPrefix(name, wsID+"/")
	m.mu.Lock()
	var foundHash string
	for _, r := range m.allRecords {
		if r.WorkspaceID == wsID && (r.Name == name || r.Name == wsID+"/"+name) {
			foundHash = r.ContentHash
			break
		}
	}
	if foundHash == "" {
		m.mu.Unlock()
		return "", ErrSkillNotFound
	}
	m.approvedWS[wsID+"/"+name] = foundHash
	m.mu.Unlock()

	m.Reload()
	return foundHash, nil
}

// RevokeWorkspaceSkill 撤销指定工作区 Skill 的批准状态并立即从目录移除。
func (m *Manager) RevokeWorkspaceSkill(wsID, name string) error {
	wsID = strings.TrimSpace(wsID)
	name = strings.TrimPrefix(strings.TrimSpace(name), wsID+"/")
	m.mu.Lock()
	delete(m.approvedWS, wsID+"/"+name)
	m.mu.Unlock()
	m.Reload()
	return nil
}

// SetDisabled 运行期禁用或重新启用指定 Skill，并立即刷新活跃目录。
func (m *Manager) SetDisabled(name string, disable bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return
	}
	m.mu.Lock()
	if disable {
		m.disabled[key] = true
	} else {
		delete(m.disabled, key)
	}
	m.mu.Unlock()
	m.Reload()
}

// SyncPolicy 用外部基线（如 GUI 放弃未保存草稿时）全量替换运行期审批表与禁用表，并立即重新扫描。
func (m *Manager) SyncPolicy(approved map[string]string, disabled []string) {
	nextApproved := make(map[string]string, len(approved))
	for k, v := range approved {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(strings.ToLower(v))
		if k != "" && v != "" {
			nextApproved[k] = v
		}
	}
	nextDisabled := make(map[string]bool, len(disabled))
	for _, d := range disabled {
		if n := strings.ToLower(strings.TrimSpace(d)); n != "" {
			nextDisabled[n] = true
		}
	}
	m.mu.Lock()
	m.approvedWS = nextApproved
	m.disabled = nextDisabled
	m.mu.Unlock()
	m.Reload()
}

// activeSkill 只复核本次请求的工作区技能。变更时再扫描目录并通知已连接客户端。
func (m *Manager) activeSkill(name string) (*loadedSkill, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	m.mu.RLock()
	item := m.activeByName[key]
	m.mu.RUnlock()
	if item == nil {
		return nil, ErrSkillNotFound
	}
	if item.wsRoot != nil {
		_, raw, err := item.wsRoot.ReadFileBytes(path.Join(item.wsRelDir, "SKILL.md"), m.maxSkillBytes())
		if err != nil || computeSkillBundleHash(raw, item.record.Resources, item.resourceHashes) != item.record.ContentHash {
			m.Reload()
			return nil, ErrSkillNotActive
		}
	}
	return item, nil
}

// GetSkill 读取指定已启用 Skill 的完整 SKILL.md 正文（已执行 DLP 脱敏）。
func (m *Manager) GetSkill(name string) (*SkillContent, error) {
	item, err := m.activeSkill(name)
	if err != nil {
		return nil, err
	}

	bodyText := string(item.bodyRaw)
	var sum dlp.Summary
	if m.dlp != nil {
		sr := m.dlp.ScanBytes(item.bodyRaw)
		bodyText = sr.Redacted
		sum = sr.Summary
	}
	return &SkillContent{
		Name:        item.record.Name,
		Description: item.record.Description,
		Source:      item.record.Source,
		WorkspaceID: item.record.WorkspaceID,
		Body:        bodyText,
		Resources:   append([]string(nil), item.record.Resources...),
		ContentHash: item.record.ContentHash,
		DLPSummary:  sum,
	}, nil
}

// GetResource 按相对路径读取已启用 Skill 目录下的附属文本资源（经由 os.Root/sandbox 防越权与 DLP 脱敏）。
func (m *Manager) GetResource(name, relPath string) (*SkillResourceContent, error) {
	cleanRel, err := validateResourceRelPath(relPath)
	if err != nil {
		return nil, err
	}
	item, err := m.activeSkill(name)
	if err != nil {
		return nil, err
	}

	// 只允许读取在扫描阶段登记过的受控资源文件
	allowed := false
	for _, r := range item.record.Resources {
		if r == cleanRel {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, ErrResourceNotFound
	}

	var raw []byte
	if item.wsRoot != nil {
		fullRel := path.Join(item.wsRelDir, cleanRel)
		_, raw, err = item.wsRoot.ReadFileBytes(fullRel, m.maxSkillBytes())
		if err != nil {
			if errors.Is(err, sandbox.ErrFileTooLarge) {
				return nil, ErrSkillTooLarge
			}
			return nil, ErrResourceNotFound
		}
		// 校验工作区附属资源内容是否与审批快照哈希一致，防止审批后文件被篡改绕过检查
		if expectedHash, hasHash := item.resourceHashes[cleanRel]; hasHash {
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != expectedHash {
				m.Reload()
				return nil, ErrSkillNotActive
			}
		}
	} else {
		raw, err = readGlobalFileContained(m.globalDir, path.Join(item.globalDir, cleanRel), m.maxSkillBytes())
		if err != nil {
			return nil, err
		}
	}
	if dlp.IsBinaryOrInvalidUTF8(raw) {
		return nil, ErrSkillBinary
	}

	content := string(raw)
	var sum dlp.Summary
	if m.dlp != nil {
		sr := m.dlp.ScanBytes(raw)
		content = sr.Redacted
		sum = sr.Summary
	}
	return &SkillResourceContent{
		Name:        item.record.Name,
		Resource:    cleanRel,
		Source:      item.record.Source,
		WorkspaceID: item.record.WorkspaceID,
		Content:     content,
		DLPSummary:  sum,
	}, nil
}

const (
	skillDescFullRunes    = 160
	skillDescCompactRunes = 60
	maxServerInstrBytes   = 1536
)

func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(r[:maxRunes])
	}
	return string(r[:maxRunes-3]) + "..."
}

func formatSkillIndexAll(prefix string, items []SkillSummary, descMaxRunes int) string {
	var b strings.Builder
	b.WriteString(prefix)
	for _, s := range items {
		desc := truncateRunes(strings.Join(strings.Fields(s.Description), " "), descMaxRunes)
		b.WriteString("- ")
		b.WriteString(s.Name)
		b.WriteString(": ")
		b.WriteString(desc)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// BuildGetSkillDescription 生成注入到 get_skill 工具描述中的渐进式披露目录，
// 使远端模型在 tools/list 阶段即可直接看到可用 Skill 名称与适用场景。
// 采用两级降级策略：完整描述（160 字符）-> 紧凑描述（60 字符）-> 紧凑条目 + 剩余技能全名兜底列表。
func (m *Manager) BuildGetSkillDescription() string {
	base := "Load full instructions (SKILL.md) or a bundled reference resource for a local skill. " +
		"Call this before executing a task that matches one of the available skills below."
	items := m.ListActive()
	if len(items) == 0 {
		return base
	}

	maxBytes := m.maxDescBytes()
	prefix := base + "\n\nAvailable skills:\n"

	// 第一级：全部技能使用完整摘要（最多 160 字符）
	if full := formatSkillIndexAll(prefix, items, skillDescFullRunes); len(full) <= maxBytes {
		return full
	}

	// 第二级：全部技能使用紧凑摘要（最多 60 字符）
	if compact := formatSkillIndexAll(prefix, items, skillDescCompactRunes); len(compact) <= maxBytes {
		return compact
	}

	// 第三级：尽可能保留前部紧凑条目，其余技能以全名列表兜底，确保模型不丢失尾部技能名
	compactLines := make([]string, len(items))
	for i, s := range items {
		desc := truncateRunes(strings.Join(strings.Fields(s.Description), " "), skillDescCompactRunes)
		compactLines[i] = fmt.Sprintf("- %s: %s\n", s.Name, desc)
	}
	const morePrefix = "More skills (call list_skills to view all): "

	tailFor := func(start int) string {
		names := make([]string, len(items)-start)
		for i := start; i < len(items); i++ {
			names[i-start] = items[i].Name
		}
		return morePrefix + strings.Join(names, ", ")
	}

	// 极端小预算连全部名称都放不下时，按预算尽可能列出技能名并附带剩余计数
	if len(prefix)+len(tailFor(0)) > maxBytes {
		var b strings.Builder
		b.WriteString(prefix)
		b.WriteString(morePrefix)
		shown := 0
		for i, s := range items {
			sep := ""
			if shown > 0 {
				sep = ", "
			}
			remaining := len(items) - i
			reserve := 0
			if remaining > 1 {
				reserve = len(fmt.Sprintf(", ... (+%d more)", remaining-1))
			}
			if b.Len()+len(sep)+len(s.Name)+reserve > maxBytes && shown > 0 {
				b.WriteString(fmt.Sprintf("%s... (+%d more)", sep, remaining))
				break
			}
			b.WriteString(sep)
			b.WriteString(s.Name)
			shown++
		}
		return b.String()
	}

	bestK := 0
	accLen := len(prefix)
	for k := 1; k < len(items); k++ {
		accLen += len(compactLines[k-1])
		if accLen+len(tailFor(k)) <= maxBytes {
			bestK = k
		} else {
			break
		}
	}

	var b strings.Builder
	b.WriteString(prefix)
	for i := 0; i < bestK; i++ {
		b.WriteString(compactLines[i])
	}
	b.WriteString(tailFor(bestK))
	return b.String()
}

// BuildServerInstructions 生成用于 MCP initialize 阶段的简要服务端指引，
// 帮助对单个工具描述进行折叠或延迟加载的客户端仍能在会话启动时感知本地可用 Skills。
func (m *Manager) BuildServerInstructions() string {
	items := m.ListActive()
	if len(items) == 0 {
		return ""
	}
	const intro = "This server provides reusable local and workspace skills for engineering workflows. " +
		"Before starting non-trivial coding, review, debugging, design, or planning tasks, check get_skill or list_skills to load any matching skill instructions. " +
		"Active skills: "

	var b strings.Builder
	b.WriteString(intro)
	shown := 0
	for i, s := range items {
		sep := ""
		if shown > 0 {
			sep = ", "
		}
		remaining := len(items) - i
		reserve := 0
		if remaining > 1 {
			reserve = len(fmt.Sprintf(", ... (+%d more)", remaining-1))
		}
		if b.Len()+len(sep)+len(s.Name)+reserve > maxServerInstrBytes && shown > 0 {
			b.WriteString(fmt.Sprintf("%s... (+%d more)", sep, remaining))
			break
		}
		b.WriteString(sep)
		b.WriteString(s.Name)
		shown++
	}
	return b.String()
}

// --- 目录扫描与解析 ---

func (m *Manager) scanGlobalDir() []*loadedSkill {
	root, err := os.OpenRoot(m.globalDir)
	if err != nil {
		return nil
	}
	defer root.Close()

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil
	}
	var out []*loadedSkill
	seen := make(map[string]bool)
	for _, e := range entries {
		if !e.IsDir() || e.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			continue
		}
		dirName := e.Name()
		if strings.HasPrefix(dirName, ".") {
			continue
		}
		raw, err := readRootFile(root, path.Join(dirName, "SKILL.md"), m.maxSkillBytes())
		if err != nil || dlp.IsBinaryOrInvalidUTF8(raw) {
			continue
		}
		meta, body, err := parseSkillMarkdown(dirName, raw)
		if err != nil {
			continue
		}
		key := strings.ToLower(meta.Name)
		if seen[key] {
			continue
		}
		seen[key] = true

		resources, resHashes, hashBytes := collectGlobalResources(root, dirName, raw, m.maxSkillBytes(), m.globalBlacklist)
		desc := m.redactInline(meta.Description)
		out = append(out, &loadedSkill{
			record: SkillRecord{
				SkillSummary: SkillSummary{
					Name:        meta.Name,
					Description: desc,
					Source:      SourceGlobal,
					Resources:   resources,
					ContentHash: hashBytes,
				},
			},
			globalDir:      dirName,
			bodyRaw:        body,
			resourceHashes: resHashes,
		})
	}
	return out
}

func (m *Manager) scanWorkspaceSkills(wsRoot *sandbox.WorkspaceRoot) []*loadedSkill {
	var out []*loadedSkill
	seen := make(map[string]bool)
	for _, base := range workspaceSkillSearchRoots {
		entries, _, err := wsRoot.ListDir(base, 128, nil)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type != "dir" || strings.HasPrefix(e.Name, ".") {
				continue
			}
			skillRelDir := path.Join(base, e.Name)
			skillFileRel := path.Join(skillRelDir, "SKILL.md")
			_, raw, err := wsRoot.ReadFileBytes(skillFileRel, m.maxSkillBytes())
			if err != nil || dlp.IsBinaryOrInvalidUTF8(raw) {
				continue
			}
			meta, body, err := parseSkillMarkdown(e.Name, raw)
			if err != nil {
				continue
			}
			key := strings.ToLower(meta.Name)
			if seen[key] {
				continue
			}
			seen[key] = true

			resources, resHashes, contentHash := collectWorkspaceResources(wsRoot, skillRelDir, raw, m.maxSkillBytes())
			desc := m.redactInline(meta.Description)
			out = append(out, &loadedSkill{
				record: SkillRecord{
					SkillSummary: SkillSummary{
						Name:        meta.Name,
						Description: desc,
						Source:      "workspace:" + wsRoot.ID,
						WorkspaceID: wsRoot.ID,
						Resources:   resources,
						ContentHash: contentHash,
					},
				},
				wsRoot:         wsRoot,
				wsRelDir:       skillRelDir,
				bodyRaw:        body,
				resourceHashes: resHashes,
			})
		}
	}
	return out
}

func (m *Manager) redactInline(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if m.dlp == nil || text == "" {
		return text
	}
	return m.dlp.ScanBytes([]byte(text)).Redacted
}

type skillFrontmatter struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

func parseSkillMarkdown(defaultName string, raw []byte) (skillFrontmatter, []byte, error) {
	// 去除可选 UTF-8 BOM
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))

	var fm skillFrontmatter
	var body []byte

	firstNL := bytes.IndexByte(normalized, '\n')
	if firstNL < 0 || string(bytes.TrimRight(normalized[:firstNL], " \t")) != "---" {
		return fm, nil, errors.New("SKILL.md must start with YAML frontmatter (---)")
	}
	rest := normalized[firstNL+1:]
	var fmBuf bytes.Buffer
	closed := false
	offset := 0
	for offset <= len(rest) {
		nl := bytes.IndexByte(rest[offset:], '\n')
		var line []byte
		var nextOffset int
		if nl < 0 {
			line = rest[offset:]
			nextOffset = len(rest)
		} else {
			line = rest[offset : offset+nl]
			nextOffset = offset + nl + 1
		}
		if string(bytes.TrimRight(line, " \t")) == "---" {
			closed = true
			body = bytes.TrimSpace(rest[nextOffset:])
			break
		}
		fmBuf.Write(line)
		fmBuf.WriteByte('\n')
		if nl < 0 {
			break
		}
		offset = nextOffset
	}
	if !closed {
		return fm, nil, errors.New("unclosed YAML frontmatter")
	}
	if err := yaml.Unmarshal(fmBuf.Bytes(), &fm); err != nil {
		return fm, nil, fmt.Errorf("invalid skill frontmatter: %w", err)
	}

	fm.Name = strings.TrimSpace(fm.Name)
	if fm.Name == "" {
		fm.Name = strings.TrimSpace(defaultName)
	}
	if !validSkillNameRe.MatchString(fm.Name) {
		return fm, nil, fmt.Errorf("invalid skill name %q", fm.Name)
	}
	fm.Description = strings.TrimSpace(fm.Description)
	if fm.Description == "" {
		return fm, nil, errors.New("skill description is required")
	}
	return fm, body, nil
}

func validateResourceRelPath(rel string) (string, error) {
	rel = strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	rel = strings.TrimPrefix(rel, "./")
	if rel == "" || strings.HasPrefix(rel, "/") {
		return "", ErrInvalidResource
	}
	cleaned := path.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", ErrInvalidResource
	}
	segs := strings.Split(cleaned, "/")
	if len(segs) < 2 || !allowedResourceDirs[strings.ToLower(segs[0])] {
		return "", ErrInvalidResource
	}
	return cleaned, nil
}

func readRootFile(root *os.Root, relSlash string, maxBytes int64) ([]byte, error) {
	info, err := root.Lstat(relSlash)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrInvalidResource
	}
	if info.Size() > maxBytes {
		return nil, ErrSkillTooLarge
	}
	f, err := root.Open(relSlash)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrSkillTooLarge
	}
	return data, nil
}

func readGlobalFileContained(globalDir, relSlash string, maxBytes int64) ([]byte, error) {
	root, err := os.OpenRoot(globalDir)
	if err != nil {
		return nil, ErrResourceNotFound
	}
	defer root.Close()
	data, err := readRootFile(root, relSlash, maxBytes)
	if err != nil {
		if errors.Is(err, ErrSkillTooLarge) {
			return nil, ErrSkillTooLarge
		}
		return nil, ErrResourceNotFound
	}
	return data, nil
}

func computeSkillBundleHash(skillRaw []byte, resources []string, fileHashes map[string]string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "rcm-skill-v1|SKILL.md|%d:", len(skillRaw))
	_, _ = h.Write(skillRaw)
	for _, r := range resources {
		_, _ = fmt.Fprintf(h, "|%d:%s|%s", len(r), r, fileHashes[r])
	}
	return hex.EncodeToString(h.Sum(nil))
}

var orderedResourceDirs = []string{"assets", "references", "scripts", "templates"}

func collectGlobalResources(root *os.Root, dirName string, skillRaw []byte, maxBytes int64, bl *sandbox.Blacklist) ([]string, map[string]string, string) {
	var resources []string
	fileHashes := make(map[string]string)
	for _, sub := range orderedResourceDirs {
		subRel := path.Join(dirName, sub)
		_ = fs.WalkDir(root.FS(), subRel, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if len(resources) >= maxSkillResourcesPerSkill {
				return fs.SkipAll
			}
			relFromSkill := strings.TrimPrefix(p, dirName+"/")
			if _, verr := validateResourceRelPath(relFromSkill); verr != nil {
				return nil
			}
			if bl != nil {
				if matched, _ := bl.Match(relFromSkill); matched {
					return nil
				}
			}
			data, rerr := readRootFile(root, p, maxBytes)
			if rerr != nil || dlp.IsBinaryOrInvalidUTF8(data) {
				return nil
			}
			sum := sha256.Sum256(data)
			fileHashes[relFromSkill] = hex.EncodeToString(sum[:])
			resources = append(resources, relFromSkill)
			return nil
		})
	}
	sort.Strings(resources)
	return resources, fileHashes, computeSkillBundleHash(skillRaw, resources, fileHashes)
}

func collectWorkspaceResources(wsRoot *sandbox.WorkspaceRoot, skillRelDir string, skillRaw []byte, maxBytes int64) ([]string, map[string]string, string) {
	var resources []string
	fileHashes := make(map[string]string)
	prefix := skillRelDir + "/"
	for _, sub := range orderedResourceDirs {
		subRel := path.Join(skillRelDir, sub)
		_ = wsRoot.WalkFiles(subRel, nil, func(relSlash string, info fs.FileInfo) error {
			if len(resources) >= maxSkillResourcesPerSkill {
				return sandbox.ErrStopWalk
			}
			if info.Size() > maxBytes {
				return nil
			}
			relFromSkill := strings.TrimPrefix(relSlash, prefix)
			if _, verr := validateResourceRelPath(relFromSkill); verr != nil {
				return nil
			}
			_, data, rerr := wsRoot.ReadFileBytes(relSlash, maxBytes)
			if rerr != nil || dlp.IsBinaryOrInvalidUTF8(data) {
				return nil
			}
			sum := sha256.Sum256(data)
			fileHashes[relFromSkill] = hex.EncodeToString(sum[:])
			resources = append(resources, relFromSkill)
			return nil
		})
	}
	sort.Strings(resources)
	return resources, fileHashes, computeSkillBundleHash(skillRaw, resources, fileHashes)
}
