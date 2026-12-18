package gui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
)

// stringListField 表示结构化的字符串列表输入状态：
// Items 为已添加的真实列表条目；Draft 为当前输入框中尚未提交的草稿文本。
type stringListField struct {
	Items []string
	Draft string
}

// Set 用快照切片重置列表状态并清空未提交草稿。
func (f *stringListField) Set(items []string) {
	f.Items = cleanStringSlice(items)
	f.Draft = ""
}

// Reset 清空全部已添加条目与未提交草稿。
func (f *stringListField) Reset() {
	f.Items = nil
	f.Draft = ""
}

// AddOne 添加单个精确条目（不做分隔符拆分），自动去首尾空白并去重。
func (f *stringListField) AddOne(item string) bool {
	s := strings.TrimSpace(item)
	if s == "" || slices.Contains(f.Items, s) {
		return false
	}
	f.Items = append(f.Items, s)
	return true
}

// AddRaw 解析输入文本（支持多行，按 splitComma 决定是否按逗号/分号拆分）并逐条去重追加。
func (f *stringListField) AddRaw(raw string, splitComma bool) int {
	tokens := parseListTokens(raw, splitComma)
	added := 0
	for _, tok := range tokens {
		if !slices.Contains(f.Items, tok) {
			f.Items = append(f.Items, tok)
			added++
		}
	}
	return added
}

// CommitDraft 将当前输入框中的草稿提交为列表条目并清空输入框。
func (f *stringListField) CommitDraft(splitComma bool) int {
	added := f.AddRaw(f.Draft, splitComma)
	if strings.TrimSpace(f.Draft) != "" {
		f.Draft = ""
	}
	return added
}

// RemoveAt 按索引移除单个列表条目。
func (f *stringListField) RemoveAt(idx int) {
	if idx < 0 || idx >= len(f.Items) {
		return
	}
	f.Items = slices.Delete(f.Items, idx, idx+1)
}

// Effective 返回包含已提交条目与未提交草稿的完整列表副本。
// 用于脏检查与保存提交，避免用户在输入框输入后忘记按回车而静默丢失修改。
func (f *stringListField) Effective(splitComma bool) []string {
	out := make([]string, 0, len(f.Items)+1)
	for _, item := range f.Items {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	for _, tok := range parseListTokens(f.Draft, splitComma) {
		if !slices.Contains(out, tok) {
			out = append(out, tok)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseListTokens(raw string, splitComma bool) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var replacer *strings.Replacer
	if splitComma {
		replacer = strings.NewReplacer("\r\n", "\n", "\r", "\n", ",", "\n", "，", "\n", ";", "\n", "；", "\n")
	} else {
		replacer = strings.NewReplacer("\r\n", "\n", "\r", "\n")
	}
	var out []string
	for _, part := range strings.Split(replacer.Replace(raw), "\n") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func shouldSplitPaste(text string, splitComma bool) bool {
	if strings.ContainsAny(text, "\r\n") {
		return true
	}
	if splitComma && strings.ContainsAny(text, ",，;；") {
		return true
	}
	return false
}

type listEditorLayout uint8

const (
	// listLayoutTags 以流式可移除 Tag 芯片展示条目，适合规则、glob、Scope、Host、工具名等短中条目。
	listLayoutTags listEditorLayout = iota
	// listLayoutRows 以紧凑垂直列表行展示条目，适合文件系统目录、长 URL 等较长条目。
	listLayoutRows
)

type listEditorSpec struct {
	ID          string
	InputLabel  string
	Placeholder string
	Tone        pillTone
	Layout      listEditorLayout
	Mono        bool
	SplitComma  bool
	Suggestions []string
	ExtraAction func()
}

func pillToneColors(p paletteTokens, tone pillTone) (bg, fg, border, removeHover gfx.Color) {
	bg, fg = p.Theme.Secondary, p.Theme.SecondaryForeground
	border = p.Hairline
	removeHover = p.NavHoverBg
	switch tone {
	case pillSuccess:
		bg, fg = p.SuccessSoftBg, p.Theme.Success
		border = p.Theme.Success.WithAlpha(0.26)
		removeHover = p.Theme.Success.WithAlpha(0.18)
	case pillWarning:
		bg, fg = p.WarningSoftBg, p.Theme.Warning
		border = p.Theme.Warning.WithAlpha(0.28)
		removeHover = p.Theme.Warning.WithAlpha(0.18)
	case pillDanger:
		bg, fg = p.DangerSoftBg, p.Theme.Danger
		border = p.Theme.Danger.WithAlpha(0.26)
		removeHover = p.Theme.Danger.WithAlpha(0.18)
	case pillPrimary:
		bg, fg = p.PrimarySoftBg, p.Theme.Primary
		border = p.Theme.Primary.WithAlpha(0.26)
		removeHover = p.Theme.Primary.WithAlpha(0.18)
	}
	return bg, fg, border, removeHover
}

// renderStringListEditor 渲染结构化列表/Tag 编辑器：
// 支持可视化条目管理、点击 × 移除、回车/按钮添加、批量粘贴自动拆分与可选快捷建议芯片。
func renderStringListEditor(p paletteTokens, field *stringListField, spec listEditorSpec) {
	bg, fg, border, removeHover := pillToneColors(p, spec.Tone)

	ui.Column().FillWidth().Gap(5).Children(func() {
		// 1. 已添加条目列表（Tag 芯片流 或 垂直列表行）
		if len(field.Items) > 0 {
			removeIdx := -1
			if spec.Layout == listLayoutRows {
				ui.Column().FillWidth().Gap(4).Children(func() {
					for i, item := range field.Items {
						idx := i
						val := item
						ui.Key(fmt.Sprintf("%s:row:%d:%s", spec.ID, idx, val))
						ui.Row().FillWidth().PadLeft(10).PadRight(6).PadY(5).Gap(8).Items(ui.Center).
							Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
							dotColor := p.Theme.MutedForeground
							if spec.Tone != pillNeutral {
								dotColor = fg
							}
							ui.Row().Size(6, 6).Radius(3).Background(dotColor).Shrink(0)
							ui.Column().Grow(1).Basis(0).Children(func() {
								if spec.Mono {
									monoWrap(val).FontSize(12).Color(p.Theme.Foreground)
								} else {
									wrapBody(val).FontSize(12).Color(p.Theme.Foreground)
								}
							})
							rmBtn := ui.ButtonBase(tr("list.remove_aria")).Size(22, 22).Radius(4).
								Items(ui.Center).Justify(ui.Center).Shrink(0).
								Hover(ui.Look{}.Background(p.DangerSoftBg)).
								Tooltip(tr("list.remove_tip")).
								Children(func() {
									ui.Icon(iconClose).Size(12, 12).Color(p.Theme.MutedForeground)
								})
							if rmBtn.Clicked() {
								removeIdx = idx
							}
						})
					}
				})
			} else {
				ui.Flow().FillWidth().Gap(5).LineGap(5).Children(func() {
					for i, item := range field.Items {
						idx := i
						val := item
						ui.Key(fmt.Sprintf("%s:tag:%d:%s", spec.ID, idx, val))
						ui.Row().PadLeft(8).PadRight(3).PadY(2).Gap(4).Items(ui.Center).
							Radius(gfx.RadiusFull).Background(bg).Border(1, border).Shrink(0).Children(func() {
							txt := ui.Text(val).FontSize(11.5).Weight(gfx.WeightMedium).Color(fg)
							if spec.Mono {
								txt.Mono()
							}
							rmBtn := ui.ButtonBase(tr("list.remove_aria")).Size(18, 18).Radius(gfx.RadiusFull).
								Items(ui.Center).Justify(ui.Center).Shrink(0).
								Hover(ui.Look{}.Background(removeHover)).
								Tooltip(tr("list.remove_tip")).
								Children(func() {
									ui.Icon(iconClose).Size(10, 10).Color(fg)
								})
							if rmBtn.Clicked() {
								removeIdx = idx
							}
						})
					}
				})
			}
			if removeIdx >= 0 {
				field.RemoveAt(removeIdx)
			}
		}

		// 2. 新增输入行（回车添加 / 批量粘贴自动拆分 / 紧凑 + 图标按钮 / 可选附加操作）
		ui.Row().FillWidth().Gap(5).Items(ui.Center).Children(func() {
			tf := ui.TextField(&field.Draft, spec.InputLabel, spec.Placeholder).
				Grow(1).Basis(0).
				OnPaste(func(text string) bool {
					if shouldSplitPaste(text, spec.SplitComma) {
						field.AddRaw(text, spec.SplitComma)
						return true
					}
					return false
				})
			if tf.Submitted() {
				field.CommitDraft(spec.SplitComma)
			}
			canAdd := strings.TrimSpace(field.Draft) != ""
			addBg, addBorder, addIcon, addHover := p.CodeBg, p.Hairline, p.Theme.MutedForeground, p.CodeBg
			if canAdd {
				addBg = p.PrimarySoftBg
				addBorder = p.Theme.Primary.WithAlpha(0.35)
				addIcon = p.Theme.Primary
				addHover = p.Theme.Primary.WithAlpha(0.18)
			}
			addBtn := ui.ButtonBase(tr("list.add_btn")).Size(30, 30).Radius(6).
				Items(ui.Center).Justify(ui.Center).Shrink(0).
				Background(addBg).Border(1, addBorder).
				Hover(ui.Look{}.Background(addHover)).
				Disabled(!canAdd).
				Tooltip(tr("list.add_tip")).
				Children(func() {
					ui.Icon(iconPlus).Size(14, 14).Color(addIcon)
				})
			if addBtn.Clicked() {
				field.CommitDraft(spec.SplitComma)
			}
			if spec.ExtraAction != nil {
				spec.ExtraAction()
			}
		})

		// 3. 可选快捷建议芯片（仅展示尚未添加的预设值，一键加入）
		if len(spec.Suggestions) > 0 {
			var avail []string
			for _, sug := range spec.Suggestions {
				if !slices.Contains(field.Items, sug) {
					avail = append(avail, sug)
				}
			}
			if len(avail) > 0 {
				ui.Flow().FillWidth().Gap(6).LineGap(4).Items(ui.Center).Children(func() {
					ui.Text(tr("list.quick_add")).FontSize(11).Muted()
					for _, sug := range avail {
						s := sug
						ui.Key(fmt.Sprintf("%s:sug:%s", spec.ID, s))
						btn := ui.ButtonBase(s).PadX(7).PadY(2).Gap(4).Items(ui.Center).
							Radius(gfx.RadiusFull).Background(p.CodeBg).Border(1, p.Hairline).Shrink(0).
							Hover(ui.Look{}.Background(p.NavHoverBg)).
							Children(func() {
								ui.Icon(iconPlus).Size(10, 10).Color(p.Theme.MutedForeground)
								txt := ui.Text(s).FontSize(11).Color(p.Theme.MutedForeground)
								if spec.Mono {
									txt.Mono()
								}
							})
						if btn.Clicked() {
							field.AddOne(s)
						}
					}
				})
			}
		}
	})
}
