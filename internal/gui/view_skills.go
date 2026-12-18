package gui

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"

	"github.com/jianhongyu136/remote-coding-mcp/internal/skills"
)

func filterAndPaginateSkills(records []skills.SkillRecord, query, filter string, page, pageSize int) ([]skills.SkillRecord, int, int, int) {
	q := strings.ToLower(strings.TrimSpace(query))
	if filter == "" {
		filter = "all"
	}

	filtered := make([]skills.SkillRecord, 0, len(records))
	for _, r := range records {
		switch filter {
		case "pending":
			if r.Status != skills.StatusPendingApproval && r.Status != skills.StatusPausedChanged {
				continue
			}
		case "active":
			if r.Status != skills.StatusActive {
				continue
			}
		case "disabled":
			if r.Status != skills.StatusDisabled {
				continue
			}
		case "global":
			if r.Source != skills.SourceGlobal {
				continue
			}
		case "workspace":
			if r.Source == skills.SourceGlobal {
				continue
			}
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(r.Name), q) &&
				!strings.Contains(strings.ToLower(r.Description), q) &&
				!strings.Contains(strings.ToLower(r.WorkspaceID), q) {
				continue
			}
		}
		filtered = append(filtered, r)
	}

	rank := func(r skills.SkillRecord) int {
		switch r.Status {
		case skills.StatusPausedChanged:
			return 0
		case skills.StatusPendingApproval:
			return 1
		case skills.StatusActive:
			return 2
		case skills.StatusDisabled:
			return 3
		default:
			return 4
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		ri, rj := rank(filtered[i]), rank(filtered[j])
		if ri != rj {
			return ri < rj
		}
		return filtered[i].Name < filtered[j].Name
	})

	return paginateSlice(filtered, page, pageSize)
}

func (v *View) renderSkills(p paletteTokens, ds dirtySummary) {
	pageHeader(tr("skills.title"), tr("skills.desc"), func() {
		if ui.Button(tr("skills.reload_btn")).Outline().Small().Tooltip(tr("skills.reload_tip")).Clicked() {
			v.runAsync(func() func() {
				_ = v.ctrl.ReloadSkills()
				return nil
			})
		}
		if ds.SkillsDirty {
			if ui.Button(tr("skills.undo_btn")).Ghost().Small().Clicked() {
				v.syncSkillsFromSnapshot(v.snap)
			}
		}
	})

	// 1. 顶部 KPI 概览卡片
	activeCount := 0
	pendingCount := 0
	var pendingWorkspace []WorkspaceSkillTarget
	for _, r := range v.snap.SkillRecords {
		switch r.Status {
		case skills.StatusActive:
			activeCount++
		case skills.StatusPendingApproval, skills.StatusPausedChanged:
			pendingCount++
			if r.WorkspaceID != "" {
				rawName := r.Name
				if strings.HasPrefix(rawName, r.WorkspaceID+"/") {
					rawName = strings.TrimPrefix(rawName, r.WorkspaceID+"/")
				}
				pendingWorkspace = append(pendingWorkspace, WorkspaceSkillTarget{WorkspaceID: r.WorkspaceID, Name: rawName})
			}
		}
	}
	pendingColor := gfx.Color{}
	if pendingCount > 0 {
		pendingColor = p.Theme.Warning
	}
	activeColor := gfx.Color{}
	if activeCount > 0 {
		activeColor = p.Theme.Success
	}
	ui.Grid(220).FillWidth().Gap(12).Children(func() {
		metricTile(p, tr("skills.kpi_active"), fmt.Sprintf("%d", activeCount), tr("skills.kpi_active_sub"), activeColor, true)
		metricTile(p, tr("skills.kpi_pending"), fmt.Sprintf("%d", pendingCount), tr("skills.kpi_pending_sub"), pendingColor, true)
		metricTile(p, tr("skills.kpi_dir"), v.snap.EffectiveSkillsDir, tr("skills.kpi_dir_sub"), gfx.Color{}, true)
	})

	// 2. 可折叠 Skills 配置卡片（默认折叠以节省垂直空间；首次进入未保存态时自动展开一次，且仍允许用户手动折叠）
	if ds.SkillsDirty && !v.skillsCfgAutoExpanded {
		v.skillsCfgExpanded = true
		v.skillsCfgAutoExpanded = true
	} else if !ds.SkillsDirty {
		v.skillsCfgAutoExpanded = false
	}
	cfgOpen := v.skillsCfgExpanded
	dirtyPanel(p, ds.SkillsDirty || ds.SectionDirty[SectionSkills], func() {
		ui.Row().FillWidth().Gap(10).Items(ui.Center).Children(func() {
			ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
				ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
					ui.Text(tr("skills.cfg_title")).FontSize(14).Weight(gfx.WeightSemibold)
					if ds.SkillsDirty {
						statusPill(p, pillWarning, tr("common.unsaved_badge"), true)
					}
					if !cfgOpen {
						stateText := tr("skills.cfg_summary_off")
						if v.skillsEnabled {
							stateText = tr("skills.cfg_summary_on")
						}
						wsText := tr("skills.cfg_summary_ws_off")
						if v.skillsAllowWorkspace {
							wsText = tr("skills.cfg_summary_ws_on")
						}
						statusPill(p, pillNeutral, stateText+" · "+wsText, false)
					}
				})
				if cfgOpen {
					wrapBody(tr("skills.cfg_desc")).FontSize(12).Muted()
				}
			})
			toggleLabel := tr("skills.cfg_expand_btn")
			if cfgOpen {
				toggleLabel = tr("skills.cfg_collapse_btn")
			}
			if ui.Button(toggleLabel).Outline().Small().Clicked() {
				v.skillsCfgExpanded = !cfgOpen
			}
		})

		if cfgOpen {
			twoColRow(12,
				func() {
					ui.Column().FillWidth().Gap(4).Children(func() {
						ui.Switch(&v.skillsEnabled, tr("skills.enable_switch"))
						wrapBody(tr("skills.enable_tip")).FontSize(11).Muted()
					})
				},
				func() {
					ui.Column().FillWidth().Gap(4).Children(func() {
						ui.Switch(&v.skillsAllowWorkspace, tr("skills.allow_ws_switch"))
						wrapBody(tr("skills.allow_ws_tip")).FontSize(11).Muted()
					})
				},
			)

			fieldGroupTip(tr("skills.global_dir_label"), tr("skills.global_dir_tip"), func() {
				ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
					ui.TextField(&v.skillsGlobalDirInput, tr("skills.global_dir_label"), v.snap.EffectiveSkillsDir).Grow(1).Basis(0)
					if ui.Button(tr("skills.browse_dir_btn")).Outline().Small().Clicked() {
						go func() {
							dir, err := app.OpenDirectory(app.OpenDirectoryOptions{
								Title: tr("skills.browse_dir_dialog"),
							})
							if err != nil || strings.TrimSpace(dir) == "" {
								return
							}
							v.postUI(func() {
								v.skillsGlobalDirInput = filepath.ToSlash(dir)
							})
						}()
					}
				})
			})

			twoColRow(12,
				func() {
					fieldGroupTip(tr("skills.max_bytes_label"), tr("skills.max_bytes_tip"), func() {
						ui.TextField(&v.skillsMaxBytesInput, "max_skill_bytes", "262144").FillWidth()
					})
				},
				func() {
					fieldGroupTip(tr("skills.max_desc_label"), tr("skills.max_desc_tip"), func() {
						ui.TextField(&v.skillsMaxDescBytesInput, "max_description_bytes", "8192").FillWidth()
					})
				},
			)
		}
	})

	// 3. 已发现 Skills 列表（搜索 + 状态/来源筛选 + 待审批置顶 + 紧凑行 + 分页）
	panel(p, func() {
		sectionHeaderRow(
			tr("skills.list_title"),
			tr("skills.list_desc"),
			func() {
				if len(pendingWorkspace) > 0 {
					targets := append([]WorkspaceSkillTarget(nil), pendingWorkspace...)
					if ui.Button(trf("skills.approve_all_pending_btn", len(targets))).Primary().Small().Tooltip(tr("skills.approve_all_pending_tip")).Clicked() {
						v.runAsync(func() func() {
							_, _ = v.ctrl.ApproveWorkspaceSkills(targets)
							return nil
						})
					}
				}
				statusPill(p, pillNeutral, trf("skills.list_count_pill", activeCount, len(v.snap.SkillRecords)), false)
			},
		)

		if len(v.snap.SkillRecords) == 0 {
			ui.Column().FillWidth().Pad(14).Gap(6).Radius(6).
				Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
				wrapBody(tr("skills.empty_title")).FontSize(13).Weight(gfx.WeightSemibold)
				wrapBody(trf("skills.empty_desc", v.snap.EffectiveSkillsDir)).FontSize(12).Muted()
			})
			return
		}

		// 搜索与筛选栏
		ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
			prevQ := v.skillsSearch
			ui.TextField(&v.skillsSearch, "skills_search", tr("skills.search_ph")).Grow(1).Basis(0)
			if v.skillsSearch != prevQ {
				v.skillsPage = 0
			}
			prevF := v.skillsFilter
			ui.Choice(&v.skillsFilter, []string{"all", "pending", "active", "disabled", "global", "workspace"}, func(f string) string {
				switch f {
				case "pending":
					return tr("skills.filter_pending")
				case "active":
					return tr("skills.filter_active")
				case "disabled":
					return tr("skills.filter_disabled")
				case "global":
					return tr("skills.filter_global")
				case "workspace":
					return tr("skills.filter_workspace")
				default:
					return tr("skills.filter_all")
				}
			})
			if v.skillsFilter != prevF {
				v.skillsPage = 0
			}
		})

		pageRecords, totalMatched, clampedPage, totalPages := filterAndPaginateSkills(
			v.snap.SkillRecords, v.skillsSearch, v.skillsFilter, v.skillsPage, v.skillsPageSize,
		)
		v.skillsPage = clampedPage

		if len(pageRecords) == 0 {
			ui.Column().FillWidth().Pad(16).Items(ui.Center).Radius(6).
				Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
				ui.Text(tr("skills.no_match")).FontSize(12).Muted()
			})
			return
		}

		for _, rec := range pageRecords {
			r := rec
			ui.Key("skill:" + r.Name + ":" + r.WorkspaceID)
			tone, statusText := skillStatusBadge(r.Status)
			srcTone := pillNeutral
			srcLabel := tr("skills.source_global")
			if r.Source != skills.SourceGlobal {
				srcTone = pillPrimary
				srcLabel = trf("skills.source_workspace", r.WorkspaceID)
			}

			// 工作区 Skill 审批键使用去掉重名前缀的原始名称
			rawName := r.Name
			if r.WorkspaceID != "" && strings.HasPrefix(rawName, r.WorkspaceID+"/") {
				rawName = strings.TrimPrefix(rawName, r.WorkspaceID+"/")
			}

			ui.Column().FillWidth().PadX(10).PadY(7).Gap(4).
				Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
				ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
					ui.Flow().Grow(1).Basis(0).Gap(6).LineGap(4).Items(ui.Center).Children(func() {
						monoWrap(r.Name).FontSize(12).Weight(gfx.WeightSemibold)
						statusPill(p, tone, statusText, true)
						statusPill(p, srcTone, srcLabel, false)
						if len(r.Resources) > 0 {
							statusPill(p, pillNeutral, trf("skills.resources_count_pill", len(r.Resources)), false)
						}
						if r.ContentHash != "" {
							shortHash := r.ContentHash
							if len(shortHash) > 8 {
								shortHash = shortHash[:8]
							}
							ui.Text("#"+shortHash).FontSize(11).Mono().Muted()
						}
					})

					ui.Flow().Gap(4).LineGap(4).Shrink(0).Children(func() {
						if r.WorkspaceID != "" {
							switch r.Status {
							case skills.StatusPendingApproval:
								if ui.Button(tr("skills.approve_btn")).XSmall().Tooltip(tr("skills.approve_tip")).Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.ApproveWorkspaceSkill(r.WorkspaceID, rawName)
										return nil
									})
								}
							case skills.StatusPausedChanged:
								if ui.Button(tr("skills.reapprove_btn")).XSmall().Tooltip(tr("skills.approve_tip")).Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.ApproveWorkspaceSkill(r.WorkspaceID, rawName)
										return nil
									})
								}
								if ui.Button(tr("skills.revoke_btn")).DangerOutline().XSmall().Tooltip(tr("skills.revoke_tip")).Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.RevokeWorkspaceSkill(r.WorkspaceID, rawName)
										return nil
									})
								}
							case skills.StatusActive:
								if ui.Button(tr("skills.disable_btn")).Outline().XSmall().Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.SetSkillDisabled(r.WorkspaceID+"/"+rawName, true)
										return nil
									})
								}
								if ui.Button(tr("skills.revoke_btn")).DangerOutline().XSmall().Tooltip(tr("skills.revoke_tip")).Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.RevokeWorkspaceSkill(r.WorkspaceID, rawName)
										return nil
									})
								}
							case skills.StatusDisabled:
								if ui.Button(tr("skills.enable_btn")).Outline().XSmall().Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.SetSkillDisabled(r.WorkspaceID+"/"+rawName, false)
										return nil
									})
								}
							}
						} else {
							if r.Status == skills.StatusDisabled {
								if ui.Button(tr("skills.enable_btn")).Outline().XSmall().Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.SetSkillDisabled(r.Name, false)
										return nil
									})
								}
							} else {
								if ui.Button(tr("skills.disable_btn")).Outline().XSmall().Clicked() {
									v.runAsync(func() func() {
										_ = v.ctrl.SetSkillDisabled(r.Name, true)
										return nil
									})
								}
							}
						}
					})
				})

				if strings.TrimSpace(r.Description) != "" {
					ui.Wrap(r.Description).MaxLines(1).OverflowWrap(ui.OverflowWrapAnywhere).FontSize(11).Muted()
				}
				if pauseText := skillPauseMessage(r); pauseText != "" {
					wrapBody(pauseText).FontSize(11).Color(p.Theme.Warning)
				}
			})
		}

		// 分页控制栏
		if totalMatched > 0 {
			ui.Row().FillWidth().PadTop(4).Children(func() {
				renderPaginationBar(p, totalMatched, clampedPage, totalPages, &v.skillsPage, &v.skillsPageSize)
			})
		}
	})
}

func skillStatusBadge(status string) (pillTone, string) {
	switch status {
	case skills.StatusActive:
		return pillSuccess, tr("skills.status_active")
	case skills.StatusPendingApproval:
		return pillWarning, tr("skills.status_pending")
	case skills.StatusPausedChanged:
		return pillDanger, tr("skills.status_paused")
	case skills.StatusDisabled:
		return pillNeutral, tr("skills.status_disabled")
	default:
		return pillNeutral, status
	}
}

func skillPauseMessage(r skills.SkillRecord) string {
	switch r.Status {
	case skills.StatusPendingApproval:
		return tr("skills.pause_pending")
	case skills.StatusPausedChanged:
		return tr("skills.pause_changed")
	default:
		return r.PauseReason
	}
}
