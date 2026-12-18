package gui

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"

	"github.com/jianhongyu136/remote-coding-mcp/internal/audit"
	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

// renderFloatingLayers 在主画布之上渲染所有悬浮交互层（独立于主画布 Scroll，永不随滚动被遮挡或移出视口）：
// 1. 底部悬浮「未保存修改 / 待重启」操作坞（带阴影、指针遮挡与语义色条）
// 2. 右下角悬浮「运行中命令」实时胶囊（有操作坞时自动避让上移）
// 3. 右上角悬浮多条 Toast 通知栈、命令锁定告警与已收起审批浮标（自动定时消隐，错误消息常驻）
// 4. 居中模态浮层：受控命令安全审批弹窗 / 审计事件详情检查器 / 系统凭据库 (secret://) 管理器
func (v *View) renderFloatingLayers(p paletteTokens, ds dirtySummary) {
	v.syncNoticeToasts()
	if nextDue := v.pruneExpiredToasts(); nextDue > 0 {
		if c := ui.Canvas(); c != nil {
			c.RequestFrameIn(nextDue)
		}
	}

	hasDirtyBar := ds.HasUnsaved || ds.NeedsRestart

	// 1. 底部悬浮配置保存 / 重启操作坞
	if hasDirtyBar {
		v.renderFloatingConfigBar(p, ds)
	}

	// 2. 右下角悬浮运行中命令胶囊
	if len(v.snap.RunningCommands) > 0 {
		bottomOffset := float32(18)
		if hasDirtyBar {
			if ui.PageBounds().Width < 940 {
				bottomOffset = 140
			} else {
				bottomOffset = 94
			}
		}
		v.renderFloatingRunningCommands(p, bottomOffset)
		if c := ui.Canvas(); c != nil {
			c.RequestFrameIn(time.Second)
		}
	}

	// 3. 右上角悬浮通知栈、清理锁定紧急告警与收起态审批浮标
	v.renderFloatingTopRight(p)

	// 4. 居中悬浮模态窗（按优先级互斥渲染，完整拦截背景点击，支持 Escape 关闭或收起）
	if len(v.snap.PendingApprovals) > 0 && !v.approvalMinimized {
		v.renderFloatingApprovalModal(p)
		if c := ui.Canvas(); c != nil {
			c.RequestFrameIn(time.Second)
		}
	} else if v.selectedAuditEvent != nil {
		v.renderFloatingAuditDetailModal(p, *v.selectedAuditEvent)
	} else if v.secretManagerOpen {
		v.renderFloatingSecretManagerModal(p)
	} else if v.upstreamFormModalOpen {
		v.renderFloatingUpstreamFormModal(p)
	} else if v.toolManagerUpID != "" {
		v.renderFloatingToolManagerModal(p, v.toolManagerUpID)
	}
}

func (v *View) renderFloatingConfigBar(p paletteTokens, ds dirtySummary) {
	accentColor := p.Theme.Warning
	borderColor := p.Theme.Warning.WithAlpha(0.75)
	tintBg := p.WarningSoftBg
	badgeTone := pillWarning
	badgeText := trf("overlay.config.unsaved_badge", max(len(ds.Sections), 1))
	desc := tr("overlay.config.unsaved_desc")

	if ds.HasUnsaved && ds.NeedsRestart {
		badgeText = trf("overlay.config.unsaved_restart_badge", max(len(ds.Sections), 1))
		desc = tr("overlay.config.unsaved_restart_desc")
	} else if !ds.HasUnsaved && ds.NeedsRestart {
		accentColor = p.Theme.Danger
		borderColor = p.Theme.Danger.WithAlpha(0.72)
		tintBg = p.DangerSoftBg
		badgeTone = pillDanger
		badgeText = tr("overlay.config.saved_restart_badge")
		desc = tr("overlay.config.saved_restart_desc")
	}

	narrowDock := ui.PageBounds().Width < 940

	blockBackdrop(ui.Row().
		Absolute().Bottom(14).Left(sidebarWidth+20).Right(20).
		Radius(10).Background(p.PanelBg).Border(1.5, borderColor).
		Shadow(gfx.ShadowLG).Clip()).
		Children(func() {
			// 左侧 4px 高对比度语义色条
			ui.Column().Width(4).FillHeight().Background(accentColor).Shrink(0)
			if narrowDock {
				ui.Column().Grow(1).Basis(0).Background(tintBg).
					PadX(14).PadY(10).Gap(8).
					Children(func() {
						v.renderFloatingConfigBarInfo(p, ds, badgeTone, badgeText, desc)
						v.renderFloatingConfigBarActions(ds)
					})
			} else {
				ui.Row().Grow(1).Basis(0).Background(tintBg).
					PadX(14).PadY(10).Gap(12).Items(ui.Center).
					Children(func() {
						ui.Column().Grow(1).Basis(0).Gap(4).Children(func() {
							v.renderFloatingConfigBarInfo(p, ds, badgeTone, badgeText, desc)
						})
						v.renderFloatingConfigBarActions(ds)
					})
			}
		})
}

func (v *View) renderFloatingConfigBarInfo(p paletteTokens, ds dirtySummary, badgeTone pillTone, badgeText, desc string) {
	ui.Flow().FillWidth().Gap(6).LineGap(4).Items(ui.Center).Children(func() {
		statusPill(p, badgeTone, badgeText, true)
		for _, sec := range ds.Sections {
			statusPill(p, pillNeutral, sectionLabel(sec), false)
		}
	})
	wrapBody(desc).FontSize(12).Weight(gfx.WeightMedium).Color(p.Theme.Foreground)
}

func (v *View) renderFloatingConfigBarActions(ds dirtySummary) {
	ui.Flow().Gap(8).LineGap(6).Shrink(0).Children(func() {
		if ds.HasUnsaved {
			if ui.Button(tr("overlay.config.revert")).Ghost().Small().Tooltip(tr("overlay.config.revert.tip")).Clicked() {
				v.runAsync(func() func() {
					v.ctrl.DiscardUnsavedChanges()
					return func() {
						v.syncFormsFromSnapshot(v.snap)
						v.syncEditingWorkspaceFromSnapshot(v.snap)
					}
				})
			}
			saveBtn := ui.Button(tr("overlay.config.save")).Small().Tooltip(tr("overlay.config.save.tip"))
			if ds.NeedsRestart {
				saveBtn = saveBtn.Outline()
			}
			if saveBtn.Clicked() {
				v.commitAllAsync(true, false)
			}
		}
		if v.snap.Runtime.Running && (ds.HasUnsaved || ds.NeedsRestart) {
			btnLabel := tr("overlay.config.save_and_restart")
			tip := tr("overlay.config.save_and_restart.tip")
			if !ds.HasUnsaved {
				btnLabel = tr("overlay.config.restart_now")
				tip = tr("overlay.config.restart_now.tip")
			}
			if ui.Button(btnLabel).Small().Tooltip(tip).Clicked() {
				if ds.HasUnsaved {
					v.commitAllAsync(true, true)
				} else {
					v.runAsync(func() func() {
						_ = v.ctrl.RestartInstance()
						return nil
					})
				}
			}
		}
	})
}

func (v *View) renderFloatingRunningCommands(p paletteTokens, bottomOffset float32) {
	w := min(float32(430), max(ui.PageBounds().Width-sidebarWidth-48, 280))
	blockBackdrop(ui.Column().
		Absolute().Bottom(bottomOffset).Right(20).Width(w).
		Pad(12).Gap(8).Radius(10).
		Background(p.PanelBg).Border(1.5, p.Theme.Primary.WithAlpha(0.50)).
		Shadow(gfx.ShadowMD)).
		Children(func() {
			ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
				statusPill(p, pillPrimary, trf("overlay.running_cmds.title", len(v.snap.RunningCommands)), true)
				ui.Spacer()
				ui.Text(tr("overlay.running_cmds.live")).FontSize(11).Muted()
			})
			for _, run := range v.snap.RunningCommands {
				r := run
				elapsed := int(time.Since(r.StartedAt).Seconds())
				if elapsed < 0 {
					elapsed = 0
				}
				ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
					ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
						monoWrap(fmt.Sprintf("%s (%s:%s)", r.Command, r.WorkspaceID, r.CWD)).FontSize(12)
					})
					ui.Textf("%ds", elapsed).FontSize(11).Mono().Muted().Shrink(0)
					if ui.Button(tr("common.stop")).DangerOutline().XSmall().Tooltip(tr("overlay.running_cmds.stop.tip")).Clicked() {
						runID := r.RunID
						v.runAsync(func() func() {
							v.ctrl.StopRunningCommand(runID)
							return nil
						})
					}
				})
			}
		})
}

func (v *View) renderFloatingTopRight(p paletteTokens) {
	showMinimizedApproval := len(v.snap.PendingApprovals) > 0 && v.approvalMinimized
	showCleanupLocked := v.snap.Runtime.Running && v.snap.Runtime.ExecCleanupLocked

	// 最多同时展示 3 条最新 Toast（新消息在最上方）
	visibleToasts := v.toasts
	if len(visibleToasts) > 3 {
		visibleToasts = visibleToasts[len(visibleToasts)-3:]
	}

	if !showCleanupLocked && !showMinimizedApproval && len(visibleToasts) == 0 {
		return
	}

	cardW := min(float32(430), max(ui.PageBounds().Width-sidebarWidth-48, 300))

	ui.Column().
		Absolute().Top(titlebarHeight+12).Right(20).Width(cardW).
		Gap(8).
		Children(func() {
			if showCleanupLocked {
				blockBackdrop(ui.Row().FillWidth().PadX(14).PadY(11).Gap(10).Items(ui.Start).
					Radius(9).Background(p.PanelBg).Border(1.5, p.Theme.Danger.WithAlpha(0.80)).
					Shadow(gfx.ShadowMD)).
					Children(func() {
						statusPill(p, pillDanger, tr("overlay.exec_locked.badge"), true)
						ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
							wrapBody(tr("overlay.exec_locked.desc")).
								FontSize(12).Color(p.Theme.Danger)
						})
						if ui.Button(tr("overlay.exec_locked.restart")).DangerOutline().XSmall().Clicked() {
							v.runAsync(func() func() {
								_ = v.ctrl.RestartInstance()
								return nil
							})
						}
					})
			}

			if showMinimizedApproval {
				minRem := -1
				for _, ap := range v.snap.PendingApprovals {
					s := int(time.Until(ap.ExpiresAt).Seconds())
					if s < 0 {
						s = 0
					}
					if minRem < 0 || s < minRem {
						minRem = s
					}
				}
				if c := ui.Canvas(); c != nil {
					c.RequestFrameIn(time.Second)
				}
				blockBackdrop(ui.Row().FillWidth().PadX(13).PadY(10).Gap(10).Items(ui.Center).
					Radius(9).Background(p.PanelBg).Border(1.5, p.Theme.Warning.WithAlpha(0.75)).
					Shadow(gfx.ShadowMD)).
					Children(func() {
						statusPill(p, pillWarning, trf("overlay.pending_approval.badge", len(v.snap.PendingApprovals)), true)
						ui.Column().Grow(1).Basis(0).Gap(1).Children(func() {
							wrapBody(tr("overlay.pending_approval.desc")).FontSize(12).Weight(gfx.WeightMedium)
							if minRem >= 0 {
								ui.Text(trf("overlay.pending_approval.countdown", minRem)).FontSize(11).Mono().Color(p.Theme.Warning)
							}
						})
						if ui.Button(tr("overlay.pending_approval.expand")).Small().Clicked() {
							v.approvalMinimized = false
						}
					})
			}

			for i := len(visibleToasts) - 1; i >= 0; i-- {
				t := visibleToasts[i]
				v.renderToastCard(p, t)
			}
		})
}

func (v *View) renderToastCard(p paletteTokens, t uiToast) {
	tone := pillPrimary
	borderColor := p.Theme.Primary.WithAlpha(0.45)
	msgColor := p.Theme.Foreground
	switch t.Kind {
	case toastSuccess:
		tone = pillSuccess
		borderColor = p.Theme.Success.WithAlpha(0.48)
	case toastWarning:
		tone = pillWarning
		borderColor = p.Theme.Warning.WithAlpha(0.60)
	case toastError:
		tone = pillDanger
		borderColor = p.Theme.Danger.WithAlpha(0.72)
		msgColor = p.Theme.Danger
	}

	ui.KeyInt(int(t.ID))
	blockBackdrop(ui.Row().FillWidth().PadX(13).PadY(10).Gap(10).Items(ui.Start).
		Radius(9).Background(p.PanelBg).Border(1.5, borderColor).
		Shadow(gfx.ShadowMD)).
		Children(func() {
			statusPill(p, tone, t.Title, t.Kind == toastError)
			ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
				wrapBody(t.Message).FontSize(12).Color(msgColor)
			})
			if ui.Button("×").Ghost().XSmall().Tooltip(tr("overlay.toast.close")).Clicked() {
				id := t.ID
				v.dismissToast(id)
				if t.Kind == toastError {
					v.runAsync(func() func() {
						v.ctrl.ClearNotices()
						return nil
					})
				}
			}
		})
}

func (v *View) renderFloatingApprovalModal(p paletteTokens) {
	if ui.Shortcut(0, "escape") {
		v.approvalMinimized = true
		return
	}

	backdrop := gfx.RGBA(15, 23, 42, 0.52)
	if v.darkMode {
		backdrop = gfx.RGBA(0, 0, 0, 0.68)
	}
	vp := ui.PageBounds()
	modalW := min(float32(720), max(vp.Width-48, 360))
	modalMaxH := min(float32(620), max(vp.Height-titlebarHeight-44, 320))
	scrollMaxH := max(modalMaxH-110, 180)

	blockBackdrop(ui.Column().
		Absolute().Top(titlebarHeight).Left(0).Right(0).Bottom(0).
		Background(backdrop).Center().Pad(22)).
		Children(func() {
			ui.Column().Width(modalW).MaxHeight(modalMaxH).
				Radius(12).Background(p.PanelBg).Border(1.5, p.Theme.Warning.WithAlpha(0.65)).
				Shadow(gfx.ShadowLG).Clip().
				Children(func() {
					// 弹窗顶栏
					ui.Row().FillWidth().PadX(18).PadY(12).Gap(10).Items(ui.Center).
						Background(p.WarningSoftBg).Shrink(0).
						Children(func() {
							ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
								ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
									statusPill(p, pillWarning, tr("approval.modal.badge"), true)
									ui.Text(trf("approval.modal.title", len(v.snap.PendingApprovals))).
										FontSize(15).Weight(gfx.WeightSemibold).Color(p.Theme.Foreground)
								})
								wrapBody(tr("approval.modal.desc")).FontSize(12).Muted()
							})
							if ui.Button(tr("approval.modal.minimize")).Ghost().Small().Tooltip(tr("approval.modal.minimize.tip")).Clicked() {
								v.approvalMinimized = true
							}
						})
					ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

					// 可滚动审批卡片列表
					ui.Scroll().MaxHeight(scrollMaxH).FillWidth().Scrollbars().Children(func() {
						ui.Column().FillWidth().Pad(16).Gap(12).Children(func() {
							for i, item := range v.snap.PendingApprovals {
								ap := item
								if i > 0 {
									ui.Row().FillWidth().Height(1).Background(p.Hairline)
								}
								cmdLine := formatApprovalCommandLine(ap.Command, ap.Args)
								remSec := int(time.Until(ap.ExpiresAt).Seconds())
								if remSec < 0 {
									remSec = 0
								}
								totalTO := v.snap.Exec.ApprovalTimeoutSec
								if totalTO <= 0 {
									totalTO = 60
								}
								frac := float32(remSec) / float32(totalTO)
								if frac < 0 {
									frac = 0
								} else if frac > 1 {
									frac = 1
								}

								callerLabel := ap.Caller.Principal
								if callerLabel == "" {
									callerLabel = string(ap.Caller.AuthKind)
								}

								ui.Column().FillWidth().Pad(14).Gap(10).Radius(9).
									Background(p.CanvasBg).Border(1, p.Hairline).
									Children(func() {
										ui.Flow().FillWidth().Gap(8).LineGap(6).Items(ui.Center).Children(func() {
											monoWrap(ap.WorkspaceID+":"+ap.CWD).FontSize(13).Weight(gfx.WeightSemibold)
											statusPill(p, pillNeutral, trf("approval.card.mode", ap.EffectiveMode), false)
											if ap.DecisionSource != "" {
												statusPill(p, pillPrimary, decisionSourceLabel(ap.DecisionSource), false)
											}
											statusPill(p, pillWarning, trf("approval.card.remaining", remSec), true)
										})

										// 倒计时进度条
										ui.Progress(frac).FillWidth().Height(4)

										// 完整命令行展示
										ui.Column().FillWidth().Pad(10).Gap(6).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
											monoWrap(cmdLine).FontSize(13).Weight(gfx.WeightMedium)
											if len(ap.Args) > 0 {
												ui.Flow().FillWidth().Gap(5).LineGap(5).Items(ui.Start).Children(func() {
													ui.Text(tr("approval.card.args")).FontSize(11).Muted()
													for idx, arg := range ap.Args {
														displayArg := escapeApprovalArg(arg)
														monoWrap(fmt.Sprintf("[%d] %s", idx+1, displayArg)).FontSize(11).
															Background(p.PanelBg).Border(1, p.Hairline).
															PadX(6).PadY(2).Radius(4)
													}
												})
											}
										})

										ui.Column().FillWidth().Gap(3).Children(func() {
											monoWrap(trf("approval.card.exec_path", ap.ExecutablePath)).FontSize(11).Muted()
											wrapBody(trf("approval.card.caller_meta", callerLabel, ap.Caller.Transport)).FontSize(11).Muted()
										})

										if !ap.CanRemember {
											wrapBody(tr("approval.card.no_remember_note")).
												FontSize(11).Color(p.Theme.MutedForeground)
										} else if ap.IsStaticToken && ap.AllowWorkspace {
											wrapBody(tr("approval.card.static_token_warn")).
												FontSize(11).Color(p.Theme.Warning)
										}

										ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
											if ui.Button(tr("approval.action.allow_once")).Small().Tooltip(tr("approval.action.allow_once.tip")).Clicked() {
												id := ap.ID
												v.runAsync(func() func() {
													v.ctrl.ResolveApproval(id, command.ApprovalOnce)
													return nil
												})
											}
											if ap.CanRemember && ap.AllowSession {
												if ui.Button(tr("approval.action.allow_session")).Outline().Small().Tooltip(tr("approval.action.allow_session.tip")).Clicked() {
													id := ap.ID
													v.runAsync(func() func() {
														v.ctrl.ResolveApproval(id, command.ApprovalSession)
														return nil
													})
												}
											}
											if ap.CanRemember && ap.AllowWorkspace {
												if ui.Button(tr("approval.action.allow_workspace")).Outline().Small().Tooltip(tr("approval.action.allow_workspace.tip")).Clicked() {
													id := ap.ID
													v.runAsync(func() func() {
														v.ctrl.ResolveApproval(id, command.ApprovalWorkspace)
														return nil
													})
												}
											}
											if ui.Button(tr("approval.action.deny")).DangerOutline().Small().Tooltip(tr("approval.action.deny.tip")).Clicked() {
												id := ap.ID
												v.runAsync(func() func() {
													v.ctrl.ResolveApproval(id, command.ApprovalDeny)
													return nil
												})
											}
										})
									})
							}
						})
					})
				})
		})
}

func (v *View) renderFloatingAuditDetailModal(p paletteTokens, ev audit.Event) {
	if ui.Shortcut(0, "escape") {
		v.selectedAuditEvent = nil
		return
	}

	backdrop := gfx.RGBA(15, 23, 42, 0.48)
	if v.darkMode {
		backdrop = gfx.RGBA(0, 0, 0, 0.65)
	}
	vp := ui.PageBounds()
	modalW := min(float32(660), max(vp.Width-48, 360))
	modalMaxH := min(float32(580), max(vp.Height-titlebarHeight-44, 300))

	tone := pillNeutral
	switch ev.Outcome {
	case audit.OutcomeAllowed:
		tone = pillSuccess
	case audit.OutcomeDenied:
		tone = pillDanger
	case audit.OutcomeError:
		tone = pillWarning
	}

	rawJSONBytes, _ := json.MarshalIndent(ev, "", "  ")
	rawJSON := string(rawJSONBytes)

	blockBackdrop(ui.Column().
		Absolute().Top(titlebarHeight).Left(0).Right(0).Bottom(0).
		Background(backdrop).Center().Pad(22)).
		Children(func() {
			ui.Column().Width(modalW).MaxHeight(modalMaxH).
				Radius(12).Background(p.PanelBg).Border(1, p.Hairline).
				Shadow(gfx.ShadowLG).Clip().
				Children(func() {
					ui.Row().FillWidth().PadX(18).PadY(13).Gap(10).Items(ui.Center).
						Background(p.CanvasBg).Shrink(0).
						Children(func() {
							statusPill(p, tone, string(ev.Outcome), true)
							monoWrap(ev.Tool).FontSize(14).Weight(gfx.WeightSemibold)
							ui.Spacer()
							if ui.Button(tr("audit_detail.copy_json")).Outline().Small().Clicked() {
								payload := rawJSON
								go func() {
									_ = app.SetClipboardText(payload)
									v.postUI(func() { v.pushToast(toastSuccess, tr("toast.copied"), tr("audit_detail.copied_msg"), false) })
								}()
							}
							if ui.Button(tr("common.close")).Ghost().Small().Clicked() {
								v.selectedAuditEvent = nil
							}
						})
					ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

					ui.Scroll().MaxHeight(max(modalMaxH-70, 180)).FillWidth().Scrollbars().Children(func() {
						ui.Column().FillWidth().Pad(18).Gap(10).Children(func() {
							kv := func(label, val string) {
								if strings.TrimSpace(val) == "" {
									return
								}
								ui.Row().FillWidth().Gap(10).Items(ui.Start).Children(func() {
									ui.Text(label).FontSize(12).Muted().Width(124).Shrink(0)
									ui.Column().Grow(1).Basis(0).Children(func() {
										monoWrap(val).FontSize(12)
									})
								})
							}
							kv(tr("audit_detail.timestamp"), ev.Timestamp.Local().Format("2006-01-02 15:04:05.000"))
							kv(tr("audit_detail.source"), ev.Source)
							kv(tr("audit_detail.workspace"), ev.WorkspaceID)
							kv(tr("audit_detail.target_path"), ev.TargetPath)
							kv(tr("audit_detail.deny_reason"), ev.DenyReason)
							kv(tr("audit_detail.duration"), fmt.Sprintf("%d ms", ev.DurationMS))
							kv(tr("audit_detail.request_id"), ev.RequestID)
							kv(tr("audit_detail.session_id"), ev.SessionID)
							kv(tr("audit_detail.client_ref"), ev.ClientRef)
							kv(tr("audit_detail.grant_type"), ev.GrantType)
							if ev.HTTPStatus != 0 {
								kv(tr("audit_detail.http_status"), fmt.Sprint(ev.HTTPStatus))
							}
							kv(tr("audit_detail.reason"), ev.Reason)
							kv(tr("audit_detail.transport"), ev.Transport)
							kv(tr("audit_detail.client_addr"), ev.ClientAddr)
							kv(tr("audit_detail.command"), ev.Command)
							if ev.ExecutionResult != "" {
								kv(tr("audit_detail.exec_result"), ev.ExecutionResult)
								kv(tr("audit_detail.arg_count"), fmt.Sprint(ev.ArgCount))
								kv(tr("audit_detail.approval_wait"), fmt.Sprintf("%d ms", ev.ApprovalWaitMS))
								if ev.ExecutionResult != "not_started" {
									kv(tr("audit_detail.run_ms"), fmt.Sprintf("%d ms", ev.RunMS))
								}
							}
							kv(tr("audit_detail.exec_mode"), ev.ExecMode)
							if ev.DecisionSource != "" {
								kv(tr("audit_detail.decision_source"), decisionSourceLabel(ev.DecisionSource))
							}
							kv(tr("audit_detail.approval_scope"), ev.ApprovalScope)
							if ev.ExitCode != nil {
								kv(tr("audit_detail.exit_code"), fmt.Sprintf("%d", *ev.ExitCode))
							}
							if ev.OutputOmitted {
								kv(tr("audit_detail.output_status"), tr("audit_detail.output_omitted"))
							}
							if ev.CleanupFailed {
								kv(tr("audit_detail.process_cleanup"), tr("audit_detail.cleanup_failed"))
							}
							if ev.DLPTriggered {
								kv(tr("audit_detail.dlp_hit"), trf("audit_detail.dlp_hit_val", ev.DLPMatchCount, strings.Join(ev.DLPRules, ", ")))
							}
							if ev.MediaUnscanned {
								kv(tr("audit_detail.media_flag"), tr("audit_detail.media_unscanned"))
							}
							if ev.SensitiveEdit {
								kv(tr("audit_detail.sensitive_edit"), tr("audit_detail.sensitive_edit_val"))
							}

							ui.Row().FillWidth().Height(1).Background(p.Hairline)
							ui.Text(tr("audit_detail.raw_jsonl")).FontSize(12).Weight(gfx.WeightMedium).Muted()
							ui.Column().FillWidth().Pad(12).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
								for _, line := range strings.Split(rawJSON, "\n") {
									monoWrap(line).FontSize(11)
								}
							})
						})
					})
				})
		})
}

func (v *View) renderFloatingSecretManagerModal(p paletteTokens) {
	if ui.Shortcut(0, "escape") {
		v.secretManagerOpen = false
		return
	}

	backdrop := gfx.RGBA(15, 23, 42, 0.48)
	if v.darkMode {
		backdrop = gfx.RGBA(0, 0, 0, 0.65)
	}
	vp := ui.PageBounds()
	modalW := min(float32(600), max(vp.Width-48, 360))

	blockBackdrop(ui.Column().
		Absolute().Top(titlebarHeight).Left(0).Right(0).Bottom(0).
		Background(backdrop).Center().Pad(22)).
		Children(func() {
			ui.Column().Width(modalW).MaxHeight(520).
				Radius(12).Background(p.PanelBg).Border(1, p.Hairline).
				Shadow(gfx.ShadowLG).Clip().
				Children(func() {
					ui.Row().FillWidth().PadX(18).PadY(13).Gap(10).Items(ui.Center).
						Background(p.CanvasBg).Shrink(0).
						Children(func() {
							ui.Icon(iconKey).Size(15, 15).Color(p.Theme.Primary)
							ui.Text(tr("secret_mgr.title")).FontSize(14).Weight(gfx.WeightSemibold)
							ui.Spacer()
							if ui.Button(tr("common.close")).Ghost().Small().Clicked() {
								v.secretManagerOpen = false
							}
						})
					ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

					ui.Column().FillWidth().Pad(18).Gap(12).Children(func() {
						wrapBody(tr("secret_mgr.desc")).
							FontSize(12).Muted()

						fieldGroup(tr("secret_mgr.key_label"), 0, func() {
							ui.TextField(&v.secretMgrKeyInput, tr("secret_mgr.key_name"), "secret://upstreams/github/token").FillWidth()
						})
						fieldGroup(tr("secret_mgr.val_label"), 0, func() {
							tf := ui.TextField(&v.secretMgrValInput, tr("secret_mgr.val_name"), tr("secret_mgr.val_placeholder")).FillWidth()
							if !v.secretMgrShowVal {
								tf.Secure()
							}
						})

						ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
							visLabel := tr("secret_mgr.show_input")
							if v.secretMgrShowVal {
								visLabel = tr("secret_mgr.hide_input")
							}
							if ui.Button(visLabel).Outline().Small().Clicked() {
								v.secretMgrShowVal = !v.secretMgrShowVal
							}
							if ui.Button(tr("secret_mgr.check")).Outline().Small().Clicked() {
								ref := strings.TrimSpace(v.secretMgrKeyInput)
								if ref != "" && !strings.HasPrefix(ref, "secret://") && !strings.HasPrefix(ref, "env://") {
									ref = "secret://" + ref
								}
								v.runAsync(func() func() {
									st := v.ctrl.CheckSecretStatus(ref)
									return func() { v.secretMgrStatus = st }
								})
							}
							if ui.Button(tr("secret_mgr.save")).Small().Clicked() {
								k, val := v.secretMgrKeyInput, v.secretMgrValInput
								v.runAsync(func() func() {
									if err := v.ctrl.SetNamedSecret(k, val); err != nil {
										return nil
									}
									ref := strings.TrimSpace(k)
									if !strings.HasPrefix(ref, "secret://") {
										ref = "secret://" + ref
									}
									st := v.ctrl.CheckSecretStatus(ref)
									return func() {
										v.secretMgrValInput = ""
										v.secretMgrStatus = st
									}
								})
							}
							if ui.Button(tr("secret_mgr.delete")).DangerOutline().Small().Clicked() {
								k := v.secretMgrKeyInput
								v.runAsync(func() func() {
									if err := v.ctrl.DeleteNamedSecret(k); err != nil {
										return nil
									}
									ref := strings.TrimSpace(k)
									if !strings.HasPrefix(ref, "secret://") {
										ref = "secret://" + ref
									}
									st := v.ctrl.CheckSecretStatus(ref)
									return func() { v.secretMgrStatus = st }
								})
							}
						})

						if v.secretMgrStatus.Message != "" {
							tone := pillNeutral
							switch v.secretMgrStatus.State {
							case "ok":
								tone = pillSuccess
							case "missing":
								tone = pillWarning
							case "locked", "unavailable", "error":
								tone = pillDanger
							}
							ui.Row().FillWidth().Pad(10).Gap(8).Items(ui.Start).Radius(6).
								Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
								statusPill(p, tone, v.secretMgrStatus.State, false)
								ui.Column().Grow(1).Basis(0).Gap(2).Children(func() {
									wrapBody(v.secretMgrStatus.Message).FontSize(12)
									if v.secretMgrStatus.CredentialHint != "" {
										monoWrap(v.secretMgrStatus.CredentialHint).FontSize(11).Muted()
									}
								})
							})
						}
					})
				})
		})
}

func (v *View) renderModalShell(p paletteTokens, maxW, minW, maxH, minH float32, body func(modalMaxH float32)) {
	backdrop := gfx.RGBA(15, 23, 42, 0.48)
	if v.darkMode {
		backdrop = gfx.RGBA(0, 0, 0, 0.65)
	}
	vp := ui.PageBounds()
	modalW := min(maxW, max(vp.Width-48, minW))
	modalMaxH := min(maxH, max(vp.Height-titlebarHeight-44, minH))

	blockBackdrop(ui.Column().
		Absolute().Top(titlebarHeight).Left(0).Right(0).Bottom(0).
		Background(backdrop).Center().Pad(22)).
		Children(func() {
			ui.Column().Width(modalW).MaxHeight(modalMaxH).
				Radius(12).Background(p.PanelBg).Border(1, p.Hairline).
				Shadow(gfx.ShadowLG).Clip().
				Children(func() {
					body(modalMaxH)
				})
		})
}

func (v *View) renderFloatingUpstreamFormModal(p paletteTokens) {
	if ui.Shortcut(0, "escape") && !v.upWorkspaceDropdownOpen {
		v.resetUpstreamForm()
		v.upstreamFormModalOpen = false
		return
	}

	title := tr("upstream_form.add_title")
	submitLabel := tr("upstream_form.add_submit")
	if v.editingUpID != "" {
		title = trf("upstream_form.edit_title", v.editingUpID)
		submitLabel = tr("upstream_form.edit_submit")
	}

	v.renderModalShell(p, 780, 420, 660, 340, func(modalMaxH float32) {
		ui.Row().FillWidth().PadX(18).PadY(13).Gap(10).Items(ui.Center).
			Background(p.CanvasBg).Shrink(0).
			Children(func() {
				ui.Text(title).FontSize(14).Weight(gfx.WeightSemibold)
				ui.Spacer()
				if ui.Button(tr("common.close")).Ghost().Small().Clicked() {
					v.resetUpstreamForm()
					v.upstreamFormModalOpen = false
				}
			})
		ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

		ui.Scroll().MaxHeight(max(modalMaxH-118, 200)).FillWidth().Scrollbars().Children(func() {
			ui.Column().FillWidth().Pad(18).Gap(12).Children(func() {
				v.renderUpstreamFormPanel(p)
			})
		})

		ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)
		ui.Row().FillWidth().PadX(18).PadY(12).Gap(8).Items(ui.Center).
			Background(p.CanvasBg).Shrink(0).
			Children(func() {
				ui.Spacer()
				if ui.Button(tr("common.cancel")).Ghost().Small().Clicked() {
					v.resetUpstreamForm()
					v.upstreamFormModalOpen = false
				}
				if ui.Button(submitLabel).Small().Clicked() {
					v.submitUpstreamForm()
				}
			})
	})
}

func (v *View) renderFloatingToolManagerModal(p paletteTokens, upID string) {
	if ui.Shortcut(0, "escape") {
		v.toolManagerUpID = ""
		return
	}

	var uCfg *config.UpstreamConfig
	for i := range v.snap.UpstreamsCfg {
		if v.snap.UpstreamsCfg[i].ID == upID {
			uCfg = &v.snap.UpstreamsCfg[i]
			break
		}
	}
	if uCfg == nil {
		v.toolManagerUpID = ""
		return
	}

	isConnected := false
	lastErr := ""
	for _, st := range v.snap.Runtime.Upstreams {
		if st.ID == upID {
			isConnected = st.Connected
			lastErr = st.LastError
			break
		}
	}

	tools := v.discoveredTools[upID]
	isLoading := v.toolMgrLoading[upID]
	denySet := make(map[string]struct{}, len(uCfg.DenyTools))
	for _, d := range uCfg.DenyTools {
		denySet[d] = struct{}{}
	}
	hasAnyApproved := false
	for _, tl := range tools {
		if tl.Approved || tl.Paused {
			hasAnyApproved = true
			break
		}
	}

	pageItems, totalMatched, clampedPage, totalPages := filterAndPaginateTools(
		tools, uCfg.DenyTools, v.toolMgrSearch, v.toolMgrFilter, v.toolMgrPage, v.toolMgrPageSize,
	)
	v.toolMgrPage = clampedPage

	v.renderModalShell(p, 920, 480, 680, 360, func(modalMaxH float32) {
		// 顶部标题栏
		ui.Row().FillWidth().PadX(18).PadY(12).Gap(10).Items(ui.Center).
			Background(p.CanvasBg).Shrink(0).
			Children(func() {
				ui.Text(trf("ext.tool_mgr_title", upID)).FontSize(14).Weight(gfx.WeightSemibold)
				if isConnected {
					if v.snap.Runtime.Running {
						statusPill(p, pillSuccess, tr("overview.connected"), true)
					} else {
						statusPill(p, pillSuccess, tr("ext.status_preconnected"), true)
					}
				} else {
					statusPill(p, pillNeutral, tr("overview.disconnected"), true)
				}
				statusPill(p, pillNeutral, trf("ext.tool_mgr_count", len(tools)), false)
				ui.Spacer()
				refreshLabel := tr("ext.tool_mgr_refresh")
				if isLoading {
					refreshLabel = tr("ext.tool_mgr_loading")
				}
				if ui.Button(refreshLabel).Outline().Small().Clicked() && !isLoading {
					v.refreshDiscoveredToolsAsync(upID)
				}
				if ui.Button(tr("common.close")).Ghost().Small().Clicked() {
					v.toolManagerUpID = ""
				}
			})
		ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

		// 工具栏：搜索 + 状态筛选 + 批量操作
		ui.Column().FillWidth().PadX(18).PadY(10).Gap(8).Background(p.PanelBg).Shrink(0).Children(func() {
			ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
				prevSearch := v.toolMgrSearch
				ui.TextField(&v.toolMgrSearch, "tool_search", tr("ext.tool_mgr_search_ph")).Grow(1).Basis(0)
				if v.toolMgrSearch != prevSearch {
					v.toolMgrPage = 0
				}
				prevFilter := v.toolMgrFilter
				ui.Choice(&v.toolMgrFilter, []string{"all", "paused", "unapproved", "approved", "denied"}, func(f string) string {
					switch f {
					case "paused":
						return tr("ext.filter_paused")
					case "unapproved":
						return tr("ext.filter_unapproved")
					case "approved":
						return tr("ext.filter_approved")
					case "denied":
						return tr("ext.filter_denied")
					default:
						return tr("ext.filter_all")
					}
				})
				if v.toolMgrFilter != prevFilter {
					v.toolMgrPage = 0
				}
			})
			if len(tools) > 0 {
				toolsCopy := append([]DiscoveredToolInfo(nil), tools...)
				ui.Flow().FillWidth().Gap(6).LineGap(4).Items(ui.Center).Children(func() {
					if ui.Button(tr("ext.approve_all_auto_btn")).Primary().XSmall().Tooltip(tr("ext.approve_all_auto_tip")).Clicked() {
						v.approveAllAndRefreshTools(upID, toolsCopy, config.ToolAccessAuto)
					}
					if ui.Button(tr("ext.approve_all_read_btn")).Outline().XSmall().Clicked() {
						v.approveAllAndRefreshTools(upID, toolsCopy, config.ToolAccessRead)
					}
					if ui.Button(tr("ext.approve_all_write_btn")).Outline().XSmall().Clicked() {
						v.approveAllAndRefreshTools(upID, toolsCopy, config.ToolAccessWrite)
					}
					if hasAnyApproved {
						if ui.Button(tr("ext.revoke_all_btn")).DangerOutline().XSmall().Tooltip(tr("ext.revoke_all_tip")).Clicked() {
							v.revokeAllAndRefreshTools(upID, toolsCopy)
						}
					}
				})
			}
			if lastErr != "" {
				wrapBody(trf("ext.last_err", lastErr)).FontSize(11).Color(p.Theme.Danger)
			}
		})
		ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)

		// 工具紧凑列表区（有界滚动）
		ui.Scroll().MaxHeight(max(modalMaxH-220, 180)).FillWidth().Scrollbars().Children(func() {
			ui.Column().FillWidth().Pad(14).Gap(6).Children(func() {
				if isLoading && len(tools) == 0 {
					ui.Column().FillWidth().PadY(24).Items(ui.Center).Children(func() {
						ui.Text(tr("ext.tool_mgr_loading")).FontSize(13).Muted()
					})
					return
				}
				if len(pageItems) == 0 {
					ui.Column().FillWidth().PadY(24).Gap(6).Items(ui.Center).Children(func() {
						ui.Text(tr("ext.tool_mgr_empty")).FontSize(13).Muted()
					})
					return
				}
				for _, tl := range pageItems {
					tool := tl
					_, isDenied := denySet[tool.Name]
					ui.Key("mgr_tool:" + tool.Name)
					ui.Column().FillWidth().PadX(10).PadY(7).Gap(4).Radius(6).
						Background(p.CanvasBg).Border(1, p.Hairline).Children(func() {
						ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
							ui.Flow().Grow(1).Basis(0).Gap(6).LineGap(4).Items(ui.Center).Children(func() {
								monoWrap(tool.Name).FontSize(12).Weight(gfx.WeightSemibold)
								if tool.Paused {
									statusPill(p, pillDanger, tr("ext.tool_paused"), true)
								} else if isDenied {
									statusPill(p, pillDanger, tr("ext.filter_denied"), true)
								} else if tool.Approved {
									statusPill(p, pillSuccess, tr("ext.tool_approved"), true)
								} else {
									statusPill(p, pillNeutral, tr("ext.tool_unapproved"), false)
								}
								if tool.Access != "" {
									statusPill(p, pillPrimary, tool.Access, false)
								}
								if tool.ReadOnlyHint {
									statusPill(p, pillNeutral, tr("ext.tool_ro_hint"), false)
								}
							})
							ui.Flow().Gap(4).LineGap(4).Shrink(0).Children(func() {
								if !tool.Approved || tool.Paused || tool.Access != config.ToolAccessRead {
									if ui.Button(tr("ext.approve_read_btn")).Outline().XSmall().Clicked() {
										v.approveAndRefreshTool(upID, tool.Name, config.ToolAccessRead)
									}
								}
								if !tool.Approved || tool.Paused || tool.Access != config.ToolAccessWrite {
									if ui.Button(tr("ext.approve_write_btn")).Outline().XSmall().Clicked() {
										v.approveAndRefreshTool(upID, tool.Name, config.ToolAccessWrite)
									}
								}
								if tool.Approved || tool.Paused {
									if ui.Button(tr("ext.revoke_tool_btn")).DangerOutline().XSmall().Tooltip(tr("ext.revoke_tool_tip")).Clicked() {
										v.revokeAndRefreshTool(upID, tool.Name, false)
									}
								}
								if !isDenied {
									if ui.Button(tr("ext.deny_tool_btn")).Ghost().XSmall().Tooltip(tr("ext.deny_tool_tip")).Clicked() {
										v.revokeAndRefreshTool(upID, tool.Name, true)
									}
								}
							})
						})
						if tool.PauseReason != "" {
							wrapBody(trf("ext.pause_reason", tool.PauseReason)).FontSize(11).Color(p.Theme.Danger)
						}
						if tool.Description != "" {
							ui.Wrap(tool.Description).MaxLines(1).OverflowWrap(ui.OverflowWrapAnywhere).FontSize(11).Muted()
						}
					})
				}
			})
		})

		// 底部分页栏
		ui.Row().FillWidth().Height(1).Background(p.Hairline).Shrink(0)
		ui.Row().FillWidth().PadX(18).PadY(10).Background(p.CanvasBg).Shrink(0).Children(func() {
			renderPaginationBar(p, totalMatched, clampedPage, totalPages, &v.toolMgrPage, &v.toolMgrPageSize)
		})
	})
}

func renderPaginationBar(_ paletteTokens, total, page, totalPages int, pagePtr *int, pageSizePtr *int) {
	ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
		ui.Text(trf("list.page_summary", total, page+1, totalPages)).FontSize(12).Muted()
		ui.Spacer()
		sizeStr := "20"
		switch *pageSizePtr {
		case 50:
			sizeStr = "50"
		case 0:
			sizeStr = "all"
		}
		prevSize := sizeStr
		ui.Choice(&sizeStr, []string{"20", "50", "all"}, func(s string) string {
			if s == "all" {
				return tr("list.page_size_all")
			}
			return trf("list.page_size_n", s)
		})
		if sizeStr != prevSize {
			switch sizeStr {
			case "50":
				*pageSizePtr = 50
			case "all":
				*pageSizePtr = 0
			default:
				*pageSizePtr = 20
			}
			*pagePtr = 0
		}
		if page > 0 {
			if ui.Button(tr("list.prev_page")).Outline().XSmall().Clicked() {
				*pagePtr = page - 1
			}
		}
		if page+1 < totalPages {
			if ui.Button(tr("list.next_page")).Outline().XSmall().Clicked() {
				*pagePtr = page + 1
			}
		}
	})
}

// escapeApprovalArg 对审批弹窗中的单个参数进行无歧义转义（docs/07：逐项转义的完整参数），
// 防止空白边界、换行/制表/ANSI 控制字符或不可见 Unicode 格式字符欺骗操作员。
func escapeApprovalArg(arg string) string {
	if arg == "" {
		return `""`
	}
	needsQuote := false
	for _, r := range arg {
		if r == '"' || r == '\'' || r == '\\' || unicode.IsSpace(r) || !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return arg
	}
	return strconv.Quote(arg)
}

func formatApprovalCommandLine(cmd string, args []string) string {
	if len(args) == 0 {
		return escapeApprovalArg(cmd)
	}
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, escapeApprovalArg(cmd))
	for _, a := range args {
		parts = append(parts, escapeApprovalArg(a))
	}
	return strings.Join(parts, " ")
}
