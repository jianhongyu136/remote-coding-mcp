package gui

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"

	"github.com/jianhongyu136/remote-coding-mcp/internal/buildinfo"
	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
)

func (v *View) workspaceIDChoices() []string {
	out := make([]string, 0, len(v.snap.Workspaces))
	for _, w := range v.snap.Workspaces {
		out = append(out, w.ID)
	}
	return out
}

func (v *View) workspaceDisplayLabel(id string) string {
	for _, w := range v.snap.Workspaces {
		if w.ID == id {
			if w.Name != "" && w.Name != w.ID {
				return fmt.Sprintf("%s (%s)", w.Name, w.ID)
			}
			return w.ID
		}
	}
	if id == "" {
		return tr("ws.select_placeholder")
	}
	return id
}

func (v *View) renderExecGrantsPanel(p paletteTokens) {
	panel(p, func() {
		totalGrants := len(v.snap.SessionGrants) + len(v.snap.PersistentGrants)
		sectionHeaderRow(
			tr("grants.title"),
			tr("grants.desc"),
			func() {
				statusPill(p, pillNeutral, trf("grants.count_pill", len(v.snap.SessionGrants), len(v.snap.PersistentGrants)), false)
				if len(v.snap.SessionGrants) > 0 {
					if ui.Button(tr("grants.clear_session")).DangerOutline().Small().Clicked() {
						v.runAsync(func() func() {
							v.ctrl.ClearSessionExecGrants()
							return nil
						})
					}
				}
			},
		)

		if totalGrants == 0 {
			wrapBody(tr("grants.empty")).FontSize(12).Muted()
			return
		}

		renderList := func(title string, tone pillTone, scopeTag string, list []string, ids []string, metas []string) {
			if len(list) == 0 {
				return
			}
			wrapBody(title).FontSize(12).Weight(gfx.WeightSemibold).Muted()
			for i := range list {
				id := ids[i]
				cmdStr := list[i]
				meta := metas[i]
				ui.Row().FillWidth().Pad(10).Gap(10).Items(ui.Start).
					Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
					statusPill(p, tone, scopeTag, false)
					ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
						monoWrap(cmdStr).FontSize(12).Weight(gfx.WeightMedium)
						wrapBody(meta).FontSize(11).Muted()
					})
					if ui.Button(tr("common.revoke")).DangerOutline().XSmall().Tooltip(tr("grants.revoke_tip")).Clicked() {
						v.runAsync(func() func() {
							_ = v.ctrl.RevokeExecGrant(id)
							return nil
						})
					}
				})
			}
		}

		var sCmds, sIDs, sMetas []string
		for _, g := range v.snap.SessionGrants {
			cmd := g.Executable.Command
			if len(g.Args) > 0 {
				cmd += " " + strings.Join(g.Args, " ")
			}
			sCmds = append(sCmds, cmd)
			sIDs = append(sIDs, g.ID)
			sMetas = append(sMetas, trf("grants.meta",
				g.WorkspaceID, g.CWD, g.Mode, g.CallerKey, g.CreatedAt.Local().Format("01-02 15:04:05")))
		}
		renderList(tr("grants.session_group"), pillPrimary, tr("grants.session_tag"), sCmds, sIDs, sMetas)

		var pCmds, pIDs, pMetas []string
		for _, g := range v.snap.PersistentGrants {
			cmd := g.Executable.Command
			if len(g.Args) > 0 {
				cmd += " " + strings.Join(g.Args, " ")
			}
			pCmds = append(pCmds, cmd)
			pIDs = append(pIDs, g.ID)
			pMetas = append(pMetas, trf("grants.meta",
				g.WorkspaceID, g.CWD, g.Mode, g.CallerKey, g.CreatedAt.Local().Format("01-02 15:04:05")))
		}
		renderList(tr("grants.persistent_group"), pillWarning, tr("grants.persistent_tag"), pCmds, pIDs, pMetas)
	})
}

func (v *View) renderCommandPolicyPreviewPanel(p paletteTokens) {
	panel(p, func() {
		sectionHeading(tr("cmd_preview.title"), tr("cmd_preview.desc"))
		wsChoices := v.workspaceIDChoices()
		threeColRow(10,
			func() {
				fieldGroup(tr("cmd_preview.ws_label"), 0, func() {
					if len(wsChoices) > 0 {
						ui.Select(&v.cmdTestWSID, wsChoices, v.workspaceDisplayLabel).FillWidth()
					} else {
						ui.TextField(&v.cmdTestWSID, tr("cmd_preview.ws_name"), "app").FillWidth()
					}
				})
			},
			func() {
				fieldGroup(tr("cmd_preview.cmd_label"), 0, func() {
					ui.TextField(&v.cmdTestInput, tr("cmd_preview.cmd_name"), "git status").FillWidth()
				})
			},
			func() {
				fieldGroup(tr("cmd_preview.cwd_label"), 0, func() {
					ui.TextField(&v.cmdTestCWD, tr("cmd_preview.cwd_name"), ".").FillWidth()
				})
			},
		)
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("cmd_preview.run_btn")).Outline().Small().Clicked() {
				wsID, cmdStr, cwd := v.cmdTestWSID, v.cmdTestInput, v.cmdTestCWD
				v.runAsync(func() func() {
					_, _ = v.ctrl.PreviewCommandPolicy(wsID, cmdStr, cwd)
					return nil
				})
			}
		})
		if v.snap.CommandPreviewResult != "" {
			tone := pillDanger
			tag := tr("cmd_preview.tag_deny")
			if strings.HasPrefix(v.snap.CommandPreviewResult, "allow |") {
				tone = pillSuccess
				tag = tr("cmd_preview.tag_allow")
			} else if strings.HasPrefix(v.snap.CommandPreviewResult, "ask |") {
				tone = pillWarning
				tag = tr("cmd_preview.tag_ask")
			}
			ui.Row().FillWidth().Pad(10).Gap(8).Items(ui.Start).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
				statusPill(p, tone, tag, false)
				ui.Column().Grow(1).Basis(0).Children(func() {
					monoWrap(v.snap.CommandPreviewResult).FontSize(12)
				})
			})
		}
	})
}

func (v *View) renderGlobalExtraBlacklistPanel(p paletteTokens, isDirty bool) {
	dirtyPanel(p, isDirty, func() {
		sectionHeaderRowDirty(p,
			tr("blacklist.title"),
			tr("blacklist.desc"),
			isDirty,
			func() {
				if isDirty {
					if ui.Button(tr("common.revert_section")).Ghost().Small().Clicked() {
						v.globalExtraBL.Set(v.snap.GlobalExtraBlacklist)
					}
				}
			},
		)
		renderStringListEditor(p, &v.globalExtraBL, listEditorSpec{
			ID:          "global_extra_bl",
			InputLabel:  tr("blacklist.input_name"),
			Placeholder: "*.secret / secrets/** / .npmrc",
			Tone:        pillWarning,
			Layout:      listLayoutTags,
			Mono:        true,
			SplitComma:  true,
		})
	})
}

func (v *View) renderTLSPanel(p paletteTokens, isDirty bool) {
	dirtyPanel(p, isDirty, func() {
		sectionHeaderRowDirty(p,
			tr("tls.title"),
			tr("tls.desc"),
			isDirty,
			func() {
				if isDirty {
					if ui.Button(tr("common.revert_section")).Ghost().Small().Clicked() {
						v.tlsCertInput = v.snap.TLSCertFile
						v.tlsKeyInput = v.snap.TLSKeyFile
					}
				}
			},
		)
		twoColRow(12,
			func() {
				fieldGroup(tr("tls.cert_label"), 0, func() {
					ui.Row().FillWidth().Gap(6).Items(ui.Center).Children(func() {
						ui.TextField(&v.tlsCertInput, tr("tls.cert_name"), "D:/certs/server.crt").Grow(1).Basis(0)
						if ui.Button(tr("common.browse")).Outline().Small().Tooltip(tr("tls.cert_tip")).Clicked() {
							go func() {
								files, err := app.OpenFiles(app.OpenFileOptions{Title: tr("tls.cert_dialog")})
								if err != nil || len(files) == 0 || strings.TrimSpace(files[0]) == "" {
									return
								}
								v.postUI(func() { v.tlsCertInput = filepath.ToSlash(files[0]) })
							}()
						}
					})
				})
			},
			func() {
				fieldGroup(tr("tls.key_label"), 0, func() {
					ui.Row().FillWidth().Gap(6).Items(ui.Center).Children(func() {
						ui.TextField(&v.tlsKeyInput, tr("tls.key_name"), "D:/certs/server.key").Grow(1).Basis(0)
						if ui.Button(tr("common.browse")).Outline().Small().Tooltip(tr("tls.key_tip")).Clicked() {
							go func() {
								files, err := app.OpenFiles(app.OpenFileOptions{Title: tr("tls.key_dialog")})
								if err != nil || len(files) == 0 || strings.TrimSpace(files[0]) == "" {
									return
								}
								v.postUI(func() { v.tlsKeyInput = filepath.ToSlash(files[0]) })
							}()
						}
					})
				})
			},
		)
	})
}

func (v *View) renderOAuthClientsPanel(p paletteTokens) {
	panel(p, func() {
		sectionHeaderRow(
			tr("oauth_clients.title"),
			tr("oauth_clients.desc"),
			func() {
				statusPill(p, pillNeutral, trf("oauth_clients.count", len(v.snap.OAuth.Clients)), false)
				if ui.Button(tr("oauth_clients.manage_secrets")).Outline().Small().Tooltip(tr("oauth_clients.manage_secrets_tip")).Clicked() {
					v.secretMgrKeyInput = "secret://oauth/clients/"
					v.secretMgrStatus = SecretStatus{}
					v.secretManagerOpen = true
				}
			},
		)

		ui.Grid(220).FillWidth().Gap(10).Children(func() {
			fieldGroup("Client ID", 0, func() {
				ui.TextField(&v.newClientID, "Client ID", "cursor-desktop").FillWidth()
			})
			fieldGroup(tr("oauth_clients.name_label"), 0, func() {
				ui.TextField(&v.newClientName, tr("oauth_clients.name_field"), "Cursor Desktop").FillWidth()
			})
			fieldGroup(tr("oauth_clients.secret_ref_label"), 0, func() {
				ui.TextField(&v.newClientSecretRef, tr("oauth_clients.secret_ref_field"), "env://RCM_OAUTH_CLIENT_SECRET").FillWidth()
			})
		})
		fieldGroupTop(tr("oauth_clients.redirects_label"), func() {
			renderStringListEditor(p, &v.newClientRedirects, listEditorSpec{
				ID:          "oauth_client_redirects",
				InputLabel:  "Redirect URIs",
				Placeholder: "http://127.0.0.1:8787/callback",
				Tone:        pillPrimary,
				Layout:      listLayoutRows,
				Mono:        true,
				SplitComma:  true,
			})
		})
		twoColRow(12,
			func() {
				fieldGroupTop(tr("oauth_clients.grants_label"), func() {
					renderStringListEditor(p, &v.newClientGrants, listEditorSpec{
						ID:          "oauth_client_grants",
						InputLabel:  "Grant Types",
						Placeholder: "authorization_code",
						Tone:        pillNeutral,
						Layout:      listLayoutTags,
						Mono:        true,
						SplitComma:  true,
						Suggestions: []string{"authorization_code", "refresh_token", "client_credentials"},
					})
				})
			},
			func() {
				fieldGroupTop(tr("oauth_clients.scopes_label"), func() {
					renderStringListEditor(p, &v.newClientScopes, listEditorSpec{
						ID:          "oauth_client_scopes",
						InputLabel:  "Scopes",
						Placeholder: "mcp:read",
						Tone:        pillPrimary,
						Layout:      listLayoutTags,
						Mono:        true,
						SplitComma:  true,
						Suggestions: []string{"mcp:read", "mcp:write", "mcp:exec"},
					})
				})
			},
		)
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("oauth_clients.add_btn")).Small().Clicked() {
				cl := config.OAuthClientConfig{
					ClientID:        strings.TrimSpace(v.newClientID),
					ClientName:      strings.TrimSpace(v.newClientName),
					ClientSecretRef: strings.TrimSpace(v.newClientSecretRef),
					RedirectURIs:    v.newClientRedirects.Effective(true),
					GrantTypes:      v.newClientGrants.Effective(true),
					Scopes:          v.newClientScopes.Effective(true),
				}
				v.runAsync(func() func() {
					if err := v.ctrl.AddOAuthClient(cl); err != nil {
						return nil
					}
					return func() {
						v.newClientID = ""
						v.newClientName = ""
						v.newClientSecretRef = ""
						v.newClientRedirects.Reset()
						v.newClientGrants.Reset()
						v.newClientScopes.Reset()
					}
				})
			}
		})

		if len(v.snap.OAuth.Clients) == 0 {
			wrapBody(tr("oauth_clients.empty")).FontSize(12).Muted()
		} else {
			for i, cl := range v.snap.OAuth.Clients {
				c := cl
				if i > 0 {
					ui.Row().FillWidth().Height(1).Background(p.Hairline)
				}
				ui.Row().FillWidth().PadY(6).Gap(10).Items(ui.Start).Children(func() {
					ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
						title := c.ClientID
						if c.ClientName != "" && c.ClientName != c.ClientID {
							title += " (" + c.ClientName + ")"
						}
						monoWrap(title).FontSize(13).Weight(gfx.WeightMedium)
						meta := fmt.Sprintf("Redirects: %s  |  Grants: %s  |  Scopes: %s",
							orDash(strings.Join(c.RedirectURIs, ", ")),
							orDash(strings.Join(c.GrantTypes, ", ")),
							orDash(strings.Join(c.Scopes, ", ")))
						if c.ClientSecretRef != "" {
							meta += "  |  Secret: " + c.ClientSecretRef
						}
						wrapBody(meta).FontSize(11).Muted()
					})
					if ui.Button(tr("common.delete")).DangerOutline().XSmall().Clicked() {
						cid := c.ClientID
						v.runAsync(func() func() {
							_ = v.ctrl.RemoveOAuthClient(cid)
							return nil
						})
					}
				})
			}
		}
	})
}

func (v *View) renderDynamicOAuthClientsPanel(p paletteTokens) {
	panel(p, func() {
		sectionHeaderRow(
			tr("dyn_oauth.title"),
			tr("dyn_oauth.desc"),
			func() {
				statusPill(p, pillNeutral, trf("dyn_oauth.count", len(v.snap.DynamicOAuthClients)), false)
			},
		)
		if len(v.snap.DynamicOAuthClients) == 0 {
			wrapBody(tr("dyn_oauth.empty")).FontSize(12).Muted()
			return
		}
		for i, cl := range v.snap.DynamicOAuthClients {
			c := cl
			if i > 0 {
				ui.Row().FillWidth().Height(1).Background(p.Hairline)
			}
			ui.Row().FillWidth().PadY(6).Gap(10).Items(ui.Start).Children(func() {
				ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
					title := c.ClientID
					if c.ClientName != "" && c.ClientName != c.ClientID {
						title += " (" + c.ClientName + ")"
					}
					monoWrap(title).FontSize(13).Weight(gfx.WeightMedium)
					meta := fmt.Sprintf("Redirects: %s  |  Auth: %s  |  Scopes: %s",
						orDash(strings.Join(c.RedirectURIs, ", ")),
						orDash(c.TokenEndpointAuthMethod),
						orDash(strings.Join(c.Scopes, ", ")))
					wrapBody(meta).FontSize(11).Muted()
				})
				if ui.Button(tr("dyn_oauth.remove_btn")).DangerOutline().XSmall().Clicked() {
					cid := c.ClientID
					v.runAsync(func() func() {
						_ = v.ctrl.RemoveDynamicOAuthClient(cid)
						return nil
					})
				}
			})
		}
	})
}

func (v *View) renderBuiltinDLPRulesPanel(p paletteTokens) {
	panel(p, func() {
		sectionHeading(tr("dlp_builtin.title"), tr("dlp_builtin.desc"))
		ui.Column().FillWidth().Gap(6).Children(func() {
			ui.Text(tr("dlp_builtin.val_rules")).FontSize(12).Weight(gfx.WeightMedium).Muted()
			ui.Flow().FillWidth().Gap(6).LineGap(6).Children(func() {
				for _, name := range v.snap.BuiltinDLPValRules {
					ui.Text(name).FontSize(11).Mono().Color(p.Theme.MutedForeground).
						Background(p.CodeBg).Border(1, p.Hairline).PadX(7).PadY(3).Radius(4)
				}
			})
		})
		if len(v.snap.BuiltinDLPFieldRules) > 0 {
			ui.Column().FillWidth().Gap(6).Children(func() {
				ui.Text(tr("dlp_builtin.field_rules")).FontSize(12).Weight(gfx.WeightMedium).Muted()
				ui.Flow().FillWidth().Gap(6).LineGap(6).Children(func() {
					for _, name := range v.snap.BuiltinDLPFieldRules {
						ui.Text(name).FontSize(11).Mono().Color(p.Theme.Primary).
							Background(p.PrimarySoftBg).PadX(7).PadY(3).Radius(4)
					}
				})
			})
		}
	})
}

func (v *View) renderCustomFieldRulesPanel(p paletteTokens) {
	panel(p, func() {
		sectionHeaderRow(
			tr("dlp_custom_field.title"),
			tr("dlp_custom_field.desc"),
			func() {
				statusPill(p, pillNeutral, trf("dlp_custom_field.count", len(v.snap.CustomFieldRules)), false)
			},
		)
		twoColRow(10,
			func() {
				fieldGroup(tr("dlp_custom_field.name_label"), 0, func() {
					ui.TextField(&v.newFieldRuleName, tr("dlp_custom_field.name_field"), "corp_secret_key").FillWidth()
				})
			},
			func() {
				fieldGroup(tr("dlp_custom_field.regex_label"), 0, func() {
					ui.TextField(&v.newFieldRuleRegex, tr("dlp_custom_field.regex_field"), `(?i)^corp_(token|secret)$`).FillWidth()
				})
			},
		)
		ui.Flow().FillWidth().Gap(8).LineGap(6).Children(func() {
			if ui.Button(tr("dlp_custom_field.add_btn")).Small().Clicked() {
				name, rx := v.newFieldRuleName, v.newFieldRuleRegex
				v.runAsync(func() func() {
					if err := v.ctrl.AddCustomFieldRule(name, rx); err != nil {
						return nil
					}
					return func() {
						v.newFieldRuleName = ""
						v.newFieldRuleRegex = ""
					}
				})
			}
		})
		if len(v.snap.CustomFieldRules) == 0 {
			wrapBody(tr("dlp_custom_field.empty")).FontSize(12).Muted()
		} else {
			for i, r := range v.snap.CustomFieldRules {
				rule := r
				if i > 0 {
					ui.Row().FillWidth().Height(1).Background(p.Hairline)
				}
				ui.Row().FillWidth().PadY(6).Gap(10).Items(ui.Start).Children(func() {
					statusPill(p, pillPrimary, rule.Name, false)
					ui.Column().Grow(1).Basis(0).Children(func() {
						monoWrap(rule.Regex).FontSize(12)
					})
					if ui.Button(tr("common.delete")).DangerOutline().XSmall().Clicked() {
						rn := rule.Name
						v.runAsync(func() func() {
							_ = v.ctrl.RemoveCustomFieldRule(rn)
							return nil
						})
					}
				})
			}
		}
	})
}

func (v *View) renderAuditConfigPanel(p paletteTokens, isDirty bool) {
	dirtyPanel(p, isDirty, func() {
		sectionHeaderRowDirty(p,
			tr("audit_cfg.title"),
			tr("audit_cfg.desc"),
			isDirty,
			func() {
				if isDirty {
					if ui.Button(tr("common.revert_section")).Ghost().Small().Clicked() {
						v.auditFileInput = v.snap.AuditCfg.File
						v.auditStderrSwitch = v.snap.AuditCfg.Stderr
						v.auditQueryLimitInput = strconv.Itoa(v.snap.AuditCfg.DefaultQueryLimit)
					}
				}
			},
		)
		twoColRow(12,
			func() {
				fieldGroupTip(tr("audit_cfg.file_label"), tr("audit_cfg.file_tip"), func() {
					ui.Row().FillWidth().Gap(6).Items(ui.Center).Children(func() {
						ui.TextField(&v.auditFileInput, "audit.file", "logs/audit.jsonl").Grow(1).Basis(0)
						if ui.Button(tr("common.browse")).Outline().Small().Tooltip(tr("audit_cfg.file_browse_tip")).Clicked() {
							go func() {
								path, err := app.SaveFile(app.SaveFileOptions{
									Title:            tr("audit_cfg.file_dialog"),
									SuggestedName:    "audit.jsonl",
									DefaultExtension: "jsonl",
								})
								if err != nil || strings.TrimSpace(path) == "" {
									return
								}
								v.postUI(func() { v.auditFileInput = filepath.ToSlash(path) })
							}()
						}
					})
				})
			},
			func() {
				fieldGroupTip(tr("audit_cfg.limit_label"), tr("audit_cfg.limit_tip"), func() {
					ui.TextField(&v.auditQueryLimitInput, "default_query_limit", "5000").FillWidth()
				})
			},
		)
		ui.Switch(&v.auditStderrSwitch, tr("audit_cfg.stderr_switch"))
	})
}

// formatUpstreamWorkspacePill 将外部 MCP 的工作区作用域（["*"]、["app"] 或 ["app", "web", "api"]）格式化为卡片/概览标签。
func formatUpstreamWorkspacePill(workspaces []string) (pillTone, string) {
	ids := make([]string, 0, len(workspaces))
	for _, raw := range workspaces {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if s == config.UpstreamWorkspaceAll {
			return pillPrimary, tr("ext.ws_all_pill")
		}
		ids = append(ids, s)
	}
	if len(ids) == 0 {
		return pillNeutral, "ws=-"
	}
	if len(ids) <= 2 {
		return pillNeutral, "ws=" + strings.Join(ids, ", ")
	}
	return pillNeutral, trf("ext.ws_multi_pill", len(ids), strings.Join(ids[:2], ", "))
}

func (v *View) selectedUpstreamWorkspaces(includeExtras bool) []string {
	selected := make([]string, 0, len(v.newUpWorkspaces))
	seen := make(map[string]struct{}, len(v.newUpWorkspaces))
	for _, ws := range v.snap.Workspaces {
		if v.newUpWorkspaces[ws.ID] {
			selected = append(selected, ws.ID)
			seen[ws.ID] = struct{}{}
		}
	}
	if includeExtras {
		var extras []string
		for id, checked := range v.newUpWorkspaces {
			if !checked {
				continue
			}
			if _, ok := seen[id]; !ok {
				extras = append(extras, id)
			}
		}
		sort.Strings(extras)
		selected = append(selected, extras...)
	}
	return selected
}

func (v *View) upstreamWorkspaceDropdownLabel() string {
	if v.newUpWorkspaceMode != "selected" {
		return tr("upstream_form.ws_all")
	}
	selected := v.selectedUpstreamWorkspaces(false)
	if len(selected) == 0 {
		return tr("upstream_form.ws_placeholder")
	}
	if len(selected) <= 2 {
		return strings.Join(selected, ", ")
	}
	return trf("upstream_form.ws_count", len(selected))
}

func (v *View) renderUpstreamWorkspaceMultiDropdown(p paletteTokens) {
	if v.newUpWorkspaceMode == "" {
		v.newUpWorkspaceMode = "all"
	}
	label := v.upstreamWorkspaceDropdownLabel() + "  ▾"
	trigger := ui.Button(label).Outline().FillWidth()
	if trigger.Clicked() {
		v.upWorkspaceDropdownOpen = !v.upWorkspaceDropdownOpen
	}
	ui.Popover(trigger, &v.upWorkspaceDropdownOpen, ui.PopoverSpec{
		Side:                ui.PopoverBottom,
		Align:               ui.Start,
		MatchAnchorWidth:    true,
		Width:               260,
		Padding:             8,
		Instant:             true,
		ConsumeOutsidePress: true,
	}, func() {
		ui.Column().FillWidth().Gap(6).Children(func() {
			isAll := v.newUpWorkspaceMode != "selected"
			if ui.Checkbox(&isAll, tr("upstream_form.ws_all")).Clicked() || isAll != (v.newUpWorkspaceMode != "selected") {
				if isAll {
					v.newUpWorkspaceMode = "all"
					v.newUpWorkspaces = make(map[string]bool)
				} else {
					v.newUpWorkspaceMode = "selected"
				}
			}
			ui.Row().FillWidth().Height(1).Background(p.Hairline)
			if len(v.snap.Workspaces) == 0 {
				wrapBody(tr("upstream_form.ws_none")).FontSize(11).Muted()
				return
			}
			if v.newUpWorkspaces == nil {
				v.newUpWorkspaces = make(map[string]bool)
			}
			ui.Scroll().FillWidth().MaxHeight(220).Children(func() {
				ui.Column().FillWidth().Gap(4).Children(func() {
					for _, ws := range v.snap.Workspaces {
						wsID := ws.ID
						ui.Key("up_ws_opt:" + wsID)
						wasChecked := v.newUpWorkspaceMode == "selected" && v.newUpWorkspaces[wsID]
						checked := wasChecked
						if ui.Checkbox(&checked, v.workspaceDisplayLabel(wsID)).Clicked() || checked != wasChecked {
							if checked {
								v.newUpWorkspaceMode = "selected"
								v.newUpWorkspaces[wsID] = true
							} else {
								delete(v.newUpWorkspaces, wsID)
							}
						}
					}
				})
			})
		})
	})
}

func (v *View) loadUpstreamIntoForm(u config.UpstreamConfig) {
	v.editingUpID = u.ID
	v.newUpID = u.ID
	v.upWorkspaceDropdownOpen = false
	v.newUpWorkspaces = make(map[string]bool)
	if u.IsAllWorkspaces() {
		v.newUpWorkspaceMode = "all"
	} else {
		v.newUpWorkspaceMode = "selected"
		for _, wsID := range u.EffectiveWorkspaces() {
			v.newUpWorkspaces[wsID] = true
		}
	}
	v.newUpTransport = u.Transport
	if v.newUpTransport == "" {
		v.newUpTransport = config.TransportStdio
	}
	v.newUpEnabled = u.Enabled
	v.newUpCommand = u.Command
	v.newUpArgs = formatCommandArgs(u.Args)
	v.newUpWorkingDir = u.WorkingDir
	v.newUpEnvPassthrough.Set(u.EnvPassthrough)
	v.newUpEnvInput = formatKeyValueLines(u.Env)
	v.newUpURL = u.URL
	v.newUpBearerRef = u.BearerTokenRef
	v.newUpHeadersInput = formatKeyValueLines(u.Headers)
	v.newUpTimeout = u.Timeout
	if u.MaxConcurrency > 0 {
		v.newUpMaxConc = strconv.Itoa(u.MaxConcurrency)
	} else {
		v.newUpMaxConc = ""
	}
	if u.MaxResponseBytes > 0 {
		v.newUpMaxRespBytes = strconv.FormatInt(u.MaxResponseBytes, 10)
	} else {
		v.newUpMaxRespBytes = ""
	}
	v.newUpAllowBinary = u.AllowsBinaryOutput()
	v.newUpDefaultAccess = strings.TrimSpace(u.DefaultToolAccess)
	v.newUpWildcardAllow = false
	v.newUpExistingAllow = nil
	for _, a := range u.AllowTools {
		if strings.TrimSpace(a) == "*" {
			v.newUpWildcardAllow = true
		} else if t := strings.TrimSpace(a); t != "" {
			v.newUpExistingAllow = append(v.newUpExistingAllow, t)
		}
	}
	v.newUpDenyTools.Set(u.DenyTools)
	if u.OAuth != nil {
		v.newUpOAuthTokenURL = u.OAuth.TokenURL
		v.newUpOAuthClientID = u.OAuth.ClientID
		v.newUpOAuthSecretRef = u.OAuth.ClientSecretRef
		v.newUpOAuthScopes.Set(u.OAuth.Scopes)
		v.newUpOAuthResource = u.OAuth.Resource
	} else {
		v.newUpOAuthTokenURL = ""
		v.newUpOAuthClientID = ""
		v.newUpOAuthSecretRef = ""
		v.newUpOAuthScopes.Reset()
		v.newUpOAuthResource = ""
	}
	v.showUpAdvanced = true
}

func (v *View) resetUpstreamForm() {
	v.editingUpID = ""
	v.newUpID = ""
	v.newUpWorkspaceMode = "all"
	v.newUpWorkspaces = make(map[string]bool)
	v.upWorkspaceDropdownOpen = false
	v.newUpCommand = ""
	v.newUpArgs = ""
	v.newUpWorkingDir = ""
	v.newUpEnvPassthrough.Reset()
	v.newUpEnvInput = ""
	v.newUpURL = ""
	v.newUpBearerRef = ""
	v.newUpHeadersInput = ""
	v.newUpTimeout = ""
	v.newUpMaxConc = ""
	v.newUpMaxRespBytes = ""
	v.newUpAllowBinary = true
	v.newUpDefaultAccess = ""
	v.newUpWildcardAllow = false
	v.newUpExistingAllow = nil
	v.newUpDenyTools.Reset()
	v.newUpOAuthTokenURL = ""
	v.newUpOAuthClientID = ""
	v.newUpOAuthSecretRef = ""
	v.newUpOAuthScopes.Reset()
	v.newUpOAuthResource = ""
	v.newUpEnabled = false
	v.showUpAdvanced = false
}

func (v *View) buildUpstreamFromForm() (config.UpstreamConfig, error) {
	transportMode := strings.TrimSpace(v.newUpTransport)
	if transportMode == "" {
		transportMode = config.TransportStdio
	}
	allowTools := make([]string, 0, len(v.newUpExistingAllow)+1)
	if v.newUpWildcardAllow {
		allowTools = append(allowTools, "*")
	}
	allowTools = append(allowTools, v.newUpExistingAllow...)
	allowBin := v.newUpAllowBinary
	up := config.UpstreamConfig{
		ID:                strings.TrimSpace(v.newUpID),
		Enabled:           v.newUpEnabled,
		Transport:         transportMode,
		Timeout:           strings.TrimSpace(v.newUpTimeout),
		AllowTools:        allowTools,
		DefaultToolAccess: strings.TrimSpace(v.newUpDefaultAccess),
		DenyTools:         v.newUpDenyTools.Effective(true),
		AllowBinaryOutput: &allowBin,
	}
	if v.newUpWorkspaceMode == "selected" {
		selected := v.selectedUpstreamWorkspaces(true)
		if len(selected) == 0 {
			return config.UpstreamConfig{}, errors.New(tr("upstream_form.err_ws_required"))
		}
		up.Workspaces = selected
		config.NormalizeUpstreamWorkspaces(&up)
	} else {
		up.Workspaces = []string{config.UpstreamWorkspaceAll}
	}
	if s := strings.TrimSpace(v.newUpMaxConc); s != "" {
		val, err := parseIntField(tr("upstream_form.err_max_conc"), s)
		if err != nil {
			return config.UpstreamConfig{}, err
		}
		up.MaxConcurrency = val
	}
	if s := strings.TrimSpace(v.newUpMaxRespBytes); s != "" {
		val, err := parseInt64Field(tr("upstream_form.err_max_resp"), s)
		if err != nil {
			return config.UpstreamConfig{}, err
		}
		up.MaxResponseBytes = val
	}
	if transportMode == config.TransportStdio {
		up.Command = strings.TrimSpace(v.newUpCommand)
		up.Args = parseCommandArgs(v.newUpArgs)
		up.WorkingDir = strings.TrimSpace(v.newUpWorkingDir)
		up.EnvPassthrough = v.newUpEnvPassthrough.Effective(true)
		up.Env = parseKeyValueLines(v.newUpEnvInput)
	} else {
		up.URL = strings.TrimSpace(v.newUpURL)
		up.BearerTokenRef = strings.TrimSpace(v.newUpBearerRef)
		up.Headers = parseKeyValueLines(v.newUpHeadersInput)
		tokURL := strings.TrimSpace(v.newUpOAuthTokenURL)
		clID := strings.TrimSpace(v.newUpOAuthClientID)
		secRef := strings.TrimSpace(v.newUpOAuthSecretRef)
		if tokURL != "" || clID != "" || secRef != "" {
			up.OAuth = &config.UpstreamOAuthConfig{
				TokenURL:        tokURL,
				ClientID:        clID,
				ClientSecretRef: secRef,
				Scopes:          v.newUpOAuthScopes.Effective(true),
				Resource:        strings.TrimSpace(v.newUpOAuthResource),
			}
		}
	}
	return up, nil
}

func (v *View) submitUpstreamForm() {
	up, err := v.buildUpstreamFromForm()
	if err != nil {
		v.showFormError(err)
		return
	}

	origID := v.editingUpID
	v.runAsync(func() func() {
		var err error
		if origID != "" {
			err = v.ctrl.UpdateUpstream(origID, up)
		} else {
			err = v.ctrl.AddUpstream(up)
		}
		if err != nil {
			return nil
		}
		return func() {
			if origID != "" {
				delete(v.discoveredTools, origID)
				delete(v.toolMgrLoading, origID)
				if v.toolManagerUpID == origID {
					v.toolManagerUpID = ""
				}
			}
			delete(v.discoveredTools, up.ID)
			delete(v.toolMgrLoading, up.ID)
			v.resetUpstreamForm()
			v.upstreamFormModalOpen = false
		}
	})
}

func (v *View) renderUpstreamFormPanel(p paletteTokens) {
	ui.Column().FillWidth().Gap(12).Children(func() {
		ui.Flow().FillWidth().Gap(10).LineGap(6).Items(ui.Center).Children(func() {
			ui.Switch(&v.newUpEnabled, tr("upstream_form.enable_switch"))
			advLabel := tr("upstream_form.expand_adv")
			if v.showUpAdvanced {
				advLabel = tr("upstream_form.collapse_adv")
			}
			if ui.Button(advLabel).Outline().Small().Clicked() {
				v.showUpAdvanced = !v.showUpAdvanced
			}
		})

		ui.Row().FillWidth().Gap(10).Items(ui.Start).Children(func() {
			ui.Column().Grow(1).Basis(0).Children(func() {
				fieldGroup(tr("upstream_form.id_label"), 0, func() {
					ui.TextField(&v.newUpID, tr("upstream_form.id_field"), "github").FillWidth()
				})
			})
			ui.Column().Grow(1).Basis(0).Children(func() {
				fieldGroup(tr("upstream_form.ws_label"), 0, func() {
					v.renderUpstreamWorkspaceMultiDropdown(p)
				})
			})
			ui.Column().Shrink(0).Children(func() {
				fieldGroup(tr("upstream_form.transport_label"), 0, func() {
					ui.Choice(&v.newUpTransport, []string{
						config.TransportStdio,
						config.TransportStreamableHTTP,
						config.TransportLegacySSE,
					}, func(t string) string {
						switch t {
						case config.TransportStdio:
							return "Stdio"
						case config.TransportStreamableHTTP:
							return "HTTP"
						case config.TransportLegacySSE:
							return "SSE"
						default:
							return t
						}
					})
				})
			})
		})

		if v.newUpTransport == config.TransportStdio || v.newUpTransport == "" {
			twoColRow(10,
				func() {
					fieldGroup(tr("upstream_form.cmd_label"), 0, func() {
						ui.TextField(&v.newUpCommand, tr("upstream_form.cmd_field"), "npx").FillWidth()
					})
				},
				func() {
					fieldGroup(tr("upstream_form.args_label"), 0, func() {
						ui.TextField(&v.newUpArgs, tr("upstream_form.args_field"), "-y @modelcontextprotocol/server-memory").FillWidth()
					})
				},
			)
		} else {
			twoColRow(10,
				func() {
					fieldGroup(tr("upstream_form.url_label"), 0, func() {
						ui.TextField(&v.newUpURL, tr("upstream_form.url_field"), "http://127.0.0.1:8090/mcp").FillWidth()
					})
				},
				func() {
					fieldGroupTip(tr("upstream_form.bearer_label"), tr("upstream_form.bearer_tip"), func() {
						ui.TextField(&v.newUpBearerRef, tr("upstream_form.bearer_field"), "secret://upstreams/demo/token").FillWidth()
					})
				},
			)
		}

		if v.showUpAdvanced {
			ui.Row().FillWidth().Height(1).Background(p.Hairline)
			ui.Column().FillWidth().Pad(14).Gap(10).Radius(8).Background(p.CanvasBg).Border(1, p.Hairline).Children(func() {
				sectionHeaderRow(tr("upstream_form.adv_title"), tr("upstream_form.adv_desc"), func() {
					if ui.Button(tr("oauth_clients.manage_secrets")).Outline().Small().Clicked() {
						pref := "secret://upstreams/"
						if id := strings.TrimSpace(v.newUpID); id != "" {
							pref = "secret://upstreams/" + id + "/token"
						}
						v.secretMgrKeyInput = pref
						v.secretMgrStatus = SecretStatus{}
						v.secretManagerOpen = true
					}
				})

				if v.newUpTransport == config.TransportStdio || v.newUpTransport == "" {
					twoColRow(10,
						func() {
							fieldGroupTipTop(tr("upstream_form.wd_label"), tr("upstream_form.wd_tip"), func() {
								ui.TextField(&v.newUpWorkingDir, "working_dir", ".").FillWidth()
							})
						},
						func() {
							fieldGroupTipTop(tr("upstream_form.env_pass_label"), tr("upstream_form.env_pass_tip"), func() {
								renderStringListEditor(p, &v.newUpEnvPassthrough, listEditorSpec{
									ID:          "up_env_pass",
									InputLabel:  "env_passthrough",
									Placeholder: "PATH / SYSTEMROOT",
									Tone:        pillNeutral,
									Layout:      listLayoutTags,
									Mono:        true,
									SplitComma:  true,
								})
							})
						},
					)
					fieldGroup(tr("upstream_form.env_label"), 0, func() {
						ui.TextArea(&v.newUpEnvInput, "env", "NODE_ENV=production\nLOG_LEVEL=warn").FillWidth().Height(72)
					})
				} else {
					fieldGroup(tr("upstream_form.headers_label"), 0, func() {
						ui.TextArea(&v.newUpHeadersInput, "headers", "X-Client: remote-coding-mcp\nAccept: application/json").FillWidth().Height(72)
					})
					wrapBody(tr("upstream_form.oauth_heading")).FontSize(12).Weight(gfx.WeightMedium).Muted()
					ui.Grid(220).FillWidth().Gap(10).Children(func() {
						fieldGroup("Token URL (oauth.token_url)", 0, func() {
							ui.TextField(&v.newUpOAuthTokenURL, "token_url", "https://auth.example.com/oauth/token").FillWidth()
						})
						fieldGroup("Client ID (oauth.client_id)", 0, func() {
							ui.TextField(&v.newUpOAuthClientID, "client_id", "mcp-gateway").FillWidth()
						})
						fieldGroup(tr("upstream_form.oauth_secret_label"), 0, func() {
							ui.TextField(&v.newUpOAuthSecretRef, "client_secret_ref", "secret://upstreams/demo/oauth_secret").FillWidth()
						})
					})
					twoColRow(10,
						func() {
							fieldGroupTop(tr("upstream_form.oauth_resource_label"), func() {
								ui.TextField(&v.newUpOAuthResource, "resource", "https://upstream.example.com/mcp").FillWidth()
							})
						},
						func() {
							fieldGroupTop(tr("upstream_form.oauth_scopes_label"), func() {
								renderStringListEditor(p, &v.newUpOAuthScopes, listEditorSpec{
									ID:          "up_oauth_scopes",
									InputLabel:  "scopes",
									Placeholder: "mcp:read",
									Tone:        pillPrimary,
									Layout:      listLayoutTags,
									Mono:        true,
									SplitComma:  true,
								})
							})
						},
					)
				}

				threeColRow(10,
					func() {
						fieldGroup(tr("upstream_form.timeout_label"), 0, func() {
							ui.TextField(&v.newUpTimeout, "timeout", "30s").FillWidth()
						})
					},
					func() {
						fieldGroup(tr("upstream_form.max_conc_label"), 0, func() {
							ui.TextField(&v.newUpMaxConc, "max_concurrency", "4").FillWidth()
						})
					},
					func() {
						fieldGroup(tr("upstream_form.max_resp_label"), 0, func() {
							ui.TextField(&v.newUpMaxRespBytes, "max_response_bytes", "2097152").FillWidth()
						})
					},
				)
				twoColRow(12,
					func() {
						fieldGroupTipTop(tr("upstream_form.default_access_label"), tr("upstream_form.default_access_tip"), func() {
							ui.Choice(&v.newUpDefaultAccess, []string{
								"",
								config.ToolAccessAuto,
								config.ToolAccessRead,
								config.ToolAccessWrite,
							}, func(acc string) string {
								switch acc {
								case "":
									return tr("upstream_form.default_access_none")
								case config.ToolAccessAuto:
									return tr("upstream_form.default_access_auto")
								case config.ToolAccessRead:
									return tr("upstream_form.default_access_read")
								case config.ToolAccessWrite:
									return tr("upstream_form.default_access_write")
								default:
									return acc
								}
							})
						})
					},
					func() {
						fieldGroupTop(tr("upstream_form.deny_tools_label"), func() {
							renderStringListEditor(p, &v.newUpDenyTools, listEditorSpec{
								ID:          "up_deny_tools",
								InputLabel:  "deny_tools",
								Placeholder: "delete_repo / force_push",
								Tone:        pillDanger,
								Layout:      listLayoutTags,
								Mono:        true,
								SplitComma:  true,
							})
						})
					},
				)
				ui.Column().FillWidth().Gap(4).Children(func() {
					ui.Switch(&v.newUpWildcardAllow, tr("upstream_form.wildcard_switch"))
					wrapBody(tr("upstream_form.wildcard_tip")).FontSize(11).Muted()
				})
				ui.Switch(&v.newUpAllowBinary, tr("upstream_form.allow_binary_switch"))
			})
		}
	})
}

func (v *View) renderAdvancedBudgets(p paletteTokens, ds dirtySummary) {
	pageHeader(tr("advanced.title"), tr("advanced.desc"), func() {
		if ui.Button(tr("advanced.reset_btn")).Outline().Small().Tooltip(tr("advanced.reset_tip")).Clicked() {
			v.runAsync(func() func() {
				if err := v.ctrl.ResetBudgetsToDefault(); err != nil {
					return nil
				}
				return func() { v.syncBudgetsFromSnapshot(v.snap) }
			})
		}
		if ds.BudgetsDirty {
			if ui.Button(tr("advanced.undo_btn")).Ghost().Small().Clicked() {
				v.syncBudgetsFromSnapshot(v.snap)
			}
		}
	})

	// 1. 文本文件安全预算
	dirtyPanel(p, ds.BudgetsDirty || ds.SectionDirty[SectionBudgets], func() {
		sectionHeadingDirty(p, tr("advanced.file_title"), tr("advanced.file_desc"), ds.BudgetsDirty)
		ui.Column().MaxWidth(360).FillWidth().Children(func() {
			fieldGroupTip(tr("advanced.file_max_label"), tr("advanced.file_max_tip"), func() {
				ui.TextField(&v.budgetMaxFileBytes, "max_file_bytes", "2097152").FillWidth()
			})
		})
	})

	// 2. 图片媒体读取预算（对称 2×2 排布）
	dirtyPanel(p, ds.BudgetsDirty, func() {
		sectionHeading(tr("advanced.media_title"), tr("advanced.media_desc"))
		twoColRow(12,
			func() {
				fieldGroupTip(tr("advanced.media_src_label"), tr("advanced.media_src_tip"), func() {
					ui.TextField(&v.budgetImgMaxSource, "max_source_bytes", "15728640").FillWidth()
				})
			},
			func() {
				fieldGroupTip(tr("advanced.media_px_label"), tr("advanced.media_px_tip"), func() {
					ui.TextField(&v.budgetImgMaxPixels, "max_pixels", "36000000").FillWidth()
				})
			},
		)
		twoColRow(12,
			func() {
				fieldGroupTip(tr("advanced.media_dim_label"), tr("advanced.media_dim_tip"), func() {
					ui.TextField(&v.budgetImgDefDim, "default_max_dimension", "1600").FillWidth()
				})
			},
			func() {
				fieldGroupTip(tr("advanced.media_out_label"), tr("advanced.media_out_tip"), func() {
					ui.TextField(&v.budgetImgMaxOut, "max_output_bytes", "1572864").FillWidth()
				})
			},
		)
	})

	// 3. 受控命令执行预算（对称 3×2 / 窄屏 2×3）
	dirtyPanel(p, ds.BudgetsDirty, func() {
		sectionHeading(tr("advanced.exec_title"), tr("advanced.exec_desc"))
		ui.Grid(220).FillWidth().Gap(12).Children(func() {
			fieldGroupTip(tr("advanced.exec_def_to_label"), tr("advanced.exec_def_to_tip"), func() {
				ui.TextField(&v.budgetExecDefTimeout, "default_timeout_sec", "30").FillWidth()
			})
			fieldGroupTip(tr("advanced.exec_max_to_label"), tr("advanced.exec_max_to_tip"), func() {
				ui.TextField(&v.budgetExecMaxTimeout, "max_timeout_sec", "180").FillWidth()
			})
			fieldGroupTip(tr("advanced.exec_conc_label"), tr("advanced.exec_conc_tip"), func() {
				ui.TextField(&v.budgetExecMaxConc, "max_concurrent", "2").FillWidth()
			})
			fieldGroupTip(tr("advanced.exec_pending_label"), tr("advanced.exec_pending_tip"), func() {
				ui.TextField(&v.budgetExecMaxPending, "max_pending_approvals", "3").FillWidth()
			})
			fieldGroupTip(tr("advanced.exec_approval_to_label"), tr("advanced.exec_approval_to_tip"), func() {
				ui.TextField(&v.budgetExecApprovalTO, "approval_timeout_sec", "60").FillWidth()
			})
			fieldGroupTip(tr("advanced.exec_out_label"), tr("advanced.exec_out_tip"), func() {
				ui.TextField(&v.budgetExecMaxOut, "max_output_bytes", "262144").FillWidth()
			})
		})
	})

	// 4. 配置文件与磁盘同步工具
	panel(p, func() {
		sectionHeaderRow(tr("advanced.cfg_title"), tr("advanced.cfg_desc"), func() {
			if v.snap.ConfigPath != "" {
				if ui.Button(tr("advanced.open_dir_btn")).Outline().Small().Clicked() {
					dir := filepath.Dir(v.snap.ConfigPath)
					go func() {
						if err := app.OpenPath(dir); err != nil {
							v.postUI(func() { v.pushToast(toastError, tr("advanced.open_failed"), err.Error(), true) })
						}
					}()
				}
				if ui.Button(tr("advanced.reload_btn")).Outline().Small().Tooltip(tr("advanced.reload_tip")).Clicked() {
					v.runAsync(func() func() {
						if err := v.ctrl.ReloadConfigFromDisk(); err != nil {
							return nil
						}
						return func() {
							v.palette = buildPalette(v.darkMode)
							if v.themePtr != nil {
								*v.themePtr = v.palette.Theme
							}
							v.syncFormsFromSnapshot(v.snap)
							v.syncEditingWorkspaceFromSnapshot(v.snap)
						}
					})
				}
			}
		})
		if v.snap.ConfigPath != "" {
			ui.Column().FillWidth().Pad(10).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
				monoWrap(filepath.ToSlash(v.snap.ConfigPath)).FontSize(12).Muted()
			})
		} else {
			wrapBody(tr("advanced.no_cfg_path")).FontSize(12).Muted()
		}
	})

	// 4.5 界面语言偏好（支持恢复为跟随系统 auto）
	panel(p, func() {
		langVal := strings.TrimSpace(v.snap.UILanguage)
		if langVal == "" {
			langVal = i18n.LangAuto
		}
		prevLang := langVal
		sectionHeaderRow(tr("advanced.lang_title"), tr("advanced.lang_desc"), func() {
			ui.Choice(&langVal, []string{i18n.LangAuto, i18n.LangZH, i18n.LangEN}, func(l string) string {
				switch l {
				case i18n.LangZH:
					return tr("advanced.lang_zh")
				case i18n.LangEN:
					return tr("advanced.lang_en")
				default:
					return tr("advanced.lang_auto")
				}
			})
		})
		if langVal != prevLang {
			v.SetLanguage(langVal)
		}
	})

	// 5. 版本与构建信息
	info := buildinfo.Current()
	panel(p, func() {
		sectionHeaderRow(tr("advanced.about_title"), tr("advanced.about_desc"), func() {
			if ui.Button(tr("advanced.about_copy_btn")).Outline().Small().Clicked() {
				text := info.Format("remote-coding-mcp-gui")
				go func() {
					_ = app.SetClipboardText(text)
					v.postUI(func() { v.pushToast(toastSuccess, tr("toast.copied"), tr("advanced.about_copied"), false) })
				}()
			}
		})
		ui.Grid(220).FillWidth().Gap(10).Children(func() {
			kvMiniCard(p, tr("advanced.about_version"), info.Version)
			kvMiniCard(p, tr("advanced.about_commit"), orDash(info.Commit))
			kvMiniCard(p, tr("advanced.about_built"), orDash(info.BuildTime))
			kvMiniCard(p, tr("advanced.about_runtime"), info.GoVersion+" · "+info.Platform)
		})
	})
}

func kvMiniCard(p paletteTokens, label, value string) {
	ui.Column().FillWidth().Pad(10).Gap(3).Radius(6).Background(p.CodeBg).Border(1, p.Hairline).Children(func() {
		ui.Text(label).FontSize(11).Muted()
		monoWrap(value).FontSize(12)
	})
}

func (v *View) showFormError(err error) {
	if err == nil {
		return
	}
	v.pushToast(toastError, tr("form.validation_failed"), err.Error(), true)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func parseKeyValueLines(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		eqIdx := strings.IndexByte(line, '=')
		colonIdx := strings.IndexByte(line, ':')
		sepIdx := -1
		switch {
		case eqIdx >= 0 && colonIdx >= 0:
			if eqIdx < colonIdx {
				sepIdx = eqIdx
			} else {
				sepIdx = colonIdx
			}
		case eqIdx >= 0:
			sepIdx = eqIdx
		case colonIdx >= 0:
			sepIdx = colonIdx
		}
		if sepIdx > 0 {
			k := strings.TrimSpace(line[:sepIdx])
			val := strings.TrimSpace(line[sepIdx+1:])
			if k != "" {
				out[k] = val
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func formatKeyValueLines(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, "\n")
}

func parseIntField(label, raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%s", trf("form.err_empty", label))
	}
	val, err := strconv.Atoi(s)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("%s", trf("form.err_pos_int", label))
	}
	return val, nil
}

func parseInt64Field(label, raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%s", trf("form.err_empty", label))
	}
	val, err := strconv.ParseInt(s, 10, 64)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("%s", trf("form.err_pos_int", label))
	}
	return val, nil
}

// parseCommandArgs 解析命令行参数字符串，支持单引号、双引号以及双引号内的 \" / \\ 转义，
// 同时保留 Windows 路径中的普通反斜杠（如 "C:\Program Files\app"）。
func parseCommandArgs(raw string) []string {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote rune

	runes := []rune(raw)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(runes) {
				next := runes[i+1]
				if next == '"' || next == '\\' {
					cur.WriteRune(next)
					i++
					continue
				}
			}
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteRune(ch)
			continue
		}

		switch ch {
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '"', '\'':
			quote = ch
			inToken = true
		default:
			cur.WriteRune(ch)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}

// formatCommandArgs 将参数切片序列化为可无损回读的单行参数字符串。
func formatCommandArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	parts := make([]string, 0, len(args))
	for _, a := range args {
		needsQuote := a == "" || strings.ContainsAny(a, " \t\r\n\"'")
		if !needsQuote {
			parts = append(parts, a)
			continue
		}
		var b strings.Builder
		b.WriteByte('"')
		for _, ch := range a {
			if ch == '"' || ch == '\\' {
				b.WriteByte('\\')
			}
			b.WriteRune(ch)
		}
		b.WriteByte('"')
		parts = append(parts, b.String())
	}
	return strings.Join(parts, " ")
}
