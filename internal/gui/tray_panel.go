package gui

import (
	"fmt"
	"time"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
	"github.com/vivaui/viva/ui/desktop"

	"github.com/jianhongyu136/remote-coding-mcp/internal/runtime"
)

var iconPower = gfx.Icon{
	ViewBox: 24, Stroke: 1.9, Cap: gfx.CapRound, Join: gfx.JoinRound,
	Commands: []gfx.PathCommand{
		gfx.MoveTo(12, 3),
		gfx.LineTo(12, 11.5),
		gfx.MoveTo(17.2, 6.2),
		gfx.QuadTo(21, 9.6, 20.4, 14.5),
		gfx.QuadTo(19.5, 20.5, 12, 20.5),
		gfx.QuadTo(4.5, 20.5, 3.6, 14.5),
		gfx.QuadTo(3, 9.6, 6.8, 6.2),
	},
}

type trayPanelState struct {
	runtime      runtime.StateSnapshot
	sessionCount int
	darkMode     bool
}

type trayMenuActions struct {
	onShowWindow    func()
	onToggleService func(currentlyRunning bool)
	onToggleTempRO  func(currentlyTempRO bool)
	onQuit          func()
}

func captureTrayPanelState(ctrl *Controller, darkMode bool) trayPanelState {
	rt := ctrl.RuntimeSnapshot()
	sessionCount := 0
	if rt.Running {
		sessionCount = len(ctrl.ActiveSessions())
	}
	return trayPanelState{
		runtime:      rt,
		sessionCount: sessionCount,
		darkMode:     darkMode,
	}
}

// buildTrayHoverPreview 构建托盘悬停时的 Viva 自绘状态预览卡片（非激活浮窗）。
func buildTrayHoverPreview(ctrl *Controller, darkMode bool, onOpened func(*app.Window), onClosed func()) app.StatusPreview {
	st := captureTrayPanelState(ctrl, darkMode)
	p := buildPalette(st.darkMode)
	theme := p.Theme
	// 透明浮窗需要将 Page 背景置为完全透明，否则 Page 根底色会填满圆角外侧的四个直角区域。
	theme.Background = gfx.Color{}

	const width = 286
	height := 86
	if st.runtime.Running {
		height = 138
	}

	page := ui.NewPage(ui.PageConfig{
		Theme: &theme,
		View: func() {
			renderTrayHoverCard(p, st)
		},
	})
	cfg := desktop.Configure(page, app.Config{
		Width:       width,
		Height:      height,
		Transparent: true,
		ClearColor:  app.Color{},
		OnClosed: func() {
			if onClosed != nil {
				onClosed()
			}
		},
	})
	return app.StatusPreview{
		Config: cfg,
		Opened: func(w *app.Window, err error) {
			if err == nil && w != nil && onOpened != nil {
				onOpened(w)
			}
		},
	}
}

func renderTrayHoverCard(p paletteTokens, st trayPanelState) {
	rt := st.runtime
	ui.Column().FillWidth().FillHeight().Radius(10).Background(p.PanelBg).Border(1, p.Hairline).Pad(12).Gap(10).Children(func() {
		ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
			ui.Image(appIconBitmap()).Size(20, 20).Shrink(0)
			ui.Text(tr("app.name")).FontSize(12.5).Weight(gfx.WeightSemibold).Shrink(0)
			ui.Spacer()
			if rt.Running {
				statusPill(p, pillSuccess, tr("titlebar.status.running"), true)
			} else {
				statusPill(p, pillNeutral, tr("titlebar.status.stopped"), true)
			}
		})

		if !rt.Running {
			wrapBody(tr("tray.preview.stopped_hint")).FontSize(11.5).Muted()
			return
		}

		ui.Row().FillWidth().Height(22).Gap(6).Items(ui.Center).Children(func() {
			ui.Text(rt.ListenAddr).FontSize(11).Mono().Muted().Shrink(0)
			ui.Spacer()
			if rt.EffectiveReadOnly {
				statusPill(p, pillWarning, tr("titlebar.status.readonly"), false)
			}
		})

		ui.Row().FillWidth().Gap(6).Children(func() {
			trayMiniStat(p, tr("tray.label.uptime"), formatUptime(uptimeSince(rt.StartedAt)), true)
			trayMiniStat(p, tr("tray.label.sessions"), fmt.Sprintf("%d", st.sessionCount), false)
			trayMiniStat(p, tr("tray.label.inflight"), fmt.Sprintf("%d", rt.InFlight), false)
		})

		if c := ui.Canvas(); c != nil {
			c.RequestFrameIn(time.Second)
		}
	})
}

func trayMiniStat(p paletteTokens, label, value string, wider bool) {
	col := ui.Column().Basis(0).PadX(8).PadY(6).Gap(2).Radius(6).Background(p.TitlebarBg).Border(1, p.Hairline)
	if wider {
		col = col.Grow(1.6)
	} else {
		col = col.Grow(1)
	}
	col.Children(func() {
		ui.Text(label).FontSize(10).Muted()
		ui.Text(value).FontSize(12).Weight(gfx.WeightSemibold).Mono()
	})
}

// openTrayMenuPanel 在托盘图标旁打开 Viva 自绘右键菜单浮窗（失焦自动关闭）。
func openTrayMenuPanel(
	application *app.Application,
	anchor app.StatusAnchor,
	ctrl *Controller,
	darkMode bool,
	actions trayMenuActions,
	onClosed func(),
) (*app.Window, error) {
	st := captureTrayPanelState(ctrl, darkMode)
	p := buildPalette(st.darkMode)
	theme := p.Theme

	const width = 278
	height := 180
	if st.runtime.Running {
		height = 298
	}

	var panelWin *app.Window
	dismiss := func() {
		if panelWin != nil {
			panelWin.Close()
		}
	}

	cfg := app.Config{
		Width:      width,
		Height:     height,
		WindowMode: app.WindowPanel,
		Anchor:     anchor,
		ClearColor: p.ClearColor,
		WindowBorderColor: func() app.Color {
			return p.WindowBorder
		},
		OnClosed: func() {
			panelWin = nil
			if onClosed != nil {
				onClosed()
			}
		},
	}

	pageCfg := ui.PageConfig{
		Theme: &theme,
		View: func() {
			renderTrayMenuPanel(p, st, dismiss, actions)
		},
	}

	opened, err := desktop.OpenWindow(application, cfg, pageCfg)
	if err != nil {
		return nil, err
	}
	panelWin = opened
	return opened, nil
}

func renderTrayMenuPanel(p paletteTokens, st trayPanelState, dismiss func(), actions trayMenuActions) {
	rt := st.runtime
	ui.Column().FillWidth().FillHeight().Background(p.PanelBg).Border(1, p.Hairline).Children(func() {
		// 顶部状态头（带应用图标、运行态徽章与核心实时指标）
		ui.Column().FillWidth().Background(p.TitlebarBg).Pad(12).Gap(8).Children(func() {
			ui.Row().FillWidth().Gap(8).Items(ui.Center).Children(func() {
				ui.Image(appIconBitmap()).Size(22, 22).Shrink(0)
				ui.Text(tr("app.name")).FontSize(12.5).Weight(gfx.WeightSemibold).Shrink(0)
				ui.Spacer()
				if rt.Running {
					statusPill(p, pillSuccess, tr("titlebar.status.running"), true)
				} else {
					statusPill(p, pillNeutral, tr("titlebar.status.stopped"), true)
				}
			})

			if rt.Running {
				ui.Row().FillWidth().Height(22).Gap(6).Items(ui.Center).Children(func() {
					ui.Text(rt.ListenAddr).FontSize(11).Mono().Muted().Shrink(0)
					ui.Spacer()
					if rt.EffectiveReadOnly {
						statusPill(p, pillWarning, tr("titlebar.status.readonly"), false)
					}
				})
				ui.Row().FillWidth().Gap(6).Children(func() {
					trayMiniStat(p, tr("tray.label.uptime"), formatUptime(uptimeSince(rt.StartedAt)), true)
					trayMiniStat(p, tr("tray.label.sessions"), fmt.Sprintf("%d", st.sessionCount), false)
					trayMiniStat(p, tr("tray.label.inflight"), fmt.Sprintf("%d", rt.InFlight), false)
				})
				if c := ui.Canvas(); c != nil {
					c.RequestFrameIn(time.Second)
				}
			}
		})

		ui.Row().FillWidth().Height(1).Background(p.Hairline)

		// 快捷操作列表
		ui.Column().FillWidth().Pad(6).Gap(2).Children(func() {
			if trayMenuActionRow(p, iconOverview, tr("tray.show_window"), "", false, false) {
				dismiss()
				if actions.onShowWindow != nil {
					actions.onShowWindow()
				}
			}

			if rt.Running {
				if trayMenuActionRow(p, iconGateway, tr("sidebar.stop_server"), "", false, false) {
					dismiss()
					if actions.onToggleService != nil {
						actions.onToggleService(true)
					}
				}
				roLabel := tr("tray.enable_temp_ro")
				if rt.TempReadOnly {
					roLabel = tr("tray.disable_temp_ro")
				}
				if trayMenuActionRow(p, iconLock, roLabel, "", rt.TempReadOnly, false) {
					dismiss()
					if actions.onToggleTempRO != nil {
						actions.onToggleTempRO(rt.TempReadOnly)
					}
				}
			} else {
				if trayMenuActionRow(p, iconGateway, tr("sidebar.start_server"), "", false, false) {
					dismiss()
					if actions.onToggleService != nil {
						actions.onToggleService(false)
					}
				}
			}

			ui.Row().FillWidth().PadY(4).PadX(6).Children(func() {
				ui.Row().FillWidth().Height(1).Background(p.Hairline)
			})

			if trayMenuActionRow(p, iconPower, tr("tray.quit"), "", false, true) {
				dismiss()
				if actions.onQuit != nil {
					actions.onQuit()
				}
			}
		})
	})
}

func trayMenuActionRow(p paletteTokens, icon gfx.Icon, label, badge string, highlightWarning, destructive bool) bool {
	fg := p.Theme.Foreground
	iconColor := p.Theme.MutedForeground
	hoverBg := p.NavHoverBg
	if highlightWarning {
		fg = p.Theme.Warning
		iconColor = p.Theme.Warning
		hoverBg = p.WarningSoftBg
	} else if destructive {
		fg = p.Theme.Danger
		iconColor = p.Theme.Danger
		hoverBg = p.DangerSoftBg
	}

	row := ui.Row().FillWidth().Height(34).PadX(10).Gap(9).Radius(6).Items(ui.Center).
		Hit(ui.ID(), label).
		Transition().
		Hover(ui.Look{}.Background(hoverBg)).
		Pressed(ui.Look{}.Background(p.Theme.Muted)).
		Children(func() {
			ui.Icon(icon).Size(15, 15).Color(iconColor).Shrink(0)
			ui.Text(label).FontSize(12.5).Weight(gfx.WeightMedium).Color(fg).Shrink(0)
			if badge != "" {
				ui.Spacer()
				ui.Text(badge).FontSize(11).Mono().Muted().Shrink(0)
			}
		})
	return row.Clicked()
}
