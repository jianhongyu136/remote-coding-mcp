package gui

import (
	"bytes"
	_ "embed"
	"image"
	"image/png"
	"sync"

	"github.com/vivaui/viva/app"
	"github.com/vivaui/viva/gfx"
	"github.com/vivaui/viva/ui"
	xdraw "golang.org/x/image/draw"
)

const (
	titlebarHeight      float32 = 44
	sidebarWidth        float32 = 236
	windowDefaultWidth  int     = 1180
	windowDefaultHeight int     = 780
	windowMinWidth      int     = 1020
	windowMinHeight     int     = 660
)

// paletteTokens 保存主题衍生的自定义语义表面色，保证亮/暗模式均维持清晰层次、高对比度与一致语义。
type paletteTokens struct {
	Theme          gfx.Theme
	TitlebarBg     gfx.Color
	SidebarBg      gfx.Color
	CanvasBg       gfx.Color
	PanelBg        gfx.Color
	CodeBg         gfx.Color
	Hairline       gfx.Color
	NavActiveBg    gfx.Color
	NavHoverBg     gfx.Color
	SuccessSoftBg  gfx.Color
	WarningSoftBg  gfx.Color
	DangerSoftBg   gfx.Color
	PrimarySoftBg  gfx.Color
	DirtyBorder    gfx.Color
	DirtySoftBg    gfx.Color
	RowHoverBg     gfx.Color
	ClearColor     app.Color
	WindowBorder   app.Color
	WindowControls app.WindowControlsStyle
}

func buildPalette(dark bool) paletteTokens {
	if dark {
		t := gfx.DarkTheme()
		t.Background = gfx.RGB(17, 21, 28)
		t.Foreground = gfx.RGB(241, 245, 249)
		t.Card = gfx.RGB(24, 29, 39)
		t.CardForeground = gfx.RGB(241, 245, 249)
		t.CardElevated = gfx.RGB(31, 37, 49)
		t.Popover = gfx.RGB(26, 32, 43)
		t.PopoverForeground = gfx.RGB(241, 245, 249)
		t.Muted = gfx.RGB(33, 40, 54)
		t.MutedForeground = gfx.RGB(148, 163, 184)
		t.Border = gfx.RGBA(255, 255, 255, 0.10)
		t.Hover = gfx.RGB(35, 42, 56)
		t.Input = gfx.RGBA(255, 255, 255, 0.15)
		t.Primary = gfx.RGB(59, 130, 246)
		t.PrimaryForeground = gfx.RGB(255, 255, 255)
		t.Secondary = gfx.RGB(35, 42, 56)
		t.SecondaryForeground = gfx.RGB(226, 232, 240)
		t.Accent = gfx.RGB(35, 42, 56)
		t.AccentForeground = gfx.RGB(248, 250, 252)
		t.Ring = gfx.RGB(96, 165, 250)
		t.Success = gfx.RGB(34, 197, 94)
		t.Warning = gfx.RGB(245, 158, 11)
		t.Danger = gfx.RGB(251, 113, 133)
		t.DangerForeground = gfx.RGB(255, 255, 255)
		t.Metrics.RadiusControl = 6
		t.Metrics.RadiusSurface = 9
		t.Metrics.ControlHeight = 32
		t.Metrics.FontSizeS = 12
		t.Metrics.FontSizeM = 13

		return paletteTokens{
			Theme:         t,
			TitlebarBg:    gfx.RGB(12, 15, 21),
			SidebarBg:     gfx.RGB(14, 17, 23),
			CanvasBg:      t.Background,
			PanelBg:       t.Card,
			CodeBg:        gfx.RGB(15, 19, 27),
			Hairline:      gfx.RGBA(255, 255, 255, 0.09),
			NavActiveBg:   gfx.RGBA(59, 130, 246, 0.15),
			NavHoverBg:    gfx.RGBA(255, 255, 255, 0.05),
			SuccessSoftBg: gfx.RGBA(34, 197, 94, 0.14),
			WarningSoftBg: gfx.RGBA(245, 158, 11, 0.15),
			DangerSoftBg:  gfx.RGBA(251, 113, 133, 0.14),
			PrimarySoftBg: gfx.RGBA(59, 130, 246, 0.16),
			DirtyBorder:   gfx.RGBA(245, 158, 11, 0.50),
			DirtySoftBg:   gfx.RGBA(245, 158, 11, 0.08),
			RowHoverBg:    gfx.RGBA(255, 255, 255, 0.04),
			ClearColor:    toAppColor(t.Background),
			WindowBorder:  app.Color{Red: 0.18, Green: 0.21, Blue: 0.28, Alpha: 1},
			WindowControls: app.WindowControlsStyle{
				Foreground:      gfx.RGB(203, 213, 225),
				Hover:           gfx.RGBA(255, 255, 255, 0.09),
				Pressed:         gfx.RGBA(255, 255, 255, 0.15),
				Close:           gfx.RGB(220, 38, 38),
				CloseForeground: gfx.RGB(255, 255, 255),
				Minimize:        tr("window.minimize"),
				Maximize:        tr("window.maximize"),
				Restore:         tr("window.restore"),
				CloseName:       tr("window.close"),
			},
		}
	}

	// 默认亮色主题：Precision Drafting Slate & Signal Cobalt
	t := gfx.LightTheme()
	t.Background = gfx.RGB(244, 246, 249)
	t.Foreground = gfx.RGB(15, 23, 42)
	t.Card = gfx.RGB(255, 255, 255)
	t.CardForeground = gfx.RGB(15, 23, 42)
	t.CardElevated = gfx.RGB(250, 251, 253)
	t.Popover = gfx.RGB(255, 255, 255)
	t.PopoverForeground = gfx.RGB(15, 23, 42)
	t.Muted = gfx.RGB(236, 240, 245)
	t.MutedForeground = gfx.RGB(87, 98, 117)
	t.Border = gfx.RGB(220, 226, 235)
	t.Hover = gfx.RGB(239, 243, 248)
	t.Input = gfx.RGB(209, 217, 228)
	t.Primary = gfx.RGB(29, 78, 216)
	t.PrimaryForeground = gfx.RGB(255, 255, 255)
	t.Secondary = gfx.RGB(236, 240, 246)
	t.SecondaryForeground = gfx.RGB(30, 41, 59)
	t.Accent = gfx.RGB(236, 240, 246)
	t.AccentForeground = gfx.RGB(15, 23, 42)
	t.Ring = gfx.RGB(59, 130, 246)
	t.Success = gfx.RGB(21, 128, 61)
	t.Warning = gfx.RGB(180, 83, 9)
	t.Danger = gfx.RGB(190, 18, 60)
	t.DangerForeground = gfx.RGB(255, 255, 255)
	t.Metrics.RadiusControl = 6
	t.Metrics.RadiusSurface = 9
	t.Metrics.ControlHeight = 32
	t.Metrics.FontSizeS = 12
	t.Metrics.FontSizeM = 13

	return paletteTokens{
		Theme:         t,
		TitlebarBg:    gfx.RGB(233, 238, 244),
		SidebarBg:     gfx.RGB(238, 242, 247),
		CanvasBg:      t.Background,
		PanelBg:       t.Card,
		CodeBg:        gfx.RGB(243, 246, 250),
		Hairline:      gfx.RGB(220, 226, 235),
		NavActiveBg:   gfx.RGBA(29, 78, 216, 0.10),
		NavHoverBg:    gfx.RGBA(15, 23, 42, 0.05),
		SuccessSoftBg: gfx.RGBA(21, 128, 61, 0.11),
		WarningSoftBg: gfx.RGBA(180, 83, 9, 0.11),
		DangerSoftBg:  gfx.RGBA(190, 18, 60, 0.10),
		PrimarySoftBg: gfx.RGBA(29, 78, 216, 0.10),
		DirtyBorder:   gfx.RGBA(180, 83, 9, 0.45),
		DirtySoftBg:   gfx.RGBA(180, 83, 9, 0.06),
		RowHoverBg:    gfx.RGBA(15, 23, 42, 0.035),
		ClearColor:    toAppColor(t.Background),
		WindowBorder:  app.Color{Red: 0.78, Green: 0.82, Blue: 0.87, Alpha: 1},
		WindowControls: app.WindowControlsStyle{
			Foreground:      gfx.RGB(51, 65, 85),
			Hover:           gfx.RGBA(15, 23, 42, 0.07),
			Pressed:         gfx.RGBA(15, 23, 42, 0.13),
			Close:           gfx.RGB(220, 38, 38),
			CloseForeground: gfx.RGB(255, 255, 255),
			Minimize:        tr("window.minimize"),
			Maximize:        tr("window.maximize"),
			Restore:         tr("window.restore"),
			CloseName:       tr("window.close"),
		},
	}
}

func toAppColor(c gfx.Color) app.Color {
	return app.Color{
		Red:   float64(c.Red),
		Green: float64(c.Green),
		Blue:  float64(c.Blue),
		Alpha: float64(c.Alpha),
	}
}

// --- 精炼几何矢量图标（24x24 viewBox，圆润端点） ---

var (
	iconBrand = gfx.Icon{
		ViewBox: 24, Stroke: 1.9, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(12, 2.5),
			gfx.LineTo(20, 5.5),
			gfx.LineTo(20, 12.2),
			gfx.QuadTo(20, 18.2, 12, 21.5),
			gfx.QuadTo(4, 18.2, 4, 12.2),
			gfx.LineTo(4, 5.5),
			gfx.ClosePath(),
			gfx.MoveTo(8.5, 10),
			gfx.LineTo(11, 12.3),
			gfx.LineTo(8.5, 14.6),
			gfx.MoveTo(12.5, 14.6),
			gfx.LineTo(15.8, 14.6),
		},
	}

	iconOverview = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(3, 12),
			gfx.LineTo(7, 12),
			gfx.LineTo(9.5, 5.5),
			gfx.LineTo(14.5, 18.5),
			gfx.LineTo(17, 12),
			gfx.LineTo(21, 12),
		},
	}

	iconFolder = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(3, 7),
			gfx.QuadTo(3, 5, 5, 5),
			gfx.LineTo(9.5, 5),
			gfx.LineTo(11.5, 7.5),
			gfx.LineTo(19, 7.5),
			gfx.QuadTo(21, 7.5, 21, 9.5),
			gfx.LineTo(21, 17.5),
			gfx.QuadTo(21, 19.5, 19, 19.5),
			gfx.LineTo(5, 19.5),
			gfx.QuadTo(3, 19.5, 3, 17.5),
			gfx.ClosePath(),
		},
	}

	iconLock = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(6, 11),
			gfx.LineTo(18, 11),
			gfx.QuadTo(19.5, 11, 19.5, 12.5),
			gfx.LineTo(19.5, 19),
			gfx.QuadTo(19.5, 20.5, 18, 20.5),
			gfx.LineTo(6, 20.5),
			gfx.QuadTo(4.5, 20.5, 4.5, 19),
			gfx.LineTo(4.5, 12.5),
			gfx.QuadTo(4.5, 11, 6, 11),
			gfx.ClosePath(),
			gfx.MoveTo(8, 11),
			gfx.LineTo(8, 7.5),
			gfx.CubicTo(8, 4.5, 16, 4.5, 16, 7.5),
			gfx.LineTo(16, 11),
		},
	}

	iconPrivacy = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(12, 3),
			gfx.LineTo(19.5, 6),
			gfx.LineTo(19.5, 12),
			gfx.QuadTo(19.5, 17.5, 12, 21),
			gfx.QuadTo(4.5, 17.5, 4.5, 12),
			gfx.LineTo(4.5, 6),
			gfx.ClosePath(),
			gfx.MoveTo(9, 12),
			gfx.LineTo(11, 14),
			gfx.LineTo(15.5, 9.5),
		},
	}

	iconGateway = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(4, 7), gfx.LineTo(10, 7),
			gfx.MoveTo(4, 17), gfx.LineTo(10, 17),
			gfx.MoveTo(10, 7), gfx.LineTo(14, 12),
			gfx.MoveTo(10, 17), gfx.LineTo(14, 12),
			gfx.MoveTo(14, 12), gfx.LineTo(20, 12),
			gfx.MoveTo(17.5, 9.5), gfx.LineTo(20, 12), gfx.LineTo(17.5, 14.5),
		},
	}

	iconSkills = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			// 书本/技能卡片叠加图标
			gfx.MoveTo(12, 3.5),
			gfx.LineTo(20, 7.5),
			gfx.LineTo(12, 11.5),
			gfx.LineTo(4, 7.5),
			gfx.ClosePath(),
			gfx.MoveTo(4, 12.2),
			gfx.LineTo(12, 16.2),
			gfx.LineTo(20, 12.2),
			gfx.MoveTo(4, 16.8),
			gfx.LineTo(12, 20.8),
			gfx.LineTo(20, 16.8),
		},
	}

	iconSessions = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(4, 8), gfx.LineTo(10, 8),
			gfx.MoveTo(14, 8), gfx.LineTo(20, 8),
			gfx.MoveTo(10, 8), gfx.QuadTo(12, 8, 12, 12), gfx.QuadTo(12, 16, 14, 16),
			gfx.MoveTo(4, 16), gfx.LineTo(10, 16),
			gfx.MoveTo(14, 16), gfx.LineTo(20, 16),
		},
	}

	iconAudit = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(6, 3.5),
			gfx.LineTo(15, 3.5),
			gfx.LineTo(19, 7.5),
			gfx.LineTo(19, 20.5),
			gfx.LineTo(6, 20.5),
			gfx.ClosePath(),
			gfx.MoveTo(9, 11), gfx.LineTo(16, 11),
			gfx.MoveTo(9, 14.5), gfx.LineTo(16, 14.5),
			gfx.MoveTo(9, 18), gfx.LineTo(13, 18),
		},
	}

	iconSliders = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(4, 7), gfx.LineTo(9, 7),
			gfx.MoveTo(13, 7), gfx.LineTo(20, 7),
			gfx.MoveTo(9, 5), gfx.LineTo(13, 5), gfx.LineTo(13, 9), gfx.LineTo(9, 9), gfx.ClosePath(),
			gfx.MoveTo(4, 17), gfx.LineTo(11, 17),
			gfx.MoveTo(15, 17), gfx.LineTo(20, 17),
			gfx.MoveTo(11, 15), gfx.LineTo(15, 15), gfx.LineTo(15, 19), gfx.LineTo(11, 19), gfx.ClosePath(),
		},
	}

	iconSun = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(12, 8.2),
			gfx.CubicTo(14.1, 8.2, 15.8, 9.9, 15.8, 12),
			gfx.CubicTo(15.8, 14.1, 14.1, 15.8, 12, 15.8),
			gfx.CubicTo(9.9, 15.8, 8.2, 14.1, 8.2, 12),
			gfx.CubicTo(8.2, 9.9, 9.9, 8.2, 12, 8.2),
			gfx.MoveTo(12, 3), gfx.LineTo(12, 5),
			gfx.MoveTo(12, 19), gfx.LineTo(12, 21),
			gfx.MoveTo(3, 12), gfx.LineTo(5, 12),
			gfx.MoveTo(19, 12), gfx.LineTo(21, 12),
			gfx.MoveTo(5.6, 5.6), gfx.LineTo(7, 7),
			gfx.MoveTo(17, 17), gfx.LineTo(18.4, 18.4),
			gfx.MoveTo(18.4, 5.6), gfx.LineTo(17, 7),
			gfx.MoveTo(7, 17), gfx.LineTo(5.6, 18.4),
		},
	}

	iconMoon = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(19.5, 14.8),
			gfx.CubicTo(18.3, 15.3, 17, 15.6, 15.6, 15.6),
			gfx.CubicTo(11.6, 15.6, 8.4, 12.4, 8.4, 8.4),
			gfx.CubicTo(8.4, 7, 8.7, 5.7, 9.2, 4.5),
			gfx.CubicTo(6.1, 5.6, 4, 8.6, 4, 12.1),
			gfx.CubicTo(4, 16.5, 7.5, 20, 11.9, 20),
			gfx.CubicTo(15.4, 20, 18.4, 17.9, 19.5, 14.8),
			gfx.ClosePath(),
		},
	}

	iconKey = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(11, 11.5),
			gfx.CubicTo(11, 14, 9, 16, 6.5, 16),
			gfx.CubicTo(4, 16, 2, 14, 2, 11.5),
			gfx.CubicTo(2, 9, 4, 7, 6.5, 7),
			gfx.CubicTo(9, 7, 11, 9, 11, 11.5),
			gfx.MoveTo(11, 11.5), gfx.LineTo(21.5, 11.5),
			gfx.MoveTo(17.5, 11.5), gfx.LineTo(17.5, 15),
			gfx.MoveTo(20.5, 11.5), gfx.LineTo(20.5, 14.5),
		},
	}

	iconGitHub = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(15, 21.5),
			gfx.LineTo(15, 18),
			gfx.CubicTo(15, 16.6, 14.7, 15.4, 14, 14.5),
			gfx.CubicTo(17, 14.5, 20, 12.5, 20, 9),
			gfx.CubicTo(20.08, 7.75, 19.73, 6.52, 19, 5.5),
			gfx.CubicTo(19.28, 4.35, 19.28, 3.15, 19, 2),
			gfx.CubicTo(19, 2, 18, 2, 16, 3.5),
			gfx.CubicTo(13.36, 3, 10.64, 3, 8, 3.5),
			gfx.CubicTo(6, 2, 5, 2, 5, 2),
			gfx.CubicTo(4.7, 3.15, 4.7, 4.35, 5, 5.5),
			gfx.CubicTo(4.27, 6.52, 3.92, 7.75, 4, 9),
			gfx.CubicTo(4, 12.5, 7, 14.5, 10, 14.5),
			gfx.CubicTo(9.61, 14.99, 9.32, 15.55, 9.15, 16.15),
			gfx.CubicTo(8.98, 16.75, 8.93, 17.38, 9, 18),
			gfx.LineTo(9, 21.5),
			gfx.MoveTo(9, 18),
			gfx.CubicTo(4.5, 20, 4, 16, 2, 16),
		},
	}

	iconCheckUpdate = gfx.Icon{
		ViewBox: 24, Stroke: 1.8, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			// 顶部圆弧 + 右上刷新箭头
			gfx.MoveTo(4.5, 10),
			gfx.CubicTo(5.6, 6.3, 9.1, 3.9, 13, 4.1),
			gfx.CubicTo(16.1, 4.3, 18.6, 6.4, 19.6, 9.3),
			gfx.MoveTo(16.3, 9.3),
			gfx.LineTo(19.6, 9.3),
			gfx.LineTo(19.6, 6),
			// 底部圆弧 + 左下刷新箭头
			gfx.MoveTo(19.5, 14),
			gfx.CubicTo(18.4, 17.7, 14.9, 20.1, 11, 19.9),
			gfx.CubicTo(7.9, 19.7, 5.4, 17.6, 4.4, 14.7),
			gfx.MoveTo(7.7, 14.7),
			gfx.LineTo(4.4, 14.7),
			gfx.LineTo(4.4, 18),
		},
	}

	iconClose = gfx.Icon{
		ViewBox: 24, Stroke: 2.2, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(6, 6), gfx.LineTo(18, 18),
			gfx.MoveTo(18, 6), gfx.LineTo(6, 18),
		},
	}

	iconPlus = gfx.Icon{
		ViewBox: 24, Stroke: 2.2, Cap: gfx.CapRound, Join: gfx.JoinRound,
		Commands: []gfx.PathCommand{
			gfx.MoveTo(12, 5), gfx.LineTo(12, 19),
			gfx.MoveTo(5, 12), gfx.LineTo(19, 12),
		},
	}
)

// --- 轻量级响应组合原语（无重阴影装饰、严格 1px 细线、窄屏自动折行不挤压） ---

func blockBackdrop(b ui.Box) ui.Box {
	return b.Draw(func(d *ui.DrawContext) {
		d.Canvas.Block(d.Rect)
	})
}

func wrapBody(s string) ui.Box {
	return ui.Wrap(s).OverflowWrap(ui.OverflowWrapAnywhere)
}

func monoWrap(s string) ui.Box {
	return ui.Wrap(s).Mono().OverflowWrap(ui.OverflowWrapAnywhere)
}

func panel(p paletteTokens, content func()) ui.Box {
	return dirtyPanel(p, false, content)
}

// dirtyPanel 渲染标准面板；始终预留左侧 3px 语义槽位并配合 PadLeft(15)（总左内边距保持 18px），
// 当 isDirty=true 时仅切换左侧槽位背景为琥珀色与淡琥珀描边，确保配置修改前后布局零位移且组件树结构稳定。
func dirtyPanel(p paletteTokens, isDirty bool, content func()) ui.Box {
	borderColor := p.Hairline
	if isDirty {
		borderColor = p.DirtyBorder
	}
	return ui.Row().FillWidth().
		Radius(p.Theme.Metrics.RadiusSurface).
		Background(p.PanelBg).
		Border(1, borderColor).
		Clip().
		Children(func() {
			bar := ui.Column().Width(3).FillHeight().Shrink(0)
			if isDirty {
				bar.Background(p.Theme.Warning)
			}
			ui.Column().Grow(1).Basis(0).Pad(18).PadLeft(15).Gap(12).Children(content)
		})
}

func pageHeader(title, subtitle string, right func()) {
	if right == nil || !ui.AtLeast(ui.Width(680)) {
		ui.Column().FillWidth().Gap(10).Children(func() {
			ui.Column().FillWidth().Gap(4).Children(func() {
				wrapBody(title).FontSize(20).Weight(gfx.WeightSemibold)
				if subtitle != "" {
					wrapBody(subtitle).FontSize(13).Muted()
				}
			})
			if right != nil {
				ui.Flow().FillWidth().Gap(8).LineGap(6).Children(right)
			}
		})
		return
	}
	ui.Row().FillWidth().Gap(14).Items(ui.Start).Children(func() {
		ui.Column().Grow(1).Basis(0).Gap(4).Children(func() {
			wrapBody(title).FontSize(20).Weight(gfx.WeightSemibold)
			if subtitle != "" {
				wrapBody(subtitle).FontSize(13).Muted()
			}
		})
		ui.Flow().Shrink(0).Gap(8).LineGap(6).Children(right)
	})
}

func sectionHeading(title, hint string) {
	ui.Column().FillWidth().Gap(3).Children(func() {
		wrapBody(title).FontSize(14).Weight(gfx.WeightSemibold)
		if hint != "" {
			wrapBody(hint).FontSize(12).Muted()
		}
	})
}

func sectionHeadingDirty(p paletteTokens, title, hint string, isDirty bool) {
	ui.Column().FillWidth().Gap(3).Children(func() {
		ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
			wrapBody(title).FontSize(14).Weight(gfx.WeightSemibold)
			if isDirty {
				statusPill(p, pillWarning, tr("ws.edit_dirty_pill"), true)
			}
		})
		if hint != "" {
			wrapBody(hint).FontSize(12).Muted()
		}
	})
}

func sectionHeaderRow(title, hint string, right func()) {
	if right == nil || !ui.AtLeast(ui.Width(660)) {
		ui.Column().FillWidth().Gap(8).Children(func() {
			sectionHeading(title, hint)
			if right != nil {
				ui.Flow().FillWidth().Gap(8).LineGap(6).Children(right)
			}
		})
		return
	}
	ui.Row().FillWidth().Gap(14).Items(ui.Start).Children(func() {
		ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
			wrapBody(title).FontSize(14).Weight(gfx.WeightSemibold)
			if hint != "" {
				wrapBody(hint).FontSize(12).Muted()
			}
		})
		ui.Flow().Shrink(0).Gap(8).LineGap(6).Children(right)
	})
}

func sectionHeaderRowDirty(p paletteTokens, title, hint string, isDirty bool, right func()) {
	if right == nil || !ui.AtLeast(ui.Width(660)) {
		ui.Column().FillWidth().Gap(8).Children(func() {
			sectionHeadingDirty(p, title, hint, isDirty)
			if right != nil {
				ui.Flow().FillWidth().Gap(8).LineGap(6).Children(right)
			}
		})
		return
	}
	ui.Row().FillWidth().Gap(14).Items(ui.Start).Children(func() {
		ui.Column().Grow(1).Basis(0).Gap(3).Children(func() {
			ui.Flow().FillWidth().Gap(8).LineGap(4).Items(ui.Center).Children(func() {
				wrapBody(title).FontSize(14).Weight(gfx.WeightSemibold)
				if isDirty {
					statusPill(p, pillWarning, tr("ws.edit_dirty_pill"), true)
				}
			})
			if hint != "" {
				wrapBody(hint).FontSize(12).Muted()
			}
		})
		ui.Flow().Shrink(0).Gap(8).LineGap(6).Children(right)
	})
}

// fieldGroup 用于表单字段（width<=0 时 FillWidth）。在等高并排容器中被拉高时，Justify(Between) 确保所有输入框严格底边对齐。
func fieldGroup(label string, width float32, child func()) ui.Box {
	col := ui.Column().Gap(5).Grow(1).Justify(ui.Between)
	if width > 0 {
		col.Width(width).Shrink(0)
	} else {
		col.FillWidth()
	}
	return col.Children(func() {
		wrapBody(label).FontSize(12).Weight(gfx.WeightMedium).Muted()
		child()
	})
}

// fieldGroupTip 带悬停解释的表单字段，保持单行标签简洁，详细信息通过 Tooltip 展示。
func fieldGroupTip(label, tooltip string, child func()) ui.Box {
	return ui.Column().FillWidth().Grow(1).Gap(5).Justify(ui.Between).Children(func() {
		lbl := wrapBody(label).FontSize(12).Weight(gfx.WeightMedium).Muted()
		if tooltip != "" {
			lbl.Hit(ui.ID(), label).Tooltip(tooltip)
		}
		child()
	})
}

// fieldGroupTop 顶部对齐的表单字段容器，用于 Tag/列表编辑器等高度动态变化的复合输入区，避免并排时被拉伸悬空。
func fieldGroupTop(label string, child func()) ui.Box {
	return ui.Column().FillWidth().Gap(6).Justify(ui.Start).Children(func() {
		wrapBody(label).FontSize(12).Weight(gfx.WeightMedium).Muted()
		child()
	})
}

// fieldGroupTipTop 带悬停解释的顶部对齐表单字段容器，适用于高度可变的复合列表输入区。
func fieldGroupTipTop(label, tooltip string, child func()) ui.Box {
	return ui.Column().FillWidth().Gap(6).Justify(ui.Start).Children(func() {
		lbl := wrapBody(label).FontSize(12).Weight(gfx.WeightMedium).Muted()
		if tooltip != "" {
			lbl.Hit(ui.ID(), label).Tooltip(tooltip)
		}
		child()
	})
}

// twoColRow 在容器宽度 >= 580 时精确排成等宽双栏（不留空白第三栏），窄屏自动变为单栏堆叠。
func twoColRow(gap float32, left, right func()) {
	if ui.AtLeast(ui.Width(580)) {
		ui.Row().FillWidth().Gap(gap).Items(ui.Stretch).Children(func() {
			ui.Column().Grow(1).Basis(0).Children(left)
			ui.Column().Grow(1).Basis(0).Children(right)
		})
		return
	}
	ui.Column().FillWidth().Gap(gap).Children(func() {
		left()
		right()
	})
}

// threeColRow 在容器宽度 >= 660 时精确排成等宽三栏（不留空白第四栏），窄屏自动变为单栏堆叠。
func threeColRow(gap float32, a, b, c func()) {
	if ui.AtLeast(ui.Width(660)) {
		ui.Row().FillWidth().Gap(gap).Items(ui.Stretch).Children(func() {
			ui.Column().Grow(1).Basis(0).Children(a)
			ui.Column().Grow(1).Basis(0).Children(b)
			ui.Column().Grow(1).Basis(0).Children(c)
		})
		return
	}
	ui.Column().FillWidth().Gap(gap).Children(func() {
		a()
		b()
		c()
	})
}

// fourMetricRow 在宽容器（>= 820）下 1×4 排布，较窄容器下对称排布为 2×2，避免 3+1 孤立卡片。
func fourMetricRow(gap float32, a, b, c, d func()) {
	if ui.AtLeast(ui.Width(820)) {
		ui.Row().FillWidth().Gap(gap).Items(ui.Stretch).Children(func() {
			ui.Column().Grow(1).Basis(0).Children(a)
			ui.Column().Grow(1).Basis(0).Children(b)
			ui.Column().Grow(1).Basis(0).Children(c)
			ui.Column().Grow(1).Basis(0).Children(d)
		})
		return
	}
	ui.Column().FillWidth().Gap(gap).Children(func() {
		ui.Row().FillWidth().Gap(gap).Items(ui.Stretch).Children(func() {
			ui.Column().Grow(1).Basis(0).Children(a)
			ui.Column().Grow(1).Basis(0).Children(b)
		})
		ui.Row().FillWidth().Gap(gap).Items(ui.Stretch).Children(func() {
			ui.Column().Grow(1).Basis(0).Children(c)
			ui.Column().Grow(1).Basis(0).Children(d)
		})
	})
}

// fieldGroupFlex 用于水平 ui.Row 中占满剩余宽度的表单字段。
func fieldGroupFlex(label string, child func()) ui.Box {
	return ui.Column().Grow(1).Basis(0).Gap(5).Children(func() {
		wrapBody(label).FontSize(12).Weight(gfx.WeightMedium).Muted()
		child()
	})
}

type pillTone uint8

const (
	pillNeutral pillTone = iota
	pillSuccess
	pillWarning
	pillDanger
	pillPrimary
)

func statusPill(p paletteTokens, tone pillTone, label string, withDot bool) ui.Box {
	bg, fg := p.Theme.Secondary, p.Theme.SecondaryForeground
	switch tone {
	case pillSuccess:
		bg, fg = p.SuccessSoftBg, p.Theme.Success
	case pillWarning:
		bg, fg = p.WarningSoftBg, p.Theme.Warning
	case pillDanger:
		bg, fg = p.DangerSoftBg, p.Theme.Danger
	case pillPrimary:
		bg, fg = p.PrimarySoftBg, p.Theme.Primary
	}
	return ui.Row().PadX(8).PadY(3).Gap(6).Items(ui.Center).
		Radius(gfx.RadiusFull).Background(bg).Shrink(0).Children(func() {
		if withDot {
			ui.Row().Size(6, 6).Radius(3).Background(fg).Shrink(0)
		}
		ui.Text(label).FontSize(11).Weight(gfx.WeightMedium).Color(fg)
	})
}

// metricTile 响应式指标卡片，在并排行中自动等高对齐，长数值与说明自动换行。
func metricTile(p paletteTokens, label, value, sub string, valueColor gfx.Color, monoValue bool) ui.Box {
	return ui.Column().FillWidth().Grow(1).Pad(14).Gap(5).
		Radius(p.Theme.Metrics.RadiusSurface).
		Background(p.PanelBg).Border(1, p.Hairline).Children(func() {
		wrapBody(label).FontSize(12).Muted()
		valBox := wrapBody(value).FontSize(16).Weight(gfx.WeightSemibold)
		if valueColor.Alpha > 0 {
			valBox.Color(valueColor)
		}
		if monoValue {
			valBox.Mono()
		}
		if sub != "" {
			wrapBody(sub).FontSize(11).Muted()
		}
	})
}

//go:embed assets/app-icon.png
var appIconPNG []byte

var (
	appIconOnce       sync.Once
	appIconImg        image.Image
	appIconBitmapOnce sync.Once
	appIconBmp        gfx.Bitmap
)

func decodedAppIcon() image.Image {
	appIconOnce.Do(func() {
		img, err := png.Decode(bytes.NewReader(appIconPNG))
		if err == nil {
			appIconImg = img
		}
	})
	return appIconImg
}

func makeAppIconRGBA(size int) []byte {
	if size <= 0 {
		return nil
	}
	if src := decodedAppIcon(); src != nil {
		dst := image.NewNRGBA(image.Rect(0, 0, size, size))
		xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), xdraw.Over, nil)
		return dst.Pix
	}
	return make([]byte, size*size*4)
}

// appIconBitmap 返回供自定义标题栏等 UI 控件直接渲染的预乘 BGRA 位图（64×64 适配高 DPI）。
func appIconBitmap() gfx.Bitmap {
	appIconBitmapOnce.Do(func() {
		const size = 64
		rgba := makeAppIconRGBA(size)
		pix := make([]byte, len(rgba))
		for i := 0; i+3 < len(rgba); i += 4 {
			r, g, b, a := uint32(rgba[i]), uint32(rgba[i+1]), uint32(rgba[i+2]), uint32(rgba[i+3])
			pix[i+0] = uint8((b*a + 127) / 255)
			pix[i+1] = uint8((g*a + 127) / 255)
			pix[i+2] = uint8((r*a + 127) / 255)
			pix[i+3] = uint8(a)
		}
		appIconBmp = gfx.Bitmap{
			Pix:     pix,
			Width:   size,
			Height:  size,
			Stride:  size * 4,
			ID:      1,
			Version: 1,
		}
	})
	return appIconBmp
}
