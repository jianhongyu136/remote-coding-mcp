package gui

import (
	"strings"

	"github.com/jianhongyu136/remote-coding-mcp/internal/command"
	"github.com/jianhongyu136/remote-coding-mcp/internal/i18n"
)

// ConfigSection constants are language-neutral identifiers for modified config groups.
const (
	SectionWorkspaces   = "workspaces"
	SectionAuth         = "auth"
	SectionGlobalPolicy = "global_policy"
	SectionPrivacy      = "privacy"
	SectionExec         = "exec"
	SectionExternal     = "external"
	SectionSkills       = "skills"
	SectionAudit        = "audit"
	SectionBudgets      = "budgets"
	SectionProtocol     = "protocol"
	SectionTLS          = "tls"
	SectionOAuth        = "oauth"
	SectionBearer       = "bearer"
	SectionGlobalBL     = "global_bl"
)

func tr(key string) string {
	return i18n.T(key)
}

func trf(key string, args ...any) string {
	return i18n.Tf(key, args...)
}

func tabLabel(tab Tab) string {
	switch tab {
	case TabOverview:
		return tr("nav.overview")
	case TabSessions:
		return tr("nav.sessions")
	case TabWorkspaces:
		return tr("nav.workspaces")
	case TabAuth:
		return tr("nav.auth")
	case TabPrivacy:
		return tr("nav.privacy")
	case TabExternal:
		return tr("nav.external")
	case TabSkills:
		return tr("nav.skills")
	case TabAudit:
		return tr("nav.audit")
	case TabAdvanced:
		return tr("nav.advanced")
	default:
		return string(tab)
	}
}

func sectionLabel(sec string) string {
	key := "section." + sec
	if got := tr(key); got != key {
		return got
	}
	return sec
}

func formatSectionList(sections []string) string {
	if len(sections) == 0 {
		return ""
	}
	labels := make([]string, 0, len(sections))
	for _, s := range sections {
		labels = append(labels, sectionLabel(s))
	}
	sep := ", "
	if i18n.CurrentLang() == i18n.LangZH {
		sep = "、"
	}
	return strings.Join(labels, sep)
}

func decisionLabel(d command.Decision) string {
	switch d {
	case command.DecisionAllow:
		return tr("decision.allow")
	case command.DecisionAsk:
		return tr("decision.ask")
	default:
		return tr("decision.deny")
	}
}

func decisionSourceLabel(src string) string {
	if src == "" {
		return tr("decision_source.default")
	}
	key := "decision_source." + src
	if got := tr(key); got != key {
		return got
	}
	return src
}
