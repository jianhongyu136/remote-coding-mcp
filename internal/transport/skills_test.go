package transport_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func writeTestSkill(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestSkillsHiddenWhenNoneActive(t *testing.T) {
	emptySkillsDir := t.TempDir()
	h := newTestHarness(t, func(cfg *config.Config, _ string) {
		cfg.Skills.GlobalDir = emptySkillsDir
	})

	if initRes := h.session.InitializeResult(); initRes != nil && initRes.Instructions != "" {
		t.Fatalf("expected empty server instructions when no active skills exist, got %q", initRes.Instructions)
	}

	toolsRes, err := h.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}
	for _, tl := range toolsRes.Tools {
		if tl.Name == "list_skills" || tl.Name == "get_skill" {
			t.Fatalf("expected skill tools hidden when no active skills exist, found %s", tl.Name)
		}
	}

	// Calling hidden get_skill directly must return ERR_FEATURE_DISABLED.
	callRes, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "get_skill",
		Arguments: map[string]any{"name": "anything"},
	})
	if err != nil {
		t.Fatalf("CallTool transport error: %v", err)
	}
	if !callRes.IsError {
		t.Fatalf("expected IsError=true for hidden get_skill")
	}
	txt := callRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(txt, "ERR_FEATURE_DISABLED") {
		t.Fatalf("expected ERR_FEATURE_DISABLED, got %s", txt)
	}
}

func TestSkillsMCPToolsPromptsAndDynamicSync(t *testing.T) {
	skillsDir := t.TempDir()
	writeTestSkill(t, skillsDir, "go-review/SKILL.md", `---
name: go-review
description: Structured Go review checklist for concurrency and error handling.
---
# Go Review Guide

1. Verify mutex usage and goroutine lifecycles.
2. Check error wrapping with %w.
`)
	writeTestSkill(t, skillsDir, "go-review/references/concurrency.md", "Always run go test -race before merge.\n")

	h := newTestHarness(t, func(cfg *config.Config, wsDir string) {
		cfg.Skills.GlobalDir = skillsDir
		cfg.Skills.AllowWorkspace = true
		writeTestSkill(t, wsDir, ".agents/skills/ws-release/SKILL.md", `---
name: ws-release
description: Workspace release verification steps.
---
Tag release only after green CI.
`)
	})

	// 0. initialize response carries server instructions advertising active skills only.
	if initRes := h.session.InitializeResult(); initRes == nil || !strings.Contains(initRes.Instructions, "go-review") || strings.Contains(initRes.Instructions, "ws-release") {
		t.Fatalf("unexpected initialize instructions: %+v", initRes)
	}

	// 1. tools/list exposes list_skills + get_skill with embedded index of active skills only.
	toolsRes, err := h.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}
	var getSkillTool *mcp.Tool
	hasListSkills := false
	for _, tl := range toolsRes.Tools {
		if tl.Name == "list_skills" {
			hasListSkills = true
		}
		if tl.Name == "get_skill" {
			getSkillTool = tl
		}
	}
	if !hasListSkills || getSkillTool == nil {
		t.Fatalf("expected list_skills and get_skill in tools/list")
	}
	if !strings.Contains(getSkillTool.Description, "- go-review:") {
		t.Fatalf("expected go-review in get_skill description, got:\n%s", getSkillTool.Description)
	}
	if strings.Contains(getSkillTool.Description, "ws-release") {
		t.Fatalf("unapproved workspace skill must not appear in get_skill description:\n%s", getSkillTool.Description)
	}

	// 2. list_skills returns active skill metadata.
	listRes, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_skills"})
	if err != nil || listRes.IsError {
		t.Fatalf("list_skills failed: err=%v res=%+v", err, listRes)
	}
	var listPayload struct {
		Skills []struct {
			Name      string   `json:"name"`
			Resources []string `json:"resources"`
		} `json:"skills"`
	}
	if err := json.Unmarshal([]byte(listRes.Content[0].(*mcp.TextContent).Text), &listPayload); err != nil {
		t.Fatalf("unmarshal list_skills: %v", err)
	}
	if len(listPayload.Skills) != 1 || listPayload.Skills[0].Name != "go-review" {
		t.Fatalf("unexpected list_skills payload: %+v", listPayload)
	}

	// 3. get_skill returns full body and bundled resource.
	bodyRes, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "get_skill",
		Arguments: map[string]any{"name": "go-review"},
	})
	if err != nil || bodyRes.IsError {
		t.Fatalf("get_skill failed: err=%v res=%+v", err, bodyRes)
	}
	if !strings.Contains(bodyRes.Content[0].(*mcp.TextContent).Text, "Verify mutex usage") {
		t.Fatalf("unexpected get_skill body: %s", bodyRes.Content[0].(*mcp.TextContent).Text)
	}

	resFile, err := h.session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "get_skill",
		Arguments: map[string]any{"name": "go-review", "resource": "references/concurrency.md"},
	})
	if err != nil || resFile.IsError {
		t.Fatalf("get_skill(resource) failed: err=%v res=%+v", err, resFile)
	}
	if !strings.Contains(resFile.Content[0].(*mcp.TextContent).Text, "go test -race") {
		t.Fatalf("unexpected resource content: %s", resFile.Content[0].(*mcp.TextContent).Text)
	}

	// 4. prompts/list and prompts/get mirror active skills.
	promptsRes, err := h.session.ListPrompts(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListPrompts failed: %v", err)
	}
	if len(promptsRes.Prompts) != 1 || promptsRes.Prompts[0].Name != "go-review" {
		t.Fatalf("expected 1 prompt go-review, got %+v", promptsRes.Prompts)
	}
	promptGot, err := h.session.GetPrompt(context.Background(), &mcp.GetPromptParams{Name: "go-review"})
	if err != nil {
		t.Fatalf("GetPrompt failed: %v", err)
	}
	if len(promptGot.Messages) != 1 {
		t.Fatalf("expected 1 prompt message, got %d", len(promptGot.Messages))
	}
	promptText := promptGot.Messages[0].Content.(*mcp.TextContent).Text
	if !strings.Contains(promptText, "Verify mutex usage") || !strings.Contains(promptText, "references/concurrency.md") {
		t.Fatalf("unexpected prompt text: %s", promptText)
	}

	// 5. Approving workspace skill dynamically updates tools/list and prompts/list.
	if _, err := h.rt.Skills().ApproveWorkspaceSkill("app", "ws-release"); err != nil {
		t.Fatalf("ApproveWorkspaceSkill failed: %v", err)
	}
	toolsAfter, err := h.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools after approval failed: %v", err)
	}
	foundWSInDesc := false
	for _, tl := range toolsAfter.Tools {
		if tl.Name == "get_skill" && strings.Contains(tl.Description, "- ws-release:") {
			foundWSInDesc = true
		}
	}
	if !foundWSInDesc {
		t.Fatalf("expected ws-release in get_skill description after approval")
	}
	promptsAfter, err := h.session.ListPrompts(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListPrompts after approval failed: %v", err)
	}
	if len(promptsAfter.Prompts) != 2 {
		t.Fatalf("expected 2 prompts after approval, got %d", len(promptsAfter.Prompts))
	}

	// 6. Revoking removes it from both tools/list description and prompts/list.
	h.rt.Skills().RevokeWorkspaceSkill("app", "ws-release")
	promptsRevoked, err := h.session.ListPrompts(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListPrompts after revoke failed: %v", err)
	}
	if len(promptsRevoked.Prompts) != 1 {
		t.Fatalf("expected 1 prompt after revoke, got %d", len(promptsRevoked.Prompts))
	}
}
