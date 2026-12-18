package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func TestLanguageChangePreservesConfigFormatAndListen(t *testing.T) {
	for _, ext := range []string{".json", ".yaml"} {
		t.Run(ext, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "app"+ext)
			original := config.Default()
			raw, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			if ext == ".yaml" {
				raw = []byte("version: 1\nserver:\n  listen: 127.0.0.1:18080\n")
			}
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			opts := config.LoadOptions{CLI: config.CLIOverrides{ConfigPath: p}, AllowEmptyRoots: true, SkipAuthResolve: true, IsGUI: true, LookupEnv: func(k string) (string, bool) {
				if k == "RCM_LISTEN" {
					return "127.0.0.1:20345", true
				}
				return "", false
			}}
			cfg, meta, err := config.Load(opts)
			if err != nil {
				t.Fatal(err)
			}
			ctrl := NewController(ControllerOptions{ConfigPath: p, InitialCfg: cfg, Overrides: meta.Overrides})
			// An editor can update unrelated settings while the desktop app is open.
			original.Editing.HashlineEnabled = true
			if err := config.SaveGUI(p, original); err != nil {
				t.Fatal(err)
			}
			if err := ctrl.SetUILanguage("en"); err != nil {
				t.Fatal(err)
			}
			opts.LookupEnv = func(string) (string, bool) { return "", false }
			re, _, err := config.Load(opts)
			if err != nil {
				t.Fatalf("config failed to reload after switching language: %v", err)
			}
			if re.Server.Listen != original.Server.Listen {
				t.Errorf("temporary listen address persisted. want %q got %q", original.Server.Listen, re.Server.Listen)
			}
			if !re.Editing.HashlineEnabled || re.UI.Language != "en" {
				t.Fatal("language update lost an unrelated on-disk change")
			}
		})
	}
}

func TestSavingPreferencesPreservesOverriddenWorkspaces(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.yaml")
	original := config.Default()
	original.Server.Auth.AllowLocalNoAuth = true
	original.Workspaces = []config.WorkspaceConfig{
		{ID: "one", Name: "first", Path: t.TempDir(), ReadOnly: true},
		{ID: "two", Name: "second", Path: t.TempDir(), AllowDelete: true},
	}
	if err := config.SaveYAML(p, original); err != nil {
		t.Fatal(err)
	}
	tmpRoot := t.TempDir()
	opts := config.LoadOptions{CLI: config.CLIOverrides{ConfigPath: p}, AllowEmptyRoots: true, SkipAuthResolve: true, IsGUI: true, LookupEnv: func(k string) (string, bool) {
		if k == "RCM_ROOTS" {
			return "tmp=" + tmpRoot, true
		}
		return "", false
	}}
	cfg, meta, err := config.Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewController(ControllerOptions{ConfigPath: p, InitialCfg: cfg, Overrides: meta.Overrides})
	if err := ctrl.SetUILanguage("en"); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.SetHashlineEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	opts.LookupEnv = func(string) (string, bool) { return "", false }
	re, _, err := config.Load(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !re.Editing.HashlineEnabled || re.UI.Language != "en" {
		t.Fatal("explicit edits were not persisted")
	}
	ids := []string{}
	for _, w := range re.Workspaces {
		ids = append(ids, w.ID)
	}
	if len(ids) != 2 || ids[0] != "one" || ids[1] != "two" || !re.Workspaces[0].ReadOnly || !re.Workspaces[1].AllowDelete {
		t.Errorf("language switch with RCM_ROOTS=tmp, env then removed: want [one two] on disk with original options, found %v", ids)
	}
}

func TestUndoClearsRestartWithDefaultAuditPath(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: t.TempDir()}}
	ctrl := NewController(ControllerOptions{ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), InitialCfg: cfg})
	if err := ctrl.StartInstance(); err != nil {
		t.Fatal(err)
	}
	defer ctrl.StopInstance()
	if err := ctrl.SetHashlineEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.SetHashlineEnabled(false); err != nil {
		t.Fatal(err)
	}
	if ctrl.PendingRestart {
		t.Errorf("after undo sections=%v, pending=%v, unsaved=%v", diffConfigSections(*ctrl.RunningCfg, ctrl.DraftCfg), ctrl.PendingRestart, ctrl.BuildViewSnapshot(10).HasUnsavedChanges)
	}
}

func TestNewUpstreamStartsDisabled(t *testing.T) {
	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: t.TempDir()}}
	ctrl := NewController(ControllerOptions{ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), InitialCfg: cfg})
	defer ctrl.ClosePreviewGateway()
	v := new(View)
	v.resetUpstreamForm()
	v.newUpID = "sample"
	v.newUpCommand = "mock"
	up, err := v.buildUpstreamFromForm()
	if err != nil {
		t.Fatal(err)
	}
	if err = ctrl.AddUpstream(up); err != nil {
		t.Fatal(err)
	}
	if ctrl.DraftCfg.Upstreams[0].Enabled {
		t.Error("new upstream enabled by default")
	}
}

func TestWorkspaceFormRejectsInvalidRuleAsOneEdit(t *testing.T) {
	cfg := config.Default()
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Name: "Initial", Path: t.TempDir()}}
	ctrl := NewController(ControllerOptions{ConfigPath: filepath.Join(t.TempDir(), "app.yaml"), InitialCfg: cfg})
	v := View{editingWSID: "app", editWSName: "Changed", editWSExecMode: config.ExecModeDevelopment}
	v.editWSBlacklist.Set([]string{"ignore"})
	v.editWSExecAllow.Set([]string{"go * test"})
	patch := v.captureFormPatch(dirtySummary{WSEditDirty: true})
	if err := ctrl.BatchApplyConfig(patch.applyTo, false, false); err == nil {
		t.Fatal("invalid rule accepted")
	}
	if w := ctrl.DraftCfg.Workspaces[0]; w.Name != "Initial" || len(w.ExtraBlacklist) > 0 {
		t.Fatal("form was partially applied")
	}
	v.editWSExecAllow.Set([]string{"go test *"})
	patch = v.captureFormPatch(dirtySummary{WSEditDirty: true})
	if err := ctrl.BatchApplyConfig(patch.applyTo, false, false); err != nil {
		t.Fatal(err)
	}
	if w := ctrl.DraftCfg.Workspaces[0]; w.Name != "Changed" || len(w.ExtraBlacklist) != 1 || len(w.ExecAllow) != 1 {
		t.Fatal("valid form changes were lost")
	}
}

func TestBatchApprovalUpdatesLiveCatalogAndDisk(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: t.TempDir()}}
	cfg.Skills.AllowWorkspace = true
	cfg.Skills.GlobalDir = t.TempDir()
	for _, name := range []string{"one", "two"} {
		writeGUISkillFile(t, cfg.Workspaces[0].Path, ".agents/skills/"+name+"/SKILL.md", "---\nname: "+name+"\ndescription: demo\n---\nExample.\n")
	}
	path := filepath.Join(t.TempDir(), "app.json")
	ctrl := NewController(ControllerOptions{ConfigPath: path, InitialCfg: cfg})
	if err := ctrl.StartInstance(); err != nil {
		t.Fatal(err)
	}
	defer ctrl.StopInstance()
	n, err := ctrl.ApproveWorkspaceSkills([]WorkspaceSkillTarget{{"app", "one"}, {"app", "app/two"}, {"app", "missing"}})
	if n != 2 || err == nil || len(ctrl.rt.Skills().ListActive()) != 2 {
		t.Fatalf("unexpected partial approval: n=%d err=%v", n, err)
	}
	disk, _, err := config.Load(config.LoadOptions{CLI: config.CLIOverrides{ConfigPath: path}, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil || len(disk.Skills.ApprovedWorkspace) != 2 {
		t.Fatalf("unexpected persisted approvals: %v, %v", disk.Skills.ApprovedWorkspace, err)
	}
}

func TestAuditExportPreservesActiveLog(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.AllowLocalNoAuth = true
	cfg.Workspaces = []config.WorkspaceConfig{{ID: "app", Path: t.TempDir()}}
	ctrl := NewController(ControllerOptions{ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), InitialCfg: cfg})
	if err := ctrl.StartInstance(); err != nil {
		t.Fatal(err)
	}
	defer ctrl.StopInstance()
	if err := ctrl.ExportAuditJSONL(ctrl.rt.Audit().FilePath()); err == nil {
		t.Fatal("accepted export over active log")
	}
	if err := ctrl.ExportAuditJSONL(filepath.Join(t.TempDir(), "export.jsonl")); err != nil {
		t.Fatal(err)
	}
}
