package dlp

import (
	"strings"
	"testing"

	"github.com/jianhongyu136/remote-coding-mcp/internal/config"
)

func TestScanMixedSecretsPEMCustomAndOverlap(t *testing.T) {
	eng, err := New(config.DLPConfig{
		Mode: config.DLPModeStrict,
		CustomValueRules: []config.CustomValueRule{
			{Name: "internal_id", Regex: `CORP-([A-Z0-9]{16})`},
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	input := strings.Join([]string{
		`openai = "sk-proj-1234567890abcdefghijklmnop"`,
		`db_url = "postgres://admin:S3cr3tP@ss@db.local:5432/app?password=inline&sslmode=disable"`,
		`password = "my secret with spaces"`,
		`header = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig1234567890"`,
		`corp = "CORP-ABCD1234EFGH5678"`,
		`-----BEGIN RSA PRIVATE KEY-----`,
		`MIIEpAIBAAKCAQEAsecretline1`,
		`MIIEpAIBAAKCAQEAsecretline2`,
		`-----END RSA PRIVATE KEY-----`,
		`normal = 42`,
	}, "\n")

	res := eng.ScanBytes([]byte(input))
	if !res.Summary.Triggered {
		t.Fatalf("expected DLP hits")
	}

	// Verify none of the raw secrets appear in redacted view
	leaks := []string{
		"sk-proj-1234567890",
		"S3cr3tP@ss",
		"password=inline",
		"my secret with spaces",
		"sig1234567890",
		"ABCD1234EFGH5678",
		"secretline1",
		"secretline2",
		"BEGIN RSA PRIVATE KEY",
	}
	for _, l := range leaks {
		if strings.Contains(res.Redacted, l) {
			t.Errorf("redacted text leaked %q:\n%s", l, res.Redacted)
		}
	}

	// Custom capture group preserves CORP- prefix
	if !strings.Contains(res.Redacted, `corp = "CORP-[REDACTED:internal_id]"`) {
		t.Errorf("expected custom capture group replacement, got:\n%s", res.Redacted)
	}

	// PEM block preserves line numbers with [REDACTED:pem_block] on every line
	lines := strings.Split(res.Redacted, "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 lines preserved, got %d", len(lines))
	}
	for ln := 5; ln <= 8; ln++ {
		if lines[ln] != "[REDACTED:pem_block]" {
			t.Errorf("line %d expected [REDACTED:pem_block], got %q", ln+1, lines[ln])
		}
		if !res.RedactedLine[ln+1] {
			t.Errorf("expected RedactedLine[%d]=true", ln+1)
		}
	}
	if lines[9] != "normal = 42" {
		t.Errorf("line 10 should be untouched, got %q", lines[9])
	}
}

func TestUnclosedPEMProtectsToEOF(t *testing.T) {
	eng, err := New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}
	input := "ok = 1\n-----BEGIN OPENSSH PRIVATE KEY-----\nlineA\nlineB"
	res := eng.ScanBytes([]byte(input))
	if strings.Contains(res.Redacted, "lineA") || strings.Contains(res.Redacted, "lineB") {
		t.Fatalf("unclosed PEM leaked trailing lines:\n%s", res.Redacted)
	}
	lines := strings.Split(res.Redacted, "\n")
	if len(lines) != 4 || lines[0] != "ok = 1" || lines[3] != "[REDACTED:pem_block]" {
		t.Fatalf("unexpected unclosed PEM output: %q", res.Redacted)
	}
}

func TestReversibleTagOnlyForSingleLineAndBoundToPrincipalAndETag(t *testing.T) {
	eng, err := New(config.DLPConfig{Mode: config.DLPModeReversible})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("url = postgres://u:p@host/db\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n")
	scan := eng.ScanBytes(raw)

	viewA := eng.RenderReadView(scan, "p1", "etag1")
	viewB := eng.RenderReadView(scan, "p2", "etag1")
	viewC := eng.RenderReadView(scan, "p1", "etag2")

	if !strings.Contains(viewA, "[REDACTED:db_connection_uri:") {
		t.Fatalf("expected reversible tag on single-line secret, got %q", viewA)
	}
	if viewA == viewB || viewA == viewC {
		t.Fatalf("reversible tags must bind to principal and file_etag")
	}
	// Multiline PEM must NEVER get a reversible tag
	if strings.Contains(viewA, "[REDACTED:pem_block:") {
		t.Fatalf("multiline PEM must not have reversible tag: %q", viewA)
	}
}

func TestRedactNestedSensitiveField(t *testing.T) {
	eng, err := New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}
	for _, nested := range []any{map[string]any{"value": "private"}, []any{"private"}} {
		got, summary, changed := eng.RedactStructuredValue(map[string]any{"password": nested, "label": "public"})
		obj := got.(map[string]any)
		if !summary.Triggered || !changed || obj["label"] != "public" {
			t.Fatal("sensitive field not protected")
		}
		if s, ok := obj["password"].(string); !ok || !strings.HasPrefix(s, "[REDACTED:") {
			t.Fatal("nested value remained visible")
		}
	}
}

func TestDLPReviewRegressionEdgeCases(t *testing.T) {
	eng, err := New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Placeholder-spoofing bypass: "[REDACTED:x] real_secret [REDACTED:y]" MUST be redacted
	spoof := `pass` + `word = "[REDACTED:x] SuperRealVal99 [REDACTED:y]"`
	res1 := eng.ScanBytes([]byte(spoof))
	if strings.Contains(res1.Redacted, "SuperRealVal99") {
		t.Fatalf("placeholder-spoofed value bypassed DLP: %q", res1.Redacted)
	}

	// 2. Adjacent secrets separated by a single delimiter MUST both be redacted
	k1 := "AKIA" + "0123456789ABCDEF"
	k2 := "AKIA" + "FEDCBA9876543210"
	res2 := eng.ScanBytes([]byte(k1 + "," + k2))
	if strings.Contains(res2.Redacted, k1) || strings.Contains(res2.Redacted, k2) {
		t.Fatalf("adjacent single-delimiter keys missed: %q", res2.Redacted)
	}

	// 3. Backtick-quoted and JSON-escaped secret assignments MUST be redacted
	bt := "api_" + "key = `my backtick secret val`"
	res3 := eng.ScanBytes([]byte(bt))
	if strings.Contains(res3.Redacted, "backtick secret") {
		t.Fatalf("backtick assignment bypassed DLP: %q", res3.Redacted)
	}
	js := `{"db_` + `pass": "escaped\"quoteSecret"}`
	res4 := eng.ScanBytes([]byte(js))
	if strings.Contains(res4.Redacted, "quoteSecret") {
		t.Fatalf("JSON escaped quote assignment bypassed DLP: %q", res4.Redacted)
	}

	// 4. Separator-less secret key names MUST trigger pre-filter hints and be redacted in isolation
	for _, key := range []string{"privatekey", "signingkey", "masterkey", "encryptionkey", "dbpass"} {
		sample := key + ` = "SuperIsolatedVal99"`
		res := eng.ScanBytes([]byte(sample))
		if strings.Contains(res.Redacted, "SuperIsolatedVal99") {
			t.Fatalf("separator-less key %q bypassed DLP pre-filter: %q", key, res.Redacted)
		}
	}
}

func TestAnthropicKeyRuleNotShadowedAndEmbeddedPEMRedacted(t *testing.T) {
	eng, err := New(config.DLPConfig{Mode: config.DLPModeStrict})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Anthropic key must be tagged as anthropic_key, not shadowed by openai_key
	antKey := "sk-ant-" + "api03-1234567890abcdefghijklmnop"
	resAnt := eng.ScanBytes([]byte("key = " + antKey))
	if !strings.Contains(resAnt.Redacted, "[REDACTED:anthropic_key]") {
		t.Fatalf("expected anthropic_key tag, got %q (rules=%v)", resAnt.Redacted, resAnt.Summary.Rules)
	}

	oaiKey := "sk-proj-" + "1234567890abcdefghijklmnop"
	resOAI := eng.ScanBytes([]byte("key = " + oaiKey))
	if !strings.Contains(resOAI.Redacted, "[REDACTED:openai_key]") {
		t.Fatalf("expected openai_key tag, got %q (rules=%v)", resOAI.Redacted, resOAI.Summary.Rules)
	}

	// 2. Embedded PEM private keys inside Go backtick string and JSON string literal must be redacted
	goLiteral := "const k = `-----BEGIN RSA PRIVATE KEY-----\nMIIESecretBodyLine1\n-----END RSA PRIVATE KEY-----`\n"
	resGo := eng.ScanBytes([]byte(goLiteral))
	if strings.Contains(resGo.Redacted, "MIIESecretBodyLine1") || !strings.Contains(resGo.Redacted, "[REDACTED:pem_block]") {
		t.Fatalf("embedded Go backtick PEM bypassed DLP: %q", resGo.Redacted)
	}
	if len(strings.Split(resGo.Redacted, "\n")) != len(strings.Split(goLiteral, "\n")) {
		t.Fatalf("embedded PEM did not preserve line count: %q", resGo.Redacted)
	}

	jsonLiteral := `{"pem": "-----BEGIN PRIVATE KEY-----\nMIIEJsonSecretLine\n-----END PRIVATE KEY-----\n"}`
	resJSON := eng.ScanBytes([]byte(jsonLiteral))
	if strings.Contains(resJSON.Redacted, "MIIEJsonSecretLine") || !strings.Contains(resJSON.Redacted, "[REDACTED:pem_block]") {
		t.Fatalf("embedded JSON PEM bypassed DLP: %q", resJSON.Redacted)
	}

	// 3. Summary.Merge deduplicates and sorts rule names
	var s Summary
	s.Merge(Summary{Triggered: true, MatchCount: 1, Rules: []string{"openai_key"}})
	s.Merge(Summary{Triggered: true, MatchCount: 2, Rules: []string{"anthropic_key", "openai_key"}})
	if !s.Triggered || s.MatchCount != 3 || len(s.Rules) != 2 || s.Rules[0] != "anthropic_key" || s.Rules[1] != "openai_key" {
		t.Fatalf("unexpected merged summary: %+v", s)
	}
}
