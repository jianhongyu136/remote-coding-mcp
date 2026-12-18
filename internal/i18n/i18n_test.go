package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var fmtVerbRe = regexp.MustCompile(`%(?:\[\d+\])?[#+\- 0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[vTtbcdoqxXUeEfFgGsp%]`)

func extractFormatVerbs(s string) []string {
	raw := fmtVerbRe.FindAllString(s, -1)
	out := make([]string, 0, len(raw))
	for _, m := range raw {
		if m == "%%" {
			continue
		}
		out = append(out, m)
	}
	return out
}

func TestLocaleCatalogParityAndFormatVerbs(t *testing.T) {
	en := bundles[LangEN]
	zh := bundles[LangZH]
	if en == nil || zh == nil {
		t.Fatalf("expected both en and zh-CN bundles to be loaded")
	}

	for k, enVal := range en.messages {
		zhVal, ok := zh.messages[k]
		if !ok {
			t.Errorf("key %q exists in en.json but missing in zh-CN.json", k)
			continue
		}
		if enVal == "" {
			t.Errorf("key %q has empty value in en.json", k)
		}
		if zhVal == "" {
			t.Errorf("key %q has empty value in zh-CN.json", k)
		}
		enVerbs := extractFormatVerbs(enVal)
		zhVerbs := extractFormatVerbs(zhVal)
		if !slices.Equal(enVerbs, zhVerbs) {
			t.Errorf("key %q format verbs mismatch: en=%v zh-CN=%v", k, enVerbs, zhVerbs)
		}
	}

	for k := range zh.messages {
		if _, ok := en.messages[k]; !ok {
			t.Errorf("key %q exists in zh-CN.json but missing in en.json", k)
		}
	}
}

func TestNormalizeAndAcceptLanguage(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"zh-CN", LangZH, true},
		{"zh_CN.UTF-8", LangZH, true},
		{"zh-Hans-CN", LangZH, true},
		{"zh", LangZH, true},
		{"en", LangEN, true},
		{"en_US.UTF-8", LangEN, true},
		{"en-GB", LangEN, true},
		{"auto", "", false},
		{"C", "", false},
		{"fr-FR", "", false},
	}
	for _, tc := range cases {
		got, ok := Normalize(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Normalize(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	if got := MatchAcceptLanguage("fr-FR,zh-CN;q=0.8,en-US;q=0.9", LangZH); got != LangEN {
		t.Fatalf("MatchAcceptLanguage q-order: got %q, want %q", got, LangEN)
	}
	if got := MatchAcceptLanguage("zh-CN,zh;q=0.9,en;q=0.8", LangEN); got != LangZH {
		t.Fatalf("MatchAcceptLanguage zh first: got %q, want %q", got, LangZH)
	}
	if got := MatchAcceptLanguage("de-DE,fr;q=0.9", LangZH); got != LangZH {
		t.Fatalf("MatchAcceptLanguage fallback: got %q, want %q", got, LangZH)
	}
}

func TestSetLanguageAtomicSwitch(t *testing.T) {
	prev := CurrentLang()
	defer SetLanguage(prev)

	SetLanguage(LangEN)
	if CurrentLang() != LangEN {
		t.Fatalf("expected %s, got %s", LangEN, CurrentLang())
	}
	if got := T("oauth.consent.approve"); got != "Approve" {
		t.Fatalf("expected Approve, got %q", got)
	}

	SetLanguage(LangZH)
	if CurrentLang() != LangZH {
		t.Fatalf("expected %s, got %s", LangZH, CurrentLang())
	}
	if got := T("oauth.consent.approve"); got != "批准授权" {
		t.Fatalf("expected 批准授权, got %q", got)
	}
}

func TestAllReferencedTranslationKeysExist(t *testing.T) {
	en := bundles[LangEN]
	if en == nil {
		t.Fatal("en bundle not loaded")
	}
	keyCallRe := regexp.MustCompile(`\b(?:tr|trf|i18n\.T|i18n\.Tf|tr\.T|tr\.Tf)\("([a-z0-9_.]+)"`)
	scanDirs := []string{
		filepath.Join("..", "gui"),
		filepath.Join("..", "transport"),
	}
	checked := 0
	for _, dir := range scanDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatalf("read %s: %v", fullPath, err)
			}
			for _, m := range keyCallRe.FindAllStringSubmatch(string(raw), -1) {
				key := m[1]
				checked++
				if _, ok := en.messages[key]; !ok {
					t.Errorf("%s references missing i18n key %q", fullPath, key)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected to scan at least one translation key reference")
	}
}
