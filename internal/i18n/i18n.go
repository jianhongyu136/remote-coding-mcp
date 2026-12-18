package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	LangAuto = "auto"
	LangZH   = "zh-CN"
	LangEN   = "en"
)

//go:embed locales/*.json
var localeFS embed.FS

// Bundle holds an immutable translation table for a single language.
// All read methods are lock-free and safe for concurrent UI/HTTP rendering.
type Bundle struct {
	lang     string
	messages map[string]string
	fallback *Bundle
}

// Lang returns the canonical language tag of this bundle (e.g. "zh-CN", "en").
func (b *Bundle) Lang() string {
	if b == nil {
		return LangEN
	}
	return b.lang
}

// T returns the localized string for key, falling back to English and finally key itself.
func (b *Bundle) T(key string) string {
	if b != nil {
		if v, ok := b.messages[key]; ok {
			return v
		}
		if b.fallback != nil {
			if v, ok := b.fallback.messages[key]; ok {
				return v
			}
		}
	}
	return key
}

// Tf formats the localized template string for key using fmt.Sprintf.
func (b *Bundle) Tf(key string, args ...any) string {
	return fmt.Sprintf(b.T(key), args...)
}

var (
	bundles       map[string]*Bundle
	defaultBundle *Bundle
	currentBundle atomic.Pointer[Bundle]
)

func init() {
	enMap := mustLoadLocale("locales/en.json")
	zhMap := mustLoadLocale("locales/zh-CN.json")

	enBundle := &Bundle{
		lang:     LangEN,
		messages: enMap,
	}
	zhBundle := &Bundle{
		lang:     LangZH,
		messages: zhMap,
		fallback: enBundle,
	}

	bundles = map[string]*Bundle{
		LangEN: enBundle,
		LangZH: zhBundle,
	}
	defaultBundle = enBundle

	initial := Resolve("")
	currentBundle.Store(bundles[initial])
}

func mustLoadLocale(path string) map[string]string {
	raw, err := localeFS.ReadFile(path)
	if err != nil {
		panic(fmt.Sprintf("i18n: read embedded %s: %v", path, err))
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		panic(fmt.Sprintf("i18n: parse embedded %s: %v", path, err))
	}
	return m
}

// SupportedLanguages returns all supported canonical language tags.
func SupportedLanguages() []string {
	return []string{LangZH, LangEN}
}

// IsValidConfigLanguage reports whether raw is a valid value for ui.language ("", "auto", "zh-CN", "en", or aliases).
func IsValidConfigLanguage(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || s == LangAuto {
		return true
	}
	_, ok := Normalize(raw)
	return ok
}

// Normalize maps a locale tag or POSIX locale string (e.g. "zh_CN.UTF-8", "en-US")
// to a supported canonical language tag.
func Normalize(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Strip POSIX encoding/modifier suffix such as ".UTF-8" or "@euro".
	if idx := strings.IndexAny(s, ".@"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "_", "-"))
	if s == "" || s == LangAuto || s == "c" || s == "posix" {
		return "", false
	}
	if s == "zh" || strings.HasPrefix(s, "zh-") {
		return LangZH, true
	}
	if s == "en" || strings.HasPrefix(s, "en-") {
		return LangEN, true
	}
	return "", false
}

// Resolve selects the effective canonical language from an explicit configured value
// (note: config.Load applies RCM_LANG env overrides onto ui.language beforehand).
// When configured is empty or "auto", it falls back to RCM_LANG env > OS locale > LangEN.
func Resolve(configured string) string {
	if lang, ok := Normalize(configured); ok {
		return lang
	}
	if envLang, ok := os.LookupEnv("RCM_LANG"); ok {
		if lang, ok := Normalize(envLang); ok {
			return lang
		}
	}
	if lang, ok := Normalize(detectOSLocale()); ok {
		return lang
	}
	return LangEN
}

// MatchAcceptLanguage parses an HTTP Accept-Language header and picks the highest-priority
// supported language, falling back to fallback (or CurrentLang if empty).
func MatchAcceptLanguage(header string, fallback string) string {
	type cand struct {
		lang string
		q    float64
		idx  int
	}
	var cands []cand
	parts := strings.Split(header, ",")
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag := part
		q := 1.0
		if semi := strings.IndexByte(part, ';'); semi >= 0 {
			tag = strings.TrimSpace(part[:semi])
			params := strings.Split(part[semi+1:], ";")
			for _, p := range params {
				p = strings.TrimSpace(p)
				if strings.HasPrefix(strings.ToLower(p), "q=") {
					if parsed, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64); err == nil {
						q = parsed
					}
				}
			}
		}
		if q <= 0 {
			continue
		}
		if lang, ok := Normalize(tag); ok {
			cands = append(cands, cand{lang: lang, q: q, idx: i})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].q != cands[j].q {
			return cands[i].q > cands[j].q
		}
		return cands[i].idx < cands[j].idx
	})
	if len(cands) > 0 {
		return cands[0].lang
	}
	if lang, ok := Normalize(fallback); ok {
		return lang
	}
	return CurrentLang()
}

// For returns the immutable Bundle for the requested language (normalized; falls back to English).
func For(lang string) *Bundle {
	if norm, ok := Normalize(lang); ok {
		if b, exists := bundles[norm]; exists {
			return b
		}
	}
	return defaultBundle
}

// Current returns the currently active global Bundle.
func Current() *Bundle {
	if b := currentBundle.Load(); b != nil {
		return b
	}
	return defaultBundle
}

// CurrentLang returns the canonical tag of the active language.
func CurrentLang() string {
	return Current().Lang()
}

// SetLanguage resolves and atomically switches the active global language, returning the resolved tag.
func SetLanguage(lang string) string {
	resolved := Resolve(lang)
	if b, ok := bundles[resolved]; ok {
		currentBundle.Store(b)
		return b.lang
	}
	currentBundle.Store(defaultBundle)
	return defaultBundle.lang
}

// T translates key using the currently active language.
func T(key string) string {
	return Current().T(key)
}

// Tf formats the translated template for key using the currently active language.
func Tf(key string, args ...any) string {
	return Current().Tf(key, args...)
}
