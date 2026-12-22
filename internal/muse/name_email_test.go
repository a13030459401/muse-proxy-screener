package muse

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"muse-go/internal/store"
)

func TestRandomNameWithPinyinAndEmailGeneration(t *testing.T) {
	asciiRe := regexp.MustCompile(`^[a-z]+$`)
	allLists := []struct {
		label string
		items []nameEntry
	}{
		{"jaLast", jaLast},
		{"jaFirst", jaFirst},
		{"koLast", koLast},
		{"koFirst", koFirst},
		{"viLast", viLast},
		{"viFirst", viFirst},
		{"thLast", thLast},
		{"thFirst", thFirst},
		{"esLast", esLast},
		{"esFirst", esFirst},
		{"twLast", twLast},
		{"twFirst", twFirst},
		{"deLast", deLast},
		{"deFirst", deFirst},
		{"enLast", enLast},
		{"enFirst", enFirst},
	}
	for _, grp := range allLists {
		for _, it := range grp.items {
			if !asciiRe.MatchString(it.pinyin) {
				t.Fatalf("%s entry %q has non-lowercase-ascii pinyin %q", grp.label, it.display, it.pinyin)
			}
		}
	}

	if got := NormalizePinyinASCII("Müller-Weiß 123"); got != "mullerweiss" {
		t.Fatalf("NormalizePinyinASCII unexpected: %q", got)
	}

	st, err := store.Open("sqlite", filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	eng := NewEngine(st)

	// East Asian langs: lastPinyin + firstPinyin
	jaEmail := eng.GenerateEmailFromName("5251314.xyz", "ja", "hina", "yamamoto")
	if !strings.HasPrefix(jaEmail, "yamamotohina") || !strings.HasSuffix(jaEmail, "@5251314.xyz") {
		t.Fatalf("unexpected ja email from name: %s", jaEmail)
	}
	twEmail := eng.GenerateEmailFromName("5251314.xyz", "zh-TW", "zhiming", "lin")
	if !strings.HasPrefix(twEmail, "linzhiming") || !strings.HasSuffix(twEmail, "@5251314.xyz") {
		t.Fatalf("unexpected tw email from name: %s", twEmail)
	}

	// Western langs: firstPinyin + lastPinyin
	deEmail := eng.GenerateEmailFromName("5251314.xyz", "de-DE", "Lukas", "Müller")
	if !strings.HasPrefix(deEmail, "lukasmuller") || !strings.HasSuffix(deEmail, "@5251314.xyz") {
		t.Fatalf("unexpected de email from name: %s", deEmail)
	}
	enEmail := eng.GenerateEmailFromName("5251314.xyz", "en-US", "Liam", "Miller")
	if !strings.HasPrefix(enEmail, "liammiller") || !strings.HasSuffix(enEmail, "@5251314.xyz") {
		t.Fatalf("unexpected en email from name: %s", enEmail)
	}

	// End-to-end check with RandomNameWithPinyin (must ALWAYS return pure ASCII letters regardless of lang)
	nameASCIIRe := regexp.MustCompile(`^[A-Za-z]+$`)
	for _, lang := range []string{"ja", "ko-KR", "vi-VN", "th-TH", "es-MX", "zh-TW", "de-DE", "en-US"} {
		fn, ln, fp, lp := RandomNameWithPinyin(lang)
		if !nameASCIIRe.MatchString(fn) || !nameASCIIRe.MatchString(ln) {
			t.Fatalf("lang=%s returned non-ASCII display name: %q %q", lang, fn, ln)
		}
		if fp != strings.ToLower(fn) || lp != strings.ToLower(ln) {
			t.Fatalf("lang=%s pinyin mismatch: (%q,%q) vs (%q,%q)", lang, fn, ln, fp, lp)
		}
		em := eng.GenerateEmailFromName("example.com", lang, fp, lp)
		local := strings.Split(em, "@")[0]
		wantPrefix := fp + lp
		if strings.HasPrefix(strings.ToLower(lang), "ja") || strings.HasPrefix(strings.ToLower(lang), "zh") || strings.HasPrefix(strings.ToLower(lang), "ko") || strings.HasPrefix(strings.ToLower(lang), "vi") {
			wantPrefix = lp + fp
		}
		if !strings.HasPrefix(local, wantPrefix) {
			t.Fatalf("lang=%s generated %s not prefixed with %s", lang, em, wantPrefix)
		}
	}
}
