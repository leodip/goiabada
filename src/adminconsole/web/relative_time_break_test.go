package web

import (
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A relative time, "3 minutes ago", is one phrase beside a date, in a line that wraps on a narrow
// page: a stacked sessions card read "2026. 11. 28. 15:07 · 1분 / 전" in Korean, "1 分 / 前" in
// Japanese and "1分 / 钟前" in Chinese. Two things keep it whole. The catalogs write the spaces
// inside it as U+00A0, which core/i18n's catalog check holds them to. And the span a page draws it
// in is a cell-since, whose word-break: keep-all stops a break between two Chinese, Japanese or
// Korean characters, where a browser may break with no space. The rule sets nothing else: nowrap
// would also hold the " · " before the phrase to it, and push the break into the date. ui.css is
// one file in both servers, so both copies and both generated stylesheets are held to it.
func TestUICSS_ARelativeTimeKeepsItsWordsWhole(t *testing.T) {
	rule := regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)
	space := regexp.MustCompile(`\s+`)

	for _, path := range []string{
		"tailwindcss/ui.css",
		"static/main.css",
		"../../authserver/web/tailwindcss/ui.css",
		"../../authserver/web/static/main.css",
	} {
		t.Run(path, func(t *testing.T) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			css := cssComment.ReplaceAllString(string(b), "")

			var rules [][]string
			for _, match := range rule.FindAllStringSubmatch(css, -1) {
				if selector := strings.TrimSpace(space.ReplaceAllString(match[1], " ")); strings.Contains(selector, ".cell-since") {
					rules = append(rules, append([]string{selector}, declarationsOf(match[2])...))
				}
			}
			if want := [][]string{{".cell-since", "word-break: keep-all"}}; !slices.EqualFunc(rules, want, slices.Equal[[]string]) {
				t.Errorf("%s: the rules that name cell-since are %q, want exactly %q", path, rules, want)
			}
		})
	}
}

// Every relative time a page draws, each call of the Since template function, is the whole text of
// a span that is a cell-since, so a page that shows one outside it, where Japanese and Chinese
// would break inside the phrase, fails here.
func TestTemplates_ARelativeTimeIsDrawnInACellSince(t *testing.T) {
	call := regexp.MustCompile(`\{\{-?\s*Since\b`)
	span := regexp.MustCompile(`<span class="([^"]*)">\{\{ Since [^{}]*\}\}</span>`)

	var calls int
	err := fs.WalkDir(templateFS, "template", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := templateFS.ReadFile(path)
		if err != nil {
			return err
		}
		page := string(b)
		var kept int
		for _, match := range span.FindAllStringSubmatch(page, -1) {
			if slices.Contains(strings.Fields(match[1]), "cell-since") {
				kept++
			}
		}
		found := len(call.FindAllString(page, -1))
		calls += found
		if kept != found {
			t.Errorf("%s calls Since %d times, %d of them as the whole text of a span with the class cell-since; draw each as <span class=\"cell-secondary cell-since\">{{ Since ... }}</span>", path, found, kept)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Error("no template calls Since, so this check held nothing")
	}
}
