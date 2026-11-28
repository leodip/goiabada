package web

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Korean is spaced into words, but a browser may break a Korean line between any two syllables, so
// at a phone width a title reads "이메일 템플릿 편집 및 테스 / 트 이메일 보내기" and a hint "영 / 문
// 대문자". On text whose own language is Korean, word-break: keep-all breaks a line at a space alone
// (#664 decision 7): every text of the page, titles, buttons, tabs and labels, and paragraphs, hints
// and refusals alike, so the rule is the language alone, with no list of elements. It sets nothing
// else: overflow-wrap: anywhere beside it would break a word wider than its box, and an email
// address inside a table cell with it. No other rule mentions Korean, and the one other rule that
// keeps words whole is a relative time's, cell-since, a phrase of a few characters and not a
// language (relative_time_break_test.go), so every other language breaks as it does today, the
// Japanese and Chinese rules included, and Latin text on a Korean page too, which keep-all leaves
// as it is. ui.css is one file in both servers, so both copies and both generated stylesheets are
// held to it.
func TestUICSS_KoreanTextBreaksAtSpaces(t *testing.T) {
	rule := regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)
	korean := regexp.MustCompile(`:lang\(ko\b`)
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

			// Every rule that keeps words whole, so one given to another language, or to a list of
			// elements in place of the language, is caught; and every rule that names Korean, so a
			// second Korean rule is caught as well.
			var keepAll, namesKorean []string
			for _, match := range rule.FindAllStringSubmatch(css, -1) {
				selector := strings.TrimSpace(space.ReplaceAllString(match[1], " "))
				if slices.Contains(declarations(match[2], "word-break"), "keep-all") {
					keepAll = append(keepAll, selector)
				}
				if !korean.MatchString(selector) {
					continue
				}
				namesKorean = append(namesKorean, selector)
				if got := declarationsOf(match[2]); !slices.Equal(got, []string{"word-break: keep-all"}) {
					t.Errorf("%s: %s declares %q, want word-break: keep-all alone", path, selector, got)
				}
			}
			if !slices.Equal(keepAll, []string{".cell-since", ":lang(ko)"}) {
				t.Errorf("%s: the rules that keep words whole are %q, want exactly two, a relative time's .cell-since and :lang(ko), so text whose own language is Korean breaks at spaces and no other language changes", path, keepAll)
			}
			if !slices.Equal(namesKorean, []string{":lang(ko)"}) {
				t.Errorf("%s: the rules that name Korean are %q, want exactly one, :lang(ko)", path, namesKorean)
			}
		})
	}
}

// declarationsOf answers a rule's declarations, each as "property: value" with its spacing
// collapsed, in the order they are written.
func declarationsOf(block string) []string {
	space := regexp.MustCompile(`\s+`)
	var got []string
	for _, declaration := range strings.Split(block, ";") {
		property, value, ok := strings.Cut(declaration, ":")
		if !ok {
			continue
		}
		got = append(got, strings.TrimSpace(property)+": "+strings.TrimSpace(space.ReplaceAllString(value, " ")))
	}
	return got
}
