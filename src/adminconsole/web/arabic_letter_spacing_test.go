package web

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Arabic letters join, and spacing put between them breaks the joins: Safari draws a letter-spaced
// Arabic word as separate letters, as Firefox did before 2026. Three rules space their letters, the
// page title, the sign-in title and the menu's section heading, so on text whose own language is
// Arabic one rule beside them sets the spacing back to normal (#667 decision 12). It names exactly
// the rules that space their letters, so a fourth one added without its Arabic reset is caught, and
// it sets nothing else, so an Arabic title keeps the size, weight and breaks of every other
// language's. The reset is scoped by :where(), which adds nothing to its specificity, so it wins
// over each spaced rule by coming after it, as the Japanese and Chinese rules sit after the labels
// they change. ui.css is one file in both servers, so both copies and both generated stylesheets
// are held to it.
func TestUICSS_ArabicLettersAreNotSpaced(t *testing.T) {
	spacedRules := []string{".auth-title", ".nav-section", ".page-title"}
	rule := regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)
	arabic := regexp.MustCompile(`:lang\(ar\b`)
	scoped := regexp.MustCompile(`^:where\((.*)\):lang\(ar\)$`)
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

			// Every rule that spaces its letters, with where it stands, and every rule that names
			// Arabic, with where it stands and what it declares. Tailwind's preflight lets a form
			// control inherit its parent's spacing, which spaces nothing of its own.
			var spaced []string
			lastSpaced := -1
			type arabicRule struct {
				selector     string
				declarations []string
				at           int
			}
			var namesArabic []arabicRule
			for _, match := range rule.FindAllStringSubmatchIndex(css, -1) {
				selector := strings.TrimSpace(space.ReplaceAllString(css[match[2]:match[3]], " "))
				block := css[match[4]:match[5]]
				for _, value := range declarations(block, "letter-spacing") {
					if value != "inherit" && value != "normal" && value != "0" {
						spaced = append(spaced, selector)
						lastSpaced = match[0]
					}
				}
				if arabic.MatchString(selector) {
					namesArabic = append(namesArabic, arabicRule{selector, declarationsOf(block), match[0]})
				}
			}
			slices.Sort(spaced)
			if !slices.Equal(spaced, spacedRules) {
				t.Errorf("%s: the rules that space their letters are %q, want %q, each with Arabic's reset", path, spaced, spacedRules)
			}

			if len(namesArabic) != 1 {
				t.Fatalf("%s: %d rules name Arabic (%+v), want exactly one, the reset of the letter-spaced rules", path, len(namesArabic), namesArabic)
			}
			reset := namesArabic[0]
			list := scoped.FindStringSubmatch(reset.selector)
			if list == nil {
				t.Fatalf("%s: Arabic's rule is %q, want :where(<the letter-spaced rules>):lang(ar), so only text whose own language is Arabic is reset", path, reset.selector)
			}
			var got []string
			for _, selector := range strings.Split(list[1], ",") {
				got = append(got, strings.TrimSpace(selector))
			}
			slices.Sort(got)
			if !slices.Equal(got, spacedRules) {
				t.Errorf("%s: Arabic's rule resets %q, want %q", path, got, spacedRules)
			}
			if !slices.Equal(reset.declarations, []string{"letter-spacing: normal"}) {
				t.Errorf("%s: Arabic's rule declares %q, want letter-spacing: normal alone", path, reset.declarations)
			}
			if reset.at < lastSpaced {
				t.Errorf("%s: Arabic's rule stands before a letter-spaced rule, want it after all three, since :where() gives it no specificity of its own to win by", path)
			}
		})
	}
}
