package web

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The email template editor shows a template's text, its body field and its preview's plain-text
// part, in the language it is written in, with that language's dir. A monospace font sets the
// placeholders and markup of a left-to-right body apart, but gives each joined letter of a
// right-to-left language, such as Arabic, a cell of its own, which stretches its words, so text read
// right to left takes the sans font (#667). .template-text draws in the monospace font and
// .template-text[dir="rtl"] in the sans, and no other rule naming the class sets a font. Both
// elements carry the class and their language's dir, and neither a font utility, which Tailwind's
// utility layer would let win over the class whatever the direction. ui.css is one file in both
// servers, so both copies and both generated stylesheets are held to it.
func TestUICSS_RightToLeftTemplateTextIsNotMonospace(t *testing.T) {
	rule := regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)
	space := regexp.MustCompile(`\s+`)
	want := map[string]string{
		".template-text":            "var(--font-mono)",
		`.template-text[dir="rtl"]`: "var(--font-sans)",
	}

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

			got := map[string][]string{}
			for _, match := range rule.FindAllStringSubmatch(css, -1) {
				fonts := declarations(match[2], "font-family")
				for _, selector := range strings.Split(match[1], ",") {
					selector = strings.TrimSpace(space.ReplaceAllString(selector, " "))
					if !strings.Contains(selector, ".template-text") {
						continue
					}
					if _, ok := want[selector]; !ok && len(fonts) > 0 {
						t.Errorf("%s: %s sets font-family: %s; only the class and its right-to-left rule set its font", path, selector, strings.Join(fonts, ", "))
					}
					got[selector] = append(got[selector], fonts...)
				}
			}
			for selector, font := range want {
				if fonts := got[selector]; len(fonts) != 1 || fonts[0] != font {
					t.Errorf("%s: %s sets font-family to %q, want %q alone", path, selector, fonts, font)
				}
			}
		})
	}

	b, err := os.ReadFile("template/admin_settings_email_template.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"body", "previewText"} {
		tag := regexp.MustCompile(`<[a-z]+ [^>]*\bid="` + id + `"[^>]*>`).FindString(string(b))
		class := regexp.MustCompile(`\bclass="([^"]*)"`).FindStringSubmatch(tag)
		if class == nil {
			t.Errorf("#%s: no element with a class, want one carrying template-text", id)
			continue
		}
		classes := strings.Fields(class[1])
		if !slices.Contains(classes, "template-text") {
			t.Errorf("#%s carries %q, want template-text", id, classes)
		}
		for _, c := range classes {
			if slices.Contains([]string{"font-mono", "font-sans", "font-serif"}, c) {
				t.Errorf("#%s carries the utility %s, which would set its font whatever its direction", id, c)
			}
		}
		if !strings.Contains(tag, ` dir="{{ DirectionOf .language }}"`) {
			t.Errorf("#%s does not carry its language's dir: %s", id, tag)
		}
	}
}
