package web

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// An address on a line of its own, a secret key, the recovery codes and a scope's identifier read
// left to right, so each block showing one carries dir="ltr", which also makes its own left edge the
// start its text is aligned to. On a right-to-left page that put it at the left edge while every
// line around it starts at the right, and a scope's identifier at the other edge from its
// description (#667). Each direction aligns the three classes, scoped by :where() as the other
// direction pairs are: left on a left-to-right page, as the start was, and right on a right-to-left
// one. Any other rule naming one of them may only center it, as an address under its lead is, which
// reads the same in both directions; one aligning it to a side would undo the pair. ui.css is one
// file in both servers, so both copies and both generated stylesheets are held to it.
func TestUICSS_LeftToRightBlocksLineUpWithTheirPage(t *testing.T) {
	rule := regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)
	space := regexp.MustCompile(`\s+`)
	want := map[string]string{}
	for _, class := range []string{".auth-address", ".secret-key", ".code-hint"} {
		want[`:where([dir="ltr"]) `+class] = "left"
		want[`:where([dir="rtl"]) `+class] = "right"
	}
	names := regexp.MustCompile(`\.(?:auth-address|secret-key|code-hint)$`)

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
				values := declarations(match[2], "text-align")
				for _, selector := range strings.Split(match[1], ",") {
					selector = strings.TrimSpace(space.ReplaceAllString(selector, " "))
					if !names.MatchString(selector) {
						continue
					}
					if _, paired := want[selector]; paired {
						got[selector] = append(got[selector], values...)
						continue
					}
					for _, value := range values {
						if value != "center" {
							t.Errorf("%s: %s sets text-align: %s; only each direction's rule aligns the block to a side", path, selector, value)
						}
					}
				}
			}
			for selector, align := range want {
				if values := got[selector]; len(values) != 1 || values[0] != align {
					t.Errorf("%s: %s sets text-align to %q, want %q alone", path, selector, values, align)
				}
			}
		})
	}
}
