package web

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A stacked table's cell is preceded by its column's name and a colon. On an Arabic page a column
// named by a kept English term, such as Clients or Subject, is a Latin label, and a value that
// starts with a digit or a Latin letter would join it in one left-to-right run, so "Clients: 1"
// drew its label on the left and its value on the right, the reverse of every other cell (#667
// slice 8). The label is isolated from the value: it is laid out as a unit of its own in the
// cell's direction, its colon at its end, and the value follows it. A left-to-right page draws
// the label as before. ui.css is one file in both servers, so both copies and both generated
// stylesheets are held to it.
func TestUICSS_AStackedTablesLabelIsIsolatedFromItsValue(t *testing.T) {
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

			var found bool
			for _, match := range rule.FindAllStringSubmatch(css, -1) {
				selector := strings.TrimSpace(space.ReplaceAllString(match[1], " "))
				if selector != ".data-table-stack td[data-label]::before" {
					continue
				}
				found = true
				if got := declarations(match[2], "unicode-bidi"); !slices.Equal(got, []string{"isolate"}) {
					t.Errorf("%s: %s sets unicode-bidi to %q, want isolate, so a Latin label does not join its value on a right-to-left page", path, selector, got)
				}
			}
			if !found {
				t.Fatalf("%s: no rule draws a stacked table's label", path)
			}
		})
	}
}
