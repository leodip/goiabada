package web

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// An icon that points sideways points the other way in a right-to-left page, where back is to the
// right and next to the left: it carries flip-in-rtl, which ui.css mirrors under [dir="rtl"]
// (#936 decision 8). The icons that point are drawn by three shapes: the left chevron of a back
// link above a record's title and of the pager's previous arrow, the right chevron of the pager's
// next arrow and at the end of a row link, and the sign-out arrow. An icon that depicts a thing
// (a check mark, a warning, the down chevron, a turn) carries no such class, and nor does any other
// shape but the theme cards' pictures of a page, which flip so each shows the page as its reader
// sees it.
var pointingShapes = map[string]string{
	"the left chevron":   `d="M11.78 5.22a.75.75 0 0 1 0 1.06L8.06 10l3.72 3.72`,
	"the right chevron":  `d="M8.22 5.22a.75.75 0 0 1 1.06 0l4.25 4.25`,
	"the sign-out arrow": `d="M6 10a.75.75 0 0 1 .75-.75h9.546l-1.048-.943`,
}

// themePicture is the brand_swatch partial's picture of a page, by its frame.
const themePicture = `viewBox="0 0 120 64"`

var (
	svgElement = regexp.MustCompile(`(?s)<svg\b[^>]*>.*?</svg>`)
	svgOpening = regexp.MustCompile(`^<svg\b[^>]*>`)
	classAttr  = regexp.MustCompile(`\sclass="([^"]*)"`)
)

func flipsInRightToLeft(svg string) bool {
	m := classAttr.FindStringSubmatch(svgOpening.FindString(svg))
	if m == nil {
		return false
	}
	for _, class := range strings.Fields(m[1]) {
		if class == "flip-in-rtl" {
			return true
		}
	}
	return false
}

func TestTemplates_IconsThatPointFlipInRightToLeft(t *testing.T) {
	pointing, pictures := 0, 0
	err := fs.WalkDir(templateFS, "template", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		b, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		for _, svg := range svgElement.FindAllString(string(b), -1) {
			shape := ""
			for name, d := range pointingShapes {
				if strings.Contains(svg, d) {
					shape = name
				}
			}
			switch {
			case shape != "":
				pointing++
				if !flipsInRightToLeft(svg) {
					t.Errorf("%s: %s points sideways and does not carry flip-in-rtl: %s", path, shape, svgOpening.FindString(svg))
				}
			case strings.Contains(svgOpening.FindString(svg), themePicture):
				pictures++
				if !flipsInRightToLeft(svg) {
					t.Errorf("%s: the theme's picture of a page does not carry flip-in-rtl", path)
				}
			case flipsInRightToLeft(svg):
				t.Errorf("%s: an icon that points nowhere carries flip-in-rtl, and would be drawn backwards in a right-to-left page: %.160s", path, svg)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The 30 the inventory found: 19 back links, the pager's 4 arrows, 6 row chevrons (the home
	// page's 5 and the brand sample's) and the sign-out arrow. A new one is counted here too.
	if pointing != 30 {
		t.Errorf("found %d icons that point, want the 30 the templates draw", pointing)
	}
	if pictures != 1 {
		t.Errorf("found %d theme pictures, want brand_swatch's one", pictures)
	}
}

// ui.css flips flip-in-rtl only in a right-to-left page, by mirroring it about its own middle, so
// the icon keeps its box and its place. The rule is under :where(), so it weighs what the class
// does. Both copies of ui.css and both served stylesheets carry it.
func TestUICSS_FlipInRTLMirrorsOnlyRightToLeft(t *testing.T) {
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
			rule := cssRule(t, path, css, `:where([dir="rtl"]) .flip-in-rtl`)
			if got := declarations(rule, "transform"); len(got) != 1 || got[0] != "scaleX(-1)" {
				t.Errorf("%s: a right-to-left page's flip-in-rtl transform is %q, want only scaleX(-1)", path, got)
			}
			if n := strings.Count(css, ".flip-in-rtl"); n != 1 {
				t.Errorf("%s: .flip-in-rtl is named in %d selectors, want only the right-to-left one, so a left-to-right page draws the icon as it is", path, n)
			}
		})
	}
}
