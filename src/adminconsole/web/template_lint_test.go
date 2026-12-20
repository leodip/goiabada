//go:build !race

package web

import (
	"testing"

	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/stylingcontract"
)

// TestTemplates_AreWellFormed holds this server's templates to well-formed HTML balance,
// duplicate-attribute checks, and dynamic lang and dir on <html>, through
// core/guard.AssertWellFormedTemplates (#617, #645, #936). Every template under template/ is read
// branch by branch.
func TestTemplates_AreWellFormed(t *testing.T) {
	t.Parallel()
	guard.AssertWellFormedTemplates(t, templateFS, "template")
}

// TestMainCSS_NamesNoPhysicalSide holds the served main.css, ui.css and every utility a template or
// a script names, to logical sides, through core/guard.AssertNoPhysicalSides, so a page mirrors in a
// right-to-left language: a side with no logical form inside the browser floor is written as a rule
// for each direction (#936).
func TestMainCSS_NamesNoPhysicalSide(t *testing.T) {
	t.Parallel()
	css, err := staticFS.ReadFile("static/main.css")
	if err != nil {
		t.Fatal(err)
	}
	guard.AssertNoPhysicalSides(t, css, []guard.PhysicalSide{
		{Selector: ".spinner", Property: "border-right-color", Reason: "the spinner's transparent arc turns, so it stands on no side"},
	})
}

// TestTemplates_KeepTheStylingContract holds this server's end-user pages to the styling contract,
// core/stylingcontract's lists for the admin console, through core/guard.AssertStylingContract:
// every Account page and card names its data-page value, every listed value has a page, every hook
// class promised here is drawn by a contract page, a partial reached from one or a layout, every
// non-outside template that draws a <body> writes data-page on it, and main.css declares every
// variable (#816 decisions 6 and 7). The admin pages are outside the contract, since custom CSS
// never reaches them, and so is the page for unreadable settings, drawn with no brand at all.
func TestTemplates_KeepTheStylingContract(t *testing.T) {
	t.Parallel()
	css, err := staticFS.ReadFile("static/main.css")
	if err != nil {
		t.Fatal(err)
	}
	guard.AssertStylingContract(t, templateFS, "template", css, guard.StylingContract{
		Pages:     stylingcontract.PagesOn(stylingcontract.AdminConsole),
		Classes:   stylingcontract.ClassesOn(stylingcontract.AdminConsole),
		Variables: stylingcontract.Variables(),
		Outside:   []string{"admin_*.html", "settings_unavailable.html", "layouts/menu_layout.html"},
	})
}
