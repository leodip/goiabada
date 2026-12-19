//go:build !race

package web

import (
	"testing"

	"github.com/leodip/goiabada/authserver/internal/signinmethods"

	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/stylingcontract"
)

// TestTemplates_AreWellFormed holds this server's templates to well-formed HTML balance,
// duplicate-attribute checks, and dynamic lang and dir on <html>, through
// core/guard.AssertWellFormedTemplates (#617, #645, #936). Every template under template/,
// including the email layout, is read branch by branch.
func TestTemplates_AreWellFormed(t *testing.T) {
	guard.AssertWellFormedTemplates(t, templateFS, "template")
}

// TestMainCSS_NamesNoPhysicalSide holds the served main.css, ui.css and every utility a template or
// a script names, to logical sides, through core/guard.AssertNoPhysicalSides, so a page mirrors in a
// right-to-left language: a side with no logical form inside the browser floor is written as a rule
// for each direction (#936).
func TestMainCSS_NamesNoPhysicalSide(t *testing.T) {
	css, err := staticFS.ReadFile("static/main.css")
	if err != nil {
		t.Fatal(err)
	}
	guard.AssertNoPhysicalSides(t, css, []guard.PhysicalSide{
		{Selector: ".spinner", Property: "border-right-color", Reason: "the spinner's transparent arc turns, so it stands on no side"},
	})
}

// TestTemplates_KeepTheStylingContract holds this server's pages to the styling contract,
// core/stylingcontract's lists for the auth server, through core/guard.AssertStylingContract: every
// page names its data-page value, every listed value has a page, every hook class promised here is
// drawn by a contract page, a partial reached from one or a layout, every non-outside template that
// draws a <body> writes data-page on it, and main.css declares every variable (#816 decision 7).
// Every page is in the contract; only the email layout is outside it.
func TestTemplates_KeepTheStylingContract(t *testing.T) {
	css, err := staticFS.ReadFile("static/main.css")
	if err != nil {
		t.Fatal(err)
	}
	var entries []string
	for _, m := range signinmethods.Default().Methods() {
		if m.IsSelectable() && m.AllowsLevel(signinmethods.Level1) {
			entries = append(entries, m.Flow.EntryPartial)
		}
	}
	guard.AssertStylingContract(t, templateFS, "template", css, guard.StylingContract{
		Dispatch:  map[string][]string{"sign_in_entries": entries},
		Pages:     stylingcontract.PagesOn(stylingcontract.AuthServer),
		Classes:   stylingcontract.ClassesOn(stylingcontract.AuthServer),
		Variables: stylingcontract.Variables(),
		Outside:   []string{"layouts/email_layout.html"},
	})
}
