//go:build !race

package web

import (
	"testing"

	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/stylingcontract"
)

// The three rules below run in both servers and live once, in core/guard/template_lint.go, which
// carries each one's reasoning and the shared walk (#333). What stays here is this module's own
// evidence for them and the FS they are held against: templateFS, the //go:embed set this binary
// renders from.

// TestTemplates_NoHTMLInTitle guards the admin_users_* bug: markup in the {{define "title"}} block
// renders literally in the browser tab.
func TestTemplates_NoHTMLInTitle(t *testing.T) {
	guard.AssertTemplatesNoHTMLInTitle(t, templateFS, "template")
}

// TestTemplates_NoCSRFField guards the half of the CSRF token deletion that nothing else in this
// module observes. Measured here rather than assumed: restoring {{ .csrfField }} to all eight forms
// that carried it left every one of them green, across the handler tests and the integration suite,
// because both assert on the fields a page carries rather than on the absence of a stray one.
func TestTemplates_NoCSRFField(t *testing.T) {
	guard.AssertTemplatesNoCSRFField(t, templateFS, "template")
}

// TestTemplates_NewTabLinksSaySo holds every link on this server's pages that opens a new tab to
// saying so to assistive technology, in built-in text: today the client's website, privacy policy and terms of service, each legal document the
// acceptance step links, and the authenticator apps on the two-factor setup page (#814 decision 13).
func TestTemplates_NewTabLinksSaySo(t *testing.T) {
	guard.AssertTemplatesNewTabLinksSaySo(t, templateFS, "template")
}

// TestTemplates_AreWellFormed holds this server's pages to well-formed HTML and to the
// accessibility rules a template can be held to unrendered, through
// core/guard.AssertWellFormedTemplates, which carries each rule and its reasoning (#617). Each page
// is read as served, in the layouts the handlers under ../internal render it in, and the email
// layout alone, as every layout is.
// Its direction rules read what is monospace from the served main.css (#936). The auth server's
// cards keep their top notice and stay outside the console's field-error rules (#845 decision 2).
func TestTemplates_AreWellFormed(t *testing.T) {
	css, err := staticFS.ReadFile("static/main.css")
	if err != nil {
		t.Fatal(err)
	}
	guard.AssertWellFormedTemplates(t, templateFS, "template", "../internal", css, false)
}

// TestPages_NameOnlyClassesMainCSSDraws holds every class a page names to a rule in the
// served main.css, through core/guard.AssertClassesAreDrawn, so a misspelt or leftover class fails
// here rather than leaving an element undrawn (#617).
func TestPages_NameOnlyClassesMainCSSDraws(t *testing.T) {
	css, err := staticFS.ReadFile("static/main.css")
	if err != nil {
		t.Fatal(err)
	}
	guard.AssertClassesAreDrawn(t, css, emailTemplates, templateFS)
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

// emailTemplates are not pages, so no class they name is held to main.css, which an email never
// links. An email's body is drawn by internal/emailtemplate, so the email layout is the one template
// an email has (#818), named as a walk of templateFS from its root spells it. The markup guard reads
// it like any layout, its <html> lang and dir included.
var emailTemplates = []string{"template/layouts/email_layout.html"}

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
	guard.AssertStylingContract(t, templateFS, "template", css, guard.StylingContract{
		Pages:     stylingcontract.PagesOn(stylingcontract.AuthServer),
		Classes:   stylingcontract.ClassesOn(stylingcontract.AuthServer),
		Variables: stylingcontract.Variables(),
		Outside:   []string{"layouts/email_layout.html"},
	})
}
