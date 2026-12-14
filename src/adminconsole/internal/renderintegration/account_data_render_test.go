package renderintegration

import (
	"html"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Your data page, through the real templates and layouts (#782 decision 6). The English is the
// decision's, written out here rather than read from the catalog, so a reworded catalog fails.

const (
	dataPageLead     = "A copy of your data in Test, in one JSON file."
	dataPageContents = "your profile and contact details; your groups and permissions, and the attributes apps can be " +
		"given; the consents you gave apps; your sessions; your remembered browsers; the apps that can still get access to your account, with the " +
		"IP address and browser you signed in from; the legal documents you accepted; your picture; and the audit log's " +
		"entries about your account. Changes an administrator made say so, without naming them."
	dataPageSignIn       = "If you haven't signed in during the last few minutes, or if you signed in without two-factor authentication while it's on, you may be asked to sign in again first."
	dataPageSignedInBack = "You've signed in again. Select Download my data to get your file."
)

// renderDataPage draws /account/data in locale, with account deletion on or off.
func renderDataPage(t *testing.T, path string, bind map[string]interface{}, locale string, deletion bool) string {
	t.Helper()
	return html.UnescapeString(renderPageWith(t, path, "/layouts/menu_layout.html", "/account_data.html",
		bind, nil, locale, deletionOn(deletion)))
}

// The account menu always lists Your data, just before Delete account while deletion is on and last
// while it is off, and marks it as the page the user is on at /account/data (decision 6).
func TestRender_AccountMenuListsYourDataJustBeforeDeleteAccount(t *testing.T) {
	bind := map[string]interface{}{"signedInAgain": false}

	on := renderDataPage(t, "/account/data", bind, "en", true)
	links := accountMenuLinkRe.FindAllStringSubmatch(on, -1)
	require.GreaterOrEqual(t, len(links), 2, "the account menu is drawn")
	assert.Equal(t, "/account/data", links[len(links)-2][1], "Your data is just before Delete account")
	assert.Equal(t, "/account/delete", links[len(links)-1][1])
	assert.Regexp(t, `<a class="nav-link" href="/account/data" aria-current="page"><svg[^>]*aria-hidden="true">(?s:.*?)</svg>Your data</a>`, on)

	off := renderDataPage(t, "/account/data", bind, "en", false)
	links = accountMenuLinkRe.FindAllStringSubmatch(off, -1)
	require.NotEmpty(t, links)
	assert.Equal(t, "/account/data", links[len(links)-1][1], "shown with deletion off too, as the last item")

	other := renderDataPage(t, "/account/profile", bind, "en", true)
	assert.Regexp(t, `<a class="nav-link" href="/account/data"><svg`, other, "not marked on another page")
}

// The page in decision 6's words: the title, the lead naming the app, what's in the file, the
// sign-in sentence, and Download my data, the form's one main action, posting to the page itself.
func TestRender_AccountData_SaysWhatIsInTheFile(t *testing.T) {
	out := renderDataPage(t, "/account/data", map[string]interface{}{"signedInAgain": false}, "en", true)

	assert.Contains(t, out, `<h1 class="page-title">Download your data</h1>`)
	assert.Contains(t, out, "<title>Download your data – Test</title>")
	assert.Contains(t, out, dataPageLead)
	assert.Regexp(t, `<strong>What's in it:</strong>\s*`+regexp.QuoteMeta(dataPageContents), out)
	assert.Contains(t, out, dataPageSignIn)
	assert.Regexp(t, `<form class="panel" method="post" action="/account/data">`, out)
	assert.Contains(t, out, `<button class="button button-primary" type="submit">Download my data</button>`)

	assert.NotContains(t, out, dataPageSignedInBack, "no notice on an ordinary visit")
	assert.NotContains(t, out, `role="alert"`)
}

// Back from the sign-in, a notice above the button says to press it again (decision 6), and the
// shared layout step-up banner does not duplicate it (#1171 decision 5).
func TestRender_AccountData_TheNoticeOnReturn(t *testing.T) {
	out := renderDataPage(t, "/account/data?signed_in_again=1", map[string]interface{}{"signedInAgain": true}, "en", true)

	assert.Regexp(t, `(?s)<div class="notice notice-positive" role="status">.*?`+regexp.QuoteMeta(dataPageSignedInBack)+
		`.*?<button class="button button-primary" type="submit">Download my data</button>`, out)
	assert.NotContains(t, out, "Review the current details", "Your data keeps its single specific notice")
}

// On any menu page that does not bind its own signedInAgain notice, returning by GET with
// ?signed_in_again=1 draws the shared localized retry guidance banner in menu_layout.html (#1171
// decision 5).
func TestRender_MenuLayout_ShowsSharedStepUpRetryNoticeOnReturn(t *testing.T) {
	const englishNotice = "You've signed in again. Review the current details, re-enter any changes, and submit the action again."

	withNotice := html.UnescapeString(renderPageWith(t, "/account/change-password?signed_in_again=1",
		"/layouts/menu_layout.html", "/account_change_password.html", map[string]interface{}{}, nil, "en", deletionOn(true)))
	assert.Contains(t, withNotice, `<div class="notice notice-positive mb-6" role="status">`)
	assert.Contains(t, withNotice, englishNotice)

	ordinary := html.UnescapeString(renderPageWith(t, "/account/change-password",
		"/layouts/menu_layout.html", "/account_change_password.html", map[string]interface{}{}, nil, "en", deletionOn(true)))
	assert.NotContains(t, ordinary, englishNotice)

	for _, locale := range []string{"pt-BR", "es", "fr", "de", "it", "id", "pl", "ru", "sw", "hi", "ar", "ja", "ko", "zh-Hans"} {
		t.Run(locale, func(t *testing.T) {
			localized := html.UnescapeString(renderPageWith(t, "/account/change-password?signed_in_again=1",
				"/layouts/menu_layout.html", "/account_change_password.html", map[string]interface{}{}, nil, locale, deletionOn(true)))
			assert.Contains(t, localized, `<div class="notice notice-positive mb-6" role="status">`)
			assert.NotContains(t, localized, englishNotice)
		})
	}
}

// A refusal the user waits out is drawn at the top of the form as an alert.
func TestRender_AccountData_ARefusal(t *testing.T) {
	out := renderDataPage(t, "/account/data", map[string]interface{}{"signedInAgain": false,
		"error": "Too many requests in a short time."}, "en", true)

	assert.Regexp(t, `(?s)<form class="panel" method="post" action="/account/data">\s*<div class="panel-body stacked">\s*`+
		`<div class="notice notice-danger" role="alert">.*?Too many requests in a short time\.`, out)
}

// The page in another language reads its catalog, with no English left over.
func TestRender_AccountData_IsTranslated(t *testing.T) {
	bind := map[string]interface{}{"signedInAgain": true}
	for _, locale := range []string{"pt-BR", "es", "fr", "de", "it", "id", "pl", "ru", "sw", "hi", "ar", "ja", "ko", "zh-Hans"} {
		t.Run(locale, func(t *testing.T) {
			out := renderDataPage(t, "/account/data", bind, locale, true)
			for _, english := range []string{"Download your data", dataPageLead, "What's in it:", dataPageContents,
				dataPageSignIn, dataPageSignedInBack, "Download my data", ">Your data<"} {
				assert.NotContains(t, out, english)
			}
			assert.Contains(t, out, "Test", "the lead names the app")
		})
	}
}
