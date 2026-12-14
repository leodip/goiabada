package i18n

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request asking for Swahili through ui_locales or Accept-Language, including Kenya, Tanzania,
// Uganda and DR Congo regional tags, reads the pages and refusals in standard Kiswahili (#1182
// decision 2).
func TestSwahili_RequestPreferencesAndRefusals(t *testing.T) {
	for _, tc := range []struct{ target, accept string }{
		{"/auth/pwd?ui_locales=sw", "en"},
		{"/auth/pwd?ui_locales=sw-KE", "en"},
		{"/auth/pwd?ui_locales=sw-TZ", "en"},
		{"/auth/pwd?ui_locales=sw-UG", "en"},
		{"/auth/pwd?ui_locales=sw-CD", "en"},
		{"/auth/pwd", "sw"},
		{"/auth/pwd", "sw-KE"},
		{"/auth/pwd", "sw-TZ"},
		{"/auth/pwd", "sw-UG"},
		{"/auth/pwd", "sw-CD"},
		{"/auth/pwd", "sw-KE,sw;q=0.9,en-US;q=0.8,en;q=0.7"},
		{"/auth/pwd", "sv-SE,sw;q=0.9"},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "sw", CatalogTag(ctx))
			assert.Equal(t, "Ingia", T(ctx, "auth.pwd.title"))
			assert.Equal(t, "Ingia", T(ctx, "auth.pwd.button"))
			assert.Equal(t, "Umesahau nenosiri?", T(ctx, "auth.pwd.forgot_password"))
			assert.Equal(t, "Uthibitishaji umeshindwa.", NewLocalizedError(ErrCodeLoginAuthFailed, nil).Localize(ctx))
			assert.Equal(t, "Anwani za barua pepe hazifanani.", T(ctx, "adminconsole.refusal.account_email.confirmation_mismatch"))
			assert.Equal(t, "Tumia angalau herufi 15 kwa nenosiri.", T(ctx, "validator.password.too_short", map[string]any{"min": 15}))
		})
	}
}

// Ordered fallback still applies: Japanese or English listed ahead of Swahili wins, and an
// unsupported language such as Swedish alone falls back to English.
func TestSwahili_OrderedFallbackAndUnsupportedPreferences(t *testing.T) {
	for _, tc := range []struct {
		accept, catalog, title string
	}{
		{"ja,sw", "ja", "ログイン"},
		{"ja-JP,sw-KE;q=0.9", "ja", "ログイン"},
		{"en-KE,en;q=0.9,sw;q=0.8", "en", "Sign in"},
		{"sv", "en", "Sign in"},
	} {
		t.Run(tc.accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/pwd", nil)
			req.Header.Set("Accept-Language", tc.accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, tc.catalog, CatalogTag(ctx))
			assert.Equal(t, tc.title, T(ctx, "auth.pwd.title"))
		})
	}
}

// Every Swahili tag reads the one Swahili catalog, and keeps its own tag for choosing an email's text.
func TestSwahili_RegionalTagsUseTheBuiltInCatalog(t *testing.T) {
	for _, locale := range []string{"sw", "sw-KE", "sw-TZ", "sw-UG", "sw-CD"} {
		t.Run(locale, func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, locale, "en")
			assert.Equal(t, "sw", CatalogTag(ctx))
			assert.Equal(t, locale, LocaleTag(ctx), "email copy selection retains the recipient's regional tag")
			assert.Equal(t, "Nenosiri", T(ctx, "auth.pwd.password_label"))
		})
	}
}

// A known user whose page language is sw reads Kiswahili over a request asking for German and
// Italian, and Automatic restores the request's language.
func TestSwahili_ThePageLanguageWinsOverTheRequest(t *testing.T) {
	base := throughLocale(t, nil, "/forgot-password?ui_locales=de", "it")
	chosen := WithPageLanguage(base, "sw")
	assert.Equal(t, "sw", CatalogTag(chosen))
	assert.Equal(t, "Weka upya nenosiri lako", T(chosen, "forgot_password.title"))

	automatic := WithPageLanguage(chosen, "")
	assert.Equal(t, "de", CatalogTag(automatic))
	assert.Equal(t, "Passwort zurücksetzen", T(automatic, "forgot_password.title"))
}

// A recipient on Automatic whose Language and region is any of the five Swahili tags gets
// Kiswahili, whatever the sender's request read, and one who chose sw gets it over their Language
// and region.
func TestSwahili_TheRecipientReadsSwahili(t *testing.T) {
	for _, tc := range []struct{ name, pageLanguage, locale string }{
		{"Automatic, sw", "", "sw"},
		{"Automatic, sw-KE", "", "sw-KE"},
		{"Automatic, sw-TZ", "", "sw-TZ"},
		{"Automatic, sw-UG", "", "sw-UG"},
		{"Automatic, sw-CD", "", "sw-CD"},
		{"sw chosen over French", "sw", "fr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := throughLocale(t, nil, "/forgot-password?ui_locales=de", "it")
			require.Equal(t, "Passwort zurücksetzen", T(sender, "forgot_password.title"))

			ctx := WithRecipientLanguage(sender, tc.pageLanguage, tc.locale)
			assert.Equal(t, "sw", CatalogTag(ctx))
			assert.Equal(t, "Weka upya nenosiri lako", T(ctx, "forgot_password.title"))
		})
	}
}

// Generic admin nouns use Swahili's own words (mteja/wateja and tokeni), introspection and the
// audit log keep distinct names, the three kinds of code stay distinct on pages, and the reviewed
// expiry, one-time code, protocol and introspection wording holds across affected messages (#1182
// decision 3, #1194).
func TestSwahili_TerminologyAndDistinctConcepts(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "sw-KE", "en")

	// Tier 2 generic client and token wording.
	assert.Equal(t, "Mtumiaji aliyezimwa hawezi kuingia, na wateja hawawezi kusasisha tokeni zake.",
		T(ctx, "adminconsole.admin_users.details.field.enabled_hint"))
	assert.Equal(t, "Kumfuta mteja huyu pia kutafuta kila kitu kilichounganishwa naye, zikiwemo idhini ambazo watumiaji walimpa na ruhusa alizopewa. Chochote kinachoingia naye kitaacha kufanya kazi.",
		T(ctx, "adminconsole.admin_clients.delete.lead"))
	assert.Equal(t, "Hakuna wateja bado.", T(ctx, "adminconsole.admin_clients.list.empty"))
	assert.Equal(t, "Mteja mpya", T(ctx, "adminconsole.admin_clients.list.create_button"))

	// Distinct introspection and audit log labels, and streamlined introspection opening.
	introspection := T(ctx, "adminconsole.client_tabs.introspection")
	auditLog := T(ctx, "adminconsole.admin_menu.audit_log_viewer")
	assert.Equal(t, "Ukaguzi wa tokeni", introspection)
	assert.Equal(t, "Kumbukumbu ya ukaguzi", auditLog)
	assert.NotEqual(t, introspection, auditLog)
	assert.True(t, strings.HasPrefix(T(ctx, "adminconsole.admin_clients.introspection.lead"),
		"Rasilimali ambazo mteja huyu anaweza kukagua tokeni zake."))

	// Distinct names for the three kinds of code across pages.
	oneTime := T(ctx, "auth.otp.code_label")
	emailVerification := T(ctx, "adminconsole.account.email_verification.field.code")
	recovery := T(ctx, "adminconsole.account.delete.field.recovery_code")
	assert.Equal(t, "Msimbo wa mara moja", oneTime)
	assert.Equal(t, "Msimbo wa uthibitishaji wa barua pepe", emailVerification)
	assert.Equal(t, "Msimbo wa kurejesha akaunti", recovery)
	assert.NotEqual(t, oneTime, emailVerification)
	assert.NotEqual(t, oneTime, recovery)
	assert.NotEqual(t, emailVerification, recovery)

	// Consistent one-time code wording across all 19 affected catalog messages, including singular,
	// plural and numbered uses.
	for _, tc := range []struct{ key, want string }{
		{"auth.otp.code_label", "Msimbo wa mara moja"},
		{"auth.otp_enrollment.intro", "msimbo wa mara moja"},
		{"adminconsole.account.sessions.remembered_browsers.lead", "msimbo wa mara moja"},
		{"adminconsole.account.sessions.remembered_browsers.forget_confirm", "msimbo wa mara moja"},
		{"adminconsole.account.sessions.remembered_browsers.forget_all_confirm", "msimbo wa mara moja"},
		{"adminconsole.account.delete.field.otp", "Msimbo wa mara moja"},
		{"adminconsole.admin_clients.settings.acr_level2_optional", "msimbo wa mara moja"},
		{"adminconsole.admin_clients.settings.acr_level2_mandatory", "msimbo wa mara moja"},
		{"adminconsole.admin_clients.settings.remember_browser_blocker.acr_level1", "msimbo wa mara moja"},
		{"adminconsole.admin_clients.settings.remember_browser_blocker.acr_mandatory", "msimbo wa mara moja"},
		{"adminconsole.admin_clients.oauth2_flows.ropc_warning", "msimbo wa mara moja"},
		{"adminconsole.admin_users.authentication.otp_authenticator_disabled", "misimbo 100 ya mara moja isiyo sahihi"},
		{"adminconsole.admin_users.sessions.remembered_browsers.lead", "msimbo wa mara moja"},
		{"adminconsole.admin_users.sessions.remembered_browsers.forget_confirm", "msimbo wa mara moja"},
		{"adminconsole.admin_users.sessions.remembered_browsers.forget_all_confirm", "msimbo wa mara moja"},
		{"adminconsole.remember_browser.security_warning", "msimbo wa mara moja"},
		{"adminconsole.admin_settings.remember_browser.lead", "misimbo ya mara moja"},
		{"adminconsole.admin_settings.remember_browser.stay_signed_in_note", "msimbo wa mara moja"},
		{"handler.account_deletion.one_second_factor", "msimbo wa mara moja"},
	} {
		got := T(ctx, tc.key)
		assert.Contains(t, got, tc.want, tc.key)
		assert.NotContains(t, got, "matumizi moja", tc.key)
	}

	// Revised page expiry clauses framed as elapsed time.
	assert.Contains(t, T(ctx, "forgot_password.modal_detail"),
		"Muda wa kutumia kiungo hicho huisha ndani ya dakika 5.")
	assert.Contains(t, T(ctx, "account.activation_result.expired_body"),
		"hufanya kazi mara moja, na muda wake huisha ndani ya dakika 5,")

	// Protocol terms kept in English with matching Swahili grammar.
	assert.Equal(t, "PKCE huzuia authorization code iliyonaswa isitumiwe na mtu mwingine yeyote.",
		T(ctx, "adminconsole.admin_clients.oauth2_flows.pkce_hint"))
	assert.Contains(t, T(ctx, "adminconsole.admin_clients.oauth2_flows.pkce_warning_confidential"),
		"authorization code iliyonaswa inaweza")
	assert.Contains(t, T(ctx, "adminconsole.admin_settings.general.pkce_warning"),
		"authorization code iliyonaswa inaweza")
	assert.Contains(t, T(ctx, "adminconsole.admin_clients.authentication.modal.confidential_to_public"),
		"Refresh tokens zake na authorization codes zitabatilishwa")
	assert.Contains(t, T(ctx, "adminconsole.admin_clients.authentication.secret_manage_only"),
		"client secret ya mteja huyu")
	assert.Contains(t, T(ctx, "adminconsole.admin_clients.tokens.include_oidc_in_access_tooltip"),
		"email au profile")
	assert.Contains(t, T(ctx, "adminconsole.admin_settings.tokens.include_oidc_in_access_token_tooltip"),
		"email au profile")
}

// Swahili counted phrases take one for 1 and other for 0 and counts above 1 (#1182 decision 3).
func TestSwahili_CountedPhrasesUseOneForOneAndOtherOtherwise(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "sw-TZ", "en")
	for _, tc := range []struct {
		count            int
		warnings, client string
	}{
		{0, "jozi 0 ziko chini ya kiwango cha chini cha utofautishaji", "Wateja 0 wanatumia chapa hii."},
		{1, "jozi 1 iko chini ya kiwango cha chini cha utofautishaji", "Mteja 1 anatumia chapa hii."},
		{2, "jozi 2 ziko chini ya kiwango cha chini cha utofautishaji", "Wateja 2 wanatumia chapa hii."},
		{11, "jozi 11 ziko chini ya kiwango cha chini cha utofautishaji", "Wateja 11 wanatumia chapa hii."},
	} {
		t.Run(strconv.Itoa(tc.count), func(t *testing.T) {
			assert.Equal(t, tc.warnings, TCount(ctx, "adminconsole.admin_branding.list.warnings", tc.count))
			assert.Equal(t, tc.client, TCount(ctx, "adminconsole.admin_branding.brand.clients", tc.count))
		})
	}
}

// The brand editor's refusals name the choices as its form draws them.
func TestSwahili_BrandRefusalsNameTheDisplayedChoices(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "sw-KE", "en")
	for _, tc := range []struct {
		code, refusal string
		labelKeys     []string
		labels        []string
	}{
		{
			ErrCodeBrandBackgroundFitInvalid, "Chagua funika, toshea au rudia kwa picha ya usuli.",
			[]string{"adminconsole.admin_branding.background_fit.cover", "adminconsole.admin_branding.background_fit.contain", "adminconsole.admin_branding.background_fit.tile"},
			[]string{"Funika", "Toshea", "Rudia"},
		},
		{
			ErrCodeBrandCornersInvalid, "Chagua pembe za mraba, mviringo au kidonge.",
			[]string{"adminconsole.admin_branding.corners.square", "adminconsole.admin_branding.corners.rounded", "adminconsole.admin_branding.corners.pill"},
			[]string{"Mraba", "Mviringo", "Kidonge"},
		},
	} {
		t.Run(tc.code, func(t *testing.T) {
			refusal := NewLocalizedError(tc.code, nil).Localize(ctx)
			assert.Equal(t, tc.refusal, refusal)
			for i, key := range tc.labelKeys {
				assert.Equal(t, tc.labels[i], T(ctx, key))
			}
		})
	}
}
