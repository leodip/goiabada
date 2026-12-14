package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The four drafting batches partition every key of active.en.toml by prefix so slices 3–6 can
// draft and validate disjoint subsets outside embeddedCatalogs before slice 7 assembles
// active.sw.toml and removes these draft files (#1182 decision 10).
var (
	swDraftBatch3Prefixes = []string{
		"common.",
		"password_rules.",
		"auth.",
		"consent.",
		"logout_consent.",
		"logout_declined.",
		"logged_out.",
		"auth_error.",
		"auth_redirect_blocked.",
		"form_post.",
		"account.",
		"forgot_password.",
		"reset_password.",
		"error.",
		"not_found.",
		"legal_documents.",
		"legal_acceptance.",
		"adminconsole.account.",
		"adminconsole.account_deleted.",
		"adminconsole.image_crop.",
		"adminconsole.logout_confirm.",
		"adminconsole.logout_form_post.",
		"adminconsole.session_ended.",
		"validator.",
		"js.",
		"handler.login.",
		"handler.challenge.",
		"handler.email.",
		"handler.password.",
		"handler.otp.",
		"handler.image_upload.",
		"handler.email_verification.",
		"handler.account.",
		"handler.account_otp.",
		"handler.account_deletion.",
		"handler.account_logout.",
	}
	swDraftBatch4Prefixes = []string{
		"adminconsole.menu.",
		"adminconsole.layout.",
		"adminconsole.tabs.",
		"adminconsole.paginator.",
		"adminconsole.password_toggle.",
		"adminconsole.account_menu.",
		"adminconsole.admin_menu.",
		"adminconsole.email_tabs.",
		"adminconsole.email_templates.",
		"adminconsole.client_tabs.",
		"adminconsole.group_tabs.",
		"adminconsole.role_tabs.",
		"adminconsole.legal_document_tabs.",
		"adminconsole.resource_tabs.",
		"adminconsole.user_tabs.",
		"adminconsole.user_header.",
		"adminconsole.error.",
		"adminconsole.sign_in_error.",
		"adminconsole.step_up.",
		"adminconsole.refusal.",
		"adminconsole.admin_common.",
		"adminconsole.not_found.",
		"adminconsole.method_not_allowed.",
		"adminconsole.unauthorized.",
		"adminconsole.welcome.",
		"adminconsole.admin_clients.",
		"handler.client.",
		"handler.client_",
		"handler.email_template.",
	}
	swDraftBatch5Prefixes = []string{
		"adminconsole.admin_users.",
		"adminconsole.permission_routes.",
		"adminconsole.holders.",
		"adminconsole.admin_roles.",
		"adminconsole.admin_groups.",
		"adminconsole.admin_resources.",
		"handler.admin_user_groups.",
		"handler.admin_resource_permissions.",
		"handler.attribute.",
		"handler.administrators.",
		"handler.group.",
		"handler.resource.",
		"handler.permission.",
		"handler.role.",
		"handler.role_",
		"handler.group_",
		"handler.user.",
		"handler.user_groups.",
	}
	swDraftBatch6Prefixes = []string{
		"adminconsole.admin_legal_documents.",
		"adminconsole.admin_settings.",
		"adminconsole.admin_branding.",
		"adminconsole.remember_browser.",
		"handler.settings_",
		"handler.list_save.",
		"handler.brand_asset.",
		"handler.legal_document.",
		"handler.brand.",
		"handler.smtp.",
		"handler.new_user_defaults.",
	}
)

func swDraftHasPrefix(key string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

func loadSwDraftBatch(t *testing.T, filename string) map[string]string {
	t.Helper()
	path := filepath.Join("testdata", "sw_draft", filename)
	data, err := os.ReadFile(path)
	require.NoError(t, err, "reading draft %s", path)
	_, m, err := parseCatalog(filename, data)
	require.NoError(t, err, "parsing draft %s as flat TOML", path)
	require.NotEmpty(t, m, "draft %s parsed to zero keys", path)
	return m
}

func swDraftEnglishSubset(t *testing.T, prefixes []string) map[string]string {
	t.Helper()
	en := loadCatalogFlat(t, "active.en.toml")
	subset := make(map[string]string)
	for k, v := range en {
		if swDraftHasPrefix(k, prefixes) {
			subset[k] = v
		}
	}
	require.NotEmpty(t, subset, "English subset for prefixes %v is empty", prefixes)
	return subset
}

// TestSwDraft_BatchPartitionCoversEnglishExactly verifies that the four drafting batches form an
// exact, disjoint partition of active.en.toml with no missing or overlapping keys.
func TestSwDraft_BatchPartitionCoversEnglishExactly(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	batches := []struct {
		name     string
		prefixes []string
	}{
		{"batch3", swDraftBatch3Prefixes},
		{"batch4", swDraftBatch4Prefixes},
		{"batch5", swDraftBatch5Prefixes},
		{"batch6", swDraftBatch6Prefixes},
	}
	for key := range en {
		var matched []string
		for _, b := range batches {
			if swDraftHasPrefix(key, b.prefixes) {
				matched = append(matched, b.name)
			}
		}
		assert.Lenf(t, matched, 1, "English key %q matched batches %v; expected exactly one", key, matched)
	}
}

// checkSwDraftBatch validates one Swahili draft batch against its assigned English subset for flat
// strings, exact key coverage, placeholders, plural forms, authserver:* scopes, Tier 1 terms and
// Tier 2 Latin client refusal.
func checkSwDraftBatch(t *testing.T, filename string, prefixes []string, allowedIdentical map[string]bool) map[string]string {
	t.Helper()
	enAll := loadCatalogFlat(t, "active.en.toml")
	enSub := swDraftEnglishSubset(t, prefixes)
	sw := loadSwDraftBatch(t, filename)

	// No empty values (except common.sentence_separator, checked separately).
	for k, v := range sw {
		if k == "common.sentence_separator" {
			continue
		}
		assert.NotEmptyf(t, v, "%s: key %q has an empty value", filename, k)
	}

	// Exact key coverage and placeholders for non-counted keys.
	for k, enVal := range enSub {
		if _, _, ok := countedForm(k); ok {
			continue
		}
		got, ok := sw[k]
		if assert.Truef(t, ok, "%s is missing assigned key %q", filename, k) {
			assert.Equalf(t, catalogPlaceholders(enVal), catalogPlaceholders(got), "%s: %q changed placeholders", filename, k)
		}
	}
	for k := range sw {
		if _, _, ok := countedForm(k); ok {
			continue
		}
		_, ok := enSub[k]
		assert.Truef(t, ok, "%s has unassigned or orphan key %q", filename, k)
	}

	// Counted keys: Swahili whole counts reach "one" (1) and "other" (0, 2+).
	enFamilies := map[string]string{}
	for k, v := range enSub {
		if family, cat, ok := countedForm(k); ok && cat == "other" {
			enFamilies[family] = v
		}
	}
	swFamilies := map[string]bool{}
	for k := range sw {
		if family, _, ok := countedForm(k); ok {
			swFamilies[family] = true
		}
	}
	for family, enOther := range enFamilies {
		wantPH := catalogPlaceholders(enOther)
		for _, cat := range []string{"one", "other"} {
			key := family + "." + cat
			got, ok := sw[key]
			if assert.Truef(t, ok, "%s is missing Swahili plural form %q", filename, key) {
				assert.Equalf(t, wantPH, catalogPlaceholders(got), "%s: %q changed placeholders", filename, key)
			}
		}
		for _, forbidden := range []string{"zero", "two", "few", "many"} {
			_, ok := sw[family+"."+forbidden]
			assert.Falsef(t, ok, "%s has unexpected plural category %q.%s", filename, family, forbidden)
		}
	}
	for family := range swFamilies {
		_, ok := enFamilies[family]
		assert.Truef(t, ok, "%s has orphan counted family %q", filename, family)
	}

	// Auth server scopes, Tier 1 terms, Tier 2 client refusal, and accidental untranslated English.
	for k, val := range sw {
		enVal := englishFor(enAll, k)
		if enVal == "" {
			continue
		}
		enScopes := authServerScope.FindAllString(enVal, -1)
		if len(enScopes) > 0 {
			gotScopes := authServerScope.FindAllString(val, -1)
			for _, sc := range enScopes {
				assert.Truef(t, slices.Contains(gotScopes, sc), "%s: %q dropped authserver scope %q", filename, k, sc)
			}
		}
		missing := missingTier1Terms(k, enVal, val)
		assert.Emptyf(t, missing, "%s: %q is missing Tier 1 term(s) %v (English: %q; got: %q)", filename, k, missing, enVal, val)

		// Swahili uses mteja/wateja for admin clients (never Latin client outside Tier 1/literals).
		// Reuse tier2LatinError with Polish's policy (refuseClient: true, refuseToken: false).
		if badClient := tier2LatinError("pl", k, val); badClient != "" {
			assert.Emptyf(t, badClient, "%s: %q writes Latin %q instead of Swahili mteja/wateja/programu (%q)", filename, k, badClient, val)
		}

		if val == enVal && !allowedIdentical[k] {
			assert.NotEqualf(t, enVal, val, "%s: %q is still identical to English (%q)", filename, k, val)
		}
	}

	return sw
}

// TestSwDraft_Batch3PublicAndAccount checks slice 3's catalog draft against English, date/plural
// conventions, accessibility rules, shared vocabulary anchors and Tier 1/2 rules.
func TestSwDraft_Batch3PublicAndAccount(t *testing.T) {
	allowedIdentical := map[string]bool{
		"common.button.ok":                               true,
		"common.list_separator":                          true,
		"common.sentence_separator":                      true,
		"common.name_order":                              true,
		"common.long_date.format":                        true,
		"common.remembered_browser.label":                true,
		"common.remembered_browser.action_target":        true,
		"auth.otp_enrollment.step1_microsoft_label":      true,
		"auth.otp_enrollment.step1_separator1":           true,
		"auth.otp_enrollment.step1_google_label":         true,
		"auth.otp_enrollment.step1_freeotp_label":        true,
		"auth.otp_enrollment.step1_suffix":               true,
		"adminconsole.account.otp.step1_microsoft_label": true,
		"adminconsole.account.otp.step1_separator1":      true,
		"adminconsole.account.otp.step1_google_label":    true,
		"adminconsole.account.otp.step1_freeotp_label":   true,
		"adminconsole.account.otp.step1_suffix":          true,
	}

	sw := checkSwDraftBatch(t, "batch3_public_account.toml", swDraftBatch3Prefixes, allowedIdentical)

	t.Run("separators and name order", func(t *testing.T) {
		assert.Equal(t, "given_first", sw["common.name_order"])
		assert.Equal(t, ", ", sw["common.list_separator"])
		assert.Equal(t, " ", sw["common.sentence_separator"])
	})

	t.Run("dates and localized months match decision 3", func(t *testing.T) {
		instant := time.Date(2026, time.December, 14, 18, 5, 0, 0, time.UTC)
		assert.Equal(t, "14/12/2026, 18:05", instant.Format(sw["common.datetime.layout"]))
		assert.Equal(t, "{{.day}} {{.month}} {{.year}}", sw["common.long_date.format"])

		wantMonths := map[string]string{
			"common.long_date.month.1":  "Januari",
			"common.long_date.month.2":  "Februari",
			"common.long_date.month.3":  "Machi",
			"common.long_date.month.4":  "Aprili",
			"common.long_date.month.5":  "Mei",
			"common.long_date.month.6":  "Juni",
			"common.long_date.month.7":  "Julai",
			"common.long_date.month.8":  "Agosti",
			"common.long_date.month.9":  "Septemba",
			"common.long_date.month.10": "Oktoba",
			"common.long_date.month.11": "Novemba",
			"common.long_date.month.12": "Desemba",
		}
		for k, want := range wantMonths {
			assert.Equal(t, want, sw[k], k)
		}
	})

	t.Run("relative times use only non-breaking spaces", func(t *testing.T) {
		var count int
		for k, v := range sw {
			if !strings.HasPrefix(k, "common.since.") {
				continue
			}
			count++
			assert.Falsef(t, hasBreakingSpace(v), "key %q = %q has a breaking space; use U+00A0", k, v)
		}
		assert.Equal(t, 9, count)
		assert.Equal(t, "sasa\u00a0hivi", sw["common.since.just_now"])
		assert.Equal(t, "dakika\u00a0{{.count}}\u00a0iliyopita", sw["common.since.minute.one"])
		assert.Equal(t, "dakika\u00a0{{.count}}\u00a0zilizopita", sw["common.since.minute.other"])
	})

	t.Run("keep signed in durations put unit before number", func(t *testing.T) {
		assert.Equal(t, "siku {{.count}}", sw["auth.keep_signed_in.duration.day.one"])
		assert.Equal(t, "siku {{.count}}", sw["auth.keep_signed_in.duration.day.other"])
		assert.Equal(t, "saa {{.count}}", sw["auth.keep_signed_in.duration.hour.one"])
		assert.Equal(t, "saa {{.count}}", sw["auth.keep_signed_in.duration.hour.other"])
		assert.Equal(t, "dakika {{.count}}", sw["auth.keep_signed_in.duration.minute.one"])
		assert.Equal(t, "dakika {{.count}}", sw["auth.keep_signed_in.duration.minute.other"])
		assert.Equal(t, "sekunde {{.count}}", sw["auth.keep_signed_in.duration.second.one"])
		assert.Equal(t, "sekunde {{.count}}", sw["auth.keep_signed_in.duration.second.other"])
	})

	t.Run("password toggle accessible names contain visible word", func(t *testing.T) {
		show := strings.ToLower(sw["common.password_toggle.show"])
		hide := strings.ToLower(sw["common.password_toggle.hide"])
		require.NotEmpty(t, show)
		require.NotEmpty(t, hide)
		assert.Contains(t, strings.ToLower(sw["common.password_toggle.show_password"]), show)
		assert.Contains(t, strings.ToLower(sw["common.password_toggle.hide_password"]), hide)
		assert.Contains(t, strings.ToLower(sw["common.password_toggle.show_password_confirmation"]), show)
		assert.Contains(t, strings.ToLower(sw["common.password_toggle.hide_password_confirmation"]), hide)
	})

	t.Run("phone refusal names the blank country option", func(t *testing.T) {
		blank := sw["adminconsole.account.phone.country_blank"]
		require.NotEmpty(t, blank)
		assert.Contains(t, sw["validator.phone.number_required"], blank)
	})

	t.Run("shared vocabulary anchors and three distinct codes", func(t *testing.T) {
		assert.Equal(t, "Ingia", sw["auth.pwd.button"])
		assert.Equal(t, "Ondoka", sw["logout_consent.button.sign_out"])
		assert.Equal(t, "Umesahau nenosiri?", sw["auth.pwd.forgot_password"])
		assert.Equal(t, "Uthibitishaji wa hatua mbili", sw["auth.otp.page_title"])

		oneTime := sw["auth.otp.code_label"]
		recovery := sw["auth.otp_recovery.code_label"]
		emailVerify := sw["adminconsole.account.email_verification.field.code"]
		assert.Equal(t, "Msimbo wa matumizi moja", oneTime)
		assert.Equal(t, "Msimbo wa kurejesha akaunti", recovery)
		assert.Equal(t, "Msimbo wa uthibitishaji wa barua pepe", emailVerify)
		assert.NotEqual(t, oneTime, recovery)
		assert.NotEqual(t, oneTime, emailVerify)
		assert.NotEqual(t, recovery, emailVerify)
	})

	t.Run("no colon-terminated entry puts a space before its colon", func(t *testing.T) {
		for k, v := range sw {
			if strings.HasSuffix(v, ":") {
				stem := strings.TrimSuffix(v, ":")
				assert.Falsef(t, strings.HasSuffix(stem, " ") || strings.HasSuffix(stem, "\u00a0"),
					"%q = %q should not put a space before its colon", k, v)
			}
		}
	})
}

var swEnglishStandaloneToken = regexp.MustCompile(`(?i)\btokens?\b`)

// swStandaloneEnglishTokenError reports a standalone English "token"/"tokens" outside placeholders,
// URL paths, authserver:* scopes, code literals and Tier 1 phrases (since Swahili uses "tokeni",
// which the broad tier2LatinToken regex would also match).
func swStandaloneEnglishTokenError(key, value string) string {
	if key == "adminconsole.admin_clients.tokens.dpop_required_implicit" {
		return ""
	}
	cleaned := catalogPlaceholder.ReplaceAllString(value, " ")
	cleaned = urlPaths.ReplaceAllString(cleaned, " ")
	cleaned = authServerScope.ReplaceAllString(cleaned, " ")
	cleaned = tier2CodeLiterals.ReplaceAllString(cleaned, " ")
	cleaned = tier2Tier1Phrases.ReplaceAllString(cleaned, " ")
	if m := swEnglishStandaloneToken.FindStringSubmatch(cleaned); m != nil {
		return m[0]
	}
	return ""
}

// TestSwDraft_Batch4ConsoleClientsEmail checks slice 4's catalog draft against English, Tier 1/2/3
// terminology, password-toggle Label-in-Name rules, Batch 3 menu alignment and colon typography.
func TestSwDraft_Batch4ConsoleClientsEmail(t *testing.T) {
	allowedIdentical := map[string]bool{
		"adminconsole.admin_menu.settings_turnstile":                    true,
		"adminconsole.welcome.api_card_title":                           true,
		"adminconsole.client_tabs.redirect_uris":                        true,
		"adminconsole.client_tabs.backchannel_logout":                   true,
		"adminconsole.admin_clients.new.toggle.auth_code":               true,
		"adminconsole.admin_clients.new.toggle.client_creds":            true,
		"adminconsole.admin_clients.delete.flows_both":                  true,
		"adminconsole.admin_clients.delete.flows_authcode":              true,
		"adminconsole.admin_clients.delete.flows_clientcreds":           true,
		"adminconsole.admin_clients.authentication.field.client_secret": true,
		"adminconsole.admin_clients.redirect_uris.field.uri":            true,
		"adminconsole.admin_clients.redirect_uris.col_authorized":       true,
		"adminconsole.admin_clients.backchannel_logout.field.uri":       true,
		"adminconsole.admin_clients.oauth2_flows.auth_code_label":       true,
		"adminconsole.admin_clients.oauth2_flows.pkce_question":         true,
		"adminconsole.admin_clients.oauth2_flows.client_creds_label":    true,
		"adminconsole.admin_clients.oauth2_flows.implicit_label":        true,
		"adminconsole.admin_clients.oauth2_flows.ropc_label":            true,
	}

	sw := checkSwDraftBatch(t, "batch4_console_clients_email.toml", swDraftBatch4Prefixes, allowedIdentical)

	t.Run("standalone token uses Swahili tokeni", func(t *testing.T) {
		for k, v := range sw {
			if bad := swStandaloneEnglishTokenError(k, v); bad != "" {
				assert.Emptyf(t, bad, "batch4_console_clients_email.toml: %q writes standalone English %q instead of Swahili tokeni (%q)", k, bad, v)
			}
		}
	})

	t.Run("password toggle accessible names contain visible word", func(t *testing.T) {
		b3 := loadSwDraftBatch(t, "batch3_public_account.toml")
		assert.Equal(t, b3["common.password_toggle.show"], sw["adminconsole.password_toggle.show"])
		assert.Equal(t, b3["common.password_toggle.hide"], sw["adminconsole.password_toggle.hide"])
		assert.Equal(t, b3["common.password_toggle.shown"], sw["adminconsole.password_toggle.shown"])
		assert.Equal(t, b3["common.password_toggle.hidden"], sw["adminconsole.password_toggle.hidden"])

		checked := 0
		for key, value := range sw {
			m := passwordToggleName.FindStringSubmatch(key)
			if m == nil {
				continue
			}
			wordKey, ok := passwordToggleVisibleWord[key]
			if !ok {
				wordKey = m[1] + ".password_toggle." + m[2]
			}
			word, ok := sw[wordKey]
			if !assert.Truef(t, ok, "%q has no visible word %q", key, wordKey) {
				continue
			}
			checked++
			assert.Containsf(t, strings.ToLower(value), strings.ToLower(word),
				"the name %q (%s) does not contain its visible word %q (%s)", value, key, word, wordKey)
		}
		assert.Equal(t, 12, checked, "expected 6 console show/hide pairs (12 accessible names)")
	})

	t.Run("shared vocabulary anchors and distinct introspection vs audit log", func(t *testing.T) {
		assert.Equal(t, "Wateja", sw["adminconsole.admin_menu.clients"])
		assert.Equal(t, "Tokeni", sw["adminconsole.admin_menu.settings_tokens"])
		assert.Equal(t, "Tokeni", sw["adminconsole.client_tabs.tokens"])
		assert.Equal(t, "Ukaguzi wa tokeni", sw["adminconsole.client_tabs.introspection"])
		assert.Equal(t, "Asili za wavuti", sw["adminconsole.client_tabs.web_origins"])
		assert.Equal(t, "Kumbukumbu ya ukaguzi", sw["adminconsole.admin_menu.audit_log_viewer"])
		assert.Equal(t, "Uandikaji wa kumbukumbu ya ukaguzi", sw["adminconsole.admin_menu.audit_log_settings"])
		assert.NotEqual(t, sw["adminconsole.client_tabs.introspection"], sw["adminconsole.admin_menu.audit_log_viewer"])
		assert.Equal(t, "Dashibodi ya usimamizi", sw["adminconsole.welcome.subtitle"])
		assert.Equal(t, "Violezo vya barua pepe", sw["adminconsole.email_tabs.templates"])
		assert.Equal(t, "Mada", sw["adminconsole.email_templates.editor.field_subject"])
		assert.Equal(t, "Mada", sw["adminconsole.email_templates.editor.preview_subject"])
		assert.Equal(t, "Ondoka", sw["adminconsole.menu.logout"])
		assert.Equal(t, "Ondoka", sw["adminconsole.welcome.logout_label"])
		assert.Equal(t, "OpenID Connect Discovery", sw["adminconsole.welcome.discovery_card_title"])
	})

	t.Run("account menu aligns with Batch 3 account pages", func(t *testing.T) {
		b3 := loadSwDraftBatch(t, "batch3_public_account.toml")
		pairs := map[string]string{
			"adminconsole.account_menu.profile":            "adminconsole.account.profile.page_title",
			"adminconsole.account_menu.picture":            "adminconsole.account.picture.page_title",
			"adminconsole.account_menu.email":              "adminconsole.account.email.page_title",
			"adminconsole.account_menu.email_verification": "adminconsole.account.email_verification.page_title",
			"adminconsole.account_menu.phone":              "adminconsole.account.phone.page_title",
			"adminconsole.account_menu.address":            "adminconsole.account.address.page_title",
			"adminconsole.account_menu.change_password":    "adminconsole.account.change_password.page_title",
			"adminconsole.account_menu.otp":                "adminconsole.account.otp.page_title",
			"adminconsole.account_menu.applications":       "adminconsole.account.applications.page_title",
			"adminconsole.account_menu.sessions":           "adminconsole.account.sessions.page_title",
			"adminconsole.account_menu.legal_documents":    "adminconsole.account.legal_documents.page_title",
		}
		for menuKey, pageKey := range pairs {
			assert.Equal(t, b3[pageKey], sw[menuKey], "menu %s should match page %s", menuKey, pageKey)
		}
	})

	t.Run("colon typography matches English endings with no preceding space", func(t *testing.T) {
		enSub := swDraftEnglishSubset(t, swDraftBatch4Prefixes)
		for k, enVal := range enSub {
			got := sw[k]
			if strings.HasSuffix(enVal, ":") {
				assert.Truef(t, strings.HasSuffix(got, ":"), "%q = %q should end with ':' like English %q", k, got, enVal)
			}
			if strings.HasSuffix(got, ":") {
				stem := strings.TrimSuffix(got, ":")
				assert.Falsef(t, strings.HasSuffix(stem, " ") || strings.HasSuffix(stem, "\u00a0"),
					"%q = %q should not put a space before its colon", k, got)
			}
		}
	})

	t.Run("batches 3 and 4 are disjoint", func(t *testing.T) {
		b3 := loadSwDraftBatch(t, "batch3_public_account.toml")
		for k := range sw {
			_, dup := b3[k]
			assert.Falsef(t, dup, "key %q appears in both batch 3 and batch 4", k)
		}
	})
}

// TestSwDraft_Batch5UsersGroupsRolesResources checks slice 5's catalog draft against English,
// Tier 1/2/3 terminology, Decision 6 attribute edit headings, Batch 3/4 cross-reference alignment,
// counted forms, colon typography and batch disjointness.
func TestSwDraft_Batch5UsersGroupsRolesResources(t *testing.T) {
	allowedIdentical := map[string]bool{
		"adminconsole.admin_users.list.col_subject":                          true,
		"adminconsole.admin_users.delete.field.subject":                      true,
		"adminconsole.admin_users.details.field.subject":                     true,
		"adminconsole.admin_users.connected_clients.col_scopes":              true,
		"adminconsole.admin_users.attributes.access_token":                   true,
		"adminconsole.admin_users.attributes.id_token":                       true,
		"adminconsole.admin_groups.list.access_token":                        true,
		"adminconsole.admin_groups.list.id_token":                            true,
		"adminconsole.admin_groups.attributes.access_token":                  true,
		"adminconsole.admin_groups.attributes.id_token":                      true,
		"adminconsole.admin_groups.members.col_subject":                      true,
		"adminconsole.admin_groups.members_add.col_subject":                  true,
		"adminconsole.admin_roles.users.col_subject":                         true,
		"adminconsole.admin_roles.users_add.col_subject":                     true,
		"adminconsole.admin_resources.users_with_permission.col_subject":     true,
		"adminconsole.admin_resources.users_with_permission_add.col_subject": true,
	}

	sw := checkSwDraftBatch(t, "batch5_users_groups_roles_resources.toml", swDraftBatch5Prefixes, allowedIdentical)

	t.Run("standalone token uses Swahili tokeni", func(t *testing.T) {
		for k, v := range sw {
			if bad := swStandaloneEnglishTokenError(k, v); bad != "" {
				assert.Emptyf(t, bad, "batch5_users_groups_roles_resources.toml: %q writes standalone English %q instead of Swahili tokeni (%q)", k, bad, v)
			}
		}
	})

	t.Run("shared vocabulary anchors and Decision 6 attribute edit titles", func(t *testing.T) {
		assert.Equal(t, "Watumiaji", sw["adminconsole.admin_users.list.page_title"])
		assert.Equal(t, "Vikundi", sw["adminconsole.admin_groups.list.page_title"])
		assert.Equal(t, "Majukumu", sw["adminconsole.admin_roles.list.page_title"])
		assert.Equal(t, "Rasilimali", sw["adminconsole.admin_resources.list.page_title"])
		assert.Equal(t, "Subject", sw["adminconsole.admin_users.details.field.subject"])
		assert.Equal(t, "Scopes", sw["adminconsole.admin_users.connected_clients.col_scopes"])
		assert.Equal(t, "Access token", sw["adminconsole.admin_users.attributes.access_token"])
		assert.Equal(t, "ID token", sw["adminconsole.admin_users.attributes.id_token"])

		// Decision 6: keep the existing phrase followed by the attribute key in both edit titles.
		assert.Equal(t, "Hariri sifa", sw["adminconsole.admin_users.attributes_form.edit_title"])
		assert.Equal(t, "Hariri sifa", sw["adminconsole.admin_groups.attributes_form.edit_title"])

		// Holders and permission routes.
		assert.Equal(t, "Moja kwa moja", sw["adminconsole.permission_routes.direct"])
		assert.Equal(t, "Jukumu", sw["adminconsole.permission_routes.role"])
		assert.Equal(t, "Kikundi", sw["adminconsole.permission_routes.group"])
		assert.Equal(t, "Mmiliki", sw["adminconsole.holders.col_holder"])
		assert.Equal(t, "Mteja", sw["adminconsole.holders.col_client"])
		assert.Equal(t, "Mteja wa umma", sw["adminconsole.holders.status.public"])

		// Counted forms keep Swahili noun-before-count order.
		assert.Equal(t, "mtumiaji {{.count}}", sw["adminconsole.admin_roles.permissions_confirm.count_user.one"])
		assert.Equal(t, "watumiaji {{.count}}", sw["adminconsole.admin_roles.permissions_confirm.count_user.other"])
		assert.Equal(t, "kikundi {{.count}}", sw["adminconsole.admin_roles.permissions_confirm.count_group.one"])
		assert.Equal(t, "vikundi {{.count}}", sw["adminconsole.admin_roles.permissions_confirm.count_group.other"])
		assert.Equal(t, "mteja {{.count}}", sw["adminconsole.admin_roles.permissions_confirm.count_client.one"])
		assert.Equal(t, "wateja {{.count}}", sw["adminconsole.admin_roles.permissions_confirm.count_client.other"])
	})

	t.Run("cross-batch alignment with Batch 3 and Batch 4", func(t *testing.T) {
		b3 := loadSwDraftBatch(t, "batch3_public_account.toml")
		b4 := loadSwDraftBatch(t, "batch4_console_clients_email.toml")

		// Phone refusal names the blank country option on both account and admin user Phone pages.
		blank := sw["adminconsole.admin_users.phone.country_blank"]
		require.NotEmpty(t, blank)
		assert.Equal(t, b3["adminconsole.account.phone.country_blank"], blank)
		assert.Contains(t, b3["validator.phone.number_required"], blank)

		// Forgot-password hint quotes the exact sign-in link label from Batch 3.
		assert.Contains(t, sw["adminconsole.admin_users.details.setup_email_forgot_password"], b3["auth.pwd.forgot_password"])

		// Profile Automatic label matches Account profile.
		assert.Equal(t, b3["adminconsole.account.profile.page_language_automatic"], sw["adminconsole.admin_users.profile.page_language_automatic"])

		// Admin menu labels match list page titles.
		assert.Equal(t, b4["adminconsole.admin_menu.users"], sw["adminconsole.admin_users.list.page_title"])
		assert.Equal(t, b4["adminconsole.admin_menu.groups"], sw["adminconsole.admin_groups.list.page_title"])
		assert.Equal(t, b4["adminconsole.admin_menu.roles"], sw["adminconsole.admin_roles.list.page_title"])

		// Role presets match Batch 4's preset_invalid refusal wording.
		assert.Contains(t, b4["adminconsole.refusal.role_new.preset_invalid"], sw["adminconsole.admin_roles.new.preset.user_support"])
		assert.Contains(t, b4["adminconsole.refusal.role_new.preset_invalid"], sw["adminconsole.admin_roles.new.preset.access_manager"])
	})

	t.Run("colon typography matches English endings with no preceding space", func(t *testing.T) {
		enSub := swDraftEnglishSubset(t, swDraftBatch5Prefixes)
		for k, enVal := range enSub {
			got := sw[k]
			if strings.HasSuffix(enVal, ":") {
				assert.Truef(t, strings.HasSuffix(got, ":"), "%q = %q should end with ':' like English %q", k, got, enVal)
			}
			if strings.HasSuffix(got, ":") {
				stem := strings.TrimSuffix(got, ":")
				assert.Falsef(t, strings.HasSuffix(stem, " ") || strings.HasSuffix(stem, "\u00a0"),
					"%q = %q should not put a space before its colon", k, got)
			}
		}
	})

	t.Run("batch 5 is disjoint from batches 3 and 4", func(t *testing.T) {
		b3 := loadSwDraftBatch(t, "batch3_public_account.toml")
		b4 := loadSwDraftBatch(t, "batch4_console_clients_email.toml")
		for k := range sw {
			_, dup3 := b3[k]
			assert.Falsef(t, dup3, "key %q appears in both batch 3 and batch 5", k)
			_, dup4 := b4[k]
			assert.Falsef(t, dup4, "key %q appears in both batch 4 and batch 5", k)
		}
	})
}

// TestSwDraft_Batch6SettingsBrandingRemaining checks slice 6's catalog draft against English,
// Tier 1/2/3 terminology, audit-log colon rules, counted forms, cross-batch UI label quotes,
// colon typography and batch disjointness outside the built-in catalog.
func TestSwDraft_Batch6SettingsBrandingRemaining(t *testing.T) {
	allowedIdentical := map[string]bool{
		"adminconsole.admin_legal_documents.version.markdown_title":       true,
		"adminconsole.admin_settings.general.field.issuer":                true,
		"adminconsole.admin_settings.general.password_policy_nist":        true,
		"adminconsole.admin_settings.general.field.implicit_flow_enabled": true,
		"adminconsole.admin_settings.general.field.ropc_flow_enabled":     true,
		"adminconsole.admin_branding.palette.field_name":                  true,
		"adminconsole.admin_branding.font.serif":                          true,
		"adminconsole.admin_branding.brand.footer_links.url":              true,
		"adminconsole.admin_branding.brand.support.phone_example":         true,
		"adminconsole.admin_settings.email.encryption_ssltls":             true,
		"adminconsole.admin_settings.email.encryption_starttls":           true,
		"adminconsole.admin_settings.tokens.section_claims":               true,
		"adminconsole.admin_settings.turnstile.subtitle":                  true,
		"adminconsole.admin_settings.keys.format_pem":                     true,
		"adminconsole.admin_settings.keys.format_asn1der":                 true,
		"adminconsole.admin_settings.keys.format_jwk":                     true,
	}

	sw := checkSwDraftBatch(t, "batch6_settings_branding_remaining.toml", swDraftBatch6Prefixes, allowedIdentical)

	t.Run("standalone token uses Swahili tokeni", func(t *testing.T) {
		for k, v := range sw {
			if bad := swStandaloneEnglishTokenError(k, v); bad != "" {
				assert.Emptyf(t, bad, "batch6_settings_branding_remaining.toml: %q writes standalone English %q instead of Swahili tokeni (%q)", k, bad, v)
			}
		}
	})

	t.Run("shared vocabulary anchors and counted forms", func(t *testing.T) {
		assert.Equal(t, "Mipangilio", sw["adminconsole.admin_settings.common.page_title_root"])
		assert.Equal(t, "Mipangilio ya jumla", sw["adminconsole.admin_settings.general.page_title"])
		assert.Equal(t, "Utambulisho wa chapa", sw["adminconsole.admin_branding.list.page_title"])
		assert.Equal(t, "Nyaraka za kisheria", sw["adminconsole.admin_legal_documents.list.page_title"])
		assert.Equal(t, "Funguo za kutia saini", sw["adminconsole.admin_settings.keys.page_title"])
		assert.Equal(t, "Zungusha funguo", sw["adminconsole.admin_settings.keys.rotate_button"])
		assert.Equal(t, "Kumbukumbu ya ukaguzi", sw["adminconsole.admin_settings.audit_log_viewer.page_title"])
		assert.Equal(t, "Uandikaji wa kumbukumbu ya ukaguzi", sw["adminconsole.admin_settings.audit_logs.subtitle"])
		assert.Equal(t, "Vivinjari vilivyokumbukwa", sw["adminconsole.admin_settings.remember_browser.page_title"])
		assert.Equal(t, "Sera ya nenosiri", sw["adminconsole.admin_settings.general.field.password_policy"])
		assert.Equal(t, "Chaguo-msingi", sw["adminconsole.admin_branding.list.default_tag"])
		assert.Equal(t, "Otomatiki", sw["adminconsole.admin_branding.appearance.auto"])

		// Audit log viewer row labels follow TestCatalog_AuditLogViewerRowLabelsEndInTheLanguagesColon.
		colReq := sw["adminconsole.admin_settings.audit_log_viewer.col_request_id"]
		assert.Equal(t, "Kitambulisho cha ombi", colReq)
		assert.Equal(t, colReq+":", sw["adminconsole.admin_settings.audit_log_viewer.row_request_id"])
		assert.Equal(t, "Mtumiaji:", sw["adminconsole.admin_settings.audit_log_viewer.row_user"])
		assert.True(t, strings.HasSuffix(sw["adminconsole.admin_settings.audit_log_viewer.row_acted_by"], ":"))
		assert.False(t, strings.HasSuffix(strings.TrimSuffix(sw["adminconsole.admin_settings.audit_log_viewer.row_acted_by"], ":"), " "))

		// Counted forms keep Swahili noun-before-count order.
		assert.Equal(t, "siku {{.count}}", sw["adminconsole.admin_settings.remember_browser.days_value.one"])
		assert.Equal(t, "siku {{.count}}", sw["adminconsole.admin_settings.remember_browser.days_value.other"])
		assert.Contains(t, sw["adminconsole.admin_branding.brand.clients.one"], "Mteja {{.count}}")
		assert.Contains(t, sw["adminconsole.admin_branding.brand.clients.other"], "Wateja {{.count}}")
		assert.Contains(t, sw["adminconsole.admin_branding.list.warnings.one"], "jozi {{.count}}")
		assert.Contains(t, sw["adminconsole.admin_branding.list.warnings.other"], "jozi {{.count}}")
	})

	t.Run("cross-batch alignment with Batches 3, 4 and 5", func(t *testing.T) {
		b3 := loadSwDraftBatch(t, "batch3_public_account.toml")
		b4 := loadSwDraftBatch(t, "batch4_console_clients_email.toml")
		b5 := loadSwDraftBatch(t, "batch5_users_groups_roles_resources.toml")

		// Exact UI label quotes across batches.
		assert.Contains(t, sw["adminconsole.admin_settings.general.self_registration_enabled_tooltip"], `"`+b3["auth.pwd.register_link"]+`"`)
		assert.Contains(t, sw["adminconsole.admin_branding.brand.support.hint"], `"`+b3["common.footer.need_help"]+`"`)
		assert.Contains(t, sw["adminconsole.admin_branding.brand.support.url_hint"], `"`+b3["common.footer.support_page"]+`"`)
		assert.Contains(t, sw["adminconsole.admin_settings.remember_browser.stay_signed_in_note"], b3["auth.keep_signed_in.page_title"])

		// Request ID row label matches auth server and console error pages.
		assert.Equal(t, b3["error.request_id_label"], sw["adminconsole.admin_settings.audit_log_viewer.row_request_id"])
		assert.Equal(t, b4["adminconsole.error.request_id_label"], sw["adminconsole.admin_settings.audit_log_viewer.row_request_id"])

		// Admin menu items match Batch 6 page titles/subtitles.
		menuPairs := map[string]string{
			"adminconsole.admin_menu.settings_general":          "adminconsole.admin_settings.general.subtitle",
			"adminconsole.admin_menu.settings_branding":         "adminconsole.admin_branding.list.page_title",
			"adminconsole.admin_menu.settings_tokens":           "adminconsole.admin_settings.tokens.subtitle",
			"adminconsole.admin_menu.settings_sessions":         "adminconsole.admin_settings.sessions.subtitle",
			"adminconsole.admin_menu.settings_remember_browser": "adminconsole.admin_settings.remember_browser.page_title",
			"adminconsole.admin_menu.settings_email":            "adminconsole.admin_settings.email.subtitle",
			"adminconsole.admin_menu.settings_turnstile":        "adminconsole.admin_settings.turnstile.subtitle",
			"adminconsole.admin_menu.settings_keys":             "adminconsole.admin_settings.keys.page_title",
			"adminconsole.admin_menu.audit_log_settings":        "adminconsole.admin_settings.audit_logs.subtitle",
			"adminconsole.admin_menu.audit_log_viewer":          "adminconsole.admin_settings.audit_log_viewer.page_title",
			"adminconsole.admin_menu.legal_documents":           "adminconsole.admin_legal_documents.list.page_title",
		}
		for menuKey, pageKey := range menuPairs {
			assert.Equal(t, b4[menuKey], sw[pageKey], "menu %s should match %s", menuKey, pageKey)
		}

		// Tab labels and linked pages align with Batch 4.
		assert.Equal(t, b4["adminconsole.legal_document_tabs.apps"], sw["adminconsole.admin_legal_documents.common.col_applies_to"])
		assert.Equal(t, b4["adminconsole.legal_document_tabs.apps"], sw["adminconsole.admin_legal_documents.apps.applies_to_legend"])
		assert.Equal(t, b4["adminconsole.email_tabs.send_test"], sw["adminconsole.admin_settings.email_sendtest.send_button"])
		assert.Contains(t, sw["adminconsole.admin_branding.list.emails_link"], b4["adminconsole.email_tabs.templates"])

		// Token lifetime fields match Batch 4 client token overrides.
		assert.Equal(t, b4["adminconsole.admin_clients.tokens.field.token_expiration"], sw["adminconsole.admin_settings.tokens.field.token_expiration"])
		assert.Equal(t, b4["adminconsole.admin_clients.tokens.field.idle_timeout"], sw["adminconsole.admin_settings.tokens.field.refresh_idle_timeout"])
		assert.Equal(t, b4["adminconsole.admin_clients.tokens.field.max_lifetime"], sw["adminconsole.admin_settings.tokens.field.refresh_max_lifetime"])

		// Save confirmation modal title matches Batch 4 and Batch 5.
		assert.Equal(t, b4["adminconsole.admin_clients.modal.save_title"], sw["adminconsole.admin_settings.modal.save_title"])
		assert.Equal(t, b5["adminconsole.admin_users.modal.save_title"], sw["adminconsole.admin_settings.modal.save_title"])
	})

	t.Run("colon typography matches English endings with no preceding space", func(t *testing.T) {
		enSub := swDraftEnglishSubset(t, swDraftBatch6Prefixes)
		for k, enVal := range enSub {
			got := sw[k]
			if strings.HasSuffix(enVal, ":") {
				assert.Truef(t, strings.HasSuffix(got, ":"), "%q = %q should end with ':' like English %q", k, got, enVal)
			}
			if strings.HasSuffix(got, ":") {
				stem := strings.TrimSuffix(got, ":")
				assert.Falsef(t, strings.HasSuffix(stem, " ") || strings.HasSuffix(stem, "\u00a0"),
					"%q = %q should not put a space before its colon", k, got)
			}
		}
	})
}

var swMtejaWord = regexp.MustCompile(`(?i)\b(?:mteja|wateja)\b`)

// TestSwDraft_UnionCoversEnglishAndReconcilesTerms assembles all four draft batches in memory
// outside embeddedCatalogs and verifies exact 1:1 coverage of active.en.toml with zero duplicates,
// full catalog hygiene parity, Surface A/B terminology separation and reconciled wording across
// batches before slice 7 enables Kiswahili (#1182 decision 10).
func TestSwDraft_UnionCoversEnglishAndReconcilesTerms(t *testing.T) {
	// Decision 10: no partial built-in language through slice 6.
	assert.NotContains(t, catalogNames(t), "active.sw.toml", "active.sw.toml must not enter embeddedCatalogs before slice 7")

	batchFiles := []string{
		"batch3_public_account.toml",
		"batch4_console_clients_email.toml",
		"batch5_users_groups_roles_resources.toml",
		"batch6_settings_branding_remaining.toml",
	}
	union := make(map[string]string)
	owner := make(map[string]string)
	for _, f := range batchFiles {
		b := loadSwDraftBatch(t, f)
		for k, v := range b {
			if prev, dup := owner[k]; dup {
				assert.Failf(t, "duplicate key across batches", "key %q appears in both %s and %s", k, prev, f)
			}
			owner[k] = f
			union[k] = v
		}
	}

	en := loadCatalogFlat(t, "active.en.toml")
	assert.Len(t, union, len(en), "union of the four draft batches must match active.en.toml key count")

	// Exact non-counted key parity, placeholder parity, and counted family parity (Swahili: one, other).
	enFamilies := map[string]string{}
	for k, enVal := range en {
		if family, cat, ok := countedForm(k); ok {
			if cat == "other" {
				enFamilies[family] = enVal
			}
			continue
		}
		got, ok := union[k]
		if assert.Truef(t, ok, "union is missing key %q", k) {
			assert.Equalf(t, catalogPlaceholders(enVal), catalogPlaceholders(got), "union: %q changed placeholders", k)
		}
	}
	for k := range union {
		if _, _, ok := countedForm(k); ok {
			continue
		}
		_, ok := en[k]
		assert.Truef(t, ok, "union has extra key %q not in active.en.toml", k)
	}
	for family, enOther := range enFamilies {
		wantPH := catalogPlaceholders(enOther)
		for _, cat := range []string{"one", "other"} {
			key := family + "." + cat
			got, ok := union[key]
			if assert.Truef(t, ok, "union is missing counted form %q", key) {
				assert.Equalf(t, wantPH, catalogPlaceholders(got), "union: %q changed placeholders", key)
				if writesCount(wantPH) {
					assert.Falsef(t, scriptFormLacksCount(key, got), "union: %q must spell exact {{count}}", key)
				}
			}
		}
	}

	// Catalog-wide hygiene rules across the complete assembled union.
	surfaceAPrefixes := []string{
		"common.", "password_rules.", "auth.", "consent.", "logout_consent.", "logout_declined.",
		"logged_out.", "auth_redirect_blocked.", "form_post.", "account.", "forgot_password.",
		"reset_password.", "error.", "not_found.", "legal_documents.", "legal_acceptance.",
		"adminconsole.account.", "adminconsole.account_deleted.", "adminconsole.image_crop.",
		"adminconsole.logout_confirm.", "adminconsole.logout_form_post.", "adminconsole.session_ended.",
		"adminconsole.menu.", "adminconsole.paginator.", "adminconsole.tabs.", "js.",
	}
	for k, val := range union {
		if k != "common.sentence_separator" {
			assert.NotEmptyf(t, val, "union: %q is empty", k)
		}
		enVal := englishFor(en, k)
		if enVal == "" {
			continue
		}
		for _, sc := range authServerScope.FindAllString(enVal, -1) {
			assert.Containsf(t, val, sc, "union: %q dropped authserver scope %q", k, sc)
		}
		missing := missingTier1Terms(k, enVal, val)
		assert.Emptyf(t, missing, "union: %q is missing Tier 1 term(s) %v", k, missing)
		if badClient := tier2LatinError("pl", k, val); badClient != "" {
			assert.Emptyf(t, badClient, "union: %q writes Latin %q (%q)", k, badClient, val)
		}
		if badToken := swStandaloneEnglishTokenError(k, val); badToken != "" {
			assert.Emptyf(t, badToken, "union: %q writes standalone English %q instead of tokeni (%q)", k, badToken, val)
		}
		if swDraftHasPrefix(k, surfaceAPrefixes) {
			assert.Falsef(t, swMtejaWord.MatchString(val), "Surface A key %q leaked admin term mteja/wateja (%q); use programu", k, val)
		}
	}

	// Cross-batch reconciled terms.
	t.Run("reconciled shared forms across all four batches", func(t *testing.T) {
		// Account and Admin user address labels agree on the same English source.
		assert.Equal(t, union["adminconsole.account.address.field.locality"], union["adminconsole.admin_users.address.field.locality"])
		assert.Equal(t, union["adminconsole.account.address.field.region"], union["adminconsole.admin_users.address.field.region"])

		// Empty role-holder sentences use the same reconciled phrasing.
		assert.Equal(t, union["adminconsole.admin_clients.roles.none_yet"], union["adminconsole.admin_groups.roles.none_yet"])

		// Timestamp column headers match across public pages, users, legal docs and keys.
		assert.Equal(t, union["legal_documents.page.published"], union["adminconsole.admin_legal_documents.list.col_published"])
		assert.Equal(t, union["legal_documents.page.published"], union["adminconsole.admin_legal_documents.versions.col_published"])
		assert.Equal(t, union["adminconsole.admin_users.details.field.created_at"], union["adminconsole.admin_settings.keys.col_created_at"])

		// Introspection and audit log remain distinct across tabs, menus and settings pages.
		assert.Equal(t, "Ukaguzi wa tokeni", union["adminconsole.client_tabs.introspection"])
		assert.Equal(t, "Kumbukumbu ya ukaguzi", union["adminconsole.admin_menu.audit_log_viewer"])
		assert.Equal(t, "Kumbukumbu ya ukaguzi", union["adminconsole.admin_settings.audit_log_viewer.page_title"])
		assert.NotEqual(t, union["adminconsole.client_tabs.introspection"], union["adminconsole.admin_settings.audit_log_viewer.page_title"])

		// Save confirmation modal title is identical across every admin section.
		for _, k := range []string{
			"adminconsole.admin_clients.modal.save_title",
			"adminconsole.admin_users.modal.save_title",
			"adminconsole.admin_groups.modal.save_title",
			"adminconsole.admin_roles.modal.save_title",
			"adminconsole.admin_resources.modal.save_title",
			"adminconsole.admin_settings.modal.save_title",
		} {
			assert.Equal(t, "Uhifadhi mabadiliko haya?", union[k], k)
		}
	})
}
