package i18n

import (
	"os"
	"path/filepath"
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
