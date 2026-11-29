package i18n

import (
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/unicode/norm"
)

// loadCatalogFlat parses an embedded catalog TOML into a flat key->value map,
// through the loader's own parser, so the assertions below hold the embedded
// catalogs to exactly the rules the built-in bundle is built by. The catalogs
// use quoted dotted keys (e.g. "auth.pwd.title"), which TOML treats as literal
// single keys, so a flat map[string]string is correct.
func loadCatalogFlat(t *testing.T, name string) map[string]string {
	t.Helper()
	data, err := embeddedCatalogs.ReadFile("catalogs/" + name)
	require.NoError(t, err, "reading %s", name)
	_, m, err := parseCatalog(name, data)
	require.NoError(t, err, "parsing %s", name)
	require.NotEmpty(t, m, "%s parsed to zero keys", name)
	return m
}

// TestParseCatalog_RefusesATableValue pins decision 3 of #273: a [table]
// section, which is how go-i18n spelled plural forms, fails the load naming
// the file and the key rather than being tolerated into one form rendered for
// every count.
func TestParseCatalog_RefusesATableValue(t *testing.T) {
	const table = `[greeting]
other = "hi"
`
	_, _, err := parseCatalog("active.xx.toml", []byte(table))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "active.xx.toml")
	assert.Contains(t, err.Error(), `"greeting"`)
}

// TestCatalog_NoEmptyValues guards against the "empty_prefix" class of bug: an
// empty value renders as nothing, a label, heading or button with no text, in
// that language. An intentionally-empty slot is never what a screen wants.
func TestCatalog_NoEmptyValues(t *testing.T) {
	for _, name := range catalogNames(t) {
		for k, v := range loadCatalogFlat(t, name) {
			assert.NotEmptyf(t, v, "%s: key %q has an empty value; the UI would show nothing where its text belongs", name, k)
		}
	}
}

// A relative time stands beside a date in a line that wraps on a narrow page, such as a stacked
// sessions card. Every space inside a "common.since" value is a no-break space (U+00A0), so the
// line never breaks at a space inside the phrase: "1분 전" does not leave its 전 on the next line,
// nor "3 minutes ago" its ago. The console's cell-since rule stops the break a browser may make
// between two Chinese, Japanese or Korean characters with no space.
func TestCatalog_RelativeTimesHaveNoBreakingSpace(t *testing.T) {
	for _, name := range catalogNames(t) {
		var phrases int
		for k, v := range loadCatalogFlat(t, name) {
			if !strings.HasPrefix(k, "common.since.") {
				continue
			}
			phrases++
			assert.Falsef(t, hasBreakingSpace(v), "%s: key %q is %q; write each space in a relative time as U+00A0, so the phrase stays on one line", name, k, v)
		}
		assert.NotZerof(t, phrases, "%s has no common.since key, so this check held nothing", name)
	}
}

// hasBreakingSpace reports whether s has white space other than U+00A0 NO-BREAK SPACE.
func hasBreakingSpace(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) && r != '\u00a0' })
}

func TestHasBreakingSpace(t *testing.T) {
	for _, s := range []string{"3 minutes ago", "il y a\u00a03 minutes", "1분 전", "1\u3000分前", "just\tnow"} {
		assert.Truef(t, hasBreakingSpace(s), "%q", s)
	}
	for _, s := range []string{"3\u00a0minutes\u00a0ago", "1분\u00a0전", "刚刚", ""} {
		assert.Falsef(t, hasBreakingSpace(s), "%q", s)
	}
}

// catalogNames reads the same embedded set startup loads, so adding a language
// automatically adds it to every catalog check below.
func catalogNames(t *testing.T) []string {
	t.Helper()
	names, err := fs.Glob(embeddedCatalogs, "catalogs/*.toml")
	require.NoError(t, err)
	require.NotEmpty(t, names)
	for i := range names {
		names[i] = names[i][len("catalogs/"):]
	}
	return names
}

// Every built-in translation has exactly English's keys and placeholder names.
// The dotted Go placeholders and bare JavaScript placeholders are distinct:
// changing {{.count}} to {{count}} changes who substitutes it.
func TestCatalog_TranslationsMatchEnglish(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	for _, name := range catalogNames(t) {
		t.Run(name, func(t *testing.T) {
			translated := loadCatalogFlat(t, name)
			for key, value := range en {
				if _, _, ok := countedForm(key); ok {
					continue // TestCatalog_CountedKeysHaveTheirLanguagesCategories holds the forms.
				}
				got, ok := translated[key]
				if assert.Truef(t, ok, "%s is missing %q", name, key) {
					assert.Equalf(t, catalogPlaceholders(value), catalogPlaceholders(got), "%s: %q changed placeholders", name, key)
				}
			}
			for key := range translated {
				if _, _, ok := countedForm(key); ok {
					continue
				}
				_, ok := en[key]
				assert.Truef(t, ok, "%s has orphan key %q", name, key)
			}
		})
	}
}

// pluralCategories is the roster of CLDR cardinal categories each built-in language's counted keys
// carry, one key per category: the categories the pinned golang.org/x/text's rules (CLDR 32) give
// the language's whole counts, with other, the form a category without its own key renders. A
// browser's newer rules are not its source, so a language gains no form when they change.
var pluralCategories = map[string][]string{
	"de":      {"one", "other"},
	"en":      {"one", "other"},
	"es":      {"one", "other"},
	"fr":      {"one", "other"},
	"hi":      {"one", "other"},
	"id":      {"other"},
	"it":      {"one", "other"},
	"ja":      {"other"},
	"ko":      {"other"},
	"pl":      {"one", "few", "many", "other"},
	"ru":      {"one", "few", "many", "other"},
	"pt-BR":   {"one", "other"},
	"zh-Hans": {"other"},
}

// countedForm splits a counted key's form, such as "common.since.minute.few", into its family and
// its CLDR category. A sentence for nothing (".none") is not a plural form, so it is an ordinary key.
func countedForm(key string) (family, category string, ok bool) {
	dot := strings.LastIndexByte(key, '.')
	if dot <= 0 || !slices.Contains([]string{"zero", "one", "two", "few", "many", "other"}, key[dot+1:]) {
		return "", "", false
	}
	return key[:dot], key[dot+1:], true
}

func TestCountedForm(t *testing.T) {
	for key, want := range map[string][2]string{
		"common.since.minute.few":                       {"common.since.minute", "few"},
		"adminconsole.admin_branding.list.warnings.one": {"adminconsole.admin_branding.list.warnings", "one"},
		"a.other": {"a", "other"},
	} {
		family, category, ok := countedForm(key)
		assert.Truef(t, ok, "%q is a counted form", key)
		assert.Equal(t, want, [2]string{family, category})
	}
	for _, key := range []string{"adminconsole.account.otp.recovery_codes.remaining.none", "adminconsole.account.profile.gender_other",
		"other", ".other", "js.combobox.no_matches", "a.others"} {
		_, _, ok := countedForm(key)
		assert.Falsef(t, ok, "%q is not a counted form", key)
	}
}

// Every counted key carries exactly its language's categories, from the roster above, and every form
// carries the placeholders of English's other form, so each form writes its count: a one form that
// spelt a literal "1" would be wrong in a language whose one also covers 21.
func TestCatalog_CountedKeysHaveTheirLanguagesCategories(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	families := map[string][]string{} // English's families, to the placeholders of their other forms.
	for key := range en {
		if family, _, ok := countedForm(key); ok {
			other, ok := en[family+".other"]
			if assert.Truef(t, ok, "active.en.toml: %q has no other form", family) {
				families[family] = catalogPlaceholders(other)
			}
		}
	}
	require.NotEmpty(t, families)
	for _, name := range catalogNames(t) {
		t.Run(name, func(t *testing.T) {
			roster, ok := pluralCategories[localeFromCatalogFile(name)]
			require.Truef(t, ok, "%s's language has no entry in the roster of plural categories", name)
			got := map[string][]string{}
			for key, value := range loadCatalogFlat(t, name) {
				family, category, ok := countedForm(key)
				if !ok {
					continue
				}
				got[family] = append(got[family], category)
				if placeholders, ok := families[family]; assert.Truef(t, ok, "%s has orphan counted key %q", name, key) {
					assert.Equalf(t, placeholders, catalogPlaceholders(value), "%s: %q does not carry the placeholders of English's %s.other", name, key, family)
				}
				assert.Falsef(t, scriptFormLacksCount(key, value), "%s: %q, a form the console's script fills, does not spell its count {{count}}", name, key)
			}
			for family := range families {
				slices.Sort(got[family])
				assert.Equalf(t, sortedCopy(roster), got[family], "%s: %q has the wrong categories for its language", name, family)
			}
		})
	}
}

// scriptFormLacksCount reports whether key is a counted form the console's script fills, a "js." key,
// whose value lacks the exact {{count}} that tCount replaces. The script splits on that spelling
// alone, so a form spelling "{{ count }}" would show the placeholder itself, though its name matches
// English's.
func scriptFormLacksCount(key, value string) bool {
	return strings.HasPrefix(key, "js.") && !strings.Contains(value, "{{count}}")
}

func TestScriptFormLacksCount(t *testing.T) {
	assert.False(t, scriptFormLacksCount("js.combobox.results.many", "{{count}} wyników"))
	assert.True(t, scriptFormLacksCount("js.combobox.results.other", "{{ count }} wyniku"))
	assert.True(t, scriptFormLacksCount("js.combobox.results.one", "{{.count}} match"))
	assert.True(t, scriptFormLacksCount("js.combobox.results.one", "one match"))
	// A form Go renders spells its count {{.count}}, which Go's templates read with or without spaces.
	assert.False(t, scriptFormLacksCount("common.since.minute.few", "{{ .count }} minuty temu"))
}

// The roster names every built-in language, with the categories the chooser reaches for its whole
// counts and other: a category it reaches without a key would render the other form for it.
func TestCatalog_TheRosterIsTheCategoriesWholeCountsReach(t *testing.T) {
	var tags []string
	for _, name := range catalogNames(t) {
		tags = append(tags, localeFromCatalogFile(name))
	}
	slices.Sort(tags)
	var rostered []string
	for tag, roster := range pluralCategories {
		rostered = append(rostered, tag)
		reached := []string{"other"}
		for count := 0; count <= 1000; count++ {
			reached = append(reached, PluralCategory(tag, count))
		}
		slices.Sort(reached)
		assert.Equalf(t, sortedCopy(roster), slices.Compact(reached), "%s's roster", tag)
	}
	slices.Sort(rostered)
	assert.Equal(t, tags, rostered, "the roster names exactly the built-in languages")
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

var catalogPlaceholder = regexp.MustCompile(`{{\s*(\.?[A-Za-z_][A-Za-z0-9_]*)\s*}}`)

func catalogPlaceholders(value string) []string {
	var names []string
	for _, match := range catalogPlaceholder.FindAllStringSubmatch(value, -1) {
		names = append(names, match[1])
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func TestCatalogPlaceholders(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        []string
	}{
		{"plain", "No parameters.", nil},
		{"Go", "Hello {{.name}}, {{.count}} times", []string{".count", ".name"}},
		{"JavaScript", "{{count}} matches ({{detail}})", []string{"count", "detail"}},
		{"reordered and repeated", "{{.name}} {{ .count }} {{.name}}", []string{".count", ".name"}},
	} {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.want, catalogPlaceholders(tc.value)) })
	}
	for _, value := range []string{"{{.renamed}}", "No value", "{{count}}", "{{.count}"} {
		assert.NotEqual(t, catalogPlaceholders("{{.count}}"), catalogPlaceholders(value), "a renamed, dropped or broken placeholder must differ")
	}
}

// TestCatalog_TranslationsNameTheAuthServerScopesEnglishNames holds every built-in translation to
// the auth server scopes English writes out, key by key. A scope such as authserver:manage-clients
// is what an administrator types into a client's settings and what a token carries, so a
// translation that respells it, authserver:manage-client say, names a scope nobody can grant.
// Every form of a counted key, English's own included, is held to English's other form, as
// TestCatalog_CountedKeysHaveTheirLanguagesCategories holds its placeholders. A key a translation
// lacks is TestCatalog_TranslationsMatchEnglish's to report.
func TestCatalog_TranslationsNameTheAuthServerScopesEnglishNames(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	var named int
	for _, value := range en {
		named += len(authServerScopes(value))
	}
	require.NotZero(t, named, "active.en.toml names no authserver: scope, so this check held nothing")
	for _, name := range catalogNames(t) {
		t.Run(name, func(t *testing.T) {
			for key, value := range loadCatalogFlat(t, name) {
				assert.Equalf(t, authServerScopes(englishFor(en, key)), authServerScopes(value), "%s: %q names other authserver: scopes than English does; a scope is written as English writes it", name, key)
			}
		})
	}
}

// englishFor answers the English value a catalog's key is held to: English's value for the same
// key, or for a form of a counted key, English's other form, since a language has forms English
// lacks (Russian's few and many) and lacks one English has (Japanese's one). It is "" for a key
// English does not have.
func englishFor(en map[string]string, key string) string {
	if family, _, ok := countedForm(key); ok {
		return en[family+".other"]
	}
	return en[key]
}

func TestEnglishFor(t *testing.T) {
	en := map[string]string{
		"page.note":           "holding authserver:manage",
		"page.holders.one":    "{{.count}} user holds authserver:manage",
		"page.holders.other":  "{{.count}} users hold authserver:manage",
		"page.sessions.none":  "No sessions",
		"page.sessions.other": "{{.count}} sessions",
	}
	for key, want := range map[string]string{
		"page.note":          en["page.note"],
		"page.holders.one":   en["page.holders.other"],
		"page.holders.few":   en["page.holders.other"],
		"page.holders.many":  en["page.holders.other"],
		"page.holders.other": en["page.holders.other"],
		"page.sessions.none": en["page.sessions.none"],
		"page.orphan":        "",
		"page.orphans.few":   "",
	} {
		assert.Equalf(t, want, englishFor(en, key), "%q", key)
	}
}

// authServerScope matches a scope on the auth server's own resource written out whole: authserver,
// a colon and a permission identifier as far as its letters, digits, hyphens and underscores run,
// ending in a letter or digit as an identifier must. The whole run is the scope, so
// authserver:manage-client is not authserver:manage-clients, and neither is authserver:manage. An
// identifier character before it makes it another resource's scope, my-authserver:manage, which
// this leaves alone.
var authServerScope = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(authserver:[A-Za-z](?:[A-Za-z0-9_-]*[A-Za-z0-9])?)`)

// authServerScopes answers the auth server scopes value names, each once, sorted.
func authServerScopes(value string) []string {
	var scopes []string
	for _, match := range authServerScope.FindAllStringSubmatch(value, -1) {
		scopes = append(scopes, match[1])
	}
	slices.Sort(scopes)
	return slices.Compact(scopes)
}

func TestAuthServerScopes(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        []string
	}{
		{"plain", "Only an administrator can change this.", nil},
		{"one", "holding authserver:manage. Grant it first.", []string{"authserver:manage"}},
		{"a list, repeated", "authserver:manage and authserver:manage-clients, authserver:admin-read, then authserver:manage", []string{"authserver:admin-read", "authserver:manage", "authserver:manage-clients"}},
		{"beside another script", "केवल authserver:manage-users वाला एडमिन、authserver:browser-sessionsを", []string{"authserver:browser-sessions", "authserver:manage-users"}},
		{"at the start and in brackets", "authserver:manage-settings (authserver:manage-account)", []string{"authserver:manage-account", "authserver:manage-settings"}},
		{"a trailing hyphen is not the scope's", "authserver:manage- and more", []string{"authserver:manage"}},
		{"another resource's scope", "my-authserver:manage, xauthserver:manage and product_authserver:manage", nil},
		{"no permission", "the authserver: resource, authserver:-x", nil},
	} {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.want, authServerScopes(tc.value)) })
	}
	english := authServerScopes("authserver:manage-users, authserver:manage-clients, authserver:manage-settings")
	for _, value := range []string{
		"authserver:manage-users, authserver:manage-client, authserver:manage-settings",
		"authserver:manage-users, authserver:manage-clientsx, authserver:manage-settings",
		"authserver:manage-users, authserver:manage-clients-all, authserver:manage-settings",
		"authserver:manage-users, authserver:manage, authserver:manage-settings",
		"authserver:manage-users, authserver:Manage-clients, authserver:manage-settings",
		"authserver:manage-users, authserver: manage-clients, authserver:manage-settings",
		"authserver:manage-users, authserver:manage-settings",
		"authserver:manage-users, authserver:manage-clients, authserver:manage-settings, authserver:manage",
	} {
		assert.NotEqualf(t, english, authServerScopes(value), "%q names other scopes than English's three", value)
	}
}

// logInOrOut matches login, logout, log in, log out, log-in, logged out,
// logging in and logged you out as words, but not a protocol value such as
// prompt=login, nor login_hint, whose spelling is the protocol's.
var logInOrOut = regexp.MustCompile(`(?i)(?:^|[^=\w])log(?:ged|ging)?(?:[ -]?|\s+(?:you|them|me|us)\s+)(?:in|out)\b`)

// smtpMechanisms matches the SMTP authentication mechanisms a refusal names, in the capitals RFC 4954
// and the SASL registry spell them. LOGIN there is a protocol value, as prompt=login is, and not the
// UI's word for signing in.
var smtpMechanisms = regexp.MustCompile(`\b(?:PLAIN|LOGIN|CRAM-MD5)\b`)

// backchannelLogout matches the name of OpenID Connect Back-Channel Logout 1.0, the protocol a
// client's back-channel logout URI and its logout tokens belong to (#784). Like LOGIN above, it is
// the protocol's spelling, not the UI's word for signing out.
var backchannelLogout = regexp.MustCompile(`(?i)\bback-channel logout\b`)

// urlPaths matches a URL path, such as /auth/logout, the endpoint's own spelling, which the glossary
// keeps among the protocol names. A path starts after a space, a bracket or a quote, or at the start.
var urlPaths = regexp.MustCompile(`(?:^|[\s("'])/[\w.-]+(?:/[\w.-]+)*`)

// saysLogInOrOut reports whether v says login or logout as a word, once the protocol values above
// are taken out.
func saysLogInOrOut(v string) bool {
	v = urlPaths.ReplaceAllString(v, " ")
	return logInOrOut.MatchString(backchannelLogout.ReplaceAllString(smtpMechanisms.ReplaceAllString(v, ""), ""))
}

// TestCatalog_EnglishSaysSignInAndSignOut holds the English catalog to the
// glossary's words (#519): "sign in" and "sign out" as verbs, "sign-in" as the
// noun, never login or logout, and "signed out" for what a sign-out leaves.
func TestCatalog_EnglishSaysSignInAndSignOut(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.en.toml") {
		assert.Falsef(t, saysLogInOrOut(v), "active.en.toml: key %q says %q; the UI says sign in, sign out and sign-in", k, v)
	}
}

func TestCatalog_LogInOrOutMatchesOnlyTheWords(t *testing.T) {
	for _, v := range []string{"Login", "Logout", "Are you sure you want to logout?", "shown on login and consent screens", "Log in", "log-in page",
		"Log out now", "Logged out", "You have been logged out.", "while logging in", "the application that logged you out",
		"the back-channel logout URI, then logout", "a channel logout", "Log out, then call /auth/logout", "sign in/logout"} {
		assert.Truef(t, saysLogInOrOut(v), "%q should match", v)
	}
	for _, v := range []string{"Sign in", "Sign out", "the sign-in page", "You have been signed out.", "prompt=login", "login_hint", "catalogue",
		"logo uploads", "the audit log is", "logged into the audit log", "The SMTP server offers none of PLAIN, LOGIN or CRAM-MD5.",
		"Back-channel logout URI must use https or http", "the client's back-channel logout settings",
		"calls /auth/token, /auth/revoke, /auth/logout or /userinfo", "(/auth/logout)"} {
		assert.Falsef(t, saysLogInOrOut(v), "%q should not match", v)
	}
}

// otherConceptNames matches the names the English catalog used for a concept
// the glossary names otherwise (#519): 2FA, 2-factor and two-factor alone for
// two-factor authentication, and authorization server for the auth server.
var otherConceptNames = regexp.MustCompile(`(?i)\b(?:2fa|2-factor|two-factor|authorization server)\b`)

// glossaryConceptNames is what otherConceptNames leaves alone: the glossary's
// own name for the concept.
var glossaryConceptNames = regexp.MustCompile(`(?i)two-factor authentication`)

// TestCatalog_EnglishNamesEachConceptAsTheGlossaryDoes holds the English
// catalog to one name per concept, the glossary's: "two-factor authentication"
// and "auth server".
func TestCatalog_EnglishNamesEachConceptAsTheGlossaryDoes(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.en.toml") {
		other := otherConceptNames.FindString(glossaryConceptNames.ReplaceAllString(v, ""))
		assert.Emptyf(t, other, "active.en.toml: key %q says %q; the glossary says two-factor authentication and auth server", k, v)
	}
}

func TestCatalog_OtherConceptNamesMatchesOnlyTheOtherNames(t *testing.T) {
	for _, v := range []string{"2-factor auth (OTP)", "Users with 2FA enabled", "Your two-factor settings changed", "with the authorization server."} {
		assert.NotEmptyf(t, otherConceptNames.FindString(glossaryConceptNames.ReplaceAllString(v, "")), "%q should match", v)
	}
	for _, v := range []string{"Two-factor authentication", "Your two-factor authentication settings changed", "with the auth server.", "authorization code"} {
		assert.Emptyf(t, otherConceptNames.FindString(glossaryConceptNames.ReplaceAllString(v, "")), "%q should not match", v)
	}
}

// TestCatalog_RussianWritesENeverYo holds the Russian catalog to е (#666 decision 4): a value that
// spells ё or Ё, though correct Russian, would make the same word read two ways across the pages.
func TestCatalog_RussianWritesENeverYo(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.ru.toml") {
		assert.Falsef(t, spellsYo(v), "active.ru.toml: key %q says %q; the Russian catalog writes е, never ё", k, v)
	}
}

// spellsYo reports whether s holds ё or Ё, written as one character or as е and its combining
// diaeresis.
func spellsYo(s string) bool {
	return strings.ContainsAny(s, "ёЁ") || strings.Contains(s, "ё") || strings.Contains(s, "Ё")
}

func TestSpellsYo(t *testing.T) {
	for _, v := range []string{"Срок истёк.", "ЁЛКА", "Ещё раз", "ёще"} {
		assert.Truef(t, spellsYo(v), "%q spells ё", v)
	}
	for _, v := range []string{"Срок истек.", "Еще раз", "Sign in", "Ее"} {
		assert.Falsef(t, spellsYo(v), "%q does not spell ё", v)
	}
}

// TestCatalog_KoreanPutsANounBetweenAPlaceholderAndATwoFormParticle holds the Korean catalog to
// decision 4 of #664: Korean chooses 을/를, 이/가, 은/는, 와/과, (으)로 and (이)나 by the last sound of
// the word before, which the catalog cannot know for a placeholder that holds a name, a label or an
// address, so a noun saying what it holds stands between them, and the both-forms spelling
// ("을(를)") is never written. It reads the Go placeholders ({{.client}}) and the console script's
// ({{count}}) alike.
func TestCatalog_KoreanPutsANounBetweenAPlaceholderAndATwoFormParticle(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.ko.toml") {
		assert.Emptyf(t, twoFormParticle(v), "active.ko.toml: key %q says %q; a noun stands between a placeholder and its particle, and both forms are never written", k, v)
	}
}

// placeholderThenTwoFormParticle matches a placeholder, Go's or the script's, with any closing quote
// or bracket after it, followed at once by a particle with two forms: 을/를, 이/가, 은/는, 와/과,
// 로/으로 and 나/이나, the copula's 이 included.
var placeholderThenTwoFormParticle = regexp.MustCompile(`{{\s*\.?[A-Za-z_][A-Za-z0-9_]*\s*}}[’”'")\]]*(?:을|를|이|가|은|는|와|과|으로|로|나)`)

// bothForms matches a particle written in both its forms: 을(를), 이(가), 은(는), 와(과), (으)로 and
// (이)나, either way round.
var bothForms = regexp.MustCompile(`[을를이가은는와과]\([을를이가은는와과]\)|\((?:으|이)\)`)

// twoFormParticle answers the first place s writes a two-form particle straight after a
// placeholder, or both forms of one, or "" when it does neither.
func twoFormParticle(s string) string {
	if m := placeholderThenTwoFormParticle.FindString(s); m != "" {
		return m
	}
	return bothForms.FindString(s)
}

func TestTwoFormParticle(t *testing.T) {
	for _, v := range []string{"{{.client}}을 삭제하시겠습니까?", "{{.name}}가 있습니다.", "{{.group}}는", "{{.a}}와 {{.b}}",
		"{{.url}}로 이동합니다.", "{{.name}}으로", "{{.name}}이나", "{{.name}}이라는", "‘{{.label}}’을", "{{ .name }}을",
		"{{count}}이", "{{detail}}를", "계정을(를)", "코드이(가)", "주소(으)로", "앱(이)나", "값은(는)"} {
		assert.NotEmptyf(t, twoFormParticle(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"{{.client}} 애플리케이션의 연결을 해제하시겠습니까?", "{{.user}} 님을", "{{.group}}에서", "{{.count}}개가",
		"{{.min}}자 이상", "{{count}}개 일치", "{{.email}} 주소로", "{{.name}}의", "client를 삭제하시겠습니까?", "{{.items}} 및 {{.last}}"} {
		assert.Emptyf(t, twoFormParticle(v), "%q keeps the rule", v)
	}
}

// TestCatalog_HindiWritingRules holds the Hindi catalog to the writing rules of #670, one checker
// per rule: a sentence ends in the danda, never a full stop (decision 3); the text is in NFC, with
// the anusvara for every nasal, never the chandrabindu or a half nasal before a stop of its own
// class, Western digits and the ए forms (decision 4); one word per concept, never the names
// decision 6 rejected; and the word आप never standing alone, so that no verb takes the reader's
// gender (decision 10). The email package holds the Hindi emails to the same rules.
func TestCatalog_HindiWritingRules(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.hi.toml") {
		assert.Emptyf(t, hindiFullStop(v), "active.hi.toml: key %q says %q; a Hindi sentence ends in the danda (।), never a full stop", k, v)
		assert.Truef(t, inNFC(v), "active.hi.toml: key %q says %q, which is not in NFC; a nukta is the letter and its mark", k, v)
		assert.Falsef(t, writesChandrabindu(v), "active.hi.toml: key %q says %q; a nasal vowel takes the anusvara (ं), never the chandrabindu (ँ)", k, v)
		assert.Falsef(t, writesDevanagariDigit(v), "active.hi.toml: key %q says %q; digits are Western (0 to 9)", k, v)
		assert.Emptyf(t, halfNasalBeforeItsStop.FindString(v), "active.hi.toml: key %q says %q; a nasal before a stop of its own class is the anusvara (संबंध, never सम्बन्ध)", k, v)
		assert.Emptyf(t, yeSpelling.FindString(v), "active.hi.toml: key %q says %q; write गए, गई, लिए, चाहिए, दिए and किए", k, v)
		assert.Emptyf(t, hindiOtherNames.FindString(v), "active.hi.toml: key %q says %q; the catalog says लॉग इन, खाता, उपयोगकर्ता, एडमिन, पासवर्ड, ईमेल, सेव करें, पुष्टि and ऑथेंटिकेशन", k, v)
		assert.Falsef(t, aapStandsAlone(v), "active.hi.toml: key %q says %q; आप never stands alone, so recast the sentence as an instruction, a passive, or with आपने, आपको or आपका", k, v)
	}
}

// isDevanagariLetterOrMark reports whether r is a Devanagari letter or a mark on one: a vowel
// sign, the anusvara, the nukta or the virama, not the danda or a digit.
func isDevanagariLetterOrMark(r rune) bool {
	return unicode.Is(unicode.Devanagari, r) && (unicode.IsLetter(r) || unicode.IsMark(r))
}

// holdsDevanagari reports whether s holds a Devanagari letter, which makes it Hindi text.
func holdsDevanagari(s string) bool {
	return strings.ContainsFunc(s, isDevanagariLetterOrMark)
}

// hindiFullStop answers the first full stop in s that ends a Hindi sentence, with what stands
// before it, or "" when there is none: one directly after a Devanagari letter or mark, one that
// ends s, a paragraph or a line of Hindi text, whatever stands before it, past any closing bracket,
// quote or bold marker, or one followed by white space inside a line of Hindi text, after a kept
// English term or a placeholder. A full stop inside an address, a file name or a number is not
// one, and nor is one after a number, as a numbered list item's is ("1. ").
func hindiFullStop(s string) string {
	var previous rune
	for i, r := range s {
		if r == '.' && isDevanagariLetterOrMark(previous) {
			return lastWord(s[:i+1])
		}
		previous = r
	}
	segments := append([]string{s}, strings.Split(s, "\n")...)
	segments = append(segments, strings.Split(s, "\n\n")...)
	for _, segment := range segments {
		if !holdsDevanagari(segment) {
			continue
		}
		if end := strings.TrimRight(segment, " \t\n)]\"'”’»*"); strings.HasSuffix(end, ".") {
			return lastWord(end)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if !holdsDevanagari(line) {
			continue
		}
		for i := 0; i+1 < len(line); i++ {
			if line[i] == '.' && (line[i+1] == ' ' || line[i+1] == '\t') && !isNumber(lastWord(line[:i])) {
				return lastWord(line[:i+1])
			}
		}
	}
	return ""
}

// isNumber reports whether s is a number written in Western digits alone.
func isNumber(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// lastWord is the last word of s, from the white space before it.
func lastWord(s string) string {
	return s[strings.LastIndexAny(s, " \t\n")+1:]
}

func TestHindiFullStop(t *testing.T) {
	for _, v := range []string{"पासवर्ड बदल दिया गया है.", "कोड दर्ज करें. फिर जारी रखें।", "सभी access token अमान्य हो जाएंगे.",
		"इस client को {{.client}} से हटाया गया.", "यह {{.client}} का है.", "सेव हो गया.)", "**ध्यान दें.**", "पहला पैराग्राफ़ client.\n\nदूसरा।",
		"लिंक खोलें: https://acme.example/x.", "क्या.?", "नाम दर्ज करें। फिर client.", "यह client. फिर जारी रखें।",
		"यह {{.client}}. फिर जारी रखें।", "पता ana@example.com है, यह access token.\tफिर जारी रखें।"} {
		assert.NotEmptyf(t, hindiFullStop(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"पासवर्ड बदल दिया गया है।", "ईमेल पता: ana@example.com", "फ़ाइल logo.png अपलोड करें।", "WCAG 2.2 का स्तर AA",
		"संस्करण 1.2.3 है।", "https://acme.example/.well-known/openid-configuration देखें।", "Sign in.", "{{.items}} और {{.last}}",
		"सभी access token अमान्य हो जाएंगे।", "इंतज़ार करें…", "क्या इस client को मिटाना है?", "धन्यवाद,\n{{app_name}}",
		"1. लिंक खोलें।\n2. पासवर्ड चुनें।", "सूची के लिए - या 1. से शुरू होने वाली पंक्तियां।", "Sign in. Then continue.\nयह client है।"} {
		assert.Emptyf(t, hindiFullStop(v), "%q keeps the rule", v)
	}
}

// inNFC reports whether s is in Unicode's composed form, NFC, which writes a letter with a nukta as
// the letter and the nukta mark (फ़ as फ and ़), never as one of the precomposed letters U+0958 to
// U+095F.
func inNFC(s string) bool {
	return norm.NFC.IsNormalString(s)
}

func TestInNFC(t *testing.T) {
	for _, v := range []string{"फ़ाइल", "ज़रूरी", "टू-फ़ैक्टर", "café"} {
		assert.Falsef(t, inNFC(v), "%q is not in NFC", v)
	}
	for _, v := range []string{"फ़ाइल", "ज़रूरी", "पासवर्ड", "café", "Sign in"} {
		assert.Truef(t, inNFC(v), "%q is in NFC", v)
	}
}

// writesChandrabindu reports whether s holds the chandrabindu (ँ), where the catalog writes the
// anusvara (ं). The candra of an English vowel (ॅ, ॉ) is another mark.
func writesChandrabindu(s string) bool {
	return strings.ContainsRune(s, 'ँ')
}

func TestWritesChandrabindu(t *testing.T) {
	for _, v := range []string{"हटाएँ", "यहाँ", "हाँ", "माँगें"} {
		assert.Truef(t, writesChandrabindu(v), "%q writes the chandrabindu", v)
	}
	for _, v := range []string{"हटाएं", "यहां", "हां", "लॉग इन", "ऑथ सर्वर", "कॅमरा"} {
		assert.Falsef(t, writesChandrabindu(v), "%q does not", v)
	}
}

// writesDevanagariDigit reports whether s holds a Devanagari digit (० to ९).
func writesDevanagariDigit(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= '०' && r <= '९' })
}

func TestWritesDevanagariDigit(t *testing.T) {
	for _, v := range []string{"१० कोड", "२४/१०/२०२६", "०"} {
		assert.Truef(t, writesDevanagariDigit(v), "%q writes a Devanagari digit", v)
	}
	for _, v := range []string{"10 कोड", "24/10/2026 4:05 pm", "पासवर्ड।"} {
		assert.Falsef(t, writesDevanagariDigit(v), "%q does not", v)
	}
}

// halfNasalBeforeItsStop matches a nasal consonant with the virama before a stop of its own class,
// where the catalog writes the anusvara: ङ् before क to घ, ञ् before च to झ, ण् before ट to ढ, न्
// before त to ध and म् before प to भ.
var halfNasalBeforeItsStop = regexp.MustCompile(`ङ्[कखगघ]|ञ्[चछजझ]|ण्[टठडढ]|न्[तथदध]|म्[पफबभ]`)

func TestHalfNasalBeforeItsStop(t *testing.T) {
	for _, v := range []string{"सेकण्ड", "सम्बन्ध", "टेम्पलेट", "अन्त", "पङ्क्ति", "चञ्चल", "हिन्दी"} {
		assert.NotEmptyf(t, halfNasalBeforeItsStop.FindString(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"सेकंड", "संबंध", "टेंपलेट", "अंत", "हिंदी", "उन्हें", "जन्म", "सम्मान", "अन्य", "कन्फ़र्म"} {
		assert.Emptyf(t, halfNasalBeforeItsStop.FindString(v), "%q keeps the rule", v)
	}
}

// yeSpelling matches the ये and यी spellings of the verb and postposition forms the catalog writes
// with ए and ई: गये, गयी, लिये, चाहिये, दिये and किये.
var yeSpelling = regexp.MustCompile(`गये|गयी|लिये|चाहिये|दिये|किये`)

func TestYeSpelling(t *testing.T) {
	for _, v := range []string{"बदल दिये गये हैं।", "के लिये", "चाहिये", "किये गये", "भेजी गयी"} {
		assert.NotEmptyf(t, yeSpelling.FindString(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"बदल दिए गए हैं।", "के लिए", "चाहिए", "किए गए", "भेजी गई", "भेजा गया", "दिया", "किया"} {
		assert.Emptyf(t, yeSpelling.FindString(v), "%q keeps the rule", v)
	}
}

// hindiOtherNames matches the names #670 decision 6 rejected for a concept the catalog names
// otherwise: साइन इन for लॉग इन, लॉगिन, अकाउंट for खाता, यूज़र for उपयोगकर्ता, व्यवस्थापक for एडमिन,
// कूटशब्द for पासवर्ड, ई-मेल for ईमेल, सहेजें for सेव करें, सत्यापन for पुष्टि and प्रमाणीकरण for
// ऑथेंटिकेशन. यूज़र is matched with its nukta or without it.
var hindiOtherNames = regexp.MustCompile(`साइन[ -]?इन|लॉगिन|अकाउंट|यूज\x{093C}?र|व्यवस्थापक|कूटशब्द|ई-मेल|सहेज|सत्याप(?:न|ित)|प्रमाणीकरण`)

func TestCatalog_HindiOtherNamesMatchesOnlyTheOtherNames(t *testing.T) {
	for _, v := range []string{"साइन इन करें", "साइन-इन पेज", "लॉगिन", "अपना अकाउंट", "यूज़र", "यूजर नाम", "व्यवस्थापक", "कूटशब्द",
		"ई-मेल पता", "सहेजें", "सहेजा गया", "सत्यापन कोड", "ईमेल सत्यापित है", "प्रमाणीकरण"} {
		assert.NotEmptyf(t, hindiOtherNames.FindString(v), "%q should match", v)
	}
	for _, v := range []string{"लॉग इन करें", "लॉग आउट", "खाता", "उपयोगकर्ता", "एडमिन कंसोल", "पासवर्ड", "ईमेल पता", "सेव करें",
		"पुष्टि करें", "पुष्टि कोड", "टू-फ़ैक्टर ऑथेंटिकेशन", "साइनिंग कुंजी", "सत्य"} {
		assert.Emptyf(t, hindiOtherNames.FindString(v), "%q should not match", v)
	}
}

// aapStandsAlone reports whether s writes the word आप standing alone, with no Devanagari letter or
// mark joined to it on either side, where a verb after it would take the reader's gender. The joined
// forms आपका, आपके, आपकी, आपको, आपने, आपसे and आपमें are written as one word, so they pass.
func aapStandsAlone(s string) bool {
	const aap = "आप"
	for i := strings.Index(s, aap); i >= 0; {
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(aap):])
		if !isDevanagariLetterOrMark(before) && !isDevanagariLetterOrMark(after) {
			return true
		}
		next := strings.Index(s[i+len(aap):], aap)
		if next < 0 {
			break
		}
		i += len(aap) + next
	}
	return false
}

func TestAapStandsAlone(t *testing.T) {
	for _, v := range []string{"आप बदल सकते हैं", "क्या आप निश्चित हैं?", "इसे आप।", "अपने आप", "आप", "आपने बदला, आप देखें"} {
		assert.Truef(t, aapStandsAlone(v), "%q has आप standing alone", v)
	}
	for _, v := range []string{"आपने", "आपको", "आपका", "आपके", "आपकी", "आपसे", "आपमें", "इसे यहां बदला जा सकता है।", "आपने अपना पासवर्ड बदला है।"} {
		assert.Falsef(t, aapStandsAlone(v), "%q has no आप standing alone", v)
	}
}

// TestCatalog_PhoneRefusalNamesTheBlankCountryOption holds every catalog's phone refusal to the
// label of the Country select's blank option on both Phone pages: the refusal tells the reader to
// choose that option to remove the number, so a label the select does not show sends them looking
// for an option that is not there.
func TestCatalog_PhoneRefusalNamesTheBlankCountryOption(t *testing.T) {
	for _, name := range catalogNames(t) {
		m := loadCatalogFlat(t, name)
		refusal := m["validator.phone.number_required"]
		for _, key := range []string{"adminconsole.account.phone.country_blank", "adminconsole.admin_users.phone.country_blank"} {
			assert.Containsf(t, refusal, m[key], "%s: validator.phone.number_required says %q, which does not name %s, %q", name, refusal, key, m[key])
		}
	}
}

// russianOtherNames matches the words the Russian catalog's refusals once used beside other words
// on the pages they refuse (#666 decision 3): краткое имя for a legal document's короткое имя,
// выведен из действия for отозван, подвал for a brand's нижний колонтитул, and замостить and
// полностью скругленные for the Плитка and Овальные options.
var russianOtherNames = regexp.MustCompile(`(?i)кратк|выв\p{L}*(?: его)? из действия|подвал|замост|полностью скругл`)

// TestCatalog_RussianNamesEachConceptAsItsPagesDo holds the Russian catalog to one word per
// concept where a refusal names a field, an action or an option its page labels.
func TestCatalog_RussianNamesEachConceptAsItsPagesDo(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.ru.toml") {
		other := russianOtherNames.FindString(v)
		assert.Emptyf(t, other, "active.ru.toml: key %q says %q; its page says короткое имя, отозван, нижний колонтитул, плитка and овальные", k, v)
	}
}

func TestCatalog_RussianOtherNamesMatchesOnlyTheOtherNames(t *testing.T) {
	for _, v := range []string{"Введите краткое имя.", "Документ выведен из действия.", "Вывести из действия можно", "Выведите его из действия.", "в подвале бренда", "или замостить.", "или полностью скругленные."} {
		assert.NotEmptyf(t, russianOtherNames.FindString(v), "%q should match", v)
	}
	for _, v := range []string{"Введите короткое имя.", "Документ отозван.", "Записывать события аудита в вывод сервера", "Все остальное выводится как введено.", "в нижнем колонтитуле бренда", "«Плитка»", "Скругленные", "Овальные"} {
		assert.Emptyf(t, russianOtherNames.FindString(v), "%q should not match", v)
	}
}

// TestCatalog_NameOrderIsOneTheFormsKnow holds each catalog's name order, the format that says which
// name the console's three name forms ask for first, to one of the two values the forms draw:
// family name first in Japanese, Korean and Simplified Chinese, given name first in every other
// built-in language (#662 decision 11, #663 decision 2, #664 decision 2). Any other value would draw the forms given name first
// while the catalog meant otherwise.
func TestCatalog_NameOrderIsOneTheFormsKnow(t *testing.T) {
	want := map[string]string{
		"active.de.toml":      "given_first",
		"active.en.toml":      "given_first",
		"active.es.toml":      "given_first",
		"active.fr.toml":      "given_first",
		"active.hi.toml":      "given_first",
		"active.id.toml":      "given_first",
		"active.it.toml":      "given_first",
		"active.ja.toml":      "family_first",
		"active.ko.toml":      "family_first",
		"active.pl.toml":      "given_first",
		"active.pt-BR.toml":   "given_first",
		"active.ru.toml":      "given_first",
		"active.zh-Hans.toml": "family_first",
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(want)), catalogNames(t), "every built-in catalog has its order here")
	for _, name := range catalogNames(t) {
		got, ok := loadCatalogFlat(t, name)["common.name_order"]
		if assert.Truef(t, ok, "%s carries no common.name_order", name) {
			assert.Containsf(t, []string{"given_first", "family_first"}, got, "%s: common.name_order is %q, which no form draws", name, got)
			assert.Equalf(t, want[name], got, "%s: common.name_order", name)
		}
	}
}

// TestCatalog_ListSeparatorIsTheLanguagesOwn holds each catalog's list separator, what the language
// writes between two items of a list before the sentence that joins the last, such as the kinds of
// character a password hint names: Japanese and Simplified Chinese write the ideographic comma
// "、" with no space, every other built-in language a Latin comma and a space (#667 decision 14).
func TestCatalog_ListSeparatorIsTheLanguagesOwn(t *testing.T) {
	want := map[string]string{
		"active.de.toml":      ", ",
		"active.en.toml":      ", ",
		"active.es.toml":      ", ",
		"active.fr.toml":      ", ",
		"active.hi.toml":      ", ",
		"active.id.toml":      ", ",
		"active.it.toml":      ", ",
		"active.ja.toml":      "、",
		"active.ko.toml":      ", ",
		"active.pl.toml":      ", ",
		"active.pt-BR.toml":   ", ",
		"active.ru.toml":      ", ",
		"active.zh-Hans.toml": "、",
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(want)), catalogNames(t), "every built-in catalog has its separator here")
	for _, name := range catalogNames(t) {
		got, ok := loadCatalogFlat(t, name)["common.list_separator"]
		if assert.Truef(t, ok, "%s carries no common.list_separator", name) {
			assert.Equalf(t, want[name], got, "%s: common.list_separator", name)
		}
	}
}
