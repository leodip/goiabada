package i18n

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"maps"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/unicode/norm"
)

var (
	flatCatalogMu    sync.Mutex
	flatCatalogCache = map[string]map[string]string{}
)

// loadCatalogFlat parses an embedded catalog TOML into a flat key->value map,
// through the loader's own parser, so the assertions below hold the embedded
// catalogs to exactly the rules the built-in bundle is built by. The catalogs
// use quoted dotted keys (e.g. "auth.pwd.title"), which TOML treats as literal
// single keys, so a flat map[string]string is correct. Parsed embedded catalogs
// are cached once per test binary and cloned on return so callers remain isolated.
func loadCatalogFlat(t *testing.T, name string) map[string]string {
	t.Helper()
	flatCatalogMu.Lock()
	cached, ok := flatCatalogCache[name]
	flatCatalogMu.Unlock()
	if ok {
		return maps.Clone(cached)
	}
	data, err := embeddedCatalogs.ReadFile("catalogs/" + name)
	require.NoError(t, err, "reading %s", name)
	_, m, err := parseCatalog(name, data)
	require.NoError(t, err, "parsing %s", name)
	require.NotEmpty(t, m, "%s parsed to zero keys", name)
	flatCatalogMu.Lock()
	flatCatalogCache[name] = m
	flatCatalogMu.Unlock()
	return maps.Clone(m)
}

func TestLoadCatalogFlat_ReturnsIndependentCopies(t *testing.T) {
	first := loadCatalogFlat(t, "active.en.toml")
	const key = "common.sentence_separator"
	want, ok := first[key]
	require.True(t, ok)
	first[key] = "mutated"

	second := loadCatalogFlat(t, "active.en.toml")
	assert.Equal(t, want, second[key], "mutating the initial caller's map must not affect cached callers")
	second[key] = "mutated-cached"

	third := loadCatalogFlat(t, "active.en.toml")
	assert.Equal(t, want, third[key], "mutating a cache-hit caller's map must not affect later callers")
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
// that language. An intentionally-empty slot is never what a screen wants, with
// one exception: common.sentence_separator is empty in Japanese and Simplified
// Chinese, which write nothing after a full-width full stop or colon, and
// TestCatalog_SentenceSeparatorIsTheLanguagesOwn holds every catalog's exact
// value for that key (#931 decision 1).
func TestCatalog_NoEmptyValues(t *testing.T) {
	for _, name := range catalogNames(t) {
		for k, v := range loadCatalogFlat(t, name) {
			if k == "common.sentence_separator" {
				continue
			}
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

// TestCatalog_PermissionDescriptionTooltipNamesActionButtons holds every built-in catalog's
// permission description hint to the appended newline-and-button sentence: the localized Enter
// key name and the exact local labels of the Add permission and Update permission buttons
// (#1197 decision 2).
func TestCatalog_PermissionDescriptionTooltipNamesActionButtons(t *testing.T) {
	const (
		tooltipKey = "adminconsole.admin_resources.permissions.permission_description_tooltip"
		createKey  = "adminconsole.admin_resources.permissions.create_button"
		updateKey  = "adminconsole.admin_resources.permissions.update_button"
	)
	localizedEnterKey := map[string]string{
		"de": "Eingabetaste",
		"es": "Intro",
		"fr": "Entrée",
		"it": "Invio",
	}
	for _, name := range catalogNames(t) {
		t.Run(name, func(t *testing.T) {
			m := loadCatalogFlat(t, name)
			tooltip := m[tooltipKey]
			enterKey := "Enter"
			if localized, ok := localizedEnterKey[localeFromCatalogFile(name)]; ok {
				enterKey = localized
			}
			assert.Containsf(t, tooltip, enterKey, "%s: %s must name the Enter key (%q) for the newline hint", name, tooltipKey, enterKey)
			assert.Containsf(t, tooltip, m[createKey], "%s: %s must name the exact local create_button label %q", name, tooltipKey, m[createKey])
			assert.Containsf(t, tooltip, m[updateKey], "%s: %s must name the exact local update_button label %q", name, tooltipKey, m[updateKey])
		})
	}
}

// pluralCategories is the roster of CLDR cardinal categories each built-in language's counted keys
// carry, one key per category: the categories the pinned golang.org/x/text's rules (CLDR 32) give
// the language's whole counts, with other, the form a category without its own key renders. A
// browser's newer rules are not its source, so a language gains no form when they change.
var pluralCategories = map[string][]string{
	"ar":      {"zero", "one", "two", "few", "many", "other"},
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
	"sw":      {"one", "other"},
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
	for _, key := range []string{"adminconsole.account.recovery_codes.remaining.none", "adminconsole.account.profile.gender_other",
		"other", ".other", "js.combobox.no_matches", "a.others"} {
		_, _, ok := countedForm(key)
		assert.Falsef(t, ok, "%q is not a counted form", key)
	}
}

// countInWords is the roster of the plural categories whose form may say its count in words, and so
// leave the count's placeholder out, by language: Arabic's one and two, where the noun says 1 and 2
// itself ("قبل دقيقة واحدة", "قبل دقيقتين") (#667 decision 7). A category belongs here only when one
// whole count alone reaches it, in Go's rules and in the browser's, as
// TestCatalog_CountInWordsNamesCategoriesOneCountReaches holds: Russian's one, which also covers 21,
// never could.
var countInWords = map[string][]string{
	"ar": {"one", "two"},
}

// Every counted key carries exactly its language's categories, from the roster above, and every form
// carries the placeholders of English's other form, so each form writes its count: a one form that
// spelt a literal "1" would be wrong in a language whose one also covers 21. A form of a category
// countInWords names may leave the count out and say it in words, but keeps every other placeholder;
// a form there that writes its count is held as any other.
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
				placeholders := catalogPlaceholders(value)
				english, ok := families[family]
				if !assert.Truef(t, ok, "%s has orphan counted key %q", name, key) {
					continue
				}
				want := countedFormPlaceholders(localeFromCatalogFile(name), category, english, placeholders)
				assert.Equalf(t, want, placeholders, "%s: %q does not carry the placeholders of English's %s.other", name, key, family)
				if writesCount(want) {
					assert.Falsef(t, scriptFormLacksCount(key, value), "%s: %q, a form the console's script fills, does not spell its count {{count}}", name, key)
				}
			}
			for family := range families {
				slices.Sort(got[family])
				assert.Equalf(t, sortedCopy(roster), got[family], "%s: %q has the wrong categories for its language", name, family)
			}
		})
	}
}

// countedFormPlaceholders answers the placeholders a counted form of category in lang must carry,
// from english, those of English's other form, and form, the form's own: english's, or, where
// countInWords names the category for lang and the form says its count in words, english's
// without the count.
func countedFormPlaceholders(lang, category string, english, form []string) []string {
	if slices.Contains(countInWords[lang], category) && !writesCount(form) {
		return withoutCount(english)
	}
	return english
}

func TestCountedFormPlaceholders(t *testing.T) {
	english := []string{".count", ".defaultBrand"}
	inWords := catalogPlaceholders("ينتقل الـ client إلى {{.defaultBrand}}.")
	// Arabic's one and two may say their count in words, and keep every other placeholder.
	assert.Equal(t, []string{".defaultBrand"}, countedFormPlaceholders("ar", "one", english, inWords))
	assert.Equal(t, []string{".defaultBrand"}, countedFormPlaceholders("ar", "two", english, inWords))
	assert.Nil(t, countedFormPlaceholders("ar", "one", []string{"count"}, catalogPlaceholders("نتيجة واحدة")))
	// A form there that writes its count is held to it, as any other.
	writes := catalogPlaceholders("{{.count}} client ينتقل إلى {{.defaultBrand}}.")
	assert.Equal(t, english, countedFormPlaceholders("ar", "one", english, writes))
	// Every other form writes its count: Arabic's zero, few, many and other, English's one, and
	// Russian's one, which 21 also takes.
	for _, form := range [][2]string{{"ar", "zero"}, {"ar", "few"}, {"ar", "many"}, {"ar", "other"}, {"en", "one"}, {"ru", "one"}} {
		assert.Equalf(t, english, countedFormPlaceholders(form[0], form[1], english, inWords), "%s's %s", form[0], form[1])
	}
}

// writesCount reports whether placeholders, a form's, name the count, Go's {{.count}} or the script's
// {{count}}, in any spelling.
func writesCount(placeholders []string) bool {
	return slices.Contains(placeholders, ".count") || slices.Contains(placeholders, "count")
}

// withoutCount is placeholders without the count's, the placeholders a form that says its count in
// words carries.
func withoutCount(placeholders []string) []string {
	without := slices.DeleteFunc(slices.Clone(placeholders), func(p string) bool { return p == ".count" || p == "count" })
	if len(without) == 0 {
		return nil // as catalogPlaceholders answers a value with none
	}
	return without
}

func TestWritesCountAndWithoutCount(t *testing.T) {
	assert.True(t, writesCount(catalogPlaceholders("قبل {{.count}} دقيقة")))
	assert.True(t, writesCount(catalogPlaceholders("{{ count }} نتيجة")))
	assert.False(t, writesCount(catalogPlaceholders("قبل دقيقة واحدة")))
	assert.False(t, writesCount(catalogPlaceholders("ينقل إلى {{.defaultBrand}}")))
	assert.Equal(t, []string{".defaultBrand"}, withoutCount([]string{".count", ".defaultBrand"}))
	assert.Equal(t, []string{"detail"}, withoutCount([]string{"count", "detail"}))
	assert.Nil(t, withoutCount([]string{".count"}))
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

// countInWordsReach is how far the roster's check counts: past 1,000, where Arabic's 1,001 and
// 1,002 are other again, and to the 2,000 the issue checked (#667 decision 7).
const countInWordsReach = 2000

// oneWholeCountReaches reports whether exactly one whole count, from 0 to countInWordsReach, takes
// category by choose, the plural rules of one language.
func oneWholeCountReaches(choose func(count int) string, category string) bool {
	reached := 0
	for count := 0; count <= countInWordsReach; count++ {
		if choose(count) == category {
			reached++
		}
	}
	return reached == 1
}

func TestOneWholeCountReaches(t *testing.T) {
	rules := func(tag string) func(int) string { return func(count int) string { return PluralCategory(tag, count) } }
	assert.True(t, oneWholeCountReaches(rules("ar"), "one"), "Arabic's one is 1 alone")
	assert.True(t, oneWholeCountReaches(rules("ar"), "two"), "Arabic's two is 2 alone")
	assert.True(t, oneWholeCountReaches(rules("ar"), "zero"), "Arabic's zero is 0 alone")
	assert.False(t, oneWholeCountReaches(rules("ar"), "few"), "Arabic's few is 3 to 10, 103 to 110, …")
	assert.False(t, oneWholeCountReaches(rules("ru"), "one"), "Russian's one is 1, 21, 31, …")
	assert.False(t, oneWholeCountReaches(rules("fr"), "one"), "French's one is 0 and 1")
	assert.False(t, oneWholeCountReaches(rules("ja"), "one"), "no count takes a category the language lacks")
}

// pluralSelectRun answers, under Node, the category the browser's plural rules, Intl.PluralRules,
// give each whole count from 0 to the reach in each requested language, with the locale Intl
// resolved, so a language Node has no rules for cannot pass for one it has.
const pluralSelectRun = `"use strict";
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answer = {};
  request.langs.forEach(function (lang) {
    const rules = new Intl.PluralRules(lang);
    const categories = [];
    for (let count = 0; count <= request.reach; count++) {
      categories.push(rules.select(count));
    }
    answer[lang] = { locale: rules.resolvedOptions().locale, categories: categories };
  });
  process.stdout.write(JSON.stringify(answer));
});
`

// browserPluralRules runs pluralSelectRun for langs and answers each language's chooser, holding
// Node to have resolved each language as itself.
func browserPluralRules(t *testing.T, langs []string) map[string]func(int) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is not on PATH: this test asks Node's Intl.PluralRules for the browser's plural rules, and the " +
			"dev container and the test jobs install Node at the version src/authserver/versions.yaml pins")
	}
	input, err := json.Marshal(map[string]any{"langs": langs, "reach": countInWordsReach})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), node, "-e", pluralSelectRun)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	require.NoErrorf(t, err, "running Intl.PluralRules under Node: %s", stderr.String())
	var answer map[string]struct {
		Locale     string
		Categories []string
	}
	require.NoError(t, json.Unmarshal(output, &answer))
	choosers := map[string]func(int) string{}
	for _, lang := range langs {
		rules := answer[lang]
		require.Equalf(t, lang, rules.Locale, "Node resolves %s as itself", lang)
		require.Len(t, rules.Categories, countInWordsReach+1)
		choosers[lang] = func(count int) string { return rules.Categories[count] }
	}
	return choosers
}

// Each category countInWords names is reached by exactly one whole count in its language, in Go's
// rules, which the server's TCount chooses by, and in the browser's, which the console's tCount
// chooses by, so a form that says its count in words is never drawn for another count (#667
// decision 7). An entry for Russian's one, which 21 also takes, fails the same check in both.
func TestCatalog_CountInWordsNamesCategoriesOneCountReaches(t *testing.T) {
	require.NotEmpty(t, countInWords)
	langs := slices.Sorted(maps.Keys(countInWords))
	browser := browserPluralRules(t, append(slices.Clone(langs), "ru"))
	for _, lang := range langs {
		require.Containsf(t, pluralCategories, lang, "%s is a built-in language", lang)
		for _, category := range countInWords[lang] {
			assert.Containsf(t, pluralCategories[lang], category, "%s's %s is one of its categories", lang, category)
			goRules := func(count int) string { return PluralCategory(lang, count) }
			assert.Truef(t, oneWholeCountReaches(goRules, category), "%s's %s, in Go's rules, is reached by more than one whole count", lang, category)
			assert.Truef(t, oneWholeCountReaches(browser[lang], category), "%s's %s, in the browser's rules, is reached by more than one whole count", lang, category)
		}
	}
	russian := func(count int) string { return PluralCategory("ru", count) }
	assert.False(t, oneWholeCountReaches(russian, "one"), "an entry for Russian's one fails, in Go's rules")
	assert.False(t, oneWholeCountReaches(browser["ru"], "one"), "an entry for Russian's one fails, in the browser's rules")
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
	if !strings.Contains(value, "authserver:") {
		return nil
	}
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

// TestCatalog_ArabicWritingRules holds the Arabic catalog to the writing rules of #667 and #1106,
// one checker per rule: no imperative begins a sentence and no word takes the reader's gender
// (decision 3); one word per concept, never the names decision 4 rejected; no Arabic letter touches
// a Latin one, and a tatweel only ends a particle before a kept English term (decision 5); Western
// digits (decision 6); Arabic's comma, question mark and semicolon, the hamza written, the final
// yeh and the alef maqsura kept apart, NFC, Arabic's own letters, no direction-control character
// and no mark but the tanween fathatan before an alef and the final kasratan of جارٍ and ثوانٍ
// (#667 decision 10, #1106 decision 7). The email package holds the Arabic emails to the same rules.
func TestCatalog_ArabicWritingRules(t *testing.T) {
	for k, v := range loadCatalogFlat(t, "active.ar.toml") {
		assert.Emptyf(t, arabicImperativeBeginsASentence(v), "active.ar.toml: key %q says %q; an instruction is يرجى with a verbal noun, never an imperative", k, v)
		assert.Emptyf(t, arabicGenderedWord(v), "active.ar.toml: key %q says %q; no text takes the reader's gender: never أنت, تريد, ترغب or متأكد", k, v)
		assert.Emptyf(t, arabicOtherNames.FindString(v), "active.ar.toml: key %q says %q; the catalog says كلمة المرور, البريد الإلكتروني, رمز, مسؤول, تسجيل الدخول and المصادقة الثنائية", k, v)
		assert.Emptyf(t, arabicTouchesLatin(v), "active.ar.toml: key %q says %q; a kept English term stands apart (الـ token, never الtoken)", k, v)
		assert.Emptyf(t, strayTatweel(v), "active.ar.toml: key %q says %q; a tatweel only ends the article or a particle before a kept English term (الـ token)", k, v)
		assert.Falsef(t, writesEasternDigit(v), "active.ar.toml: key %q says %q; digits are Western (0 to 9)", k, v)
		assert.Emptyf(t, latinPunctuationAfterArabic(v), "active.ar.toml: key %q says %q; Arabic writes ، ؟ and ؛", k, v)
		assert.Emptyf(t, hamzalessSpelling(v), "active.ar.toml: key %q says %q; write the hamza (إلغاء, إعدادات, الإلكتروني, إلى, أو)", k, v)
		assert.Emptyf(t, egyptianYehSpelling(v), "active.ar.toml: key %q says %q; write في, الذي, التي, حتى and يرجى", k, v)
		assert.Truef(t, inNFC(v), "active.ar.toml: key %q says %q, which is not in NFC", k, v)
		assert.Falsef(t, writesPresentationForm(v), "active.ar.toml: key %q says %q; write the letters, never their presentation forms", k, v)
		assert.Falsef(t, writesLookAlike(v), "active.ar.toml: key %q says %q; write Arabic's ي, ك and ه, never the Persian or Urdu letters", k, v)
		assert.Falsef(t, writesDirectionControl(v), "active.ar.toml: key %q says %q; direction comes from the markup and T's isolation, never a typed control", k, v)
		assert.Emptyf(t, strayVowelMark(v), "active.ar.toml: key %q says %q; no vowel mark is written but the tanween fathatan before an alef (مرحبًا) and the final kasratan of جارٍ and ثوانٍ", k, v)
	}
}

// isArabicLetter reports whether r is a letter of the Arabic script, not its tatweel, its marks, its
// punctuation or its digits.
func isArabicLetter(r rune) bool {
	return unicode.Is(unicode.Arabic, r) && unicode.IsLetter(r)
}

// arabicWord is a run of Arabic letters with its byte offset in the text.
type arabicWord struct {
	at   int
	word string
}

// arabicWords splits s into its runs of Arabic letters; a mark, the tatweel or anything else ends
// a run.
func arabicWords(s string) []arabicWord {
	var words []arabicWord
	start := -1
	for i, r := range s {
		switch {
		case isArabicLetter(r) && start < 0:
			start = i
		case !isArabicLetter(r) && start >= 0:
			words = append(words, arabicWord{start, s[start:i]})
			start = -1
		}
	}
	if start >= 0 {
		words = append(words, arabicWord{start, s[start:]})
	}
	return words
}

// arabicPrefixes are the article and the one-letter particles Arabic writes joined to the word
// after them, alone and together, longest first.
var arabicPrefixes = []string{"وال", "فال", "بال", "كال", "ولل", "لل", "وب", "ول", "فب", "فل", "ال", "و", "ف", "ب", "ل"}

// arabicStems answers word and each word left once one of arabicPrefixes is taken off its start, so
// a rule over a word reads it with its article or a particle joined to it as well.
func arabicStems(word string) []string {
	stems := []string{word}
	for _, prefix := range arabicPrefixes {
		if stem, ok := strings.CutPrefix(word, prefix); ok && utf8.RuneCountInString(stem) > 1 {
			stems = append(stems, stem)
		}
	}
	return stems
}

// arabicImperatives are the imperatives a page would say to the reader, which take the reader's
// gender (أدخل, أدخلي): an instruction is يرجى with a verbal noun instead (#667 decision 3).
var arabicImperatives = []string{"أدخل", "اختر", "انقر", "اضغط", "احفظ", "احذف", "أضف", "اكتب", "استخدم", "افتح", "أغلق",
	"ارجع", "اذهب", "انتظر", "أعد", "حدد", "امسح", "انسخ", "الصق", "تأكد", "اطلب", "قم", "اتبع", "ألغ", "راجع", "تحقق",
	"اتصل", "جرب", "أنشئ", "اقرأ", "اسمح", "ابحث", "اترك", "أكد", "حاول", "اعرض", "أرسل", "ارفع", "أزل", "انتقل", "عد",
	"اسحب", "ضع", "اجعل", "امنح", "تجاهل", "اقبل", "ارفض", "فعل", "عطل"}

// arabicImperativeBeginsASentence answers the first of arabicImperatives that begins a sentence in
// s, at its start, after a full stop, a question or exclamation mark, a colon, a line break or ثم,
// past any quote, bracket, dash or bold marker, or "" when none does.
func arabicImperativeBeginsASentence(s string) string {
	for _, w := range arabicWords(s) {
		if !slices.Contains(arabicImperatives, w.word) {
			continue
		}
		before := strings.TrimRight(s[:w.at], " \t\"'(«*-")
		last, _ := utf8.DecodeLastRuneInString(before)
		if before == "" || strings.ContainsRune(".!؟:\n…", last) || strings.HasSuffix(before, "ثم") && !isArabicLetter(lastRuneBefore(before, "ثم")) {
			return w.word
		}
	}
	return ""
}

// lastRuneBefore is the rune of s before its suffix.
func lastRuneBefore(s, suffix string) rune {
	r, _ := utf8.DecodeLastRuneInString(strings.TrimSuffix(s, suffix))
	return r
}

func TestArabicImperativeBeginsASentence(t *testing.T) {
	for _, v := range []string{"أدخل الرمز", "أدخل الرمز.", "تم الحفظ. اختر مجموعة.", "هل تم الحفظ؟ انقر هنا", "الخطوة: اكتب اسمًا",
		"افتح الرابط ثم انقر \"حفظ\"", "**احذف** هذا", "(اختر واحدًا)", "تم.\nأدخل الرمز"} {
		assert.NotEmptyf(t, arabicImperativeBeginsASentence(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"يرجى إدخال الرمز.", "يرجى اختيار مجموعة.", "تسجيل الدخول", "حفظ", "حذف هذا الـ client؟",
		"تم حفظ التغييرات.", "أدخلت رمزًا غير صالح.", "يمكنك اختيار مجموعة.", "عدد الـ client: 3", "سجل التدقيق"} {
		assert.Emptyf(t, arabicImperativeBeginsASentence(v), "%q keeps the rule", v)
	}
}

// arabicGenderedWord answers the first word of s that takes the reader's gender whatever the
// sentence (#667 decision 3): أنت, the verbs تريد and ترغب said to the reader, and متأكد, in any of
// their forms, or "" when there is none.
func arabicGenderedWord(s string) string {
	for _, w := range arabicWords(s) {
		for _, stem := range arabicStems(w.word) {
			if stem == "أنت" || strings.Contains(stem, "تريد") || strings.Contains(stem, "ترغب") || strings.Contains(stem, "متأكد") {
				return w.word
			}
		}
	}
	return ""
}

func TestArabicGenderedWord(t *testing.T) {
	for _, v := range []string{"هل أنت متأكد؟", "وأنت", "هل تريد الحذف؟", "إذا كنت ترغبين", "متأكدة من ذلك", "ما تريده"} {
		assert.NotEmptyf(t, arabicGenderedWord(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"حذف هذا الـ client؟", "يمكنك تغييره.", "تم التأكد من العنوان.", "أنتج التطبيق رمزًا", "تأكيد", "حسابك"} {
		assert.Emptyf(t, arabicGenderedWord(v), "%q keeps the rule", v)
	}
}

// arabicOtherNames matches the names #667 decision 4 rejected for a concept the catalog names
// otherwise, as a word with any article or particle joined to it: كلمة السر for كلمة المرور,
// الإيميل for البريد الإلكتروني, كود for رمز, مشرف and أدمن for مسؤول, ولوج for تسجيل الدخول and
// بخطوتين for المصادقة الثنائية.
var arabicOtherNames = regexp.MustCompile(`(?:^|[^\p{Arabic}])(?:وال|بال|لل|ال|و|ب|ل)?(?:كلمة السر|كلمات السر|[إا]يميل|كود|كودات|أكواد|مشرف|مشرفة|مشرفين|مشرفون|[أا]دمن|ولوج|بخطوتين)(?:$|[^\p{Arabic}])`)

func TestArabicOtherNames_MatchesOnlyTheOtherNames(t *testing.T) {
	for _, v := range []string{"كلمة السر", "تغيير كلمة السر.", "الإيميل", "عنوان إيميل", "أدخل الكود", "الكود", "مشرف", "المشرفين",
		"لوحة أدمن", "الولوج", "التحقق بخطوتين", "بالكود."} {
		assert.NotEmptyf(t, arabicOtherNames.FindString(v), "%q should match", v)
	}
	for _, v := range []string{"كلمة المرور", "البريد الإلكتروني", "رمز التحقق", "رمز لمرة واحدة", "مسؤول", "المسؤولون", "لوحة الإدارة",
		"تسجيل الدخول", "المصادقة الثنائية", "سرية", "ركود"} {
		assert.Emptyf(t, arabicOtherNames.FindString(v), "%q should not match", v)
	}
}

// arabicTouchesLatin answers the first Arabic letter and Latin letter written together in s, in
// either order, or "": a kept English term stands apart, the article reaching it through a tatweel
// and a space (الـ token, never الtoken) (#667 decision 5).
func arabicTouchesLatin(s string) string {
	latin := func(r rune) bool { return r < utf8.RuneSelf && unicode.IsLetter(r) }
	var previous rune
	for _, r := range s {
		if isArabicLetter(previous) && latin(r) || latin(previous) && isArabicLetter(r) {
			return string([]rune{previous, r})
		}
		previous = r
	}
	return ""
}

func TestArabicTouchesLatin(t *testing.T) {
	for _, v := range []string{"الtoken", "بscope", "حذف هذا الtoken؟", "tokenجديد"} {
		assert.NotEmptyf(t, arabicTouchesLatin(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"الـ token", "للـ token", "بالـ scope", "لـ token", "token جديد", "الـ authorization code flow",
		"Scopes", "الرمز: {{.code}}", "Sign in"} {
		assert.Emptyf(t, arabicTouchesLatin(v), "%q keeps the rule", v)
	}
}

// tatweelParticles are the article and particles a tatweel may end, before a kept English term.
var tatweelParticles = []string{"ال", "لل", "بال", "وال", "فال", "كال", "ولل", "ل", "ب", "ك", "و", "ف", "وب", "ول"}

// strayTatweel answers the first tatweel in s, with what stands around it, that does not end one of
// tatweelParticles written as a word of its own and stand before a space, as in الـ token: a
// tatweel is never written to stretch a word (#667 decision 5).
func strayTatweel(s string) string {
	for i, r := range s {
		if r != 'ـ' {
			continue
		}
		start := i
		for start > 0 {
			before, size := utf8.DecodeLastRuneInString(s[:start])
			if !isArabicLetter(before) {
				break
			}
			start -= size
		}
		if !slices.Contains(tatweelParticles, s[start:i]) || !strings.HasPrefix(s[i+len("ـ"):], " ") {
			end := min(len(s), i+len("ـ")+8)
			for !utf8.ValidString(s[start:end]) {
				end--
			}
			return s[start:end]
		}
	}
	return ""
}

func TestStrayTatweel(t *testing.T) {
	for _, v := range []string{"مرحـبا", "الـtoken", "الـــ token", "حـذف", "ـ token", "عن الـ", "مسؤولـ token"} {
		assert.NotEmptyf(t, strayTatweel(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"الـ token", "للـ token", "بالـ scope", "لـ token", "والـ scope", "حذف هذا الـ token؟", "مرحبًا"} {
		assert.Emptyf(t, strayTatweel(v), "%q keeps the rule", v)
	}
}

// writesEasternDigit reports whether s holds an Arabic-Indic digit (٠ to ٩) or a Persian one (۰ to
// ۹): digits are Western (#667 decision 6).
func writesEasternDigit(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= '٠' && r <= '٩' || r >= '۰' && r <= '۹' })
}

func TestWritesEasternDigit(t *testing.T) {
	for _, v := range []string{"قبل ٣ دقائق", "٢٤/١٠/٢٠٢٦", "۵ دقائق", "٠"} {
		assert.Truef(t, writesEasternDigit(v), "%q writes an Eastern digit", v)
	}
	for _, v := range []string{"قبل 3 دقائق", "24/10/2026 16:05", "حفظ"} {
		assert.Falsef(t, writesEasternDigit(v), "%q does not", v)
	}
}

// latinPunctuationAfterArabic answers the first Latin comma, question mark or semicolon written
// directly after an Arabic letter in s, with the word before it, or "": Arabic writes ، ؟ and ؛
// (#667 decision 10). One inside an address, a number or code stays.
func latinPunctuationAfterArabic(s string) string {
	var previous rune
	for i, r := range s {
		if strings.ContainsRune(",?;", r) && isArabicLetter(previous) {
			return lastWord(s[:i+1])
		}
		previous = r
	}
	return ""
}

func TestLatinPunctuationAfterArabic(t *testing.T) {
	for _, v := range []string{"حرف صغير, حرف كبير", "هل تم الحفظ?", "تم الحفظ; يمكنك المتابعة", "مرحبًا,"} {
		assert.NotEmptyf(t, latinPunctuationAfterArabic(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"حرف صغير، حرف كبير", "حذف هذا الـ client؟", "تم الحفظ؛ يمكنك المتابعة", "query, fragment, form_post",
		"https://acme.example/?a=1;b=2", "1,000", "العنوان: ana@example.com.", "مرحبًا {{name}}،"} {
		assert.Emptyf(t, latinPunctuationAfterArabic(v), "%q keeps the rule", v)
	}
}

// hamzalessSpellings are words of the catalog written without the hamza they take (إلغاء, إعدادات,
// الإلكتروني, إلى, أو and their like), and مسئول, the hamza on its other seat: the catalog writes the
// hamza (#667 decision 10). Each is read with any article or particle joined to it.
var hamzalessSpellings = []string{"الغاء", "اعدادات", "اعداد", "الكتروني", "الكترونية", "الى", "او", "اذا", "اي", "ان", "انه", "انها",
	"الا", "الان", "لان", "انشاء", "ادخال", "ارسال", "اعادة", "ازالة", "اغلاق", "اضافة", "اذن", "اذونات", "اخرى", "اخر", "اول", "اكثر",
	"اقل", "تاكيد", "اصدار", "اجراء", "اجراءات", "امان", "ادارة", "اشعار", "اشعارات", "اسفل", "اعلى", "اعلاه", "ادناه", "اساسي",
	"اسماء", "اصلي", "اخطاء", "خطا", "اعضاء", "يبدا", "تبدا", "اكد", "ايضا", "اقصى", "ادنى", "امر", "مسئول"}

// hamzalessSpelling answers the first word of s spelt as one of hamzalessSpellings, or "".
func hamzalessSpelling(s string) string {
	for _, w := range arabicWords(s) {
		for _, stem := range arabicStems(w.word) {
			if slices.Contains(hamzalessSpellings, stem) {
				return w.word
			}
		}
	}
	return ""
}

func TestHamzalessSpelling(t *testing.T) {
	for _, v := range []string{"الغاء", "الاعدادات", "البريد الالكتروني", "الى الصفحة", "نعم او لا", "اذا تم", "والغاء", "بالاعدادات",
		"الاول", "مسئول", "الان"} {
		assert.NotEmptyf(t, hamzalessSpelling(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"إلغاء", "الإعدادات", "البريد الإلكتروني", "إلى الصفحة", "نعم أو لا", "إذا تم", "الأول", "مسؤول", "الآن",
		"اسم المستخدم", "استخدام", "اختيار", "انتهاء الصلاحية", "اتصال", "كان", "الاسم", "أن", "إن", "الولاية", "ولاية"} {
		assert.Emptyf(t, hamzalessSpelling(v), "%q keeps the rule", v)
	}
}

// egyptianYehSpellings are words written with a dotless final yeh where they take the alef maqsura,
// or the other way round, as Egyptian print writes them: the catalog keeps the two apart (في, الذي,
// التي, حتى, يرجى, متى) (#667 decision 10).
var egyptianYehSpellings = []string{"فى", "الذى", "التى", "حتي", "يرجي", "متي"}

// egyptianYehSpelling answers the first word of s spelt as one of egyptianYehSpellings, or "".
func egyptianYehSpelling(s string) string {
	for _, w := range arabicWords(s) {
		for _, stem := range arabicStems(w.word) {
			if slices.Contains(egyptianYehSpellings, stem) {
				return w.word
			}
		}
	}
	return ""
}

func TestEgyptianYehSpelling(t *testing.T) {
	for _, v := range []string{"فى الصفحة", "الذى", "والتى", "حتي الآن", "يرجي الإدخال", "متي"} {
		assert.NotEmptyf(t, egyptianYehSpelling(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"في الصفحة", "الذي", "والتي", "حتى الآن", "يرجى إدخال الرمز.", "متى", "على", "إلى", "لدى", "ففي"} {
		assert.Emptyf(t, egyptianYehSpelling(v), "%q keeps the rule", v)
	}
}

// writesPresentationForm reports whether s holds an Arabic presentation form, a letter in one of
// its joined shapes (U+FB50 to U+FDFF, U+FE70 to U+FEFF), where the text holds the letter itself
// and the font joins it (#667 decision 10).
func writesPresentationForm(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= 0xFB50 && r <= 0xFDFF || r >= 0xFE70 && r <= 0xFEFF })
}

func TestWritesPresentationForm(t *testing.T) {
	for _, v := range []string{"ﻻ", "ﺣﻔﻆ", "ﷲ", "ﻣﺮﺣﺒﺎ"} {
		assert.Truef(t, writesPresentationForm(v), "%q writes a presentation form", v)
	}
	for _, v := range []string{"لا", "حفظ", "مرحبًا", "Sign in"} {
		assert.Falsef(t, writesPresentationForm(v), "%q does not", v)
	}
}

// writesLookAlike reports whether s holds a Persian or Urdu letter that looks like an Arabic one:
// ی for ي, ک for ك, ہ for ه, ے for ي (#667 decision 10).
func writesLookAlike(s string) bool {
	return strings.ContainsAny(s, "یکہے")
}

func TestWritesLookAlike(t *testing.T) {
	for _, v := range []string{"فی", "کلمة", "الحسابہ", "ے"} {
		assert.Truef(t, writesLookAlike(v), "%q writes a look-alike", v)
	}
	for _, v := range []string{"في", "كلمة", "الحساب", "مرحبًا"} {
		assert.Falsef(t, writesLookAlike(v), "%q does not", v)
	}
}

// writesDirectionControl reports whether s holds a character that sets direction: the marks
// (U+200E, U+200F, U+061C), the embeddings and overrides (U+202A to U+202E) and the isolates (U+2066
// to U+2069). A page's and an email's markup, and the isolation T writes around a value, set it
// (#667 decision 10).
func writesDirectionControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r == 0x200E || r == 0x200F || r == 0x061C || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
	})
}

func TestWritesDirectionControl(t *testing.T) {
	for _, r := range []rune{0x200E, 0x200F, 0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069} {
		assert.Truef(t, writesDirectionControl("حفظ"+string(r)), "U+%04X sets direction", r)
	}
	for _, v := range []string{"حفظ", "الـ client", "مرحبًا {{name}}،", "\u00a0", "\u200b"} {
		assert.Falsef(t, writesDirectionControl(v), "%q does not", v)
	}
}

// isArabicMark reports whether r is a mark written on an Arabic letter: a vowel, the tanween, the
// shadda, the sukun, the superscript alef, a Quranic or extended mark.
func isArabicMark(r rune) bool {
	return r >= 0x0610 && r <= 0x061A || r >= 0x064B && r <= 0x065F || r == 0x0670 || r >= 0x06D6 && r <= 0x06ED || r >= 0x08D3 && r <= 0x08FF
}

// allowedKasratanWords are the exact Arabic defective nouns whose final kasratan (U+064D) is
// allowed by the Arabic mark rule (#1106 decision 7).
var allowedKasratanWords = []string{"جارٍ", "ثوانٍ"}

// strayVowelMark answers the first mark on an Arabic letter in s, with what stands around it, that
// is not the tanween fathatan (U+064B) on the letter before its alef (مرحبًا, never مرحباً) or the
// final kasratan (U+064D) of the exact words جارٍ and ثوانٍ: no other mark is written (#667
// decision 10, #1106 decision 7).
func strayVowelMark(s string) string {
	runes := []rune(s)
	isWordPart := func(r rune) bool { return isArabicLetter(r) || isArabicMark(r) || r == 'ـ' }
	for i, r := range runes {
		if !isArabicMark(r) {
			continue
		}
		if r == 0x064B && i > 0 && isArabicLetter(runes[i-1]) && runes[i-1] != 'ا' && i+1 < len(runes) && runes[i+1] == 'ا' {
			continue
		}
		if r == 0x064D && (i+1 == len(runes) || !isWordPart(runes[i+1])) {
			start := i
			for start > 0 && isWordPart(runes[start-1]) {
				start--
			}
			if slices.Contains(allowedKasratanWords, string(runes[start:i+1])) {
				continue
			}
		}
		return string(runes[max(0, i-3):min(len(runes), i+2)])
	}
	return ""
}

func TestStrayVowelMark(t *testing.T) {
	for _, v := range []string{"مرحباً", "مُرحبا", "معطّل", "مكوَّن", "إلْغاء", "شكرًً", "ًا", "كتابٍ", "ثانٍ", "ماضٍ", "الجارٍ", "ثوانٍا", "جارٍٍ", "جَارٍ", "ٍ"} {
		assert.NotEmptyf(t, strayVowelMark(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"مرحبًا", "حرفًا", "تلقائيًا", "مفعلًا", "سريًا", "معطل", "مكون", "Sign in", "11 يومًا", "جارٍ", "جارٍ الرفع…", "قبل\u00a03\u00a0ثوانٍ"} {
		assert.Emptyf(t, strayVowelMark(v), "%q keeps the rule", v)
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
		"active.ar.toml":      "given_first",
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
		"active.sw.toml":      "given_first",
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
// "、" with no space, Arabic the Arabic comma "،" and a space, and every other built-in language a
// Latin comma and a space (#667 decision 14).
func TestCatalog_ListSeparatorIsTheLanguagesOwn(t *testing.T) {
	want := map[string]string{
		"active.ar.toml":      "، ",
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
		"active.sw.toml":      ", ",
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

// TestCatalog_SentenceSeparatorIsTheLanguagesOwn holds each catalog's sentence separator, what the
// language writes after a sentence, or after a label that ends in its colon, before text that
// follows on the same line: nothing in Japanese and Simplified Chinese, whose full-width "。" and
// "：" carry their own spacing, and a space in every other built-in language (#931 decisions 1 and
// 5). TestCatalog_NoEmptyValues excepts this one key; this roster holds every catalog's exact
// value so an empty value in any other language, or a stray space in Japanese or Simplified
// Chinese, still fails.
func TestCatalog_SentenceSeparatorIsTheLanguagesOwn(t *testing.T) {
	want := map[string]string{
		"active.ar.toml":      " ",
		"active.de.toml":      " ",
		"active.en.toml":      " ",
		"active.es.toml":      " ",
		"active.fr.toml":      " ",
		"active.hi.toml":      " ",
		"active.id.toml":      " ",
		"active.it.toml":      " ",
		"active.ja.toml":      "",
		"active.ko.toml":      " ",
		"active.pl.toml":      " ",
		"active.pt-BR.toml":   " ",
		"active.ru.toml":      " ",
		"active.sw.toml":      " ",
		"active.zh-Hans.toml": "",
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(want)), catalogNames(t), "every built-in catalog has its separator here")
	for _, name := range catalogNames(t) {
		got, ok := loadCatalogFlat(t, name)["common.sentence_separator"]
		if assert.Truef(t, ok, "%s carries no common.sentence_separator", name) {
			assert.Equalf(t, want[name], got, "%s: common.sentence_separator", name)
		}
	}
}

// TestCatalog_DecimalSeparatorIsTheLanguagesOwn holds each catalog's decimal separator for numbers
// formatted with Western digits: a comma in German, Spanish, French, Indonesian, Italian, Polish,
// Brazilian Portuguese and Russian, and a dot in every other built-in language (#1282).
func TestCatalog_DecimalSeparatorIsTheLanguagesOwn(t *testing.T) {
	want := map[string]string{
		"active.ar.toml":      ".",
		"active.de.toml":      ",",
		"active.en.toml":      ".",
		"active.es.toml":      ",",
		"active.fr.toml":      ",",
		"active.hi.toml":      ".",
		"active.id.toml":      ",",
		"active.it.toml":      ",",
		"active.ja.toml":      ".",
		"active.ko.toml":      ".",
		"active.pl.toml":      ",",
		"active.pt-BR.toml":   ",",
		"active.ru.toml":      ",",
		"active.sw.toml":      ".",
		"active.zh-Hans.toml": ".",
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(want)), catalogNames(t), "every built-in catalog has its decimal separator here")
	for _, name := range catalogNames(t) {
		got, ok := loadCatalogFlat(t, name)["common.decimal_separator"]
		if assert.Truef(t, ok, "%s carries no common.decimal_separator", name) {
			assert.Equalf(t, want[name], got, "%s: common.decimal_separator", name)
		}
	}
}

// TestCatalog_FileSizeUnitsAreTheLanguagesOwn holds each catalog's binary file-size unit patterns
// (common.file_size.{b,kb,mb,gb}) to each language's own unit spelling, spacing and word order
// (#1282).
func TestCatalog_FileSizeUnitsAreTheLanguagesOwn(t *testing.T) {
	standard := map[string]string{
		"common.file_size.b":  "{{.value}} B",
		"common.file_size.kb": "{{.value}} KB",
		"common.file_size.mb": "{{.value}} MB",
		"common.file_size.gb": "{{.value}} GB",
	}
	want := map[string]map[string]string{
		"active.ar.toml": {
			"common.file_size.b":  "{{.value}} بايت",
			"common.file_size.kb": "{{.value}} كيلوبايت",
			"common.file_size.mb": "{{.value}} ميغابايت",
			"common.file_size.gb": "{{.value}} غيغابايت",
		},
		"active.de.toml": standard,
		"active.en.toml": standard,
		"active.es.toml": standard,
		"active.fr.toml": {
			"common.file_size.b":  "{{.value}} o",
			"common.file_size.kb": "{{.value}} Ko",
			"common.file_size.mb": "{{.value}} Mo",
			"common.file_size.gb": "{{.value}} Go",
		},
		"active.hi.toml": standard,
		"active.id.toml": standard,
		"active.it.toml": standard,
		"active.ja.toml": standard,
		"active.ko.toml": {
			"common.file_size.b":  "{{.value}}B",
			"common.file_size.kb": "{{.value}}KB",
			"common.file_size.mb": "{{.value}}MB",
			"common.file_size.gb": "{{.value}}GB",
		},
		"active.pl.toml":    standard,
		"active.pt-BR.toml": standard,
		"active.ru.toml": {
			"common.file_size.b":  "{{.value}} Б",
			"common.file_size.kb": "{{.value}} КБ",
			"common.file_size.mb": "{{.value}} МБ",
			"common.file_size.gb": "{{.value}} ГБ",
		},
		"active.sw.toml": {
			"common.file_size.b":  "B {{.value}}",
			"common.file_size.kb": "KB {{.value}}",
			"common.file_size.mb": "MB {{.value}}",
			"common.file_size.gb": "GB {{.value}}",
		},
		"active.zh-Hans.toml": standard,
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(want)), catalogNames(t), "every built-in catalog has its file-size units here")
	for _, name := range catalogNames(t) {
		catalog := loadCatalogFlat(t, name)
		for key, expected := range want[name] {
			got, ok := catalog[key]
			if assert.Truef(t, ok, "%s carries no %s", name, key) {
				assert.Equalf(t, expected, got, "%s: %s", name, key)
			}
		}
	}
}

// TestCatalog_AuditLogViewerRowLabelsEndInTheLanguagesColon holds the audit log viewer's three
// row labels to each language's own colon (a no-break space before ":" in French, the full-width
// "：" in Japanese and Simplified Chinese, and ":" in every other built-in language), while
// keeping col_request_id bare for the filter field (#931 decision 8).
func TestCatalog_AuditLogViewerRowLabelsEndInTheLanguagesColon(t *testing.T) {
	wantColon := map[string]string{
		"active.ar.toml":      ":",
		"active.de.toml":      ":",
		"active.en.toml":      ":",
		"active.es.toml":      ":",
		"active.fr.toml":      "\u00a0:",
		"active.hi.toml":      ":",
		"active.id.toml":      ":",
		"active.it.toml":      ":",
		"active.ja.toml":      "：",
		"active.ko.toml":      ":",
		"active.pl.toml":      ":",
		"active.pt-BR.toml":   ":",
		"active.ru.toml":      ":",
		"active.sw.toml":      ":",
		"active.zh-Hans.toml": "：",
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(wantColon)), catalogNames(t), "every built-in catalog has its colon here")

	rowKeys := []string{
		"adminconsole.admin_settings.audit_log_viewer.row_request_id",
		"adminconsole.admin_settings.audit_log_viewer.row_user",
		"adminconsole.admin_settings.audit_log_viewer.row_acted_by",
	}
	for _, name := range catalogNames(t) {
		m := loadCatalogFlat(t, name)
		colReq, ok := m["adminconsole.admin_settings.audit_log_viewer.col_request_id"]
		if assert.Truef(t, ok, "%s carries no col_request_id", name) {
			assert.Falsef(t, strings.HasSuffix(colReq, ":") || strings.HasSuffix(colReq, "："),
				"%s: col_request_id %q must stay bare for the filter field", name, colReq)
		}
		colon := wantColon[name]
		for _, key := range rowKeys {
			got, ok := m[key]
			if !assert.Truef(t, ok, "%s carries no %s", name, key) {
				continue
			}
			assert.Truef(t, strings.HasSuffix(got, colon), "%s: %s = %q should end with %q", name, key, got, colon)
			if colon == ":" {
				stem := strings.TrimSuffix(got, ":")
				assert.Falsef(t, strings.HasSuffix(stem, " ") || strings.HasSuffix(stem, "\u00a0"),
					"%s: %s = %q should not put a space before the colon", name, key, got)
			}
		}
		assert.Equalf(t, colReq+colon, m["adminconsole.admin_settings.audit_log_viewer.row_request_id"],
			"%s: row_request_id should be col_request_id with the language's colon", name)
	}

	// Pin the exact wording in English, French, Japanese, and Simplified Chinese so capitals and
	// punctuation match the agreement (#931 decision 8).
	exact := map[string]map[string]string{
		"active.en.toml": {
			"adminconsole.admin_settings.audit_log_viewer.col_request_id": "Request ID",
			"adminconsole.admin_settings.audit_log_viewer.row_request_id": "Request ID:",
			"adminconsole.admin_settings.audit_log_viewer.row_user":       "User:",
			"adminconsole.admin_settings.audit_log_viewer.row_acted_by":   "Acted by:",
		},
		"active.fr.toml": {
			"adminconsole.admin_settings.audit_log_viewer.col_request_id": "Identifiant de demande",
			"adminconsole.admin_settings.audit_log_viewer.row_request_id": "Identifiant de demande\u00a0:",
			"adminconsole.admin_settings.audit_log_viewer.row_user":       "Utilisateur\u00a0:",
			"adminconsole.admin_settings.audit_log_viewer.row_acted_by":   "Effectué par\u00a0:",
		},
		"active.ja.toml": {
			"adminconsole.admin_settings.audit_log_viewer.col_request_id": "リクエスト ID",
			"adminconsole.admin_settings.audit_log_viewer.row_request_id": "リクエスト ID：",
			"adminconsole.admin_settings.audit_log_viewer.row_user":       "ユーザー：",
			"adminconsole.admin_settings.audit_log_viewer.row_acted_by":   "実行者：",
		},
		"active.zh-Hans.toml": {
			"adminconsole.admin_settings.audit_log_viewer.col_request_id": "请求 ID",
			"adminconsole.admin_settings.audit_log_viewer.row_request_id": "请求 ID：",
			"adminconsole.admin_settings.audit_log_viewer.row_user":       "用户：",
			"adminconsole.admin_settings.audit_log_viewer.row_acted_by":   "操作者：",
		},
	}
	for name, entries := range exact {
		m := loadCatalogFlat(t, name)
		for key, wantVal := range entries {
			assert.Equalf(t, wantVal, m[key], "%s: %s", name, key)
		}
	}
}

// TestCatalog_FrenchEndsAColonTerminatedEntryWithANoBreakSpace pins the five keys fixed in #1006
// and requires every colon-terminated entry in active.fr.toml to end with a U+00A0 NO-BREAK SPACE
// before ":", matching the typography rule active.fr.toml states at the top of the file so a line
// that wraps cannot orphan the colon onto the next line. Any trailing bare colon, ASCII space, or
// other space before ":" is caught here rather than by a French reader.
func TestCatalog_FrenchEndsAColonTerminatedEntryWithANoBreakSpace(t *testing.T) {
	const noBreakColon = "\u00a0:"
	keys := []string{
		"account.register.legal_documents",
		"reset_password.return_to_app_body",
	}
	m := loadCatalogFlat(t, "active.fr.toml")
	for _, key := range keys {
		got, ok := m[key]
		if !assert.Truef(t, ok, "active.fr.toml carries no %s", key) {
			continue
		}
		assert.Truef(t, strings.HasSuffix(got, noBreakColon),
			"active.fr.toml: %s = %q should end with a no-break space and a colon", key, got)
	}
	for key, got := range m {
		if strings.HasSuffix(got, ":") {
			assert.Truef(t, strings.HasSuffix(got, noBreakColon),
				"active.fr.toml: %s = %q should end with a no-break space and a colon", key, got)
		}
	}
}

// TestCatalog_MergedParagraphsKeepTheirLanguagesSentenceJoin holds the fixed-sentence paragraphs
// merged into single catalog entries (#931 decision 2) to their full wording with each language's
// own internal join — no space after 。 in Japanese and Simplified Chinese, and a single space
// after . in English — so a stray space at the join or a dropped second sentence fails
// independently of common.sentence_separator.
func TestCatalog_MergedParagraphsKeepTheirLanguagesSentenceJoin(t *testing.T) {
	exact := map[string]map[string]string{
		"active.en.toml": {
			"password_rules.nist_guidance":                          "A few unrelated words make a long password that's easy to remember. Common passwords, and the account's email address or the app's name, are refused.",
			"adminconsole.admin_users.details.setup_email_not_sent": "The setup email couldn't be sent, so the user can't sign in yet. Set a password for them on the Authentication tab.",
		},
		"active.ja.toml": {
			"password_rules.nist_guidance":                          "関連のない単語をいくつか組み合わせると、覚えやすく長いパスワードになります。よく使われるパスワード、アカウントのメールアドレス、アプリケーション名は使用できません。",
			"adminconsole.admin_users.details.setup_email_not_sent": "設定用のメールを送信できなかったため、ユーザーはまだログインできません。「認証」タブでユーザーのパスワードを設定してください。",
		},
		"active.zh-Hans.toml": {
			"password_rules.nist_guidance":                          "把几个互不相关的词组合起来，就能得到一个又长又好记的密码。不能使用常见密码、账户的电子邮件地址或应用的名称。",
			"adminconsole.admin_users.details.setup_email_not_sent": "无法发送设置电子邮件，因此该用户暂时无法登录。请在“认证”标签页中为其设置密码。",
		},
	}
	for name, entries := range exact {
		m := loadCatalogFlat(t, name)
		for key, wantVal := range entries {
			assert.Equalf(t, wantVal, m[key], "%s: %s", name, key)
		}
	}
}

// Check 2 (Tier 1 preservation), Check 3 (per-language rejected words), Check 4 (French, Italian
// and Japanese typography) and Check 5 (Tier 2 Latin client/token refusal) hold the cross-language
// terminology policy documented in docs/development/i18n.md (#1106).

type tier1PhraseMatcher struct {
	name string
	en   *regexp.Regexp
	tr   *regexp.Regexp
}

func compileTier1Phrases(phrases []string) []tier1PhraseMatcher {
	out := make([]tier1PhraseMatcher, 0, len(phrases))
	for _, phrase := range phrases {
		words := strings.FieldsFunc(phrase, func(r rune) bool { return r == ' ' || r == '-' })
		for i, w := range words {
			words[i] = regexp.QuoteMeta(w)
		}
		joined := strings.Join(words, `[ -]+`)
		out = append(out, tier1PhraseMatcher{
			name: phrase,
			en:   regexp.MustCompile(`(?i)\b` + joined + `s?\b`),
			tr:   regexp.MustCompile(`(?i)\b` + joined + `(?:['’-]?\p{Latin}+)?(?:$|[^A-Za-z0-9_])`),
		})
	}
	return out
}

// tier1Phrases is the locked list of OAuth2/OIDC protocol phrases kept in English across all 14
// translations (#1106 decision 2, #1194).
var tier1Phrases = compileTier1Phrases([]string{
	"authorization code",
	"authorization code flow",
	"authorization code with PKCE",
	"client credentials",
	"implicit flow",
	"access token",
	"ID token",
	"refresh token",
	"logout token",
	"scope",
	"claim",
	"issuer",
	"subject",
	"redirect URI",
	"back-channel logout",
	"client secret",
	"endpoint",
	"loopback",
})

// tier1PhraseExemptions exempts entries where "subject" names an email's subject line (or where
// "claim" is used as an ordinary word) rather than an OIDC protocol term.
var tier1PhraseExemptions = map[string][]string{
	"adminconsole.email_templates.editor.field_subject":   {"subject"},
	"adminconsole.email_templates.editor.preview_subject": {"subject"},
	"handler.email_template.placeholder_not_in_subject":   {"subject"},
	"handler.email_template.subject_not_one_line":         {"subject"},
	"handler.email_template.subject_required":             {"subject"},
	"handler.email_template.subject_too_long":             {"subject"},
}

type tier1LiteralMatcher struct {
	literal string
	re      *regexp.Regexp
}

func compileTier1Literals(literals []string) []tier1LiteralMatcher {
	out := make([]tier1LiteralMatcher, 0, len(literals))
	for _, lit := range literals {
		var pattern string
		switch {
		case strings.HasSuffix(lit, "/"):
			pattern = `(?:^|[^A-Za-z0-9_/])` + regexp.QuoteMeta(lit)
		case strings.HasPrefix(lit, "/"):
			pattern = `(?:^|[^A-Za-z0-9_/])` + regexp.QuoteMeta(lit) + `(?:$|[^A-Za-z0-9_/-])`
		default:
			pattern = `(?:^|[^A-Za-z0-9_])` + regexp.QuoteMeta(lit) + `(?:$|[^A-Za-z0-9_])`
		}
		out = append(out, tier1LiteralMatcher{
			literal: lit,
			re:      regexp.MustCompile(pattern),
		})
	}
	return out
}

// tier1Literals holds protocol identifiers, standards references and technical literals that
// cannot be read as ordinary English words and must stay verbatim in every translation. One-word
// literals that are also ordinary words (query, fragment, code, token, state, error, picture,
// email, profile) are not held in prose, only in protocol parameter assignments and contextual
// protocol rules (tier1ContextualRules); authserver:* scopes are held separately by
// TestCatalog_TranslationsNameTheAuthServerScopesEnglishNames.
var tier1Literals = compileTier1Literals([]string{
	"client_id",
	"redirect_uri",
	"response_mode",
	"form_post",
	"offline_access",
	"prompt=consent",
	"sid",
	"iss",
	"sub",
	"email_verified",
	"phone_number_verified",
	"zoneinfo",
	"locale",
	"client_secret_basic",
	"client_secret_post",
	"id_token token",
	"id_token",
	"error_description",
	"/userinfo",
	"/connect/register",
	"/legal/",
	"RFC 6749",
	"RFC 7591",
	"RFC 3986",
	"NIST SP 800-63B",
	"WCAG 2.2",
	"PEM",
	"ASN.1 DER",
	"JWK",
	"WOFF2",
	"SMTP",
	"STARTTLS",
	"SSL/TLS",
	"CORS",
	"OpenAPI",
	"JSON",
	"Markdown",
	"HTML",
	"CSS",
	"stderr",
	"base64",
	"Turnstile",
	"Cloudflare",
	"MCP",
	"OAuth 2.1",
	"OAuth2",
	"OpenID Connect",
	"DPoP",
	"PKCE",
	"ACR",
	"ROPC",
	"Resource Owner Password Credentials",
	"PLAIN",
	"LOGIN",
	"CRAM-MD5",
	"audit_logs",
	"GOIABADA_AUTHSERVER_BRAND_SAFE_MODE",
	"goiabada-authserver recover --disable-turnstile",
	"GET /api/v1/account/otp/enrollment",
})

type tier1ContextualRule struct {
	en              *regexp.Regexp
	require         []tier1LiteralMatcher
	stripBeforeWord *regexp.Regexp
}

var (
	tier1ParamAssignment = regexp.MustCompile(`\b[a-z][a-z0-9_]*=[A-Za-z0-9_.-]+\b`)
	tier1CamelCaseIdent  = regexp.MustCompile(`\b[a-z]+[A-Z][A-Za-z0-9]*\b`)
	tier1URLStrip        = regexp.MustCompile(`https?://[^\s\p{Z}<>«»"'()\[\]]+`)

	// tier1ContextualRules holds contextual Tier 1 requirements recognized from the English source
	// when the global phrase or literal lists cannot apply: one-word literals (query, fragment,
	// code, state, error, token, now, email, profile) when English uses them as protocol or API
	// values rather than ordinary prose, and English's possessive "client's secret" form of
	// "client secret" (#1106, #1194).
	tier1ContextualRules = []tier1ContextualRule{
		{
			en:      regexp.MustCompile(`\bquery,\s*fragment,\s*form_post\b`),
			require: compileTier1Literals([]string{"query", "fragment", "form_post"}),
		},
		{
			en:      regexp.MustCompile(`\bcode,\s*state,\s*error,\s*error_description\s+and\s+iss\b`),
			require: compileTier1Literals([]string{"code", "state", "error", "error_description", "iss"}),
		},
		{
			en:              regexp.MustCompile(`\btoken\s+and\s+id_token token\b`),
			require:         compileTier1Literals([]string{"token"}),
			stripBeforeWord: regexp.MustCompile(`(?i)\b(?:id_token\s+token|access[ -]+tokens?)\b`),
		},
		{
			en:      regexp.MustCompile(`must be "now" or "email"`),
			require: compileTier1Literals([]string{"now", "email"}),
		},
		{
			en:      regexp.MustCompile(`\b[Cc]laims\s+such\s+as\s+email\s+or\s+profile\b`),
			require: compileTier1Literals([]string{"email", "profile"}),
		},
		{
			en: regexp.MustCompile(`(?i)\bclient['’]s\s+secrets?\b`),
			require: []tier1LiteralMatcher{
				{
					literal: "client secret",
					re:      regexp.MustCompile(`(?i)\bclient(?:[ -]+|['’]s\s+)secret(?:['’-]?\p{Latin}+)?(?:$|[^A-Za-z0-9_])`),
				},
			},
		},
	}
)

func matchExactProtocolToken(text, tok string, forbidTrailingHyphen bool) bool {
	end := `(?:$|[^A-Za-z0-9_])`
	if forbidTrailingHyphen {
		end = `(?:$|[^A-Za-z0-9_-])`
	}
	re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_])` + regexp.QuoteMeta(tok) + end)
	return re.MatchString(text)
}

// missingTier1Terms returns the Tier 1 phrases, protocol literals, parameter assignments, JSON
// field names and contextual protocol terms present in english that are missing from translated
// for key.
func missingTier1Terms(key, english, translated string) []string {
	cleanEn := catalogPlaceholder.ReplaceAllString(english, " ")
	cleanTr := catalogPlaceholder.ReplaceAllString(translated, " ")
	exempt := tier1PhraseExemptions[key]

	var missing []string
	addMissing := func(term string) {
		if !slices.Contains(missing, term) {
			missing = append(missing, term)
		}
	}

	for _, p := range tier1Phrases {
		if slices.Contains(exempt, p.name) {
			continue
		}
		if p.en.MatchString(cleanEn) && !p.tr.MatchString(cleanTr) {
			addMissing(p.name)
		}
	}
	for _, l := range tier1Literals {
		if l.re.MatchString(cleanEn) && !l.re.MatchString(cleanTr) {
			addMissing(l.literal)
		}
	}
	noURLEn := tier1URLStrip.ReplaceAllString(cleanEn, " ")
	noURLTr := tier1URLStrip.ReplaceAllString(cleanTr, " ")
	for _, param := range tier1ParamAssignment.FindAllString(noURLEn, -1) {
		if !matchExactProtocolToken(noURLTr, param, true) {
			addMissing(param)
		}
	}
	for _, field := range tier1CamelCaseIdent.FindAllString(noURLEn, -1) {
		if !matchExactProtocolToken(noURLTr, field, false) {
			addMissing(field)
		}
	}
	for _, rule := range tier1ContextualRules {
		if !rule.en.MatchString(cleanEn) {
			continue
		}
		target := cleanTr
		if rule.stripBeforeWord != nil {
			target = rule.stripBeforeWord.ReplaceAllString(target, " ")
		}
		for _, l := range rule.require {
			if !l.re.MatchString(target) {
				addMissing(l.literal)
			}
		}
	}
	return missing
}

// TestCatalog_Tier1TermsPreserved holds every built-in catalog to the Tier 1 OAuth2/OIDC
// protocol phrases and exact protocol literals present in English (docs/development/i18n.md).
func TestCatalog_Tier1TermsPreserved(t *testing.T) {
	en := loadCatalogFlat(t, "active.en.toml")
	var enTerms int
	matchedContextual := make([]bool, len(tier1ContextualRules))
	for key, val := range en {
		clean := catalogPlaceholder.ReplaceAllString(val, " ")
		for _, p := range tier1Phrases {
			if !slices.Contains(tier1PhraseExemptions[key], p.name) && p.en.MatchString(clean) {
				enTerms++
			}
		}
		for _, l := range tier1Literals {
			if l.re.MatchString(clean) {
				enTerms++
			}
		}
		for i, rule := range tier1ContextualRules {
			if rule.en.MatchString(clean) {
				matchedContextual[i] = true
			}
		}
	}
	require.NotZero(t, enTerms, "active.en.toml holds no Tier 1 term, so this check held nothing")
	for i, matched := range matchedContextual {
		require.Truef(t, matched, "tier1ContextualRules[%d] (%s) matched no entry in active.en.toml", i, tier1ContextualRules[i].en)
	}

	for _, name := range catalogNames(t) {
		t.Run(name, func(t *testing.T) {
			for key, val := range loadCatalogFlat(t, name) {
				enVal := englishFor(en, key)
				if enVal == "" {
					continue
				}
				missing := missingTier1Terms(key, enVal, val)
				assert.Emptyf(t, missing, "%s: %q is missing Tier 1 term(s) %v (English: %q; got: %q)", name, key, missing, enVal, val)
			}
		})
	}
}

func TestMissingTier1Terms(t *testing.T) {
	t.Run("phrases preserved across case, hyphenation and language endings", func(t *testing.T) {
		for _, tc := range []struct {
			name, key, en, tr string
		}{
			{"German hyphenated plural", "k", "Offline refresh tokens are revoked.", "Offline-Refresh-Tokens werden widerrufen."},
			{"German hyphenated flow", "k", "Enable the authorization code flow.", "Aktivieren Sie den Authorization-Code-Flow."},
			{"German Title Case flow with PKCE", "adminconsole.admin_clients.oauth2_flows.auth_code_label", "Authorization code with PKCE", "Authorization Code with PKCE"},
			{"Swahili bare authorization code", "adminconsole.admin_clients.oauth2_flows.pkce_hint", "PKCE stops an intercepted authorization code from being redeemed by anyone else.", "PKCE huzuia authorization code iliyonaswa isitumiwe na mtu mwingine yeyote."},
			{"Swahili plural authorization codes", "adminconsole.admin_clients.authentication.modal.confidential_to_public", "Its refresh tokens and authorization codes will be revoked.", "Refresh tokens zake na authorization codes zitabatilishwa."},
			{"Swahili one-time code stays localizable", "auth.otp.code_label", "One-time code", "Msimbo wa mara moja"},
			{"English possessive client secret notice", "adminconsole.admin_clients.authentication.secret_manage_only",
				"Only an administrator holding authserver:manage can read or replace this client's secret.",
				"Only an administrator holding authserver:manage can read or replace this client's secret."},
			{"German Client-Secret in possessive notice", "adminconsole.admin_clients.authentication.secret_manage_only",
				"Only an administrator holding authserver:manage can read or replace this client's secret.",
				"Nur die Administration mit authserver:manage kann das Client-Secret dieses Clients lesen oder ersetzen."},
			{"Swahili client secret in possessive notice", "adminconsole.admin_clients.authentication.secret_manage_only",
				"Only an administrator holding authserver:manage can read or replace this client's secret.",
				"Ni msimamizi mwenye authserver:manage pekee anayeweza kusoma au kubadilisha client secret ya mteja huyu."},
			{"Korean client secret with attached particle", "adminconsole.admin_clients.authentication.secret_manage_only",
				"Only an administrator holding authserver:manage can read or replace this client's secret.",
				"authserver:manage 권한이 있는 관리자만 이 클라이언트의 client secret을 확인하거나 교체할 수 있습니다."},
			{"Swahili email au profile in client token tooltip", "adminconsole.admin_clients.tokens.include_oidc_in_access_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile email au profile, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo."},
			{"Korean email and profile with attached particle", "adminconsole.admin_clients.tokens.include_oidc_in_access_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"토큰에 부여된 scope에 따른 email이나 profile 같은 claim입니다. 포함하지 않으면 리소스 서버가 /userinfo에서 읽습니다."},
			{"Reordered profile and email in global token tooltip", "adminconsole.admin_settings.tokens.include_oidc_in_access_token_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile profile au email, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo."},
			{"Ordinary profile and email prose stays localizable", "adminconsole.welcome.account_card_body",
				"Change your profile, email, password and two-factor authentication.",
				"Badilisha wasifu wako, barua pepe, nenosiri na uthibitishaji wa hatua mbili."},
			{"Ordinary secret prose stays localizable", "adminconsole.admin_clients.authentication.generate_link",
				"Generate a new secret",
				"Tengeneza siri mpya"},
			{"German hyphenated logout tokens", "adminconsole.admin_clients.backchannel_logout.clear_only_notice", "Can send back-channel logout tokens.", "Kann Back-Channel-Logout-Tokens senden."},
			{"Polish plural logout tokens", "adminconsole.admin_clients.backchannel_logout.clear_only_notice", "Can send back-channel logout tokens.", "Może wysyłać back-channel logout tokeny."},
			{"Polish apostrophe plural", "k", "Requested scopes are shown.", "Żądane scope'y są widoczne."},
			{"Polish curly apostrophe plural", "k", "Requested scopes are shown.", "Żądane scope’y są widoczne."},
			{"Polish genitive plural with diacritic", "k", "Requested scopes are shown.", "Lista scope'ów."},
			{"Polish instrumental plural", "k", "Revokes refresh tokens.", "Unieważnia refresh tokenami."},
			{"Polish genitive client secret", "k", "Rotate the client secret.", "Obróć client secretu."},
			{"Japanese particle attached", "k", "Add a redirect URI.", "redirect URIを追加します。"},
			{"Indonesian suffix", "k", "Its refresh token expires.", "Refresh token-nya kedaluwarsa."},
			{"Hindi issuer_tooltip with localized fragment", "adminconsole.admin_settings.general.issuer_tooltip",
				"The iss claim of every token and the issuer in the discovery document: an https URL with no query, fragment or user info, or the auth server's base URL.",
				"प्रत्येक टोकन का iss claim और डिस्कवरी दस्तावेज़ में issuer: बिना क्वेरी, फ़्रैगमेंट या यूज़र जानकारी वाला https URL, या ऑथ सर्वर का बेस URL।"},
			{"Surface A one-time code not held in prose", "auth.otp.title", "Enter the code", "أدخل الرمز"},
			{"Email subject key exempts subject", "adminconsole.email_templates.editor.field_subject", "Subject", "Betreff"},
			{"Handler email subject key exempts subject", "handler.email_template.subject_required", "Subject is required.", "L’objet est requis."},
			{"Placeholder does not trigger phrase", "adminconsole.admin_clients.web_origins.lead", "Calls {{.token_endpoint}}.", "Appelle {{.token_endpoint}}."},
			{"Response mode list with verbatim values", "auth_error.unsupported_response_mode.message",
				"Invalid response_mode parameter. Supported values are: query, fragment, form_post.",
				"अमान्य response_mode पैरामीटर। समर्थित मान हैं: query, fragment, form_post।"},
			{"Response mode assignments preserved verbatim", "auth_error.form_post_unreachable.code.message",
				"response_mode=form_post posts the response to the redirect URI as a form. Use response_mode=query or response_mode=fragment instead.",
				"response_mode=form_post envoie la réponse à la redirect URI. Utilisez response_mode=query ou response_mode=fragment."},
			{"Standards and JSON field names preserved verbatim", "k",
				"Must be valid RFC 3986 syntax; ASN.1 DER format, base64 encoded; supply clientIdentifier from postLogoutRedirectUri.",
				"Muss der Syntax nach RFC 3986 entsprechen; im Format ASN.1 DER, base64-codiert; clientIdentifier aus postLogoutRedirectUri angeben."},
			{"All protocol literals preserved verbatim", "k",
				"Uses client_id, redirect_uri, offline_access, prompt=consent, sid, email_verified, phone_number_verified, zoneinfo, locale, client_secret_basic, client_secret_post, id_token token, id_token, error_description, /userinfo, /connect/register and /legal/.",
				"Nutzt client_id, redirect_uri, offline_access, prompt=consent, sid, email_verified, phone_number_verified, zoneinfo, locale, client_secret_basic, client_secret_post, id_token token, id_token, error_description, /userinfo, /connect/register und /legal/."},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assert.Emptyf(t, missingTier1Terms(tc.key, tc.en, tc.tr), "en=%q tr=%q", tc.en, tc.tr)
			})
		}
	})

	t.Run("missing phrases and respelled literals refused", func(t *testing.T) {
		for _, tc := range []struct {
			name, key, en, tr, wantMissing string
		}{
			{"French localized preposition in flow label", "adminconsole.admin_clients.oauth2_flows.auth_code_label", "Authorization code with PKCE", "Authorization code avec PKCE", "authorization code with PKCE"},
			{"Korean reordered flow label", "adminconsole.admin_clients.oauth2_flows.auth_code_label", "Authorization code with PKCE", "PKCE를 사용하는 authorization code", "authorization code with PKCE"},
			{"Arabic localized preposition in flow label", "adminconsole.admin_clients.oauth2_flows.auth_code_label", "Authorization code with PKCE", "Authorization code مع PKCE", "authorization code with PKCE"},
			{"Swahili localized bare authorization code", "adminconsole.admin_clients.oauth2_flows.pkce_hint", "PKCE stops an intercepted authorization code from being redeemed by anyone else.", "PKCE huzuia msimbo wa uidhinishaji ulionaswa usitumiwe na mtu mwingine yeyote.", "authorization code"},
			{"Swahili localized plural authorization codes", "adminconsole.admin_clients.authentication.modal.confidential_to_public", "Its refresh tokens and authorization codes will be revoked.", "Refresh tokens zake na misimbo ya uidhinishaji vitabatilishwa.", "authorization code"},
			{"Swahili split authorization code flow", "adminconsole.admin_clients.oauth2_flows.auth_code_required", "The admin console's client needs the authorization code flow.", "Mteja wa dashibodi ya usimamizi anahitaji mtiririko wa authorization code.", "authorization code flow"},
			{"Swahili localized client secret in possessive notice", "adminconsole.admin_clients.authentication.secret_manage_only",
				"Only an administrator holding authserver:manage can read or replace this client's secret.",
				"Ni msimamizi mwenye authserver:manage pekee anayeweza kusoma au kubadilisha siri ya mteja huyu.", "client secret"},
			{"Swahili localized barua pepe au wasifu misses email", "adminconsole.admin_clients.tokens.include_oidc_in_access_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile barua pepe au wasifu, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo.", "email"},
			{"Swahili localized barua pepe au wasifu misses profile", "adminconsole.admin_settings.tokens.include_oidc_in_access_token_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile barua pepe au wasifu, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo.", "profile"},
			{"Missing email identifier alone in token tooltip", "adminconsole.admin_clients.tokens.include_oidc_in_access_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile barua pepe au profile, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo.", "email"},
			{"Missing profile identifier alone in token tooltip", "adminconsole.admin_settings.tokens.include_oidc_in_access_token_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile email au wasifu, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo.", "profile"},
			{"Capitalized Email refused in token tooltip", "adminconsole.admin_clients.tokens.include_oidc_in_access_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile Email au profile, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo.", "email"},
			{"Capitalized Profile refused in token tooltip", "adminconsole.admin_settings.tokens.include_oidc_in_access_token_tooltip",
				"Claims such as email or profile, from the scopes the token was granted. Without them, a resource server reads them from /userinfo.",
				"Claims kama vile email au Profile, kutoka kwenye scopes ambazo tokeni ilipewa. Bila hizo, seva ya rasilimali huzisoma kutoka /userinfo.", "profile"},
			{"Indonesian split logout token", "adminconsole.admin_clients.backchannel_logout.clear_confirm_body", "No back-channel logout token will be sent.", "Tidak ada token back-channel logout yang akan dikirim.", "logout token"},
			{"Polish split logout token", "adminconsole.admin_clients.backchannel_logout.clear_only_notice", "Can still send back-channel logout tokens.", "Nadal może wysyłać tokeny back-channel logout.", "logout token"},
			{"French jeton instead of access token", "k", "Revokes access tokens.", "Révoque les jetons d’accès.", "access token"},
			{"Spanish alcances instead of scopes", "k", "Requested scopes.", "Alcances solicitados.", "scope"},
			{"French point de terminaison instead of endpoint", "k", "This endpoint requires JSON.", "Ce point de terminaison exige JSON.", "endpoint"}, //nolint:misspell // "terminaison" is French, not a misspelling of "termination"
			{"Italian uscita back-channel instead of back-channel logout", "k", "Enable back-channel logout.", "Abilita uscita back-channel.", "back-channel logout"},
			{"Polish localized loopback", "k", "Must use a loopback address.", "Musi używać pętli zwrotnej.", "loopback"},
			{"OIDC subject is not exempt", "adminconsole.admin_users.details.field.subject", "Subject", "Sujet", "subject"},
			{"form-post instead of form_post", "auth_error.unsupported_response_mode.message",
				"Invalid response_mode parameter. Supported values are: query, fragment, form_post.",
				"Invalid response_mode parameter. Supported values are: query, fragment, form-post.", "form_post"},
			{"Form_Post wrong case instead of form_post", "auth_error.unsupported_response_mode.message",
				"Invalid response_mode parameter. Supported values are: query, fragment, form_post.",
				"Invalid response_mode parameter. Supported values are: query, fragment, Form_Post.", "form_post"},
			{"Translated query in response_mode list", "auth_error.unsupported_response_mode.message",
				"Invalid response_mode parameter. Supported values are: query, fragment, form_post.",
				"अमान्य response_mode पैरामीटर। समर्थित मान हैं: क्वेरी, फ़्रैगमेंट, form_post।", "query"},
			{"Translated response_mode=query assignment", "auth_error.form_post_unreachable.code.message",
				"Use response_mode=query or response_mode=fragment instead.",
				"Utilisez response_mode=requete ou response_mode=fragment.", "response_mode=query"},
			{"Respelled camelCase JSON field name", "handler.account_logout.client_unresolved",
				"Unable to resolve client from postLogoutRedirectUri; supply clientIdentifier.",
				"Impossible de résoudre le client depuis postLogoutRedirectUri ; fournissez client_identifier.", "clientIdentifier"},
			{"Hyphenated RFC-3986 instead of RFC 3986", "handler.client_redirect_uris.invalid_syntax_no_uri",
				"Redirect URI must be valid RFC 3986 syntax.",
				"Die Redirect-URI muss der RFC-3986-Syntax entsprechen.", "RFC 3986"},
			{"Hyphenated ASN.1-DER instead of ASN.1 DER", "adminconsole.admin_settings.keys.dialog_asn1der_title",
				"Public key in ASN.1 DER format, base64 encoded",
				"Öffentlicher Schlüssel im ASN.1-DER-Format, base64-codiert", "ASN.1 DER"},
			{"Capitalized Base64 instead of base64", "adminconsole.admin_settings.keys.dialog_asn1der_title",
				"Public key in ASN.1 DER format, base64 encoded",
				"Öffentlicher Schlüssel im Format ASN.1 DER, Base64-codiert", "base64"},
			{"Translated reserved query parameter list", "handler.client_redirect_uris.reserved_query_parameter_no_uri",
				"Redirect URI must not use the reserved query parameter {{.parameter}} (code, state, error, error_description and iss are reserved for authorization responses).",
				"Redirect URI must not use {{.parameter}} (kode, state, error, error_description and iss).", "code"},
			{"Missing standalone token response type", "adminconsole.admin_clients.tokens.dpop_required_implicit",
				"The client can't get access tokens: the token and id_token token response types are refused.",
				"Le client ne peut pas obtenir d’access tokens : les types de réponse jeton et id_token token sont refusés.", "token"},
			{"Missing /userinfo literal", "k", "Reads claims from /userinfo.", "Lit les claims depuis le profil.", "/userinfo"},
			{"Respelled client_id literal", "k", "The client_id parameter is missing.", "Der Parameter client-id fehlt.", "client_id"},
			{"Missing prompt=consent literal", "k", "When a client sends prompt=consent.", "Wenn ein Client prompt=login sendet.", "prompt=consent"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := missingTier1Terms(tc.key, tc.en, tc.tr)
				assert.Containsf(t, got, tc.wantMissing, "en=%q tr=%q got=%v", tc.en, tc.tr, got)
			})
		}
	})
}

type rejectedWordRule struct {
	find func(string) string
	hint string
}

var (
	deRejectedWords = regexp.MustCompile(`(?i)\b(?:du|dich|dir|admin-konsolen?|auth-server[sn]?|audit-logs?|einwilligung(?:en)?)\b`)
	esRejectedWords = regexp.MustCompile(`(?i:\balcances?\b)|\b(?:Escriba|Escríbalo|Elija|Restáurelo|Corrija|Seleccione|Retírelo|Vuelva)\b`)
	frRejectedWords = regexp.MustCompile(`(?i)\b(?:jetons?|portées?|points?\s+de\s+terminaison)\b`) //nolint:misspell // "terminaison" is French, not a misspelling of "termination"
	itRejectedWords = regexp.MustCompile(`(?i)\buscita\s+back-channel\b`)

	ptBRRejectedPhrases   = regexp.MustCompile(`(?i)\b(?:console\s+administrativo|autentica[çc][ãa]o\s+de\s+2\s+fatores|escopos?)\b`) //nolint:misspell // "administrativo" is Portuguese, not a misspelling of "administration"
	ptBRQuotedEmailLit    = regexp.MustCompile(`"email"`)
	ptBROIDCEmailClaimLit = regexp.MustCompile(`\b(?:email\s+ou\s+profile|profile\s+ou\s+email)\b`)
	ptBRHyphenlessEmail   = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_-])(emails?)(?:$|[^A-Za-z0-9_-])`)

	ruRejectedWords = regexp.MustCompile(`(?i:сесси[яиюе]\p{Cyrillic}*)|(?:^|[^A-Za-z0-9_])Id(?:$|[^A-Za-z0-9_])`)
)

func findPtBRRejectedWord(s string) string {
	if m := ptBRRejectedPhrases.FindString(s); m != "" {
		return m
	}
	cleaned := catalogPlaceholder.ReplaceAllString(s, " ")
	cleaned = urlPaths.ReplaceAllString(cleaned, " ")
	cleaned = ptBRQuotedEmailLit.ReplaceAllString(cleaned, " ")
	cleaned = ptBROIDCEmailClaimLit.ReplaceAllString(cleaned, " ")
	if m := ptBRHyphenlessEmail.FindStringSubmatch(cleaned); m != nil {
		return m[1]
	}
	return ""
}

func findJaRejectedWord(s string) string {
	if strings.Contains(s, "サインイン") {
		return "サインイン"
	}
	const browser = "ブラウザ"
	for rest := s; ; {
		idx := strings.Index(rest, browser)
		if idx < 0 {
			return ""
		}
		after := rest[idx+len(browser):]
		next, _ := utf8.DecodeRuneInString(after)
		if next != 'ー' {
			return browser
		}
		rest = after
	}
}

var rejectedWordRules = map[string]rejectedWordRule{
	"de":    {find: deRejectedWords.FindString, hint: "German uses Sie, Verwaltungskonsole, Authentifizierungsserver, Audit-Protokoll and Zustimmungen"},
	"es":    {find: esRejectedWords.FindString, hint: "Spanish uses scopes and informal tú imperatives"},
	"fr":    {find: frRejectedWords.FindString, hint: "French uses token, scope and endpoint"},
	"it":    {find: itRejectedWords.FindString, hint: "Italian uses back-channel logout"},
	"pt-BR": {find: findPtBRRejectedWord, hint: "Brazilian Portuguese uses console de administração, Autenticação de dois fatores, scope and e-mail"},
	"ja":    {find: findJaRejectedWord, hint: "Japanese uses ログイン and ブラウザー"},
	"ru":    {find: func(s string) string { return strings.TrimSpace(ruRejectedWords.FindString(s)) }, hint: "Russian uses сеанс and uppercase ID"},
	"zh-Hans": {find: func(s string) string {
		if strings.Contains(s, "已禁用") {
			return "已禁用"
		}
		return ""
	}, hint: "Simplified Chinese uses 已停用"},
}

// TestCatalog_RejectedWords holds every language in rejectedWordRules free of its rejected words
// (#1106 decision 2).
func TestCatalog_RejectedWords(t *testing.T) {
	for _, lang := range slices.Sorted(maps.Keys(rejectedWordRules)) {
		rule := rejectedWordRules[lang]
		name := "active." + lang + ".toml"
		t.Run(name, func(t *testing.T) {
			for key, val := range loadCatalogFlat(t, name) {
				found := rule.find(val)
				assert.Emptyf(t, found, "%s: %q contains rejected wording %q (%q); %s", name, key, found, val, rule.hint)
			}
		})
	}
}

func TestRejectedWords(t *testing.T) {
	cases := []struct {
		lang   string
		reject []string
		allow  []string
	}{
		{
			lang:   "de",
			reject: []string{"bevor du fortfährst", "bittet dich", "hilft dir", "der Admin-Konsole", "eine Admin-Konsolen-Instanz", "auf dem Auth-Server", "des Auth-Servers", "des Audit-Logs", "Audit-Log", "die Einwilligungen", "eine Einwilligung"},
			allow:  []string{"bevor Sie fortfahren", "Verwaltungskonsole", "Authentifizierungsserver", "Audit-Protokoll", "Zustimmungen", "durch", "direkt", "Modul"},
		},
		{
			lang:   "es",
			reject: []string{"son alcances obtenidos", "un alcance", "Escriba el nombre corto.", "Escríbalo tal como aparece.", "Elija uno de los temas.", "Restáurelo para editarlo.", "Corrija la edición.", "Seleccione sus aplicaciones.", "Retírelo en su lugar.", "Vuelva a cargar."},
			allow:  []string{"son scopes obtenidos", "Escribe el nombre corto.", "Elige uno de los temas.", "Restáuralo para editarlo.", "Corrige la edición.", "Dejar que cada usuario elija"},
		},
		{
			lang:   "fr",
			reject: []string{"un jeton d’accès", "les jetons", "des portées obtenues", "la portée", "ce point de terminaison", "les points de terminaison"}, //nolint:misspell // "terminaison" is French, not a misspelling of "termination"
			allow:  []string{"un access token", "les tokens", "des scopes obtenus", "ce endpoint", "les endpoints"},
		},
		{
			lang:   "it",
			reject: []string{"URI di uscita back-channel", "Uscita back-channel"},
			allow:  []string{"back-channel logout URI", "Back-channel logout"},
		},
		{
			lang:   "pt-BR",
			reject: []string{"no console administrativo", "Autenticação de 2 fatores", "dos escopos concedidos", "um escopo", "enviar o email de configuração", "quando o email voltar", "Emails"}, //nolint:misspell // "administrativo" is Portuguese, not a misspelling of "administration"
			allow:  []string{"no console de administração", "Autenticação de dois fatores", "dos scopes concedidos", "enviar o e-mail de configuração", "no claim email_verified", "para {{.email}}", "chame /api/v1/account/email", "Claims como email ou profile", `setPasswordType deve ser "now" ou "email"`},
		},
		{
			lang:   "ja",
			reject: []string{"管理者のサインイン", "ブラウザセッション", "別のブラウザ"},
			allow:  []string{"管理者のログイン", "ブラウザーセッション", "別のブラウザー"},
		},
		{
			lang:   "ru",
			reject: []string{"доступ к его сессиям браузера", "эта сессия", "срок сессии", "Id запроса", "Id пользователя:"},
			allow:  []string{"доступ к сеансам браузера", "этот сеанс", "ID запроса", "ID пользователя:", "brandId", "client_id"},
		},
		{
			lang:   "zh-Hans",
			reject: []string{"此客户端已禁用。"},
			allow:  []string{"此客户端已停用。"},
		},
	}

	seen := make([]string, 0, len(cases))
	for _, tc := range cases {
		seen = append(seen, tc.lang)
		t.Run(tc.lang, func(t *testing.T) {
			rule, ok := rejectedWordRules[tc.lang]
			require.Truef(t, ok, "rejectedWordRules lacks %s", tc.lang)
			for _, v := range tc.reject {
				assert.NotEmptyf(t, rule.find(v), "%s: %q should be rejected", tc.lang, v)
			}
			for _, v := range tc.allow {
				assert.Emptyf(t, rule.find(v), "%s: %q should be allowed", tc.lang, v)
			}
		})
	}
	assert.ElementsMatch(t, slices.Collect(maps.Keys(rejectedWordRules)), seen, "every language in rejectedWordRules has a self-test row")
}

var (
	htmlTagPattern         = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9-]*(?:\s+[^>]*)?>`)
	frenchURLPattern       = regexp.MustCompile(`https?://(?:[^\s\p{Z}<>«»"'()\[\]]*[^\s\p{Z}<>«»"'()\[\].,;:?!])?`)
	frenchHostPortPattern  = regexp.MustCompile(`\b(?:localhost|myapp|app|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+):\d{1,5}\b`)
	frenchSchemePattern    = regexp.MustCompile(`\b(?:https?|data):`)
	frenchIPv6Pattern      = regexp.MustCompile(`\[[0-9A-Fa-f:]+\]`)
	frenchScopePattern     = regexp.MustCompile(`\b(?:authserver:[A-Za-z][A-Za-z0-9_-]*|resource:permission)\b`)
	frenchTimeRatioPattern = regexp.MustCompile(`\b\d+(?:[.,]\d+)?:\d+(?::\d+)?\b`)
)

// stripFrenchNonProse replaces HTML tags, placeholders, URLs, host:port, URI schemes, IPv6
// literals, scope syntax and clock times/ratios with a single non-space placeholder rune so French
// typography checks apply to visible prose alone without hiding adjacent spacing mistakes.
func stripFrenchNonProse(s string) string {
	s = htmlTagPattern.ReplaceAllString(s, "X")
	s = catalogPlaceholder.ReplaceAllString(s, "X")
	s = frenchURLPattern.ReplaceAllString(s, "X")
	s = frenchHostPortPattern.ReplaceAllString(s, "X")
	s = frenchSchemePattern.ReplaceAllString(s, "X")
	s = frenchIPv6Pattern.ReplaceAllString(s, "X")
	s = frenchScopePattern.ReplaceAllString(s, "X")
	s = frenchTimeRatioPattern.ReplaceAllString(s, "X")
	return s
}

// frenchTypographyError reports the first French typography violation in visible prose: a straight
// apostrophe (') where French writes curly ’; or a missing space, ordinary ASCII space or U+202F
// where French requires exactly U+00A0 NO-BREAK SPACE before `: ? ! ; »` and after `«`.
func frenchTypographyError(s string) string {
	cleaned := stripFrenchNonProse(s)
	if strings.ContainsRune(cleaned, '\'') {
		return "straight apostrophe (') in French prose; use curly ’"
	}
	runes := []rune(cleaned)
	for i, r := range runes {
		switch r {
		case ':', '?', '!', ';', '»':
			if i == 0 || runes[i-1] != '\u00a0' || (i >= 2 && unicode.IsSpace(runes[i-2])) {
				return "expected a single U+00A0 before " + string(r) + " in " + string(runes[max(0, i-8):min(len(runes), i+3)])
			}
		case '«':
			if i+1 >= len(runes) || runes[i+1] != '\u00a0' || (i+2 < len(runes) && unicode.IsSpace(runes[i+2])) {
				return "expected a single U+00A0 after « in " + string(runes[i:min(len(runes), i+10)])
			}
		}
	}
	return ""
}

// italianTypographyError reports a curly apostrophe (’) in Italian text, where Italian writes the
// straight apostrophe (').
func italianTypographyError(s string) string {
	if strings.ContainsRune(s, '’') {
		return "curly apostrophe (’) in Italian text; use straight '"
	}
	return ""
}

func isJapaneseOrFullWidthPunct(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana) ||
		(r >= 0x3000 && r <= 0x303F) ||
		(r >= 0xFF01 && r <= 0xFF60) ||
		r == 'ー'
}

// japaneseHalfWidthColon reports a half-width ':' written directly after a Japanese character or
// full-width punctuation, where Japanese prose writes full-width '：'.
func japaneseHalfWidthColon(s string) string {
	var prev rune
	for i, r := range s {
		if r == ':' && isJapaneseOrFullWidthPunct(prev) {
			return lastWord(s[:i+1])
		}
		prev = r
	}
	return ""
}

type typographyRule struct {
	lang  string
	check func(string) string
}

// typographyCatalogRules pairs each language that has a catalog typography rule with its checker.
var typographyCatalogRules = []typographyRule{
	{lang: "fr", check: frenchTypographyError},
	{lang: "it", check: italianTypographyError},
	{lang: "ja", check: japaneseHalfWidthColon},
}

// TestCatalog_Typography holds the French, Italian and Japanese catalogs to their typography rules
// (#1106 decision 2).
func TestCatalog_Typography(t *testing.T) {
	for _, rule := range typographyCatalogRules {
		name := "active." + rule.lang + ".toml"
		t.Run(name, func(t *testing.T) {
			for key, val := range loadCatalogFlat(t, name) {
				errMsg := rule.check(val)
				assert.Emptyf(t, errMsg, "%s: %q fails typography rule (%s): %q", name, key, errMsg, val)
			}
		})
	}
}

func TestFrenchTypography(t *testing.T) {
	for _, v := range []string{
		"ici:",
		"ici :",
		"ici\u202f:",
		"Supprimer ce client ?",
		"Supprimer ce client?",
		"Supprimer ce client\u202f?",
		"Bienvenue !",
		"Bienvenue!",
		"premier ; second",
		"premier; second",
		"« texte »",
		"«\u00a0texte»",
		"«texte\u00a0»",
		"l'utilisateur",
		"La console d'administration",
		"Origine invalide\u00a0: https://myapp:8080 ici : fin",
		"Origine invalide : https://myapp:8080",
		"Ici \u00a0:",
		"Ici\u00a0\u00a0:",
		"«\u00a0 texte\u00a0»",
		"Voir https://myapp:8080 ?",
		"Voir https://myapp:8080\u202f?",
		"Temps restant:30 secondes.",
		"Le r\u00e9sultat reste tel: inchang\u00e9.",
	} {
		assert.NotEmptyf(t, frenchTypographyError(v), "%q breaks French typography", v)
	}
	for _, v := range []string{
		"ici\u00a0:",
		"Supprimer ce client\u00a0?",
		"Bienvenue\u00a0!",
		"premier\u00a0; second",
		"«\u00a0Mot de passe oublié\u00a0?\u00a0»",
		"l’utilisateur",
		"Une erreur inattendue est survenue\u00a0: <span class='text-error'>{{detail}}</span>.",
		"Origine invalide\u00a0: par exemple https://myapp:8080 ici\u00a0: fin", //nolint:misspell // "exemple" is French, not a misspelling of "example"
		"Voir https://myapp:8080\u00a0?",
		"Essayez myapp:8080.",
		"Essayez app:3000 ou localhost:8080.",
		"Temps restant\u00a0: 30 secondes.",
		"comme http://app:3000/backchannel sur un réseau privé.",
		"une image data:.",
		"une adresse https:, liée sous le nom «\u00a0Page d’assistance\u00a0».",
		"par exemple https://.", //nolint:misspell // "exemple" is French, not a misspelling of "example"
		"Seul un administrateur disposant de authserver:manage peut le modifier.",
		"la forme resource:permission.",
		"envoie prompt=consent.",
		"interface (127.0.0.1, [::1] ou localhost)\u00a0: {{.uri}}",
		"02/01/2006 15:04",
		"WCAG 2.2\u00a0: 4,5:1 pour le texte, 3:1 pour les contours.",
		"Déconnecter {{.client}}\u00a0?",
		"La permission intégrée «\u00a0{{.identifier}}\u00a0» ne peut pas être supprimée.",
	} {
		assert.Emptyf(t, frenchTypographyError(v), "%q keeps French typography", v)
	}
}

func TestItalianTypography(t *testing.T) {
	for _, v := range []string{"Mantieni l’accesso", "un’email di prova", "dell’account"} {
		assert.NotEmptyf(t, italianTypographyError(v), "%q breaks Italian typography", v)
	}
	for _, v := range []string{"Mantieni l'accesso", "un'email di prova", "dell'account", "Salva"} {
		assert.Emptyf(t, italianTypographyError(v), "%q keeps Italian typography", v)
	}
}

func TestJapaneseHalfWidthColon(t *testing.T) {
	for _, v := range []string{"開始: {{.startedAt}}", "サーバー: 有効", "（例）: https://example.com", "入力: 必須"} {
		assert.NotEmptyf(t, japaneseHalfWidthColon(v), "%q breaks Japanese colon rule", v)
	}
	for _, v := range []string{
		"開始：{{.startedAt}}",
		"例：https://www.example.com、https://myapp:8080",
		"http://app:3000/backchannel",
		"authserver:manage を持つ管理者",
		"resource:permission の形式",
		"2006/01/02 15:04",
		"4.5:1、3:1",
		"URL は data: の画像のみ",
		"127.0.0.1、[::1]、localhost",
	} {
		assert.Emptyf(t, japaneseHalfWidthColon(v), "%q keeps Japanese colon rule", v)
	}
}

type tier2Rule struct {
	refuseClient bool
	refuseToken  bool
}

// tier2Policy names every language whose own word for client (and, where noted, standalone token)
// is not spelled as the English Latin word (#1106 decisions 1 and 2). Polish's own word for token
// is Token/Tokeny, Swahili's own word is tokeni (which the broad Latin token pattern also matches,
// so generic Swahili wording is verified in swahili_test.go), Arabic keeps token and Simplified
// Chinese writes Token, so token is not refused in those four.
var tier2Policy = map[string]tier2Rule{
	"ar":      {refuseClient: true, refuseToken: false},
	"hi":      {refuseClient: true, refuseToken: true},
	"ja":      {refuseClient: true, refuseToken: true},
	"ko":      {refuseClient: true, refuseToken: true},
	"pl":      {refuseClient: true, refuseToken: false},
	"ru":      {refuseClient: true, refuseToken: true},
	"sw":      {refuseClient: true, refuseToken: false},
	"zh-Hans": {refuseClient: true, refuseToken: false},
}

var (
	tier2CodeLiterals = regexp.MustCompile(`\b(?:client_secret_basic|client_secret_post|client_id|id_token token|id_token|clientIdentifier|dpopBoundAccessTokens|includeOpenIDConnectClaimsInAccessToken|includeOpenIDConnectClaimsInIdToken)\b`)
	tier2Tier1Phrases = regexp.MustCompile(`(?i)\b(?:client[ -]+credentials(?:[ -]+flow)?|client[ -]+secret|access[ -]+token|id[ -]+token|refresh[ -]+token|logout[ -]+token)(?:['’-]?\p{Latin}+)?`)
	tier2LatinClient  = regexp.MustCompile(`(?i)\b(clien(?:t|ci)(?:['’]?\p{Latin}*)?)(?:$|[^A-Za-z0-9_])`)
	tier2LatinToken   = regexp.MustCompile(`(?i)\b(token(?:['’]?\p{Latin}*)?)(?:$|[^A-Za-z0-9_])`)
)

// tier2LatinError reports the first Latin client or token form in value that lang must write in its
// own word, after stripping placeholders, URL paths, authserver: scopes, protocol/code literals
// and Tier 1 phrases (with their allowed language endings).
func tier2LatinError(lang, key, value string) string {
	policy, ok := tier2Policy[lang]
	if !ok {
		return ""
	}
	cleaned := catalogPlaceholder.ReplaceAllString(value, " ")
	cleaned = urlPaths.ReplaceAllString(cleaned, " ")
	cleaned = authServerScope.ReplaceAllString(cleaned, " ")
	cleaned = tier2CodeLiterals.ReplaceAllString(cleaned, " ")
	cleaned = tier2Tier1Phrases.ReplaceAllString(cleaned, " ")

	if policy.refuseClient {
		if m := tier2LatinClient.FindStringSubmatch(cleaned); m != nil {
			return m[1]
		}
	}
	// adminconsole.admin_clients.tokens.dpop_required_implicit names the literal OAuth2
	// response_type "token" alongside "id_token token" and has no prose standalone "token".
	if policy.refuseToken && key != "adminconsole.admin_clients.tokens.dpop_required_implicit" {
		if m := tier2LatinToken.FindStringSubmatch(cleaned); m != nil {
			return m[1]
		}
	}
	return ""
}

// TestCatalog_Tier2UsesLanguagesOwnWord holds every catalog in tier2Policy free of Latin client
// (and, in Russian, Japanese, Korean and Hindi, standalone Latin token) forms (#1106 decision 2).
func TestCatalog_Tier2UsesLanguagesOwnWord(t *testing.T) {
	for _, lang := range slices.Sorted(maps.Keys(tier2Policy)) {
		name := "active." + lang + ".toml"
		t.Run(name, func(t *testing.T) {
			for key, val := range loadCatalogFlat(t, name) {
				found := tier2LatinError(lang, key, val)
				assert.Emptyf(t, found, "%s: %q writes Latin %q instead of the language's own Tier 2 word (%q)", name, key, found, val)
			}
		})
	}
}

func TestTier2LatinError(t *testing.T) {
	for _, tc := range []struct {
		lang, key, value string
	}{
		{"pl", "k", "Clienty zostały usunięte."},
		{"pl", "k", "Usuń tego clienta."},
		{"pl", "k", "Zarządzaj clientami."},
		{"pl", "k", "Lista clientów."},
		{"pl", "k", "w poufnym cliencie"},
		{"ru", "k", "Эти clients не могут обновлять его."},
		{"ru", "k", "Удалить client."},
		{"ru", "k", "Срок действия token истек."},
		{"ru", "k", "Отозвать все tokens."},
		{"ja", "k", "この client を削除しますか？"},
		{"ja", "k", "この token は無効です。"},
		{"ko", "k", "이 client를 삭제하시겠습니까?"},
		{"ko", "k", "모든 token이 취소됩니다."},
		{"hi", "k", "इस client को हटाएं।"},
		{"hi", "k", "सभी token अमान्य हो जाएंगे।"},
		{"zh-Hans", "k", "删除此 client。"},
		{"ar", "k", "حذف هذا الـ client؟"},
		{"sw", "k", "Futa client huyu."},
		{"ru", "adminconsole.admin_clients.tokens.dpop_required_implicit", "Пока это включено, client не может получать access token."},
	} {
		assert.NotEmptyf(t, tier2LatinError(tc.lang, tc.key, tc.value), "%s %q should be refused", tc.lang, tc.value)
	}

	for _, tc := range []struct {
		lang, key, value string
	}{
		{"pl", "k", "Ważność tokenu i tokenami oraz Tokeny."},
		{"pl", "k", "Obróć client secretu i unieważnij refresh tokenami."},
		{"pl", "k", "Przepływ client credentials oraz access tokeny."},
		{"pl", "k", "Klienci i klienta w poufnym kliencie."},
		{"ar", "k", "صلاحية الـ token والعميل."},
		{"zh-Hans", "k", "客户端的 Token 设置。"},
		{"ru", "k", "Клиенты используют client secret, client credentials, access token, ID token, refresh token и back-channel logout token."},
		{"ru", "k", "access token/refresh token и client_id,client_secret_basic."},
		{"ru", "k", "Параметры client_id, client_secret_basic, client_secret_post, id_token, id_token token и authserver:manage-clients."},
		{"ru", "k", "Поля clientIdentifier, dpopBoundAccessTokens, includeOpenIDConnectClaimsInAccessToken и includeOpenIDConnectClaimsInIdToken."},
		{"ru", "k", "Вызов /auth/token для {{.client}}, {{client}}, {{.token}} и {{.token_endpoint}}."},
		{"ru", "adminconsole.admin_clients.tokens.dpop_required_implicit", "Пока это включено, клиент не может получать access token через implicit flow: типы ответа token и id_token token отклоняются."},
		{"ja", "k", "クライアントは access token と refresh token と client secret を使用します。"},
		{"ko", "k", "클라이언트는 토큰과 access token 및 client credentials를 사용합니다."},
		{"hi", "k", "क्लाइंट टोकन, access token और client secret का उपयोग करता है।"},
		{"sw", "k", "Mteja hutumia tokeni, access token na client secret."},
		{"de", "k", "Client und Token sind gültig."},
		{"fr", "k", "Le client et le token."},
	} {
		assert.Emptyf(t, tier2LatinError(tc.lang, tc.key, tc.value), "%s %q should be allowed", tc.lang, tc.value)
	}
}

// TestCatalog_BuiltInPermissionHelpCoversEveryBuiltInIdentifier inspects every embedded catalog
// file from catalogNames directly against builtin.AuthServerPermissionIdentifiers(), ensuring the
// shared label and all eighteen explanations exist, are non-empty, and are translated in every
// non-English catalog without hardcoding a language count or locale list (#1192).
func TestCatalog_BuiltInPermissionHelpCoversEveryBuiltInIdentifier(t *testing.T) {
	const (
		labelKey  = "adminconsole.admin_common.builtin_permission_help.label"
		keyPrefix = "adminconsole.admin_common.builtin_permission_help."
	)
	en := loadCatalogFlat(t, "active.en.toml")
	require.Equal(t, "What this permission allows", en[labelKey])

	identifiers := builtin.AuthServerPermissionIdentifiers()
	require.NotEmpty(t, identifiers)

	for _, name := range catalogNames(t) {
		t.Run(name, func(t *testing.T) {
			catalog := loadCatalogFlat(t, name)
			label, ok := catalog[labelKey]
			if assert.Truef(t, ok, "%s is missing %q", name, labelKey) {
				assert.NotEmptyf(t, label, "%s: %q is empty", name, labelKey)
				if name != "active.en.toml" {
					assert.NotEqualf(t, en[labelKey], label, "%s: %q is untranslated", name, labelKey)
				}
			}

			for _, id := range identifiers {
				key := keyPrefix + strings.ReplaceAll(id, "-", "_")
				val, ok := catalog[key]
				if assert.Truef(t, ok, "%s is missing %q for authserver:%s", name, key, id) {
					assert.NotEmptyf(t, val, "%s: %q is empty", name, key)
					if name != "active.en.toml" {
						assert.NotEqualf(t, en[key], val, "%s: %q is untranslated", name, key)
					}
				}
			}
		})
	}
}
