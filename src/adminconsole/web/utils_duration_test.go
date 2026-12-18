package web

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// durationRun is the program TestUtilsJS_Durations runs under Node. For each case it loads the
// served utils.js into a fresh bare context, whose document carries only the html element's lang,
// data-catalog-lang and dir, as both layouts write them, and the #js-i18n block of the case's
// script strings, and evaluates the case's call there. It answers with Node's own default language,
// which the test holds to German so that a fallback to the runtime's default cannot pass for the
// fallback to English, with the digits Node's own data writes for Egyptian and Saudi Arabic, which
// the test holds to be Arabic-Indic so that the Western digits asked for by name cannot pass for
// the runtime's default, and with what each call returned.
const durationRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answer = { defaultLanguage: new Intl.NumberFormat().resolvedOptions().locale,
    unpinnedDigits: [new Intl.NumberFormat("ar-EG").format(30), new Intl.NumberFormat("ar-SA").format(30)], answers: [] };
  request.cases.forEach(function (c) {
    const dataset = {};
    if (c.catalogLang !== null) {
      dataset.catalogLang = c.catalogLang;
    }
    const documentElement = { lang: c.lang, dataset: dataset };
    if (c.dir) {
      documentElement.dir = c.dir;
    }
    const block = { textContent: JSON.stringify(c.strings || {}) };
    const context = {
      document: {
        documentElement: documentElement,
        getElementById: function (id) { return id === "js-i18n" ? block : null; }
      },
      window: {}
    };
    vm.createContext(context);
    try {
      vm.runInContext(request.utils, context, { filename: "utils.js" });
      const got = vm.runInContext(c.call, context);
      answer.answers.push({ type: typeof got, value: String(got) });
    } catch (err) {
      answer.answers.push({ type: "thrown", value: String(err) });
    }
  });
  process.stdout.write(JSON.stringify(answer));
});
`

// durationCase is one call into utils.js: the page's lang and data-catalog-lang, nil for a page
// that carries none, its dir, empty for none, the script strings its #js-i18n block holds, the
// call, and the string it must return.
type durationCase struct {
	Lang        string            `json:"lang"`
	CatalogLang *string           `json:"catalogLang"`
	Dir         string            `json:"dir,omitempty"`
	Strings     map[string]string `json:"strings,omitempty"`
	Call        string            `json:"call"`
	want        string
}

// with is the case on a page whose #js-i18n block holds strings.
func (c durationCase) with(strings map[string]string) durationCase {
	c.Strings = strings
	return c
}

// rightToLeft is the case on a page whose html element writes dir="rtl".
func (c durationCase) rightToLeft() durationCase {
	c.Dir = "rtl"
	return c
}

// withStrings is cases, each on a page whose #js-i18n block holds strings.
func withStrings(cases []durationCase, strings map[string]string) []durationCase {
	for i := range cases {
		cases[i] = cases[i].with(strings)
	}
	return cases
}

// scriptStringsIn returns the client-side duration and email-verification script strings as the
// page hands them over in the language of ctx, read with Raw as the console's JSBootstrap reads
// them (#667 decision 17, #1204 decision 4).
func scriptStringsIn(ctx context.Context) map[string]string {
	return map[string]string{
		"js.duration.zero_global":         i18n.Raw(ctx, "js.duration.zero_global"),
		"js.duration.invalid":             i18n.Raw(ctx, "js.duration.invalid"),
		"js.duration.min_exact":           i18n.Raw(ctx, "js.duration.min_exact"),
		"js.duration.min_indivisible":     i18n.Raw(ctx, "js.duration.min_indivisible"),
		"js.duration.max_exact":           i18n.Raw(ctx, "js.duration.max_exact"),
		"js.duration.max_indivisible":     i18n.Raw(ctx, "js.duration.max_indivisible"),
		"js.duration.no_unit_fit":         i18n.Raw(ctx, "js.duration.no_unit_fit"),
		"js.duration.no_unit_fit_range":   i18n.Raw(ctx, "js.duration.no_unit_fit_range"),
		"js.duration.no_unit_fit_inherit": i18n.Raw(ctx, "js.duration.no_unit_fit_inherit"),
		"js.duration.cannot_convert":      i18n.Raw(ctx, "js.duration.cannot_convert"),
		"js.duration.converted":           i18n.Raw(ctx, "js.duration.converted"),
		"js.email_verification.wait":      i18n.Raw(ctx, "js.email_verification.wait"),
	}
}

// waitIn is the verification wait for wait, a duration the browser wrote, as utils.js's tFormat
// fills the page's script string with it under Node, on a left-to-right page rendered from the
// catalog of ctx.
func waitIn(t *testing.T, ctx context.Context, wait string) string {
	t.Helper()
	value, err := json.Marshal(wait)
	require.NoError(t, err)
	c := durationCase{Lang: i18n.CatalogTag(ctx), CatalogLang: tag(i18n.CatalogTag(ctx)), Dir: "ltr",
		Strings: scriptStringsIn(ctx), Call: `tFormat("js.email_verification.wait", { wait: ` + string(value) + ` })`}
	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "cases": []durationCase{c}})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), "node", "-e", durationRun)
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.Output()
	require.NoError(t, err)
	var answer struct {
		Answers []struct{ Type, Value string }
	}
	require.NoError(t, json.Unmarshal(output, &answer))
	require.Len(t, answer.Answers, 1)
	require.Equal(t, "string", answer.Answers[0].Type, answer.Answers[0].Value)
	return answer.Answers[0].Value
}

// The two unit ranges the console's callers ask for: a settings field's readout, and the wait
// before another verification code.
const (
	settingsUnits = `["day", "hour", "minute", "second"]`
	waitUnits     = `["hour", "minute", "second"]`
)

func tag(s string) *string { return &s }

// formatIn is a call of the shared formatter on a page rendered from the catalog lang.
func formatIn(lang, seconds, units, want string) durationCase {
	return durationCase{Lang: lang, CatalogLang: tag(lang), Call: "formatDuration(" + seconds + ", " + units + ")", want: want}
}

// The options a settings field gives describeDurationAmountResult, with bounds and, where zero
// inherits the global setting, durationZero and durationGlobal (#667 decision 17, #1204).
const (
	englishMessages   = `{durationZero: "Uses the global setting", durationGlobal: "3600", durationMin: "0", durationMax: "160000000"}`
	englishNoGlobal   = `{durationZero: "Uses the global setting", durationMin: "0", durationMax: "160000000"}`
	englishNoZero     = `{durationMin: "1", durationMax: "160000000"}`
	englishGlobalMin  = `{durationMax: "160000000"}`
	englishLowerMax   = `{durationMin: "1", durationMax: "86400"}`
	englishHigherMax  = `{durationMin: "1", durationMax: "200000000"}`
	portugueseMessage = `{durationZero: "Usa a configuração global", durationGlobal: "5400", durationMin: "0", durationMax: "160000000"}`
)

var (
	englishStrings = map[string]string{
		"js.duration.zero_global":         "Uses the global setting ({{duration}})",
		"js.duration.invalid":             "Enter a whole number using digits 0 to 9.",
		"js.duration.min_exact":           "Enter at least {{min}}.",
		"js.duration.min_indivisible":     "Enter at least {{min}} (minimum: {{exactMin}}).",
		"js.duration.max_exact":           "Enter at most {{max}}.",
		"js.duration.max_indivisible":     "Enter at most {{max}} (maximum: {{exactMax}}).",
		"js.duration.no_unit_fit":         "No whole number fits in this unit (maximum: {{exactMax}}). Choose a smaller unit.",
		"js.duration.no_unit_fit_range":   "No whole number fits in this unit ({{exactMin}} to {{exactMax}}). Choose a smaller unit.",
		"js.duration.no_unit_fit_inherit": "No positive whole number fits in this unit (maximum: {{exactMax}}). Choose a smaller unit, or enter 0 to use the global setting.",
	}
	portugueseStrings = map[string]string{
		"js.duration.zero_global":         "Usa a configuração global ({{duration}})",
		"js.duration.invalid":             "Informe um número inteiro usando os dígitos de 0 a 9.",
		"js.duration.min_exact":           "Informe pelo menos {{min}}.",
		"js.duration.min_indivisible":     "Informe pelo menos {{min}} (mínimo: {{exactMin}}).",
		"js.duration.max_exact":           "Informe no máximo {{max}}.",
		"js.duration.max_indivisible":     "Informe no máximo {{max}} (máximo: {{exactMax}}).",
		"js.duration.no_unit_fit":         "Nenhum número inteiro cabe nesta unidade (máximo: {{exactMax}}). Escolha uma unidade menor.",
		"js.duration.no_unit_fit_range":   "Nenhum número inteiro cabe nesta unidade (de {{exactMin}} a {{exactMax}}). Escolha uma unidade menor.",
		"js.duration.no_unit_fit_inherit": "Nenhum número inteiro positivo cabe nesta unidade (máximo: {{exactMax}}). Escolha uma unidade menor ou informe 0 para usar a configuração global.",
	}
)

// describeIn is a call of describeDurationAmountResult in seconds, as a settings field's readout makes it.
func describeIn(lang, value, messages, want string) durationCase {
	return durationCase{Lang: lang, CatalogLang: tag(lang), Call: `describeDurationAmountResult(` + value + `, "seconds", ` + messages + `).text`, want: want}
}

// durationRow is one number of seconds, written as JavaScript, and what the formatter writes for
// it in English and in pt-BR at the settings range and at the wait's.
type durationRow struct {
	seconds                                          string
	englishSettings, englishWait, ptSettings, ptWait string
}

// durationRows are the numbers of seconds #645 holds the formatter to, each string written out from
// CLDR's wording rather than computed with Intl here, which would pass by construction. The wait's
// range differs only from a day up, where it counts hours.
var durationRows = []durationRow{
	{"0", "0 seconds", "0 seconds", "0 segundo", "0 segundo"},
	{"1", "1 second", "1 second", "1 segundo", "1 segundo"},
	{"2", "2 seconds", "2 seconds", "2 segundos", "2 segundos"},
	{"59", "59 seconds", "59 seconds", "59 segundos", "59 segundos"},
	{"60", "1 minute", "1 minute", "1 minuto", "1 minuto"},
	{"61", "1 minute, 1 second", "1 minute, 1 second", "1 minuto e 1 segundo", "1 minuto e 1 segundo"},
	{"90", "1 minute, 30 seconds", "1 minute, 30 seconds", "1 minuto e 30 segundos", "1 minuto e 30 segundos"},
	{"120", "2 minutes", "2 minutes", "2 minutos", "2 minutos"},
	{"3599", "59 minutes, 59 seconds", "59 minutes, 59 seconds", "59 minutos e 59 segundos", "59 minutos e 59 segundos"},
	{"3600", "1 hour", "1 hour", "1 hora", "1 hora"},
	{"3601", "1 hour, 1 second", "1 hour, 1 second", "1 hora e 1 segundo", "1 hora e 1 segundo"},
	{"3661", "1 hour, 1 minute, 1 second", "1 hour, 1 minute, 1 second", "1 hora, 1 minuto e 1 segundo", "1 hora, 1 minuto e 1 segundo"},
	{"5400", "1 hour, 30 minutes", "1 hour, 30 minutes", "1 hora e 30 minutos", "1 hora e 30 minutos"},
	{"7200", "2 hours", "2 hours", "2 horas", "2 horas"},
	{"86399", "23 hours, 59 minutes, 59 seconds", "23 hours, 59 minutes, 59 seconds",
		"23 horas, 59 minutos e 59 segundos", "23 horas, 59 minutos e 59 segundos"},
	{"86400", "1 day", "24 hours", "1 dia", "24 horas"},
	{"86401", "1 day, 1 second", "24 hours, 1 second", "1 dia e 1 segundo", "24 horas e 1 segundo"},
	{"90061", "1 day, 1 hour, 1 minute, 1 second", "25 hours, 1 minute, 1 second",
		"1 dia, 1 hora, 1 minuto e 1 segundo", "25 horas, 1 minuto e 1 segundo"},
	{"172800", "2 days", "48 hours", "2 dias", "48 horas"},
	{"160000000", "1,851 days, 20 hours, 26 minutes, 40 seconds", "44,444 hours, 26 minutes, 40 seconds",
		"1.851 dias, 20 horas, 26 minutos e 40 segundos", "44.444 horas, 26 minutos e 40 segundos"},
	// A fraction is rounded up to a whole second, the one direction that never under-states a wait.
	{"0.4", "1 second", "1 second", "1 segundo", "1 segundo"},
	{"59.6", "1 minute", "1 minute", "1 minuto", "1 minuto"},
	{"3599.9", "1 hour", "1 hour", "1 hora", "1 hora"},
	// What is not a finite number of zero or more writes nothing, and throws nothing.
	{"-1", "", "", "", ""},
	{"-0.5", "", "", "", ""},
	{"NaN", "", "", "", ""},
	{"Infinity", "", "", "", ""},
	{"-Infinity", "", "", "", ""},
	{`"90"`, "", "", "", ""},
	{"null", "", "", "", ""},
	{"undefined", "", "", "", ""},
}

func durationCases() []durationCase {
	var cases []durationCase
	for _, r := range durationRows {
		cases = append(cases,
			formatIn("en", r.seconds, settingsUnits, r.englishSettings),
			formatIn("en", r.seconds, waitUnits, r.englishWait),
			formatIn("pt-BR", r.seconds, settingsUnits, r.ptSettings),
			formatIn("pt-BR", r.seconds, waitUnits, r.ptWait),
		)
	}
	return append(cases,
		// Spanish uses the same browser formatter for settings and verification waits.
		formatIn("es", "5400", settingsUnits, "1 hora y 30 minutos"),
		formatIn("es", "90061", waitUnits, "25 horas, 1 minuto y 1 segundo"),
		formatIn("es", "86400", settingsUnits, "1 día"),
		formatIn("es", "172800", settingsUnits, "2 días"),
		describeIn("es", `"0"`, `{durationZero: "Usa la configuración global", durationGlobal: "5400"}`,
			"Usa la configuración global (1 hora y 30 minutos)").
			with(map[string]string{"js.duration.zero_global": "Usa la configuración global ({{duration}})"}),
		// A settings field's readout: trimmed, optional +/- and ASCII digits 0–9, zero meaning the
		// global setting only on client fields (invalid on global fields), and bounds from the server.
		describeIn("en", `" 5400 "`, englishMessages, "1 hour, 30 minutes").with(englishStrings),
		describeIn("en", `"abc"`, englishMessages, "Enter a whole number using digits 0 to 9.").with(englishStrings),
		describeIn("en", `"1.5"`, englishMessages, "Enter a whole number using digits 0 to 9.").with(englishStrings),
		describeIn("en", `"-1"`, englishMessages, "Enter at least 0 seconds.").with(englishStrings),
		describeIn("en", `""`, englishMessages, "Enter a whole number using digits 0 to 9.").with(englishStrings),
		describeIn("en", `"0"`, englishMessages, "Uses the global setting (1 hour)").with(englishStrings),
		describeIn("en", `"+0"`, englishMessages, "Uses the global setting (1 hour)").with(englishStrings),
		describeIn("en", `"-0"`, englishMessages, "Uses the global setting (1 hour)").with(englishStrings),
		describeIn("en", `"0"`, englishNoGlobal, "Uses the global setting").with(englishStrings),
		// The script never punctuates the duration itself: without the sentence, the bare one.
		describeIn("en", `"0"`, englishMessages, "Uses the global setting"),
		describeIn("en", `"0"`, englishNoZero, "Enter at least 1 second.").with(englishStrings),
		describeIn("en", `"+0"`, englishNoZero, "Enter at least 1 second.").with(englishStrings),
		describeIn("en", `"-0"`, englishNoZero, "Enter at least 1 second.").with(englishStrings),
		// Without durationZero or durationMin, global fields default to rejecting zero.
		describeIn("en", `"0"`, englishGlobalMin, "Enter at least 1 second.").with(englishStrings),
		describeIn("en", `"86400"`, englishMessages, "1 day").with(englishStrings),
		describeIn("en", `"160000000"`, englishMessages, "1,851 days, 20 hours, 26 minutes, 40 seconds").with(englishStrings),
		describeIn("en", `"160000001"`, englishMessages, "Enter at most 160,000,000 seconds.").with(englishStrings),
		// The ceiling comes from the rendered data-duration-max attribute, not a hardcoded literal.
		describeIn("en", `"86400"`, englishLowerMax, "1 day").with(englishStrings),
		describeIn("en", `"86401"`, englishLowerMax, "Enter at most 86,400 seconds.").with(englishStrings),
		describeIn("en", `"160000001"`, englishHigherMax, "1,851 days, 20 hours, 26 minutes, 41 seconds").with(englishStrings),
		describeIn("en", `"200000001"`, englishHigherMax, "Enter at most 200,000,000 seconds.").with(englishStrings),
		describeIn("pt-BR", `"5400"`, portugueseMessage, "1 hora e 30 minutos").with(portugueseStrings),
		describeIn("pt-BR", `"0"`, portugueseMessage, "Usa a configuração global (1 hora e 30 minutos)").with(portugueseStrings),
		describeIn("pt-BR", `"x"`, portugueseMessage, "Informe um número inteiro usando os dígitos de 0 a 9.").with(portugueseStrings),
		describeIn("pt-BR", `"160000000"`, portugueseMessage, "1.851 dias, 20 horas, 26 minutos e 40 segundos").with(portugueseStrings),
		describeIn("pt-BR", `"160000001"`, portugueseMessage, "Informe no máximo 160.000.000 segundos.").with(portugueseStrings),

		// The duration speaks the catalog's language, with words from the runtime's CLDR data, and
		// never the language the page is marked with.
		// CLDR's French writes "1 heure" with a no-break space, as the browser shows it.
		formatIn("fr", "5400", settingsUnits, "1\u00a0heure et 30 minutes"),
		durationCase{Lang: "de-DE", CatalogLang: tag("pt-BR"), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hora e 30 minutos"},
		durationCase{Lang: "pt-BR", CatalogLang: tag("en"), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hour, 30 minutes"},
		durationCase{Lang: "de-DE", CatalogLang: tag("en"), Call: `describeDurationAmountResult("0", "seconds", ` + englishMessages + `).text`,
			want: "Uses the global setting (1 hour)"}.with(englishStrings),

		// Then English, never the runtime's default language: for a catalog tag the runtime has no
		// data for, a malformed one, an empty one, and none at all.
		durationCase{Lang: "qaa", CatalogLang: tag("qaa"), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hour, 30 minutes"},
		durationCase{Lang: "en", CatalogLang: tag("en_US"), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hour, 30 minutes"},
		durationCase{Lang: "de-DE", CatalogLang: tag("x"), Call: "formatDuration(90061, " + waitUnits + ")",
			want: "25 hours, 1 minute, 1 second"},
		durationCase{Lang: "de-DE", CatalogLang: tag(""), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hour, 30 minutes"},
		durationCase{Lang: "de-DE", CatalogLang: nil, Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hour, 30 minutes"},
		durationCase{Lang: "de-DE", CatalogLang: nil, Call: `describeDurationAmountResult("0", "seconds", ` + englishMessages + `).text`,
			want: "Uses the global setting (1 hour)"}.with(englishStrings),

		// Western digits in every language, asked for by name (#667 decision 6): Egyptian and Saudi
		// Arabic, whose own digits in Node's data are Arabic-Indic, write 0 to 9, with Western
		// grouping. Arabic's words are CLDR's, as the browser writes them.
		formatIn("ar-EG", "5400", settingsUnits, "ساعة و30 دقيقة"),
		formatIn("ar-EG", "160000000", settingsUnits, "1,851 يومًا، و20 ساعة، و26 دقيقة، و40 ثانية"),
		formatIn("ar-SA", "260", waitUnits, "4 دقائق و20 ثانية"),
		formatIn("ar", "5400", settingsUnits, "ساعة و30 دقيقة"),

		// The token tab's hint is the script string, filled by tFormat: on a right-to-left page the
		// duration is isolated by its own letters, an Arabic one in U+2068 FIRST STRONG ISOLATE and
		// a Latin one in U+2066 LEFT-TO-RIGHT ISOLATE, each closed by U+2069, and the sentence keeps
		// no placeholder (#667 decision 17).
		durationCase{Lang: "ar", CatalogLang: tag("ar"), Call: `describeDurationAmountResult("0", "seconds", ` + portugueseMessage + `).text`,
			want: "Uses the global setting (" + jsFSI + "ساعة و30 دقيقة" + jsPDI + ")"}.with(englishStrings).rightToLeft(),
		durationCase{Lang: "ar", CatalogLang: tag("en"), Call: `describeDurationAmountResult("0", "seconds", ` + portugueseMessage + `).text`,
			want: "Uses the global setting (" + jsLRI + "1 hour, 30 minutes" + jsPDI + ")"}.with(englishStrings).rightToLeft(),
		// The same page left to right writes the duration as it is.
		durationCase{Lang: "ar", CatalogLang: tag("ar"), Dir: "ltr", Call: `describeDurationAmountResult("0", "seconds", ` + portugueseMessage + `).text`,
			want: "Uses the global setting (ساعة و30 دقيقة)"}.with(englishStrings),
	)
}

// wholeNumberExpectation states the expected result of parsing and previewing one raw whole-number
// seconds input under either global (min=1) or client-inheritance (min=0) bounds.
type wholeNumberExpectation struct {
	status  duration.ParseStatus
	seconds int
	preview string
}

// wholeNumberDurationFixture is one row of the shared Go-and-script fixture table holding
// duration.ParseAmount, utils.js's parseDurationAmount, and describeDurationAmountResult to the
// same decision 7 whole-number, signed-integer, zero, boundary and overflow rules.
type wholeNumberDurationFixture struct {
	name   string
	raw    string
	global wholeNumberExpectation
	client wholeNumberExpectation
}

const (
	fixtureInvalidMsg     = "Enter a whole number using digits 0 to 9."
	fixtureGlobalShortMsg = "Enter at least 1 second."
	fixtureClientShortMsg = "Enter at least 0 seconds."
	fixtureTooLongMsg     = "Enter at most 160,000,000 seconds."
	fixtureInheritPreview = "Uses the global setting (1 hour)"
)

var wholeNumberDurationFixtures = []wholeNumberDurationFixture{
	{
		name:   "leading plus",
		raw:    "+90",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 90, preview: "1 minute, 30 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 90, preview: "1 minute, 30 seconds"},
	},
	{
		name:   "plain zero",
		raw:    "0",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "plus zero",
		raw:    "+0",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "minus zero",
		raw:    "-0",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "leading zeros zero",
		raw:    "000",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "plus leading zeros zero",
		raw:    "+000",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "minus leading zeros zero",
		raw:    "-000",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "leading zeros positive",
		raw:    "007",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 7, preview: "7 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 7, preview: "7 seconds"},
	},
	{
		name:   "plus leading zeros positive",
		raw:    "+007",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 7, preview: "7 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 7, preview: "7 seconds"},
	},
	{
		name:   "many leading zeros do not falsely overflow",
		raw:    "000000000000000000000000007",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 7, preview: "7 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 7, preview: "7 seconds"},
	},
	{
		name:   "surrounding spaces",
		raw:    " 5400 ",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 5400, preview: "1 hour, 30 minutes"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 5400, preview: "1 hour, 30 minutes"},
	},
	{
		name:   "tabs and newlines around plus value",
		raw:    "\t+90\n",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 90, preview: "1 minute, 30 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 90, preview: "1 minute, 30 seconds"},
	},
	{
		name:   "surrounding spaces around minus zero",
		raw:    "  -0  ",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 0, preview: fixtureInheritPreview},
	},
	{
		name:   "blank empty",
		raw:    "",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "blank whitespace only",
		raw:    "   \t\n ",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "dot decimal",
		raw:    "1.5",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "comma decimal",
		raw:    "1,5",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "zero decimal",
		raw:    "0.0",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "negative one",
		raw:    "-1",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureClientShortMsg},
	},
	{
		name:   "negative with leading zeros",
		raw:    "-001",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureClientShortMsg},
	},
	{
		name:   "negative overflow",
		raw:    "-999999999999999999999999",
		global: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureGlobalShortMsg},
		client: wholeNumberExpectation{status: duration.ParseBelowMin, preview: fixtureClientShortMsg},
	},
	{
		name:   "Arabic-Indic digits",
		raw:    "٣٠",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "Persian digits",
		raw:    "۳۰",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "Devanagari digits",
		raw:    "३०",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "full-width digits",
		raw:    "９０",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "lone plus",
		raw:    "+",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "lone minus",
		raw:    "-",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "double plus",
		raw:    "++1",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "double minus",
		raw:    "--1",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "plus minus",
		raw:    "+-1",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "minus plus",
		raw:    "-+1",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "space after plus",
		raw:    "+ 90",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "trailing sign",
		raw:    "90+",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "unicode minus",
		raw:    "−1",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "scientific notation",
		raw:    "1e2",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "underscore separator",
		raw:    "1_000",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "leading BOM U+FEFF",
		raw:    "\uFEFF90",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "trailing BOM U+FEFF",
		raw:    "90\uFEFF",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "surrounding NEL U+0085",
		raw:    "\u008590\u0085",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 90, preview: "1 minute, 30 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 90, preview: "1 minute, 30 seconds"},
	},
	{
		name:   "NEL-only blank",
		raw:    "\u0085",
		global: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
		client: wholeNumberExpectation{status: duration.ParseMalformed, preview: fixtureInvalidMsg},
	},
	{
		name:   "minimum positive boundary",
		raw:    "1",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 1, preview: "1 second"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 1, preview: "1 second"},
	},
	{
		name:   "maximum boundary",
		raw:    "160000000",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 160000000, preview: "1,851 days, 20 hours, 26 minutes, 40 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 160000000, preview: "1,851 days, 20 hours, 26 minutes, 40 seconds"},
	},
	{
		name:   "plus maximum boundary",
		raw:    "+160000000",
		global: wholeNumberExpectation{status: duration.ParseOK, seconds: 160000000, preview: "1,851 days, 20 hours, 26 minutes, 40 seconds"},
		client: wholeNumberExpectation{status: duration.ParseOK, seconds: 160000000, preview: "1,851 days, 20 hours, 26 minutes, 40 seconds"},
	},
	{
		name:   "one above maximum boundary",
		raw:    "160000001",
		global: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
		client: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
	},
	{
		name:   "plus one above maximum boundary",
		raw:    "+160000001",
		global: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
		client: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
	},
	{
		name:   "JS unsafe integer overflow",
		raw:    "9007199254740992",
		global: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
		client: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
	},
	{
		name:   "int64 overflow",
		raw:    "9223372036854775808",
		global: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
		client: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
	},
	{
		name:   "huge positive overflow",
		raw:    "99999999999999999999999999",
		global: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
		client: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
	},
	{
		name:   "plus huge positive overflow",
		raw:    "+99999999999999999999999999",
		global: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
		client: wholeNumberExpectation{status: duration.ParseAboveMax, preview: fixtureTooLongMsg},
	},
}

func sharedWholeNumberCases(t *testing.T) []durationCase {
	t.Helper()
	var cases []durationCase
	for _, f := range wholeNumberDurationFixtures {
		rawJSON, err := json.Marshal(f.raw)
		require.NoError(t, err)
		rawJS := string(rawJSON)

		globalWant := f.global.status.String()
		if f.global.status == duration.ParseOK {
			globalWant += ":" + strconv.Itoa(f.global.seconds)
		}
		clientWant := f.client.status.String()
		if f.client.status == duration.ParseOK {
			clientWant += ":" + strconv.Itoa(f.client.seconds)
		}

		cases = append(cases,
			durationCase{
				Lang: "en", CatalogLang: tag("en"),
				Call: `((r) => r.ok ? "ok:" + r.seconds : r.reason)(parseDurationAmount(` + rawJS + `, "seconds", 1, 160000000))`,
				want: globalWant,
			},
			durationCase{
				Lang: "en", CatalogLang: tag("en"),
				Call: `((r) => r.ok ? "ok:" + r.seconds : r.reason)(parseDurationAmount(` + rawJS + `, "seconds", 0, 160000000))`,
				want: clientWant,
			},
			describeIn("en", rawJS, englishNoZero, f.global.preview).with(englishStrings),
			describeIn("en", rawJS, englishMessages, f.client.preview).with(englishStrings),
		)
	}
	return cases
}

// TestUtilsJS_Durations runs the served utils.js under Node and holds what the shared duration
// formatter and a settings field's readout write to the table below (#645 decisions 1 to 3, #1204
// decision 7):
// the catalog's language, then English; CLDR's units, plurals, list joining and digit grouping; a
// fraction rounded up to a whole second; and nothing at all for what is not a finite number of zero
// or more. It also runs one shared whole-number fixture table against both Go's
// duration.ParseAmount and utils.js's parseDurationAmount and describeDurationAmountResult in both
// global and client-inheritance contexts. Node runs with German as its own default language, LC_ALL
// rather than LANG because the dev container sets LC_ALL, which outranks LANG, so a fallback to the
// runtime's default would show as German rather than pass. Node not on PATH is fatal, as it is to
// core's script check.
//
// A Node upgrade whose CLDR data words a duration differently fails here, at the version bump.
func TestUtilsJS_Durations(t *testing.T) {
	t.Parallel()
	globalBounds := durationbounds.All().SettingsTokens.TokenExpirationInSeconds
	clientBounds := durationbounds.All().ClientTokens.TokenExpirationInSeconds
	for _, f := range wholeNumberDurationFixtures {
		t.Run("go/"+f.name, func(t *testing.T) {
			gotGlobal := duration.ParseAmount(f.raw, duration.UnitSeconds, globalBounds)
			assert.Equal(t, f.global.status, gotGlobal.Status, "global status for %q", f.raw)
			if f.global.status == duration.ParseOK {
				assert.Equal(t, f.global.seconds, gotGlobal.Seconds, "global seconds for %q", f.raw)
			}
			gotClient := duration.ParseAmount(f.raw, duration.UnitSeconds, clientBounds)
			assert.Equal(t, f.client.status, gotClient.Status, "client status for %q", f.raw)
			if f.client.status == duration.ParseOK {
				assert.Equal(t, f.client.seconds, gotClient.Seconds, "client seconds for %q", f.raw)
			}
		})
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is not on PATH: this test runs utils.js under Node, which the dev container and the " +
			"test jobs install at the version src/authserver/versions.yaml pins")
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "durations.js")
	if writeErr := os.WriteFile(program, []byte(durationRun), 0o600); writeErr != nil {
		t.Fatalf("writing the program: %v", writeErr)
	}
	cases := append(durationCases(), sharedWholeNumberCases(t)...)
	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "cases": cases})
	if err != nil {
		t.Fatalf("encoding the cases: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Env = append(os.Environ(), "LC_ALL=de_DE.UTF-8")
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		t.Fatalf("running utils.js under Node: %v: %s", runErr, strings.TrimSpace(stderr.String()))
	}
	var answer struct {
		DefaultLanguage string    `json:"defaultLanguage"`
		UnpinnedDigits  [2]string `json:"unpinnedDigits"`
		Answers         []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"answers"`
	}
	if decodeErr := json.Unmarshal(stdout.Bytes(), &answer); decodeErr != nil {
		t.Fatalf("reading Node's answer: %v: %s", decodeErr, stdout.String())
	}
	if answer.UnpinnedDigits != [2]string{"٣٠", "٣٠"} {
		t.Fatalf("Node writes %q for 30 in ar-EG and ar-SA, not Arabic-Indic digits, so the cases of Western "+
			"digits would pass whether or not utils.js asks for them", answer.UnpinnedDigits)
	}
	if !strings.HasPrefix(answer.DefaultLanguage, "de") {
		t.Fatalf("Node's default language is %q, not German, so the fallback cases would pass whatever "+
			"utils.js falls back to", answer.DefaultLanguage)
	}
	if len(answer.Answers) != len(cases) {
		t.Fatalf("Node answered %d cases of %d", len(answer.Answers), len(cases))
	}
	for i, c := range cases {
		got := answer.Answers[i]
		catalog := "none"
		if c.CatalogLang != nil {
			catalog = *c.CatalogLang
		}
		if got.Type != "string" || got.Value != c.want {
			t.Errorf("%s with lang %q, data-catalog-lang %s: got %s %q, want string %q",
				c.Call, c.Lang, catalog, got.Type, got.Value, c.want)
		}
	}
}

// durationSetupRun exercises setUpDurations in utils.js under Node with a minimal DOM stand-in for
// a form holding [data-duration-field] controls, including a refused field (aria-invalid="true"
// with its <id>-error element and aria-describedby tokens) and siblings. Timers are driven
// synchronously by flushTimers() so the test observes page-load, pageshow restore, and debounced
// input edits without real sleeps (#845 decision 14 and D2, #1204).
const durationSetupRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const results = [];
  const unitOptions = [
    { value: "seconds", text: "Seconds" },
    { value: "minutes", text: "Minutes" },
    { value: "hours", text: "Hours" },
    { value: "days", text: "Days" },
    { value: "weeks", text: "Weeks" },
    { value: "months", text: "Months (30 days each)" }
  ];
  request.cases.forEach(function (c) {
    const timers = new Map();
    let nextTimer = 1;
    const windowListeners = {};
    const form = { dataset: Object.assign({}, c.formDataset || {}) };
    const inputs = {};
    const serverErrors = {};
    const outputs = [];
    const fieldEls = [];
    (c.fields || []).forEach(function (f) {
      const attrs = Object.assign({}, f.attrs || {});
      const listeners = {};
      const inputEl = {
        id: f.id,
        form: form,
        value: f.value,
        defaultValue: f.defaultValue !== undefined ? f.defaultValue : f.value,
        getAttribute: function (name) { return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null; },
        setAttribute: function (name, val) { attrs[name] = String(val); },
        removeAttribute: function (name) { delete attrs[name]; },
        hasAttribute: function (name) { return Object.prototype.hasOwnProperty.call(attrs, name); },
        addEventListener: function (type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        fire: function (type) { (listeners[type] || []).forEach(function (fn) { fn(); }); }
      };
      inputs[f.id] = inputEl;
      if (f.serverError) {
        const errId = f.id + "-error";
        serverErrors[errId] = {
          id: errId,
          textContent: f.serverError,
          remove: function () { delete serverErrors[errId]; }
        };
      }
      const output = {
        id: f.outputId,
        dataset: Object.assign({ durationFor: f.id }, f.outputDataset || {}),
        textContent: ""
      };
      outputs.push(output);
      const options = unitOptions.map(function (o) {
        return { value: o.value, textContent: o.text, selected: o.value === "seconds" };
      });
      const selectEl = {
        id: f.id + "Unit",
        disabled: true,
        options: options,
        get selectedIndex() { return options.findIndex(function (o) { return o.selected; }); },
        set selectedIndex(idx) { options.forEach(function (o, i) { o.selected = i === idx; }); },
        get value() {
          const found = options.find(function (o) { return o.selected; });
          return found ? found.value : "";
        },
        set value(v) { options.forEach(function (o) { o.selected = o.value === v; }); },
        addEventListener: function () {}
      };
      const hiddenUnit = { value: "seconds", defaultValue: "seconds" };
      const fieldDataset = {
        durationAmountId: f.id,
        durationUnitId: selectEl.id
      };
      if (f.outputDataset && f.outputDataset.durationMin) fieldDataset.durationMin = f.outputDataset.durationMin;
      if (f.outputDataset && f.outputDataset.durationMax) fieldDataset.durationMax = f.outputDataset.durationMax;
      fieldEls.push({
        dataset: fieldDataset,
        querySelector: function (sel) {
          if (sel === "[data-duration-unit-select]") return selectEl;
          if (sel === "[data-duration-unit-input]") return hiddenUnit;
          if (sel === "[data-duration-for]") return output;
          return null;
        },
        appendChild: function (child) { return child; }
      });
    });
    const block = { textContent: JSON.stringify(c.strings || {}) };
    const ctx = {
      setTimeout: function (fn) { const id = nextTimer++; timers.set(id, fn); return id; },
      clearTimeout: function (id) { timers.delete(id); },
      document: {
        documentElement: { lang: "en", dataset: { catalogLang: "en" }, dir: "ltr" },
        createElement: function (tag) {
          const elAttrs = {};
          return {
            tagName: tag.toUpperCase(),
            className: "",
            textContent: "",
            setAttribute: function (k, v) { elAttrs[k] = String(v); },
            getAttribute: function (k) { return elAttrs[k] || null; }
          };
        },
        getElementById: function (id) {
          if (id === "js-i18n") { return block; }
          if (Object.prototype.hasOwnProperty.call(inputs, id)) { return inputs[id]; }
          if (Object.prototype.hasOwnProperty.call(serverErrors, id)) { return serverErrors[id]; }
          return null;
        },
        querySelectorAll: function (sel) {
          if (sel === "[data-duration-field]") return fieldEls;
          if (sel === "[data-duration-for]") return outputs;
          return [];
        }
      },
      window: {
        addEventListener: function (type, fn) { (windowListeners[type] = windowListeners[type] || []).push(fn); }
      }
    };
    const flushTimers = function () {
      const pending = Array.from(timers.entries());
      timers.clear();
      pending.forEach(function (entry) { entry[1](); });
    };
    const snapshot = function () {
      const readouts = {};
      const fields = {};
      outputs.forEach(function (o) { readouts[o.id] = o.textContent; });
      Object.keys(inputs).forEach(function (id) {
        const el = inputs[id];
        const errEl = serverErrors[id + "-error"];
        fields[id] = {
          ariaInvalid: el.getAttribute("aria-invalid") || "",
          ariaDescribedBy: el.getAttribute("aria-describedby") || "",
          serverError: errEl ? errEl.textContent : ""
        };
      });
      return { readouts: readouts, fields: fields };
    };
    vm.createContext(ctx);
    vm.runInContext(request.utils, ctx, { filename: "utils.js" });
    ctx.setUpDurations();
    const steps = [Object.assign({ step: "load" }, snapshot())];
    (c.actions || []).forEach(function (a) {
      if (a.type === "input") {
        inputs[a.id].value = a.value;
        inputs[a.id].fire("input");
        flushTimers();
      } else if (a.type === "pageshow") {
        if (a.values) {
          Object.keys(a.values).forEach(function (id) { inputs[id].value = a.values[id]; });
        }
        (windowListeners.pageshow || []).forEach(function (fn) { fn(); });
      }
      steps.push(Object.assign({ step: a.name }, snapshot()));
    });
    results.push({ name: c.name, steps: steps });
  });
  process.stdout.write(JSON.stringify(results));
});
`

// TestUtilsJS_SetUpDurationsHoldsServerRefusalUntilEdited holds the shared duration readout to
// #845 decision 14, D2 and D3: on a refused duration field (aria-invalid="true"), the readout
// stays silent about an invalid or too-long number at page load and on an unedited pageshow so the
// server's refusal stands alone. On the first edit (or a pageshow restoring a different value),
// the live check takes over: the stale server message and its aria-describedby token are removed,
// aria-invalid follows live validity, and the readout and standing help associations stay intact.
// On a duration field that arrived without a server refusal, ordinary edits and pageshow restores
// update the live readout without setting aria-invalid.
func TestUtilsJS_SetUpDurationsHoldsServerRefusalUntilEdited(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	formDataset := map[string]string{}
	clientFormDataset := map[string]string{
		"durationZero": "Uses the global setting",
	}

	type fieldSpec struct {
		ID            string            `json:"id"`
		OutputID      string            `json:"outputId"`
		Value         string            `json:"value"`
		DefaultValue  string            `json:"defaultValue"`
		Attrs         map[string]string `json:"attrs,omitempty"`
		ServerError   string            `json:"serverError,omitempty"`
		OutputDataset map[string]string `json:"outputDataset,omitempty"`
	}
	type actionSpec struct {
		Name   string            `json:"name"`
		Type   string            `json:"type"`
		ID     string            `json:"id,omitempty"`
		Value  string            `json:"value,omitempty"`
		Values map[string]string `json:"values,omitempty"`
	}
	type fieldState struct {
		AriaInvalid     string `json:"ariaInvalid"`
		AriaDescribedBy string `json:"ariaDescribedBy"`
		ServerError     string `json:"serverError"`
	}
	type stepWant struct {
		readouts map[string]string
		fields   map[string]fieldState
	}
	type setupCase struct {
		Name        string            `json:"name"`
		FormDataset map[string]string `json:"formDataset"`
		Strings     map[string]string `json:"strings,omitempty"`
		Fields      []fieldSpec       `json:"fields"`
		Actions     []actionSpec      `json:"actions"`
		want        []stepWant
	}

	const serverRefusal = "Regular sessions: Enter a whole number using digits 0 to 9."
	const serverRangeRefusal = "In Regular sessions, the idle timeout can't be longer than the maximum lifetime."

	cases := []setupCase{
		{
			Name:        "first edit of refused duration to another invalid value removes server error and keeps invalid marking",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "abc", DefaultValue: "abc",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRefusal,
				},
				{
					ID: "max", OutputID: "maxOut", Value: "86400", DefaultValue: "86400",
					Attrs: map[string]string{"aria-describedby": "maxOut maxHint"},
				},
				{
					ID: "otherInvalid", OutputID: "otherOut", Value: "xyz", DefaultValue: "xyz",
					Attrs: map[string]string{"aria-describedby": "otherOut otherHint"},
				},
			},
			Actions: []actionSpec{
				{Name: "pageshow unchanged", Type: "pageshow"},
				{Name: "first edit to another non-number", Type: "input", ID: "idle", Value: "def"},
				{Name: "subsequent edit to valid number", Type: "input", ID: "idle", Value: "5400"},
				{Name: "subsequent edit back to original non-number", Type: "input", ID: "idle", Value: "abc"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": "", "maxOut": "1 day", "otherOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "", "maxOut": "1 day", "otherOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number using digits 0 to 9.", "maxOut": "1 day", "otherOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour, 30 minutes", "maxOut": "1 day", "otherOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number using digits 0 to 9.", "maxOut": "1 day", "otherOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "first edit of refused duration to a valid value removes server error and clears invalid marking",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "abc", DefaultValue: "abc",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRefusal,
				},
			},
			Actions: []actionSpec{
				{Name: "first edit to valid number", Type: "input", ID: "idle", Value: "3600"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": ""},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "refused too-long number stays silent on load and hands over on edit",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "200000000", DefaultValue: "200000000",
					Attrs:         map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError:   serverRefusal,
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit to another too-long number", Type: "input", ID: "idle", Value: "200000001"},
				{Name: "edit to valid number", Type: "input", ID: "idle", Value: "3600"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": ""},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter at most 160,000,000 seconds."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "refused valid number keeps conversion on load and clears server error on edit",
			FormDataset: clientFormDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "90000", DefaultValue: "90000",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRangeRefusal,
				},
				{
					ID: "zero", OutputID: "zeroOut", Value: "0", DefaultValue: "0",
					Attrs:         map[string]string{"aria-invalid": "true", "aria-describedby": "zero-error zeroOut zeroHint"},
					ServerError:   serverRangeRefusal,
					OutputDataset: map[string]string{"durationGlobal": "3600", "durationMin": "0", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit idle to valid", Type: "input", ID: "idle", Value: "3600"},
				{Name: "edit zero to invalid", Type: "input", ID: "zero", Value: "nope"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": "1 day, 1 hour", "zeroOut": "Uses the global setting (1 hour)"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRangeRefusal},
						"zero": {AriaInvalid: "true", AriaDescribedBy: "zero-error zeroOut zeroHint", ServerError: serverRangeRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour", "zeroOut": "Uses the global setting (1 hour)"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"zero": {AriaInvalid: "true", AriaDescribedBy: "zero-error zeroOut zeroHint", ServerError: serverRangeRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour", "zeroOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"zero": {AriaInvalid: "true", AriaDescribedBy: "zeroOut zeroHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "pageshow restoring a different invalid value hands over to live check",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "abc", DefaultValue: "abc",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRefusal,
				},
			},
			Actions: []actionSpec{
				{Name: "pageshow with restored different invalid value", Type: "pageshow", Values: map[string]string{"idle": "xyz"}},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": ""},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "pageshow restoring a different valid value clears server error and invalid marking",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "abc", DefaultValue: "abc",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRefusal,
				},
			},
			Actions: []actionSpec{
				{Name: "pageshow with restored valid value", Type: "pageshow", Values: map[string]string{"idle": "3600"}},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": ""},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "editing and returning to the original refused value before debounce still hands over",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "abc", DefaultValue: "abc",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRefusal,
				},
			},
			Actions: []actionSpec{
				{Name: "input event leaving value equal to defaultValue", Type: "input", ID: "idle", Value: "abc"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": ""},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "ordinary edits on unrefused Sessions durations update the readout without setting aria-invalid",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "userSessionIdleTimeoutAmount", OutputID: "idleOut", Value: "3600", DefaultValue: "3600",
					Attrs:         map[string]string{"aria-describedby": "idleOut idleHint"},
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "160000000"},
				},
				{
					ID: "userSessionMaxLifetimeAmount", OutputID: "maxOut", Value: "86400", DefaultValue: "86400",
					Attrs:         map[string]string{"aria-describedby": "maxOut maxHint"},
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit idle timeout to invalid text", Type: "input", ID: "userSessionIdleTimeoutAmount", Value: "abc"},
				{Name: "edit idle timeout to too-long value", Type: "input", ID: "userSessionIdleTimeoutAmount", Value: "200000000"},
				{Name: "edit idle timeout back to valid value", Type: "input", ID: "userSessionIdleTimeoutAmount", Value: "5400"},
				{Name: "pageshow restoring invalid max lifetime", Type: "pageshow", Values: map[string]string{"userSessionMaxLifetimeAmount": "xyz"}},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": "1 hour", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutAmount": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeAmount": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number using digits 0 to 9.", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutAmount": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeAmount": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter at most 160,000,000 seconds.", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutAmount": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeAmount": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour, 30 minutes", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutAmount": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeAmount": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour, 30 minutes", "maxOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutAmount": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeAmount": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "ordinary edits on unrefused Tokens durations update the readout without setting aria-invalid",
			FormDataset: clientFormDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "tokenExpirationAmount", OutputID: "tokenOut", Value: "0", DefaultValue: "0",
					Attrs:         map[string]string{"aria-describedby": "tokenOut tokenHint"},
					OutputDataset: map[string]string{"durationGlobal": "3600", "durationMin": "0", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit token lifetime to invalid text", Type: "input", ID: "tokenExpirationAmount", Value: "abc"},
				{Name: "edit token lifetime to too-long value", Type: "input", ID: "tokenExpirationAmount", Value: "200000000"},
				{Name: "edit token lifetime to valid value", Type: "input", ID: "tokenExpirationAmount", Value: "600"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"tokenOut": "Uses the global setting (1 hour)"},
					fields: map[string]fieldState{
						"tokenExpirationAmount": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"tokenExpirationAmount": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "Enter at most 160,000,000 seconds."},
					fields: map[string]fieldState{
						"tokenExpirationAmount": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "10 minutes"},
					fields: map[string]fieldState{
						"tokenExpirationAmount": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "per-field data-duration-max bounds apply independently to sibling fields",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "shortField", OutputID: "shortOut", Value: "3600", DefaultValue: "3600",
					Attrs:         map[string]string{"aria-describedby": "shortOut"},
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "3600"},
				},
				{
					ID: "longField", OutputID: "longOut", Value: "3601", DefaultValue: "3601",
					Attrs:         map[string]string{"aria-describedby": "longOut"},
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "86400"},
				},
			},
			Actions: []actionSpec{
				{Name: "short field exceeds its own max", Type: "input", ID: "shortField", Value: "3601"},
				{Name: "long field exceeds its own max", Type: "input", ID: "longField", Value: "86401"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"shortOut": "1 hour", "longOut": "1 hour, 1 second"},
					fields: map[string]fieldState{
						"shortField": {AriaInvalid: "", AriaDescribedBy: "shortOut", ServerError: ""},
						"longField":  {AriaInvalid: "", AriaDescribedBy: "longOut", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"shortOut": "Enter at most 3,600 seconds.", "longOut": "1 hour, 1 second"},
					fields: map[string]fieldState{
						"shortField": {AriaInvalid: "", AriaDescribedBy: "shortOut", ServerError: ""},
						"longField":  {AriaInvalid: "", AriaDescribedBy: "longOut", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"shortOut": "Enter at most 3,600 seconds.", "longOut": "Enter at most 86,400 seconds."},
					fields: map[string]fieldState{
						"shortField": {AriaInvalid: "", AriaDescribedBy: "shortOut", ServerError: ""},
						"longField":  {AriaInvalid: "", AriaDescribedBy: "longOut", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "editing an unrefused sibling on a form with another refused duration keeps aria-invalid absent on the sibling",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "abc", DefaultValue: "abc",
					Attrs:       map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError: serverRefusal,
				},
				{
					ID: "max", OutputID: "maxOut", Value: "86400", DefaultValue: "86400",
					Attrs: map[string]string{"aria-describedby": "maxOut maxHint"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit unrefused sibling to invalid", Type: "input", ID: "max", Value: "oops"},
				{Name: "edit refused field to valid", Type: "input", ID: "idle", Value: "3600"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": "", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":  {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "", "maxOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":  {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour", "maxOut": "Enter a whole number using digits 0 to 9."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":  {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "global field refused on zero holds server refusal on load and hands over across -0 and +90",
			FormDataset: formDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "idle", OutputID: "idleOut", Value: "0", DefaultValue: "0",
					Attrs:         map[string]string{"aria-invalid": "true", "aria-describedby": "idle-error idleOut idleHint"},
					ServerError:   "Regular sessions: Enter at least 1 second.",
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit global zero to -0", Type: "input", ID: "idle", Value: "-0"},
				{Name: "edit to +90", Type: "input", ID: "idle", Value: "+90"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": ""},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: "Regular sessions: Enter at least 1 second."},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter at least 1 second."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 minute, 30 seconds"},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "client field refused on negative holds server refusal on load and clears invalid on -0",
			FormDataset: clientFormDataset,
			Strings:     englishStrings,
			Fields: []fieldSpec{
				{
					ID: "token", OutputID: "tokenOut", Value: "-1", DefaultValue: "-1",
					Attrs:         map[string]string{"aria-invalid": "true", "aria-describedby": "token-error tokenOut tokenHint"},
					ServerError:   "Enter at least 0 seconds.",
					OutputDataset: map[string]string{"durationGlobal": "3600", "durationMin": "0", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit negative to -0", Type: "input", ID: "token", Value: "-0"},
				{Name: "edit -0 to -5", Type: "input", ID: "token", Value: "-5"},
				{Name: "edit -5 to +0", Type: "input", ID: "token", Value: "+0"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"tokenOut": ""},
					fields: map[string]fieldState{
						"token": {AriaInvalid: "true", AriaDescribedBy: "token-error tokenOut tokenHint", ServerError: "Enter at least 0 seconds."},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "Uses the global setting (1 hour)"},
					fields: map[string]fieldState{
						"token": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "Enter at least 0 seconds."},
					fields: map[string]fieldState{
						"token": {AriaInvalid: "true", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "Uses the global setting (1 hour)"},
					fields: map[string]fieldState{
						"token": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
			},
		},
	}

	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "cases": cases})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), node, "-e", durationSetupRun)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	var results []struct {
		Name  string `json:"name"`
		Steps []struct {
			Step     string                `json:"step"`
			Readouts map[string]string     `json:"readouts"`
			Fields   map[string]fieldState `json:"fields"`
		} `json:"steps"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &results))
	require.Len(t, results, len(cases))
	for i, tc := range cases {
		require.Len(t, results[i].Steps, len(tc.want), tc.Name)
		for j, want := range tc.want {
			step := results[i].Steps[j]
			require.Equal(t, want.readouts, step.Readouts, "%s / step %q readouts", tc.Name, step.Step)
			require.Equal(t, want.fields, step.Fields, "%s / step %q fields", tc.Name, step.Step)
		}
	}
}

// durationFieldRun exercises setUpDurations on the new exact duration field control
// ([data-duration-field]) under Node: progressive enhancement from fixed visible unit to native
// <select>, exact bidirectional conversion, refused incompatible unit keeping amount/unit and
// explaining with both unit names, blank permitting any unit, malformed draft kept for correction,
// keyboard ArrowDown/ArrowUp skipping incompatible options (e.g. days -> months past weeks),
// chosen-unit range feedback, pageshow restoration, and server refusal handover (#1204 decisions
// 4, 6 and 7).
const durationFieldRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const results = [];
  const unitOptions = [
    { value: "seconds", text: "Seconds" },
    { value: "minutes", text: "Minutes" },
    { value: "hours", text: "Hours" },
    { value: "days", text: "Days" },
    { value: "weeks", text: "Weeks" },
    { value: "months", text: "Months (30 days each)" }
  ];
  request.cases.forEach(function (c) {
    const timers = new Map();
    let nextTimer = 1;
    const windowListeners = {};
    const form = { dataset: Object.assign({}, c.formDataset || {}) };
    const attrs = Object.assign({}, c.inputAttrs || {});
    const inputListeners = {};
    const selectListeners = {};
    const amountInput = {
      id: c.id,
      form: form,
      value: c.amount,
      defaultValue: c.amount,
      getAttribute: function (name) { return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null; },
      setAttribute: function (name, val) { attrs[name] = String(val); },
      removeAttribute: function (name) { delete attrs[name]; },
      hasAttribute: function (name) { return Object.prototype.hasOwnProperty.call(attrs, name); },
      addEventListener: function (type, fn) { (inputListeners[type] = inputListeners[type] || []).push(fn); },
      fire: function (type, ev) { (inputListeners[type] || []).forEach(function (fn) { fn(ev || {}); }); }
    };
    // HTML <input type="hidden"> has value mode "default": .value and .defaultValue share the same
    // underlying content attribute, so assigning .value also updates .defaultValue.
    let hiddenUnitAttr = c.unit;
    const hiddenUnit = {
      name: c.unitId,
      disabled: false,
      get value() { return hiddenUnitAttr; },
      set value(v) { hiddenUnitAttr = String(v); },
      get defaultValue() { return hiddenUnitAttr; },
      set defaultValue(v) { hiddenUnitAttr = String(v); }
    };
    const fixedUnit = { id: c.fixedUnitId, hidden: false, textContent: c.fixedUnitText || "" };
    const picker = { hidden: true };
    const initSelectUnit = c.initialSelectUnit || c.unit;
    const options = unitOptions.map(function (o) {
      return { value: o.value, textContent: o.text, selected: o.value === initSelectUnit };
    });
    const selectEl = {
      id: c.unitId,
      name: c.unitId,
      disabled: true,
      options: options,
      get selectedIndex() {
        return options.findIndex(function (o) { return o.selected; });
      },
      set selectedIndex(idx) {
        options.forEach(function (o, i) { o.selected = i === idx; });
      },
      get value() {
        const found = options.find(function (o) { return o.selected; });
        return found ? found.value : "";
      },
      set value(v) {
        options.forEach(function (o) { o.selected = o.value === v; });
      },
      addEventListener: function (type, fn) { (selectListeners[type] = selectListeners[type] || []).push(fn); },
      fire: function (type, ev) { (selectListeners[type] || []).forEach(function (fn) { fn(ev || {}); }); }
    };
    const output = {
      id: c.outputId,
      dataset: Object.assign({ durationFor: c.id }, c.outputDataset || {}),
      textContent: ""
    };
    const note = { id: c.noteId, textContent: "" };
    const monthNote = {
      id: c.unitId + "MonthNote",
      hidden: true,
      dataset: { durationMonthLabel: "Months (30 days each)" },
      textContent: ""
    };
    const liveStatuses = [];
    const fieldEl = {
      dataset: {
        durationAmountId: c.id,
        durationUnitId: c.unitId,
        durationMin: c.min || "1",
        durationMax: c.max || "160000000"
      },
      querySelector: function (sel) {
        if (sel === "[data-duration-fixed-unit]") return fixedUnit;
        if (sel === "[data-duration-unit-input]") return hiddenUnit;
        if (sel === "[data-duration-unit-picker]") return picker;
        if (sel === "[data-duration-unit-select]") return selectEl;
        if (sel === "[data-duration-for]") return output;
        if (sel === "[data-duration-unit-note]") return note;
        if (sel === "[data-duration-month-note]") return monthNote;
        return null;
      },
      appendChild: function (child) {
        liveStatuses.push(child);
        return child;
      }
    };
    let serverError = c.serverError ? {
      id: c.id + "-error",
      textContent: c.serverError,
      remove: function () { serverError = null; }
    } : null;
    const block = { textContent: JSON.stringify(c.strings || {}) };
    const ctx = {
      setTimeout: function (fn) { const id = nextTimer++; timers.set(id, fn); return id; },
      clearTimeout: function (id) { timers.delete(id); },
      document: {
        documentElement: { lang: "en", dataset: { catalogLang: "en" }, dir: "ltr" },
        createElement: function (tag) {
          const elAttrs = {};
          return {
            tagName: tag.toUpperCase(),
            className: "",
            textContent: "",
            setAttribute: function (k, v) { elAttrs[k] = String(v); },
            getAttribute: function (k) { return elAttrs[k] || null; }
          };
        },
        getElementById: function (id) {
          if (id === "js-i18n") return block;
          if (id === c.id) return amountInput;
          if (id === c.unitId) return selectEl;
          if (id === c.id + "-error") return serverError;
          return null;
        },
        querySelectorAll: function (sel) {
          if (sel === "[data-duration-field]") return [fieldEl];
          if (sel === "[data-duration-for]") return [output];
          return [];
        }
      },
      window: {
        addEventListener: function (type, fn) { (windowListeners[type] = windowListeners[type] || []).push(fn); }
      }
    };
    const flushTimers = function () {
      const pending = Array.from(timers.entries());
      timers.clear();
      pending.forEach(function (entry) { entry[1](); });
    };
    const snapshot = function () {
      return {
        amount: amountInput.value,
        selectUnit: selectEl.value,
        selectName: selectEl.name || "",
        hiddenUnit: hiddenUnit.value,
        hiddenDisabled: !!hiddenUnit.disabled,
        fixedHidden: fixedUnit.hidden,
        pickerHidden: picker.hidden,
        selectDisabled: selectEl.disabled,
        monthNoteHidden: monthNote.hidden,
        monthNoteText: monthNote.textContent,
        readout: output.textContent,
        note: note.textContent,
        status: liveStatuses.length > 0 ? liveStatuses[0].textContent : "",
        ariaInvalid: amountInput.getAttribute("aria-invalid") || "",
        ariaDescribedBy: amountInput.getAttribute("aria-describedby") || "",
        serverError: serverError ? serverError.textContent : ""
      };
    };
    vm.createContext(ctx);
    vm.runInContext(request.utils, ctx, { filename: "utils.js" });
    ctx.setUpDurations();
    const steps = [Object.assign({ step: "load" }, snapshot())];
    (c.actions || []).forEach(function (a) {
      if (a.type === "input") {
        amountInput.value = a.value;
        amountInput.fire("input");
        flushTimers();
      } else if (a.type === "select") {
        selectEl.value = a.value;
        selectEl.fire("change");
      } else if (a.type === "keydown") {
        let prevented = false;
        selectEl.fire("keydown", { key: a.key, altKey: false, ctrlKey: false, metaKey: false, preventDefault: function () { prevented = true; } });
        if (!prevented && (a.key === "ArrowDown" || a.key === "ArrowUp")) {
          const next = selectEl.selectedIndex + (a.key === "ArrowDown" ? 1 : -1);
          if (next >= 0 && next < options.length) {
            selectEl.selectedIndex = next;
            selectEl.fire("change");
          }
        }
      } else if (a.type === "pageshow") {
        if (a.amount !== undefined) amountInput.value = a.amount;
        if (a.selectUnit !== undefined) selectEl.value = a.selectUnit;
        if (a.unit !== undefined) {
          selectEl.value = a.unit;
          hiddenUnit.value = a.unit;
        }
        (windowListeners.pageshow || []).forEach(function (fn) { fn(); });
      }
      steps.push(Object.assign({ step: a.name }, snapshot()));
    });
    results.push({ name: c.name, steps: steps });
  });
  process.stdout.write(JSON.stringify(results));
});
`

func TestUtilsJS_DurationFieldsExactConversionAndKeyboard(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	jsStrings := map[string]string{
		"js.duration.zero_global":         "Uses the global setting ({{duration}})",
		"js.duration.invalid":             "Enter a whole number using digits 0 to 9.",
		"js.duration.min_exact":           "Enter at least {{min}}.",
		"js.duration.min_indivisible":     "Enter at least {{min}} (minimum: {{exactMin}}).",
		"js.duration.max_exact":           "Enter at most {{max}}.",
		"js.duration.max_indivisible":     "Enter at most {{max}} (maximum: {{exactMax}}).",
		"js.duration.no_unit_fit":         "No whole number fits in this unit (maximum: {{exactMax}}). Choose a smaller unit.",
		"js.duration.no_unit_fit_range":   "No whole number fits in this unit ({{exactMin}} to {{exactMax}}). Choose a smaller unit.",
		"js.duration.no_unit_fit_inherit": "No positive whole number fits in this unit (maximum: {{exactMax}}). Choose a smaller unit, or enter 0 to use the global setting.",
		"js.duration.cannot_convert":      "{{value}} can't be converted to {{toUnit}}. Clear the amount, choose {{toUnit}}, and enter a new number.",
		"js.duration.converted":           "Converted to {{value}}.",
	}

	type fieldAction struct {
		Name       string  `json:"name"`
		Type       string  `json:"type"`
		Value      string  `json:"value"`
		Key        string  `json:"key,omitempty"`
		Amount     *string `json:"amount,omitempty"`
		Unit       *string `json:"unit,omitempty"`
		SelectUnit *string `json:"selectUnit,omitempty"`
	}
	type fieldSnapshot struct {
		Step            string `json:"step"`
		Amount          string `json:"amount"`
		SelectUnit      string `json:"selectUnit"`
		SelectName      string `json:"selectName"`
		HiddenUnit      string `json:"hiddenUnit"`
		HiddenDisabled  bool   `json:"hiddenDisabled"`
		FixedHidden     bool   `json:"fixedHidden"`
		PickerHidden    bool   `json:"pickerHidden"`
		SelectDisabled  bool   `json:"selectDisabled"`
		MonthNoteHidden bool   `json:"monthNoteHidden"`
		MonthNoteText   string `json:"monthNoteText"`
		Readout         string `json:"readout"`
		Note            string `json:"note"`
		Status          string `json:"status"`
		AriaInvalid     string `json:"ariaInvalid"`
		AriaDescribedBy string `json:"ariaDescribedBy"`
		ServerError     string `json:"serverError"`
	}
	type fieldCase struct {
		Name              string            `json:"name"`
		ID                string            `json:"id"`
		UnitID            string            `json:"unitId"`
		FixedUnitID       string            `json:"fixedUnitId"`
		FixedUnitText     string            `json:"fixedUnitText"`
		OutputID          string            `json:"outputId"`
		NoteID            string            `json:"noteId"`
		Amount            string            `json:"amount"`
		Unit              string            `json:"unit"`
		InitialSelectUnit string            `json:"initialSelectUnit,omitempty"`
		Min               string            `json:"min"`
		Max               string            `json:"max"`
		InputAttrs        map[string]string `json:"inputAttrs"`
		FormDataset       map[string]string `json:"formDataset,omitempty"`
		OutputDataset     map[string]string `json:"outputDataset,omitempty"`
		ServerError       string            `json:"serverError,omitempty"`
		Strings           map[string]string `json:"strings"`
		Actions           []fieldAction     `json:"actions"`
	}

	restoredAmount := "2"
	restoredUnit := "hours"
	backAmount := "90"
	backSelectUnit := "seconds"

	cases := []fieldCase{
		{
			Name:          "exact conversion, refused incompatible unit, keyboard skip past weeks, clear-and-replace",
			ID:            "idleAmount",
			UnitID:        "idleUnit",
			FixedUnitID:   "idleFixedUnit",
			FixedUnitText: "Days",
			OutputID:      "idleDesc",
			NoteID:        "idleNote",
			Amount:        "30",
			Unit:          "days",
			Min:           "1",
			Max:           "160000000",
			InputAttrs:    map[string]string{"aria-describedby": "idleFixedUnit idleDesc idleHint"},
			Strings:       jsStrings,
			Actions: []fieldAction{
				{Name: "ArrowDown skips weeks to months", Type: "keydown", Key: "ArrowDown"},
				{Name: "ArrowUp skips weeks back to days", Type: "keydown", Key: "ArrowUp"},
				{Name: "explicit weeks selection refused", Type: "select", Value: "weeks"},
				{Name: "clear amount clears note", Type: "input", Value: ""},
				{Name: "blank permits weeks", Type: "select", Value: "weeks"},
				{Name: "enter 1 week", Type: "input", Value: "1"},
				{Name: "convert 1 week to 7 days", Type: "select", Value: "days"},
			},
		},
		{
			Name:          "malformed draft kept for correction and chosen-unit bounds including 61 months",
			ID:            "tokAmount",
			UnitID:        "tokUnit",
			FixedUnitID:   "tokFixedUnit",
			FixedUnitText: "Months (30 days each)",
			OutputID:      "tokDesc",
			NoteID:        "tokNote",
			Amount:        "1",
			Unit:          "months",
			Min:           "1",
			Max:           "160000000",
			InputAttrs:    map[string]string{"aria-describedby": "tokFixedUnit tokDesc tokHint"},
			Strings:       jsStrings,
			Actions: []fieldAction{
				{Name: "62 months shows 61-month cap and exact seconds", Type: "input", Value: "62"},
				{Name: "0 months shows indivisible min", Type: "input", Value: "0"},
				{Name: "decimal kept as malformed", Type: "input", Value: "1.5"},
				{Name: "unit switch while malformed keeps text and unit", Type: "select", Value: "days"},
				{Name: "pageshow restores saved pair", Type: "pageshow", Amount: &restoredAmount, Unit: &restoredUnit},
			},
		},
		{
			Name:          "no positive value fits in unit suggests smaller unit",
			ID:            "shortAmount",
			UnitID:        "shortUnit",
			FixedUnitID:   "shortFixedUnit",
			FixedUnitText: "Minutes",
			OutputID:      "shortDesc",
			NoteID:        "shortNote",
			Amount:        "1",
			Unit:          "minutes",
			Min:           "1",
			Max:           "30",
			InputAttrs:    map[string]string{"aria-describedby": "shortFixedUnit shortDesc shortHint"},
			Strings:       jsStrings,
			Actions:       nil,
		},
		{
			Name:          "server refusal held on load and handed over on edit",
			ID:            "refusedAmount",
			UnitID:        "refusedUnit",
			FixedUnitID:   "refusedFixedUnit",
			FixedUnitText: "Minutes",
			OutputID:      "refusedDesc",
			NoteID:        "refusedNote",
			Amount:        "1.5",
			Unit:          "minutes",
			Min:           "1",
			Max:           "160000000",
			InputAttrs:    map[string]string{"aria-invalid": "true", "aria-describedby": "refusedAmount-error refusedFixedUnit refusedDesc refusedHint"},
			ServerError:   "Enter a whole number using digits 0 to 9.",
			Strings:       jsStrings,
			Actions: []fieldAction{
				{Name: "edit to valid 5 minutes clears server error", Type: "input", Value: "5"},
			},
		},
		{
			Name:          "client inheritance stays 0 across all six units, opts out on positive, returns on 0, distinguishes fixed equal to global, and rejects blank or negative",
			ID:            "clientTokAmount",
			UnitID:        "clientTokUnit",
			FixedUnitID:   "clientTokFixedUnit",
			FixedUnitText: "Seconds",
			OutputID:      "clientTokDesc",
			NoteID:        "clientTokNote",
			Amount:        "0",
			Unit:          "seconds",
			Min:           "0",
			Max:           "160000000",
			InputAttrs:    map[string]string{"aria-describedby": "clientTokFixedUnit clientTokDesc clientTokHint tokensZeroHint"},
			FormDataset:   map[string]string{"durationZero": "Uses the global setting"},
			OutputDataset: map[string]string{"durationGlobal": "3600"},
			Strings:       jsStrings,
			Actions: []fieldAction{
				{Name: "0 seconds -> minutes stays 0 and inherits", Type: "select", Value: "minutes"},
				{Name: "0 minutes -> hours stays 0 and inherits", Type: "select", Value: "hours"},
				{Name: "0 hours -> days stays 0 and inherits", Type: "select", Value: "days"},
				{Name: "0 days -> weeks stays 0 and inherits", Type: "select", Value: "weeks"},
				{Name: "0 weeks -> months stays 0 and inherits", Type: "select", Value: "months"},
				{Name: "0 months -> hours stays 0 and inherits", Type: "select", Value: "hours"},
				{Name: "positive 1 hour equals global but displays fixed duration", Type: "input", Value: "1"},
				{Name: "0 restores inheritance", Type: "input", Value: "0"},
				{Name: "-0 also inherits", Type: "input", Value: "-0"},
				{Name: "blank never inherits", Type: "input", Value: ""},
				{Name: "negative shows chosen-unit min", Type: "input", Value: "-1"},
				{Name: "pageshow restores fixed 2 hours", Type: "pageshow", Amount: &restoredAmount, Unit: &restoredUnit},
			},
		},
		{
			Name:              "Back history restore before init and on pageshow keeps select authoritative and synced",
			ID:                "backAmount",
			UnitID:            "backUnit",
			FixedUnitID:       "backFixedUnit",
			FixedUnitText:     "Minutes",
			OutputID:          "backDesc",
			NoteID:            "backNote",
			Amount:            "90",
			Unit:              "minutes",
			InitialSelectUnit: "seconds",
			Min:               "1",
			Max:               "160000000",
			InputAttrs:        map[string]string{"aria-describedby": "backFixedUnit backDesc backHint"},
			Strings:           jsStrings,
			Actions: []fieldAction{
				{Name: "edit after pre-init restore keeps seconds", Type: "input", Value: "30"},
				{Name: "enter 60 seconds before converting to minutes", Type: "input", Value: "60"},
				{Name: "convert 60 seconds to 1 minute so hidden and select diverge on pageshow", Type: "select", Value: "minutes"},
				{Name: "pageshow restores select to seconds while hidden stays minutes", Type: "pageshow", Amount: &backAmount, SelectUnit: &backSelectUnit},
				{Name: "edit after pageshow restore keeps seconds", Type: "input", Value: "45"},
				{Name: "NEL blank permits unit change while BOM does not", Type: "input", Value: "\u0085"},
				{Name: "select months on NEL blank succeeds", Type: "select", Value: "months"},
				{Name: "BOM draft blocks unit change", Type: "input", Value: "\uFEFF"},
				{Name: "attempt select days on BOM stays months", Type: "select", Value: "days"},
			},
		},
		{
			Name:              "Back history restore with a different unit clears stale server refusal written for the server unit",
			ID:                "restoreRefusedAmount",
			UnitID:            "restoreRefusedUnit",
			FixedUnitID:       "restoreRefusedFixedUnit",
			FixedUnitText:     "Months (30 days each)",
			OutputID:          "restoreRefusedDesc",
			NoteID:            "restoreRefusedNote",
			Amount:            "62",
			Unit:              "months",
			InitialSelectUnit: "days",
			Min:               "1",
			Max:               "160000000",
			InputAttrs:        map[string]string{"aria-invalid": "true", "aria-describedby": "restoreRefusedAmount-error restoreRefusedFixedUnit restoreRefusedDesc restoreRefusedHint"},
			ServerError:       "Enter at most 61 months (maximum: 160,000,000 seconds).",
			Strings:           jsStrings,
			Actions:           nil,
		},
	}

	payload, err := json.Marshal(map[string]any{"utils": utilsJS(t), "cases": cases})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), node, "-e", durationFieldRun)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	var got []struct {
		Name  string          `json:"name"`
		Steps []fieldSnapshot `json:"steps"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))
	require.Len(t, got, len(cases))

	// Case 0: exact conversion, keyboard skip past weeks, refused weeks, blank-and-replace.
	s0 := got[0].Steps
	require.Len(t, s0, 8)
	// Load: enhanced, fixed unit hidden and removed from aria-describedby, select enabled and hidden unit disabled.
	assert.True(t, s0[0].FixedHidden)
	assert.False(t, s0[0].PickerHidden)
	assert.False(t, s0[0].SelectDisabled)
	assert.True(t, s0[0].HiddenDisabled)
	assert.Equal(t, "idleUnit", s0[0].SelectName)
	assert.True(t, s0[0].MonthNoteHidden)
	assert.Empty(t, s0[0].MonthNoteText)
	assert.Equal(t, "idleDesc idleHint", s0[0].AriaDescribedBy)
	assert.Equal(t, "30", s0[0].Amount)
	assert.Equal(t, "days", s0[0].SelectUnit)
	assert.Equal(t, "days", s0[0].HiddenUnit)
	assert.Equal(t, "30 days", s0[0].Readout)
	// ArrowDown skips weeks -> 1 month.
	assert.Equal(t, "1", s0[1].Amount)
	assert.Equal(t, "months", s0[1].SelectUnit)
	assert.Equal(t, "months", s0[1].HiddenUnit)
	assert.False(t, s0[1].MonthNoteHidden)
	assert.Equal(t, "Months (30 days each)", s0[1].MonthNoteText)
	assert.Equal(t, "30 days", s0[1].Readout)
	assert.Equal(t, "Converted to 1 month.", s0[1].Status)
	// ArrowUp skips weeks -> 30 days.
	assert.Equal(t, "30", s0[2].Amount)
	assert.Equal(t, "days", s0[2].SelectUnit)
	assert.Equal(t, "days", s0[2].HiddenUnit)
	assert.True(t, s0[2].MonthNoteHidden)
	assert.Empty(t, s0[2].MonthNoteText)
	assert.Equal(t, "Converted to 30 days.", s0[2].Status)
	// Explicit weeks selection refused, keeping 30 days and naming both units.
	assert.Equal(t, "30", s0[3].Amount)
	assert.Equal(t, "days", s0[3].SelectUnit)
	assert.Equal(t, "days", s0[3].HiddenUnit)
	assert.Equal(t, "30 days", s0[3].Readout)
	assert.Equal(t, "30 days can't be converted to Weeks. Clear the amount, choose Weeks, and enter a new number.", s0[3].Note)
	// Clear amount clears note.
	assert.Empty(t, s0[4].Note)
	assert.Equal(t, "Enter a whole number using digits 0 to 9.", s0[4].Readout)
	// Blank permits weeks.
	assert.Equal(t, "weeks", s0[5].SelectUnit)
	assert.Equal(t, "weeks", s0[5].HiddenUnit)
	// Enter 1 week -> 7 days readout.
	assert.Equal(t, "7 days", s0[6].Readout)
	// Convert 1 week -> 7 days.
	assert.Equal(t, "7", s0[7].Amount)
	assert.Equal(t, "days", s0[7].SelectUnit)
	assert.Equal(t, "days", s0[7].HiddenUnit)
	assert.Equal(t, "7 days", s0[7].Readout)

	// Case 1: chosen-unit bounds, malformed draft kept, pageshow restore.
	s1 := got[1].Steps
	require.Len(t, s1, 6)
	assert.Equal(t, "30 days", s1[0].Readout)
	assert.Equal(t, "Enter at most 61 months (maximum: 160,000,000 seconds).", s1[1].Readout)
	assert.Equal(t, "Enter at least 1 month (minimum: 1 second).", s1[2].Readout)
	assert.Equal(t, "Enter a whole number using digits 0 to 9.", s1[3].Readout)
	assert.Equal(t, "1.5", s1[4].Amount)
	assert.Equal(t, "months", s1[4].SelectUnit)
	assert.Equal(t, "months", s1[4].HiddenUnit)
	assert.Equal(t, "2", s1[5].Amount)
	assert.Equal(t, "hours", s1[5].SelectUnit)
	assert.Equal(t, "2 hours", s1[5].Readout)

	// Case 2: no positive value fits -> suggest smaller unit.
	s2 := got[2].Steps
	require.Len(t, s2, 1)
	assert.Equal(t, "No whole number fits in this unit (maximum: 30 seconds). Choose a smaller unit.", s2[0].Readout)

	// Case 3: server refusal held on load, cleared on edit.
	s3 := got[3].Steps
	require.Len(t, s3, 2)
	assert.Empty(t, s3[0].Readout)
	assert.Equal(t, "true", s3[0].AriaInvalid)
	assert.Equal(t, "refusedAmount-error refusedDesc refusedHint", s3[0].AriaDescribedBy)
	assert.Equal(t, "Enter a whole number using digits 0 to 9.", s3[0].ServerError)
	assert.Equal(t, "5 minutes", s3[1].Readout)
	assert.Empty(t, s3[1].AriaInvalid)
	assert.Equal(t, "refusedDesc refusedHint", s3[1].AriaDescribedBy)
	assert.Empty(t, s3[1].ServerError)

	// Case 4: client inheritance across all six units, fixed equal to global, blank/negative, pageshow.
	s4 := got[4].Steps
	require.Len(t, s4, 13)
	assert.Equal(t, "clientTokDesc clientTokHint tokensZeroHint", s4[0].AriaDescribedBy)
	assert.Equal(t, "0", s4[0].Amount)
	assert.Equal(t, "seconds", s4[0].HiddenUnit)
	assert.Equal(t, "Uses the global setting (1 hour)", s4[0].Readout)
	for idx, wantUnit := range []string{"minutes", "hours", "days", "weeks", "months", "hours"} {
		step := s4[idx+1]
		assert.Equal(t, "0", step.Amount, wantUnit)
		assert.Equal(t, wantUnit, step.SelectUnit, wantUnit)
		assert.Equal(t, wantUnit, step.HiddenUnit, wantUnit)
		assert.Equal(t, "Uses the global setting (1 hour)", step.Readout, wantUnit)
	}
	assert.Equal(t, "1 hour", s4[7].Readout, "fixed value equal to global 3600s shows just the duration")
	assert.Equal(t, "Uses the global setting (1 hour)", s4[8].Readout)
	assert.Equal(t, "Uses the global setting (1 hour)", s4[9].Readout)
	assert.Equal(t, "Enter a whole number using digits 0 to 9.", s4[10].Readout)
	assert.Equal(t, "Enter at least 0 hours.", s4[11].Readout)
	assert.Equal(t, "2", s4[12].Amount)
	assert.Equal(t, "hours", s4[12].HiddenUnit)
	assert.Equal(t, "2 hours", s4[12].Readout)

	// Case 5: Back history restore before init and on pageshow, plus Go-matching blank checks.
	s5 := got[5].Steps
	require.Len(t, s5, 10)
	assert.True(t, s5[0].HiddenDisabled)
	assert.Equal(t, "seconds", s5[0].SelectUnit, "pre-init restored select must not be overwritten by server hidden input")
	assert.Equal(t, "1 minute, 30 seconds", s5[0].Readout)
	assert.Equal(t, "30 seconds", s5[1].Readout)
	assert.Equal(t, "1 minute", s5[2].Readout)
	assert.Equal(t, "1", s5[3].Amount)
	assert.Equal(t, "minutes", s5[3].SelectUnit)
	assert.Equal(t, "minutes", s5[3].HiddenUnit)
	assert.Equal(t, "seconds", s5[4].SelectUnit)
	assert.Equal(t, "seconds", s5[4].HiddenUnit)
	assert.Equal(t, "1 minute, 30 seconds", s5[4].Readout)
	assert.Equal(t, "45 seconds", s5[5].Readout)
	assert.Equal(t, "months", s5[7].SelectUnit, "U+0085 counts as blank like Go strings.TrimSpace")
	assert.False(t, s5[7].MonthNoteHidden)
	assert.Equal(t, "months", s5[9].SelectUnit, "U+FEFF is not blank in Go strings.TrimSpace")

	// Case 6: Back history restore with a different unit clears stale server refusal even when the
	// amount equals its default (hiddenUnit.defaultValue is captured before syncUnitFromSelect).
	s6 := got[6].Steps
	require.Len(t, s6, 1)
	assert.Equal(t, "62", s6[0].Amount)
	assert.Equal(t, "days", s6[0].SelectUnit)
	assert.Equal(t, "days", s6[0].HiddenUnit)
	assert.Equal(t, "62 days", s6[0].Readout)
	assert.Empty(t, s6[0].ServerError, "stale refusal written for months must clear when Back restores days")
	assert.Empty(t, s6[0].AriaInvalid)
	assert.Equal(t, "restoreRefusedDesc restoreRefusedHint", s6[0].AriaDescribedBy)
}
