package web

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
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

// scriptStringsIn is the two sentences a script fills with a duration as the page hands them over
// in the language of ctx, read with Raw as the console's JSBootstrap reads them: the token tab's
// hint for a 0 and the verification wait (#667 decision 17).
func scriptStringsIn(ctx context.Context) map[string]string {
	return map[string]string{
		"js.duration.zero_global":    i18n.Raw(ctx, "js.duration.zero_global"),
		"js.email_verification.wait": i18n.Raw(ctx, "js.email_verification.wait"),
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

// The sentences a settings form gives describeSeconds, in its data-duration-* attributes, with the
// global setting's own duration, and the script string that says it, which the page's #js-i18n block
// holds (#667 decision 17).
const (
	englishMessages = `{durationInvalid: "Enter a whole number of seconds.", durationTooLong: "That is too long.", ` +
		`durationZero: "Uses the global setting", durationGlobal: "3600", durationMax: "160000000"}`
	englishNoGlobal = `{durationInvalid: "Enter a whole number of seconds.", durationTooLong: "That is too long.", ` +
		`durationZero: "Uses the global setting", durationMax: "160000000"}`
	englishNoZero     = `{durationInvalid: "Enter a whole number of seconds.", durationTooLong: "That is too long.", durationMax: "160000000"}`
	englishLowerMax   = `{durationInvalid: "Enter a whole number of seconds.", durationTooLong: "That is too long.", durationMax: "86400"}`
	englishHigherMax  = `{durationInvalid: "Enter a whole number of seconds.", durationTooLong: "That is too long.", durationMax: "200000000"}`
	portugueseMessage = `{durationInvalid: "Informe um número inteiro de segundos.", durationTooLong: "Longo demais.", ` +
		`durationZero: "Usa a configuração global", durationGlobal: "5400", durationMax: "160000000"}`
)

var (
	englishStrings    = map[string]string{"js.duration.zero_global": "Uses the global setting ({{duration}})"}
	portugueseStrings = map[string]string{"js.duration.zero_global": "Usa a configuração global ({{duration}})"}
)

// describeIn is a call of describeSeconds, as a settings field's readout makes it.
func describeIn(lang, value, messages, want string) durationCase {
	return durationCase{Lang: lang, CatalogLang: tag(lang), Call: "describeSeconds(" + value + ", " + messages + ")", want: want}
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
		// A settings field's readout: trimmed, digits only, zero meaning the global setting where the
		// form says so, and the cap of about five years.
		describeIn("en", `" 5400 "`, englishMessages, "1 hour, 30 minutes"),
		describeIn("en", `"abc"`, englishMessages, "Enter a whole number of seconds."),
		describeIn("en", `"1.5"`, englishMessages, "Enter a whole number of seconds."),
		describeIn("en", `"-1"`, englishMessages, "Enter a whole number of seconds."),
		describeIn("en", `""`, englishMessages, "Enter a whole number of seconds."),
		describeIn("en", `"0"`, englishMessages, "Uses the global setting (1 hour)").with(englishStrings),
		describeIn("en", `"0"`, englishNoGlobal, "Uses the global setting").with(englishStrings),
		// The script never punctuates the duration itself: without the sentence, the bare one.
		describeIn("en", `"0"`, englishMessages, "Uses the global setting"),
		describeIn("en", `"0"`, englishNoZero, "0 seconds"),
		describeIn("en", `"86400"`, englishMessages, "1 day"),
		describeIn("en", `"160000000"`, englishMessages, "1,851 days, 20 hours, 26 minutes, 40 seconds"),
		describeIn("en", `"160000001"`, englishMessages, "That is too long."),
		// The ceiling comes from the rendered data-duration-max attribute, not a hardcoded literal.
		describeIn("en", `"86400"`, englishLowerMax, "1 day"),
		describeIn("en", `"86401"`, englishLowerMax, "That is too long."),
		describeIn("en", `"160000001"`, englishHigherMax, "1,851 days, 20 hours, 26 minutes, 41 seconds"),
		describeIn("en", `"200000001"`, englishHigherMax, "That is too long."),
		describeIn("pt-BR", `"5400"`, portugueseMessage, "1 hora e 30 minutos"),
		describeIn("pt-BR", `"0"`, portugueseMessage, "Usa a configuração global (1 hora e 30 minutos)").with(portugueseStrings),
		describeIn("pt-BR", `"x"`, portugueseMessage, "Informe um número inteiro de segundos."),
		describeIn("pt-BR", `"160000000"`, portugueseMessage, "1.851 dias, 20 horas, 26 minutos e 40 segundos"),
		describeIn("pt-BR", `"160000001"`, portugueseMessage, "Longo demais."),

		// The duration speaks the catalog's language, with words from the runtime's CLDR data, and
		// never the language the page is marked with.
		// CLDR's French writes "1 heure" with a no-break space, as the browser shows it.
		formatIn("fr", "5400", settingsUnits, "1\u00a0heure et 30 minutes"),
		durationCase{Lang: "de-DE", CatalogLang: tag("pt-BR"), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hora e 30 minutos"},
		durationCase{Lang: "pt-BR", CatalogLang: tag("en"), Call: "formatDuration(5400, " + settingsUnits + ")",
			want: "1 hour, 30 minutes"},
		durationCase{Lang: "de-DE", CatalogLang: tag("en"), Call: `describeSeconds("0", ` + englishMessages + `)`,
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
		durationCase{Lang: "de-DE", CatalogLang: nil, Call: `describeSeconds("0", ` + englishMessages + `)`,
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
		durationCase{Lang: "ar", CatalogLang: tag("ar"), Call: `describeSeconds("0", ` + portugueseMessage + `)`,
			want: "Uses the global setting (" + jsFSI + "ساعة و30 دقيقة" + jsPDI + ")"}.with(englishStrings).rightToLeft(),
		durationCase{Lang: "ar", CatalogLang: tag("en"), Call: `describeSeconds("0", ` + portugueseMessage + `)`,
			want: "Uses the global setting (" + jsLRI + "1 hour, 30 minutes" + jsPDI + ")"}.with(englishStrings).rightToLeft(),
		// The same page left to right writes the duration as it is.
		durationCase{Lang: "ar", CatalogLang: tag("ar"), Dir: "ltr", Call: `describeSeconds("0", ` + portugueseMessage + `)`,
			want: "Uses the global setting (ساعة و30 دقيقة)"}.with(englishStrings),
	)
}

// TestUtilsJS_Durations runs the served utils.js under Node and holds what the shared duration
// formatter and a settings field's readout write to the table below (#645 decisions 1 to 3):
// the catalog's language, then English; CLDR's units, plurals, list joining and digit grouping; a
// fraction rounded up to a whole second; and nothing at all for what is not a finite number of zero
// or more. Node runs with German as its own default language, LC_ALL rather than LANG because the
// dev container sets LC_ALL, which outranks LANG, so a fallback to the runtime's default would show
// as German rather than pass. Node not on PATH is fatal, as it is to core's script check.
//
// A Node upgrade whose CLDR data words a duration differently fails here, at the version bump.
func TestUtilsJS_Durations(t *testing.T) {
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
	cases := durationCases()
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
// a form holding duration fields, including a refused field (aria-invalid="true" with its
// <id>-error element and aria-describedby tokens) and siblings. Timers are driven synchronously by
// flushTimers() so the test observes page-load, pageshow restore, and debounced input edits
// without real sleeps (#845 decision 14 and D2).
const durationSetupRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const results = [];
  request.cases.forEach(function (c) {
    const timers = new Map();
    let nextTimer = 1;
    const windowListeners = {};
    const form = { dataset: Object.assign({}, c.formDataset || {}) };
    const inputs = {};
    const serverErrors = {};
    const outputs = [];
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
      outputs.push({
        id: f.outputId,
        dataset: Object.assign({ durationFor: f.id }, f.outputDataset || {}),
        textContent: ""
      });
    });
    const block = { textContent: JSON.stringify(c.strings || {}) };
    const ctx = {
      setTimeout: function (fn) { const id = nextTimer++; timers.set(id, fn); return id; },
      clearTimeout: function (id) { timers.delete(id); },
      document: {
        documentElement: { lang: "en", dataset: { catalogLang: "en" }, dir: "ltr" },
        getElementById: function (id) {
          if (id === "js-i18n") { return block; }
          if (Object.prototype.hasOwnProperty.call(inputs, id)) { return inputs[id]; }
          if (Object.prototype.hasOwnProperty.call(serverErrors, id)) { return serverErrors[id]; }
          return null;
        },
        querySelectorAll: function (sel) {
          return sel === "[data-duration-for]" ? outputs : [];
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
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	formDataset := map[string]string{
		"durationInvalid": "Enter a whole number of seconds.",
		"durationTooLong": "That is too long.",
	}
	clientFormDataset := map[string]string{
		"durationInvalid": "Enter a whole number of seconds.",
		"durationTooLong": "That is too long.",
		"durationZero":    "Uses the global setting",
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

	const serverRefusal = "Enter the idle timeout as a whole number of seconds."
	const serverRangeRefusal = "The idle timeout can't be longer than the maximum lifetime."

	cases := []setupCase{
		{
			Name:        "first edit of refused duration to another invalid value removes server error and keeps invalid marking",
			FormDataset: formDataset,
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
					readouts: map[string]string{"idleOut": "", "maxOut": "1 day", "otherOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "", "maxOut": "1 day", "otherOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number of seconds.", "maxOut": "1 day", "otherOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour, 30 minutes", "maxOut": "1 day", "otherOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle":         {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":          {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
						"otherInvalid": {AriaInvalid: "", AriaDescribedBy: "otherOut otherHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number of seconds.", "maxOut": "1 day", "otherOut": "Enter a whole number of seconds."},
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
					readouts: map[string]string{"idleOut": "That is too long."},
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
					readouts: map[string]string{"idleOut": "1 hour", "zeroOut": "Enter a whole number of seconds."},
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
					readouts: map[string]string{"idleOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "pageshow restoring a different valid value clears server error and invalid marking",
			FormDataset: formDataset,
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
					readouts: map[string]string{"idleOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "ordinary edits on unrefused Sessions durations update the readout without setting aria-invalid",
			FormDataset: formDataset,
			Fields: []fieldSpec{
				{
					ID: "userSessionIdleTimeoutInSeconds", OutputID: "idleOut", Value: "3600", DefaultValue: "3600",
					Attrs:         map[string]string{"aria-describedby": "idleOut idleHint"},
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "160000000"},
				},
				{
					ID: "userSessionMaxLifetimeInSeconds", OutputID: "maxOut", Value: "86400", DefaultValue: "86400",
					Attrs:         map[string]string{"aria-describedby": "maxOut maxHint"},
					OutputDataset: map[string]string{"durationMin": "1", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit idle timeout to invalid text", Type: "input", ID: "userSessionIdleTimeoutInSeconds", Value: "abc"},
				{Name: "edit idle timeout to too-long value", Type: "input", ID: "userSessionIdleTimeoutInSeconds", Value: "200000000"},
				{Name: "edit idle timeout back to valid value", Type: "input", ID: "userSessionIdleTimeoutInSeconds", Value: "5400"},
				{Name: "pageshow restoring invalid max lifetime", Type: "pageshow", Values: map[string]string{"userSessionMaxLifetimeInSeconds": "xyz"}},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"idleOut": "1 hour", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutInSeconds": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeInSeconds": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "Enter a whole number of seconds.", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutInSeconds": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeInSeconds": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "That is too long.", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutInSeconds": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeInSeconds": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour, 30 minutes", "maxOut": "1 day"},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutInSeconds": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeInSeconds": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour, 30 minutes", "maxOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"userSessionIdleTimeoutInSeconds": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"userSessionMaxLifetimeInSeconds": {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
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
					ID: "tokenExpirationInSeconds", OutputID: "tokenOut", Value: "0", DefaultValue: "0",
					Attrs:         map[string]string{"aria-describedby": "tokenOut tokenHint"},
					OutputDataset: map[string]string{"durationGlobal": "3600", "durationMin": "0", "durationMax": "160000000"},
				},
			},
			Actions: []actionSpec{
				{Name: "edit token lifetime to invalid text", Type: "input", ID: "tokenExpirationInSeconds", Value: "abc"},
				{Name: "edit token lifetime to too-long value", Type: "input", ID: "tokenExpirationInSeconds", Value: "200000000"},
				{Name: "edit token lifetime to valid value", Type: "input", ID: "tokenExpirationInSeconds", Value: "600"},
			},
			want: []stepWant{
				{
					readouts: map[string]string{"tokenOut": "Uses the global setting (1 hour)"},
					fields: map[string]fieldState{
						"tokenExpirationInSeconds": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"tokenExpirationInSeconds": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "That is too long."},
					fields: map[string]fieldState{
						"tokenExpirationInSeconds": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"tokenOut": "10 minutes"},
					fields: map[string]fieldState{
						"tokenExpirationInSeconds": {AriaInvalid: "", AriaDescribedBy: "tokenOut tokenHint", ServerError: ""},
					},
				},
			},
		},
		{
			Name:        "per-field data-duration-max bounds apply independently to sibling fields",
			FormDataset: formDataset,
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
					readouts: map[string]string{"shortOut": "That is too long.", "longOut": "1 hour, 1 second"},
					fields: map[string]fieldState{
						"shortField": {AriaInvalid: "", AriaDescribedBy: "shortOut", ServerError: ""},
						"longField":  {AriaInvalid: "", AriaDescribedBy: "longOut", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"shortOut": "That is too long.", "longOut": "That is too long."},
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
					readouts: map[string]string{"idleOut": "", "maxOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "true", AriaDescribedBy: "idle-error idleOut idleHint", ServerError: serverRefusal},
						"max":  {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
					},
				},
				{
					readouts: map[string]string{"idleOut": "1 hour", "maxOut": "Enter a whole number of seconds."},
					fields: map[string]fieldState{
						"idle": {AriaInvalid: "", AriaDescribedBy: "idleOut idleHint", ServerError: ""},
						"max":  {AriaInvalid: "", AriaDescribedBy: "maxOut maxHint", ServerError: ""},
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
