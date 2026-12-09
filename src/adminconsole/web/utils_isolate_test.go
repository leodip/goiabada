package web

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// isolateRun is the program TestUtilsJS_SentencesIsolateTheirValues runs under Node. For each case
// it loads the served utils.js into a fresh bare context, whose document carries the html element's
// dir, as both layouts write it, and the #js-i18n block the layouts write, here the case's own
// sentences, and evaluates the case's call there.
const isolateRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answers = [];
  request.cases.forEach(function (c) {
    const block = { textContent: JSON.stringify(request.strings) };
    const documentElement = { lang: "en", dataset: { catalogLang: "en" } };
    if (c.dir !== null) {
      documentElement.dir = c.dir;
    }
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
      answers.push({ type: typeof got, value: String(got) });
    } catch (err) {
      answers.push({ type: "thrown", value: String(err) });
    }
  });
  process.stdout.write(JSON.stringify(answers));
});
`

// The isolate characters, written out by code point (#936 decision 2).
const (
	jsLRI = "\u2066" // LEFT-TO-RIGHT ISOLATE
	jsFSI = "\u2068" // FIRST STRONG ISOLATE
	jsPDI = "\u2069" // POP DIRECTIONAL ISOLATE
)

// isolateStrings are the sentences the cases format, standing in for the page's catalog.
var isolateStrings = map[string]string{
	"js.sent":          "Sent to {{email}}.",
	"js.sent_markup":   "Sent to <b>{{email}}</b>.",
	"js.results.one":   "{{count}} match for {{query}}",
	"js.results.other": "{{count}} matches for {{query}}",
}

// isolateCase is one call into utils.js on a page whose html element writes dir, nil for one that
// writes none, and the string it must return.
type isolateCase struct {
	Dir  *string `json:"dir"`
	Call string  `json:"call"`
	want string
}

func isolateCases() []isolateCase {
	rtl, ltr := tag("rtl"), tag("ltr")
	var cases []isolateCase
	// In a right-to-left page each string value is isolated by its letters, in the text tFormat
	// writes and in the markup dialogMarkupFormat builds, where the isolate goes around the value
	// as escaped. An empty string and a number are substituted as they are.
	for _, v := range []struct{ value, text, markup string }{
		{`"user@example.com"`, jsLRI + "user@example.com" + jsPDI, jsLRI + "user@example.com" + jsPDI},
		{`"https://example.com/cb?a=1&b=2"`, jsLRI + "https://example.com/cb?a=1&b=2" + jsPDI, jsLRI + "https://example.com/cb?a=1&amp;b=2" + jsPDI},
		{`"+1 555 0100"`, jsLRI + "+1 555 0100" + jsPDI, jsLRI + "+1 555 0100" + jsPDI},
		{`"٠١٢٣"`, jsLRI + "٠١٢٣" + jsPDI, jsLRI + "٠١٢٣" + jsPDI},
		{`"ليلى"`, jsFSI + "ليلى" + jsPDI, jsFSI + "ليلى" + jsPDI},
		{`"דנה <x>"`, jsFSI + "דנה <x>" + jsPDI, jsFSI + "דנה &lt;x&gt;" + jsPDI},
		{`"Ana ليلى"`, jsFSI + "Ana ليلى" + jsPDI, jsFSI + "Ana ليلى" + jsPDI},
		{`""`, "", ""},
		{`42`, "42", "42"},
	} {
		cases = append(cases,
			isolateCase{rtl, `tFormat("js.sent", { email: ` + v.value + ` })`, "Sent to " + v.text + "."},
			isolateCase{rtl, `dialogMarkupFormat("js.sent_markup", { email: ` + v.value + ` }).html`,
				"Sent to <b>" + v.markup + "</b>."},
		)
	}
	return append(cases,
		// A counted phrase's count is a number, left as it is; its other values are isolated.
		isolateCase{rtl, `tCount("js.results", 3, { query: "abc" })`, "3 matches for " + jsLRI + "abc" + jsPDI},
		// In a left-to-right page, and in one that writes no dir, every value is substituted as
		// given, escaped in the dialog's markup and nothing more.
		isolateCase{ltr, `tFormat("js.sent", { email: "ليلى" })`, "Sent to ليلى."},
		isolateCase{ltr, `tFormat("js.sent", { email: "user@example.com" })`, "Sent to user@example.com."},
		isolateCase{ltr, `dialogMarkupFormat("js.sent_markup", { email: "a&b" }).html`, "Sent to <b>a&amp;b</b>."},
		isolateCase{ltr, `tCount("js.results", 1, { query: "abc" })`, "1 match for abc"},
		isolateCase{nil, `tFormat("js.sent", { email: "ليلى" })`, "Sent to ليلى."},
		isolateCase{nil, `dialogMarkupFormat("js.sent_markup", { email: "user@example.com" }).html`,
			"Sent to <b>user@example.com</b>."},
	)
}

// TestUtilsJS_SentencesIsolateTheirValues runs the served utils.js under Node and holds the
// console's two script formatters to #936 decision 2: in a right-to-left page, tFormat (and tCount
// through it) and dialogMarkupFormat wrap each string value they substitute in U+2068 FIRST STRONG
// ISOLATE when it holds a right-to-left letter and U+2066 LEFT-TO-RIGHT ISOLATE otherwise, closed by
// U+2069 POP DIRECTIONAL ISOLATE, dialogMarkupFormat after escaping it; an empty string and a number
// as they are. In a left-to-right page the output is what it was. Node not on PATH is fatal.
func TestUtilsJS_SentencesIsolateTheirValues(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is not on PATH: this test runs utils.js under Node, which the dev container and the " +
			"test jobs install at the version src/authserver/versions.yaml pins")
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "isolate.js")
	if writeErr := os.WriteFile(program, []byte(isolateRun), 0o600); writeErr != nil {
		t.Fatalf("writing the program: %v", writeErr)
	}
	cases := isolateCases()
	input, err := json.Marshal(map[string]any{"utils": utilsJS(t), "strings": isolateStrings, "cases": cases})
	if err != nil {
		t.Fatalf("encoding the cases: %v", err)
	}

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		t.Fatalf("running utils.js under Node: %v: %s", runErr, strings.TrimSpace(stderr.String()))
	}
	var answers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	if decodeErr := json.Unmarshal(stdout.Bytes(), &answers); decodeErr != nil {
		t.Fatalf("reading Node's answer: %v: %s", decodeErr, stdout.String())
	}
	if len(answers) != len(cases) {
		t.Fatalf("Node answered %d cases of %d", len(answers), len(cases))
	}
	for i, c := range cases {
		page := "no dir"
		if c.Dir != nil {
			page = "dir=" + *c.Dir
		}
		if got := answers[i]; got.Type != "string" || got.Value != c.want {
			t.Errorf("%s on a page with %s: got %s %+q, want string %+q", c.Call, page, got.Type, got.Value, c.want)
		}
	}
}

// dialogRun is the program the dialog behavior tests run under Node. It loads the served utils.js
// into a fresh bare context with a stand-in modal dialog whose elements record how messages are
// written (innerHTML vs textContent) and the order in which button answers prevent the form's
// default, close the dialog and invoke callbacks.
const dialogRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answers = request.cases.map(function (c) {
    const events = [];
    const writes = [];
    const dialog = {
      open: false,
      showModal: function () { this.open = true; events.push("showModal"); },
      close: function () { this.open = false; events.push("close"); },
    };
    const title = { innerText: "" };
    const message = {
      set innerHTML(v) { writes.push({ sink: "innerHTML", value: String(v) }); },
      set textContent(v) { writes.push({ sink: "textContent", value: String(v) }); },
      replaceChildren: function () { writes.push({ sink: "replaceChildren", value: "" }); },
    };
    const btn1 = { onclick: null };
    const btn2 = { onclick: null };
    const block = { textContent: JSON.stringify(request.strings) };
    const elements = {
      "js-i18n": block,
      "confirm_modalDialog": dialog,
      "confirm_modalDialogTitle": title,
      "confirm_modalDialogMessage": message,
      "confirm_btnModal1": btn1,
      "confirm_btnModal2": btn2,
    };
    const click = function (btn) {
      if (btn.onclick) {
        btn.onclick({ preventDefault: function () { events.push("preventDefault"); } });
      }
    };
    const context = {
      document: {
        documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
        getElementById: function (id) { return elements[id] || null; },
      },
      window: {},
      __harness: { events: events, dialog: dialog, title: title, btn1: btn1, btn2: btn2, click: click },
    };
    vm.createContext(context);
    vm.runInContext(request.utils, context, { filename: "utils.js" });
    vm.runInContext(c.script, context);
    return { open: dialog.open, title: title.innerText, writes: writes, events: events };
  });
  process.stdout.write(JSON.stringify(answers));
});
`

type dialogWrite struct {
	Sink  string `json:"sink"`
	Value string `json:"value"`
}

type dialogOutcome struct {
	Open   bool          `json:"open"`
	Title  string        `json:"title"`
	Writes []dialogWrite `json:"writes"`
	Events []string      `json:"events"`
}

func runDialogCases(t *testing.T, scripts []string) []dialogOutcome {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH: this test runs utils.js under Node, which the dev container and the "+
		"test jobs install at the version src/authserver/versions.yaml pins")

	program := filepath.Join(t.TempDir(), "dialog.js")
	require.NoError(t, os.WriteFile(program, []byte(dialogRun), 0o600))

	type reqCase struct {
		Script string `json:"script"`
	}
	cases := make([]reqCase, len(scripts))
	for i, s := range scripts {
		cases[i] = reqCase{Script: s}
	}
	payload, err := json.Marshal(map[string]any{
		"utils":   utilsJS(t),
		"strings": isolateStrings,
		"cases":   cases,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running utils.js under Node: %s", strings.TrimSpace(stderr.String()))

	var outcomes []dialogOutcome
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &outcomes), "reading Node's answer: %s", stdout.String())
	require.Len(t, outcomes, len(scripts))
	return outcomes
}

// TestUtilsJS_DialogEscapesValuesAndGuardsItsHTMLSink runs the served utils.js under Node against a
// stand-in dialog and holds the dialog's exempted innerHTML sink to two rules (#120):
// dialogMarkupFormat HTML-escapes every value (&, <, >, ", ', ampersand first, and non-strings),
// and showModalDialog writes a builder's result through innerHTML while routing a plain string or a
// forged { html } object through textContent.
func TestUtilsJS_DialogEscapesValuesAndGuardsItsHTMLSink(t *testing.T) {
	cases := []struct {
		name      string
		script    string
		wantSink  string
		wantValue string
	}{
		{
			name:      "escapes ampersand",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: "a&b" }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>a&amp;b</b>.",
		},
		{
			name:      "escapes less-than",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: "a<b" }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>a&lt;b</b>.",
		},
		{
			name:      "escapes greater-than",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: "a>b" }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>a&gt;b</b>.",
		},
		{
			name:      "escapes double quote",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: 'a"b' }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>a&quot;b</b>.",
		},
		{
			name:      "escapes single quote",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: "a'b" }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>a&#39;b</b>.",
		},
		{
			name:      "escapes all five characters and entity-shaped input without double-escaping",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: "a&<>\"'&lt;z" }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>a&amp;&lt;&gt;&quot;&#39;&amp;lt;z</b>.",
		},
		{
			name:      "escapes an HTML event payload",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: '<img src=x onerror=alert(1)>' }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>&lt;img src=x onerror=alert(1)&gt;</b>.",
		},
		{
			name:      "coerces non-string builder values",
			script:    `showModalDialog("confirm", "Title", dialogMarkupFormat("js.sent_markup", { email: 500 }));`,
			wantSink:  "innerHTML",
			wantValue: "Sent to <b>500</b>.",
		},
		{
			name:      "writes a plain string carrying markup as text",
			script:    `showModalDialog("confirm", "Title", "<b>not markup</b> <img src=x onerror=alert(1)>");`,
			wantSink:  "textContent",
			wantValue: "<b>not markup</b> <img src=x onerror=alert(1)>",
		},
		{
			name:      "writes a forged { html } object as text",
			script:    `showModalDialog("confirm", "Title", { html: "<b>forged</b>" });`,
			wantSink:  "textContent",
			wantValue: "[object Object]",
		},
	}

	scripts := make([]string, len(cases))
	for i, tc := range cases {
		scripts[i] = tc.script
	}
	outcomes := runDialogCases(t, scripts)

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := outcomes[i]
			assert.True(t, got.Open)
			assert.Equal(t, "Title", got.Title)
			assert.Equal(t, []dialogWrite{{Sink: tc.wantSink, Value: tc.wantValue}}, got.Writes)
		})
	}
}

// TestUtilsJS_DialogAnswerOrder runs the served utils.js under Node against a stand-in dialog and
// holds showModalDialog's button answers to #562: clicking either button prevents the form's
// default, closes the dialog, and only then runs its callback; a callback that opens another
// confirmation leaves the dialog open; and a subsequent call without callbacks runs neither
// previous callback.
func TestUtilsJS_DialogAnswerOrder(t *testing.T) {
	cases := []struct {
		name       string
		script     string
		wantOpen   bool
		wantTitle  string
		wantEvents []string
	}{
		{
			name: "btn1 prevents default, closes, then runs its callback",
			script: `
				showModalDialog("confirm", "First", "Body",
					function () { __harness.events.push("btn1"); },
					function () { __harness.events.push("btn2"); });
				__harness.events.length = 0;
				__harness.click(__harness.btn1);
			`,
			wantOpen:   false,
			wantTitle:  "First",
			wantEvents: []string{"preventDefault", "close", "btn1"},
		},
		{
			name: "btn2 prevents default, closes, then runs its callback",
			script: `
				showModalDialog("confirm", "First", "Body",
					function () { __harness.events.push("btn1"); },
					function () { __harness.events.push("btn2"); });
				__harness.events.length = 0;
				__harness.click(__harness.btn2);
			`,
			wantOpen:   false,
			wantTitle:  "First",
			wantEvents: []string{"preventDefault", "close", "btn2"},
		},
		{
			name: "a callback that reopens the dialog leaves it open",
			script: `
				showModalDialog("confirm", "First", "First?", null, function () {
					showModalDialog("confirm", "Second", "Second?");
				});
				__harness.events.length = 0;
				__harness.click(__harness.btn2);
			`,
			wantOpen:   true,
			wantTitle:  "Second",
			wantEvents: []string{"preventDefault", "close", "showModal"},
		},
		{
			name: "a call without callbacks after one with them runs neither old callback",
			script: `
				showModalDialog("confirm", "First", "First?",
					function () { __harness.events.push("old1"); },
					function () { __harness.events.push("old2"); });
				showModalDialog("confirm", "Second", "Second?");
				__harness.events.length = 0;
				__harness.click(__harness.btn1);
				__harness.click(__harness.btn2);
			`,
			wantOpen:   false,
			wantTitle:  "Second",
			wantEvents: []string{"preventDefault", "close", "preventDefault", "close"},
		},
	}

	scripts := make([]string, len(cases))
	for i, tc := range cases {
		scripts[i] = tc.script
	}
	outcomes := runDialogCases(t, scripts)

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := outcomes[i]
			assert.Equal(t, tc.wantOpen, got.Open)
			assert.Equal(t, tc.wantTitle, got.Title)
			assert.Equal(t, tc.wantEvents, got.Events)
		})
	}
}
