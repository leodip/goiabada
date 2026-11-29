package web

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
