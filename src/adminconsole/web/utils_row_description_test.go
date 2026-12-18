package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rowDescriptionRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  function make(tag) {
    const el = { tagName: tag.toUpperCase(), className: "", dir: "", attributes: {}, childNodes: [] };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push({ text: String(v) }); } }
    });
    el.appendChild = function (c) { el.childNodes.push(c); return c; };
    el.append = function () { Array.prototype.forEach.call(arguments, function (c) { el.appendChild(c); }); };
    el.setAttribute = function (k, v) {
      if (k === "class") { el.className = String(v); }
      el.attributes[k] = String(v);
    };
    return el;
  }
  function serialize(n) {
    if (!n) { return null; }
    if (!n.tagName) { return { text: n.text }; }
    return {
      tag: n.tagName.toLowerCase(),
      className: n.className,
      dir: n.dir,
      attributes: n.attributes,
      children: n.childNodes.map(serialize)
    };
  }
  const block = { textContent: JSON.stringify(request.strings) };
  const context = {
    String: String, Array: Array, Object: Object, JSON: JSON,
    document: {
      documentElement: { lang: "en", dir: request.dir || "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) { return id === "js-i18n" ? block : null; },
      createElement: function (tag) { return make(tag); },
      createElementNS: function (_ns, tag) { return make(tag); }
    },
    window: {}
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  const results = request.cases.map(function (c) {
    if (typeof context.rowDescription !== "function") {
      return { error: "rowDescription is not defined" };
    }
    try {
      const node = context.rowDescription(c.value, c.record, c.variant);
      return { node: serialize(node) };
    } catch (err) {
      return { error: String(err && err.stack || err) };
    }
  });
  process.stdout.write(JSON.stringify(results));
});
`

func TestUtilsJS_RowDescription(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err)
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)

	type jsCase struct {
		Value   string `json:"value"`
		Record  string `json:"record"`
		Variant string `json:"variant"`
	}
	cases := []jsCase{
		{Value: "", Record: "orders-api", Variant: ""},
		{Value: "One\r\nTwo\rThree", Record: "orders-api", Variant: ""},
		{Value: "North\nSouth\r\nEast\rWest <ops>", Record: "export", Variant: ""},
		{Value: "123!\n456!\n789!\nمرحبا", Record: "rtl-perm", Variant: "secondary"},
		{Value: "1.\n2.\n3.\n\u0640مرحبا", Record: "tatweel-perm", Variant: ""},
		{Value: "مرحبا\n123!\n456!\n789 (v2)", Record: "rtl-first", Variant: ""},
		{Value: strings.Repeat("\n", 100), Record: "blanks", Variant: ""},
	}
	payload, err := json.Marshal(map[string]any{
		"utils": string(utils),
		"dir":   "ltr",
		"strings": map[string]string{
			"js.row_description.show_more": "Show more",
			"js.row_description.show_less": "Show less",
		},
		"cases": cases,
	})
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "row_description.js")
	require.NoError(t, os.WriteFile(program, []byte(rowDescriptionRun), 0o600))
	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	type serializedNode struct {
		Tag        string            `json:"tag"`
		ClassName  string            `json:"className"`
		Dir        string            `json:"dir"`
		Attributes map[string]string `json:"attributes"`
		Text       string            `json:"text"`
		Children   []serializedNode  `json:"children"`
	}
	var results []struct {
		Node  *serializedNode `json:"node"`
		Error string          `json:"error"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &results))
	require.Len(t, results, len(cases))
	for i, r := range results {
		require.Empty(t, r.Error, "case %d", i)
	}

	// Case 0: empty -> null.
	assert.Nil(t, results[0].Node)

	// Case 1: 3 lines with CRLF/CR -> no <details>, bare <bdi class="whitespace-pre-line">.
	require.NotNil(t, results[1].Node)
	assert.Equal(t, "div", results[1].Node.Tag)
	assert.Equal(t, "row-description", results[1].Node.ClassName)
	require.Len(t, results[1].Node.Children, 1)
	assert.Equal(t, "bdi", results[1].Node.Children[0].Tag)
	assert.Equal(t, "whitespace-pre-line", results[1].Node.Children[0].ClassName)
	assert.Empty(t, results[1].Node.Children[0].Dir)
	assert.Equal(t, []serializedNode{{Text: "One\nTwo\nThree"}}, results[1].Node.Children[0].Children)

	// Case 2: 4 lines with mixed endings -> split with ltr on both <bdi>s and <details>/<summary>.
	n2 := results[2].Node
	require.NotNil(t, n2)
	assert.Equal(t, "row-description", n2.ClassName)
	require.Len(t, n2.Children, 2)
	assert.Equal(t, "row-description-preview", n2.Children[0].ClassName)
	assert.Equal(t, "ltr", n2.Children[0].Children[0].Dir)
	assert.Equal(t, "North\nSouth\nEast", n2.Children[0].Children[0].Children[0].Text)
	det2 := n2.Children[1]
	assert.Equal(t, "details", det2.Tag)
	assert.Equal(t, "row-description-details", det2.ClassName)
	require.Len(t, det2.Children, 2)
	sum2 := det2.Children[0]
	assert.Equal(t, "summary", sum2.Tag)
	assert.Equal(t, "row-description-summary", sum2.ClassName)
	require.Len(t, sum2.Children, 4)
	assert.Equal(t, "svg", sum2.Children[0].Tag)
	assert.Equal(t, "row-description-chevron", sum2.Children[0].ClassName)
	assert.Equal(t, "true", sum2.Children[0].Attributes["aria-hidden"])
	assert.Equal(t, "row-description-more", sum2.Children[1].ClassName)
	assert.Equal(t, "Show more", sum2.Children[1].Children[0].Text)
	assert.Equal(t, "row-description-less", sum2.Children[2].ClassName)
	assert.Equal(t, "Show less", sum2.Children[2].Children[0].Text)
	assert.Equal(t, "sr-only", sum2.Children[3].ClassName)
	assert.Equal(t, " export", sum2.Children[3].Children[0].Text)
	rest2 := det2.Children[1]
	assert.Equal(t, "row-description-rest", rest2.ClassName)
	assert.Equal(t, "ltr", rest2.Children[0].Dir)
	assert.Equal(t, "West <ops>", rest2.Children[0].Children[0].Text)

	// Case 3: RTL after split -> both preview and rest get dir="rtl", secondary class applied.
	n3 := results[3].Node
	require.NotNil(t, n3)
	assert.Equal(t, "row-description row-description-secondary", n3.ClassName)
	assert.Equal(t, "rtl", n3.Children[0].Children[0].Dir)
	assert.Equal(t, "123!\n456!\n789!", n3.Children[0].Children[0].Children[0].Text)
	assert.Equal(t, "rtl", n3.Children[1].Children[1].Children[0].Dir)
	assert.Equal(t, "مرحبا", n3.Children[1].Children[1].Children[0].Children[0].Text)

	// Case 4: Arabic tatweel (U+0640, bidi class AL, script Common) after split -> dir="rtl" on both halves.
	n4 := results[4].Node
	require.NotNil(t, n4)
	assert.Equal(t, "rtl", n4.Children[0].Children[0].Dir)
	assert.Equal(t, "1.\n2.\n3.", n4.Children[0].Children[0].Children[0].Text)
	assert.Equal(t, "rtl", n4.Children[1].Children[1].Children[0].Dir)
	assert.Equal(t, "\u0640مرحبا", n4.Children[1].Children[1].Children[0].Children[0].Text)

	// Case 5: RTL before split -> line 4 with Latin also inherits dir="rtl".
	n5 := results[5].Node
	require.NotNil(t, n5)
	assert.Equal(t, "rtl", n5.Children[0].Children[0].Dir)
	assert.Equal(t, "rtl", n5.Children[1].Children[1].Children[0].Dir)
	assert.Equal(t, "789 (v2)", n5.Children[1].Children[1].Children[0].Children[0].Text)

	// Case 6: 100 breaks -> preview has 2 breaks (3 blank lines), rest has 97 breaks.
	n6 := results[6].Node
	require.NotNil(t, n6)
	assert.Equal(t, "\n\n", n6.Children[0].Children[0].Children[0].Text)
	assert.Equal(t, strings.Repeat("\n", 97), n6.Children[1].Children[1].Children[0].Children[0].Text)
}

func TestUtilsJS_RowDescription_UsesNativeDirMatchesWhenAvailable(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err)
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)

	script := `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const probes = [];
  function make(tag) {
    const el = { tagName: tag.toUpperCase(), className: "", dir: "", attributes: {}, childNodes: [] };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push({ text: String(v) }); } }
    });
    el.appendChild = function (c) { el.childNodes.push(c); return c; };
    el.setAttribute = function (k, v) { el.attributes[k] = String(v); };
    el.matches = function (sel) {
      probes.push({ tag: el.tagName, dir: el.dir, text: el.textContent, sel: sel });
      if (sel === ":dir(rtl)") { return el.textContent.indexOf("\u0640") >= 0; }
      if (sel === ":dir(ltr)") { return el.textContent.indexOf("\u0640") < 0; }
      return false;
    };
    return el;
  }
  const block = { textContent: JSON.stringify({ "js.row_description.show_more": "Show more", "js.row_description.show_less": "Show less" }) };
  const context = {
    String: String, Array: Array, Object: Object, JSON: JSON,
    document: {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) { return id === "js-i18n" ? block : null; },
      createElement: function (tag) { return make(tag); },
      createElementNS: function (_ns, tag) { return make(tag); }
    },
    window: {}
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  const rtl = context.splitRowDescription("1.\r\n2.\r3.\n\u0640hello");
  const ltr = context.splitRowDescription("1.\n2.\n3.\nhello");
  process.stdout.write(JSON.stringify({ rtl: rtl, ltr: ltr, probes: probes }));
});
`
	payload, err := json.Marshal(map[string]any{"utils": string(utils)})
	require.NoError(t, err)
	program := filepath.Join(t.TempDir(), "native_dir.js")
	require.NoError(t, os.WriteFile(program, []byte(script), 0o600))
	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	var out struct {
		RTL    struct{ Dir string } `json:"rtl"`
		LTR    struct{ Dir string } `json:"ltr"`
		Probes []struct {
			Tag  string `json:"tag"`
			Dir  string `json:"dir"`
			Text string `json:"text"`
			Sel  string `json:"sel"`
		} `json:"probes"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))
	assert.Equal(t, "rtl", out.RTL.Dir)
	assert.Equal(t, "ltr", out.LTR.Dir)
	require.NotEmpty(t, out.Probes)
	assert.Equal(t, "BDI", out.Probes[0].Tag)
	assert.Equal(t, "auto", out.Probes[0].Dir)
	assert.Equal(t, "1.\n2.\n3.\n\u0640hello", out.Probes[0].Text)
	assert.Equal(t, ":dir(rtl)", out.Probes[0].Sel)
}
