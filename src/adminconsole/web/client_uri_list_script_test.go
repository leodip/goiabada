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

// clientURIListRun runs utils.js and pages/client-uri-list.js under Node against a DOM pre-filled
// with stored rows (some carrying a [data-list-problems] notice) so the tests can edit the list
// and inspect both the remaining rows' notices and the payload sent on save.
const clientURIListRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  function camel(name) { return name.replace(/-([a-z])/g, function (m, ch) { return ch.toUpperCase(); }); }
  function matches(e, sel) {
    if (!e.tagName) { return false; }
    if (e.selector === sel) { return true; }
    const data = /^\[data-([a-z-]+)\]$/.exec(sel);
    if (data) { return camel(data[1]) in e.dataset; }
    return /^[a-z]+$/.test(sel) && e.tagName === sel.toUpperCase();
  }
  function descendants(el) {
    const out = [];
    el.childNodes.forEach(function (child) {
      if (child.tagName) { out.push(child); out.push.apply(out, descendants(child)); }
    });
    return out;
  }
  function text(value) { return { text: String(value), parent: null }; }
  function adopt(child, parent) {
    if (typeof child === "string") { child = text(child); }
    if (child.parent && child.parent !== parent) { child.parent.childNodes.splice(child.parent.childNodes.indexOf(child), 1); }
    child.parent = parent;
    return child;
  }
  function make(tag, root) {
    const el = { tagName: tag.toUpperCase(), className: "", dir: "", hidden: false, value: "", disabled: false, type: "",
      dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {}, root: root };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (value) { el.childNodes = []; if (String(value) !== "") { el.childNodes.push(adopt(text(value), el)); } }
    });
    Object.defineProperty(el, "children", { get: function () { return el.childNodes.filter(function (n) { return n.tagName; }); } });
    Object.defineProperty(el, "nextElementSibling", { get: function () { return sibling(el, 1); } });
    Object.defineProperty(el, "previousElementSibling", { get: function () { return sibling(el, -1); } });
    el.appendChild = function (child) { el.childNodes.push(adopt(child, el)); return child; };
    el.append = function () { Array.prototype.forEach.call(arguments, function (child) { el.appendChild(child); }); };
    el.remove = function () { if (el.parent) { el.parent.childNodes.splice(el.parent.childNodes.indexOf(el), 1); el.parent = null; } };
    el.setAttribute = function (name, value) { el.attributes[name] = String(value); };
    el.removeAttribute = function (name) { delete el.attributes[name]; };
    el.addEventListener = function (type, fn) { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    el.fire = function (type, event) {
      (el.listeners[type] || []).forEach(function (fn) { fn(Object.assign({ target: el, key: "", preventDefault: function () {} }, event)); });
    };
    el.focus = function () {};
    el.closest = function (sel) { for (let e = el; e && e.tagName; e = e.parent) { if (matches(e, sel)) { return e; } } return null; };
    el.querySelectorAll = function (sel) { return descendants(el).filter(function (e) { return matches(e, sel); }); };
    el.querySelector = function (sel) {
      const found = el.querySelectorAll(sel)[0];
      if (found || !el.root) { return found || null; }
      const made = make("div", false);
      made.selector = sel;
      const data = /^\[data-([a-z-]+)\]$/.exec(sel);
      if (data) { made.dataset[camel(data[1])] = ""; }
      el.appendChild(made);
      return made;
    };
    return el;
  }
  function sibling(el, step) {
    if (!el.parent) { return null; }
    const kids = el.parent.children;
    return kids[kids.indexOf(el) + step] || null;
  }

  const answers = request.cases.map(function (c) {
    const byId = {};
    const form = make("form", true);
    form.id = "uriListForm";
    Object.assign(form.dataset, {
      saveUrl: "/admin/clients/7/redirect-uris",
      clientId: "7",
      listKey: "redirectURIs",
      expectedKey: "expectedRedirectURIs",
      invalid: "Invalid URL",
      duplicate: "Duplicate URL",
      added: "Added",
      removed: "Removed",
      removeLabel: "Remove"
    });
    const rows = make("tbody", false);
    rows.dataset.listRows = "";
    form.appendChild(rows);
    byId.uriListForm = form;
    byId.uriListStatus = make("div", false);

    c.initialRows.forEach(function (item) {
      const tr = make("tr", false);
      tr.dataset.value = item.uri;
      const td = make("td", false);
      if (item.problems && item.problems.length > 0) {
        td.className = "cell-wrap";
        const uriDiv = make("div", false);
        uriDiv.className = "cell-mono cell-wrap";
        const bdi = make("bdi", false);
        bdi.dir = "ltr";
        bdi.textContent = item.uri;
        uriDiv.appendChild(bdi);
        const notice = make("div", false);
        notice.className = "notice notice-caution mt-2";
        notice.dataset.listProblems = "";
        item.problems.forEach(function (msg) {
          const p = make("p", false);
          p.textContent = msg;
          notice.appendChild(p);
        });
        td.append(uriDiv, notice);
      } else {
        td.className = "cell-mono cell-wrap";
        const bdi = make("bdi", false);
        bdi.dir = "ltr";
        bdi.textContent = item.uri;
        td.appendChild(bdi);
      }
      const actions = make("td", false);
      actions.className = "cell-actions";
      const remove = make("button", false);
      remove.type = "button";
      remove.dataset.listRemove = "";
      remove.textContent = "Remove";
      actions.appendChild(remove);
      tr.append(td, actions);
      rows.appendChild(tr);
    });

    const saved = [];
    const context = {
      Number: Number, String: String, Array: Array, Object: Object, JSON: JSON, URL: URL,
      window: { addEventListener: function () {}, location: {} },
      document: {
        documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
        getElementById: function (id) { return byId[id] || (byId[id] = make("div", true)); },
        createElement: function (tag) { return make(tag, false); }
      },
      saved: saved
    };
    vm.createContext(context);
    try {
      vm.runInContext(request.utils, context, { filename: "utils.js" });
      vm.runInContext("confirmChanges = function (f, fn) { fn(); }; sendAjaxRequest = function (props) { saved.push(JSON.parse(props.bodyData)); };", context);
      vm.runInContext(request.script, context, { filename: "client-uri-list.js" });
      vm.runInContext(c.steps, context, { filename: c.name });
      const resultRows = rows.children.map(function (tr) {
        const notice = tr.querySelector("[data-list-problems]");
        const bdi = tr.querySelector("bdi");
        return {
          uri: tr.dataset.value,
          cellClass: tr.children[0].className,
          bdiDir: bdi ? bdi.dir : "",
          problems: notice ? notice.children.map(function (el) { return el.textContent; }) : []
        };
      });
      return { rows: resultRows, saved: saved };
    } catch (err) {
      return { error: String(err && err.stack || err) };
    }
  });
  process.stdout.write(JSON.stringify(answers));
});
`

type uriListInitialRow struct {
	URI      string   `json:"uri"`
	Problems []string `json:"problems,omitempty"`
}

type uriListCase struct {
	Name        string              `json:"name"`
	InitialRows []uriListInitialRow `json:"initialRows"`
	Steps       string              `json:"steps"`
}

type uriListRowState struct {
	URI       string   `json:"uri"`
	CellClass string   `json:"cellClass"`
	BdiDir    string   `json:"bdiDir"`
	Problems  []string `json:"problems"`
}

type uriListAnswer struct {
	Rows  []uriListRowState `json:"rows"`
	Saved []map[string]any  `json:"saved"`
	Error string            `json:"error"`
}

func runClientURIList(t *testing.T, cases []uriListCase) []uriListAnswer {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	script, err := fs.ReadFile(StaticFS(), "pages/client-uri-list.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "uri-list.js")
	require.NoError(t, os.WriteFile(program, []byte(clientURIListRun), 0o600))
	payload, err := json.Marshal(map[string]any{"utils": string(utils), "script": string(script), "cases": cases})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running client-uri-list.js under Node: %s", strings.TrimSpace(stderr.String()))

	var answers []uriListAnswer
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &answers), "answer: %s", stdout.String())
	require.Len(t, answers, len(cases))
	for i, a := range answers {
		require.Empty(t, a.Error, "case %s", cases[i].Name)
	}
	return answers
}

// Editing the list in the page keeps each stored row's problem notice beside it: adding a new URI,
// removing another row, or removing a marked row and re-adding the exact same URI before saving
// all preserve the server's problems, while adding a fixed URI carries none (#712).
func TestClientURIListJS_KeepsRowProblemsWhileEditing(t *testing.T) {
	t.Parallel()
	const (
		reservedURI = "https://app.example.com/cb?state=1"
		reservedMsg = "Redirect URI must not use the reserved query parameter state: https://app.example.com/cb?state=1"
		cleanURI    = "https://app.example.com/ok"
		newURI      = "https://app.example.com/new"
		nbSpaceURI  = "https://app.example.com/cb\u00a0"
		nbSpaceMsg  = "Redirect URI must be valid RFC 3986 syntax"
	)

	answers := runClientURIList(t, []uriListCase{
		{
			Name: "adding and removing other rows keeps a marked row's problems",
			InitialRows: []uriListInitialRow{
				{URI: cleanURI},
				{URI: reservedURI, Problems: []string{reservedMsg}},
			},
			Steps: `const f = document.getElementById("uriListForm");
const rows = f.querySelector("[data-list-rows]");
f.querySelector("[data-list-input]").value = "` + newURI + `";
f.querySelector("[data-list-add]").fire("click");
rows.fire("click", { target: rows.children[0].querySelector("[data-list-remove]") });
f.fire("submit");`,
		},
		{
			Name: "removing a marked row and re-adding the same URI restores its problems",
			InitialRows: []uriListInitialRow{
				{URI: reservedURI, Problems: []string{reservedMsg}},
			},
			Steps: `const f = document.getElementById("uriListForm");
const rows = f.querySelector("[data-list-rows]");
rows.fire("click", { target: rows.children[0].querySelector("[data-list-remove]") });
f.querySelector("[data-list-input]").value = "` + reservedURI + `";
f.querySelector("[data-list-add]").fire("click");
rows.fire("click", { target: rows.children[0].querySelector("[data-list-remove]") });
f.querySelector("[data-list-input]").value = "` + reservedURI + `";
f.querySelector("[data-list-add]").fire("click");`,
		},
		{
			Name: "removing a marked row and adding a fixed URI carries no problems",
			InitialRows: []uriListInitialRow{
				{URI: reservedURI, Problems: []string{reservedMsg}},
			},
			Steps: `const f = document.getElementById("uriListForm");
const rows = f.querySelector("[data-list-rows]");
rows.fire("click", { target: rows.children[0].querySelector("[data-list-remove]") });
f.querySelector("[data-list-input]").value = "` + newURI + `";
f.querySelector("[data-list-add]").fire("click");`,
		},
		{
			Name: "a marked row ending in a Unicode space stays exact when another row is added and saved",
			InitialRows: []uriListInitialRow{
				{URI: nbSpaceURI, Problems: []string{nbSpaceMsg}},
			},
			Steps: `const f = document.getElementById("uriListForm");
f.querySelector("[data-list-input]").value = "` + newURI + `";
f.querySelector("[data-list-add]").fire("click");
f.fire("submit");`,
		},
	})

	// Case 0: add new + remove clean -> marked row keeps its problems, save carries original expected list.
	assert.Equal(t, []uriListRowState{
		{URI: reservedURI, CellClass: "cell-wrap", BdiDir: "ltr", Problems: []string{reservedMsg}},
		{URI: newURI, CellClass: "cell-mono cell-wrap", BdiDir: "ltr", Problems: []string{}},
	}, answers[0].Rows)
	require.Len(t, answers[0].Saved, 1)
	assert.Equal(t, []any{reservedURI, newURI}, answers[0].Saved[0]["redirectURIs"])
	assert.Equal(t, []any{cleanURI, reservedURI}, answers[0].Saved[0]["expectedRedirectURIs"])

	// Case 1: remove marked row and re-add it twice -> still marked with its problems and LTR URI.
	assert.Equal(t, []uriListRowState{
		{URI: reservedURI, CellClass: "cell-wrap", BdiDir: "ltr", Problems: []string{reservedMsg}},
	}, answers[1].Rows)

	// Case 2: replace marked row with fixed URI -> fixed URI has no problems.
	assert.Equal(t, []uriListRowState{
		{URI: newURI, CellClass: "cell-mono cell-wrap", BdiDir: "ltr", Problems: []string{}},
	}, answers[2].Rows)

	// Case 3: trailing U+00A0 preserved byte-for-byte in wanted and expected lists while marked.
	assert.Equal(t, []uriListRowState{
		{URI: nbSpaceURI, CellClass: "cell-wrap", BdiDir: "ltr", Problems: []string{nbSpaceMsg}},
		{URI: newURI, CellClass: "cell-mono cell-wrap", BdiDir: "ltr", Problems: []string{}},
	}, answers[3].Rows)
	require.Len(t, answers[3].Saved, 1)
	assert.Equal(t, []any{nbSpaceURI, newURI}, answers[3].Saved[0]["redirectURIs"])
	assert.Equal(t, []any{nbSpaceURI}, answers[3].Saved[0]["expectedRedirectURIs"])
}
