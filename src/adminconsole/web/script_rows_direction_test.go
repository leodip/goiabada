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

// The rows six page scripts build are marked by direction as the templates' rows are (#936
// decisions 3 and 4): an identifier, a scope, a URL, an email or a subject reads left to right in a
// <bdi dir="ltr">, which keeps its cell aligned with the page, and a description or a name is
// isolated in a <bdi> of its own, which takes the direction of its first strong letter.

// rowsRun is the program the tests below run under Node. For each case it loads the served utils.js
// and the case's page script into a fresh context holding a small DOM: elements with a tag, a class,
// a dir, a data set and children, found by a tag, by a [data-*] attribute, or, on the page's forms
// and the document, by any other selector the script asks for, which is the same element each time.
// sendAjaxRequest answers what the case says. The case's steps fill the fields and press the
// buttons, and snap() records the rows as markup: each element with its class and dir, in that
// order, and its text.
const rowsRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answers = request.cases.map(function (c) {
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
        href: "", dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {}, selectedOptions: [], root: root };
      Object.defineProperty(el, "textContent", {
        get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
        set: function (value) { el.childNodes = []; if (String(value) !== "") { el.childNodes.push(adopt(text(value), el)); } }
      });
      Object.defineProperty(el, "children", { get: function () { return el.childNodes.filter(function (n) { return n.tagName; }); } });
      Object.defineProperty(el, "cells", { get: function () { return el.children.filter(function (n) { return n.tagName === "TD"; }); } });
      Object.defineProperty(el, "nextElementSibling", { get: function () { return sibling(el, 1); } });
      Object.defineProperty(el, "previousElementSibling", { get: function () { return sibling(el, -1); } });
      el.appendChild = function (child) { el.childNodes.push(adopt(child, el)); return child; };
      el.append = function () { Array.prototype.forEach.call(arguments, function (child) { el.appendChild(child); }); };
      el.replaceChildren = function () { el.childNodes = []; el.append.apply(null, arguments); };
      el.before = function (child) { const p = el.parent; const at = p.childNodes.indexOf(el); p.childNodes.splice(at, 0, adopt(child, p)); };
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
    function markup(n) {
      if (!n.tagName) { return n.text.replace(/&/g, "&amp;").replace(/</g, "&lt;"); }
      const tag = n.tagName.toLowerCase();
      return "<" + tag + (n.className ? ' class="' + n.className + '"' : "") + (n.dir ? ' dir="' + n.dir + '"' : "") + ">" +
        n.childNodes.map(markup).join("") + "</" + tag + ">";
    }

    const page = make("body", true);
    const byId = {};
    const snaps = [];
    const context = {
      Option: function (label, value) { const o = make("option", false); o.textContent = label; o.value = value; return o; },
      Number: Number, String: String, Array: Array, Object: Object, JSON: JSON, URL: URL, URLSearchParams: URLSearchParams,
      setTimeout: function () { return 0; }, clearTimeout: function () {},
      window: { addEventListener: function () {}, location: {} },
      document: {
        documentElement: { lang: "en", dir: c.dir || "ltr", dataset: { catalogLang: "en" } },
        getElementById: function (id) {
          if (!byId[id]) {
            const existing = Object.keys(byId).reduce(function (found, k) {
              return found || descendants(byId[k]).find(function (e) { return e.id === id; });
            }, null);
            if (existing) {
              byId[id] = existing;
            } else {
              byId[id] = make("div", true);
              byId[id].id = id;
              Object.assign(byId[id].dataset, (request.forms[c.name] || {})[id] || {});
            }
          }
          return byId[id];
        },
        querySelector: function (sel) { return page.querySelector(sel); },
        querySelectorAll: function (sel) { return page.querySelectorAll(sel); },
        createElement: function (tag) { return make(tag, false); },
        createElementNS: function (_ns, tag) { return make(tag, false); },
        addEventListener: function () {}
      },
      snap: function (rows) { snaps.push(rows.children.map(markup)); }
    };
    vm.createContext(context);
    try {
      vm.runInContext(request.utils, context, { filename: "utils.js" });
      context.answers = c.answers;
      vm.runInContext("sendAjaxRequest = function (props) { props.callback(answers.shift()); };", context);
      vm.runInContext(request.scripts[c.name], context, { filename: c.name });
      vm.runInContext(c.steps, context, { filename: c.name + " steps" });
      return { snaps: snaps };
    } catch (err) {
      return { error: String(err && err.stack || err) };
    }
  });
  process.stdout.write(JSON.stringify(answers));
});
`

// rowsCase is one page script driven under Node: its steps, the answers its requests get in turn,
// the data set of each form it reads, and the page's direction, ltr when not given.
type rowsCase struct {
	Name    string           `json:"name"`
	Dir     string           `json:"dir,omitempty"`
	Steps   string           `json:"steps"`
	Answers []map[string]any `json:"answers"`
	forms   map[string]map[string]string
}

// runRows runs each case's script and answers the rows each snap() recorded, as markup.
func runRows(t *testing.T, cases []rowsCase) [][][]string {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH: this test runs page scripts under Node, which the dev container and "+
		"the test jobs install at the version src/authserver/versions.yaml pins")
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	scripts := map[string]string{}
	forms := map[string]map[string]map[string]string{}
	for _, c := range cases {
		script, readErr := fs.ReadFile(StaticFS(), "pages/"+c.Name)
		require.NoError(t, readErr, "reading the served script")
		scripts[c.Name] = string(script)
		forms[c.Name] = c.forms
	}
	program := filepath.Join(t.TempDir(), "rows.js")
	require.NoError(t, os.WriteFile(program, []byte(rowsRun), 0o600))
	input, err := json.Marshal(map[string]any{"utils": string(utils), "scripts": scripts, "forms": forms, "cases": cases})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running the scripts under Node: %s", strings.TrimSpace(stderr.String()))
	var answers []struct {
		Snaps [][]string `json:"snaps"`
		Error string     `json:"error"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &answers), "the program's answer: %s", stdout.String())
	require.Len(t, answers, len(cases))
	out := make([][][]string, len(cases))
	for i, a := range answers {
		require.Empty(t, a.Error, "%s", cases[i].Name)
		out[i] = a.Snaps
	}
	return out
}

// firstCells is the markup of a row's cells before its actions cell, read from a row as markup.
func firstCells(t *testing.T, row string) string {
	t.Helper()
	row = strings.TrimSuffix(strings.TrimPrefix(row, "<tr>"), "</tr>")
	at := strings.Index(row, `<td class="cell-actions">`)
	require.GreaterOrEqual(t, at, 0, "a row with no actions cell: %s", row)
	return row[:at]
}

func TestPageScripts_TheRowsTheyAddMarkTheirValuesByDirection(t *testing.T) {
	t.Parallel()
	cases := []rowsCase{
		{Name: "client-uri-list.js", forms: map[string]map[string]string{"uriListForm": {"removeLabel": "Remove", "added": "Added"}},
			Steps: `const f = document.getElementById("uriListForm");
f.querySelector("[data-list-input]").value = "https://app.example.com/callback?next=/home";
f.querySelector("[data-list-add]").fire("click");
snap(f.querySelector("[data-list-rows]"));`},
		{Name: "user-groups.js", forms: map[string]map[string]string{"groupListForm": {"removeLabel": "Remove", "added": "Added"}},
			Steps: `const f = document.getElementById("groupListForm");
f.querySelector("[data-group-select]").selectedOptions = [{ value: "7", dataset: { groupIdentifier: "site-admins" } }];
f.querySelector("[data-group-add]").fire("click");
snap(f.querySelector("[data-list-rows]"));`},
		{Name: "client-groups.js", forms: map[string]map[string]string{"clientGroupListForm": {"removeLabel": "Remove", "added": "Added", "holdingsUrl": "/admin/clients/7/groups/{groupId}/holdings", "noneShort": "None"}},
			Answers: []map[string]any{
				{
					"id": 7, "groupIdentifier": "ops-team", "description": "عمليات (v2)",
					"permissions":         []string{"orders-api:read"},
					"roles":               []map[string]any{{"id": 9, "roleIdentifier": "order-manager"}},
					"canChangeMembership": true,
				},
				{
					"id": 8, "groupIdentifier": "rtl-team", "description": "123!\r\n456!\r789!\nمرحبا",
					"permissions":         []string{},
					"roles":               []map[string]any{},
					"canChangeMembership": true,
				},
			},
			Steps: `const f = document.getElementById("clientGroupListForm");
const select = f.querySelector("[data-group-select]");
const rows = f.querySelector("[data-list-rows]");
select.value = "7";
select.selectedOptions = [{ value: "7", dataset: { groupIdentifier: "ops-team", description: "عمليات (v2)" } }];
select.fire("change");
f.querySelector("[data-group-add]").fire("click");
snap(rows);
rows.children[0].remove();
select.value = "8";
select.selectedOptions = [{ value: "8", dataset: { groupIdentifier: "rtl-team", description: "123!\r\n456!\r789!\nمرحبا" } }];
select.fire("change");
f.querySelector("[data-group-add]").fire("click");
snap(rows);`},
		{Name: "holder-roles.js", forms: map[string]map[string]string{"roleListForm": {"removeLabel": "Remove", "added": "Added"}},
			Steps: `const f = document.getElementById("roleListForm");
f.querySelector("[data-role-select]").selectedOptions = [{ value: "9", dataset: { roleIdentifier: "order-managers" } }];
f.querySelector("[data-role-add]").fire("click");
snap(f.querySelector("[data-list-rows]"));`},
		{Name: "introspection-resources.js", forms: map[string]map[string]string{"introspectionListForm": {"removeLabel": "Remove", "added": "Added"}},
			Steps: `const f = document.getElementById("introspectionListForm");
f.querySelector("[data-resource-select]").selectedOptions = [{ value: "3", dataset: { resourceIdentifier: "orders-api" } }];
f.querySelector("[data-resource-add]").fire("click");
snap(f.querySelector("[data-list-rows]"));`},
		{Name: "permission-list.js", forms: map[string]map[string]string{"permissionListForm": {"removeLabel": "Remove", "added": "Added"}},
			Steps: `const f = document.getElementById("permissionListForm");
f.querySelector("[data-permission-select]").selectedOptions = [{ value: "9", dataset: { resourceIdentifier: "orders-api", permissionIdentifier: "read" } }];
f.querySelector("[data-permission-grant]").fire("click");
snap(f.querySelector("[data-list-rows]"));`},
		{Name: "resource-permissions.js",
			forms: map[string]map[string]string{"resourcePermissionsForm": {"editLabel": "Edit", "removeLabel": "Remove",
				"descriptionLabel": "Description", "added": "Added", "updated": "Updated", "editingLabel": "Editing"}},
			Answers: []map[string]any{
				{"Valid": true, "Description": "قراءة الطلبات (v2)"},
				{"Valid": true, "Description": "Write orders (v2)"},
				{"Valid": true, "Description": "123!\n456!\n789!\nمرحبا"},
			},
			Steps: `const f = document.getElementById("resourcePermissionsForm");
const rows = f.querySelector("[data-list-rows]");
document.getElementById("permissionIdentifier").value = "read-orders";
document.getElementById("permissionDescription").value = "قراءة الطلبات (v2)";
document.getElementById("addPermissionBtn").fire("click");
snap(rows);
rows.fire("click", { target: rows.children[0].querySelector("[data-entry-edit]") });
document.getElementById("permissionIdentifier").value = "write-orders";
document.getElementById("permissionDescription").value = "Write orders (v2)";
document.getElementById("updatePermissionBtn").fire("click");
snap(rows);
rows.fire("click", { target: rows.children[0].querySelector("[data-entry-edit]") });
document.getElementById("permissionIdentifier").value = "rtl-orders";
document.getElementById("permissionDescription").value = "123!\n456!\n789!\nمرحبا";
document.getElementById("updatePermissionBtn").fire("click");
snap(rows);`},
	}

	snaps := runRows(t, cases)

	for i, want := range [][]string{
		{`<td class="cell-mono cell-wrap"><bdi dir="ltr">https://app.example.com/callback?next=/home</bdi></td>`},
		{`<td class="cell-mono cell-wrap"><a class="text-link"><bdi dir="ltr">site-admins</bdi></a></td>`},
		{
			`<td class="cell-wrap"><a class="text-link font-mono text-sm"><bdi dir="ltr">ops-team</bdi></a><div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">عمليات (v2)</bdi></div></td>` +
				`<td class="cell-wrap"><ul class="grid gap-1 font-mono text-[0.8125rem]"><li class="break-words"><bdi dir="ltr">orders-api:read</bdi></li></ul></td>` +
				`<td class="cell-wrap"><ul class="grid gap-1 font-mono text-[0.8125rem]"><li class="break-words"><a class="text-link"><bdi dir="ltr">order-manager</bdi></a></li></ul></td>`,
			`<td class="cell-wrap"><a class="text-link font-mono text-sm"><bdi dir="ltr">rtl-team</bdi></a><div class="row-description row-description-secondary"><div class="row-description-preview"><bdi class="whitespace-pre-line" dir="rtl">123!` + "\n" + `456!` + "\n" + `789!</bdi></div><details class="row-description-details"><summary class="row-description-summary"><svg><path></path></svg><span class="row-description-more">js.row_description.show_more</span><span class="row-description-less">js.row_description.show_less</span><span class="sr-only"> rtl-team</span></summary><div class="row-description-rest"><bdi class="whitespace-pre-line" dir="rtl">مرحبا</bdi></div></details></div></td>` +
				`<td class="cell-wrap"><span class="text-ink-muted">None</span></td>` +
				`<td class="cell-wrap"><span class="text-ink-muted">None</span></td>`,
		},
		{`<td class="cell-mono cell-wrap"><a class="text-link"><bdi dir="ltr">order-managers</bdi></a></td>`},
		{`<td class="cell-mono cell-wrap"><a class="text-link"><bdi dir="ltr">orders-api</bdi></a></td>`},
		{`<td class="cell-mono cell-wrap"><bdi dir="ltr">orders-api:read</bdi></td>`},
		{
			`<td class="cell-mono cell-wrap"><bdi dir="ltr">read-orders</bdi></td><td class="cell-wrap"><div class="row-description"><bdi class="whitespace-pre-line">قراءة الطلبات (v2)</bdi></div></td>`,
			`<td class="cell-mono cell-wrap"><bdi dir="ltr">write-orders</bdi></td><td class="cell-wrap"><div class="row-description"><bdi class="whitespace-pre-line">Write orders (v2)</bdi></div></td>`,
			`<td class="cell-mono cell-wrap"><bdi dir="ltr">rtl-orders</bdi></td><td class="cell-wrap"><div class="row-description"><div class="row-description-preview"><bdi class="whitespace-pre-line" dir="rtl">123!` + "\n" + `456!` + "\n" + `789!</bdi></div><details class="row-description-details"><summary class="row-description-summary"><svg><path></path></svg><span class="row-description-more">js.row_description.show_more</span><span class="row-description-less">js.row_description.show_less</span><span class="sr-only"> rtl-orders</span></summary><div class="row-description-rest"><bdi class="whitespace-pre-line" dir="rtl">مرحبا</bdi></div></details></div></td>`,
		},
	} {
		require.Len(t, snaps[i], len(want), "%s: the rows recorded", cases[i].Name)
		for j, cells := range want {
			require.Len(t, snaps[i][j], 1, "%s: one row", cases[i].Name)
			assert.Equal(t, cells, firstCells(t, snaps[i][j][0]), "%s, snapshot %d", cases[i].Name, j+1)
		}
	}
}

// The user search draws a found user's email and subject left to right, and isolates the full
// name, which can be in any script, apart from the username beside it.
func TestUserSearchJS_TheRowsItDrawsMarkTheirValuesByDirection(t *testing.T) {
	t.Parallel()
	cases := []rowsCase{{Name: "user-search.js",
		forms: map[string]map[string]string{"userSearchForm": {"searchUrl": "/admin/groups/3/members/search", "maxRows": "15",
			"memberKey": "AddedToGroup", "memberLabel": "Member", "addUrl": "/admin/groups/3/members/add/{userId}",
			"addLabel": "Add", "subjectLabel": "Subject"}},
		Answers: []map[string]any{{"Users": []map[string]any{
			{"Id": 7, "Email": "rania@example.com", "Username": "rania", "FullName": "رانيا حداد", "Subject": "1f0c6b4a-0000-4000-8000-000000000007"},
			{"Id": 8, "Email": "ana@example.com", "Username": "", "FullName": "Ana Silva", "Subject": "1f0c6b4a-0000-4000-8000-000000000008"},
			{"Id": 9, "Email": "old@example.com", "Username": "old", "FullName": "", "Subject": "1f0c6b4a-0000-4000-8000-000000000009"},
		}}},
		Steps: `const f = document.getElementById("userSearchForm");
f.querySelector("input[type=search]").value = "a";
f.fire("submit");
snap(document.querySelector("[data-results-rows]"));`}}

	rows := runRows(t, cases)[0][0]

	require.Len(t, rows, 3)
	for i, want := range []string{
		`<td class="cell-wrap sm:whitespace-nowrap"><a class="text-link"><bdi dir="ltr">rania@example.com</bdi></a>` +
			`<span class="cell-secondary"><bdi>رانيا حداد</bdi> · <bdi dir="ltr">rania</bdi></span></td>` +
			`<td class="cell-mono"><bdi dir="ltr">1f0c6b4a-0000-4000-8000-000000000007</bdi></td>`,
		`<td class="cell-wrap sm:whitespace-nowrap"><a class="text-link"><bdi dir="ltr">ana@example.com</bdi></a>` +
			`<span class="cell-secondary"><bdi>Ana Silva</bdi></span></td>` +
			`<td class="cell-mono"><bdi dir="ltr">1f0c6b4a-0000-4000-8000-000000000008</bdi></td>`,
		`<td class="cell-wrap sm:whitespace-nowrap"><a class="text-link"><bdi dir="ltr">old@example.com</bdi></a>` +
			`<span class="cell-secondary"><bdi dir="ltr">old</bdi></span></td>` +
			`<td class="cell-mono"><bdi dir="ltr">1f0c6b4a-0000-4000-8000-000000000009</bdi></td>`,
	} {
		assert.Equal(t, want, firstCells(t, rows[i]), "user %d", i+1)
	}
}

// The role holder search draws a found group's or client's identifier left to right, and renders
// its description through the shared rowDescription helper so up to three logical lines show
// directly and longer descriptions expand in place with the whole description's direction (#1202
// decision 8).
func TestRoleHolderSearchJS_TheRowsItDrawsMarkTheirValuesByDirection(t *testing.T) {
	t.Parallel()
	cases := []rowsCase{{Name: "role-holder-search.js",
		forms: map[string]map[string]string{"holderSearchForm": {
			"searchUrl": "/admin/roles/4/groups/search", "maxRows": "10",
			"detailUrl": "/admin/groups/{id}/settings", "memberKey": "HoldsRole",
			"memberLabel": "Holds role", "addUrl": "/admin/roles/4/groups/add?groupId={id}",
			"addLabel": "Give role", "added": "Role given.",
		}},
		Answers: []map[string]any{{"Holders": []map[string]any{
			{"Id": 11, "Identifier": "orders-team", "Description": "إدارة الطلبات (v2)", "HoldsRole": false},
			{"Id": 12, "Identifier": "billing-ops", "Description": "", "HoldsRole": true},
			{"Id": 13, "Identifier": "rtl-group", "Description": "123!\r\n456!\r789!\nمرحبا", "HoldsRole": false},
		}}},
		Steps: `const f = document.getElementById("holderSearchForm");
f.querySelector("input[type=search]").value = "o";
f.fire("submit");
snap(document.querySelector("[data-results-rows]"));`}}

	rows := runRows(t, cases)[0][0]

	require.Len(t, rows, 3)
	assert.Equal(t,
		`<td class="cell-wrap"><a class="text-link font-mono text-sm"><bdi dir="ltr">orders-team</bdi></a>`+
			`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">إدارة الطلبات (v2)</bdi></div></td>`,
		firstCells(t, rows[0]))
	assert.Equal(t,
		`<td class="cell-wrap"><a class="text-link font-mono text-sm"><bdi dir="ltr">billing-ops</bdi></a></td>`,
		firstCells(t, rows[1]))
	assert.Equal(t,
		`<td class="cell-wrap"><a class="text-link font-mono text-sm"><bdi dir="ltr">rtl-group</bdi></a>`+
			`<div class="row-description row-description-secondary"><div class="row-description-preview"><bdi class="whitespace-pre-line" dir="rtl">123!`+"\n"+`456!`+"\n"+`789!</bdi></div>`+
			`<details class="row-description-details"><summary class="row-description-summary"><svg><path></path></svg>`+
			`<span class="row-description-more">js.row_description.show_more</span><span class="row-description-less">js.row_description.show_less</span>`+
			`<span class="sr-only"> rtl-group</span></summary><div class="row-description-rest"><bdi class="whitespace-pre-line" dir="rtl">مرحبا</bdi></div></details></div></td>`,
		firstCells(t, rows[2]))
}

// The five scripts that show a chosen entry's description under its field isolate it in a bare
// <bdi class="whitespace-pre-line"> via isolatedMultilineText, normalizing CRLF and lone CR to LF
// so line breaks show in both LTR and RTL pages (#936 decision 4, #1202 decision 8); none is shown
// for no choice. The permission field's options, which permission-list.js builds from its
// identifier and description, convert line breaks to spaces before shortening and are isolated as
// the template's resource options are, whole, by T's rule: right to left only.
func TestPageScripts_TheDescriptionsAndOptionsTheyShowAreIsolated(t *testing.T) {
	t.Parallel()
	permissions := []map[string]any{{"Permissions": []map[string]any{
		{"id": 9, "permissionIdentifier": "read-orders", "description": "قراءة\r\nالطلبات\rاليومية"},
		{"id": 10, "permissionIdentifier": "write-orders", "description": ""},
	}}}
	grantSteps := `const f = document.getElementById("permissionListForm");
const resource = f.querySelector("[data-resource-select]");
resource.id = "resourcesSelect";
const resourceHint = document.createElement("p");
resourceHint.dataset.choiceDescriptionFor = "resourcesSelect";
f.appendChild(resourceHint);
const permission = f.querySelector("[data-permission-select]");
permission.id = "permissionsSelect";
const hint = document.createElement("p");
hint.dataset.choiceDescriptionFor = "permissionsSelect";
f.appendChild(hint);
resource.value = "3";
resource.selectedOptions = [{ value: "3", dataset: { resourceIdentifier: "orders-api", description: "Orders\r\nBilling\rShipping" } }];
resource.fire("change");
snap(resourceHint);
snap(permission);
permission.selectedOptions = [{ value: "9", dataset: { description: "Read orders\r\n(v2)\rLine 3" } }];
permission.fire("change");
snap(hint);
permission.selectedOptions = [{ value: "", dataset: {} }];
permission.fire("change");
snap(hint);`
	cases := []rowsCase{
		{Name: "permission-list.js", Dir: "rtl", Answers: permissions, Steps: grantSteps,
			forms: map[string]map[string]string{"permissionListForm": {"choosePermission": "Choose a permission"}}},
		{Name: "permission-list.js", Answers: permissions, Steps: grantSteps,
			forms: map[string]map[string]string{"permissionListForm": {"choosePermission": "Choose a permission"}}},
		{Name: "user-groups.js", Dir: "rtl", Steps: `const f = document.getElementById("groupListForm");
const select = f.querySelector("[data-group-select]");
select.selectedOptions = [{ value: "7", dataset: { description: "Site admins\r\n(v2)\rOn-call" } }];
select.fire("change");
snap(f.querySelector("[data-group-description]"));
select.selectedOptions = [{ value: "", dataset: {} }];
select.fire("change");
snap(f.querySelector("[data-group-description]"));`},
		{Name: "client-groups.js", Dir: "rtl",
			forms: map[string]map[string]string{"clientGroupListForm": {"holdingsUrl": "/admin/clients/7/groups/{groupId}/holdings", "noneShort": "None"}},
			Answers: []map[string]any{{
				"id": 7, "groupIdentifier": "ops-team", "description": "Operations\r\n(v2)\rShift B",
				"permissions": []string{}, "roles": []map[string]any{}, "canChangeMembership": true,
			}},
			Steps: `const f = document.getElementById("clientGroupListForm");
const select = f.querySelector("[data-group-select]");
select.value = "7";
select.selectedOptions = [{ value: "7", dataset: { description: "Stale\nText" } }];
select.fire("change");
snap(f.querySelector("[data-group-description]"));
select.value = "";
select.selectedOptions = [{ value: "", dataset: {} }];
select.fire("change");
snap(f.querySelector("[data-group-description]"));`},
		{Name: "holder-roles.js", Dir: "rtl", Steps: `const f = document.getElementById("roleListForm");
const select = f.querySelector("[data-role-select]");
select.selectedOptions = [{ value: "9", dataset: { description: "Manage orders\r\n(v2)\rAudit" } }];
select.fire("change");
snap(f.querySelector("[data-role-description]"));
select.selectedOptions = [{ value: "", dataset: {} }];
select.fire("change");
snap(f.querySelector("[data-role-description]"));`},
		{Name: "introspection-resources.js", Dir: "rtl", Steps: `const f = document.getElementById("introspectionListForm");
const select = f.querySelector("[data-resource-select]");
select.selectedOptions = [{ value: "3", dataset: { description: "واجهة الطلبات\r\nالفوترة\rالشحن" } }];
select.fire("change");
snap(f.querySelector("[data-resource-description]"));
select.selectedOptions = [{ value: "", dataset: {} }];
select.fire("change");
snap(f.querySelector("[data-resource-description]"));`},
	}

	snaps := runRows(t, cases)

	options := func(first, second string) []string {
		return []string{"<option>Choose a permission</option>", "<option>" + first + "</option>", "<option>" + second + "</option>"}
	}
	for i, want := range [][][]string{
		{{`<bdi class="whitespace-pre-line">Orders` + "\n" + `Billing` + "\n" + `Shipping</bdi>`}, options("\u2068read-orders – قراءة الطلبات اليومية\u2069", "\u2066write-orders\u2069"), {`<bdi class="whitespace-pre-line">Read orders` + "\n" + `(v2)` + "\n" + `Line 3</bdi>`}, {}},
		{{`<bdi class="whitespace-pre-line">Orders` + "\n" + `Billing` + "\n" + `Shipping</bdi>`}, options("read-orders – قراءة الطلبات اليومية", "write-orders"), {`<bdi class="whitespace-pre-line">Read orders` + "\n" + `(v2)` + "\n" + `Line 3</bdi>`}, {}},
		{{`<bdi class="whitespace-pre-line">Site admins` + "\n" + `(v2)` + "\n" + `On-call</bdi>`}, {}},
		{{`<bdi class="whitespace-pre-line">Operations` + "\n" + `(v2)` + "\n" + `Shift B</bdi>`}, {}},
		{{`<bdi class="whitespace-pre-line">Manage orders` + "\n" + `(v2)` + "\n" + `Audit</bdi>`}, {}},
		{{`<bdi class="whitespace-pre-line">واجهة الطلبات` + "\n" + `الفوترة` + "\n" + `الشحن</bdi>`}, {}},
	} {
		assert.Equal(t, want, snaps[i], "%s, %s", cases[i].Name, map[bool]string{true: "right to left", false: "left to right"}[cases[i].Dir == "rtl"])
	}
}

// On admin-console-client, the form marks data-locked-scope="authserver:browser-sessions" so the
// grant picker omits that permission rather than offering to re-add it on a broken row; other
// clients omit the attribute and keep the choice (#1033 decisions 5 and 11).
func TestPermissionListJS_OmitsLockedScopeFromPicker(t *testing.T) {
	t.Parallel()
	authserverPerms := []map[string]any{{"Permissions": []map[string]any{
		{"id": 4, "permissionIdentifier": "manage", "description": ""},
		{"id": 5, "permissionIdentifier": "browser-sessions", "description": ""},
	}}}
	onlyLockedPerm := []map[string]any{{"Permissions": []map[string]any{
		{"id": 5, "permissionIdentifier": "browser-sessions", "description": ""},
	}}}
	steps := `const f = document.getElementById("permissionListForm");
const resource = f.querySelector("[data-resource-select]");
resource.value = "1";
resource.selectedOptions = [{ value: "1", dataset: { resourceIdentifier: "authserver" } }];
resource.fire("change");
snap(f.querySelector("[data-permission-select]"));`

	lockedForms := map[string]map[string]string{"permissionListForm": {
		"choosePermission": "Choose a permission",
		"lockedScope":      "authserver:browser-sessions",
	}}
	lockedSnaps := runRows(t, []rowsCase{
		{Name: "permission-list.js", Answers: authserverPerms, Steps: steps, forms: lockedForms},
		{Name: "permission-list.js", Answers: onlyLockedPerm, Steps: steps, forms: lockedForms},
	})
	unlockedSnaps := runRows(t, []rowsCase{
		{Name: "permission-list.js", Answers: authserverPerms, Steps: steps,
			forms: map[string]map[string]string{"permissionListForm": {"choosePermission": "Choose a permission"}}},
	})

	assert.Equal(t, [][]string{{"<option>Choose a permission</option>", "<option>manage</option>"}}, lockedSnaps[0],
		"admin-console-client omits authserver:browser-sessions while keeping other authserver permissions")
	assert.Equal(t, [][]string{{"<option>Choose a permission</option>"}}, lockedSnaps[1],
		"when only the locked permission exists, only the placeholder remains")
	assert.Equal(t, [][]string{{"<option>Choose a permission</option>", "<option>manage</option>", "<option>browser-sessions</option>"}}, unlockedSnaps[0],
		"ordinary clients still offer authserver:browser-sessions")
}
