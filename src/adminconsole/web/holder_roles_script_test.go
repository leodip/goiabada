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

const holderRolesRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  function camel(name) { return name.replace(/-([a-z])/g, function (_, ch) { return ch.toUpperCase(); }); }
  function matches(e, sel) {
    if (!e || !e.tagName) { return false; }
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
  function make(tag, root) {
    const el = {
      tagName: tag.toUpperCase(), className: "", dir: "", hidden: false, value: "", disabled: false,
      type: "", href: "", dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {},
      selectedOptions: [], root: root, focused: 0
    };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push({ text: String(v), parent: el }); } }
    });
    Object.defineProperty(el, "children", { get: function () { return el.childNodes.filter(function (n) { return n.tagName; }); } });
    Object.defineProperty(el, "nextElementSibling", {
      get: function () { if (!el.parent) return null; const k = el.parent.children; return k[k.indexOf(el) + 1] || null; }
    });
    Object.defineProperty(el, "previousElementSibling", {
      get: function () { if (!el.parent) return null; const k = el.parent.children; return k[k.indexOf(el) - 1] || null; }
    });
    el.appendChild = function (child) {
      if (typeof child === "string") { child = { text: child, parent: null }; }
      child.parent = el;
      el.childNodes.push(child);
      return child;
    };
    el.append = function () { Array.prototype.forEach.call(arguments, function (c) { el.appendChild(c); }); };
    el.replaceChildren = function () { el.childNodes = []; el.append.apply(null, arguments); };
    el.remove = function () { if (el.parent) { el.parent.childNodes.splice(el.parent.childNodes.indexOf(el), 1); el.parent = null; } };
    el.setAttribute = function (k, v) { el.attributes[k] = String(v); };
    el.removeAttribute = function (k) { delete el.attributes[k]; };
    el.addEventListener = function (type, fn) { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    el.fire = function (type, ev) {
      (el.listeners[type] || []).forEach(function (fn) { fn(Object.assign({ target: el, preventDefault: function () {} }, ev)); });
    };
    el.focus = function () { el.focused++; };
    el.closest = function (sel) { for (let e = el; e && e.tagName; e = e.parent) { if (matches(e, sel)) return e; } return null; };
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

  const form = make("form", true);
  form.id = "roleListForm";
  Object.assign(form.dataset, {
    saveUrl: "/admin/users/5/roles",
    reloadUrl: "/admin/users/5/roles?page=2&query=ana",
    listKey: "roleIds",
    expectedKey: "expectedRoleIds",
    unchosen: "Choose a role.",
    duplicate: "Already holds that role.",
    added: "Role added.",
    removed: "Role removed.",
    removeLabel: "Remove"
  });
  const rows = make("tbody", false);
  rows.dataset.listRows = "";
  const initialRow = make("tr", false);
  initialRow.dataset.id = "4";
  initialRow.dataset.identifier = "billing-viewer";
  const initialRemove = make("button", false);
  initialRemove.dataset.listRemove = "";
  initialRow.appendChild(initialRemove);
  rows.appendChild(initialRow);
  form.appendChild(rows);

  const status = make("div", true);
  status.id = "roleListStatus";

  const sent = [];
  let reloadedTo = "";
  const context = {
    Number, String, Array, Object, JSON, URL, URLSearchParams,
    window: {
      addEventListener: function () {},
      location: { set href(v) { reloadedTo = v; }, get href() { return reloadedTo; } }
    },
    document: {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) {
        if (id === "roleListForm") return form;
        if (id === "roleListStatus") return status;
        return make("div", true);
      },
      createElement: function (tag) { return make(tag, false); },
      querySelector: function () { return null; },
      querySelectorAll: function () { return []; }
    },
    _sent: sent,
    _succeed: request.succeed
  };
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  vm.runInContext("confirmChanges = function (_, fn) { fn(); }; sendAjaxRequest = function (props) { _sent.push({ url: props.url, method: props.method, body: JSON.parse(props.bodyData) }); if (_succeed) { props.callback({ Success: true }); } };", context);
  vm.runInContext(request.script, context, { filename: "holder-roles.js" });

  // Add with no selection is refused.
  const addBtn = form.querySelector("[data-role-add]");
  const select = form.querySelector("[data-role-select]");
  const errEl = form.querySelector("[data-role-error]");
  select.selectedOptions = [{ value: "", dataset: {} }];
  addBtn.fire("click");
  const unchosenError = errEl.textContent;

  // Add duplicate is refused.
  select.selectedOptions = [{ value: "4", dataset: { roleIdentifier: "billing-viewer" } }];
  addBtn.fire("click");
  const duplicateError = errEl.textContent;

  // Add a new role and save.
  select.selectedOptions = [{ value: "9", dataset: { roleIdentifier: "order-manager" } }];
  addBtn.fire("click");
  form.fire("submit");

  // Remove the first row and save again: expectedRoleIds stays [4].
  rows.fire("click", { target: initialRemove });
  form.fire("submit");

  const remainingIds = rows.querySelectorAll("tr").map(function (r) { return r.dataset.id; });
  process.stdout.write(JSON.stringify({
    unchosenError,
    duplicateError,
    sent,
    reloadedTo,
    remainingIds
  }));
});
`

func TestHolderRolesJS_AddsRemovesAndSavesWithLoadedSetAndIdentifiers(t *testing.T) {
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	utilsSrc, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	scriptSrc, err := fs.ReadFile(StaticFS(), "pages/holder-roles.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "holder-roles-test.js")
	require.NoError(t, os.WriteFile(program, []byte(holderRolesRun), 0o600))

	payload, err := json.Marshal(map[string]any{
		"utils":   string(utilsSrc),
		"script":  string(scriptSrc),
		"succeed": true,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running holder-roles.js under Node: %s", strings.TrimSpace(stderr.String()))

	var got struct {
		UnchosenError  string   `json:"unchosenError"`
		DuplicateError string   `json:"duplicateError"`
		ReloadedTo     string   `json:"reloadedTo"`
		RemainingIds   []string `json:"remainingIds"`
		Sent           []struct {
			URL    string `json:"url"`
			Method string `json:"method"`
			Body   struct {
				RoleIDs         []int64           `json:"roleIds"`
				ExpectedRoleIDs []int64           `json:"expectedRoleIds"`
				RoleIdentifiers map[string]string `json:"roleIdentifiers"`
			} `json:"body"`
		} `json:"sent"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), stdout.String())

	assert.Equal(t, "Choose a role.", got.UnchosenError)
	assert.Equal(t, "Already holds that role.", got.DuplicateError)
	assert.Equal(t, "/admin/users/5/roles?page=2&query=ana", got.ReloadedTo)
	require.Len(t, got.Sent, 2)

	assert.Equal(t, "/admin/users/5/roles", got.Sent[0].URL)
	assert.Equal(t, "POST", got.Sent[0].Method)
	assert.Equal(t, []int64{4, 9}, got.Sent[0].Body.RoleIDs)
	assert.Equal(t, []int64{4}, got.Sent[0].Body.ExpectedRoleIDs)
	assert.Equal(t, map[string]string{"4": "billing-viewer", "9": "order-manager"}, got.Sent[0].Body.RoleIdentifiers)

	assert.Equal(t, []int64{9}, got.Sent[1].Body.RoleIDs)
	assert.Equal(t, []int64{4}, got.Sent[1].Body.ExpectedRoleIDs, "expectedRoleIds stays the set loaded at page draw")
	assert.Equal(t, map[string]string{"9": "order-manager"}, got.Sent[1].Body.RoleIdentifiers)
	assert.Equal(t, []string{"9"}, got.RemainingIds)
}
