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

const permissionListDraftRun = `"use strict";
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
      type: "", dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {},
      selectedOptions: [], root: root
    };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push({ text: String(v), parent: el }); } }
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
    el.focus = function () {};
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
  form.id = "permissionListForm";
  Object.assign(form.dataset, {
    saveUrl: "/admin/roles/7/permissions",
    listKey: "permissionIds",
    expectedKey: "expectedPermissionIds",
    scopesKey: "permissionScopes",
    choosePermission: "Choose a permission",
    unchosen: "Choose a permission to add.",
    duplicate: "Already in list.",
    added: "Added.",
    removed: "Removed.",
    removeLabel: "Remove"
  });
  const rows = make("tbody", false);
  rows.selector = "[data-list-rows]";
  const initialRow = make("tr", false);
  initialRow.dataset.id = "10";
  initialRow.dataset.scope = "orders-api:read";
  rows.appendChild(initialRow);
  form.appendChild(rows);

  const permSelect = make("select", false);
  permSelect.id = "permissionsSelect";
  permSelect.selector = "[data-permission-select]";
  permSelect.disabled = false;
  permSelect.selectedOptions = [{
    value: "11",
    dataset: { resourceIdentifier: "orders-api", permissionIdentifier: "write", description: "Write orders" }
  }];
  form.appendChild(permSelect);

  const byId = { permissionListForm: form, permissionListStatus: make("div", false), permissionsSelect: permSelect };
  const requests = [];
  const win = { addEventListener: function () {}, location: { href: "/admin/roles/7/permissions" } };

  const ctx = {
    Object: Object, Array: Array, String: String, Number: Number, JSON: JSON, URLSearchParams: URLSearchParams,
    Option: function (text, value) { return { text: text, value: value, dataset: {} }; },
    document: {
      documentElement: { dir: "ltr" },
      createElement: function (tag) { return make(tag, false); },
      getElementById: function (id) { return byId[id] || null; }
    },
    window: win,
    isolatedText: function (s) { return { text: String(s) }; },
    isolateInSentence: function (s) { return String(s); },
    confirmChanges: function (_f, fn) { fn(); },
    sendAjaxRequest: function (opts) {
      requests.push({ url: opts.url, method: opts.method, body: opts.bodyData ? JSON.parse(opts.bodyData) : null });
      opts.callback({ Success: true, redirectUrl: "/admin/roles/7/permissions/confirm?draft=draft-xyz" });
    }
  };
  vm.createContext(ctx);
  vm.runInContext(request.script, ctx, { filename: "permission-list.js" });

  form.querySelector("[data-permission-grant]").fire("click");
  form.fire("submit");

  process.stdout.write(JSON.stringify({ requests: requests, location: win.location.href }));
});
`

func TestPermissionListJS_SendsScopesAndFollowsRedirectURL(t *testing.T) {
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	src, err := fs.ReadFile(StaticFS(), "pages/permission-list.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "permission-list-draft.js")
	require.NoError(t, os.WriteFile(program, []byte(permissionListDraftRun), 0o600))
	payload, err := json.Marshal(map[string]string{"script": string(src)})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running permission-list.js under Node: %s", strings.TrimSpace(stderr.String()))

	var got struct {
		Requests []struct {
			URL    string         `json:"url"`
			Method string         `json:"method"`
			Body   map[string]any `json:"body"`
		} `json:"requests"`
		Location string `json:"location"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))

	require.Len(t, got.Requests, 1)
	assert.Equal(t, "/admin/roles/7/permissions", got.Requests[0].URL)
	assert.Equal(t, "POST", got.Requests[0].Method)
	assert.Equal(t, []any{float64(10), float64(11)}, got.Requests[0].Body["permissionIds"])
	assert.Equal(t, []any{float64(10)}, got.Requests[0].Body["expectedPermissionIds"])
	assert.Equal(t, map[string]any{"10": "orders-api:read", "11": "orders-api:write"}, got.Requests[0].Body["permissionScopes"])
	assert.Equal(t, "/admin/roles/7/permissions/confirm?draft=draft-xyz", got.Location)
}
