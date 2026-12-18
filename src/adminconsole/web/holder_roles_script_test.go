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

  const windowListeners = {};
  const sent = [];
  let reloadedTo = "";
  const context = {
    Number, String, Array, Object, JSON, URL, URLSearchParams,
    window: {
      addEventListener: function (type, fn) { (windowListeners[type] = windowListeners[type] || []).push(fn); },
      fire: function (type) { (windowListeners[type] || []).forEach(function (fn) { fn(); }); },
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
  const descEl = form.querySelector("[data-role-description]");
  select.selectedOptions = [{ value: "", dataset: {} }];
  addBtn.fire("click");
  const unchosenError = errEl.textContent;

  // Selecting a role shows its full stored multiline description isolated in a <bdi class="whitespace-pre-line">,
  // keeps raw option dataset untouched, clears on blank selection, and restores on pageshow.
  const rawRoleDesc = "Holds authserver:manage-users\n\nTeam & <ops>\r\nOn-call\rBackup";
  select.selectedOptions = [{ value: "3", dataset: { roleIdentifier: "authserver-user-administrator", description: rawRoleDesc } }];
  select.fire("change");
  const selectedHintTag = descEl.children[0] ? descEl.children[0].tagName : "";
  const selectedHintClass = descEl.children[0] ? descEl.children[0].className : "";
  const selectedHintDir = descEl.children[0] ? descEl.children[0].dir : "";
  const selectedHintText = descEl.textContent;
  const selectedHintRawDataset = select.selectedOptions[0].dataset.description;
  descEl.replaceChildren();
  context.window.fire("pageshow");
  const restoredHintClass = descEl.children[0] ? descEl.children[0].className : "";
  const restoredHintText = descEl.textContent;
  select.selectedOptions = [{ value: "", dataset: {} }];
  select.fire("change");
  const clearedHintText = descEl.textContent;

  // Add duplicate is refused.
  select.selectedOptions = [{ value: "4", dataset: { roleIdentifier: "billing-viewer", description: "View invoices" } }];
  addBtn.fire("click");
  const duplicateError = errEl.textContent;

  // Add a new role and save.
  select.selectedOptions = [{ value: "9", dataset: { roleIdentifier: "order-manager", description: "Manage orders" } }];
  addBtn.fire("click");
  form.fire("submit");

  // Remove the first row and save again: expectedRoleIds stays [4].
  rows.fire("click", { target: initialRemove });
  form.fire("submit");

  const remainingIds = rows.querySelectorAll("tr").map(function (r) { return r.dataset.id; });
  process.stdout.write(JSON.stringify({
    unchosenError,
    duplicateError,
    selectedHintTag,
    selectedHintClass,
    selectedHintDir,
    selectedHintText,
    selectedHintRawDataset,
    restoredHintClass,
    restoredHintText,
    clearedHintText,
    sent,
    reloadedTo,
    remainingIds
  }));
});
`

func TestHolderRolesJS_AddsRemovesAndSavesWithLoadedSetAndIdentifiers(t *testing.T) {
	t.Parallel()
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
		UnchosenError          string   `json:"unchosenError"`
		DuplicateError         string   `json:"duplicateError"`
		SelectedHintTag        string   `json:"selectedHintTag"`
		SelectedHintClass      string   `json:"selectedHintClass"`
		SelectedHintDir        string   `json:"selectedHintDir"`
		SelectedHintText       string   `json:"selectedHintText"`
		SelectedHintRawDataset string   `json:"selectedHintRawDataset"`
		RestoredHintClass      string   `json:"restoredHintClass"`
		RestoredHintText       string   `json:"restoredHintText"`
		ClearedHintText        string   `json:"clearedHintText"`
		ReloadedTo             string   `json:"reloadedTo"`
		RemainingIds           []string `json:"remainingIds"`
		Sent                   []struct {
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
	assert.Equal(t, "BDI", got.SelectedHintTag)
	assert.Equal(t, "whitespace-pre-line", got.SelectedHintClass)
	assert.Empty(t, got.SelectedHintDir)
	assert.Equal(t, "Holds authserver:manage-users\n\nTeam & <ops>\nOn-call\nBackup", got.SelectedHintText)
	assert.Equal(t, "Holds authserver:manage-users\n\nTeam & <ops>\r\nOn-call\rBackup", got.SelectedHintRawDataset)
	assert.Equal(t, "whitespace-pre-line", got.RestoredHintClass)
	assert.Equal(t, "Holds authserver:manage-users\n\nTeam & <ops>\nOn-call\nBackup", got.RestoredHintText)
	assert.Empty(t, got.ClearedHintText)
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

const holderRolesRetryRun = `"use strict";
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
    reloadUrl: "/admin/users/5/roles",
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
  request.initialRows.forEach(function (item) {
    const r = make("tr", false);
    r.dataset.id = String(item.id);
    r.dataset.identifier = item.identifier;
    const btn = make("button", false);
    btn.dataset.listRemove = "";
    r.appendChild(btn);
    rows.appendChild(r);
  });
  form.appendChild(rows);

  const status = make("div", true);
  status.id = "roleListStatus";

  const sent = [];
  let responseIdx = 0;
  let reloadedTo = "";
  const context = {
    Number, String, Array, Object, Set, JSON, URL, URLSearchParams, Promise,
    fetch: function (url, opts) {
      sent.push({ url: url, method: opts.method, body: JSON.parse(opts.body) });
      const resp = request.responses[responseIdx++] || { status: 200, body: { Success: true } };
      return Promise.resolve({
        ok: resp.status >= 200 && resp.status < 300,
        status: resp.status,
        text: function () { return Promise.resolve(JSON.stringify(resp.body)); },
        json: function () { return Promise.resolve(resp.body); }
      });
    },
    window: {
      addEventListener: function () {},
      location: { href: "https://console.example.com/admin/users/5/roles", origin: "https://console.example.com",
        assign: function (v) { reloadedTo = v; } }
    },
    document: {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) {
        if (id === "roleListForm") return form;
        if (id === "roleListStatus") return status;
        if (id === "js-i18n") return { textContent: JSON.stringify({ "js.error.error_title": "Error", "js.error.server_error_title": "Server error" }) };
        return make("div", true);
      },
      createElement: function (tag) { return make(tag, false); },
      createElementNS: function (_, tag) { return make(tag, false); },
      querySelector: function () { return null; },
      querySelectorAll: function () { return []; }
    }
  };
  Object.defineProperty(context.window.location, "href", {
    get: function () { return reloadedTo || "https://console.example.com/admin/users/5/roles"; },
    set: function (v) { reloadedTo = v; }
  });
  vm.createContext(context);
  vm.runInContext(request.utils, context, { filename: "utils.js" });
  context.confirmChanges = function (_, fn) { fn(); };
  vm.runInContext(request.script, context, { filename: "holder-roles.js" });

  function flush() {
    return new Promise(function (resolve) { setImmediate(resolve); });
  }

  (async function () {
    const addBtn = form.querySelector("[data-role-add]");
    const select = form.querySelector("[data-role-select]");
    for (const step of request.steps) {
      if (step.action === "add") {
        select.selectedOptions = [{ value: String(step.id), dataset: { roleIdentifier: step.identifier } }];
        addBtn.fire("click");
      } else if (step.action === "remove") {
        const targetRow = rows.querySelectorAll("tr").find(function (r) { return r.dataset.id === String(step.id); });
        if (!targetRow) { throw new Error("row not found: " + step.id); }
        rows.fire("click", { target: targetRow.querySelector("[data-list-remove]") });
      } else if (step.action === "submit") {
        form.fire("submit");
        await flush();
        await flush();
      }
    }
    process.stdout.write(JSON.stringify({
      sent: sent,
      statusText: status.textContent,
      reloadedTo: reloadedTo
    }));
  })().catch(function (err) {
    process.stderr.write(String(err && err.stack || err));
    process.exit(1);
  });
});
`

func TestHolderRolesJS_RemovesConfirmedDeletedRoleFromExpectedOnRetry(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	utilsSrc, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	scriptSrc, err := fs.ReadFile(StaticFS(), "pages/holder-roles.js")
	require.NoError(t, err)

	runScenario := func(t *testing.T, initialRows []map[string]any, steps []map[string]any, responses []map[string]any) struct {
		StatusText string `json:"statusText"`
		ReloadedTo string `json:"reloadedTo"`
		Sent       []struct {
			Body struct {
				RoleIDs         []int64 `json:"roleIds"`
				ExpectedRoleIDs []int64 `json:"expectedRoleIds"`
			} `json:"body"`
		} `json:"sent"`
	} {
		t.Helper()
		program := filepath.Join(t.TempDir(), "holder-roles-retry-test.js")
		require.NoError(t, os.WriteFile(program, []byte(holderRolesRetryRun), 0o600))
		payload, err := json.Marshal(map[string]any{
			"utils":       string(utilsSrc),
			"script":      string(scriptSrc),
			"initialRows": initialRows,
			"steps":       steps,
			"responses":   responses,
		})
		require.NoError(t, err)
		cmd := exec.CommandContext(t.Context(), node, program)
		cmd.Stdin = bytes.NewReader(payload)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		require.NoError(t, cmd.Run(), "running holder-roles.js retry test under Node: %s", strings.TrimSpace(stderr.String()))
		var out struct {
			StatusText string `json:"statusText"`
			ReloadedTo string `json:"reloadedTo"`
			Sent       []struct {
				Body struct {
					RoleIDs         []int64 `json:"roleIds"`
					ExpectedRoleIDs []int64 `json:"expectedRoleIds"`
				} `json:"body"`
			} `json:"sent"`
		}
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), stdout.String())
		return out
	}

	t.Run("previously assigned role deleted meanwhile is dropped from expectedRoleIds while unrelated assignments remain", func(t *testing.T) {
		t.Parallel()
		got := runScenario(t,
			[]map[string]any{
				{"id": 4, "identifier": "billing-viewer"},
				{"id": 9, "identifier": "order-manager"},
			},
			[]map[string]any{
				{"action": "submit"},
				{"action": "remove", "id": 9},
				{"action": "submit"},
			},
			[]map[string]any{
				{"status": 409, "body": map[string]any{
					"error":             "role_not_found",
					"error_description": "The role order-manager no longer exists. Remove it from the list and save again.",
					"missingRoleIds":    []int64{9},
				}},
				{"status": 200, "body": map[string]any{"Success": true}},
			},
		)

		require.Len(t, got.Sent, 2)
		assert.Equal(t, []int64{4, 9}, got.Sent[0].Body.RoleIDs)
		assert.Equal(t, []int64{4, 9}, got.Sent[0].Body.ExpectedRoleIDs)
		assert.Equal(t, []int64{4}, got.Sent[1].Body.RoleIDs)
		assert.Equal(t, []int64{4}, got.Sent[1].Body.ExpectedRoleIDs, "only the confirmed deleted role must be removed from expectedRoleIds")
		assert.Equal(t, "/admin/users/5/roles", got.ReloadedTo)
	})

	t.Run("newly chosen role deleted meanwhile keeps original expectedRoleIds on retry", func(t *testing.T) {
		t.Parallel()
		got := runScenario(t,
			[]map[string]any{
				{"id": 4, "identifier": "billing-viewer"},
			},
			[]map[string]any{
				{"action": "add", "id": 9, "identifier": "order-manager"},
				{"action": "submit"},
				{"action": "remove", "id": 9},
				{"action": "submit"},
			},
			[]map[string]any{
				{"status": 409, "body": map[string]any{
					"error":             "role_not_found",
					"error_description": "The role order-manager no longer exists. Remove it from the list and save again.",
					"missingRoleIds":    []int64{9},
				}},
				{"status": 200, "body": map[string]any{"Success": true}},
			},
		)

		require.Len(t, got.Sent, 2)
		assert.Equal(t, []int64{4, 9}, got.Sent[0].Body.RoleIDs)
		assert.Equal(t, []int64{4}, got.Sent[0].Body.ExpectedRoleIDs)
		assert.Equal(t, []int64{4}, got.Sent[1].Body.RoleIDs)
		assert.Equal(t, []int64{4}, got.Sent[1].Body.ExpectedRoleIDs)
	})
}
