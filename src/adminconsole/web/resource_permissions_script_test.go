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

const resourcePermissionsAuthServerRun = `"use strict";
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
  let focused = null;
  function make(tag) {
    const el = {
      tagName: tag.toUpperCase(), id: "", className: "", hidden: false, value: "",
      dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {}
    };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push({ text: String(v), parent: el }); } }
    });
    Object.defineProperty(el, "nextElementSibling", {
      get: function () {
        if (!el.parent) { return null; }
        const i = el.parent.childNodes.indexOf(el);
        return el.parent.childNodes[i + 1] || null;
      }
    });
    Object.defineProperty(el, "previousElementSibling", {
      get: function () {
        if (!el.parent) { return null; }
        const i = el.parent.childNodes.indexOf(el);
        return i > 0 ? el.parent.childNodes[i - 1] : null;
      }
    });
    el.appendChild = function (child) {
      if (typeof child === "string") { child = { text: child, parent: null }; }
      child.parent = el;
      el.childNodes.push(child);
      return child;
    };
    el.remove = function () {
      if (el.parent) {
        const i = el.parent.childNodes.indexOf(el);
        if (i >= 0) { el.parent.childNodes.splice(i, 1); }
        el.parent = null;
      }
    };
    el.setAttribute = function (k, v) { el.attributes[k] = String(v); };
    el.removeAttribute = function (k) { delete el.attributes[k]; };
    el.addEventListener = function (type, fn) { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    el.fire = function (type, ev) {
      (el.listeners[type] || []).forEach(function (fn) { fn(Object.assign({ target: el, preventDefault: function () {} }, ev)); });
    };
    el.focus = function () { focused = el.id || el.dataset.testName || el.tagName; };
    el.closest = function (sel) { for (let e = el; e && e.tagName; e = e.parent) { if (matches(e, sel)) return e; } return null; };
    el.querySelectorAll = function (sel) { return descendants(el).filter(function (e) { return matches(e, sel); }); };
    el.querySelector = function (sel) { return el.querySelectorAll(sel)[0] || null; };
    return el;
  }

  // authserver page: no #permissionIdentifier, #permissionDescription, #addPermissionBtn,
  // #updatePermissionBtn, or #cancelEditBtn.
  const form = make("form");
  form.id = "resourcePermissionsForm";
  Object.assign(form.dataset, {
    saveUrl: "/admin/resources/1/permissions",
    resourceId: "1",
    listKey: "permissions",
    expectedKey: "expectedPermissions",
    removed: "Permission removed. Save to keep the change."
  });
  const region = make("div");
  region.dataset.listRegion = "";
  const rows = make("tbody");
  rows.dataset.listRows = "";
  const empty = make("p");
  empty.dataset.listEmpty = "";
  empty.hidden = true;
  const announce = make("p");
  announce.dataset.listAnnounce = "";
  const saveButton = make("button");
  saveButton.id = "btnSave";

  function addRow(id, identifier, description, editable) {
    const tr = make("tr");
    tr.dataset.id = String(id);
    tr.dataset.identifier = identifier;
    tr.dataset.description = description;
    if (editable) {
      const desc = make("input");
      desc.value = description;
      desc.dataset.entryDescription = "";
      tr.appendChild(desc);
      const rm = make("button");
      rm.dataset.entryRemove = "";
      rm.dataset.testName = "remove-" + identifier;
      tr.appendChild(rm);
    }
    rows.appendChild(tr);
    return tr;
  }

  addRow(1, "manage", "Full administration", false);
  const customRow = addRow(20, "custom-ops", "Old description", true);
  const renamedRow = addRow(21, "read-users-custom", "Legacy read users", true);

  region.appendChild(rows);
  form.appendChild(region);
  form.appendChild(empty);
  form.appendChild(announce);
  form.appendChild(saveButton);

  const byId = {
    resourcePermissionsForm: form,
    resourcePermissionsStatus: make("div"),
    btnSave: saveButton
  };
  let formReady = false;
  const sent = [];
  const ctx = {
    Object: Object, Array: Array, String: String, Number: Number, JSON: JSON,
    document: {
      documentElement: { dir: "ltr" },
      getElementById: function (id) { return byId[id] || null; },
      createElement: function (tag) { return make(tag); }
    },
    window: { location: { href: "/admin/resources/1/permissions" } },
    confirmChanges: function (_form, save) { save(); },
    sendAjaxRequest: function (opts) { sent.push(JSON.parse(opts.bodyData)); },
    markFormReady: function (f) { formReady = (f === form); }
  };
  vm.createContext(ctx);
  vm.runInContext(request.script, ctx, { filename: "resource-permissions.js" });

  // Edit the inline description of custom-ops and save.
  customRow.querySelector("[data-entry-description]").value = "Updated description";
  form.fire("submit");
  const afterEdit = sent[sent.length - 1];

  // Remove custom-ops: focus moves to renamedRow's Remove button.
  rows.fire("click", { target: customRow.querySelector("[data-entry-remove]") });
  const focusAfterFirstRemove = focused;
  const announcedAfterRemove = announce.textContent;

  // Remove read-users-custom (last removable row; only built-in manage remains): focus falls back to btnSave.
  rows.fire("click", { target: renamedRow.querySelector("[data-entry-remove]") });
  const focusAfterLastRemove = focused;

  form.fire("submit");
  const afterRemove = sent[sent.length - 1];

  process.stdout.write(JSON.stringify({
    formReady: formReady,
    afterEdit: afterEdit,
    afterRemove: afterRemove,
    focusAfterFirstRemove: focusAfterFirstRemove,
    focusAfterLastRemove: focusAfterLastRemove,
    announcedAfterRemove: announcedAfterRemove
  }));
});
`

// resource-permissions.js on the authserver Permissions page has no add form, reads inline
// description inputs while keeping expectedPermissions at what was loaded, and removes operator
// rows cleanly with focus moving to the next removable row or Save (#1126 decision 21).
func TestResourcePermissionsJS_AuthServerInlineEditAndRemove(t *testing.T) {
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH to run static script tests")

	script, err := fs.ReadFile(StaticFS(), "pages/resource-permissions.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "resource-permissions-authserver-test.js")
	require.NoError(t, os.WriteFile(program, []byte(resourcePermissionsAuthServerRun), 0o600))

	payload, err := json.Marshal(map[string]string{"script": string(script)})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running resource-permissions.js under Node: %s", strings.TrimSpace(stderr.String()))

	type entry struct {
		ID          int64  `json:"id"`
		Identifier  string `json:"permissionIdentifier"`
		Description string `json:"description"`
	}
	type savePayload struct {
		ResourceID          int64   `json:"resourceId"`
		Permissions         []entry `json:"permissions"`
		ExpectedPermissions []entry `json:"expectedPermissions"`
	}
	var out struct {
		FormReady             bool        `json:"formReady"`
		AfterEdit             savePayload `json:"afterEdit"`
		AfterRemove           savePayload `json:"afterRemove"`
		FocusAfterFirstRemove string      `json:"focusAfterFirstRemove"`
		FocusAfterLastRemove  string      `json:"focusAfterLastRemove"`
		AnnouncedAfterRemove  string      `json:"announcedAfterRemove"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))

	assert.True(t, out.FormReady, "script must mark the form ready even without the add form")
	assert.Equal(t, []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
		{ID: 20, Identifier: "custom-ops", Description: "Updated description"},
		{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users"},
	}, out.AfterEdit.Permissions, "inline description edit must be sent in permissions")
	assert.Equal(t, []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
		{ID: 20, Identifier: "custom-ops", Description: "Old description"},
		{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users"},
	}, out.AfterEdit.ExpectedPermissions, "expectedPermissions must stay as loaded")

	assert.Equal(t, "remove-read-users-custom", out.FocusAfterFirstRemove)
	assert.Equal(t, "btnSave", out.FocusAfterLastRemove)
	assert.Equal(t, "Permission removed. Save to keep the change.", out.AnnouncedAfterRemove)
	assert.Equal(t, []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
	}, out.AfterRemove.Permissions)
	assert.Equal(t, out.AfterEdit.ExpectedPermissions, out.AfterRemove.ExpectedPermissions)
}
