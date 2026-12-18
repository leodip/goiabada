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

  const storedEntries = [];
  function addRow(id, identifier, description, editable) {
    storedEntries.push({ id: id, permissionIdentifier: identifier, description: description });
    const tr = make("tr");
    tr.dataset.id = String(id);
    tr.dataset.identifier = identifier;
    // HTML5 attribute parsing normalizes raw CRLF/CR to LF while preserving LF.
    tr.dataset.description = description.replace(/\r\n?/g, "\n");
    if (editable) {
      const desc = make(request.controlTag);
      // Match real browser value sanitization: input[type=text] strips CR/LF; textarea normalizes CRLF/CR to LF.
      desc.value = request.controlTag === "textarea"
        ? description.replace(/\r\n?/g, "\n")
        : description.replace(/[\r\n]/g, "");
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
  const multilineRow = addRow(22, "multiline-ops", "First line\nSecond line", true);
  const crlfRow = addRow(23, "crlf-ops", "Alpha line\r\nBeta line", true);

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
  if (request.includeLoadedJSON) {
    const loadedScript = make("script");
    loadedScript.id = "resourcePermissionsLoaded";
    loadedScript.textContent = JSON.stringify(storedEntries);
    byId.resourcePermissionsLoaded = loadedScript;
  }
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

  // Edit the inline description of custom-ops while multiline rows stay untouched, and save.
  customRow.querySelector("[data-entry-description]").value = "Updated description";
  form.fire("submit");
  const afterEdit = sent[sent.length - 1];

  // Edit multiline-ops itself with a line break, keeping crlf-ops untouched, and save.
  multilineRow.querySelector("[data-entry-description]").value = "First line\nEdited second line";
  form.fire("submit");
  const afterMultilineEdit = sent[sent.length - 1];

  // Remove custom-ops: focus moves to renamedRow's Remove button.
  rows.fire("click", { target: customRow.querySelector("[data-entry-remove]") });
  const focusAfterFirstRemove = focused;
  const announcedAfterRemove = announce.textContent;

  // Remove remaining operator rows (only built-in manage remains): focus falls back to btnSave.
  rows.fire("click", { target: renamedRow.querySelector("[data-entry-remove]") });
  rows.fire("click", { target: multilineRow.querySelector("[data-entry-remove]") });
  rows.fire("click", { target: crlfRow.querySelector("[data-entry-remove]") });
  const focusAfterLastRemove = focused;

  form.fire("submit");
  const afterRemove = sent[sent.length - 1];

  process.stdout.write(JSON.stringify({
    formReady: formReady,
    afterEdit: afterEdit,
    afterMultilineEdit: afterMultilineEdit,
    afterRemove: afterRemove,
    focusAfterFirstRemove: focusAfterFirstRemove,
    focusAfterLastRemove: focusAfterLastRemove,
    announcedAfterRemove: announcedAfterRemove
  }));
});
`

// resource-permissions.js on the authserver Permissions page has no add form, reads inline
// description controls while capturing expectedPermissions losslessly and preserving untouched
// multiline descriptions, and removes operator rows cleanly with focus moving to the next
// removable row or Save (#1126 decision 21).
func TestResourcePermissionsJS_AuthServerInlineEditAndRemove(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH to run static script tests")

	script, err := fs.ReadFile(StaticFS(), "pages/resource-permissions.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "resource-permissions-authserver-test.js")
	require.NoError(t, os.WriteFile(program, []byte(resourcePermissionsAuthServerRun), 0o600))

	payload, err := json.Marshal(map[string]any{
		"script":            string(script),
		"controlTag":        "textarea",
		"includeLoadedJSON": true,
	})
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
		AfterMultilineEdit    savePayload `json:"afterMultilineEdit"`
		AfterRemove           savePayload `json:"afterRemove"`
		FocusAfterFirstRemove string      `json:"focusAfterFirstRemove"`
		FocusAfterLastRemove  string      `json:"focusAfterLastRemove"`
		AnnouncedAfterRemove  string      `json:"announcedAfterRemove"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))

	wantExpected := []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
		{ID: 20, Identifier: "custom-ops", Description: "Old description"},
		{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users"},
		{ID: 22, Identifier: "multiline-ops", Description: "First line\nSecond line"},
		{ID: 23, Identifier: "crlf-ops", Description: "Alpha line\r\nBeta line"},
	}

	assert.True(t, out.FormReady, "script must mark the form ready even without the add form")
	assert.Equal(t, []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
		{ID: 20, Identifier: "custom-ops", Description: "Updated description"},
		{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users"},
		{ID: 22, Identifier: "multiline-ops", Description: "First line\nSecond line"},
		{ID: 23, Identifier: "crlf-ops", Description: "Alpha line\r\nBeta line"},
	}, out.AfterEdit.Permissions, "editing one row must preserve untouched multiline descriptions verbatim")
	assert.Equal(t, wantExpected, out.AfterEdit.ExpectedPermissions, "expectedPermissions must capture stored descriptions losslessly")

	assert.Equal(t, []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
		{ID: 20, Identifier: "custom-ops", Description: "Updated description"},
		{ID: 21, Identifier: "read-users-custom", Description: "Legacy read users"},
		{ID: 22, Identifier: "multiline-ops", Description: "First line\nEdited second line"},
		{ID: 23, Identifier: "crlf-ops", Description: "Alpha line\r\nBeta line"},
	}, out.AfterMultilineEdit.Permissions, "editing a multiline row must preserve its line breaks while keeping untouched CRLF rows verbatim")
	assert.Equal(t, wantExpected, out.AfterMultilineEdit.ExpectedPermissions)

	assert.Equal(t, "remove-read-users-custom", out.FocusAfterFirstRemove)
	assert.Equal(t, "btnSave", out.FocusAfterLastRemove)
	assert.Equal(t, "Permission removed. Save to keep the change.", out.AnnouncedAfterRemove)
	assert.Equal(t, []entry{
		{ID: 1, Identifier: "manage", Description: "Full administration"},
	}, out.AfterRemove.Permissions)
	assert.Equal(t, wantExpected, out.AfterRemove.ExpectedPermissions)
}

const resourcePermissionsCustomRun = `"use strict";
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
    const cls = /^\.([a-z-]+)$/.exec(sel);
    if (cls) { return (e.className || "").split(/\s+/).includes(cls[1]); }
    return /^[a-z]+$/.test(sel) && e.tagName === sel.toUpperCase();
  }
  function descendants(el) {
    const out = [];
    el.childNodes.forEach(function (child) {
      if (child.tagName) { out.push(child); out.push.apply(out, descendants(child)); }
    });
    return out;
  }
  function adopt(child, parent) {
    if (typeof child === "string") { child = { text: child, parent: null }; }
    if (child.parent && child.parent !== parent) {
      const i = child.parent.childNodes.indexOf(child);
      if (i >= 0) { child.parent.childNodes.splice(i, 1); }
    }
    child.parent = parent;
    return child;
  }
  let focused = null;
  function make(tag) {
    let rawValue = "";
    const el = {
      tagName: tag.toUpperCase(), id: "", className: "", dir: "", hidden: false, rows: 1, type: "",
      dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {}
    };
    Object.defineProperty(el, "value", {
      get: function () { return rawValue; },
      set: function (v) {
        const s = String(v);
        // HTML §4.10.11: textarea normalizes CRLF and lone CR to LF in its API value.
        rawValue = el.tagName === "TEXTAREA" ? s.replace(/\r\n?/g, "\n") : s;
      }
    });
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push(adopt(String(v), el)); } }
    });
    Object.defineProperty(el, "children", {
      get: function () { return el.childNodes.filter(function (n) { return n.tagName; }); }
    });
    Object.defineProperty(el, "cells", {
      get: function () { return el.children.filter(function (n) { return n.tagName === "TD"; }); }
    });
    Object.defineProperty(el, "nextElementSibling", {
      get: function () {
        if (!el.parent) { return null; }
        const kids = el.parent.children;
        return kids[kids.indexOf(el) + 1] || null;
      }
    });
    Object.defineProperty(el, "previousElementSibling", {
      get: function () {
        if (!el.parent) { return null; }
        const kids = el.parent.children;
        const i = kids.indexOf(el);
        return i > 0 ? kids[i - 1] : null;
      }
    });
    el.appendChild = function (child) { child = adopt(child, el); el.childNodes.push(child); return child; };
    el.append = function () { Array.prototype.forEach.call(arguments, function (c) { el.appendChild(c); }); };
    el.replaceChildren = function () { el.childNodes = []; el.append.apply(null, arguments); };
    el.before = function (child) {
      const p = el.parent;
      const at = p.childNodes.indexOf(el);
      p.childNodes.splice(at, 0, adopt(child, p));
    };
    el.remove = function () {
      if (el.parent) {
        const i = el.parent.childNodes.indexOf(el);
        if (i >= 0) { el.parent.childNodes.splice(i, 1); }
        el.parent = null;
      }
    };
    el.setAttribute = function (k, v) { el.attributes[k] = String(v); };
    el.getAttribute = function (k) { return k in el.attributes ? el.attributes[k] : null; };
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

  const form = make("form");
  form.id = "resourcePermissionsForm";
  Object.assign(form.dataset, {
    saveUrl: "/admin/resources/2/permissions",
    validateUrl: "/admin/resources/validate-permission",
    resourceId: "2",
    listKey: "permissions",
    expectedKey: "expectedPermissions",
    duplicate: "Already in list",
    added: "Added",
    updated: "Updated",
    removed: "Removed",
    editLabel: "Edit",
    editingLabel: "Editing",
    removeLabel: "Remove",
    descriptionLabel: "Description",
    reloadRequired: "The permission couldn't be checked. Reload the page and try again."
  });
  const identifierInput = make("input");
  identifierInput.id = "permissionIdentifier";
  const descriptionInput = make("textarea");
  descriptionInput.id = "permissionDescription";
  descriptionInput.rows = 1;
  const addBtn = make("button");
  addBtn.id = "addPermissionBtn";
  const updateBtn = make("button");
  updateBtn.id = "updatePermissionBtn";
  updateBtn.hidden = true;
  const cancelBtn = make("button");
  cancelBtn.id = "cancelEditBtn";
  cancelBtn.hidden = true;
  const idError = make("p");
  idError.id = "permissionIdentifier-error";
  idError.hidden = true;
  const descError = make("p");
  descError.id = "permissionDescription-error";
  descError.hidden = true;
  const statusRegion = make("div");
  statusRegion.id = "resourcePermissionsStatus";
  const region = make("div");
  region.dataset.listRegion = "";
  const rows = make("tbody");
  rows.dataset.listRows = "";
  const empty = make("p");
  empty.dataset.listEmpty = "";
  empty.hidden = true;
  const announce = make("p");
  announce.dataset.listAnnounce = "";

  const storedEntries = [
    { id: 10, permissionIdentifier: "read", description: "North\nSouth\r\nEast\rWest" },
    { id: 11, permissionIdentifier: "audit", description: "One line" }
  ];
  function seedRow(entry) {
    const tr = make("tr");
    tr.dataset.id = String(entry.id);
    tr.dataset.identifier = entry.permissionIdentifier;
    // HTML §13.2.3.5 normalizes raw CRLF and lone CR to LF during attribute parsing.
    tr.dataset.description = entry.description.replace(/\r\n?/g, "\n");
    const tdId = make("td");
    tdId.textContent = entry.permissionIdentifier;
    const tdDesc = make("td");
    tdDesc.textContent = tr.dataset.description;
    const tdActions = make("td");
    const editBtn = make("button");
    editBtn.dataset.entryEdit = "";
    editBtn.dataset.testName = "edit-" + entry.id;
    const editSr = make("span");
    editSr.className = "sr-only";
    editBtn.appendChild(editSr);
    const removeBtn = make("button");
    removeBtn.dataset.entryRemove = "";
    removeBtn.dataset.testName = "remove-" + entry.id;
    const removeSr = make("span");
    removeSr.className = "sr-only";
    removeBtn.appendChild(removeSr);
    tdActions.append(editBtn, removeBtn);
    tr.append(tdId, tdDesc, tdActions);
    rows.appendChild(tr);
    return tr;
  }
  const readRow = seedRow(storedEntries[0]);
  const auditRow = seedRow(storedEntries[1]);

  region.appendChild(rows);
  form.append(region, empty, announce);

  const loadedScript = make("script");
  loadedScript.id = "resourcePermissionsLoaded";
  loadedScript.textContent = JSON.stringify(storedEntries);

  const i18nBlock = make("script");
  i18nBlock.textContent = JSON.stringify({
    "js.row_description.show_more": "Show more",
    "js.row_description.show_less": "Show less"
  });

  const byId = {
    resourcePermissionsForm: form,
    permissionIdentifier: identifierInput,
    permissionDescription: descriptionInput,
    addPermissionBtn: addBtn,
    updatePermissionBtn: updateBtn,
    cancelEditBtn: cancelBtn,
    "permissionIdentifier-error": idError,
    "permissionDescription-error": descError,
    resourcePermissionsStatus: statusRegion,
    resourcePermissionsLoaded: loadedScript,
    "js-i18n": i18nBlock
  };

  const pending = [];
  const validationBodies = [];
  const saves = [];
  const ctx = {
    Object: Object, Array: Array, String: String, Number: Number, Math: Math, JSON: JSON, URL: URL,
    document: {
      documentElement: { dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) { return byId[id] || null; },
      createElement: function (tag) { return make(tag); },
      createElementNS: function (_ns, tag) { return make(tag); },
      querySelector: function () { return null; }
    },
    window: { location: { href: "/admin/resources/2/permissions" }, addEventListener: function () {} },
    confirmChanges: function (_form, save) { save(); },
    markFormReady: function () {}
  };
  vm.createContext(ctx);
  vm.runInContext(request.utils, ctx, { filename: "utils.js" });
  ctx.sendAjaxRequest = function (opts) {
    const parsed = JSON.parse(opts.bodyData);
    if (opts.url === form.dataset.saveUrl) {
      saves.push(parsed);
      return;
    }
    validationBodies.push(parsed);
    pending.push({
      body: parsed,
      deliver: function (result) {
        if (typeof opts.current === "function" && !opts.current()) {
          return;
        }
        opts.callback(result);
      }
    });
  };
  vm.runInContext(request.script, ctx, { filename: "resource-permissions.js" });

  // 1. Row sizing on input: 1 -> 2 -> 3 -> 4 -> 5 (capped at 4) -> 2 -> 1.
  const rowSizes = { initial: descriptionInput.rows };
  descriptionInput.value = "a";
  descriptionInput.fire("input");
  rowSizes.one = descriptionInput.rows;
  descriptionInput.value = "a\nb";
  descriptionInput.fire("input");
  rowSizes.two = descriptionInput.rows;
  descriptionInput.value = "a\nb\nc";
  descriptionInput.fire("input");
  rowSizes.three = descriptionInput.rows;
  descriptionInput.value = "a\nb\nc\nd";
  descriptionInput.fire("input");
  rowSizes.four = descriptionInput.rows;
  descriptionInput.value = "a\nb\nc\nd\ne";
  descriptionInput.fire("input");
  rowSizes.fiveCapped = descriptionInput.rows;
  descriptionInput.value = "a\nb";
  descriptionInput.fire("input");
  rowSizes.shrunkToTwo = descriptionInput.rows;
  descriptionInput.value = "";
  descriptionInput.fire("input");
  rowSizes.shrunkToOne = descriptionInput.rows;

  function snapNode(c) {
    return {
      tag: c.tagName.toLowerCase(),
      className: c.className,
      dir: c.dir,
      text: c.textContent,
      children: c.children.map(snapNode)
    };
  }
  function snapCell(td) {
    return {
      className: td.className,
      children: td.children.map(snapNode)
    };
  }

  // 2. Edit saved row with mixed endings, rename only, check untrimmed draft + original by ID.
  rows.fire("click", { target: readRow.querySelector("[data-entry-edit]") });
  const editMixedValue = descriptionInput.value;
  rowSizes.onEditFourLines = descriptionInput.rows;
  identifierInput.value = "view";
  updateBtn.fire("click");
  const renameReq = pending.shift();
  renameReq.deliver({ Valid: true, Description: "North\nSouth\r\nEast\rWest" });
  const stagedAfterRename = readRow.dataset.description;
  const renameDescCell = snapCell(readRow.cells[1]);
  rowSizes.afterUpdateReset = descriptionInput.rows;

  // 3. Reopen renamed row, stage a genuine edit (untrimmed draft sent), reopen to verify staged
  // text, then restore original LF text and recover original mixed breaks by stable ID.
  rows.fire("click", { target: readRow.querySelector("[data-entry-edit]") });
  descriptionInput.value = "  Temporary edit  ";
  descriptionInput.fire("input");
  updateBtn.fire("click");
  const tempEditReq = pending.shift();
  tempEditReq.deliver({ Valid: true, Description: "Temporary edit" });

  rows.fire("click", { target: readRow.querySelector("[data-entry-edit]") });
  const reopenedStagedValue = descriptionInput.value;
  rowSizes.onEditOneLine = descriptionInput.rows;
  descriptionInput.value = "North\nSouth\nEast\nWest";
  descriptionInput.fire("input");
  updateBtn.fire("click");
  const restoreReq = pending.shift();
  restoreReq.deliver({ Valid: true, Description: "North\nSouth\r\nEast\rWest" });
  const stagedAfterRestore = readRow.dataset.description;
  const restoreDescCell = snapCell(readRow.cells[1]);

  // 4. Clearing a saved row accepts empty string Description without asking for reload.
  rows.fire("click", { target: auditRow.querySelector("[data-entry-edit]") });
  descriptionInput.value = "   ";
  descriptionInput.fire("input");
  updateBtn.fire("click");
  const clearReq = pending.shift();
  clearReq.deliver({ Valid: true, Description: "" });
  const auditAfterClear = auditRow.dataset.description;
  const statusAfterClear = statusRegion.textContent;

  // 5. Add an unsaved row and then edit it: neither sends originalDescription.
  identifierInput.value = "write";
  descriptionInput.value = "  Line A\nLine B  ";
  descriptionInput.fire("input");
  addBtn.fire("click");
  const addReq = pending.shift();
  addReq.deliver({ Valid: true, Description: "Line A\nLine B" });
  const newRow = rows.children[2];
  rows.fire("click", { target: newRow.querySelector("[data-entry-edit]") });
  descriptionInput.value = "Line A\nLine C";
  descriptionInput.fire("input");
  updateBtn.fire("click");
  const editNewReq = pending.shift();
  editNewReq.deliver({ Valid: true, Description: "Line A\nLine C" });
  const newRowDescCell = snapCell(newRow.cells[1]);

  // 6. Refused draft keeps draft and row intact, marks description invalid, focuses it, no reload notice.
  rows.fire("click", { target: auditRow.querySelector("[data-entry-edit]") });
  descriptionInput.value = "<b>bad</b>\nsecond";
  descriptionInput.fire("input");
  updateBtn.fire("click");
  const refusedReq = pending.shift();
  refusedReq.deliver({ Valid: false, Field: "description", Error: "No HTML" });
  const afterRefusal = {
    draft: descriptionInput.value,
    rows: descriptionInput.rows,
    rowDescription: auditRow.dataset.description,
    errorText: descError.textContent,
    errorHidden: descError.hidden,
    ariaInvalid: descriptionInput.getAttribute("aria-invalid"),
    focused: focused,
    status: statusRegion.textContent
  };
  cancelBtn.fire("click");
  rowSizes.afterCancelReset = descriptionInput.rows;

  // 7. Late reply after Cancel (even lacking Description) is dropped with no reload notice.
  rows.fire("click", { target: auditRow.querySelector("[data-entry-edit]") });
  descriptionInput.value = "Late cancel draft";
  updateBtn.fire("click");
  const lateCancelReq = pending.shift();
  cancelBtn.fire("click");
  lateCancelReq.deliver({ Valid: true });
  const afterLateCancel = {
    rowDescription: auditRow.dataset.description,
    status: statusRegion.textContent
  };

  // 8. Late reply after switching to another Edit is dropped with no reload notice.
  rows.fire("click", { target: auditRow.querySelector("[data-entry-edit]") });
  descriptionInput.value = "Late edit draft";
  updateBtn.fire("click");
  const lateEditReq = pending.shift();
  rows.fire("click", { target: readRow.querySelector("[data-entry-edit]") });
  lateEditReq.deliver({ Valid: true, Description: "Late edit draft" });
  const afterLateEdit = {
    auditDescription: auditRow.dataset.description,
    editingIdentifier: identifierInput.value,
    status: statusRegion.textContent
  };
  cancelBtn.fire("click");

  // 9. Current success lacking Description keeps draft and row intact and shows localized reload notice.
  rows.fire("click", { target: auditRow.querySelector("[data-entry-edit]") });
  identifierInput.value = "audit-renamed";
  descriptionInput.value = "Keep my draft";
  descriptionInput.fire("input");
  updateBtn.fire("click");
  const oldServerReq = pending.shift();
  oldServerReq.deliver({ Valid: true });
  const afterMissingDescription = {
    identifierDraft: identifierInput.value,
    descriptionDraft: descriptionInput.value,
    rowIdentifier: auditRow.dataset.identifier,
    rowDescription: auditRow.dataset.description,
    updateHidden: updateBtn.hidden,
    status: statusRegion.textContent
  };
  cancelBtn.fire("click");

  // 10. Save sends staged permissions beside immutable expectedPermissions.
  form.fire("submit");

  process.stdout.write(JSON.stringify({
    rowSizes: rowSizes,
    editMixedValue: editMixedValue,
    renameReqBody: renameReq.body,
    stagedAfterRename: stagedAfterRename,
    renameDescCell: renameDescCell,
    tempEditReqBody: tempEditReq.body,
    reopenedStagedValue: reopenedStagedValue,
    restoreReqBody: restoreReq.body,
    stagedAfterRestore: stagedAfterRestore,
    restoreDescCell: restoreDescCell,
    clearReqBody: clearReq.body,
    auditAfterClear: auditAfterClear,
    statusAfterClear: statusAfterClear,
    addReqBody: addReq.body,
    editNewReqBody: editNewReq.body,
    newRowDescCell: newRowDescCell,
    afterRefusal: afterRefusal,
    afterLateCancel: afterLateCancel,
    afterLateEdit: afterLateEdit,
    afterMissingDescription: afterMissingDescription,
    saved: saves[saves.length - 1]
  }));
});
`

func TestResourcePermissionsJS_CustomAddEditValidateAndSave(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH to run static script tests")

	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	script, err := fs.ReadFile(StaticFS(), "pages/resource-permissions.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "resource-permissions-custom-test.js")
	require.NoError(t, os.WriteFile(program, []byte(resourcePermissionsCustomRun), 0o600))

	payload, err := json.Marshal(map[string]any{
		"utils":  string(utils),
		"script": string(script),
	})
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
	type cellChild struct {
		Tag       string      `json:"tag"`
		ClassName string      `json:"className"`
		Dir       string      `json:"dir"`
		Text      string      `json:"text"`
		Children  []cellChild `json:"children"`
	}
	type descCell struct {
		ClassName string      `json:"className"`
		Children  []cellChild `json:"children"`
	}
	var out struct {
		RowSizes struct {
			Initial          int `json:"initial"`
			One              int `json:"one"`
			Two              int `json:"two"`
			Three            int `json:"three"`
			Four             int `json:"four"`
			FiveCapped       int `json:"fiveCapped"`
			ShrunkToTwo      int `json:"shrunkToTwo"`
			ShrunkToOne      int `json:"shrunkToOne"`
			OnEditFourLines  int `json:"onEditFourLines"`
			AfterUpdateReset int `json:"afterUpdateReset"`
			OnEditOneLine    int `json:"onEditOneLine"`
			AfterCancelReset int `json:"afterCancelReset"`
		} `json:"rowSizes"`
		EditMixedValue      string         `json:"editMixedValue"`
		RenameReqBody       map[string]any `json:"renameReqBody"`
		StagedAfterRename   string         `json:"stagedAfterRename"`
		RenameDescCell      descCell       `json:"renameDescCell"`
		TempEditReqBody     map[string]any `json:"tempEditReqBody"`
		ReopenedStagedValue string         `json:"reopenedStagedValue"`
		RestoreReqBody      map[string]any `json:"restoreReqBody"`
		StagedAfterRestore  string         `json:"stagedAfterRestore"`
		RestoreDescCell     descCell       `json:"restoreDescCell"`
		ClearReqBody        map[string]any `json:"clearReqBody"`
		AuditAfterClear     string         `json:"auditAfterClear"`
		StatusAfterClear    string         `json:"statusAfterClear"`
		AddReqBody          map[string]any `json:"addReqBody"`
		EditNewReqBody      map[string]any `json:"editNewReqBody"`
		NewRowDescCell      descCell       `json:"newRowDescCell"`
		AfterRefusal        struct {
			Draft          string `json:"draft"`
			Rows           int    `json:"rows"`
			RowDescription string `json:"rowDescription"`
			ErrorText      string `json:"errorText"`
			ErrorHidden    bool   `json:"errorHidden"`
			AriaInvalid    string `json:"ariaInvalid"`
			Focused        string `json:"focused"`
			Status         string `json:"status"`
		} `json:"afterRefusal"`
		AfterLateCancel struct {
			RowDescription string `json:"rowDescription"`
			Status         string `json:"status"`
		} `json:"afterLateCancel"`
		AfterLateEdit struct {
			AuditDescription  string `json:"auditDescription"`
			EditingIdentifier string `json:"editingIdentifier"`
			Status            string `json:"status"`
		} `json:"afterLateEdit"`
		AfterMissingDescription struct {
			IdentifierDraft  string `json:"identifierDraft"`
			DescriptionDraft string `json:"descriptionDraft"`
			RowIdentifier    string `json:"rowIdentifier"`
			RowDescription   string `json:"rowDescription"`
			UpdateHidden     bool   `json:"updateHidden"`
			Status           string `json:"status"`
		} `json:"afterMissingDescription"`
		Saved savePayload `json:"saved"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))

	assert.Equal(t, 1, out.RowSizes.Initial)
	assert.Equal(t, 1, out.RowSizes.One)
	assert.Equal(t, 2, out.RowSizes.Two)
	assert.Equal(t, 3, out.RowSizes.Three)
	assert.Equal(t, 4, out.RowSizes.Four)
	assert.Equal(t, 4, out.RowSizes.FiveCapped)
	assert.Equal(t, 2, out.RowSizes.ShrunkToTwo)
	assert.Equal(t, 1, out.RowSizes.ShrunkToOne)
	assert.Equal(t, 4, out.RowSizes.OnEditFourLines)
	assert.Equal(t, 1, out.RowSizes.AfterUpdateReset)
	assert.Equal(t, 1, out.RowSizes.OnEditOneLine)
	assert.Equal(t, 1, out.RowSizes.AfterCancelReset)

	assert.Equal(t, "North\nSouth\nEast\nWest", out.EditMixedValue)
	assert.Equal(t, map[string]any{
		"permissionIdentifier": "view",
		"description":          "North\nSouth\nEast\nWest",
		"originalDescription":  "North\nSouth\r\nEast\rWest",
	}, out.RenameReqBody)
	assert.Equal(t, "North\nSouth\r\nEast\rWest", out.StagedAfterRename)
	assert.NotContains(t, out.RenameDescCell.ClassName, "whitespace-pre-line", "whitespace-pre-line must not sit on the surrounding <td>")
	assertSplitDescCell := func(cell descCell, wantPreview, wantRest, wantDir, wantRecord string) {
		t.Helper()
		require.Len(t, cell.Children, 1)
		box := cell.Children[0]
		assert.Equal(t, "div", box.Tag)
		assert.Equal(t, "row-description", box.ClassName)
		require.Len(t, box.Children, 2)
		assert.Equal(t, "row-description-preview", box.Children[0].ClassName)
		require.Len(t, box.Children[0].Children, 1)
		assert.Equal(t, "bdi", box.Children[0].Children[0].Tag)
		assert.Equal(t, "whitespace-pre-line", box.Children[0].Children[0].ClassName)
		assert.Equal(t, wantDir, box.Children[0].Children[0].Dir)
		assert.Equal(t, wantPreview, box.Children[0].Children[0].Text)
		det := box.Children[1]
		assert.Equal(t, "details", det.Tag)
		assert.Equal(t, "row-description-details", det.ClassName)
		require.Len(t, det.Children, 2)
		sum := det.Children[0]
		assert.Equal(t, "summary", sum.Tag)
		assert.Equal(t, "row-description-summary", sum.ClassName)
		assert.Equal(t, "Show moreShow less "+wantRecord, sum.Text)
		rest := det.Children[1]
		assert.Equal(t, "row-description-rest", rest.ClassName)
		require.Len(t, rest.Children, 1)
		assert.Equal(t, "bdi", rest.Children[0].Tag)
		assert.Equal(t, "whitespace-pre-line", rest.Children[0].ClassName)
		assert.Equal(t, wantDir, rest.Children[0].Dir)
		assert.Equal(t, wantRest, rest.Children[0].Text)
	}
	assertSplitDescCell(out.RenameDescCell, "North\nSouth\nEast", "West", "ltr", "view")

	assert.Equal(t, map[string]any{
		"permissionIdentifier": "view",
		"description":          "  Temporary edit  ",
		"originalDescription":  "North\nSouth\r\nEast\rWest",
	}, out.TempEditReqBody, "Update must send the untrimmed draft and exact page-load original matched by ID even after rename")
	assert.Equal(t, "Temporary edit", out.ReopenedStagedValue, "reopening a renamed row shows its current staged text")
	assert.Equal(t, map[string]any{
		"permissionIdentifier": "view",
		"description":          "North\nSouth\nEast\nWest",
		"originalDescription":  "North\nSouth\r\nEast\rWest",
	}, out.RestoreReqBody)
	assert.Equal(t, "North\nSouth\r\nEast\rWest", out.StagedAfterRestore)
	assertSplitDescCell(out.RestoreDescCell, "North\nSouth\nEast", "West", "ltr", "view")

	assert.Equal(t, map[string]any{
		"permissionIdentifier": "audit",
		"description":          "   ",
		"originalDescription":  "One line",
	}, out.ClearReqBody)
	assert.Empty(t, out.AuditAfterClear)
	assert.Empty(t, out.StatusAfterClear, "an empty returned Description is valid and must not ask to reload")

	assert.Equal(t, map[string]any{
		"permissionIdentifier": "write",
		"description":          "  Line A\nLine B  ",
	}, out.AddReqBody, "Add sends the untrimmed draft and no originalDescription")
	assert.Equal(t, map[string]any{
		"permissionIdentifier": "write",
		"description":          "Line A\nLine C",
	}, out.EditNewReqBody, "editing an unsaved addition sends no originalDescription")
	assert.Equal(t, "cell-wrap", out.NewRowDescCell.ClassName, "newly created description cell keeps cell-wrap alone")
	require.Len(t, out.NewRowDescCell.Children, 1)
	assert.Equal(t, "div", out.NewRowDescCell.Children[0].Tag)
	assert.Equal(t, "row-description", out.NewRowDescCell.Children[0].ClassName)
	assert.Equal(t, []cellChild{{Tag: "bdi", ClassName: "whitespace-pre-line", Dir: "", Text: "Line A\nLine C", Children: []cellChild{}}}, out.NewRowDescCell.Children[0].Children)

	assert.Equal(t, "<b>bad</b>\nsecond", out.AfterRefusal.Draft)
	assert.Equal(t, 2, out.AfterRefusal.Rows)
	assert.Empty(t, out.AfterRefusal.RowDescription)
	assert.Equal(t, "No HTML", out.AfterRefusal.ErrorText)
	assert.False(t, out.AfterRefusal.ErrorHidden)
	assert.Equal(t, "true", out.AfterRefusal.AriaInvalid)
	assert.Equal(t, "permissionDescription", out.AfterRefusal.Focused)
	assert.Empty(t, out.AfterRefusal.Status)

	assert.Empty(t, out.AfterLateCancel.RowDescription)
	assert.Empty(t, out.AfterLateCancel.Status, "a late reply after Cancel must not show the reload notice")

	assert.Empty(t, out.AfterLateEdit.AuditDescription)
	assert.Equal(t, "view", out.AfterLateEdit.EditingIdentifier)
	assert.Empty(t, out.AfterLateEdit.Status, "a late reply after another Edit must not show the reload notice")

	assert.Equal(t, "audit-renamed", out.AfterMissingDescription.IdentifierDraft)
	assert.Equal(t, "Keep my draft", out.AfterMissingDescription.DescriptionDraft)
	assert.Equal(t, "audit", out.AfterMissingDescription.RowIdentifier)
	assert.Empty(t, out.AfterMissingDescription.RowDescription)
	assert.False(t, out.AfterMissingDescription.UpdateHidden)
	assert.Equal(t, "The permission couldn't be checked. Reload the page and try again.", out.AfterMissingDescription.Status)

	assert.Equal(t, []entry{
		{ID: 10, Identifier: "view", Description: "North\nSouth\r\nEast\rWest"},
		{ID: 11, Identifier: "audit", Description: ""},
		{ID: -1, Identifier: "write", Description: "Line A\nLine C"},
	}, out.Saved.Permissions)
	assert.Equal(t, []entry{
		{ID: 10, Identifier: "read", Description: "North\nSouth\r\nEast\rWest"},
		{ID: 11, Identifier: "audit", Description: "One line"},
	}, out.Saved.ExpectedPermissions, "expectedPermissions must stay immutable across renames and edits")
}
