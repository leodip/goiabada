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

const clientGroupsScriptRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const req = JSON.parse(input);

  function camel(name) {
    return name.replace(/-([a-z])/g, function (_, ch) { return ch.toUpperCase(); });
  }
  function make(tag, id) {
    const el = {
      tagName: tag.toUpperCase(),
      id: id || "",
      className: "",
      dir: "",
      hidden: false,
      disabled: false,
      value: "",
      type: "",
      href: "",
      dataset: {},
      attributes: {},
      childNodes: [],
      parent: null,
      listeners: {},
      selectedOptions: [],
      focused: false,
    };
    Object.defineProperty(el, "textContent", {
      get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
      set: function (v) { el.childNodes = []; if (String(v) !== "") { el.childNodes.push({ text: String(v), parent: el }); } }
    });
    Object.defineProperty(el, "children", {
      get: function () { return el.childNodes.filter(function (n) { return n.tagName; }); }
    });
    Object.defineProperty(el, "nextElementSibling", {
      get: function () {
        if (!el.parent) return null;
        const kids = el.parent.children;
        return kids[kids.indexOf(el) + 1] || null;
      }
    });
    Object.defineProperty(el, "previousElementSibling", {
      get: function () {
        if (!el.parent) return null;
        const kids = el.parent.children;
        return kids[kids.indexOf(el) - 1] || null;
      }
    });
    el.appendChild = function (c) {
      if (typeof c === "string") c = { text: c, parent: null };
      c.parent = el;
      el.childNodes.push(c);
      return c;
    };
    el.append = function () { Array.prototype.forEach.call(arguments, el.appendChild); };
    el.replaceChildren = function () { el.childNodes = []; el.append.apply(null, arguments); };
    el.remove = function () {
      if (el.parent) {
        const idx = el.parent.childNodes.indexOf(el);
        if (idx >= 0) el.parent.childNodes.splice(idx, 1);
        el.parent = null;
      }
    };
    el.setAttribute = function (k, v) { el.attributes[k] = String(v); };
    el.removeAttribute = function (k) { delete el.attributes[k]; };
    el.getAttribute = function (k) { return el.attributes[k] || null; };
    el.addEventListener = function (type, fn) { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    el.fire = function (type, ev) {
      (el.listeners[type] || []).forEach(function (fn) {
        fn(Object.assign({ target: el, preventDefault: function () {} }, ev));
      });
    };
    el.focus = function () { el.focused = true; };
    function matches(node, sel) {
      if (!node || !node.tagName) return false;
      const d = /^\[data-([a-z-]+)\]$/.exec(sel);
      if (d) return camel(d[1]) in node.dataset;
      return /^[a-z]+$/.test(sel) && node.tagName === sel.toUpperCase();
    }
    function walk(node, out) {
      node.childNodes.forEach(function (c) {
        if (c.tagName) { out.push(c); walk(c, out); }
      });
    }
    el.querySelectorAll = function (sel) {
      const out = [];
      walk(el, out);
      return out.filter(function (n) { return matches(n, sel); });
    };
    el.querySelector = function (sel) { return el.querySelectorAll(sel)[0] || null; };
    el.closest = function (sel) {
      for (let cur = el; cur && cur.tagName; cur = cur.parent) {
        if (matches(cur, sel)) return cur;
      }
      return null;
    };
    return el;
  }

  const form = make("form", "clientGroupListForm");
  form.dataset = {
    saveUrl: "/admin/clients/7/groups",
    holdingsUrl: "/admin/clients/7/groups/{groupId}/holdings",
    listKey: "groupIds",
    expectedKey: "expectedGroupIds",
    canLinkGroups: "false",
    canLinkRoles: "true",
    unchosen: "Choose a group to add this client to.",
    duplicate: "The client is already in that group.",
    added: "Group added.",
    removed: "Group removed.",
    removeLabel: "Remove",
    noneShort: "None",
    colPermissions: "Permissions",
    colRoles: "Roles",
  };
  const select = make("select", "groupsSelect"); select.dataset.groupSelect = "";
  let selectValue = "";
  Object.defineProperty(select, "value", {
    get: function () { return selectValue; },
    set: function (v) {
      selectValue = String(v);
      if (selectValue === "") {
        select.selectedOptions = [{ value: "", dataset: {} }];
      }
    },
  });
  const addBtn = make("button", "addGroupBtn"); addBtn.dataset.groupAdd = "";
  const errEl = make("p", "groupsSelect-error"); errEl.dataset.groupError = ""; errEl.hidden = true;
  const hintEl = make("p", "groupsSelect-description"); hintEl.dataset.groupDescription = "";
  const previewBox = make("div", "groupPreview"); previewBox.dataset.groupPreview = ""; previewBox.hidden = true;
  const previewLoading = make("p", ""); previewLoading.dataset.previewLoading = ""; previewLoading.hidden = true;
  const previewContent = make("div", ""); previewContent.dataset.previewContent = ""; previewContent.hidden = true;
  const previewPerms = make("dd", ""); previewPerms.dataset.previewPermissions = "";
  const previewRoles = make("dd", ""); previewRoles.dataset.previewRoles = "";
  const previewBlocked = make("div", "groupPreviewBlockedNotice"); previewBlocked.dataset.previewBlocked = ""; previewBlocked.hidden = true;
  previewContent.append(previewPerms, previewRoles, previewBlocked);
  previewBox.append(previewLoading, previewContent);

  const listRegion = make("div", ""); listRegion.dataset.listRegion = "";
  const listRows = make("tbody", ""); listRows.dataset.listRows = "";
  // Seed one protected existing row (id=2, no remove button) and one removable row (id=5).
  const row2 = make("tr", ""); row2.dataset.id = "2";
  const row5 = make("tr", ""); row5.dataset.id = "5";
  const rm5 = make("button", ""); rm5.dataset.listRemove = "";
  row5.appendChild(rm5);
  listRows.append(row2, row5);
  listRegion.appendChild(listRows);
  const listEmpty = make("p", ""); listEmpty.dataset.listEmpty = ""; listEmpty.hidden = true;
  const listAnnounce = make("p", ""); listAnnounce.dataset.listAnnounce = "";
  const statusEl = make("div", "clientGroupListStatus");
  const i18nEl = make("script", "js-i18n");
  i18nEl.textContent = JSON.stringify({
    "js.row_description.show_more": "Show more",
    "js.row_description.show_less": "Show less",
  });

  form.append(select, addBtn, errEl, hintEl, previewBox, listRegion, listEmpty, listAnnounce);

  const ajaxQueue = [];
  let savedPayloads = [];
  const context = {
    Number, String, Array, Object, Boolean, JSON, encodeURIComponent,
    window: { addEventListener: function () {}, location: { href: "" } },
    document: {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      getElementById: function (id) {
        if (id === "clientGroupListForm") return form;
        if (id === "clientGroupListStatus") return statusEl;
        if (id === "js-i18n") return i18nEl;
        return null;
      },
      createElement: function (tag) { return make(tag, ""); },
      createElementNS: function (_ns, tag) { return make(tag, ""); },
    },
  };
  vm.createContext(context);
  vm.runInContext(req.utils, context, { filename: "utils.js" });
  context.confirmChanges = function (f, fn) { fn(); };
  context.sendAjaxRequest = function (props) {
    if (props.method === "POST") {
      savedPayloads.push(JSON.parse(props.bodyData));
      props.callback({ Success: true });
      return;
    }
    ajaxQueue.push(props);
  };
  vm.runInContext(req.script, context, { filename: "client-groups.js" });

  // 1. Clicking Add with nothing chosen shows field error and leaves rows untouched.
  addBtn.fire("click");
  const unchosenError = errEl.textContent;
  const unchosenInvalid = select.getAttribute("aria-invalid");

  // 2. Selecting group 10 (protected) disables Add while loading, then keeps Add disabled after preview arrives.
  select.value = "10";
  select.selectedOptions = [{ value: "10", dataset: { groupIdentifier: "sec-admins", description: "Security" } }];
  select.fire("change");
  const disabledWhileLoading = addBtn.disabled;
  const busyWhileLoading = previewBox.getAttribute("aria-busy");
  const req10 = ajaxQueue.shift();

  // Rapidly switch to group 11 before req10 finishes; then settle req10 late (must be ignored!).
  select.value = "11";
  select.selectedOptions = [{ value: "11", dataset: { groupIdentifier: "billing", description: "Billing" } }];
  select.fire("change");
  const req11 = ajaxQueue.shift();
  const staleCurrent = req10.current();
  req10.callback({ id: 10, groupIdentifier: "sec-admins", description: "Security", permissions: ["authserver:manage"], roles: [], canChangeMembership: false });
  req10.finished();
  const ignoredStale = previewContent.hidden; // still waiting for req11

  // Settle req11 as blocked (canChangeMembership=false), matching utils.js's sendAjaxRequest order
  // where finished() runs before callback().
  req11.finished();
  req11.callback({ id: 11, groupIdentifier: "billing", description: "Billing", permissions: ["authserver:manage-users"], roles: [], canChangeMembership: false });
  const blockedPreviewHidden = previewBox.hidden;
  const blockedAddDisabled = addBtn.disabled;
  const blockedNoticeHidden = previewBlocked.hidden;
  const blockedDescribedBy = addBtn.getAttribute("aria-describedby");
  // Even a programmatic click must not add a blocked group.
  addBtn.fire("click");
  const countAfterBlockedClick = listRows.querySelectorAll("tr").length;

  // 3. Selecting group 12 (eligible, 4-line mixed endings) shows full multiline hint from option data,
  // refreshes it from the holdings preview without disclosure (even when updated or cleared remotely),
  // adds a bounded staged row with disclosure naming the group, and clears hint + preview on Add.
  const optionDesc = "Stale 1\r\nStale 2\rStale 3\nStale 4";
  const longDesc = "Line 1\r\nLine 2\rLine 3\nLine 4 <ops>";
  select.value = "12";
  select.selectedOptions = [{ value: "12", dataset: { groupIdentifier: "warehouse", description: optionDesc } }];
  select.fire("change");
  const initialHintTag = hintEl.children[0] ? hintEl.children[0].tagName : "";
  const initialHintClass = hintEl.children[0] ? hintEl.children[0].className : "";
  const initialHintText = hintEl.textContent;
  const req12 = ajaxQueue.shift();
  req12.finished();
  req12.callback({
    id: 12,
    groupIdentifier: "warehouse",
    description: longDesc,
    permissions: ["orders:read"],
    roles: [{ id: 9, roleIdentifier: "packer" }],
    canChangeMembership: true,
  });
  const eligiblePreviewHidden = previewBox.hidden;
  const eligibleAddDisabled = addBtn.disabled;
  const eligiblePreviewText = previewPerms.textContent + "|" + previewRoles.textContent;
  const hintHasDetails = hintEl.querySelectorAll("details").length > 0;
  const refreshedHintTag = hintEl.children[0] ? hintEl.children[0].tagName : "";
  const refreshedHintClass = hintEl.children[0] ? hintEl.children[0].className : "";
  const refreshedHintDir = hintEl.children[0] ? hintEl.children[0].dir : "";
  const refreshedHintText = hintEl.textContent;
  const optionRawDataset = select.selectedOptions[0].dataset.description;
  addBtn.fire("click");
  const hintAfterAddText = hintEl.textContent;

  // 3b. A refreshed preview whose description was cleared remotely clears the stale option hint.
  select.value = "13";
  select.selectedOptions = [{ value: "13", dataset: { groupIdentifier: "temp", description: "Old\nDescription" } }];
  select.fire("change");
  const req13 = ajaxQueue.shift();
  req13.finished();
  req13.callback({
    id: 13,
    groupIdentifier: "temp",
    description: "",
    permissions: [],
    roles: [],
    canChangeMembership: true,
  });
  const clearedRemoteHintText = hintEl.textContent;
  const clearedRemoteHintChildren = hintEl.children.length;
  select.value = "";
  select.selectedOptions = [{ value: "", dataset: {} }];
  select.fire("change");
  const addedRow = listRows.querySelectorAll("tr")[2];
  const addedNameCell = addedRow.children[0];
  const addedRowDesc = addedNameCell.children.find(function (c) { return c.className.indexOf("row-description") >= 0; });
  const addedHasCellSecondary = addedNameCell.children.some(function (c) { return c.className.indexOf("cell-secondary") >= 0; });
  const addedDetails = addedRowDesc ? addedRowDesc.querySelectorAll("details")[0] : null;
  const addedSummary = addedDetails ? addedDetails.querySelectorAll("summary")[0] : null;
  const addedPreviewBdi = addedRowDesc ? addedRowDesc.children[0].querySelectorAll("bdi")[0] : null;
  const addedRestBdi = addedDetails ? addedDetails.children[1].querySelectorAll("bdi")[0] : null;
  const idsAfterAdd = listRows.querySelectorAll("tr").map(function (r) { return Number(r.dataset.id); });
  const previewHiddenAfterAdd = previewBox.hidden;

  // 4. Removing row 5 keeps protected row 2 and added row 12; Save sends expectedGroupIds=[2,5] and groupIds=[2,12].
  listRows.fire("click", { target: rm5 });
  form.fire("submit");

  process.stdout.write(JSON.stringify({
    unchosenError,
    unchosenInvalid,
    disabledWhileLoading,
    busyWhileLoading,
    req10Url: req10.url,
    staleCurrent,
    ignoredStale,
    blockedPreviewHidden,
    blockedAddDisabled,
    blockedNoticeHidden,
    blockedDescribedBy,
    countAfterBlockedClick,
    eligiblePreviewHidden,
    eligibleAddDisabled,
    eligiblePreviewText,
    hintHasDetails,
    initialHintTag,
    initialHintClass,
    initialHintText,
    refreshedHintTag,
    refreshedHintClass,
    refreshedHintDir,
    refreshedHintText,
    optionRawDataset,
    hintAfterAddText,
    clearedRemoteHintText,
    clearedRemoteHintChildren,
    addedRowDescClass: addedRowDesc ? addedRowDesc.className : "",
    addedHasCellSecondary,
    addedPreviewText: addedPreviewBdi ? addedPreviewBdi.textContent : "",
    addedRestText: addedRestBdi ? addedRestBdi.textContent : "",
    addedSummaryText: addedSummary ? addedSummary.textContent : "",
    idsAfterAdd,
    previewHiddenAfterAdd,
    savedPayload: savedPayloads[0],
  }));
});
`

func TestClientGroupsJS_PreviewBeforeAddGuardsBlockedGroupsAndSendsExpectedSet(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err)
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	script, err := fs.ReadFile(StaticFS(), "pages/client-groups.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "client-groups-test.js")
	require.NoError(t, os.WriteFile(program, []byte(clientGroupsScriptRun), 0o600))
	payload, err := json.Marshal(map[string]string{"utils": string(utils), "script": string(script)})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running client-groups.js under Node: %s", strings.TrimSpace(stderr.String()))

	var got struct {
		UnchosenError             string `json:"unchosenError"`
		UnchosenInvalid           string `json:"unchosenInvalid"`
		DisabledWhileLoading      bool   `json:"disabledWhileLoading"`
		BusyWhileLoading          string `json:"busyWhileLoading"`
		Req10Url                  string `json:"req10Url"`
		StaleCurrent              bool   `json:"staleCurrent"`
		IgnoredStale              bool   `json:"ignoredStale"`
		BlockedPreviewHidden      bool   `json:"blockedPreviewHidden"`
		BlockedAddDisabled        bool   `json:"blockedAddDisabled"`
		BlockedNoticeHidden       bool   `json:"blockedNoticeHidden"`
		BlockedDescribedBy        string `json:"blockedDescribedBy"`
		CountAfterBlockedClick    int    `json:"countAfterBlockedClick"`
		EligiblePreviewHidden     bool   `json:"eligiblePreviewHidden"`
		EligibleAddDisabled       bool   `json:"eligibleAddDisabled"`
		EligiblePreviewText       string `json:"eligiblePreviewText"`
		HintHasDetails            bool   `json:"hintHasDetails"`
		InitialHintTag            string `json:"initialHintTag"`
		InitialHintClass          string `json:"initialHintClass"`
		InitialHintText           string `json:"initialHintText"`
		RefreshedHintTag          string `json:"refreshedHintTag"`
		RefreshedHintClass        string `json:"refreshedHintClass"`
		RefreshedHintDir          string `json:"refreshedHintDir"`
		RefreshedHintText         string `json:"refreshedHintText"`
		OptionRawDataset          string `json:"optionRawDataset"`
		HintAfterAddText          string `json:"hintAfterAddText"`
		ClearedRemoteHintText     string `json:"clearedRemoteHintText"`
		ClearedRemoteHintChildren int    `json:"clearedRemoteHintChildren"`
		AddedRowDescClass         string `json:"addedRowDescClass"`
		AddedHasCellSecondary     bool   `json:"addedHasCellSecondary"`
		AddedPreviewText          string `json:"addedPreviewText"`
		AddedRestText             string `json:"addedRestText"`
		AddedSummaryText          string `json:"addedSummaryText"`
		IdsAfterAdd               []int  `json:"idsAfterAdd"`
		PreviewHiddenAfterAdd     bool   `json:"previewHiddenAfterAdd"`
		SavedPayload              struct {
			GroupIDs         []int `json:"groupIds"`
			ExpectedGroupIDs []int `json:"expectedGroupIds"`
		} `json:"savedPayload"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), stdout.String())

	assert.Equal(t, "Choose a group to add this client to.", got.UnchosenError)
	assert.Equal(t, "true", got.UnchosenInvalid)
	assert.True(t, got.DisabledWhileLoading, "Add must stay disabled while holdings preview is loading")
	assert.Equal(t, "true", got.BusyWhileLoading)
	assert.Equal(t, "/admin/clients/7/groups/10/holdings", got.Req10Url)
	assert.False(t, got.StaleCurrent, "superseded preview request must report current()=false")
	assert.True(t, got.IgnoredStale, "stale preview response must not reveal stale content")
	assert.False(t, got.BlockedPreviewHidden, "preview box must remain visible after finished() + callback() on a blocked group")
	assert.True(t, got.BlockedAddDisabled, "group with canChangeMembership=false must keep Add disabled")
	assert.False(t, got.BlockedNoticeHidden, "blocked group must show the manage-only notice")
	assert.Equal(t, "groupPreviewBlockedNotice", got.BlockedDescribedBy)
	assert.Equal(t, 2, got.CountAfterBlockedClick, "clicking Add on a blocked group must not add it")
	assert.False(t, got.EligiblePreviewHidden, "preview box must remain visible after finished() + callback() on an eligible group")
	assert.False(t, got.EligibleAddDisabled, "eligible group must enable Add after preview loads")
	assert.Equal(t, "orders:read|packer", got.EligiblePreviewText)
	assert.False(t, got.HintHasDetails, "live group hint must stay full without bounded row disclosure")
	assert.Equal(t, "BDI", got.InitialHintTag)
	assert.Equal(t, "whitespace-pre-line", got.InitialHintClass)
	assert.Equal(t, "Stale 1\nStale 2\nStale 3\nStale 4", got.InitialHintText)
	assert.Equal(t, "BDI", got.RefreshedHintTag)
	assert.Equal(t, "whitespace-pre-line", got.RefreshedHintClass)
	assert.Empty(t, got.RefreshedHintDir)
	assert.Equal(t, "Line 1\nLine 2\nLine 3\nLine 4 <ops>", got.RefreshedHintText)
	assert.Equal(t, "Stale 1\r\nStale 2\rStale 3\nStale 4", got.OptionRawDataset, "display conversion must leave option dataset untouched")
	assert.Empty(t, got.HintAfterAddText)
	assert.Empty(t, got.ClearedRemoteHintText, "refreshed empty description must clear stale option hint")
	assert.Zero(t, got.ClearedRemoteHintChildren)
	assert.Equal(t, "row-description row-description-secondary", got.AddedRowDescClass)
	assert.False(t, got.AddedHasCellSecondary, "staged group row must not wrap description in .cell-secondary")
	assert.Equal(t, "Line 1\nLine 2\nLine 3", got.AddedPreviewText)
	assert.Equal(t, "Line 4 <ops>", got.AddedRestText)
	assert.Equal(t, "Show moreShow less warehouse", got.AddedSummaryText)
	assert.Equal(t, []int{2, 5, 12}, got.IdsAfterAdd)
	assert.True(t, got.PreviewHiddenAfterAdd)
	assert.Equal(t, []int{2, 12}, got.SavedPayload.GroupIDs, "save keeps protected row 2 and added row 12 after removing row 5")
	assert.Equal(t, []int{2, 5}, got.SavedPayload.ExpectedGroupIDs, "save sends the exact loaded set in expectedGroupIds")
}
