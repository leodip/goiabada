package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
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

const permissionListHelpRun = `"use strict";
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
      tagName: tag.toUpperCase(), id: "", className: "", dir: "", hidden: false, disabled: false,
      type: "", dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {},
      root: root, _value: ""
    };
    Object.defineProperty(el, "value", {
      get: function () { return el._value; },
      set: function (v) {
        el._value = String(v);
        if (el.tagName === "SELECT") {
          const opts = el.childNodes.filter(function (n) { return n.tagName === "OPTION"; });
          const match = opts.find(function (o) { return o.value === el._value; });
          el._selectedOption = match || opts[0] || null;
        }
      }
    });
    Object.defineProperty(el, "selectedOptions", {
      get: function () {
        if (el.tagName === "SELECT") {
          if (el._selectedOption) { return [el._selectedOption]; }
          const first = el.childNodes.find(function (n) { return n.tagName === "OPTION"; });
          return first ? [first] : [];
        }
        return [];
      }
    });
    Object.defineProperty(el, "options", {
      get: function () { return el.childNodes.filter(function (n) { return n.tagName === "OPTION"; }); }
    });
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
    el.replaceChildren = function () {
      el.childNodes = [];
      el.append.apply(null, arguments);
      if (el.tagName === "SELECT") {
        const first = el.childNodes.find(function (n) { return n.tagName === "OPTION"; }) || null;
        el._selectedOption = first;
        el._value = first ? first.value : "";
      }
    };
    el.remove = function () { if (el.parent) { el.parent.childNodes.splice(el.parent.childNodes.indexOf(el), 1); el.parent = null; } };
    el.setAttribute = function (k, v) { el.attributes[k] = String(v); };
    el.getAttribute = function (k) { return Object.prototype.hasOwnProperty.call(el.attributes, k) ? el.attributes[k] : null; };
    el.removeAttribute = function (k) { delete el.attributes[k]; };
    el.addEventListener = function (type, fn) { (el.listeners[type] = el.listeners[type] || []).push(fn); };
    el.fire = function (type, ev) {
      (el.listeners[type] || []).forEach(function (fn) { fn(Object.assign({ target: el, preventDefault: function () {} }, ev)); });
    };
    el.focus = function () {};
    el.closest = function (sel) { for (let e = el; e && e.tagName; e = e.parent) { if (matches(e, sel)) return e; } return null; };
    el.querySelectorAll = function (sel) { return descendants(el).filter(function (e) { return matches(e, sel); }); };
    el.querySelector = function (sel) { return el.querySelectorAll(sel)[0] || null; };
    return el;
  }
  function makeOption(text, value, dataset) {
    const o = make("option", false);
    o.text = String(text);
    o.textContent = String(text);
    o._value = String(value);
    if (dataset) { Object.assign(o.dataset, dataset); }
    return o;
  }
  function snapTree(el) {
    function node(n) {
      if (!n.tagName) { return { text: n.text }; }
      return {
        tag: n.tagName.toLowerCase(),
        className: n.className,
        dir: n.dir,
        attributes: Object.assign({}, n.attributes),
        dataset: Object.assign({}, n.dataset),
        text: n.textContent,
        children: n.childNodes.map(node)
      };
    }
    return {
      text: el.textContent,
      children: el.childNodes.map(node),
      descriptions: el.querySelectorAll("[data-choice-description]").map(function (e) { return e.textContent; }),
      helpBlocks: el.querySelectorAll("[data-builtin-permission-help]").length,
      helpLabels: el.querySelectorAll("[data-builtin-permission-help-label]").map(function (e) { return e.textContent; }),
      helpTexts: el.querySelectorAll("[data-builtin-permission-help-text]").map(function (e) { return e.textContent; }),
      hasAnyLangAttr: descendants(el).some(function (e) { return "lang" in e.attributes; })
    };
  }

  function runScenario(dir) {
    const form = make("form", true);
    form.id = "permissionListForm";
    Object.assign(form.dataset, {
      saveUrl: "/admin/roles/7/permissions",
      listKey: "permissionIds",
      expectedKey: "expectedPermissionIds",
      scopesKey: "permissionScopes",
      choosePermission: "Escolher uma permissão",
      unchosen: "Escolha uma permissão.",
      duplicate: "Já está na lista.",
      added: "Adicionada.",
      removed: "Removida.",
      removeLabel: "Remover"
    });

    const resourceSelect = make("select", false);
    resourceSelect.id = "resourcesSelect";
    resourceSelect.dataset.resourceSelect = "";
    resourceSelect.replaceChildren(
      makeOption("Escolher um recurso", ""),
      makeOption("authserver – Servidor de autenticação", "1", { resourceIdentifier: "authserver", description: "Authorization server (system-level)" }),
      makeOption("orders-api – Orders API", "2", { resourceIdentifier: "orders-api", description: "Orders API" }),
      makeOption("AuthServer – Wrong case", "3", { resourceIdentifier: "AuthServer", description: "Wrong case resource" })
    );
    const resourceHint = make("p", false);
    resourceHint.id = "resourcesSelect-description";
    resourceHint.dataset.choiceDescriptionFor = "resourcesSelect";

    const permSelect = make("select", false);
    permSelect.id = "permissionsSelect";
    permSelect.dataset.permissionSelect = "";
    permSelect.disabled = true;
    permSelect.replaceChildren(makeOption("Escolher uma permissão", ""));

    const permError = make("p", false);
    permError.id = "permissionsSelect-error";
    permError.dataset.permissionError = "";
    permError.hidden = true;

    const permHint = make("p", false);
    permHint.id = "permissionsSelect-description";
    permHint.dataset.choiceDescriptionFor = "permissionsSelect";

    const grantBtn = make("button", false);
    grantBtn.id = "grantPermissionBtn";
    grantBtn.dataset.permissionGrant = "";

    const rows = make("tbody", false);
    rows.dataset.listRows = "";
    const region = make("div", false);
    region.dataset.listRegion = "";
    const empty = make("p", false);
    empty.dataset.listEmpty = "";
    const announce = make("p", false);
    announce.dataset.listAnnounce = "";
    const status = make("div", false);
    status.id = "permissionListStatus";

    const helpBlock = make("script", false);
    helpBlock.id = "builtInPermissionHelp";
    helpBlock.textContent = JSON.stringify(request.helpData);

    form.append(resourceSelect, resourceHint, permSelect, permError, permHint, grantBtn, region, rows, empty, announce);

    const byId = {
      permissionListForm: form,
      permissionListStatus: status,
      resourcesSelect: resourceSelect,
      "resourcesSelect-description": resourceHint,
      permissionsSelect: permSelect,
      "permissionsSelect-error": permError,
      "permissionsSelect-description": permHint,
      builtInPermissionHelp: helpBlock
    };

    const windowListeners = {};
    const win = {
      addEventListener: function (type, fn) { (windowListeners[type] = windowListeners[type] || []).push(fn); },
      fire: function (type) { (windowListeners[type] || []).forEach(function (fn) { fn(); }); },
      location: { href: "/admin/roles/7/permissions" }
    };
    const pendingGets = [];
    const postRequests = [];

    const ctx = {
      Object: Object, Array: Array, String: String, Number: Number, Boolean: Boolean, JSON: JSON,
      URLSearchParams: URLSearchParams, WeakMap: WeakMap, WeakSet: WeakSet, Intl: Intl,
      Option: function (text, value) { return makeOption(text, value); },
      document: {
        documentElement: { dir: dir, dataset: { catalogLang: "pt-BR" } },
        createElement: function (tag) { return make(tag, false); },
        getElementById: function (id) { return byId[id] || null; },
        querySelector: function () { return null; },
        querySelectorAll: function () { return []; }
      },
      window: win,
      confirmChanges: function (_f, fn) { fn(); },
      sendAjaxRequest: function (opts) {
        if (opts.method === "GET") {
          pendingGets.push(opts);
        } else {
          postRequests.push({ url: opts.url, method: opts.method, rawBody: opts.bodyData, body: JSON.parse(opts.bodyData) });
          opts.callback({ Success: true, redirectUrl: "/admin/roles/7/permissions/confirm?draft=draft-1" });
        }
      }
    };
    vm.createContext(ctx);
    vm.runInContext(request.utils, ctx, { filename: "utils.js" });
    // Restore our sendAjaxRequest stub after utils.js defines its own.
    ctx.sendAjaxRequest = function (opts) {
      if (opts.method === "GET") {
        pendingGets.push(opts);
      } else {
        postRequests.push({ url: opts.url, method: opts.method, rawBody: opts.bodyData, body: JSON.parse(opts.bodyData) });
        opts.callback({ Success: true, redirectUrl: "/admin/roles/7/permissions/confirm?draft=draft-1" });
      }
    };
    ctx.confirmChanges = function (_f, fn) { fn(); };
    vm.runInContext(request.script, ctx, { filename: "permission-list.js" });

    function deliverGet(req, permissions) {
      if (!req.current || req.current()) {
        req.callback({ Permissions: permissions });
      }
    }

    const authserverPerms = [
      { id: 101, permissionIdentifier: "admin-read", description: "Read-only access to all admin API endpoints" },
      { id: 102, permissionIdentifier: "browser-sessions", description: "" },
      { id: 103, permissionIdentifier: "manage-users", description: "Custom admin note" },
      { id: 104, permissionIdentifier: "manage-account", description: "View and update user account data for the current user" },
      { id: 105, permissionIdentifier: "read-audit-log", description: "  " + request.helpData.permissions["read-audit-log"] + "  " },
      { id: 106, permissionIdentifier: "Admin-Read", description: "Wrong permission case" },
      { id: 107, permissionIdentifier: "custom-report", description: "Custom report on authserver" }
    ];
    const ordersPerms = [
      { id: 201, permissionIdentifier: "admin-read", description: "Read orders as admin" },
      { id: 202, permissionIdentifier: "read", description: "Read orders" }
    ];
    const wrongCaseResourcePerms = [
      { id: 301, permissionIdentifier: "admin-read", description: "Read wrong-case resource" }
    ];

    const out = {};

    // 1. Load authserver and inspect option labels (no help in options; long description shortened).
    resourceSelect.value = "1";
    resourceSelect.fire("change");
    deliverGet(pendingGets.shift(), authserverPerms);
    out.resourceHintAfterAuthserver = snapTree(resourceHint);
    out.authserverOptions = permSelect.options.map(function (o) { return { value: o.value, text: o.textContent }; });

    // 2. Select authserver:admin-read (English stored description + Portuguese help with both limits).
    permSelect.value = "101";
    permSelect.fire("change");
    out.adminRead = snapTree(permHint);

    // 3. Re-fire change on same built-in permission: must not duplicate label.
    permSelect.fire("change");
    out.adminReadSecondChange = snapTree(permHint);

    // 4. Select authserver:browser-sessions (empty stored description -> help still shown).
    permSelect.value = "102";
    permSelect.fire("change");
    out.emptyDescription = snapTree(permHint);

    // 5. Select authserver:manage-users (edited/customized description -> both shown).
    permSelect.value = "103";
    permSelect.fire("change");
    out.editedDescription = snapTree(permHint);

    // 6. Select authserver:manage-account (long description whose shortened label differs).
    permSelect.value = "104";
    permSelect.fire("change");
    out.longDescription = snapTree(permHint);

    // 7. Select authserver:read-audit-log (trimmed-equal to explanation -> omit help and label, retain description).
    permSelect.value = "105";
    permSelect.fire("change");
    out.trimmedEqual = snapTree(permHint);

    // 8. Select authserver:Admin-Read (exact-case mismatch on permission -> no help).
    permSelect.value = "106";
    permSelect.fire("change");
    out.wrongPermCase = snapTree(permHint);

    // 9. Select authserver:admin-read then switch to custom permission on authserver -> clears stale help and label.
    permSelect.value = "101";
    permSelect.fire("change");
    permSelect.value = "107";
    permSelect.fire("change");
    out.customOnAuthserver = snapTree(permHint);

    // 10. Select authserver:admin-read then clear permission choice -> clears everything.
    permSelect.value = "101";
    permSelect.fire("change");
    permSelect.value = "";
    permSelect.fire("change");
    out.afterClearPermission = snapTree(permHint);

    // 11. Select authserver:admin-read, then change resource to AuthServer (wrong resource case).
    permSelect.value = "101";
    permSelect.fire("change");
    resourceSelect.value = "3";
    resourceSelect.fire("change");
    out.duringResourceChange = snapTree(permHint);
    deliverGet(pendingGets.shift(), wrongCaseResourcePerms);
    permSelect.value = "301";
    permSelect.fire("change");
    out.wrongResourceCase = snapTree(permHint);

    // 12. Switch to authserver, then before its lookup returns switch to orders-api; resolve orders-api first, then late authserver result.
    resourceSelect.value = "1";
    resourceSelect.fire("change");
    const lateAuthserverReq = pendingGets.shift();
    resourceSelect.value = "2";
    resourceSelect.fire("change");
    const ordersReq = pendingGets.shift();
    deliverGet(ordersReq, ordersPerms);
    permSelect.value = "201";
    permSelect.fire("change");
    out.ordersAdminRead = snapTree(permHint);
    // Now deliver late authserver result: must be ignored.
    deliverGet(lateAuthserverReq, authserverPerms);
    out.afterLateResultOptions = permSelect.options.map(function (o) { return o.value; });
    out.afterLateResultHint = snapTree(permHint);

    // 13. Select authserver:admin-read, clear DOM hint manually to simulate restored page, fire pageshow -> restores help.
    resourceSelect.value = "1";
    resourceSelect.fire("change");
    deliverGet(pendingGets.shift(), authserverPerms);
    permSelect.value = "101";
    permHint.replaceChildren();
    win.fire("pageshow");
    out.afterPageshowSameResource = snapTree(permHint);

    // 14. Simulate browser restoring a different resource on pageshow -> clears stale help and reloads.
    resourceSelect.value = "2";
    win.fire("pageshow");
    out.afterPageshowNewResource = snapTree(permHint);
    deliverGet(pendingGets.shift(), ordersPerms);

    // 15. Grant authserver:admin-read -> resets select, clears help, preserves LTR scope in row, and submits no help.
    resourceSelect.value = "1";
    resourceSelect.fire("change");
    deliverGet(pendingGets.shift(), authserverPerms);
    permSelect.value = "101";
    permSelect.fire("change");
    grantBtn.fire("click");
    out.afterGrantValue = permSelect.value;
    out.afterGrantHint = snapTree(permHint);
    out.grantedRow = snapTree(rows);
    form.fire("submit");
    out.postRequests = postRequests;

    return out;
  }

  process.stdout.write(JSON.stringify({ ltr: runScenario("ltr"), rtl: runScenario("rtl") }));
});
`

func TestPermissionListJS_ShowsLocalizedBuiltInPermissionHelp(t *testing.T) {
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	utilsSrc, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	scriptSrc, err := fs.ReadFile(StaticFS(), "pages/permission-list.js")
	require.NoError(t, err)

	ptCtx := i18n.WithPageLanguage(context.Background(), "pt-BR")
	const ptLabel = "O que esta permissão permite"
	require.Equal(t, ptLabel, i18n.T(ptCtx, "adminconsole.admin_common.builtin_permission_help.label"))

	permsMap := make(map[string]string, len(builtin.AuthServerPermissionIdentifiers()))
	for _, id := range builtin.AuthServerPermissionIdentifiers() {
		key := "adminconsole.admin_common.builtin_permission_help." + strings.ReplaceAll(id, "-", "_")
		text := i18n.T(ptCtx, key)
		require.NotEmpty(t, text)
		require.NotEqual(t, key, text)
		permsMap[id] = text
	}
	ptAdminReadHelp := permsMap[builtin.AdminReadPermissionIdentifier]
	ptBrowserSessionsHelp := permsMap[builtin.BrowserSessionsPermissionIdentifier]
	ptManageUsersHelp := permsMap[builtin.ManageUsersPermissionIdentifier]
	ptManageAccountHelp := permsMap[builtin.ManageAccountPermissionIdentifier]
	ptReadAuditLogHelp := permsMap[builtin.ReadAuditLogPermissionIdentifier]

	program := filepath.Join(t.TempDir(), "permission-list-help.js")
	require.NoError(t, os.WriteFile(program, []byte(permissionListHelpRun), 0o600))
	payload, err := json.Marshal(map[string]any{
		"utils":  string(utilsSrc),
		"script": string(scriptSrc),
		"helpData": map[string]any{
			"resource":    builtin.AuthServerResourceIdentifier,
			"label":       ptLabel,
			"permissions": permsMap,
		},
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running permission-list.js help suite under Node: %s", strings.TrimSpace(stderr.String()))

	type domNode struct {
		Tag        string            `json:"tag"`
		ClassName  string            `json:"className"`
		Dir        string            `json:"dir"`
		Attributes map[string]string `json:"attributes"`
		Dataset    map[string]string `json:"dataset"`
		Text       string            `json:"text"`
		Children   []domNode         `json:"children"`
	}
	type hintSnap struct {
		Text           string    `json:"text"`
		Children       []domNode `json:"children"`
		Descriptions   []string  `json:"descriptions"`
		HelpBlocks     int       `json:"helpBlocks"`
		HelpLabels     []string  `json:"helpLabels"`
		HelpTexts      []string  `json:"helpTexts"`
		HasAnyLangAttr bool      `json:"hasAnyLangAttr"`
	}
	type scenarioOut struct {
		ResourceHintAfterAuthserver hintSnap `json:"resourceHintAfterAuthserver"`
		AuthserverOptions           []struct {
			Value string `json:"value"`
			Text  string `json:"text"`
		} `json:"authserverOptions"`
		AdminRead                 hintSnap `json:"adminRead"`
		AdminReadSecondChange     hintSnap `json:"adminReadSecondChange"`
		EmptyDescription          hintSnap `json:"emptyDescription"`
		EditedDescription         hintSnap `json:"editedDescription"`
		LongDescription           hintSnap `json:"longDescription"`
		TrimmedEqual              hintSnap `json:"trimmedEqual"`
		WrongPermCase             hintSnap `json:"wrongPermCase"`
		CustomOnAuthserver        hintSnap `json:"customOnAuthserver"`
		AfterClearPermission      hintSnap `json:"afterClearPermission"`
		DuringResourceChange      hintSnap `json:"duringResourceChange"`
		WrongResourceCase         hintSnap `json:"wrongResourceCase"`
		OrdersAdminRead           hintSnap `json:"ordersAdminRead"`
		AfterLateResultOptions    []string `json:"afterLateResultOptions"`
		AfterLateResultHint       hintSnap `json:"afterLateResultHint"`
		AfterPageshowSameResource hintSnap `json:"afterPageshowSameResource"`
		AfterPageshowNewResource  hintSnap `json:"afterPageshowNewResource"`
		AfterGrantValue           string   `json:"afterGrantValue"`
		AfterGrantHint            hintSnap `json:"afterGrantHint"`
		GrantedRow                hintSnap `json:"grantedRow"`
		PostRequests              []struct {
			URL     string         `json:"url"`
			Method  string         `json:"method"`
			RawBody string         `json:"rawBody"`
			Body    map[string]any `json:"body"`
		} `json:"postRequests"`
	}
	var got struct {
		LTR scenarioOut `json:"ltr"`
		RTL scenarioOut `json:"rtl"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))

	for name, sc := range map[string]scenarioOut{"ltr": got.LTR, "rtl": got.RTL} {
		t.Run(name, func(t *testing.T) {
			// Resource hint keeps stored description and never shows permission help.
			assert.Equal(t, "Authorization server (system-level)", sc.ResourceHintAfterAuthserver.Text)
			assert.Zero(t, sc.ResourceHintAfterAuthserver.HelpBlocks)
			assert.False(t, sc.ResourceHintAfterAuthserver.HasAnyLangAttr)

			// Option labels contain no help text, and long manage-account description is shortened with ellipsis.
			var manageAccountOption string
			for _, opt := range sc.AuthserverOptions {
				assert.NotContains(t, opt.Text, ptLabel, "option label must never include help label")
				assert.NotContains(t, opt.Text, ptAdminReadHelp, "option label must never include help text")
				if opt.Value == "104" {
					manageAccountOption = opt.Text
				}
			}
			assert.Contains(t, manageAccountOption, "manage-account – View and update user account data")
			assert.Contains(t, manageAccountOption, "…")

			// authserver:admin-read shows stored English description unchanged in <bdi> and separate Portuguese help with both limits.
			assert.Equal(t, []string{"Read-only access to all admin API endpoints"}, sc.AdminRead.Descriptions)
			assert.Equal(t, 1, sc.AdminRead.HelpBlocks)
			assert.Equal(t, []string{ptLabel}, sc.AdminRead.HelpLabels)
			require.Equal(t, []string{ptAdminReadHelp}, sc.AdminRead.HelpTexts)
			assert.Contains(t, sc.AdminRead.HelpTexts[0], "client secrets")
			assert.Contains(t, sc.AdminRead.HelpTexts[0], "não autoriza alterações")
			assert.False(t, sc.AdminRead.HasAnyLangAttr, "neither stored description nor help may carry a guessed lang attribute")
			require.Len(t, sc.AdminRead.Children, 2)
			assert.Equal(t, "bdi", sc.AdminRead.Children[0].Tag, "stored description must be isolated in its own <bdi>")
			assert.Empty(t, sc.AdminRead.Children[0].Dir, "stored description uses bare <bdi> independent of page direction")
			assert.Equal(t, "span", sc.AdminRead.Children[1].Tag, "localized help sits in its own element below description")
			assert.Empty(t, sc.AdminRead.Children[1].Dir)

			// Re-selecting or firing change again produces no duplicate label.
			assert.Equal(t, 1, sc.AdminReadSecondChange.HelpBlocks)
			assert.Equal(t, []string{ptLabel}, sc.AdminReadSecondChange.HelpLabels)

			// Empty stored description still shows help and label without an empty <bdi>.
			assert.Empty(t, sc.EmptyDescription.Descriptions)
			assert.Equal(t, 1, sc.EmptyDescription.HelpBlocks)
			assert.Equal(t, []string{ptLabel}, sc.EmptyDescription.HelpLabels)
			assert.Equal(t, []string{ptBrowserSessionsHelp}, sc.EmptyDescription.HelpTexts)
			require.Len(t, sc.EmptyDescription.Children, 1)
			assert.Equal(t, "span", sc.EmptyDescription.Children[0].Tag)
			assert.NotContains(t, sc.EmptyDescription.Children[0].ClassName, "mt-1")

			// Edited/customized description shows both stored text and help.
			assert.Equal(t, []string{"Custom admin note"}, sc.EditedDescription.Descriptions)
			assert.Equal(t, []string{ptLabel}, sc.EditedDescription.HelpLabels)
			assert.Equal(t, []string{ptManageUsersHelp}, sc.EditedDescription.HelpTexts)

			// Long description shows full stored text (unshortened) plus separate help.
			assert.Equal(t, []string{"View and update user account data for the current user"}, sc.LongDescription.Descriptions)
			assert.Equal(t, []string{ptLabel}, sc.LongDescription.HelpLabels)
			assert.Equal(t, []string{ptManageAccountHelp}, sc.LongDescription.HelpTexts)

			// Trimmed-equal description omits help and label while retaining description.
			assert.Equal(t, []string{ptReadAuditLogHelp}, sc.TrimmedEqual.Descriptions)
			assert.Zero(t, sc.TrimmedEqual.HelpBlocks)
			assert.Empty(t, sc.TrimmedEqual.HelpLabels)
			assert.Empty(t, sc.TrimmedEqual.HelpTexts)

			// Exact-case matching: wrong permission case and wrong resource case show no help.
			assert.Equal(t, []string{"Wrong permission case"}, sc.WrongPermCase.Descriptions)
			assert.Zero(t, sc.WrongPermCase.HelpBlocks)
			assert.Empty(t, sc.WrongPermCase.HelpLabels)

			assert.Empty(t, sc.DuringResourceChange.Children, "changing resource immediately clears stale help and description")
			assert.Equal(t, []string{"Read wrong-case resource"}, sc.WrongResourceCase.Descriptions)
			assert.Zero(t, sc.WrongResourceCase.HelpBlocks)
			assert.Empty(t, sc.WrongResourceCase.HelpLabels)

			// Custom permission on authserver clears stale help and label.
			assert.Equal(t, []string{"Custom report on authserver"}, sc.CustomOnAuthserver.Descriptions)
			assert.Zero(t, sc.CustomOnAuthserver.HelpBlocks)
			assert.Empty(t, sc.CustomOnAuthserver.HelpLabels)

			// Clearing permission choice clears everything.
			assert.Empty(t, sc.AfterClearPermission.Children)
			assert.Empty(t, sc.AfterClearPermission.Text)

			// admin-read on another resource shows no help, and a late authserver response is ignored.
			assert.Equal(t, []string{"Read orders as admin"}, sc.OrdersAdminRead.Descriptions)
			assert.Zero(t, sc.OrdersAdminRead.HelpBlocks)
			assert.Equal(t, []string{"", "201", "202"}, sc.AfterLateResultOptions)
			assert.Equal(t, []string{"Read orders as admin"}, sc.AfterLateResultHint.Descriptions)
			assert.Zero(t, sc.AfterLateResultHint.HelpBlocks)

			// Restored choices on pageshow restore help for the selected choice and clear on a different resource.
			assert.Equal(t, []string{"Read-only access to all admin API endpoints"}, sc.AfterPageshowSameResource.Descriptions)
			assert.Equal(t, []string{ptLabel}, sc.AfterPageshowSameResource.HelpLabels)
			assert.Equal(t, []string{ptAdminReadHelp}, sc.AfterPageshowSameResource.HelpTexts)
			assert.Empty(t, sc.AfterPageshowNewResource.Children)

			// Reset after Grant clears selection, description, label and help; row keeps LTR scope; save posts no help.
			assert.Empty(t, sc.AfterGrantValue)
			assert.Empty(t, sc.AfterGrantHint.Children)
			assert.Empty(t, sc.AfterGrantHint.Text)
			require.Len(t, sc.GrantedRow.Children, 1)
			tr := sc.GrantedRow.Children[0]
			require.GreaterOrEqual(t, len(tr.Children), 1)
			scopeCell := tr.Children[0]
			require.Len(t, scopeCell.Children, 1)
			assert.Equal(t, "bdi", scopeCell.Children[0].Tag)
			assert.Equal(t, "ltr", scopeCell.Children[0].Dir)
			assert.Equal(t, "authserver:admin-read", scopeCell.Children[0].Text)

			require.Len(t, sc.PostRequests, 1)
			assert.Equal(t, []any{float64(101)}, sc.PostRequests[0].Body["permissionIds"])
			assert.Equal(t, map[string]any{"101": "authserver:admin-read"}, sc.PostRequests[0].Body["permissionScopes"])
			assert.NotContains(t, sc.PostRequests[0].RawBody, ptLabel)
			assert.NotContains(t, sc.PostRequests[0].RawBody, ptAdminReadHelp)
		})
	}
}
