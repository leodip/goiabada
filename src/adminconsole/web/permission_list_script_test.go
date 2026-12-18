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

const permissionListHarnessJS = `"use strict";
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
  function make(tag) {
    const el = {
      tagName: tag.toUpperCase(), id: "", className: "", dir: "", hidden: false, disabled: false,
      type: "", dataset: {}, attributes: {}, childNodes: [], parent: null, listeners: {},
      _value: ""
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
    const o = make("option");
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
      className: el.className,
      text: el.textContent,
      children: el.childNodes.map(node),
      descriptions: el.querySelectorAll("[data-choice-description]").map(function (e) { return e.textContent; }),
      helpBlocks: el.querySelectorAll("[data-builtin-permission-help]").length,
      helpLabels: el.querySelectorAll("[data-builtin-permission-help-label]").map(function (e) { return e.textContent; }),
      helpTexts: el.querySelectorAll("[data-builtin-permission-help-text]").map(function (e) { return e.textContent; }),
      hasAnyLangAttr: descendants(el).some(function (e) { return "lang" in e.attributes; })
    };
  }

  function createEnv(opts) {
    const form = make("form");
    form.id = "permissionListForm";
    Object.assign(form.dataset, {
      saveUrl: "/admin/roles/7/permissions",
      listKey: "permissionIds",
      expectedKey: "expectedPermissionIds",
      scopesKey: "permissionScopes",
      choosePermission: opts.choosePermission,
      unchosen: opts.unchosen,
      duplicate: opts.duplicate,
      added: opts.added,
      removed: opts.removed,
      removeLabel: opts.removeLabel
    });

    const resourceSelect = make("select");
    resourceSelect.id = "resourcesSelect";
    resourceSelect.dataset.resourceSelect = "";
    if (opts.resourceOptions) {
      resourceSelect.replaceChildren.apply(resourceSelect, opts.resourceOptions);
    }
    const resourceHint = make("p");
    resourceHint.id = "resourcesSelect-description";
    resourceHint.dataset.choiceDescriptionFor = "resourcesSelect";

    const permSelect = make("select");
    permSelect.id = "permissionsSelect";
    permSelect.dataset.permissionSelect = "";
    permSelect.disabled = Boolean(opts.permDisabled);
    if (opts.permOptions) {
      permSelect.replaceChildren.apply(permSelect, opts.permOptions);
    }
    if (opts.initialPermValue !== undefined) {
      permSelect.value = opts.initialPermValue;
    }

    const permError = make("p");
    permError.id = "permissionsSelect-error";
    permError.dataset.permissionError = "";
    permError.hidden = true;

    const permHint = make("p");
    permHint.id = "permissionsSelect-description";
    permHint.dataset.choiceDescriptionFor = "permissionsSelect";

    const grantBtn = make("button");
    grantBtn.id = "grantPermissionBtn";
    grantBtn.dataset.permissionGrant = "";

    const rows = make("tbody");
    rows.dataset.listRows = "";
    (opts.initialRows || []).forEach(function (r) {
      const tr = make("tr");
      tr.dataset.id = r.id;
      tr.dataset.scope = r.scope;
      rows.appendChild(tr);
    });
    const region = make("div");
    region.dataset.listRegion = "";
    const empty = make("p");
    empty.dataset.listEmpty = "";
    const announce = make("p");
    announce.dataset.listAnnounce = "";
    const status = make("div");
    status.id = "permissionListStatus";

    form.append(resourceSelect, resourceHint, permSelect, permError, permHint, grantBtn, region, rows, empty, announce);

    const byId = {
      permissionListForm: form,
      permissionListStatus: status,
      resourcesSelect: resourceSelect,
      "resourcesSelect-description": resourceHint,
      permissionsSelect: permSelect,
      "permissionsSelect-error": permError,
      "permissionsSelect-description": permHint
    };
    if (opts.helpData) {
      const helpBlock = make("script");
      helpBlock.id = "builtInPermissionHelp";
      helpBlock.textContent = JSON.stringify(opts.helpData);
      byId.builtInPermissionHelp = helpBlock;
    }

    const windowListeners = {};
    const win = {
      addEventListener: function (type, fn) { (windowListeners[type] = windowListeners[type] || []).push(fn); },
      fire: function (type) { (windowListeners[type] || []).forEach(function (fn) { fn(); }); },
      location: { href: "/admin/roles/7/permissions" }
    };
    const pendingGets = [];
    const postRequests = [];

    function stubAjax(ajaxOpts) {
      if (ajaxOpts.method === "GET") {
        pendingGets.push(ajaxOpts);
      } else {
        postRequests.push({
          url: ajaxOpts.url,
          method: ajaxOpts.method,
          rawBody: ajaxOpts.bodyData,
          body: ajaxOpts.bodyData ? JSON.parse(ajaxOpts.bodyData) : null
        });
        ajaxOpts.callback({ Success: true, redirectUrl: opts.redirectUrl });
      }
    }

    const ctx = {
      Object: Object, Array: Array, String: String, Number: Number, Boolean: Boolean, JSON: JSON,
      URLSearchParams: URLSearchParams, WeakMap: WeakMap, WeakSet: WeakSet, Intl: Intl,
      Option: function (text, value) { return makeOption(text, value); },
      document: {
        documentElement: { dir: opts.dir || "ltr", dataset: { catalogLang: opts.catalogLang || "en" } },
        createElement: function (tag) { return make(tag); },
        getElementById: function (id) { return byId[id] || null; },
        querySelector: function () { return null; },
        querySelectorAll: function () { return []; }
      },
      window: win,
      confirmChanges: function (_f, fn) { fn(); },
      sendAjaxRequest: stubAjax
    };
    vm.createContext(ctx);
    vm.runInContext(request.utils, ctx, { filename: "utils.js" });
    // Restore our stubs after utils.js defines its own.
    ctx.sendAjaxRequest = stubAjax;
    ctx.confirmChanges = function (_f, fn) { fn(); };
    vm.runInContext(request.script, ctx, { filename: "permission-list.js" });

    return {
      form: form,
      resourceSelect: resourceSelect,
      resourceHint: resourceHint,
      permSelect: permSelect,
      permHint: permHint,
      grantBtn: grantBtn,
      rows: rows,
      win: win,
      pendingGets: pendingGets,
      postRequests: postRequests
    };
  }

  if (request.mode === "draft") {
    const env = createEnv({
      dir: "ltr",
      catalogLang: "en",
      choosePermission: "Choose a permission",
      unchosen: "Choose a permission to add.",
      duplicate: "Already in list.",
      added: "Added.",
      removed: "Removed.",
      removeLabel: "Remove",
      permDisabled: false,
      permOptions: [
        makeOption("Choose a permission", ""),
        makeOption("write – Write orders", "11", {
          resourceIdentifier: "orders-api",
          permissionIdentifier: "write",
          description: "Write orders"
        })
      ],
      initialPermValue: "11",
      initialRows: [{ id: "10", scope: "orders-api:read" }],
      redirectUrl: "/admin/roles/7/permissions/confirm?draft=draft-xyz"
    });
    env.grantBtn.fire("click");
    env.form.fire("submit");
    process.stdout.write(JSON.stringify({ requests: env.postRequests, location: env.win.location.href }));
    return;
  }

  function runScenario(dir) {
    const env = createEnv({
      dir: dir,
      catalogLang: "pt-BR",
      choosePermission: "Escolher uma permissão",
      unchosen: "Escolha uma permissão.",
      duplicate: "Já está na lista.",
      added: "Adicionada.",
      removed: "Removida.",
      removeLabel: "Remover",
      resourceOptions: [
        makeOption("Escolher um recurso", ""),
        makeOption("authserver – Authorization server System level", "1", { resourceIdentifier: "authserver", description: "Authorization server\n\nSystem & <core>\r\nLevel\rAuth" }),
        makeOption("orders-api – Orders API", "2", { resourceIdentifier: "orders-api", description: "Orders API" }),
        makeOption("AuthServer – Wrong case", "3", { resourceIdentifier: "AuthServer", description: "Wrong case resource" })
      ],
      permDisabled: true,
      permOptions: [makeOption("Escolher uma permissão", "")],
      helpData: request.helpData,
      redirectUrl: "/admin/roles/7/permissions/confirm?draft=draft-1"
    });
    const form = env.form;
    const resourceSelect = env.resourceSelect;
    const resourceHint = env.resourceHint;
    const permSelect = env.permSelect;
    const permHint = env.permHint;
    const grantBtn = env.grantBtn;
    const rows = env.rows;
    const win = env.win;
    const pendingGets = env.pendingGets;
    const postRequests = env.postRequests;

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
      { id: 107, permissionIdentifier: "custom-report", description: "Custom report on authserver" },
      { id: 108, permissionIdentifier: "manage-clients", description: "North\nSouth\r\nEast\rWest" },
      { id: 109, permissionIdentifier: "manage-groups", description: "North region orders\n\nSouth region orders\r\nEast region orders\rWest region orders" },
      { id: 110, permissionIdentifier: "report", description: "A".repeat(45) + "\n \nBeta" }
    ];
    const ordersPerms = [
      { id: 201, permissionIdentifier: "admin-read", description: "Read orders as admin" },
      { id: 202, permissionIdentifier: "read", description: "Read orders" },
      { id: 203, permissionIdentifier: "export", description: "North\nSouth\r\nEast\rWest" }
    ];
    const wrongCaseResourcePerms = [
      { id: 301, permissionIdentifier: "admin-read", description: "Read wrong-case resource" }
    ];

    const out = {};

    // 1. Load authserver and inspect option labels (no help in options; long & multiline descriptions compactly shortened).
    resourceSelect.value = "1";
    resourceSelect.fire("change");
    deliverGet(pendingGets.shift(), authserverPerms);
    out.resourceHintAfterAuthserver = snapTree(resourceHint);
    out.resourceRawDataset = resourceSelect.selectedOptions[0].dataset.description;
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

    // 11. Select authserver:manage-clients (mixed line endings + built-in help separated).
    permSelect.value = "108";
    permSelect.fire("change");
    out.mixedBuiltIn = snapTree(permHint);
    out.mixedBuiltInRawDataset = permSelect.selectedOptions[0].dataset.description;

    // 11b. Select authserver:admin-read, then change resource to AuthServer (wrong resource case).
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

    // 12b. Select orders-api:export (mixed line endings on custom resource, raw dataset preserved).
    permSelect.value = "203";
    permSelect.fire("change");
    out.mixedCustom = snapTree(permHint);
    out.mixedCustomRawDataset = permSelect.selectedOptions[0].dataset.description;

    // 13. Select authserver:admin-read, clear DOM hints manually to simulate restored page, fire pageshow -> restores resource and permission hints.
    resourceSelect.value = "1";
    resourceSelect.fire("change");
    deliverGet(pendingGets.shift(), authserverPerms);
    permSelect.value = "101";
    resourceHint.replaceChildren();
    permHint.replaceChildren();
    win.fire("pageshow");
    out.afterPageshowResourceHint = snapTree(resourceHint);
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

func runPermissionListJS(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH")
	utilsSrc, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	scriptSrc, err := fs.ReadFile(StaticFS(), "pages/permission-list.js")
	require.NoError(t, err)

	req := map[string]any{
		"utils":  string(utilsSrc),
		"script": string(scriptSrc),
	}
	for k, v := range payload {
		req[k] = v
	}
	raw, err := json.Marshal(req)
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "permission-list-harness.js")
	require.NoError(t, os.WriteFile(program, []byte(permissionListHarnessJS), 0o600))

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(raw)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running permission-list.js under Node: %s", strings.TrimSpace(stderr.String()))
	return stdout.Bytes()
}

func TestPermissionListJS_SendsScopesAndFollowsRedirectURL(t *testing.T) {
	t.Parallel()
	stdout := runPermissionListJS(t, map[string]any{"mode": "draft"})

	var got struct {
		Requests []struct {
			URL    string         `json:"url"`
			Method string         `json:"method"`
			Body   map[string]any `json:"body"`
		} `json:"requests"`
		Location string `json:"location"`
	}
	require.NoError(t, json.Unmarshal(stdout, &got))

	require.Len(t, got.Requests, 1)
	assert.Equal(t, "/admin/roles/7/permissions", got.Requests[0].URL)
	assert.Equal(t, "POST", got.Requests[0].Method)
	assert.Equal(t, []any{float64(10), float64(11)}, got.Requests[0].Body["permissionIds"])
	assert.Equal(t, []any{float64(10)}, got.Requests[0].Body["expectedPermissionIds"])
	assert.Equal(t, map[string]any{"10": "orders-api:read", "11": "orders-api:write"}, got.Requests[0].Body["permissionScopes"])
	assert.Equal(t, "/admin/roles/7/permissions/confirm?draft=draft-xyz", got.Location)
}

func TestPermissionListJS_ShowsLocalizedBuiltInPermissionHelp(t *testing.T) {
	t.Parallel()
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
	ptManageClientsHelp := permsMap[builtin.ManageClientsPermissionIdentifier]
	ptManageAccountHelp := permsMap[builtin.ManageAccountPermissionIdentifier]
	ptReadAuditLogHelp := permsMap[builtin.ReadAuditLogPermissionIdentifier]

	stdout := runPermissionListJS(t, map[string]any{
		"mode": "help",
		"helpData": map[string]any{
			"resource":    builtin.AuthServerResourceIdentifier,
			"label":       ptLabel,
			"permissions": permsMap,
		},
	})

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
		ClassName      string    `json:"className"`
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
		ResourceRawDataset          string   `json:"resourceRawDataset"`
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
		MixedBuiltIn              hintSnap `json:"mixedBuiltIn"`
		MixedBuiltInRawDataset    string   `json:"mixedBuiltInRawDataset"`
		DuringResourceChange      hintSnap `json:"duringResourceChange"`
		WrongResourceCase         hintSnap `json:"wrongResourceCase"`
		OrdersAdminRead           hintSnap `json:"ordersAdminRead"`
		AfterLateResultOptions    []string `json:"afterLateResultOptions"`
		AfterLateResultHint       hintSnap `json:"afterLateResultHint"`
		MixedCustom               hintSnap `json:"mixedCustom"`
		MixedCustomRawDataset     string   `json:"mixedCustomRawDataset"`
		AfterPageshowResourceHint hintSnap `json:"afterPageshowResourceHint"`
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
	require.NoError(t, json.Unmarshal(stdout, &got))

	for name, sc := range map[string]scenarioOut{"ltr": got.LTR, "rtl": got.RTL} {
		t.Run(name, func(t *testing.T) {
			// Resource hint shows full stored multiline description with whitespace-pre-line on bare <bdi>, keeps raw dataset verbatim, and never shows permission help.
			assert.Equal(t, "Authorization server\n\nSystem & <core>\r\nLevel\rAuth", sc.ResourceRawDataset, "resource option dataset stays verbatim")
			assert.Equal(t, "Authorization server\n\nSystem & <core>\nLevel\nAuth", sc.ResourceHintAfterAuthserver.Text)
			assert.Zero(t, sc.ResourceHintAfterAuthserver.HelpBlocks)
			assert.False(t, sc.ResourceHintAfterAuthserver.HasAnyLangAttr)
			assert.NotContains(t, sc.ResourceHintAfterAuthserver.ClassName, "whitespace-pre-line")
			require.Len(t, sc.ResourceHintAfterAuthserver.Children, 1)
			assert.Equal(t, "bdi", sc.ResourceHintAfterAuthserver.Children[0].Tag)
			assert.Equal(t, "whitespace-pre-line", sc.ResourceHintAfterAuthserver.Children[0].ClassName, "resource descriptions must preserve line breaks via isolatedMultilineText")
			assert.Empty(t, sc.ResourceHintAfterAuthserver.Children[0].Dir, "resource description uses bare <bdi> independent of page direction")

			// Option labels contain no help text, convert line breaks to spaces before shortening, and keep long descriptions truncated with ellipsis.
			var manageAccountOption, manageClientsOption, manageGroupsOption, reportOption string
			for _, opt := range sc.AuthserverOptions {
				assert.NotContains(t, opt.Text, ptLabel, "option label must never include help label")
				assert.NotContains(t, opt.Text, ptAdminReadHelp, "option label must never include help text")
				assert.NotContains(t, opt.Text, "\n", "option label %s must stay on one logical line", opt.Value)
				assert.NotContains(t, opt.Text, "\r", "option label %s must stay on one logical line", opt.Value)
				switch opt.Value {
				case "104":
					manageAccountOption = opt.Text
				case "108":
					manageClientsOption = opt.Text
				case "109":
					manageGroupsOption = opt.Text
				case "110":
					reportOption = opt.Text
				}
			}
			assert.Contains(t, manageAccountOption, "manage-account – View and update user account data")
			assert.Contains(t, manageAccountOption, "…")
			wantReport := "report – " + strings.Repeat("A", 45) + " Beta"
			if name == "rtl" {
				wantReport = "\u2066" + wantReport + "\u2069"
			}
			assert.Equal(t, wantReport, reportOption, "a whitespace-only line collapses before the 50-character limit")
			assert.Contains(t, manageClientsOption, "manage-clients – North South East West")
			assert.Contains(t, manageGroupsOption, "manage-groups – North region orders South region orders East regi…")

			// authserver:admin-read shows stored English description unchanged in <bdi> and separate Portuguese help with both limits.
			assert.Equal(t, []string{"Read-only access to all admin API endpoints"}, sc.AdminRead.Descriptions)
			assert.Equal(t, 1, sc.AdminRead.HelpBlocks)
			assert.Equal(t, []string{ptLabel}, sc.AdminRead.HelpLabels)
			require.Equal(t, []string{ptAdminReadHelp}, sc.AdminRead.HelpTexts)
			assert.Contains(t, sc.AdminRead.HelpTexts[0], "client secrets")
			assert.Contains(t, sc.AdminRead.HelpTexts[0], "não autoriza alterações")
			assert.False(t, sc.AdminRead.HasAnyLangAttr, "neither stored description nor help may carry a guessed lang attribute")
			require.Len(t, sc.AdminRead.Children, 2)
			assert.NotContains(t, sc.AdminRead.ClassName, "whitespace-pre-line", "whitespace-pre-line must sit on <bdi> alone, not the surrounding hint paragraph")
			assert.Equal(t, "bdi", sc.AdminRead.Children[0].Tag, "stored description must be isolated in its own <bdi>")
			assert.Equal(t, "whitespace-pre-line", sc.AdminRead.Children[0].ClassName, "permission description <bdi> must carry whitespace-pre-line")
			assert.Empty(t, sc.AdminRead.Children[0].Dir, "stored description uses bare <bdi> independent of page direction")
			assert.Equal(t, "span", sc.AdminRead.Children[1].Tag, "localized help sits in its own element below description")
			assert.NotContains(t, sc.AdminRead.Children[1].ClassName, "whitespace-pre-line")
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

			// Mixed line endings on built-in authserver permission: each LF/CRLF/lone CR becomes one LF in <bdi class="whitespace-pre-line">,
			// raw option dataset stays verbatim, and localized help stays separate.
			assert.Equal(t, "North\nSouth\r\nEast\rWest", sc.MixedBuiltInRawDataset, "display conversion must stay out of option data")
			assert.Equal(t, []string{"North\nSouth\nEast\nWest"}, sc.MixedBuiltIn.Descriptions)
			assert.Equal(t, 1, sc.MixedBuiltIn.HelpBlocks)
			assert.Equal(t, []string{ptLabel}, sc.MixedBuiltIn.HelpLabels)
			assert.Equal(t, []string{ptManageClientsHelp}, sc.MixedBuiltIn.HelpTexts)
			require.Len(t, sc.MixedBuiltIn.Children, 2)
			assert.Equal(t, "bdi", sc.MixedBuiltIn.Children[0].Tag)
			assert.Equal(t, "whitespace-pre-line", sc.MixedBuiltIn.Children[0].ClassName)
			assert.Empty(t, sc.MixedBuiltIn.Children[0].Dir)
			assert.Equal(t, "span", sc.MixedBuiltIn.Children[1].Tag)
			assert.NotContains(t, sc.MixedBuiltIn.Children[1].ClassName, "whitespace-pre-line")

			// admin-read on another resource shows no help, and a late authserver response is ignored.
			assert.Equal(t, []string{"Read orders as admin"}, sc.OrdersAdminRead.Descriptions)
			assert.Zero(t, sc.OrdersAdminRead.HelpBlocks)
			assert.Equal(t, []string{"", "201", "202", "203"}, sc.AfterLateResultOptions)
			assert.Equal(t, []string{"Read orders as admin"}, sc.AfterLateResultHint.Descriptions)
			assert.Zero(t, sc.AfterLateResultHint.HelpBlocks)

			// Mixed line endings on custom resource permission: each LF/CRLF/lone CR becomes one LF in <bdi class="whitespace-pre-line">
			// with raw option dataset kept verbatim and no help block.
			assert.Equal(t, "North\nSouth\r\nEast\rWest", sc.MixedCustomRawDataset, "display conversion must stay out of option data")
			assert.Equal(t, []string{"North\nSouth\nEast\nWest"}, sc.MixedCustom.Descriptions)
			assert.Zero(t, sc.MixedCustom.HelpBlocks)
			require.Len(t, sc.MixedCustom.Children, 1)
			assert.Equal(t, "bdi", sc.MixedCustom.Children[0].Tag)
			assert.Equal(t, "whitespace-pre-line", sc.MixedCustom.Children[0].ClassName)
			assert.Empty(t, sc.MixedCustom.Children[0].Dir)

			// Restored choices on pageshow restore both resource and permission hints and clear on a different resource.
			require.Len(t, sc.AfterPageshowResourceHint.Children, 1)
			assert.Equal(t, "bdi", sc.AfterPageshowResourceHint.Children[0].Tag)
			assert.Equal(t, "whitespace-pre-line", sc.AfterPageshowResourceHint.Children[0].ClassName)
			assert.Equal(t, "Authorization server\n\nSystem & <core>\nLevel\nAuth", sc.AfterPageshowResourceHint.Text)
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
