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

// formGuardRun runs the served static/form-guard.js (and, for integration with confirmation wiring
// and page scripts, static/utils.js and each takeover script under static/pages/) under Node
// against a minimal stand-in DOM whose submit dispatch models capture on document, target
// listeners on the form, and stopImmediatePropagation().
const formGuardRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);

  function camel(name) {
    return name.replace(/-([a-z])/g, function (_, ch) { return ch.toUpperCase(); });
  }

  function matchSingleSelector(el, sel) {
    sel = sel.trim();
    if (!sel || !el || !el.tagName) { return false; }
    let rest = sel;
    const tagMatch = /^[a-zA-Z][a-zA-Z0-9-]*/.exec(rest);
    if (tagMatch) {
      if (el.tagName.toLowerCase() !== tagMatch[0].toLowerCase()) { return false; }
      rest = rest.slice(tagMatch[0].length);
    }
    while (rest.length > 0) {
      if (rest[0] === "#") {
        const idMatch = /^#([a-zA-Z0-9_-]+)/.exec(rest);
        if (!idMatch || el.id !== idMatch[1]) { return false; }
        rest = rest.slice(idMatch[0].length);
        continue;
      }
      if (rest[0] === "[") {
        const attrMatch = /^\[([a-zA-Z0-9_-]+)(?:=(?:"([^"]*)"|'([^']*)'|([^\]]*)))?(?:\s+([iIsS]))?\]/.exec(rest);
        if (!attrMatch) { return false; }
        const name = attrMatch[1].toLowerCase();
        const hasVal = attrMatch[2] !== undefined || attrMatch[3] !== undefined || attrMatch[4] !== undefined;
        const want = attrMatch[2] !== undefined ? attrMatch[2] : (attrMatch[3] !== undefined ? attrMatch[3] : attrMatch[4]);
        const actual = el.attributes[name];
        if (actual === undefined) { return false; }
        if (hasVal) {
          const ci = name === "method" || (attrMatch[5] && attrMatch[5].toLowerCase() === "i");
          if (ci) {
            if (actual.toLowerCase() !== want.toLowerCase()) { return false; }
          } else if (actual !== want) {
            return false;
          }
        }
        rest = rest.slice(attrMatch[0].length);
        continue;
      }
      return false;
    }
    return true;
  }

  function matchesSelector(el, selectorList) {
    return String(selectorList).split(",").some(function (part) {
      return matchSingleSelector(el, part);
    });
  }

  function makeStubElement(id) {
    const stub = {
      tagName: "DIV",
      id: id || "",
      value: "",
      disabled: false,
      hidden: false,
      textContent: "",
      dataset: {},
      selectedOptions: [],
      elements: { subject: { value: "" }, buttonLabel: { value: "" }, body: { value: "" }, brandId: { value: "" } },
      addEventListener: function () {},
      querySelector: function () { return makeStubElement(""); },
      querySelectorAll: function () { return []; },
      getAttribute: function () { return ""; },
      setAttribute: function () {},
      removeAttribute: function () {},
      replaceChildren: function () {},
      focus: function () {},
      submit: function () {},
    };
    return stub;
  }

  function makeForm(spec) {
    const attrs = {};
    const dataset = {};
    Object.keys(spec.attributes || {}).forEach(function (k) {
      const lower = k.toLowerCase();
      attrs[lower] = String(spec.attributes[k]);
      if (lower.startsWith("data-")) {
        dataset[camel(lower.slice(5))] = String(spec.attributes[k]);
      }
    });
    const listeners = [];
    const form = {
      tagName: "FORM",
      id: attrs.id || "",
      attributes: attrs,
      dataset: dataset,
      matches: function (sel) { return matchesSelector(form, sel); },
      addEventListener: function (type, fn) {
        if (type === "submit") { listeners.push(fn); }
      },
      getAttribute: function (name) {
        const lower = String(name).toLowerCase();
        return attrs[lower] === undefined ? null : attrs[lower];
      },
      querySelector: function () { return makeStubElement(""); },
      querySelectorAll: function () { return []; },
      requestSubmit: function () {},
      _submitListeners: listeners,
    };
    return form;
  }

  function makeEnv(forms, opts) {
    const docCapture = [];
    const docBubble = [];
    const byId = {};
    forms.forEach(function (f) {
      if (f.id) { byId[f.id] = f; }
    });
    const autoStub = !!(opts && opts.autoStub);
    const doc = {
      addEventListener: function (type, fn, options) {
        if (type !== "submit") { return; }
        const capture = options === true || (options && options.capture === true);
        if (capture) { docCapture.push(fn); } else { docBubble.push(fn); }
      },
      querySelectorAll: function (sel) {
        return forms.filter(function (f) { return matchesSelector(f, sel); });
      },
      querySelector: function () { return autoStub ? makeStubElement("") : null; },
      getElementById: function (id) {
        if (byId[id]) { return byId[id]; }
        if (autoStub) { byId[id] = makeStubElement(id); return byId[id]; }
        return null;
      },
      documentElement: { dir: "ltr", dataset: { catalogLang: "en" } },
    };
    const context = {
      WeakSet: WeakSet,
      Object: Object,
      Array: Array,
      String: String,
      Number: Number,
      JSON: JSON,
      URL: URL,
      URLSearchParams: URLSearchParams,
      setTimeout: function () { return 0; },
      clearTimeout: function () {},
      document: doc,
      window: { addEventListener: function () {}, location: {} },
    };
    vm.createContext(context);

    function dispatchSubmit(target) {
      const event = {
        target: target,
        submitter: null,
        defaultPrevented: false,
        stoppedImmediate: false,
        preventDefault: function () { this.defaultPrevented = true; },
        stopImmediatePropagation: function () { this.stoppedImmediate = true; },
      };
      for (const fn of docCapture) {
        if (event.stoppedImmediate) { break; }
        fn(event);
      }
      if (!event.stoppedImmediate && target && target._submitListeners) {
        for (const fn of target._submitListeners) {
          if (event.stoppedImmediate) { break; }
          fn(event);
        }
      }
      if (!event.stoppedImmediate) {
        for (const fn of docBubble) {
          if (event.stoppedImmediate) { break; }
          fn(event);
        }
      }
      return { defaultPrevented: event.defaultPrevented, stoppedImmediate: event.stoppedImmediate };
    }

    return { context: context, doc: doc, dispatchSubmit: dispatchSubmit };
  }

  const out = {};

  // 1. Held asking form before takeover: stopped before any other capture or target listener sees it.
  {
    const held = makeForm({ attributes: { method: "post", "data-confirm-dialog": "confirmSave" } });
    const env = makeEnv([held]);
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    let otherCaptureSaw = false;
    let formListenerSaw = false;
    env.doc.addEventListener("submit", function () { otherCaptureSaw = true; }, true);
    held.addEventListener("submit", function () { formListenerSaw = true; });
    const res = env.dispatchSubmit(held);
    out.heldBeforeTakeover = {
      defaultPrevented: res.defaultPrevented,
      stoppedImmediate: res.stoppedImmediate,
      otherCaptureSaw: otherCaptureSaw,
      formListenerSaw: formListenerSaw,
    };
  }

  // 2. Held script-submitted forms (without and with method="post") before takeover: stopped in capture.
  {
    const listForm = makeForm({ attributes: { id: "uriListForm", "data-script-submit": "" } });
    const sendForm = makeForm({ attributes: { id: "sendTestForm", method: "post", "data-script-submit": "" } });
    const env = makeEnv([listForm, sendForm]);
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    out.heldScriptSubmitBeforeTakeover = [listForm, sendForm].map(function (f) {
      let otherCaptureSaw = false;
      let formListenerSaw = false;
      env.doc.addEventListener("submit", function () { otherCaptureSaw = true; }, true);
      f.addEventListener("submit", function () { formListenerSaw = true; });
      const res = env.dispatchSubmit(f);
      return {
        defaultPrevented: res.defaultPrevented,
        stoppedImmediate: res.stoppedImmediate,
        otherCaptureSaw: otherCaptureSaw,
        formListenerSaw: formListenerSaw,
      };
    });
  }

  // 3. Forms no script takes over are never touched: plain POST, GET, dialog, auto-submit sign-out,
  //    email preview frame, and watched editor form.
  {
    const plain = makeForm({ attributes: { method: "post" } });
    const getForm = makeForm({ attributes: { method: "get" } });
    const dialogForm = makeForm({ attributes: { method: "dialog" } });
    const autoSubmit = makeForm({ attributes: { method: "post", "data-auto-submit": "" } });
    const previewFrame = makeForm({ attributes: { id: "previewFrameForm", method: "post", target: "emailTemplatePreviewFrame" } });
    const watched = makeForm({ attributes: { id: "emailTemplateForm", method: "post" } });
    const env = makeEnv([plain, getForm, dialogForm, autoSubmit, previewFrame, watched]);
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    out.unheld = [plain, getForm, dialogForm, autoSubmit, previewFrame, watched].map(function (f) {
      let saw = false;
      f.addEventListener("submit", function () { saw = true; });
      const res = env.dispatchSubmit(f);
      return { defaultPrevented: res.defaultPrevented, stoppedImmediate: res.stoppedImmediate, formListenerSaw: saw };
    });
  }

  // 4. Once a script has taken a form over, its submissions pass, for that form alone.
  {
    const formA = makeForm({ attributes: { method: "post", "data-confirm-dialog": "confirmSave" } });
    const formB = makeForm({ attributes: { id: "uriListForm", "data-script-submit": "" } });
    const env = makeEnv([formA, formB]);
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    let sawA = false;
    let sawB = false;
    formA.addEventListener("submit", function () { sawA = true; });
    formB.addEventListener("submit", function () { sawB = true; });
    env.context._formA = formA;
    vm.runInContext("markFormReady(_formA);", env.context);
    const resA = env.dispatchSubmit(formA);
    const resB = env.dispatchSubmit(formB);
    out.takeoverOne = {
      formA: { defaultPrevented: resA.defaultPrevented, stoppedImmediate: resA.stoppedImmediate, formListenerSaw: sawA },
      formB: { defaultPrevented: resB.defaultPrevented, stoppedImmediate: resB.stoppedImmediate, formListenerSaw: sawB },
    };
  }

  // 5. Non-element target does not throw and is not prevented.
  {
    const env = makeEnv([]);
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    const res = env.dispatchSubmit({});
    out.nonElement = res;
  }

  // 6. Real utils.js setUpSaveConfirmations() takes over held forms so they ask (or submit when nothing to ask).
  {
    const askForm = makeForm({ attributes: { method: "post", "data-confirm-dialog": "confirmSave", "data-confirm-title": "Save?", "data-confirm-always": "Are you sure?" } });
    const quietForm = makeForm({ attributes: { method: "post", "data-confirm-dialog": "confirmSave", "data-confirm-title": "Save?" } });
    const env = makeEnv([askForm, quietForm]);
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    vm.runInContext(request.utils, env.context, { filename: "utils.js" });
    const dialogs = [];
    env.context._dialogs = dialogs;
    vm.runInContext("confirmChanges = function (f) { _dialogs.push({ id: f.dataset.confirmDialog, title: f.dataset.confirmTitle, messages: changesToConfirm(f) }); };", env.context);
    const beforeWiring = env.dispatchSubmit(askForm);
    vm.runInContext("setUpSaveConfirmations();", env.context);
    const afterWiringAsk = env.dispatchSubmit(askForm);
    const afterWiringQuiet = env.dispatchSubmit(quietForm);
    out.utilsTakeover = {
      beforeWiring: beforeWiring,
      afterWiringAsk: afterWiringAsk,
      afterWiringQuiet: afterWiringQuiet,
      dialogs: dialogs,
    };
  }

  // 7. utils.js setUpSaveConfirmations() still works when form-guard.js did not load.
  {
    const askForm = makeForm({ attributes: { method: "post", "data-confirm-dialog": "confirmSave", "data-confirm-title": "Save?", "data-confirm-always": "Are you sure?" } });
    const env = makeEnv([askForm]);
    vm.runInContext(request.utils, env.context, { filename: "utils.js" });
    const dialogs = [];
    env.context._dialogs = dialogs;
    vm.runInContext("confirmChanges = function (f) { _dialogs.push({ id: f.dataset.confirmDialog, title: f.dataset.confirmTitle, messages: changesToConfirm(f) }); };", env.context);
    vm.runInContext("setUpSaveConfirmations();", env.context);
    const res = env.dispatchSubmit(askForm);
    out.utilsWithoutGuard = {
      defaultPrevented: res.defaultPrevented,
      dialogs: dialogs,
    };
  }

  // 8. Each of the eight real page scripts takes over its data-script-submit form from form-guard.js
  //    and still loads cleanly if form-guard.js did not load.
  out.pageScriptTakeovers = request.pageScripts.map(function (ps) {
    const attrs = { id: ps.formId, "data-script-submit": "" };
    if (ps.method) { attrs.method = ps.method; }
    const form = makeForm({ attributes: attrs });
    const env = makeEnv([form], { autoStub: true });
    env.context.confirmChanges = function () {};
    env.context.sendAjaxRequest = function () {};
    env.context.debounce = function (fn) { return fn; };
    env.context.showNotice = function () {};
    vm.runInContext(request.guard, env.context, { filename: "form-guard.js" });
    const beforeScript = env.dispatchSubmit(form);
    vm.runInContext(ps.source, env.context, { filename: ps.name });
    const afterScript = env.dispatchSubmit(form);

    // Also run without form-guard.js loaded.
    const formNoGuard = makeForm({ attributes: attrs });
    const envNoGuard = makeEnv([formNoGuard], { autoStub: true });
    envNoGuard.context.confirmChanges = function () {};
    envNoGuard.context.sendAjaxRequest = function () {};
    envNoGuard.context.debounce = function (fn) { return fn; };
    envNoGuard.context.showNotice = function () {};
    vm.runInContext(ps.source, envNoGuard.context, { filename: ps.name });
    const withoutGuard = envNoGuard.dispatchSubmit(formNoGuard);

    return {
      name: ps.name,
      beforeScript: beforeScript,
      afterScript: afterScript,
      withoutGuard: withoutGuard,
    };
  });

  process.stdout.write(JSON.stringify(out));
});
`

type formGuardSubmitResult struct {
	DefaultPrevented bool `json:"defaultPrevented"`
	StoppedImmediate bool `json:"stoppedImmediate"`
	FormListenerSaw  bool `json:"formListenerSaw"`
	OtherCaptureSaw  bool `json:"otherCaptureSaw"`
}

type formGuardDialogCall struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Messages []string `json:"messages"`
}

type formGuardPageScriptResult struct {
	Name         string                `json:"name"`
	BeforeScript formGuardSubmitResult `json:"beforeScript"`
	AfterScript  formGuardSubmitResult `json:"afterScript"`
	WithoutGuard formGuardSubmitResult `json:"withoutGuard"`
}

type formGuardResult struct {
	HeldBeforeTakeover             formGuardSubmitResult   `json:"heldBeforeTakeover"`
	HeldScriptSubmitBeforeTakeover []formGuardSubmitResult `json:"heldScriptSubmitBeforeTakeover"`
	Unheld                         []formGuardSubmitResult `json:"unheld"`
	TakeoverOne                    struct {
		FormA formGuardSubmitResult `json:"formA"`
		FormB formGuardSubmitResult `json:"formB"`
	} `json:"takeoverOne"`
	NonElement    formGuardSubmitResult `json:"nonElement"`
	UtilsTakeover struct {
		BeforeWiring     formGuardSubmitResult `json:"beforeWiring"`
		AfterWiringAsk   formGuardSubmitResult `json:"afterWiringAsk"`
		AfterWiringQuiet formGuardSubmitResult `json:"afterWiringQuiet"`
		Dialogs          []formGuardDialogCall `json:"dialogs"`
	} `json:"utilsTakeover"`
	UtilsWithoutGuard struct {
		DefaultPrevented bool                  `json:"defaultPrevented"`
		Dialogs          []formGuardDialogCall `json:"dialogs"`
	} `json:"utilsWithoutGuard"`
	PageScriptTakeovers []formGuardPageScriptResult `json:"pageScriptTakeovers"`
}

func runFormGuard(t *testing.T) formGuardResult {
	t.Helper()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node is not on PATH: this test runs static/form-guard.js under Node")
	guardJS, err := fs.ReadFile(StaticFS(), "form-guard.js")
	require.NoError(t, err, "reading the served form-guard.js")
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err, "reading the served utils.js")

	type pageScriptInput struct {
		Name   string `json:"name"`
		FormID string `json:"formId"`
		Method string `json:"method,omitempty"`
		Source string `json:"source"`
	}
	specs := []struct {
		path   string
		formID string
		method string
	}{
		{"pages/client-uri-list.js", "uriListForm", ""},
		{"pages/permission-list.js", "permissionListForm", ""},
		{"pages/introspection-resources.js", "introspectionListForm", ""},
		{"pages/resource-permissions.js", "resourcePermissionsForm", ""},
		{"pages/user-groups.js", "groupListForm", ""},
		{"pages/client-groups.js", "clientGroupListForm", ""},
		{"pages/holder-roles.js", "roleListForm", ""},
		{"pages/user-search.js", "userSearchForm", ""},
		{"pages/role-holder-search.js", "holderSearchForm", ""},
		{"pages/email-template-preview.js", "sendTestForm", "post"},
	}
	pageScripts := make([]pageScriptInput, 0, len(specs))
	for _, s := range specs {
		src, readErr := fs.ReadFile(StaticFS(), s.path)
		require.NoError(t, readErr, "reading served %s", s.path)
		pageScripts = append(pageScripts, pageScriptInput{
			Name:   s.path,
			FormID: s.formID,
			Method: s.method,
			Source: string(src),
		})
	}

	program := filepath.Join(t.TempDir(), "form-guard-test.js")
	require.NoError(t, os.WriteFile(program, []byte(formGuardRun), 0o600))
	payload, err := json.Marshal(map[string]any{
		"guard":       string(guardJS),
		"utils":       string(utils),
		"pageScripts": pageScripts,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running form-guard.js under Node: %s", strings.TrimSpace(stderr.String()))

	var result formGuardResult
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &result), "decoding answer: %s", stdout.String())
	return result
}

// TestFormGuardJS_HoldsFormsUntilTakenOver runs the served static/form-guard.js, static/utils.js,
// and each takeover page script under Node against a stand-in page: every held asking form and
// data-script-submit form is stopped in capture before any other listener sees it, unheld forms
// (plain POST, GET, dialog, auto-submit sign-out, preview frame, and watched forms) are never
// touched, marking one form ready lets only that form pass, and both setUpSaveConfirmations and
// each of the eight page scripts hand their held form over once loaded.
func TestFormGuardJS_HoldsFormsUntilTakenOver(t *testing.T) {
	t.Parallel()
	got := runFormGuard(t)

	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: true,
		StoppedImmediate: true,
		OtherCaptureSaw:  false,
		FormListenerSaw:  false,
	}, got.HeldBeforeTakeover, "a held asking form submitted before takeover must be stopped before any other listener sees it")

	assert.Equal(t, []formGuardSubmitResult{
		{DefaultPrevented: true, StoppedImmediate: true, OtherCaptureSaw: false, FormListenerSaw: false},
		{DefaultPrevented: true, StoppedImmediate: true, OtherCaptureSaw: false, FormListenerSaw: false},
	}, got.HeldScriptSubmitBeforeTakeover, "every data-script-submit form submitted before takeover must be stopped before any other listener sees it")

	assert.Equal(t, []formGuardSubmitResult{
		{DefaultPrevented: false, StoppedImmediate: false, FormListenerSaw: true},
		{DefaultPrevented: false, StoppedImmediate: false, FormListenerSaw: true},
		{DefaultPrevented: false, StoppedImmediate: false, FormListenerSaw: true},
		{DefaultPrevented: false, StoppedImmediate: false, FormListenerSaw: true},
		{DefaultPrevented: false, StoppedImmediate: false, FormListenerSaw: true},
		{DefaultPrevented: false, StoppedImmediate: false, FormListenerSaw: true},
	}, got.Unheld, "plain POST, GET, dialog, auto-submit, preview frame, and watched forms must never be touched by the guard")

	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: false,
		StoppedImmediate: false,
		FormListenerSaw:  true,
	}, got.TakeoverOne.FormA, "the form marked ready must pass")
	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: true,
		StoppedImmediate: true,
		FormListenerSaw:  false,
	}, got.TakeoverOne.FormB, "another held form on the same page must stay stopped")

	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: false,
		StoppedImmediate: false,
	}, got.NonElement, "a non-element target must be ignored without throwing")

	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: true,
		StoppedImmediate: true,
	}, got.UtilsTakeover.BeforeWiring, "before setUpSaveConfirmations runs, the guard stops the asking form")
	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: true,
		StoppedImmediate: false,
	}, got.UtilsTakeover.AfterWiringAsk, "after setUpSaveConfirmations runs, the guard lets it reach the confirmation listener")
	assert.Equal(t, formGuardSubmitResult{
		DefaultPrevented: false,
		StoppedImmediate: false,
	}, got.UtilsTakeover.AfterWiringQuiet, "after setUpSaveConfirmations runs, a form with nothing to confirm submits")
	assert.Equal(t, []formGuardDialogCall{
		{ID: "confirmSave", Title: "Save?", Messages: []string{"Are you sure?"}},
	}, got.UtilsTakeover.Dialogs, "the confirmation dialog must open once the form is taken over")

	assert.True(t, got.UtilsWithoutGuard.DefaultPrevented)
	assert.Equal(t, []formGuardDialogCall{
		{ID: "confirmSave", Title: "Save?", Messages: []string{"Are you sure?"}},
	}, got.UtilsWithoutGuard.Dialogs, "setUpSaveConfirmations must still work if form-guard.js did not load")

	require.Len(t, got.PageScriptTakeovers, 10)
	for _, ps := range got.PageScriptTakeovers {
		assert.Equal(t, formGuardSubmitResult{
			DefaultPrevented: true,
			StoppedImmediate: true,
		}, ps.BeforeScript, "%s: before the page script runs, form-guard.js must stop its data-script-submit form", ps.Name)
		assert.Equal(t, formGuardSubmitResult{
			DefaultPrevented: true,
			StoppedImmediate: false,
		}, ps.AfterScript, "%s: after the page script runs, form-guard.js must let the submission reach the page script", ps.Name)
		assert.Equal(t, formGuardSubmitResult{
			DefaultPrevented: true,
			StoppedImmediate: false,
		}, ps.WithoutGuard, "%s: the page script must still work if form-guard.js did not load", ps.Name)
	}
}
