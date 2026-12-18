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

// roleNewRun drives static/pages/role-new.js under Node against a minimal stand-in of the New
// role form: the three Start from radio buttons, the identifier and description inputs, and the
// included permissions container and list.
const roleNewRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const answers = request.cases.map(function (c) {
    function textNode(value) { return { text: String(value) }; }
    function makeEl(tag) {
      const el = {
        tagName: tag.toUpperCase(),
        className: "",
        dir: "",
        hidden: false,
        value: "",
        checked: false,
        defaultChecked: false,
        dataset: {},
        childNodes: [],
        listeners: {},
        appendChild: function (child) { el.childNodes.push(child); return child; },
        replaceChildren: function () {
          el.childNodes = [];
          for (let i = 0; i < arguments.length; i++) { el.childNodes.push(arguments[i]); }
        },
        addEventListener: function (type, fn) {
          (el.listeners[type] = el.listeners[type] || []).push(fn);
        },
        fire: function (type) {
          (el.listeners[type] || []).forEach(function (fn) { fn({ target: el }); });
        }
      };
      Object.defineProperty(el, "textContent", {
        get: function () { return el.childNodes.map(function (n) { return n.tagName ? n.textContent : n.text; }).join(""); },
        set: function (v) { el.childNodes = v === "" ? [] : [textNode(v)]; }
      });
      return el;
    }
    function markup(n) {
      if (!n.tagName) { return n.text.replace(/&/g, "&amp;").replace(/</g, "&lt;"); }
      const tag = n.tagName.toLowerCase();
      return "<" + tag + (n.dir ? ' dir="' + n.dir + '"' : "") + ">" +
        n.childNodes.map(markup).join("") + "</" + tag + ">";
    }

    const defaultPreset = c.defaultPreset !== undefined ? c.defaultPreset : c.initialPreset;
    const radios = [
      Object.assign(makeEl("input"), {
        id: "presetEmpty", value: "",
        defaultChecked: defaultPreset === "", checked: c.initialPreset === "",
        dataset: { presetIdentifier: "", presetDescription: "", presetPermissions: "" }
      }),
      Object.assign(makeEl("input"), {
        id: "presetUserSupport", value: "user-support",
        defaultChecked: defaultPreset === "user-support", checked: c.initialPreset === "user-support",
        dataset: {
          presetIdentifier: "user-support",
          presetDescription: "Help users with passwords, two-factor authentication and sessions.",
          presetPermissions: "authserver:support-users"
        }
      }),
      Object.assign(makeEl("input"), {
        id: "presetAccessManager", value: "access-manager",
        defaultChecked: defaultPreset === "access-manager", checked: c.initialPreset === "access-manager",
        dataset: {
          presetIdentifier: "access-manager",
          presetDescription: "Read users, grant permissions and roles, and manage group membership.",
          presetPermissions: "authserver:grant-permissions authserver:read-users"
        }
      })
    ];
    const identifier = Object.assign(makeEl("input"), { id: "roleIdentifier", value: c.initialIdentifier || "" });
    const description = Object.assign(makeEl("textarea"), { id: "description", value: c.initialDescription || "" });
    const permBox = Object.assign(makeEl("div"), { id: "presetPermissions", hidden: true });
    const permList = Object.assign(makeEl("ul"), { id: "presetPermissionsList" });
    const byId = {
      presetEmpty: radios[0],
      presetUserSupport: radios[1],
      presetAccessManager: radios[2],
      roleIdentifier: identifier,
      description: description,
      presetPermissions: permBox,
      presetPermissionsList: permList
    };
    const windowListeners = {};
    const snaps = [];
    function snap() {
      const checked = radios.find(function (r) { return r.checked; });
      snaps.push({
        preset: checked ? checked.value : "",
        identifier: identifier.value,
        description: description.value,
        permissionsHidden: permBox.hidden,
        permissionsMarkup: permList.childNodes.map(markup)
      });
    }
    function selectPreset(value) {
      radios.forEach(function (r) { r.checked = (r.value === value); });
      const chosen = radios.find(function (r) { return r.value === value; });
      if (chosen) { chosen.fire("change"); }
    }
    function fireWindow(type) {
      (windowListeners[type] || []).forEach(function (fn) { fn({ persisted: true }); });
    }

    const context = {
      window: {
        addEventListener: function (type, fn) {
          (windowListeners[type] = windowListeners[type] || []).push(fn);
        }
      },
      document: {
        documentElement: { lang: c.lang || "en", dir: c.dir || "ltr", dataset: { catalogLang: c.lang || "en" } },
        getElementById: function (id) { return byId[id] || null; },
        querySelectorAll: function (sel) {
          if (sel === 'input[name="preset"]') { return radios; }
          return [];
        },
        createElement: makeEl,
        addEventListener: function () {}
      },
      selectPreset: selectPreset,
      fireWindow: fireWindow,
      identifier: identifier,
      description: description,
      radios: radios,
      snap: snap
    };
    vm.createContext(context);
    try {
      vm.runInContext(request.utils, context, { filename: "utils.js" });
      vm.runInContext(request.script, context, { filename: "role-new.js" });
      vm.runInContext(c.steps, context, { filename: "steps.js" });
      return { snaps: snaps };
    } catch (err) {
      return { error: String(err && err.stack || err) };
    }
  });
  process.stdout.write(JSON.stringify(answers));
});
`

type roleNewSnap struct {
	Preset            string   `json:"preset"`
	Identifier        string   `json:"identifier"`
	Description       string   `json:"description"`
	PermissionsHidden bool     `json:"permissionsHidden"`
	PermissionsMarkup []string `json:"permissionsMarkup"`
}

func TestRoleNewJS_SuggestionsSwitchingClearingAndRestoringEdits(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH to run page-script tests")
	utils, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	script, err := fs.ReadFile(StaticFS(), "pages/role-new.js")
	require.NoError(t, err)

	cases := []map[string]any{
		{
			"name":               "fresh form: select User support, switch to Access manager, return to Empty",
			"initialPreset":      "",
			"initialIdentifier":  "",
			"initialDescription": "",
			"steps": `
snap();
selectPreset("user-support");
snap();
selectPreset("access-manager");
snap();
selectPreset("");
snap();
`,
		},
		{
			"name":               "edited identifier is preserved across preset switches and clearing, while untouched description updates",
			"initialPreset":      "",
			"initialIdentifier":  "",
			"initialDescription": "",
			"steps": `
selectPreset("user-support");
identifier.value = "helpdesk-tier-1";
selectPreset("access-manager");
snap();
selectPreset("");
snap();
`,
		},
		{
			"name":               "redraw and browser pageshow restoration preserve edited fields and sync visible permissions",
			"initialPreset":      "access-manager",
			"initialIdentifier":  "emea-access-manager",
			"initialDescription": "EMEA access managers",
			"dir":                "rtl",
			"lang":               "ar",
			"steps": `
snap();
// Simulate browser bfcache restoring a different checked radio beside edited fields.
radios[0].checked = false;
radios[1].checked = true;
radios[2].checked = false;
fireWindow("pageshow");
snap();
`,
		},
		{
			"name":               "preset chosen before deferred script runs suggests both fields",
			"defaultPreset":      "",
			"initialPreset":      "user-support",
			"initialIdentifier":  "",
			"initialDescription": "",
			"steps":              "snap();",
		},
		{
			"name":               "restored preset beside custom fields before script runs keeps custom values",
			"defaultPreset":      "",
			"initialPreset":      "user-support",
			"initialIdentifier":  "helpdesk-tier-1",
			"initialDescription": "Tier 1 support",
			"steps":              "snap();",
		},
		{
			"name":               "refused redraw of server-checked preset keeps cleared fields empty",
			"defaultPreset":      "user-support",
			"initialPreset":      "user-support",
			"initialIdentifier":  "helpdesk-tier-1",
			"initialDescription": "",
			"steps":              "snap();",
		},
		{
			"name":               "multiline custom description in textarea survives preset switches and clearing",
			"initialPreset":      "",
			"initialIdentifier":  "",
			"initialDescription": "",
			"steps": `
selectPreset("user-support");
description.value = "Tier 1\nTier 2";
selectPreset("access-manager");
snap();
selectPreset("");
snap();
`,
		},
	}

	program := filepath.Join(t.TempDir(), "role-new-test.js")
	require.NoError(t, os.WriteFile(program, []byte(roleNewRun), 0o600))
	payload, err := json.Marshal(map[string]any{
		"utils":  string(utils),
		"script": string(script),
		"cases":  cases,
	})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), "running role-new.js under Node: %s", strings.TrimSpace(stderr.String()))

	var answers []struct {
		Snaps []roleNewSnap `json:"snaps"`
		Error string        `json:"error"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &answers), stdout.String())
	require.Len(t, answers, len(cases))
	for i, a := range answers {
		require.Empty(t, a.Error, "case %d", i)
	}

	// Case 0: fresh -> User support -> Access manager -> Empty.
	require.Len(t, answers[0].Snaps, 4)
	assert.Equal(t, roleNewSnap{
		Preset:            "",
		Identifier:        "",
		Description:       "",
		PermissionsHidden: true,
		PermissionsMarkup: []string{},
	}, answers[0].Snaps[0])
	assert.Equal(t, roleNewSnap{
		Preset:            "user-support",
		Identifier:        "user-support",
		Description:       "Help users with passwords, two-factor authentication and sessions.",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:support-users</bdi></li>`,
		},
	}, answers[0].Snaps[1])
	assert.Equal(t, roleNewSnap{
		Preset:            "access-manager",
		Identifier:        "access-manager",
		Description:       "Read users, grant permissions and roles, and manage group membership.",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:grant-permissions</bdi></li>`,
			`<li><bdi dir="ltr">authserver:read-users</bdi></li>`,
		},
	}, answers[0].Snaps[2])
	assert.Equal(t, roleNewSnap{
		Preset:            "",
		Identifier:        "",
		Description:       "",
		PermissionsHidden: true,
		PermissionsMarkup: []string{},
	}, answers[0].Snaps[3])

	// Case 1: edited identifier kept across switches and clearing; untouched description follows.
	require.Len(t, answers[1].Snaps, 2)
	assert.Equal(t, roleNewSnap{
		Preset:            "access-manager",
		Identifier:        "helpdesk-tier-1",
		Description:       "Read users, grant permissions and roles, and manage group membership.",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:grant-permissions</bdi></li>`,
			`<li><bdi dir="ltr">authserver:read-users</bdi></li>`,
		},
	}, answers[1].Snaps[0])
	assert.Equal(t, roleNewSnap{
		Preset:            "",
		Identifier:        "helpdesk-tier-1",
		Description:       "",
		PermissionsHidden: true,
		PermissionsMarkup: []string{},
	}, answers[1].Snaps[1])

	// Case 2: redraw and pageshow preserve edits and sync permissions with dir="ltr" in RTL page.
	require.Len(t, answers[2].Snaps, 2)
	assert.Equal(t, roleNewSnap{
		Preset:            "access-manager",
		Identifier:        "emea-access-manager",
		Description:       "EMEA access managers",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:grant-permissions</bdi></li>`,
			`<li><bdi dir="ltr">authserver:read-users</bdi></li>`,
		},
	}, answers[2].Snaps[0])
	assert.Equal(t, roleNewSnap{
		Preset:            "user-support",
		Identifier:        "emea-access-manager",
		Description:       "EMEA access managers",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:support-users</bdi></li>`,
		},
	}, answers[2].Snaps[1])

	// Case 3: server drew Empty, user chose User support before deferred script ran.
	require.Len(t, answers[3].Snaps, 1)
	assert.Equal(t, roleNewSnap{
		Preset:            "user-support",
		Identifier:        "user-support",
		Description:       "Help users with passwords, two-factor authentication and sessions.",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:support-users</bdi></li>`,
		},
	}, answers[3].Snaps[0])

	// Case 4: server drew Empty, browser restored User support beside custom fields.
	require.Len(t, answers[4].Snaps, 1)
	assert.Equal(t, roleNewSnap{
		Preset:            "user-support",
		Identifier:        "helpdesk-tier-1",
		Description:       "Tier 1 support",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:support-users</bdi></li>`,
		},
	}, answers[4].Snaps[0])

	// Case 5: refused redraw where server drew User support with cleared description keeps it empty.
	require.Len(t, answers[5].Snaps, 1)
	assert.Equal(t, roleNewSnap{
		Preset:            "user-support",
		Identifier:        "helpdesk-tier-1",
		Description:       "",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:support-users</bdi></li>`,
		},
	}, answers[5].Snaps[0])

	// Case 6: multiline custom description in textarea survives preset switches and clearing while untouched identifier follows.
	require.Len(t, answers[6].Snaps, 2)
	assert.Equal(t, roleNewSnap{
		Preset:            "access-manager",
		Identifier:        "access-manager",
		Description:       "Tier 1\nTier 2",
		PermissionsHidden: false,
		PermissionsMarkup: []string{
			`<li><bdi dir="ltr">authserver:grant-permissions</bdi></li>`,
			`<li><bdi dir="ltr">authserver:read-users</bdi></li>`,
		},
	}, answers[6].Snaps[0])
	assert.Equal(t, roleNewSnap{
		Preset:            "",
		Identifier:        "",
		Description:       "Tier 1\nTier 2",
		PermissionsHidden: true,
		PermissionsMarkup: []string{},
	}, answers[6].Snaps[1])
}
