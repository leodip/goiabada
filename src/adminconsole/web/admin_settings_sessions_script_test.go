package web

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sessionsScriptRun loads utils.js and pages/admin-settings-sessions.js under Node against a
// minimal DOM stand-in for the Sessions form: the three keepSignedIn radios, the four exact
// duration fields (amount inputs, unit selects, hidden unit inputs, bounds), the group explanation
// paragraphs, the inactive badge, and the equal-limits note (#1204 decision 8).
const sessionsScriptRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const results = [];
  request.cases.forEach(function (c) {
    const formListeners = {};
    const windowListeners = {};
    const byId = {};

    const form = {
      dataset: Object.assign({
        sessionsForm: "",
        regularWhoConditional: "Regular conditional",
        regularWhoAsk: "Regular ask",
        regularWhoAlways: "Regular always",
        regularWhoNever: "Regular never",
        keepWhoConditional: "Keep conditional",
        keepWhoAsk: "Keep ask",
        keepWhoAlways: "Keep always",
        keepWhoNever: "Keep never",
        equalLimitsActive: "Equal active"
      }, c.formDataset || {}),
      addEventListener: function (type, fn) { (formListeners[type] = formListeners[type] || []).push(fn); },
      fire: function (type) { (formListeners[type] || []).forEach(function (fn) { fn(); }); },
      querySelector: function (sel) {
        if (sel === 'input[name="keepSignedIn"]:checked') {
          return radios.find(function (r) { return r.checked; }) || null;
        }
        return null;
      },
      querySelectorAll: function (sel) {
        if (sel === 'input[name="keepSignedIn"]') return radios;
        return [];
      }
    };

    const radios = ["always", "ask", "never"].map(function (val) {
      return {
        type: "radio",
        name: "keepSignedIn",
        value: val,
        checked: c.mode === val,
        disabled: false
      };
    });

    const durationNames = [
      "userSessionIdleTimeout",
      "userSessionMaxLifetime",
      "keepSignedInIdleTimeout",
      "keepSignedInMaxLifetime"
    ];
    const fields = {};
    durationNames.forEach(function (base) {
      const init = c.fields[base];
      const amountEl = {
        id: base + "Amount",
        value: init.amount,
        disabled: false
      };
      const selectEl = {
        id: base + "Unit",
        value: init.unit,
        disabled: false
      };
      const hiddenEl = {
        value: init.unit
      };
      const container = {
        dataset: {
          durationAmountId: base + "Amount",
          durationUnitId: base + "Unit",
          durationMin: init.min || "1",
          durationMax: init.max || "160000000"
        },
        querySelector: function (sel) {
          if (sel === "[data-duration-unit-select]") return selectEl;
          if (sel === "[data-duration-unit-input]") return hiddenEl;
          return null;
        }
      };
      fields[base] = { container: container, amount: amountEl, select: selectEl, hidden: hiddenEl };
      byId[base + "Amount"] = amountEl;
      byId[base + "Unit"] = selectEl;
    });

    function makeLiveEl(id, initialText, initialHidden) {
      let text = initialText;
      let hidden = initialHidden;
      const el = {
        id: id,
        textWrites: 0,
        hiddenWrites: 0,
        get textContent() { return text; },
        set textContent(v) { el.textWrites++; text = v; },
        get hidden() { return hidden; },
        set hidden(v) { el.hiddenWrites++; hidden = v; }
      };
      return el;
    }

    const regularWho = makeLiveEl("regularSessionsWho", "Regular conditional", false);
    const keepWho = makeLiveEl("keepSignedInSessionsWho", "Keep conditional", false);
    const inactiveBadge = makeLiveEl("keepSignedInInactiveBadge", "", true);
    const equalNote = makeLiveEl("sessionEqualLimitsNote", "Equal conditional", false);
    const keepGroup = { id: "keepSignedInSessionsGroup", disabled: false };
    byId[regularWho.id] = regularWho;
    byId[keepWho.id] = keepWho;
    byId[inactiveBadge.id] = inactiveBadge;
    byId[equalNote.id] = equalNote;
    byId[keepGroup.id] = keepGroup;

    const ctx = {
      document: {
        documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
        getElementById: function (id) { return byId[id] || null; },
        querySelector: function (sel) {
          if (sel === "form[data-sessions-form]") return form;
          if (sel === '[data-duration-field][data-duration-amount-id="userSessionIdleTimeoutAmount"]') return fields.userSessionIdleTimeout.container;
          if (sel === '[data-duration-field][data-duration-amount-id="userSessionMaxLifetimeAmount"]') return fields.userSessionMaxLifetime.container;
          if (sel === '[data-duration-field][data-duration-amount-id="keepSignedInIdleTimeoutAmount"]') return fields.keepSignedInIdleTimeout.container;
          if (sel === '[data-duration-field][data-duration-amount-id="keepSignedInMaxLifetimeAmount"]') return fields.keepSignedInMaxLifetime.container;
          return null;
        }
      },
      window: {
        addEventListener: function (type, fn) { (windowListeners[type] = windowListeners[type] || []).push(fn); }
      }
    };

    const snapshot = function () {
      const vals = {};
      durationNames.forEach(function (base) {
        vals[base] = fields[base].amount.value + ":" + fields[base].select.value;
      });
      return {
        regularWho: regularWho.textContent,
        keepWho: keepWho.textContent,
        inactiveBadgeHidden: inactiveBadge.hidden,
        equalNoteText: equalNote.textContent,
        equalNoteHidden: equalNote.hidden,
        regularWhoWrites: regularWho.textWrites,
        keepWhoWrites: keepWho.textWrites,
        equalNoteWrites: equalNote.textWrites,
        equalNoteHiddenWrites: equalNote.hiddenWrites,
        keepGroupDisabled: keepGroup.disabled,
        keepInputsDisabled: fields.keepSignedInIdleTimeout.amount.disabled || fields.keepSignedInMaxLifetime.amount.disabled,
        values: vals
      };
    };

    const resetWrites = function () {
      regularWho.textWrites = 0;
      keepWho.textWrites = 0;
      inactiveBadge.hiddenWrites = 0;
      equalNote.textWrites = 0;
      equalNote.hiddenWrites = 0;
    };

    vm.createContext(ctx);
    vm.runInContext(request.utils, ctx, { filename: "utils.js" });
    vm.runInContext(request.script, ctx, { filename: "admin-settings-sessions.js" });
    const steps = [Object.assign({ step: "load" }, snapshot())];
    (c.actions || []).forEach(function (a) {
      resetWrites();
      if (a.type === "mode") {
        radios.forEach(function (r) { r.checked = r.value === a.mode; });
        form.fire("change");
      } else if (a.type === "unrelatedInput") {
        form.fire("input");
        form.fire("change");
      } else if (a.type === "setField") {
        fields[a.field].amount.value = a.amount;
        if (a.unit !== undefined) {
          fields[a.field].select.value = a.unit;
          fields[a.field].hidden.value = a.unit;
        }
        form.fire(a.event || "input");
      } else if (a.type === "pageshow") {
        if (a.mode !== undefined) {
          radios.forEach(function (r) { r.checked = r.value === a.mode; });
        }
        if (a.fields) {
          Object.keys(a.fields).forEach(function (base) {
            fields[base].amount.value = a.fields[base].amount;
            fields[base].select.value = a.fields[base].unit;
            fields[base].hidden.value = a.fields[base].unit;
          });
        }
        (windowListeners.pageshow || []).forEach(function (fn) { fn(); });
      }
      steps.push(Object.assign({ step: a.name }, snapshot()));
    });
    results.push({ name: c.name, steps: steps });
  });
  process.stdout.write(JSON.stringify(results));
});
`

func TestAdminSettingsSessionsJS_ModesInactiveAndEqualLimits(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	script, err := staticFS.ReadFile("static/pages/admin-settings-sessions.js")
	require.NoError(t, err, "admin-settings-sessions.js must exist")

	type fieldInit struct {
		Amount string `json:"amount"`
		Unit   string `json:"unit"`
		Min    string `json:"min,omitempty"`
		Max    string `json:"max,omitempty"`
	}
	type action struct {
		Name   string               `json:"name"`
		Type   string               `json:"type"`
		Mode   string               `json:"mode,omitempty"`
		Field  string               `json:"field,omitempty"`
		Amount string               `json:"amount,omitempty"`
		Unit   string               `json:"unit,omitempty"`
		Event  string               `json:"event,omitempty"`
		Fields map[string]fieldInit `json:"fields,omitempty"`
	}
	type testCase struct {
		Name    string               `json:"name"`
		Mode    string               `json:"mode"`
		Fields  map[string]fieldInit `json:"fields"`
		Actions []action             `json:"actions,omitempty"`
	}
	type snap struct {
		Step                  string            `json:"step"`
		RegularWho            string            `json:"regularWho"`
		KeepWho               string            `json:"keepWho"`
		InactiveBadgeHidden   bool              `json:"inactiveBadgeHidden"`
		EqualNoteText         string            `json:"equalNoteText"`
		EqualNoteHidden       bool              `json:"equalNoteHidden"`
		RegularWhoWrites      int               `json:"regularWhoWrites"`
		KeepWhoWrites         int               `json:"keepWhoWrites"`
		EqualNoteWrites       int               `json:"equalNoteWrites"`
		EqualNoteHiddenWrites int               `json:"equalNoteHiddenWrites"`
		KeepGroupDisabled     bool              `json:"keepGroupDisabled"`
		KeepInputsDisabled    bool              `json:"keepInputsDisabled"`
		Values                map[string]string `json:"values"`
	}

	cases := []testCase{
		{
			Name: "fresh defaults under ask, then mode switches keep drafts untouched and mark second group inactive",
			Mode: "ask",
			Fields: map[string]fieldInit{
				"userSessionIdleTimeout":  {Amount: "2", Unit: "hours"},
				"userSessionMaxLifetime":  {Amount: "1", Unit: "days"},
				"keepSignedInIdleTimeout": {Amount: "7", Unit: "days"},
				"keepSignedInMaxLifetime": {Amount: "30", Unit: "days"},
			},
			Actions: []action{
				{Name: "unrelated input does not rewrite unchanged live regions", Type: "unrelatedInput"},
				{Name: "switch to always", Type: "mode", Mode: "always"},
				{Name: "edit inactive kept idle draft", Type: "setField", Field: "keepSignedInIdleTimeout", Amount: "3", Unit: "days"},
				{Name: "switch to never keeps draft", Type: "mode", Mode: "never"},
				{Name: "switch back to ask restores active with draft intact", Type: "mode", Mode: "ask"},
			},
		},
		{
			Name: "equal pairs across different units, partial match, invalid input, and mode suppression",
			Mode: "ask",
			Fields: map[string]fieldInit{
				"userSessionIdleTimeout":  {Amount: "30", Unit: "minutes"},
				"userSessionMaxLifetime":  {Amount: "4", Unit: "hours"},
				"keepSignedInIdleTimeout": {Amount: "30", Unit: "minutes"},
				"keepSignedInMaxLifetime": {Amount: "4", Unit: "hours"},
			},
			Actions: []action{
				{Name: "convert to different units with equal elapsed seconds (2h/1d vs 120m/24h)", Type: "setField", Field: "userSessionIdleTimeout", Amount: "2", Unit: "hours"},
				{Name: "set regular max 1 day", Type: "setField", Field: "userSessionMaxLifetime", Amount: "1", Unit: "days"},
				{Name: "set kept idle 120 minutes (partial match only)", Type: "setField", Field: "keepSignedInIdleTimeout", Amount: "120", Unit: "minutes"},
				{Name: "set kept max 24 hours via durationchange (full equal match)", Type: "setField", Field: "keepSignedInMaxLifetime", Amount: "24", Unit: "hours", Event: "durationchange"},
				{Name: "switching to always hides equal note and marks inactive", Type: "mode", Mode: "always"},
				{Name: "switching back to ask restores equal note", Type: "mode", Mode: "ask"},
				{Name: "invalid draft hides equal note", Type: "setField", Field: "userSessionIdleTimeout", Amount: "abc", Unit: "hours"},
				{Name: "zero draft hides equal note", Type: "setField", Field: "userSessionIdleTimeout", Amount: "0", Unit: "hours"},
				{Name: "overflow draft hides equal note", Type: "setField", Field: "userSessionIdleTimeout", Amount: "62", Unit: "months"},
				{Name: "pageshow restores equal 1 month vs 30 days", Type: "pageshow", Mode: "ask", Fields: map[string]fieldInit{
					"userSessionIdleTimeout":  {Amount: "7", Unit: "days"},
					"userSessionMaxLifetime":  {Amount: "30", Unit: "days"},
					"keepSignedInIdleTimeout": {Amount: "1", Unit: "weeks"},
					"keepSignedInMaxLifetime": {Amount: "1", Unit: "months"},
				}},
				{Name: "equal but inverted pairs (idle > max: 48h/1d vs 2d/1d) hide equal note", Type: "pageshow", Mode: "ask", Fields: map[string]fieldInit{
					"userSessionIdleTimeout":  {Amount: "48", Unit: "hours"},
					"userSessionMaxLifetime":  {Amount: "1", Unit: "days"},
					"keepSignedInIdleTimeout": {Amount: "2", Unit: "days"},
					"keepSignedInMaxLifetime": {Amount: "1", Unit: "days"},
				}},
				{Name: "valid equality boundary (idle == max: 1d/1d vs 24h/1440m) shows equal note", Type: "pageshow", Mode: "ask", Fields: map[string]fieldInit{
					"userSessionIdleTimeout":  {Amount: "1", Unit: "days"},
					"userSessionMaxLifetime":  {Amount: "1", Unit: "days"},
					"keepSignedInIdleTimeout": {Amount: "24", Unit: "hours"},
					"keepSignedInMaxLifetime": {Amount: "1440", Unit: "minutes"},
				}},
			},
		},
		{
			Name: "no mode checked on refused form keeps conditional wording and hides badge and equal note",
			Mode: "",
			Fields: map[string]fieldInit{
				"userSessionIdleTimeout":  {Amount: "2", Unit: "hours"},
				"userSessionMaxLifetime":  {Amount: "1", Unit: "days"},
				"keepSignedInIdleTimeout": {Amount: "2", Unit: "hours"},
				"keepSignedInMaxLifetime": {Amount: "1", Unit: "days"},
			},
		},
	}

	payload, err := json.Marshal(map[string]any{"utils": utilsJS(t), "script": string(script), "cases": cases})
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), node, "-e", sessionsScriptRun)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	var got []struct {
		Name  string `json:"name"`
		Steps []snap `json:"steps"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got))
	require.Len(t, got, len(cases))

	// Case 0: fresh defaults and mode switches.
	s0 := got[0].Steps
	require.Len(t, s0, 6)
	assert.Equal(t, "Regular ask", s0[0].RegularWho)
	assert.Equal(t, "Keep ask", s0[0].KeepWho)
	assert.True(t, s0[0].InactiveBadgeHidden)
	assert.True(t, s0[0].EqualNoteHidden)
	// Unrelated input (e.g. session cap) does not replace live descriptions or equal note.
	assert.Equal(t, 0, s0[1].RegularWhoWrites)
	assert.Equal(t, 0, s0[1].KeepWhoWrites)
	assert.Equal(t, 0, s0[1].EqualNoteWrites)
	assert.Equal(t, 0, s0[1].EqualNoteHiddenWrites)
	// Switch to always: inactive badge shown, group stays enabled, drafts unchanged.
	assert.Equal(t, "Regular always", s0[2].RegularWho)
	assert.Equal(t, "Keep always", s0[2].KeepWho)
	assert.False(t, s0[2].InactiveBadgeHidden)
	assert.False(t, s0[2].KeepGroupDisabled)
	assert.False(t, s0[2].KeepInputsDisabled)
	assert.Equal(t, "7:days", s0[2].Values["keepSignedInIdleTimeout"])
	// Editing an inactive duration does not rewrite unchanged live descriptions.
	assert.Equal(t, 0, s0[3].RegularWhoWrites)
	assert.Equal(t, 0, s0[3].KeepWhoWrites)
	assert.Equal(t, 0, s0[3].EqualNoteWrites)
	// Edit kept idle under always, switch to never, switch back to ask: draft survives all switches.
	assert.Equal(t, "Regular never", s0[4].RegularWho)
	assert.Equal(t, "Keep never", s0[4].KeepWho)
	assert.False(t, s0[4].InactiveBadgeHidden)
	assert.Equal(t, "3:days", s0[4].Values["keepSignedInIdleTimeout"])
	assert.Equal(t, "Regular ask", s0[5].RegularWho)
	assert.Equal(t, "Keep ask", s0[5].KeepWho)
	assert.True(t, s0[5].InactiveBadgeHidden)
	assert.Equal(t, "3:days", s0[5].Values["keepSignedInIdleTimeout"])

	// Case 1: equal limits across units, partial, invalid, mode suppression, pageshow.
	s1 := got[1].Steps
	require.Len(t, s1, 13)
	assert.False(t, s1[0].EqualNoteHidden, "migrated equal 30m/4h shows equal note")
	assert.Equal(t, "Equal active", s1[0].EqualNoteText)
	assert.True(t, s1[1].EqualNoteHidden, "unequal hides equal note")
	assert.True(t, s1[3].EqualNoteHidden, "partial match (idle only) hides equal note")
	assert.False(t, s1[4].EqualNoteHidden, "2h/1d == 120m/24h shows equal note")
	assert.True(t, s1[5].EqualNoteHidden, "always suppresses equal note even when pairs match")
	assert.False(t, s1[5].InactiveBadgeHidden)
	assert.False(t, s1[6].EqualNoteHidden, "returning to ask restores equal note")
	assert.True(t, s1[7].EqualNoteHidden, "malformed draft hides equal note")
	assert.True(t, s1[8].EqualNoteHidden, "zero draft hides equal note")
	assert.True(t, s1[9].EqualNoteHidden, "above-max overflow draft hides equal note")
	assert.False(t, s1[10].EqualNoteHidden, "pageshow restores equal 7d/30d == 1w/1m")
	assert.True(t, s1[11].EqualNoteHidden, "equal but inverted pairs (idle > max) hide equal note")
	assert.Empty(t, s1[11].EqualNoteText)
	assert.False(t, s1[12].EqualNoteHidden, "valid equality boundary (idle == max) shows equal note")
	assert.Equal(t, "Equal active", s1[12].EqualNoteText)

	// Case 2: empty mode on refused form.
	s2 := got[2].Steps
	require.Len(t, s2, 1)
	assert.Equal(t, "Regular conditional", s2[0].RegularWho)
	assert.Equal(t, "Keep conditional", s2[0].KeepWho)
	assert.True(t, s2[0].InactiveBadgeHidden)
	assert.True(t, s2[0].EqualNoteHidden)
}
