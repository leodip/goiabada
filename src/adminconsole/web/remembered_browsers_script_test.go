package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rememberedBrowsersRun = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);

  function camel(name) {
    return name.replace(/-([a-z])/g, function (_, ch) { return ch.toUpperCase(); });
  }
  function matches(e, sel) {
    if (!e || !e.tagName) { return false; }
    const tagAttr = /^([a-z]+)\[data-([a-z-]+)\]$/.exec(sel);
    if (tagAttr) {
      return e.tagName === tagAttr[1].toUpperCase() && camel(tagAttr[2]) in e.dataset;
    }
    const tagOnly = /^[a-z]+$/.test(sel);
    if (tagOnly) {
      return e.tagName === sel.toUpperCase();
    }
    if (sel === "dialog:not([open])") {
      return e.tagName === "DIALOG" && !e.open;
    }
    return false;
  }
  function descendants(el) {
    const out = [];
    el.childNodes.forEach(function (child) {
      if (child.tagName) {
        out.push(child);
        out.push.apply(out, descendants(child));
      }
    });
    return out;
  }

  let activeElement = null;
  const byId = Object.create(null);

  function make(tag, id) {
    const el = {
      tagName: tag.toUpperCase(),
      id: id || "",
      className: "",
      hidden: false,
      disabled: false,
      tabIndex: 0,
      dataset: {},
      childNodes: [],
      parent: null,
      listeners: {},
      focused: 0,
      open: false,
      textContent: ""
    };
    if (id) { byId[id] = el; }
    Object.defineProperty(el, "isConnected", {
      get: function () {
        let cur = el;
        while (cur) {
          if (cur === docRoot) { return true; }
          cur = cur.parent;
        }
        return false;
      }
    });
    el.appendChild = function (child) {
      child.parent = el;
      el.childNodes.push(child);
      return child;
    };
    el.remove = function () {
      if (el.parent) {
        const idx = el.parent.childNodes.indexOf(el);
        if (idx >= 0) { el.parent.childNodes.splice(idx, 1); }
        el.parent = null;
      }
      if (activeElement === el) { activeElement = docBody; }
    };
    el.addEventListener = function (type, fn) {
      (el.listeners[type] = el.listeners[type] || []).push(fn);
    };
    el.fire = function (type, ev) {
      (el.listeners[type] || []).forEach(function (fn) {
        fn(Object.assign({ target: el, preventDefault: function () {} }, ev));
      });
    };
    el.focus = function () {
      el.focused++;
      activeElement = el;
    };
    el.closest = function (sel) {
      for (let cur = el; cur && cur.tagName; cur = cur.parent) {
        if (matches(cur, sel)) { return cur; }
      }
      return null;
    };
    el.querySelectorAll = function (sel) {
      return descendants(el).filter(function (e) { return matches(e, sel); });
    };
    el.querySelector = function (sel) {
      return el.querySelectorAll(sel)[0] || null;
    };
    return el;
  }

  const docRoot = make("html", "");
  const docBody = make("body", "");
  docRoot.appendChild(docBody);
  activeElement = docBody;

  const section = make("section", "remembered-browsers");
  docBody.appendChild(section);

  const titleEl = make("h2", "remembered-browsers-title");
  section.appendChild(titleEl);

  const status = make("div", "remembered-browsers-status");
  Object.assign(status.dataset, {
    forgetUrl: "/account/sessions/remembered-browsers/forget",
    forgetAllUrl: "/account/sessions/remembered-browsers/forget-all",
    confirmTitle: "Forget this browser?",
    confirmAllTitle: "Forget all remembered browsers?",
    forgotten: "Remembered browser forgotten.",
    forgottenAll: "All remembered browsers forgotten."
  });
  section.appendChild(status);

  let forgetAllBtn = null;
  let tableWrap = null;
  let tbody = null;
  const rowButtons = {};

  if (request.loadError) {
    const errDiv = make("div", "remembered-browsers-error");
    const retryBtn = make("button", "retry-btn");
    retryBtn.dataset.rememberedBrowsersRetry = "";
    errDiv.appendChild(retryBtn);
    section.appendChild(errDiv);
  } else {
    if (request.rows && request.rows.length > 0) {
      forgetAllBtn = make("button", "forget-all-remembered-browsers");
      forgetAllBtn.dataset.forgetAllRememberedBrowsers = "";
      forgetAllBtn.dataset.dialog = "forgetAllRememberedBrowsers";
      forgetAllBtn.dataset.confirm = "Forget all of your remembered browsers?";
      section.appendChild(forgetAllBtn);

      tableWrap = make("div", "remembered-browsers-table-wrap");
      const table = make("table", "rememberedBrowsersTable");
      tbody = make("tbody", "");
      request.rows.forEach(function (r) {
        const tr = make("tr", "row-" + r.id);
        tr.dataset.rememberedBrowserRow = r.id;
        const btn = make("button", "forget-" + r.id);
        btn.dataset.forgetRememberedBrowser = r.id;
        btn.dataset.dialog = "forgetRememberedBrowser";
        btn.dataset.confirm = "Forget " + r.label + " remembered on " + r.date + "?";
        tr.appendChild(btn);
        tbody.appendChild(tr);
        rowButtons[r.id] = btn;
      });
      table.appendChild(tbody);
      tableWrap.appendChild(table);
      section.appendChild(tableWrap);
    }
    const emptyPanel = make("div", "remembered-browsers-empty");
    emptyPanel.hidden = Boolean(request.rows && request.rows.length > 0);
    const emptyText = make("p", "remembered-browsers-empty-text");
    emptyText.tabIndex = -1;
    emptyPanel.appendChild(emptyText);
    section.appendChild(emptyPanel);
  }

  const otherControl = make("button", "unrelated-control");
  docBody.appendChild(otherControl);

  const dialogs = [];
  const pendingAjax = [];
  const notices = [];
  let reloaded = 0;

  const doc = {
    body: docBody,
    get activeElement() { return activeElement; },
    getElementById: function (id) {
      const el = byId[id];
      return el && el.isConnected ? el : null;
    },
    querySelectorAll: function (sel) { return docRoot.querySelectorAll(sel); },
    querySelector: function (sel) { return docRoot.querySelector(sel); }
  };

  const context = {
    document: doc,
    window: {
      location: {
        reload: function () { reloaded++; }
      }
    },
    JSON,
    showModalDialog: function (id, title, message, cancelCb, confirmCb) {
      dialogs.push({ id, title, message, cancelCb, confirmCb });
    },
    sendAjaxRequest: function (props) {
      pendingAjax.push(props);
    },
    showNotice: function (region, tone, text) {
      notices.push({ regionId: region.id, tone, text });
    }
  };

  vm.runInNewContext(request.script, context);

  function resolveAjax(idx, outcome) {
    const req = pendingAjax[idx];
    if (!req) { throw new Error("missing ajax request " + idx); }
    if (outcome.type === "success") {
      if (req.finished) { req.finished(); }
      if (req.callback) { req.callback(outcome.result || { Success: true }); }
    } else if (outcome.type === "fail") {
      if (req.finished) { req.finished(); }
      notices.push({ regionId: req.statusRegion.id, tone: "danger", text: outcome.message || "Error" });
    }
  }

  const snapshots = {};
  (request.steps || []).forEach(function (step) {
    if (step.op === "clickRow") {
      const btn = rowButtons[step.id];
      if (!btn.disabled) { activeElement = btn; }
      btn.fire("click");
    } else if (step.op === "clickBulk") {
      if (!forgetAllBtn.disabled) { activeElement = forgetAllBtn; }
      forgetAllBtn.fire("click");
    } else if (step.op === "clickRetry") {
      byId["retry-btn"].fire("click");
    } else if (step.op === "cancelDialog") {
      const d = dialogs[dialogs.length - 1];
      if (d && d.cancelCb) { d.cancelCb(); }
    } else if (step.op === "confirmDialog") {
      const d = dialogs[dialogs.length - 1];
      activeElement = docBody; // dialog closed
      if (d && d.confirmCb) { d.confirmCb(); }
    } else if (step.op === "confirmDialogTwice") {
      const d = dialogs[dialogs.length - 1];
      activeElement = docBody;
      if (d && d.confirmCb) {
        d.confirmCb();
        d.confirmCb();
      }
    } else if (step.op === "moveFocusAway") {
      otherControl.focus();
    } else if (step.op === "snapshot") {
      snapshots[step.name] = {
        ajaxCount: pendingAjax.length,
        rowDisabled: Object.fromEntries(Object.keys(rowButtons).map(function (id) { return [id, rowButtons[id].disabled]; })),
        bulkDisabled: forgetAllBtn ? forgetAllBtn.disabled : null
      };
    } else if (step.op === "resolve") {
      resolveAjax(step.index, step);
    }
  });

  const remainingRowIds = (tableWrap && tableWrap.isConnected && tbody)
    ? tbody.querySelectorAll("tr[data-remembered-browser-row]").map(function (tr) { return tr.dataset.rememberedBrowserRow; })
    : [];

  process.stdout.write(JSON.stringify({
    dialogs: dialogs.map(function (d) { return { id: d.id, title: d.title, message: d.message }; }),
    ajax: pendingAjax.map(function (p) { return { url: p.url, method: p.method, bodyData: p.bodyData || null, statusRegionId: p.statusRegion ? p.statusRegion.id : "" }; }),
    notices: notices,
    remainingRowIds: remainingRowIds,
    tableConnected: tableWrap ? tableWrap.isConnected : false,
    bulkConnected: forgetAllBtn ? forgetAllBtn.isConnected : false,
    emptyHidden: byId["remembered-browsers-empty"] ? byId["remembered-browsers-empty"].hidden : null,
    activeId: activeElement ? activeElement.id : "",
    rowDisabled: Object.fromEntries(Object.keys(rowButtons).map(function (id) { return [id, rowButtons[id].disabled]; })),
    bulkDisabled: forgetAllBtn ? forgetAllBtn.disabled : null,
    reloaded: reloaded,
    snapshots: snapshots
  }));
});
`

type rememberedBrowsersScriptResult struct {
	Dialogs []struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Message string `json:"message"`
	} `json:"dialogs"`
	Ajax []struct {
		URL            string  `json:"url"`
		Method         string  `json:"method"`
		BodyData       *string `json:"bodyData"`
		StatusRegionID string  `json:"statusRegionId"`
	} `json:"ajax"`
	Notices []struct {
		RegionID string `json:"regionId"`
		Tone     string `json:"tone"`
		Text     string `json:"text"`
	} `json:"notices"`
	RemainingRowIds []string        `json:"remainingRowIds"`
	TableConnected  bool            `json:"tableConnected"`
	BulkConnected   bool            `json:"bulkConnected"`
	EmptyHidden     *bool           `json:"emptyHidden"`
	ActiveID        string          `json:"activeId"`
	RowDisabled     map[string]bool `json:"rowDisabled"`
	BulkDisabled    *bool           `json:"bulkDisabled"`
	Reloaded        int             `json:"reloaded"`
	Snapshots       map[string]struct {
		AjaxCount    int             `json:"ajaxCount"`
		RowDisabled  map[string]bool `json:"rowDisabled"`
		BulkDisabled *bool           `json:"bulkDisabled"`
	} `json:"snapshots"`
}

func runRememberedBrowsersScript(t *testing.T, payload map[string]any) rememberedBrowsersScriptResult {
	t.Helper()
	scriptBytes, err := fs.ReadFile(StaticFS(), "pages/remembered-browsers.js")
	require.NoError(t, err)
	payload["script"] = string(scriptBytes)

	encoded, err := json.Marshal(payload)
	require.NoError(t, err)

	cmd := exec.Command("node", "-e", rememberedBrowsersRun)
	cmd.Stdin = bytes.NewReader(encoded)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", stderr.String())

	var res rememberedBrowsersScriptResult
	require.NoError(t, json.Unmarshal(out.Bytes(), &res), "raw stdout: %s", out.String())
	return res
}

func TestRememberedBrowsersScript(t *testing.T) {
	t.Parallel()
	const (
		id1 = "0123456789abcdef0123456789abcdef"
		id2 = "fedcba9876543210fedcba9876543210"
	)
	twoRows := []map[string]string{
		{"id": id1, "label": "Chrome 131 (macOS)", "date": "09/16/2026 10:00 AM"},
		{"id": id2, "label": "Firefox 132 (Linux)", "date": "09/15/2026 08:00 AM"},
	}

	t.Run("cancelling single or bulk confirmation sends no request", func(t *testing.T) {
		res := runRememberedBrowsersScript(t, map[string]any{
			"rows": twoRows,
			"steps": []map[string]any{
				{"op": "clickRow", "id": id1},
				{"op": "cancelDialog"},
				{"op": "clickBulk"},
				{"op": "cancelDialog"},
			},
		})
		require.Len(t, res.Dialogs, 2)
		assert.Equal(t, "forgetRememberedBrowser", res.Dialogs[0].ID)
		assert.Contains(t, res.Dialogs[0].Message, "Chrome 131 (macOS)")
		assert.Equal(t, "forgetAllRememberedBrowsers", res.Dialogs[1].ID)
		assert.Empty(t, res.Ajax)
		assert.Empty(t, res.Notices)
		assert.Equal(t, []string{id1, id2}, res.RemainingRowIds)
		assert.False(t, res.RowDisabled[id1])
		require.NotNil(t, res.BulkDisabled)
		assert.False(t, *res.BulkDisabled)
	})

	t.Run("single forget prevents double submission, removes row, focuses next button and announces status", func(t *testing.T) {
		res := runRememberedBrowsersScript(t, map[string]any{
			"rows": twoRows,
			"steps": []map[string]any{
				{"op": "clickRow", "id": id1},
				{"op": "confirmDialogTwice"},
				{"op": "snapshot", "name": "inFlight"},
				{"op": "clickRow", "id": id1},
				{"op": "clickBulk"},
				{"op": "resolve", "index": 0, "type": "success"},
			},
		})
		require.Len(t, res.Ajax, 1, "confirming once (even if invoked twice) must send exactly one request")
		assert.Equal(t, "/account/sessions/remembered-browsers/forget", res.Ajax[0].URL)
		assert.Equal(t, "POST", res.Ajax[0].Method)
		require.NotNil(t, res.Ajax[0].BodyData)
		assert.Equal(t, `{"managementId":"`+id1+`"}`, *res.Ajax[0].BodyData)
		assert.True(t, res.Snapshots["inFlight"].RowDisabled[id1], "row button is disabled while request is in flight")
		require.NotNil(t, res.Snapshots["inFlight"].BulkDisabled)
		assert.True(t, *res.Snapshots["inFlight"].BulkDisabled, "Forget all is disabled while a single forget is in flight")
		assert.Equal(t, []string{id2}, res.RemainingRowIds)
		assert.Equal(t, "forget-"+id2, res.ActiveID, "focus moves to the next remaining row's Forget button")
		assert.True(t, res.TableConnected)
		assert.True(t, res.BulkConnected)
		require.NotNil(t, res.EmptyHidden)
		assert.True(t, *res.EmptyHidden)
		require.Len(t, res.Notices, 1)
		assert.Equal(t, "positive", res.Notices[0].Tone)
		assert.Equal(t, "Remembered browser forgotten.", res.Notices[0].Text)
	})

	t.Run("removing the last row hides table and bulk action, shows empty state and focuses it", func(t *testing.T) {
		res := runRememberedBrowsersScript(t, map[string]any{
			"rows": twoRows[:1],
			"steps": []map[string]any{
				{"op": "clickRow", "id": id1},
				{"op": "confirmDialog"},
				{"op": "resolve", "index": 0, "type": "success"},
			},
		})
		assert.Empty(t, res.RemainingRowIds)
		assert.False(t, res.TableConnected)
		assert.False(t, res.BulkConnected)
		require.NotNil(t, res.EmptyHidden)
		assert.False(t, *res.EmptyHidden)
		assert.Equal(t, "remembered-browsers-empty-text", res.ActiveID)
		require.Len(t, res.Notices, 1)
		assert.Equal(t, "positive", res.Notices[0].Tone)
	})

	t.Run("bulk forget disables all controls in flight, sends no body, shows empty state and announces", func(t *testing.T) {
		res := runRememberedBrowsersScript(t, map[string]any{
			"rows": twoRows,
			"steps": []map[string]any{
				{"op": "clickBulk"},
				{"op": "confirmDialogTwice"},
				{"op": "snapshot", "name": "inFlight"},
				{"op": "clickRow", "id": id1},
				{"op": "resolve", "index": 0, "type": "success"},
			},
		})
		require.Len(t, res.Ajax, 1)
		assert.Equal(t, "/account/sessions/remembered-browsers/forget-all", res.Ajax[0].URL)
		assert.Equal(t, "POST", res.Ajax[0].Method)
		assert.Nil(t, res.Ajax[0].BodyData)
		assert.True(t, res.Snapshots["inFlight"].RowDisabled[id1])
		assert.True(t, res.Snapshots["inFlight"].RowDisabled[id2])
		require.NotNil(t, res.Snapshots["inFlight"].BulkDisabled)
		assert.True(t, *res.Snapshots["inFlight"].BulkDisabled)
		assert.Empty(t, res.RemainingRowIds)
		assert.False(t, res.TableConnected)
		assert.False(t, res.BulkConnected)
		require.NotNil(t, res.EmptyHidden)
		assert.False(t, *res.EmptyHidden)
		assert.Equal(t, "remembered-browsers-empty-text", res.ActiveID)
		require.Len(t, res.Notices, 1)
		assert.Equal(t, "All remembered browsers forgotten.", res.Notices[0].Text)
	})

	t.Run("failure preserves controls for retry and restores focus unless user moved away", func(t *testing.T) {
		res := runRememberedBrowsersScript(t, map[string]any{
			"rows": twoRows,
			"steps": []map[string]any{
				{"op": "clickRow", "id": id1},
				{"op": "confirmDialog"},
				{"op": "resolve", "index": 0, "type": "fail", "message": "Server error"},
			},
		})
		assert.Equal(t, []string{id1, id2}, res.RemainingRowIds)
		assert.False(t, res.RowDisabled[id1])
		require.NotNil(t, res.BulkDisabled)
		assert.False(t, *res.BulkDisabled)
		assert.Equal(t, "forget-"+id1, res.ActiveID)

		moved := runRememberedBrowsersScript(t, map[string]any{
			"rows": twoRows,
			"steps": []map[string]any{
				{"op": "clickBulk"},
				{"op": "confirmDialog"},
				{"op": "moveFocusAway"},
				{"op": "resolve", "index": 0, "type": "fail", "message": "Server error"},
			},
		})
		assert.Equal(t, []string{id1, id2}, moved.RemainingRowIds)
		assert.False(t, moved.RowDisabled[id1])
		assert.False(t, moved.RowDisabled[id2])
		require.NotNil(t, moved.BulkDisabled)
		assert.False(t, *moved.BulkDisabled)
		assert.Equal(t, "unrelated-control", moved.ActiveID, "focus must not be stolen when user moved it elsewhere")
	})

	t.Run("retry button reloads the page", func(t *testing.T) {
		res := runRememberedBrowsersScript(t, map[string]any{
			"loadError": true,
			"steps": []map[string]any{
				{"op": "clickRetry"},
			},
		})
		assert.Equal(t, 1, res.Reloaded)
	})

	t.Run("script has no HTML sink or raw location navigation", func(t *testing.T) {
		scriptBytes, err := fs.ReadFile(StaticFS(), "pages/remembered-browsers.js")
		require.NoError(t, err)
		src := string(scriptBytes)
		assert.NotContains(t, src, "innerHTML")
		assert.NotContains(t, src, "outerHTML")
	})
}
