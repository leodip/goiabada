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

// emailVerificationScriptHarness runs pages/account-email-verification.js under Node with a
// lightweight DOM stub, exercising both the Send code AJAX callback and post-navigation notice
// restoration when another tab changed the verification target.
const emailVerificationScriptHarness = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const req = JSON.parse(input);
  const store = Object.assign({}, req.initialStorage || {});
  const notices = [];
  let reloaded = false;
  let navigatedTo = "";
  let focused = false;
  let clickHandler = null;

  const button = {
    dataset: {
      sent: req.buttonSent,
      target: req.buttonTarget
    },
    addEventListener: function (ev, fn) {
      if (ev === "click") {
        clickHandler = fn;
      }
    }
  };
  const code = {
    focus: function () { focused = true; }
  };
  const status = {};

  const context = {
    document: {
      getElementById: function (id) {
        if (id === "verification-status") return status;
        if (id === "verificationCode") return code;
        return null;
      },
      querySelector: function (sel) {
        if (sel === "button[data-send-verification]") return button;
        return null;
      },
      querySelectorAll: function (sel) {
        if (sel === "button[data-send-verification]") return [button];
        return [];
      }
    },
    window: {
      location: {
        reload: function () { reloaded = true; },
        assign: function (url) { navigatedTo = String(url); },
        replace: function (url) { navigatedTo = String(url); }
      }
    },
    sessionStorage: {
      getItem: function (k) { return Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null; },
      setItem: function (k, v) { store[k] = String(v); },
      removeItem: function (k) { delete store[k]; }
    },
    showNotice: function (_region, tone, text) {
      notices.push({ tone: tone, text: text });
    },
    formatDuration: function (sec) { return sec + "s"; },
    tFormat: function (key, params) { return key + ":" + JSON.stringify(params); },
    sendAjaxRequest: function (opts) {
      if (req.ajaxResult) {
        opts.callback(req.ajaxResult);
      }
    }
  };

  vm.createContext(context);
  vm.runInContext(req.script, context, { filename: "account-email-verification.js" });
  if (req.click && clickHandler) {
    clickHandler();
  }

  process.stdout.write(JSON.stringify({
    notices: notices,
    reloaded: reloaded,
    navigatedTo: navigatedTo,
    focused: focused,
    storage: store
  }));
});
`

func TestAccountEmailVerificationJS_ReconcilesStaleDestinationOnSend(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")
	script, err := fs.ReadFile(StaticFS(), "pages/account-email-verification.js")
	require.NoError(t, err)
	program := filepath.Join(t.TempDir(), "harness.js")
	require.NoError(t, os.WriteFile(program, []byte(emailVerificationScriptHarness), 0o600))

	type harnessOut struct {
		Notices     []struct{ Tone, Text string } `json:"notices"`
		Reloaded    bool                          `json:"reloaded"`
		NavigatedTo string                        `json:"navigatedTo"`
		Focused     bool                          `json:"focused"`
		Storage     map[string]string             `json:"storage"`
	}

	run := func(t *testing.T, payload map[string]any) harnessOut {
		t.Helper()
		payload["script"] = string(script)
		raw, marshalErr := json.Marshal(payload)
		require.NoError(t, marshalErr)
		cmd := exec.CommandContext(t.Context(), node, program)
		cmd.Stdin = bytes.NewReader(raw)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		require.NoError(t, cmd.Run(), "node failed: %s", strings.TrimSpace(stderr.String()))
		var out harnessOut
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "raw: %s", stdout.String())
		return out
	}

	t.Run("matching destination shows sent notice without navigating", func(t *testing.T) {
		t.Parallel()
		out := run(t, map[string]any{
			"buttonTarget": "pending@example.com",
			"buttonSent":   "A verification code was sent to pending@example.com.",
			"click":        true,
			"ajaxResult": map[string]any{
				"EmailVerificationSent": true,
				"EmailDestination":      "pending@example.com",
			},
		})
		assert.False(t, out.Reloaded)
		assert.Empty(t, out.NavigatedTo)
		assert.True(t, out.Focused)
		require.Len(t, out.Notices, 1)
		assert.Equal(t, "positive", out.Notices[0].Tone)
		assert.Equal(t, "A verification code was sent to pending@example.com.", out.Notices[0].Text)
	})

	t.Run("stale tab with a different returned destination navigates via GET instead of reloading", func(t *testing.T) {
		t.Parallel()
		out := run(t, map[string]any{
			"buttonTarget": "stale-pending@example.com",
			"buttonSent":   "A verification code was sent to stale-pending@example.com.",
			"click":        true,
			"ajaxResult": map[string]any{
				"EmailVerificationSent": true,
				"EmailDestination":      "replacement@example.org",
			},
		})
		assert.False(t, out.Reloaded, "must not call location.reload(), which would replay a refused POST")
		assert.Equal(t, "/account/email-verification", out.NavigatedTo, "a stale tab whose destination changed must navigate via GET to reconcile the page")
		assert.Empty(t, out.Notices, "must not display the stale address")
		assert.Equal(t, "replacement@example.org", out.Storage["emailVerificationSentTo"])

		// After navigation, the fresh page matches replacement@example.org and displays the sent notice.
		afterNav := run(t, map[string]any{
			"buttonTarget":   "replacement@example.org",
			"buttonSent":     "A verification code was sent to replacement@example.org.",
			"initialStorage": out.Storage,
			"click":          false,
		})
		assert.False(t, afterNav.Reloaded)
		assert.Empty(t, afterNav.NavigatedTo)
		assert.True(t, afterNav.Focused)
		require.Len(t, afterNav.Notices, 1)
		assert.Equal(t, "positive", afterNav.Notices[0].Tone)
		assert.Equal(t, "A verification code was sent to replacement@example.org.", afterNav.Notices[0].Text)
		assert.Empty(t, afterNav.Storage, "stored destination must be cleared once shown")
	})

	t.Run("already verified in another tab navigates via GET instead of reloading", func(t *testing.T) {
		t.Parallel()
		out := run(t, map[string]any{
			"buttonTarget": "stale@example.com",
			"buttonSent":   "A verification code was sent to stale@example.com.",
			"click":        true,
			"ajaxResult": map[string]any{
				"EmailVerified": true,
			},
		})
		assert.False(t, out.Reloaded, "must not call location.reload(), which would replay a refused POST")
		assert.Equal(t, "/account/email-verification", out.NavigatedTo)
		assert.Empty(t, out.Notices)
	})

	t.Run("post-navigation stored destination is ignored if the page target changed again", func(t *testing.T) {
		t.Parallel()
		out := run(t, map[string]any{
			"buttonTarget":   "third@example.org",
			"buttonSent":     "A verification code was sent to third@example.org.",
			"initialStorage": map[string]string{"emailVerificationSentTo": "replacement@example.org"},
			"click":          false,
		})
		assert.False(t, out.Reloaded)
		assert.Empty(t, out.NavigatedTo)
		assert.Empty(t, out.Notices)
		assert.Empty(t, out.Storage)
	})
}
