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

// stepUpScriptHarness executes the real embedded utils.js (and optionally image-upload.js or
// pages/brand-assets.js) inside a Node VM to verify the 403 step_up_required JSON navigation
// contract, malformed redirectUrl handling, single-navigation guard, and preservation of
// session_ended and permission errors (#1171 decision 6).
const stepUpScriptHarness = `"use strict";
const vm = require("vm");
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", async function () {
  const req = JSON.parse(input);
  const results = [];

  async function flushMicrotasks() {
    for (let i = 0; i < 12; i++) {
      await Promise.resolve();
    }
  }

  function makeElement(tag, initial) {
    const listeners = {};
    const el = Object.assign({
      tagName: (tag || "DIV").toUpperCase(),
      dataset: {},
      attributes: {},
      children: [],
      textContent: "",
      innerText: "",
      innerHTML: "",
      value: "",
      disabled: false,
      hidden: false,
      open: false,
      className: "",
      classList: {
        add: function () {},
        remove: function () {}
      },
      setAttribute: function (k, v) { this.attributes[k] = String(v); },
      getAttribute: function (k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; },
      appendChild: function (child) { this.children.push(child); return child; },
      replaceChildren: function () { this.children = Array.prototype.slice.call(arguments); },
      remove: function () {},
      focus: function () {},
      click: function () { this.dispatch("click"); },
      closest: function () { return null; },
      querySelector: function () { return null; },
      querySelectorAll: function () { return []; },
      getBoundingClientRect: function () { return { left: 0, top: 0, width: 100, height: 100 }; },
      showModal: function () { this.open = true; },
      close: function () { this.open = false; this.dispatch("close"); },
      addEventListener: function (ev, fn) {
        if (!listeners[ev]) listeners[ev] = [];
        listeners[ev].push(fn);
      },
      dispatch: function (ev, payload) {
        const list = listeners[ev] || [];
        list.forEach(function (fn) { fn(payload || { preventDefault: function () {} }); });
      }
    }, initial || {});
    return el;
  }

  function baseEnv(responses) {
    const navigations = [];
    const notices = [];
    const modals = [];
    const fetches = [];
    let fetchIndex = 0;

    const i18nBlock = {
      textContent: JSON.stringify({
        "js.error.session_expired_title": "Session expired",
        "js.error.session_expired_body": "Session expired body",
        "js.error.server_error_title": "Server error",
        "js.error.error_title": "Error",
        "js.error.unexpected": "Unexpected: {{detail}}",
        "js.error.unexpected_text": "Something went wrong ({{detail}}).",
        "js.image_upload.uploading": "Saving...",
        "js.image_upload.upload_failed": "The image couldn't be saved. Try again.",
        "js.image_upload.delete_failed": "The image couldn't be deleted. Try again.",
        "js.image_upload.invalid_format": "Invalid format",
        "js.image_upload.file_too_large": "File too large",
        "js.image_upload.unreadable": "Unreadable"
      })
    };

    const dialogTitle = makeElement("h2");
    const dialogMsg = makeElement("div");
    const dialogBtn1 = makeElement("button");
    const dialogBtn2 = makeElement("button");
    const modalDialog = makeElement("dialog", {
      showModal: function () {
        this.open = true;
        modals.push({
          title: dialogTitle.innerText,
          message: dialogMsg.textContent || dialogMsg.innerHTML
        });
      }
    });
    const statusRegion = makeElement("div");

    const elementsById = {
      "js-i18n": i18nBlock,
      "err_modalDialog": modalDialog,
      "err_modalDialogTitle": dialogTitle,
      "err_modalDialogMessage": dialogMsg,
      "err_btnModal1": dialogBtn1,
      "err_btnModal2": dialogBtn2,
      "deleteImage_modalDialog": modalDialog,
      "deleteImage_modalDialogTitle": dialogTitle,
      "deleteImage_modalDialogMessage": dialogMsg,
      "deleteImage_btnModal1": dialogBtn1,
      "deleteImage_btnModal2": dialogBtn2
    };

    const windowListeners = {};
    const doc = {
      documentElement: { lang: "en", dir: "ltr", dataset: { catalogLang: "en" } },
      body: makeElement("body"),
      activeElement: null,
      getElementById: function (id) { return elementsById[id] || null; },
      querySelector: function () { return null; },
      querySelectorAll: function () { return []; },
      createElement: function (tag) { return makeElement(tag); },
      createElementNS: function (_ns, tag) { return makeElement(tag); },
      addEventListener: function () {}
    };

    function FakeFormData() {
      this.entries = [];
      this.append = function (k, v) { this.entries.push([k, v]); };
    }

    const context = {
      URL: URL,
      FormData: FakeFormData,
      Event: function (type) { this.type = type; },
      Promise: Promise,
      Error: Error,
      Object: Object,
      Array: Array,
      String: String,
      Number: Number,
      Boolean: Boolean,
      Date: Date,
      Math: Math,
      JSON: JSON,
      encodeURIComponent: encodeURIComponent,
      setTimeout: setTimeout,
      clearTimeout: clearTimeout,
      requestAnimationFrame: function (fn) { fn(); },
      ResizeObserver: function () { this.observe = function () {}; this.disconnect = function () {}; },
      document: doc,
      window: {
        location: {
          href: "https://console.example.test/account/email-verification",
          origin: "https://console.example.test",
          pathname: "/account/email-verification",
          search: "",
          assign: function (url) { navigations.push(String(url)); },
          replace: function (url) { navigations.push(String(url)); }
        },
        addEventListener: function (ev, fn) {
          if (!windowListeners[ev]) windowListeners[ev] = [];
          windowListeners[ev].push(fn);
        }
      },
      fetch: function (url, opts) {
        fetches.push({ url: String(url), method: opts && opts.method });
        const spec = responses[Math.min(fetchIndex, responses.length - 1)];
        fetchIndex++;
        const raw = typeof spec.body === "string" ? spec.body : JSON.stringify(spec.body);
        const resp = {
          ok: spec.status >= 200 && spec.status < 300,
          status: spec.status,
          text: function () { return Promise.resolve(raw); },
          json: function () {
            try { return Promise.resolve(JSON.parse(raw)); }
            catch (e) { return Promise.reject(e); }
          }
        };
        return Promise.resolve(resp);
      }
    };

    vm.createContext(context);
    vm.runInContext(req.utils, context, { filename: "utils.js" });

    // Wrap showNotice to observe every visible notice; modals are observed in modalDialog.showModal.
    const origShowNotice = context.showNotice;
    context.showNotice = function (region, tone, text) {
      notices.push({ tone: tone, text: text });
      return origShowNotice(region, tone, text);
    };

    return {
      context: context,
      doc: doc,
      elementsById: elementsById,
      statusRegion: statusRegion,
      modalDialog: modalDialog,
      dialogBtn2: dialogBtn2,
      navigations: navigations,
      notices: notices,
      modals: modals,
      fetches: fetches,
      makeElement: makeElement
    };
  }

  for (const c of req.cases) {
    if (c.kind === "ajax") {
      const env = baseEnv(c.responses);
      let callbackCount = 0;
      let onErrorCount = 0;
      let finishedCount = 0;
      const loadingEl = env.makeElement("span", { dataset: { loading: "false" } });

      const calls = c.calls || 1;
      for (let i = 0; i < calls; i++) {
        env.context.sendAjaxRequest({
          url: "/account/email-send-verification",
          method: "POST",
          bodyData: JSON.stringify({}),
          statusRegion: c.useStatusRegion ? env.statusRegion : null,
          modalId: c.useStatusRegion ? null : "err",
          loadingElement: loadingEl,
          loadingClasses: [],
          callback: function () { callbackCount++; },
          onError: function () { onErrorCount++; },
          finished: function () { finishedCount++; }
        });
      }
      await flushMicrotasks();
      if (c.closeModalAfter && env.modalDialog.open) {
        env.modalDialog.close();
      }
      results.push({
        name: c.name,
        navigations: env.navigations,
        notices: env.notices,
        modals: env.modals,
        callbackCount: callbackCount,
        onErrorCount: onErrorCount,
        finishedCount: finishedCount,
        loading: loadingEl.dataset.loading
      });
    } else if (c.kind === "image_upload" || c.kind === "image_delete") {
      const env = baseEnv(c.responses);
      const preview = env.makeElement("div");
      const status = env.makeElement("div");
      const uploadBtn = env.makeElement("button");
      const deleteBtn = env.makeElement("button");
      const cancelBtn = env.makeElement("button");
      const confirmBtn = env.makeElement("button", { textContent: "Save" });
      const cropDialog = env.makeElement("dialog");
      const cropArea = env.makeElement("div");
      const fileInput = env.makeElement("input", { files: [{ type: "image/png", size: 100, name: "pic.png" }] });
      const container = env.makeElement("div", {
        dataset: {
          uploadUrl: "/admin/users/7/picture",
          deleteUrl: "/admin/users/7/picture",
          fieldName: "picture",
          urlKey: "pictureUrl",
          cropMode: "square",
          outputFormat: "jpeg",
          alt: "Picture",
          cropAlt: "Crop",
          uploaded: "Picture saved.",
          deleted: "Picture deleted.",
          deleteTitle: "Delete picture",
          deleteConfirm: "Confirm delete?"
        }
      });
      Object.assign(env.elementsById, {
        imageUploadContainer: container,
        imageUploadInput: fileInput,
        uploadImageBtn: uploadBtn,
        deleteImageBtn: deleteBtn,
        imagePreview: preview,
        imageUploadStatus: status,
        cropDialog: cropDialog,
        cropArea: cropArea,
        cancelCropBtn: cancelBtn,
        confirmCropBtn: confirmBtn,
        cropZoom: env.makeElement("input", { value: "0" }),
        cropX: env.makeElement("input", { value: "0" }),
        cropY: env.makeElement("input", { value: "0" }),
        cropWidth: env.makeElement("input", { value: "100" }),
        cropHeight: env.makeElement("input", { value: "100" })
      });
      const origCreate = env.doc.createElement;
      env.doc.createElement = function (tag) {
        const el = origCreate(tag);
        if (tag === "img") {
          el.naturalWidth = 200;
          el.naturalHeight = 200;
          el.decode = function () { return Promise.resolve(); };
        } else if (tag === "canvas") {
          el.getContext = function () { return { fillRect: function () {}, drawImage: function () {} }; };
          el.toBlob = function (cb) { cb({ size: 50 }); };
        }
        return el;
      };
      env.context.FileReader = function () {
        const ls = {};
        this.result = "data:image/png;base64,AA==";
        this.addEventListener = function (ev, fn) { ls[ev] = fn; };
        this.readAsDataURL = function () { if (ls.load) ls.load(); };
      };
      env.context.Cropper = {
        Cropper: function () {
          const sel = env.makeElement("div", { x: 0, y: 0, width: 100, height: 100, $change: function () {} });
          const img = env.makeElement("div", { $ready: function () { return Promise.resolve(); }, $center: function () {} });
          const cnv = env.makeElement("div");
          this.getCropperSelection = function () { return sel; };
          this.getCropperImage = function () { return img; };
          this.getCropperCanvas = function () { return cnv; };
          this.destroy = function () {};
        }
      };

      vm.runInContext(req.imageUpload, contextOrEnv(env), { filename: "image-upload.js" });

      if (c.kind === "image_upload") {
        fileInput.dispatch("change");
        await flushMicrotasks();
        confirmBtn.dispatch("click");
        await flushMicrotasks();
      } else {
        deleteBtn.dispatch("click");
        env.dialogBtn2.onclick({ preventDefault: function () {} });
        await flushMicrotasks();
      }

      results.push({
        name: c.name,
        navigations: env.navigations,
        notices: env.notices,
        uploadDisabled: uploadBtn.disabled,
        deleteDisabled: deleteBtn.disabled,
        previewChildren: preview.children.length
      });
    } else if (c.kind === "brand_asset") {
      const env = baseEnv(c.responses);
      const submitBtn = env.makeElement("button", { type: "submit" });
      const uploadBtn = env.makeElement("button");
      const removeBtn = env.makeElement("button");
      const status = env.makeElement("div");
      const idField = env.makeElement("input", { value: "" });
      const urlField = env.makeElement("input", { value: "" });
      const fileInput = env.makeElement("input", { files: [{ size: 100, name: "logo.png" }] });
      const field = env.makeElement("div", {
        dataset: {
          brandAsset: "logo",
          uploadUrl: "/admin/settings/branding/assets/logo",
          maxBytes: "1000000",
          tooLarge: "Too large"
        },
        querySelector: function (sel) {
          if (sel === "[data-brand-asset-upload]") return uploadBtn;
          if (sel === "[data-brand-asset-remove]") return removeBtn;
          return null;
        },
        querySelectorAll: function () { return []; }
      });
      const form = env.makeElement("form", {
        dataset: {
          assetUploading: "Uploading...",
          assetUploaded: "Uploaded.",
          assetRemoved: "Removed.",
          assetUploadFailed: "Upload failed."
        },
        querySelector: function (sel) {
          if (sel === 'input[type="hidden"][name="logo"]') return idField;
          if (sel === 'input[type="hidden"][name="logoUrl"]') return urlField;
          return null;
        },
        querySelectorAll: function (sel) {
          if (sel.indexOf("submit") !== -1) return [submitBtn];
          return [];
        }
      });
      env.elementsById.logoFile = fileInput;
      env.elementsById.logoStatus = status;
      env.doc.querySelector = function (sel) {
        if (sel === ".brand-editor form") return form;
        return null;
      };
      env.doc.querySelectorAll = function (sel) {
        if (sel === "[data-brand-asset]") return [field];
        return [];
      };
      idField.dispatchEvent = function () {};

      vm.runInContext(req.brandAssets, env.context, { filename: "brand-assets.js" });
      fileInput.dispatch("change");
      await flushMicrotasks();

      results.push({
        name: c.name,
        navigations: env.navigations,
        notices: env.notices,
        heldId: idField.value,
        heldUrl: urlField.value,
        submitDisabled: submitBtn.disabled
      });
    }
  }

  function contextOrEnv(env) { return env.context; }
  process.stdout.write(JSON.stringify(results));
});
`

func TestStepUpScripts_NavigateOnceAndFailVisiblyOnUnusableAnswers(t *testing.T) {
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	utilsBytes, err := fs.ReadFile(StaticFS(), "utils.js")
	require.NoError(t, err)
	imageUploadBytes, err := fs.ReadFile(StaticFS(), "image-upload.js")
	require.NoError(t, err)
	brandAssetsBytes, err := fs.ReadFile(StaticFS(), "pages/brand-assets.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "step-up-harness.js")
	require.NoError(t, os.WriteFile(program, []byte(stepUpScriptHarness), 0o600))

	const authRedirect = "https://auth.example.test/auth/authorize?client_id=admin-console-client&prompt=login&acr_values=urn%3Agoiabada%3Alevel2_optional"

	payload := map[string]any{
		"utils":       string(utilsBytes),
		"imageUpload": string(imageUploadBytes),
		"brandAssets": string(brandAssetsBytes),
		"cases": []map[string]any{
			{
				"name":            "ajax statusRegion valid 403 step_up_required navigates once and suppresses callback",
				"kind":            "ajax",
				"useStatusRegion": true,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       authRedirect,
					},
				}},
			},
			{
				"name":            "ajax modal valid 403 step_up_required navigates immediately without modal or callback",
				"kind":            "ajax",
				"useStatusRegion": false,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       authRedirect,
					},
				}},
			},
			{
				"name":            "ajax concurrent step_up_required navigates full page only once",
				"kind":            "ajax",
				"useStatusRegion": true,
				"calls":           2,
				"responses": []map[string]any{
					{
						"status": 403,
						"body": map[string]any{
							"error":             "step_up_required",
							"error_description": "Sign in again to continue.",
							"redirectUrl":       authRedirect,
						},
					},
					{
						"status": 403,
						"body": map[string]any{
							"error":             "step_up_required",
							"error_description": "Sign in again to continue.",
							"redirectUrl":       authRedirect + "&second=1",
						},
					},
				},
			},
			{
				"name":            "ajax step_up_required with javascript scheme fails visibly without navigating",
				"kind":            "ajax",
				"useStatusRegion": true,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       "javascript:alert(1)",
					},
				}},
			},
			{
				"name":            "ajax step_up_required with snake_case redirect_url alone fails visibly without navigating",
				"kind":            "ajax",
				"useStatusRegion": false,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirect_url":      authRedirect,
					},
				}},
			},
			{
				"name":            "ajax step_up_required with missing redirectUrl and missing description fails visibly",
				"kind":            "ajax",
				"useStatusRegion": true,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error": "step_up_required",
					},
				}},
			},
			{
				"name":            "ajax non-403 status carrying step_up_required does not navigate",
				"kind":            "ajax",
				"useStatusRegion": true,
				"responses": []map[string]any{{
					"status": 400,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Bad request.",
						"redirectUrl":       authRedirect,
					},
				}},
			},
			{
				"name":            "ajax preserves session_ended navigation",
				"kind":            "ajax",
				"useStatusRegion": true,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "session_ended",
						"error_description": "Your sign-in has ended. Sign in again.",
					},
				}},
			},
			{
				"name":            "ajax preserves insufficient_scope error dialog without navigation",
				"kind":            "ajax",
				"useStatusRegion": false,
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "insufficient_scope",
						"error_description": "You don't have permission to perform this action.",
					},
				}},
			},
			{
				"name": "image upload valid 403 step_up_required navigates once and suppresses success",
				"kind": "image_upload",
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       authRedirect,
					},
				}},
			},
			{
				"name": "image upload unusable redirectUrl fails visibly without navigating",
				"kind": "image_upload",
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       "javascript:alert(1)",
					},
				}},
			},
			{
				"name": "image delete valid 403 step_up_required navigates once and suppresses success",
				"kind": "image_delete",
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       authRedirect,
					},
				}},
			},
			{
				"name": "image delete unusable redirectUrl fails visibly without navigating",
				"kind": "image_delete",
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirect_url":      authRedirect,
					},
				}},
			},
			{
				"name": "brand asset upload valid 403 step_up_required navigates once without storing asset",
				"kind": "brand_asset",
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       authRedirect,
					},
				}},
			},
			{
				"name": "brand asset upload unusable redirectUrl fails visibly and unlocks form",
				"kind": "brand_asset",
				"responses": []map[string]any{{
					"status": 403,
					"body": map[string]any{
						"error":             "step_up_required",
						"error_description": "Sign in again to continue.",
						"redirectUrl":       "/relative-not-allowed",
					},
				}},
			},
		},
	}

	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(raw)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", strings.TrimSpace(stderr.String()))

	type notice struct {
		Tone string `json:"tone"`
		Text string `json:"text"`
	}
	type modal struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Message string `json:"message"`
	}
	type caseOut struct {
		Name            string   `json:"name"`
		Navigations     []string `json:"navigations"`
		Notices         []notice `json:"notices"`
		Modals          []modal  `json:"modals"`
		CallbackCount   int      `json:"callbackCount"`
		OnErrorCount    int      `json:"onErrorCount"`
		FinishedCount   int      `json:"finishedCount"`
		Loading         string   `json:"loading"`
		UploadDisabled  bool     `json:"uploadDisabled"`
		DeleteDisabled  bool     `json:"deleteDisabled"`
		PreviewChildren int      `json:"previewChildren"`
		HeldID          string   `json:"heldId"`
		HeldURL         string   `json:"heldUrl"`
		SubmitDisabled  bool     `json:"submitDisabled"`
	}
	var got []caseOut
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), "raw: %s", stdout.String())
	byName := make(map[string]caseOut, len(got))
	for _, r := range got {
		byName[r.Name] = r
	}

	t.Run("ajax statusRegion valid 403 step_up_required", func(t *testing.T) {
		r := byName["ajax statusRegion valid 403 step_up_required navigates once and suppresses callback"]
		assert.Equal(t, []string{authRedirect}, r.Navigations)
		assert.Zero(t, r.CallbackCount)
		assert.Zero(t, r.OnErrorCount)
		assert.Empty(t, r.Notices)
	})

	t.Run("ajax modal valid 403 step_up_required", func(t *testing.T) {
		r := byName["ajax modal valid 403 step_up_required navigates immediately without modal or callback"]
		assert.Equal(t, []string{authRedirect}, r.Navigations)
		assert.Zero(t, r.CallbackCount)
		assert.Zero(t, r.OnErrorCount)
		assert.Empty(t, r.Modals)
	})

	t.Run("ajax concurrent step_up_required navigates only once", func(t *testing.T) {
		r := byName["ajax concurrent step_up_required navigates full page only once"]
		assert.Equal(t, []string{authRedirect}, r.Navigations)
		assert.Zero(t, r.CallbackCount)
		assert.Zero(t, r.OnErrorCount)
		assert.Empty(t, r.Notices)
	})

	t.Run("ajax step_up_required with javascript scheme fails visibly", func(t *testing.T) {
		r := byName["ajax step_up_required with javascript scheme fails visibly without navigating"]
		assert.Empty(t, r.Navigations)
		assert.Zero(t, r.CallbackCount)
		assert.Equal(t, 1, r.OnErrorCount)
		assert.Equal(t, 1, r.FinishedCount)
		require.Len(t, r.Notices, 1)
		assert.Equal(t, "danger", r.Notices[0].Tone)
		assert.Equal(t, "Sign in again to continue.", r.Notices[0].Text)
	})

	t.Run("ajax step_up_required rejects snake_case redirect_url", func(t *testing.T) {
		r := byName["ajax step_up_required with snake_case redirect_url alone fails visibly without navigating"]
		assert.Empty(t, r.Navigations)
		assert.Zero(t, r.CallbackCount)
		assert.Equal(t, 1, r.OnErrorCount)
		require.Len(t, r.Modals, 1)
		assert.Equal(t, "Error", r.Modals[0].Title)
		assert.Equal(t, "Sign in again to continue.", r.Modals[0].Message)
	})

	t.Run("ajax step_up_required with missing redirectUrl and description fails visibly", func(t *testing.T) {
		r, ok := byName["ajax step_up_required with missing redirectUrl and missing description fails visibly"]
		require.True(t, ok)
		assert.Empty(t, r.Navigations)
		assert.Equal(t, 1, r.FinishedCount)
		require.Len(t, r.Notices, 1)
		assert.Equal(t, "danger", r.Notices[0].Tone)
		assert.Contains(t, r.Notices[0].Text, "403")
	})

	t.Run("ajax non-403 status carrying step_up_required does not navigate", func(t *testing.T) {
		r := byName["ajax non-403 status carrying step_up_required does not navigate"]
		assert.Empty(t, r.Navigations)
		require.Len(t, r.Notices, 1)
		assert.Equal(t, "danger", r.Notices[0].Tone)
		assert.Equal(t, "Bad request.", r.Notices[0].Text)
	})

	t.Run("ajax preserves session_ended", func(t *testing.T) {
		r := byName["ajax preserves session_ended navigation"]
		assert.Equal(t, []string{"/auth/session-ended?return_to=%2Faccount%2Femail-verification"}, r.Navigations)
	})

	t.Run("ajax preserves insufficient_scope", func(t *testing.T) {
		r := byName["ajax preserves insufficient_scope error dialog without navigation"]
		assert.Empty(t, r.Navigations)
		require.Len(t, r.Modals, 1)
		assert.Equal(t, "You don't have permission to perform this action.", r.Modals[0].Message)
	})

	t.Run("image upload valid step_up_required", func(t *testing.T) {
		r := byName["image upload valid 403 step_up_required navigates once and suppresses success"]
		assert.Equal(t, []string{authRedirect}, r.Navigations)
		assert.Empty(t, r.Notices)
		assert.Zero(t, r.PreviewChildren)
	})

	t.Run("image upload unusable redirectUrl", func(t *testing.T) {
		r := byName["image upload unusable redirectUrl fails visibly without navigating"]
		assert.Empty(t, r.Navigations)
		assert.False(t, r.UploadDisabled)
		require.Len(t, r.Notices, 1)
		assert.Equal(t, "danger", r.Notices[0].Tone)
		assert.Equal(t, "Sign in again to continue.", r.Notices[0].Text)
	})

	t.Run("image delete valid step_up_required", func(t *testing.T) {
		r := byName["image delete valid 403 step_up_required navigates once and suppresses success"]
		assert.Equal(t, []string{authRedirect}, r.Navigations)
		assert.Empty(t, r.Notices)
	})

	t.Run("image delete unusable redirectUrl", func(t *testing.T) {
		r := byName["image delete unusable redirectUrl fails visibly without navigating"]
		assert.Empty(t, r.Navigations)
		assert.False(t, r.DeleteDisabled)
		require.Len(t, r.Notices, 1)
		assert.Equal(t, "danger", r.Notices[0].Tone)
		assert.Equal(t, "Sign in again to continue.", r.Notices[0].Text)
	})

	t.Run("brand asset upload valid step_up_required", func(t *testing.T) {
		r := byName["brand asset upload valid 403 step_up_required navigates once without storing asset"]
		assert.Equal(t, []string{authRedirect}, r.Navigations)
		assert.Empty(t, r.HeldID)
		assert.Empty(t, r.HeldURL)
		require.Len(t, r.Notices, 1, "only the initial Uploading notice, no positive or danger notice")
		assert.Equal(t, "note", r.Notices[0].Tone)
	})

	t.Run("brand asset upload unusable redirectUrl", func(t *testing.T) {
		r := byName["brand asset upload unusable redirectUrl fails visibly and unlocks form"]
		assert.Empty(t, r.Navigations)
		assert.Empty(t, r.HeldID)
		assert.False(t, r.SubmitDisabled)
		require.Len(t, r.Notices, 2)
		assert.Equal(t, "danger", r.Notices[1].Tone)
		assert.Equal(t, "Sign in again to continue.", r.Notices[1].Text)
	})
}
