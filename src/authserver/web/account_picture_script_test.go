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

// accountPictureHarness runs static/account-picture.js under Node against a minimal fake DOM
// modeled on the real browser APIs it uses: the Cropper.js 2.x UMD namespace global
// (`Cropper = { Cropper: class }`), `<dialog>` (`showModal`, `close`, Escape firing `cancel`
// before `close`), `<input type="file">` (clearing `value` clears `files`), `FileReader`,
// `img.decode`, `<canvas>` (`getContext`/`toBlob`), `DataTransfer`, `File`, and `form.submit`.
const accountPictureHarness = `"use strict";
const vm = require("vm");

function flushMicrotasks() {
  return new Promise(function (resolve) { setImmediate(resolve); });
}

class FakeEvent {
  constructor(type) {
    this.type = type;
    this.defaultPrevented = false;
  }
  preventDefault() { this.defaultPrevented = true; }
}

class Target {
  constructor() { this.listeners = {}; }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  dispatch(type) {
    const ev = new FakeEvent(type);
    const list = (this.listeners[type] || []).slice();
    for (let i = 0; i < list.length; i++) {
      list[i].call(this, ev);
    }
    return ev;
  }
}

function makeEnv(scriptSource, opts) {
  const options = opts || {};
  const submits = [];
  let cropperConstructed = 0;
  let destroyCount = 0;
  let pendingBlobCb = null;

  const doc = {
    activeElement: null,
    elementsById: {},
    getElementById: function (id) { return this.elementsById[id] || null; },
    createElement: function (tag) {
      if (tag === "img") {
        return {
          tagName: "IMG",
          alt: "",
          src: "",
          naturalWidth: 800,
          naturalHeight: 600,
          decode: function () { return Promise.resolve(); }
        };
      }
      if (tag === "canvas") {
        return {
          tagName: "CANVAS",
          width: 0,
          height: 0,
          getContext: function () {
            return { fillStyle: "", fillRect: function () {}, drawImage: function () {} };
          },
          toBlob: function (cb) {
            if (options.deferToBlob) {
              pendingBlobCb = cb;
              return;
            }
            if (options.nullBlob) {
              cb(null);
              return;
            }
            cb({ size: 1234 });
          }
        };
      }
      return { tagName: tag.toUpperCase() };
    }
  };

  function makeControl(id) {
    const el = new Target();
    el.id = id;
    el.disabled = false;
    el.hidden = false;
    el.textContent = "";
    el.value = "";
    el.attributes = new Map();
    el.getAttribute = function (k) { return el.attributes.has(k) ? el.attributes.get(k) : null; };
    el.setAttribute = function (k, v) { el.attributes.set(k, String(v)); };
    el.removeAttribute = function (k) { el.attributes.delete(k); };
    el.focus = function () { doc.activeElement = el; };
    return el;
  }

  const form = makeControl("pictureUploadForm");
  form.dataset = {
    maxSize: String(3 * 1024 * 1024),
    cropAlt: "Crop picture",
    errInvalidFormat: "Invalid format.",
    errTooLarge: "Too large.",
    errUnreadable: "Unreadable image."
  };

  const fileInput = makeControl("pictureInput");
  fileInput.setAttribute("aria-describedby", "pictureHint");
  let fileValue = "";
  let fileList = [];
  Object.defineProperty(fileInput, "value", {
    get: function () { return fileValue; },
    set: function (v) {
      fileValue = String(v);
      if (fileValue === "") {
        fileList = [];
      }
    }
  });
  Object.defineProperty(fileInput, "files", {
    get: function () { return fileList; },
    set: function (files) {
      fileList = Array.from(files || []);
      fileValue = fileList.length > 0 ? "C:\\fakepath\\" + fileList[0].name : "";
    }
  });

  form.submit = function () {
    submits.push(fileInput.files.map(function (f) {
      return { name: f.name, type: f.type, size: f.size };
    }));
  };

  const errorEl = makeControl("picture-error");
  errorEl.hidden = true;
  const statusEl = makeControl("pictureClientStatus");

  const cropDialog = makeControl("cropDialog");
  cropDialog.open = false;
  cropDialog.showModal = function () { cropDialog.open = true; };
  cropDialog.close = function () {
    if (!cropDialog.open) {
      return;
    }
    cropDialog.open = false;
    cropDialog.dispatch("close");
  };

  const cropArea = makeControl("cropArea");
  cropArea.children = [];
  Object.defineProperty(cropArea, "firstChild", {
    get: function () { return cropArea.children.length > 0 ? cropArea.children[0] : null; }
  });
  cropArea.appendChild = function (node) { cropArea.children.push(node); return node; };
  cropArea.removeChild = function (node) {
    const idx = cropArea.children.indexOf(node);
    if (idx !== -1) { cropArea.children.splice(idx, 1); }
    return node;
  };

  const cancelBtn = makeControl("cancelCropBtn");
  const confirmBtn = makeControl("confirmCropBtn");
  confirmBtn.disabled = true;
  const zoomSlider = makeControl("cropZoom");
  zoomSlider.disabled = true;
  const xSlider = makeControl("cropX");
  xSlider.disabled = true;
  const ySlider = makeControl("cropY");
  ySlider.disabled = true;

  Object.assign(doc.elementsById, {
    pictureUploadForm: form,
    pictureInput: fileInput,
    "picture-error": errorEl,
    pictureClientStatus: statusEl,
    cropDialog: cropDialog,
    cropArea: cropArea,
    cancelCropBtn: cancelBtn,
    confirmCropBtn: confirmBtn,
    cropZoom: zoomSlider,
    cropX: xSlider,
    cropY: ySlider
  });

  // Model the real Cropper.js 2.x UMD bundle global: a module namespace object whose Cropper
  // property is the constructor class. Calling new Cropper(...) directly throws TypeError.
  const cropperNamespace = {
    Cropper: function () {
      cropperConstructed++;
      const canvas = {
        getBoundingClientRect: function () { return { left: 0, top: 0, width: 200, height: 200 }; }
      };
      const cImage = {
        getBoundingClientRect: function () { return { left: 0, top: 25, width: 200, height: 150 }; },
        $ready: function (cb) {
          const p = Promise.resolve(this);
          if (typeof cb === "function") {
            p.then(function () { cb(); });
          }
          return p;
        }
      };
      const sel = new Target();
      sel.x = 0;
      sel.y = 0;
      sel.width = 0;
      sel.height = 0;
      sel.$change = function (x, y, w, h) { sel.x = x; sel.y = y; sel.width = w; sel.height = h; };
      this.getCropperCanvas = function () { return canvas; };
      this.getCropperImage = function () { return cImage; };
      this.getCropperSelection = function () { return sel; };
      this.destroy = function () { destroyCount++; };
    }
  };

  function FakeFile(parts, name, fileOpts) {
    this.name = name;
    this.type = (fileOpts && fileOpts.type) || "";
    this.size = parts && parts[0] && parts[0].size ? parts[0].size : 0;
  }

  function FakeDataTransfer() {
    const list = [];
    this.items = { add: function (f) { list.push(f); } };
    this.files = list;
  }

  function FakeFileReader() {
    const self = this;
    const listeners = {};
    this.result = null;
    this.addEventListener = function (t, fn) { (listeners[t] = listeners[t] || []).push(fn); };
    this.readAsDataURL = function () {
      self.result = "data:image/png;base64,AA==";
      (listeners.load || []).forEach(function (fn) { fn(); });
    };
  }

  const win = {
    setTimeout: function (fn) { fn(); return 1; },
    clearTimeout: function () {}
  };

  const context = {
    document: doc,
    window: win,
    Cropper: cropperNamespace,
    FileReader: FakeFileReader,
    DataTransfer: FakeDataTransfer,
    File: FakeFile,
    console: console
  };
  vm.createContext(context);
  vm.runInContext(scriptSource, context, { filename: "account-picture.js" });

  function pickFile(name) {
    fileInput.files = [{ name: name, type: "image/png", size: 1024 }];
    fileInput.dispatch("change");
  }

  function pressEscape() {
    const ev = cropDialog.dispatch("cancel");
    if (!ev.defaultPrevented) {
      cropDialog.close();
    }
    return ev.defaultPrevented;
  }

  return {
    pickFile: pickFile,
    pressEscape: pressEscape,
    clickCancel: function () { cancelBtn.dispatch("click"); },
    clickConfirm: function () { confirmBtn.dispatch("click"); },
    resolveBlob: function (blob) {
      const cb = pendingBlobCb;
      pendingBlobCb = null;
      if (cb) { cb(blob); }
    },
    snapshot: function () {
      return {
        dialogOpen: cropDialog.open,
        fileValue: fileInput.value,
        fileCount: fileInput.files.length,
        confirmDisabled: confirmBtn.disabled,
        cancelDisabled: cancelBtn.disabled,
        cropperConstructed: cropperConstructed,
        destroyCount: destroyCount,
        cropAreaChildren: cropArea.children.length,
        submits: submits.slice(),
        errorText: errorEl.textContent,
        errorHidden: errorEl.hidden,
        ariaInvalid: fileInput.getAttribute("aria-invalid"),
        activeElementId: doc.activeElement ? doc.activeElement.id : null
      };
    }
  };
}

let raw = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { raw += chunk; });
process.stdin.on("end", async function () {
  const req = JSON.parse(raw);
  const out = {};

  // 1. Escape dismissal clears #pictureInput and destroys the cropper.
  {
    const env = makeEnv(req.script);
    env.pickFile("photo.png");
    await flushMicrotasks();
    out.escape_opened = env.snapshot();
    out.escape_cancel_prevented = env.pressEscape();
    out.escape_closed = env.snapshot();
  }

  // 2. Cancel button dismissal clears #pictureInput and destroys the cropper.
  {
    const env = makeEnv(req.script);
    env.pickFile("photo.png");
    await flushMicrotasks();
    env.clickCancel();
    out.cancel_closed = env.snapshot();
  }

  // 3. Escape is prevented while submitting, and confirmed close keeps cropped picture.jpg for submit.
  {
    const env = makeEnv(req.script, { deferToBlob: true });
    env.pickFile("photo.png");
    await flushMicrotasks();
    env.clickConfirm();
    out.submit_escape_prevented = env.pressEscape();
    out.submit_while_pending = env.snapshot();
    env.resolveBlob({ size: 1234 });
    out.submit_after_resolve = env.snapshot();
  }

  // 4. Export failure (toBlob returns null) resets state, clears #pictureInput, and shows error.
  {
    const env = makeEnv(req.script, { nullBlob: true });
    env.pickFile("photo.png");
    await flushMicrotasks();
    env.clickConfirm();
    out.null_blob_after = env.snapshot();
  }

  process.stdout.write(JSON.stringify(out));
});
`

// TestAccountPictureJS_CropDialogLifecycle verifies account-picture.js against the real Cropper.js
// 2.x namespace global shape: choosing an image constructs Cropper.Cropper and enables Confirm,
// pressing Escape or clicking Cancel closes the dialog, destroys the cropper and clears
// #pictureInput, Escape is prevented while exporting/submitting without clearing the cropped JPEG
// on confirmed close, and export failure clears the input and surfaces the inline error (#1307).
func TestAccountPictureJS_CropDialogLifecycle(t *testing.T) {
	t.Parallel()
	node, err := exec.LookPath("node")
	require.NoError(t, err, "node must be on PATH")

	scriptBytes, err := fs.ReadFile(staticFS, "static/account-picture.js")
	require.NoError(t, err)

	program := filepath.Join(t.TempDir(), "account-picture-harness.js")
	require.NoError(t, os.WriteFile(program, []byte(accountPictureHarness), 0o600))

	payload, err := json.Marshal(map[string]string{"script": string(scriptBytes)})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), node, program)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(t, cmd.Run(), "node failed: %s", strings.TrimSpace(stderr.String()))

	type submittedFile struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Size int    `json:"size"`
	}
	type snap struct {
		DialogOpen         bool              `json:"dialogOpen"`
		FileValue          string            `json:"fileValue"`
		FileCount          int               `json:"fileCount"`
		ConfirmDisabled    bool              `json:"confirmDisabled"`
		CancelDisabled     bool              `json:"cancelDisabled"`
		CropperConstructed int               `json:"cropperConstructed"`
		DestroyCount       int               `json:"destroyCount"`
		CropAreaChildren   int               `json:"cropAreaChildren"`
		Submits            [][]submittedFile `json:"submits"`
		ErrorText          string            `json:"errorText"`
		ErrorHidden        bool              `json:"errorHidden"`
		AriaInvalid        *string           `json:"ariaInvalid"`
		ActiveElementID    *string           `json:"activeElementId"`
	}
	var got struct {
		EscapeOpened          snap `json:"escape_opened"`
		EscapeCancelPrevented bool `json:"escape_cancel_prevented"`
		EscapeClosed          snap `json:"escape_closed"`
		CancelClosed          snap `json:"cancel_closed"`
		SubmitEscapePrevented bool `json:"submit_escape_prevented"`
		SubmitWhilePending    snap `json:"submit_while_pending"`
		SubmitAfterResolve    snap `json:"submit_after_resolve"`
		NullBlobAfter         snap `json:"null_blob_after"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &got), "raw: %s", stdout.String())

	t.Run("escape clears file input and destroys cropper", func(t *testing.T) {
		assert.True(t, got.EscapeOpened.DialogOpen)
		assert.Equal(t, 1, got.EscapeOpened.CropperConstructed)
		assert.False(t, got.EscapeOpened.ConfirmDisabled)

		assert.False(t, got.EscapeCancelPrevented)
		assert.False(t, got.EscapeClosed.DialogOpen)
		assert.Empty(t, got.EscapeClosed.FileValue)
		assert.Zero(t, got.EscapeClosed.FileCount)
		assert.Equal(t, 1, got.EscapeClosed.DestroyCount)
		assert.Zero(t, got.EscapeClosed.CropAreaChildren)
		assert.True(t, got.EscapeClosed.ConfirmDisabled)
	})

	t.Run("cancel button clears file input and destroys cropper", func(t *testing.T) {
		assert.False(t, got.CancelClosed.DialogOpen)
		assert.Empty(t, got.CancelClosed.FileValue)
		assert.Zero(t, got.CancelClosed.FileCount)
		assert.Equal(t, 1, got.CancelClosed.DestroyCount)
		assert.Zero(t, got.CancelClosed.CropAreaChildren)
	})

	t.Run("escape prevented during submit and confirmed close keeps cropped file", func(t *testing.T) {
		assert.True(t, got.SubmitEscapePrevented)
		assert.True(t, got.SubmitWhilePending.DialogOpen)
		assert.True(t, got.SubmitWhilePending.CancelDisabled)
		assert.True(t, got.SubmitWhilePending.ConfirmDisabled)
		assert.Equal(t, 1, got.SubmitWhilePending.FileCount)
		assert.Zero(t, got.SubmitWhilePending.DestroyCount)
		assert.Empty(t, got.SubmitWhilePending.Submits)

		assert.False(t, got.SubmitAfterResolve.DialogOpen)
		assert.Equal(t, 1, got.SubmitAfterResolve.FileCount)
		require.Len(t, got.SubmitAfterResolve.Submits, 1)
		assert.Equal(t, []submittedFile{{Name: "picture.jpg", Type: "image/jpeg", Size: 1234}}, got.SubmitAfterResolve.Submits[0])
	})

	t.Run("export failure clears file input, re-enables cancel, and shows error", func(t *testing.T) {
		assert.False(t, got.NullBlobAfter.DialogOpen)
		assert.False(t, got.NullBlobAfter.CancelDisabled)
		assert.Empty(t, got.NullBlobAfter.FileValue)
		assert.Zero(t, got.NullBlobAfter.FileCount)
		assert.Equal(t, 1, got.NullBlobAfter.DestroyCount)
		assert.Zero(t, got.NullBlobAfter.CropAreaChildren)
		assert.Empty(t, got.NullBlobAfter.Submits)
		assert.Equal(t, "Unreadable image.", got.NullBlobAfter.ErrorText)
		assert.False(t, got.NullBlobAfter.ErrorHidden)
		require.NotNil(t, got.NullBlobAfter.AriaInvalid)
		assert.Equal(t, "true", *got.NullBlobAfter.AriaInvalid)
		require.NotNil(t, got.NullBlobAfter.ActiveElementID)
		assert.Equal(t, "pictureInput", *got.NullBlobAfter.ActiveElementID)
	})
}
