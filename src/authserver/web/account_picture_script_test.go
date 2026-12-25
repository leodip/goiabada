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
// `img.decode`, `<canvas>` (`getContext`/`toBlob`), `DataTransfer`, `File`, `ResizeObserver`, and
// `form.submit`.
const accountPictureHarness = `"use strict";
const vm = require("vm");

function flushMicrotasks() {
  return new Promise(function (resolve) { setImmediate(resolve); });
}

class FakeEvent {
  constructor(type, detail) {
    this.type = type;
    this.detail = detail;
    this.defaultPrevented = false;
  }
  preventDefault() { this.defaultPrevented = true; }
}

class Target {
  constructor() { this.listeners = {}; }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  dispatch(type, detail) {
    const ev = new FakeEvent(type, detail);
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
  const drawCalls = [];
  let cropperConstructed = 0;
  let lastCropperOptions = null;
  let destroyCount = 0;
  let pendingBlobCb = null;
  let lastSelection = null;
  let lastCanvas = null;
  let lastCImage = null;
  const resizeObservers = [];
  let resizeDisconnectCount = 0;
  let resizeTriggerCount = 0;
  let centerCalls = 0;
  let centerTranslatable = false;
  let centerScalable = false;
  const imgWidth = options.naturalWidth || 800;
  const imgHeight = options.naturalHeight || 600;
  let canvasWidth = 200;
  let canvasHeight = 200;
  let imageRect = null;

  function fittedImageRect() {
    const scale = Math.min(canvasWidth / imgWidth, canvasHeight / imgHeight);
    const width = imgWidth * scale;
    const height = imgHeight * scale;
    return { left: (canvasWidth - width) / 2, top: (canvasHeight - height) / 2, width: width, height: height };
  }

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
          naturalWidth: imgWidth,
          naturalHeight: imgHeight,
          decode: function () { return Promise.resolve(); }
        };
      }
      if (tag === "canvas") {
        return {
          tagName: "CANVAS",
          width: 0,
          height: 0,
          getContext: function () {
            return {
              fillStyle: "",
              fillRect: function () {},
              drawImage: function (_img, sx, sy, sw, sh, dx, dy, dw, dh) {
                drawCalls.push({ sx: sx, sy: sy, sw: sw, sh: sh, dx: dx, dy: dy, dw: dw, dh: dh });
              }
            };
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
  // Also model CropperSelection.$change's real event order: it starts with Cropper's default
  // template box and emits "change" with event.detail BEFORE updating sel.x/y/width/height.
  const cropperNamespace = {
    Cropper: function (_img, cropperOpts) {
      cropperConstructed++;
      lastCropperOptions = cropperOpts || null;
      imageRect = fittedImageRect();
      const canvas = {
        getBoundingClientRect: function () { return { left: 0, top: 0, width: canvasWidth, height: canvasHeight }; }
      };
      const cImage = {
        translatable: false,
        scalable: false,
        getBoundingClientRect: function () { return imageRect; },
        $center: function (mode) {
          centerCalls++;
          centerTranslatable = this.translatable;
          centerScalable = this.scalable;
          if (mode === "contain") {
            imageRect = fittedImageRect();
          }
        },
        $ready: function (cb) {
          const p = Promise.resolve(this);
          if (typeof cb === "function") {
            p.then(function () { cb(); });
          }
          return p;
        }
      };
      const sel = new Target();
      // Cropper.js default template initializes the selection to a centered half-size box.
      sel.x = 50;
      sel.y = 50;
      sel.width = 100;
      sel.height = 100;
      sel.$change = function (x, y, w, h) {
        if (!sel.precise) {
          x = Math.round(x);
          y = Math.round(y);
          w = Math.round(w);
          h = Math.round(h);
        }
        const ev = sel.dispatch("change", { x: x, y: y, width: w, height: h });
        if (!ev.defaultPrevented) {
          sel.x = x;
          sel.y = y;
          sel.width = w;
          sel.height = h;
        }
        return ev;
      };
      lastSelection = sel;
      lastCanvas = canvas;
      lastCImage = cImage;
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

  function FakeResizeObserver(callback) {
    this.callback = callback;
    this.targets = [];
    this.disconnected = false;
    resizeObservers.push(this);
  }
  FakeResizeObserver.prototype.observe = function (target) { this.targets.push(target); };
  FakeResizeObserver.prototype.disconnect = function () {
    if (!this.disconnected) {
      this.disconnected = true;
      resizeDisconnectCount++;
    }
  };

  const win = {
    setTimeout: function (fn) { fn(); return 1; },
    clearTimeout: function () {}
  };

  const context = {
    document: doc,
    window: win,
    Cropper: cropperNamespace,
    ResizeObserver: FakeResizeObserver,
    FileReader: FakeFileReader,
    DataTransfer: FakeDataTransfer,
    File: FakeFile,
    queueMicrotask: queueMicrotask,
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
    setXSlider: function (v) { xSlider.value = String(v); xSlider.dispatch("input"); },
    setZoomSlider: function (v) { zoomSlider.value = String(v); zoomSlider.dispatch("input"); },
    dragSelection: function (x, y, w, h) { return lastSelection ? lastSelection.$change(x, y, w, h) : null; },
    resizeCanvas: function (w, h) {
      canvasWidth = w;
      canvasHeight = h;
      resizeObservers.forEach(function (observer) {
        if (!observer.disconnected) {
          resizeTriggerCount++;
          observer.callback([{ target: lastCanvas }], observer);
        }
      });
    },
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
        zoomValue: zoomSlider.value,
        xValue: xSlider.value,
        yValue: ySlider.value,
        cropperConstructed: cropperConstructed,
        cropperTemplate: lastCropperOptions && typeof lastCropperOptions.template === "string" ? lastCropperOptions.template : "",
        selection: lastSelection ? { x: lastSelection.x, y: lastSelection.y, width: lastSelection.width, height: lastSelection.height } : null,
        destroyCount: destroyCount,
        cropAreaChildren: cropArea.children.length,
        submits: submits.slice(),
        drawCalls: drawCalls.slice(),
        errorText: errorEl.textContent,
        errorHidden: errorEl.hidden,
        ariaInvalid: fileInput.getAttribute("aria-invalid"),
        activeElementId: doc.activeElement ? doc.activeElement.id : null,
        resizeObservers: resizeObservers.length,
        resizeDisconnects: resizeDisconnectCount,
        resizeTriggers: resizeTriggerCount,
        resizeObservedCanvas: resizeObservers.some(function (observer) {
          return observer.targets.indexOf(lastCanvas) !== -1;
        }),
        centerCalls: centerCalls,
        centerTranslatable: centerTranslatable,
        centerScalable: centerScalable,
        imageTranslatable: lastCImage ? lastCImage.translatable : false,
        imageScalable: lastCImage ? lastCImage.scalable : false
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

  // 5. Untouched 640x640 crop exports the whole square (not Cropper's default half-size selection).
  {
    const env = makeEnv(req.script, { naturalWidth: 640, naturalHeight: 640 });
    env.pickFile("square.png");
    await flushMicrotasks();
    env.clickConfirm();
    out.untouched_square = env.snapshot();
  }

  // 6. Sliders and pointer drag update the exported crop instead of snapping back to the previous box.
  {
    const env = makeEnv(req.script, { naturalWidth: 900, naturalHeight: 300 });
    env.pickFile("strip.png");
    await flushMicrotasks();
    env.setXSlider(0);
    out.after_x_slider = env.snapshot();
    env.setZoomSlider(100);
    out.after_zoom_slider = env.snapshot();
    // Simulate dragging a 300x300 box onto the right third (x=600..900 -> drawn x=133.333..200, w=66.667).
    env.dragSelection(200 - (200 / 3), 200 / 3, 200 / 3, 200 / 3);
    out.after_drag = env.snapshot();
    env.clickConfirm();
    out.after_drag_confirm = env.snapshot();
  }

  // 7. Out-of-bounds drag is prevented and snapped back to the image edge; out-of-bounds resize is rejected.
  {
    const env = makeEnv(req.script, { naturalWidth: 900, naturalHeight: 300 });
    env.pickFile("strip.png");
    await flushMicrotasks();
    // Move the 300x300 box (drawn 66.667x66.667) off the left edge (x = -50).
    const moveEv = env.dragSelection(-50, 200 / 3, 200 / 3, 200 / 3);
    out.oob_move_prevented = Boolean(moveEv && moveEv.defaultPrevented);
    await flushMicrotasks();
    out.oob_after_move = env.snapshot();
    // Resize past the image's bottom edge (drawn height is 66.667; ask for 120x120).
    const resizeEv = env.dragSelection(0, 200 / 3, 120, 120);
    out.oob_resize_prevented = Boolean(resizeEv && resizeEv.defaultPrevented);
    await flushMicrotasks();
    out.oob_after_resize = env.snapshot();
    // Collapse selection to 0x0 (dragging NW handle onto SE corner) must also be prevented.
    const zeroEv = env.dragSelection(0, 200 / 3, 0, 0);
    out.oob_zero_prevented = Boolean(zeroEv && zeroEv.defaultPrevented);
    await flushMicrotasks();
    out.oob_after_zero = env.snapshot();
  }

  // 8. Resizing the canvas refits and redraws an edited crop without resetting it;
  // confirming disconnects the observer and exports the same natural-image region.
  {
    const env = makeEnv(req.script, { naturalWidth: 1600, naturalHeight: 1200 });
    env.pickFile("portrait.png");
    await flushMicrotasks();
    env.setZoomSlider(100);
    env.setXSlider(20);
    out.resize_before = env.snapshot();
    env.resizeCanvas(200, 100);
    await flushMicrotasks();
    out.resize_after = env.snapshot();
    env.clickConfirm();
    out.resize_confirm = env.snapshot();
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
	type drawCall struct {
		SX float64 `json:"sx"`
		SY float64 `json:"sy"`
		SW float64 `json:"sw"`
		SH float64 `json:"sh"`
		DW float64 `json:"dw"`
		DH float64 `json:"dh"`
	}
	type selectionBox struct {
		X      float64 `json:"x"`
		Y      float64 `json:"y"`
		Width  float64 `json:"width"`
		Height float64 `json:"height"`
	}
	type snap struct {
		DialogOpen           bool              `json:"dialogOpen"`
		FileValue            string            `json:"fileValue"`
		FileCount            int               `json:"fileCount"`
		ConfirmDisabled      bool              `json:"confirmDisabled"`
		CancelDisabled       bool              `json:"cancelDisabled"`
		ZoomValue            string            `json:"zoomValue"`
		XValue               string            `json:"xValue"`
		YValue               string            `json:"yValue"`
		CropperConstructed   int               `json:"cropperConstructed"`
		CropperTemplate      string            `json:"cropperTemplate"`
		Selection            *selectionBox     `json:"selection"`
		DestroyCount         int               `json:"destroyCount"`
		CropAreaChildren     int               `json:"cropAreaChildren"`
		Submits              [][]submittedFile `json:"submits"`
		DrawCalls            []drawCall        `json:"drawCalls"`
		ErrorText            string            `json:"errorText"`
		ErrorHidden          bool              `json:"errorHidden"`
		AriaInvalid          *string           `json:"ariaInvalid"`
		ActiveElementID      *string           `json:"activeElementId"`
		ResizeObservers      int               `json:"resizeObservers"`
		ResizeDisconnects    int               `json:"resizeDisconnects"`
		ResizeTriggers       int               `json:"resizeTriggers"`
		ResizeObservedCanvas bool              `json:"resizeObservedCanvas"`
		CenterCalls          int               `json:"centerCalls"`
		CenterTranslatable   bool              `json:"centerTranslatable"`
		CenterScalable       bool              `json:"centerScalable"`
		ImageTranslatable    bool              `json:"imageTranslatable"`
		ImageScalable        bool              `json:"imageScalable"`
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
		UntouchedSquare       snap `json:"untouched_square"`
		AfterXSlider          snap `json:"after_x_slider"`
		AfterZoomSlider       snap `json:"after_zoom_slider"`
		AfterDrag             snap `json:"after_drag"`
		AfterDragConfirm      snap `json:"after_drag_confirm"`
		OOBMovePrevented      bool `json:"oob_move_prevented"`
		OOBAfterMove          snap `json:"oob_after_move"`
		OOBResizePrevented    bool `json:"oob_resize_prevented"`
		OOBAfterResize        snap `json:"oob_after_resize"`
		OOBZeroPrevented      bool `json:"oob_zero_prevented"`
		OOBAfterZero          snap `json:"oob_after_zero"`
		ResizeBefore          snap `json:"resize_before"`
		ResizeAfter           snap `json:"resize_after"`
		ResizeConfirm         snap `json:"resize_confirm"`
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
		assert.Equal(t, 1, got.EscapeClosed.ResizeDisconnects)
		assert.Zero(t, got.EscapeClosed.CropAreaChildren)
		assert.True(t, got.EscapeClosed.ConfirmDisabled)
	})

	t.Run("cancel button clears file input and destroys cropper", func(t *testing.T) {
		assert.False(t, got.CancelClosed.DialogOpen)
		assert.Empty(t, got.CancelClosed.FileValue)
		assert.Zero(t, got.CancelClosed.FileCount)
		assert.Equal(t, 1, got.CancelClosed.DestroyCount)
		assert.Equal(t, 1, got.CancelClosed.ResizeDisconnects)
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
		assert.Equal(t, 1, got.SubmitAfterResolve.ResizeDisconnects, "confirmed close must disconnect the resize observer")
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

	t.Run("untouched square exports whole image instead of stale default selection", func(t *testing.T) {
		require.Len(t, got.UntouchedSquare.DrawCalls, 1)
		dc := got.UntouchedSquare.DrawCalls[0]
		assert.InDelta(t, 0, dc.SX, 1)
		assert.InDelta(t, 0, dc.SY, 1)
		assert.InDelta(t, 640, dc.SW, 1)
		assert.InDelta(t, 640, dc.SH, 1)
		assert.InDelta(t, 512, dc.DW, 0.1)
		assert.InDelta(t, 512, dc.DH, 0.1)
	})

	t.Run("sliders and pointer drag read event.detail and export the framed square", func(t *testing.T) {
		assert.Equal(t, "0", got.AfterXSlider.XValue)
		assert.Equal(t, "100", got.AfterZoomSlider.ZoomValue)
		assert.Equal(t, "0", got.AfterDrag.ZoomValue)
		assert.Equal(t, "100", got.AfterDrag.XValue)
		require.Len(t, got.AfterDragConfirm.DrawCalls, 1)
		dc := got.AfterDragConfirm.DrawCalls[0]
		assert.InDelta(t, 600, dc.SX, 1)
		assert.InDelta(t, 0, dc.SY, 1)
		assert.InDelta(t, 300, dc.SW, 1)
		assert.InDelta(t, 300, dc.SH, 1)
	})

	t.Run("crop template locks image transforms and keeps selection inside image", func(t *testing.T) {
		tmpl := got.EscapeOpened.CropperTemplate
		assert.Contains(t, tmpl, `<cropper-image initial-fit="contain"></cropper-image>`)
		assert.NotContains(t, tmpl, "scalable")
		assert.NotContains(t, tmpl, "rotatable")
		assert.NotContains(t, tmpl, "translatable")
		assert.NotContains(t, tmpl, "skewable")
		assert.NotContains(t, tmpl, `action="select"`)

		assert.True(t, got.OOBMovePrevented)
		require.NotNil(t, got.OOBAfterMove.Selection)
		assert.InDelta(t, 0, got.OOBAfterMove.Selection.X, 0.5)
		assert.Equal(t, "0", got.OOBAfterMove.XValue)

		assert.True(t, got.OOBResizePrevented)
		require.NotNil(t, got.OOBAfterResize.Selection)
		assert.InDelta(t, 200.0/3.0, got.OOBAfterResize.Selection.Width, 0.5)

		assert.True(t, got.OOBZeroPrevented)
		require.NotNil(t, got.OOBAfterZero.Selection)
		assert.InDelta(t, 200.0/3.0, got.OOBAfterZero.Selection.Width, 0.5)
	})
	t.Run("canvas resize recenters an edited crop and confirmed close disconnects observer", func(t *testing.T) {
		assert.True(t, got.ResizeBefore.ResizeObservedCanvas)
		assert.Equal(t, 1, got.ResizeBefore.ResizeObservers)
		assert.Zero(t, got.ResizeBefore.ResizeDisconnects)
		assert.Equal(t, "100", got.ResizeBefore.ZoomValue)
		assert.Equal(t, "20", got.ResizeBefore.XValue)
		require.NotNil(t, got.ResizeBefore.Selection)
		assert.InDelta(t, 37, got.ResizeBefore.Selection.X, 0.5)
		assert.InDelta(t, 92.5, got.ResizeBefore.Selection.Y, 0.5)
		assert.InDelta(t, 15, got.ResizeBefore.Selection.Width, 0.5)
		assert.InDelta(t, 15, got.ResizeBefore.Selection.Height, 0.5)

		assert.Equal(t, 1, got.ResizeAfter.ResizeTriggers)
		assert.Zero(t, got.ResizeAfter.ResizeDisconnects)
		assert.Equal(t, 1, got.ResizeAfter.CenterCalls)
		assert.True(t, got.ResizeAfter.CenterTranslatable)
		assert.True(t, got.ResizeAfter.CenterScalable)
		assert.False(t, got.ResizeAfter.ImageTranslatable)
		assert.False(t, got.ResizeAfter.ImageScalable)
		assert.Equal(t, "100", got.ResizeAfter.ZoomValue)
		assert.Equal(t, "20", got.ResizeAfter.XValue)
		assert.Equal(t, "50", got.ResizeAfter.YValue)
		require.NotNil(t, got.ResizeAfter.Selection)
		assert.InDelta(t, 58, got.ResizeAfter.Selection.X, 0.5)
		assert.InDelta(t, 45, got.ResizeAfter.Selection.Y, 0.5)
		assert.InDelta(t, 10, got.ResizeAfter.Selection.Width, 0.5)
		assert.InDelta(t, 10, got.ResizeAfter.Selection.Height, 0.5)

		assert.Equal(t, 1, got.ResizeConfirm.ResizeDisconnects)
		require.Len(t, got.ResizeConfirm.Submits, 1)
		require.Len(t, got.ResizeConfirm.DrawCalls, 1)
		dc := got.ResizeConfirm.DrawCalls[0]
		assert.InDelta(t, 296, dc.SX, 1)
		assert.InDelta(t, 540, dc.SY, 1)
		assert.InDelta(t, 120, dc.SW, 1)
		assert.InDelta(t, 120, dc.SH, 1)
		assert.InDelta(t, 120, dc.DW, 1)
		assert.InDelta(t, 120, dc.DH, 1)
	})

}
