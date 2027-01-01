// account-picture.js progressively enhances the auth server's Profile picture card (#1276).
// Without JavaScript, the multipart <form> submits the chosen file directly to POST /account/picture.
// With JavaScript, choosing an image opens #cropDialog using vendored Cropper.js 2.x, lets the user
// frame a 1:1 square via pointer or keyboard sliders, draws the cropped square clamped to 10-512px,
// places the JPEG File into #pictureInput via DataTransfer, and submits the native form so PRG and
// server-side validation stay identical. All user-visible strings come from data-* attributes.
(function () {
  const form = document.getElementById("pictureUploadForm");
  const fileInput = document.getElementById("pictureInput");
  const errorEl = document.getElementById("picture-error");
  const statusEl = document.getElementById("pictureClientStatus");
  const cropDialog = document.getElementById("cropDialog");
  const cropArea = document.getElementById("cropArea");
  const cancelBtn = document.getElementById("cancelCropBtn");
  const confirmBtn = document.getElementById("confirmCropBtn");
  const zoomSlider = document.getElementById("cropZoom");
  const xSlider = document.getElementById("cropX");
  const ySlider = document.getElementById("cropY");
  if (!form || !fileInput || !cropDialog || !cropArea || !cancelBtn || !confirmBtn || typeof Cropper === "undefined" || typeof Cropper.Cropper !== "function") {
    return;
  }

  const allowedTypes = ["image/jpeg", "image/png", "image/gif", "image/webp"];
  const maxSize = Number(form.dataset.maxSize) || (3 * 1024 * 1024);
  const outputMin = 10;
  const outputMax = 512;
  const minShare = 0.1;

  let cropper = null;
  let source = null;
  let natural = null;
  let crop = null;
  let drawn = null;
  let resizeObserver = null;
  let submitting = false;
  let choice = 0;
  let announceTimer = 0;

  function setDescribedByError(on) {
    const tokens = (fileInput.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter(function (token) { return token && token !== "picture-error"; });
    if (on) {
      tokens.unshift("picture-error");
    }
    if (tokens.length > 0) {
      fileInput.setAttribute("aria-describedby", tokens.join(" "));
    } else {
      fileInput.removeAttribute("aria-describedby");
    }
  }

  function showError(msg) {
    const text = msg || "";
    if (announceTimer) {
      window.clearTimeout(announceTimer);
      announceTimer = 0;
    }
    if (statusEl) {
      statusEl.textContent = "";
    }
    if (errorEl) {
      errorEl.textContent = text;
      errorEl.hidden = !text;
    }
    if (text) {
      fileInput.setAttribute("aria-invalid", "true");
      setDescribedByError(true);
      if (statusEl) {
        announceTimer = window.setTimeout(function () {
          announceTimer = 0;
          statusEl.textContent = text;
        }, 0);
      }
      fileInput.focus();
    } else {
      fileInput.removeAttribute("aria-invalid");
      setDescribedByError(false);
    }
  }

  function clamp(v, lo, hi) {
    return Math.min(Math.max(v, lo), hi);
  }

  function setSlidersEnabled(on) {
    if (zoomSlider) { zoomSlider.disabled = !on; }
    if (xSlider) { xSlider.disabled = !on; }
    if (ySlider) { ySlider.disabled = !on; }
    confirmBtn.disabled = !on;
  }

  function syncSliders() {
    if (!crop || !natural || !zoomSlider || !xSlider || !ySlider) {
      return;
    }
    const maxSide = Math.min(natural.width, natural.height);
    const minSide = Math.max(1, Math.min(maxSide, Math.round(maxSide * minShare)));
    const span = Math.max(1, maxSide - minSide);
    zoomSlider.value = String(Math.round(((maxSide - crop.size) / span) * 100));
    const maxX = Math.max(0, natural.width - crop.size);
    const maxY = Math.max(0, natural.height - crop.size);
    xSlider.value = maxX > 0 ? String(Math.round((crop.x / maxX) * 100)) : "50";
    ySlider.value = maxY > 0 ? String(Math.round((crop.y / maxY) * 100)) : "50";
  }

  function drawSelection() {
    if (!cropper || !drawn || !crop || !natural) {
      return;
    }
    const sel = cropper.getCropperSelection();
    if (!sel) {
      return;
    }
    const sx = drawn.width / natural.width;
    const sy = drawn.height / natural.height;
    sel.$change(
      drawn.x + crop.x * sx,
      drawn.y + crop.y * sy,
      crop.size * sx,
      crop.size * sy
    );
  }

  function readSelection(event) {
    const box = event && event.detail;
    if (!cropper || !drawn || !natural || !box || drawn.width <= 0 || drawn.height <= 0) {
      return;
    }
    if (box.width <= 0 || box.height <= 0) {
      event.preventDefault();
      return;
    }
    const sx = natural.width / drawn.width;
    const sy = natural.height / drawn.height;
    const maxSide = Math.min(natural.width, natural.height);
    const minSide = Math.max(1, Math.min(maxSide, Math.round(maxSide * minShare)));
    const rawSide = Math.min(box.width * sx, box.height * sy);
    const rawX = (box.x - drawn.x) * sx;
    const rawY = (box.y - drawn.y) * sy;
    const side = clamp(rawSide, minSide, maxSide);
    const x = clamp(rawX, 0, natural.width - side);
    const y = clamp(rawY, 0, natural.height - side);
    const epsilon = 1e-3;
    if (Math.abs(side - rawSide) > epsilon || Math.abs(x - rawX) > epsilon || Math.abs(y - rawY) > epsilon) {
      event.preventDefault();
      const moved = crop && Math.abs(rawSide - crop.size) < 1e-2;
      if (moved) {
        crop = { x: x, y: y, size: side };
        queueMicrotask(function () {
          if (cropper && drawn && !submitting) {
            drawSelection();
            syncSliders();
          }
        });
      }
      return;
    }
    crop = { x: x, y: y, size: side };
    syncSliders();
  }

  // The cropper's elements: the image neither moves nor scales so wheel/pinch gestures cannot
  // desync the preview from the exported crop, and the selection stays square with pointer handles
  // hidden from assistive technology (matching adminconsole's image-upload.js).
  function cropTemplate() {
    const handles = ["n", "e", "s", "w", "ne", "nw", "se", "sw"].map(function (side) {
      return '<cropper-handle action="' + side + '-resize"></cropper-handle>';
    }).join("");
    return '<cropper-canvas background>'
      + '<cropper-image initial-fit="contain"></cropper-image>'
      + '<cropper-shade hidden aria-hidden="true"></cropper-shade>'
      + '<cropper-selection movable resizable precise aria-hidden="true" aspect-ratio="1">'
      + '<cropper-grid bordered covered></cropper-grid>'
      + '<cropper-crosshair centered></cropper-crosshair>'
      + '<cropper-handle action="move" theme-color="rgba(255, 255, 255, 0.35)"></cropper-handle>'
      + handles
      + '</cropper-selection>'
      + '</cropper-canvas>';
  }

  // fit measures where the image is drawn in the canvas.
  function fit() {
    if (!cropper) {
      return;
    }
    const canvas = cropper.getCropperCanvas();
    const image = cropper.getCropperImage();
    if (!canvas || !image) {
      return;
    }
    const cRect = canvas.getBoundingClientRect();
    const iRect = image.getBoundingClientRect();
    drawn = {
      x: iRect.left - cRect.left,
      y: iRect.top - cRect.top,
      width: iRect.width,
      height: iRect.height
    };
  }

  // refit re-centers the image when the dialog or viewport resizes, then redraws the crop in the
  // newly measured canvas. The image takes no move or scale from the person, so it allows them
  // for this call alone, matching adminconsole's image-upload.js.
  function refit() {
    if (!cropper || !drawn) {
      return;
    }
    const image = cropper.getCropperImage();
    if (!image) {
      return;
    }
    image.translatable = true;
    image.scalable = true;
    image.$center("contain");
    image.translatable = false;
    image.scalable = false;
    fit();
    drawSelection();
    syncSliders();
  }

  function disconnectResizeObserver() {
    if (resizeObserver) {
      resizeObserver.disconnect();
      resizeObserver = null;
    }
  }

  function teardown() {
    disconnectResizeObserver();
    if (cropper) {
      cropper.destroy();
      cropper = null;
    }
    while (cropArea.firstChild) {
      cropArea.removeChild(cropArea.firstChild);
    }
    source = null;
    natural = null;
    crop = null;
    drawn = null;
    setSlidersEnabled(false);
  }

  function openCrop(img) {
    teardown();
    source = img;
    natural = { width: img.naturalWidth, height: img.naturalHeight };
    const side = Math.min(natural.width, natural.height);
    crop = {
      x: (natural.width - side) / 2,
      y: (natural.height - side) / 2,
      size: side
    };
    cropArea.appendChild(img);
    if (!cropDialog.open) {
      cropDialog.showModal();
    }

    // The bundle's global, Cropper, is its module: the class is its Cropper.
    const opened = new Cropper.Cropper(img, { container: cropArea, template: cropTemplate() });
    cropper = opened;
    const canvas = opened.getCropperCanvas();
    const cImage = opened.getCropperImage();
    const sel = opened.getCropperSelection();
    if (!canvas || !cImage || !sel) {
      teardown();
      cropDialog.close();
      showError(form.dataset.errUnreadable);
      return;
    }
    sel.aspectRatio = 1;
    sel.movable = true;
    sel.resizable = true;
    sel.precise = true;

    cImage.$ready(function () {
      if (cropper !== opened) {
        return;
      }
      fit();
      drawSelection();
      syncSliders();
      setSlidersEnabled(true);
      if (typeof ResizeObserver === "function") {
        resizeObserver = new ResizeObserver(refit);
        resizeObserver.observe(canvas);
      }
    });

    sel.addEventListener("change", readSelection);
  }

  if (zoomSlider) {
    zoomSlider.addEventListener("input", function () {
      if (!crop || !natural) { return; }
      const maxSide = Math.min(natural.width, natural.height);
      const minSide = Math.max(1, Math.min(maxSide, Math.round(maxSide * minShare)));
      const newSize = maxSide - ((Number(zoomSlider.value) / 100) * (maxSide - minSide));
      const cx = crop.x + crop.size / 2;
      const cy = crop.y + crop.size / 2;
      crop.size = clamp(newSize, minSide, maxSide);
      crop.x = clamp(cx - crop.size / 2, 0, natural.width - crop.size);
      crop.y = clamp(cy - crop.size / 2, 0, natural.height - crop.size);
      drawSelection();
      syncSliders();
    });
  }

  if (xSlider) {
    xSlider.addEventListener("input", function () {
      if (!crop || !natural) { return; }
      const maxX = Math.max(0, natural.width - crop.size);
      crop.x = (Number(xSlider.value) / 100) * maxX;
      drawSelection();
    });
  }

  if (ySlider) {
    ySlider.addEventListener("input", function () {
      if (!crop || !natural) { return; }
      const maxY = Math.max(0, natural.height - crop.size);
      crop.y = (Number(ySlider.value) / 100) * maxY;
      drawSelection();
    });
  }

  function failConfirm() {
    submitting = false;
    cancelBtn.disabled = false;
    fileInput.value = "";
    teardown();
    if (cropDialog.open) {
      cropDialog.close();
    }
    showError(form.dataset.errUnreadable);
  }

  cancelBtn.addEventListener("click", function () {
    if (submitting) { return; }
    cropDialog.close();
  });

  cropDialog.addEventListener("cancel", function (event) {
    if (submitting) {
      event.preventDefault();
    }
  });

  cropDialog.addEventListener("close", function () {
    disconnectResizeObserver();
    if (!submitting) {
      fileInput.value = "";
      teardown();
    }
  });

  confirmBtn.addEventListener("click", function () {
    if (submitting || !source || !crop) {
      return;
    }
    submitting = true;
    setSlidersEnabled(false);
    cancelBtn.disabled = true;

    const side = clamp(Math.round(crop.size), outputMin, outputMax);
    const outCanvas = document.createElement("canvas");
    outCanvas.width = side;
    outCanvas.height = side;
    const ctx = outCanvas.getContext("2d");
    if (!ctx) {
      failConfirm();
      return;
    }
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, side, side);
    ctx.drawImage(source, crop.x, crop.y, crop.size, crop.size, 0, 0, side, side);
    outCanvas.toBlob(function (blob) {
      if (!blob) {
        failConfirm();
        return;
      }
      try {
        const dt = new DataTransfer();
        dt.items.add(new File([blob], "picture.jpg", { type: "image/jpeg" }));
        fileInput.files = dt.files;
        cropDialog.close();
        form.submit();
      } catch (_err) {
        failConfirm();
      }
    }, "image/jpeg", 0.9);
  });

  fileInput.addEventListener("change", function () {
    showError("");
    const file = fileInput.files && fileInput.files[0];
    if (!file || submitting) {
      return;
    }
    if (!allowedTypes.includes(file.type)) {
      fileInput.value = "";
      showError(form.dataset.errInvalidFormat);
      return;
    }
    if (file.size > maxSize) {
      fileInput.value = "";
      showError(form.dataset.errTooLarge);
      return;
    }
    choice++;
    const mine = choice;
    const reader = new FileReader();
    reader.addEventListener("error", function () {
      if (mine === choice) {
        fileInput.value = "";
        showError(form.dataset.errUnreadable);
      }
    });
    reader.addEventListener("load", function () {
      if (mine !== choice) {
        return;
      }
      const img = document.createElement("img");
      img.alt = form.dataset.cropAlt || "";
      img.src = reader.result;
      img.decode().then(function () {
        if (mine === choice) {
          openCrop(img);
        }
      }, function () {
        if (mine === choice) {
          fileInput.value = "";
          showError(form.dataset.errUnreadable);
        }
      });
    });
    reader.readAsDataURL(file);
  });
})();
