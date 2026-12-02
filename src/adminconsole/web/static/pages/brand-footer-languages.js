// brand-footer-languages.js runs the per-language label picker and Remove buttons under each
// footer link in the brand editor (#956). The server draws each built-in language's row on view
// only while it holds a label or is the refused field, and hidden otherwise, with a picker of the
// hidden rows' languages beside Add (kept in the page and hidden while no row is hidden), a hidden
// refusal under the picker, and a status region.
//
// Add shows the chosen language's row, focuses its input, removes it from the picker, resets the
// picker to its first entry, and hides the picker and Add once no row is hidden. Add with nothing
// chosen moves focus to the picker and shows the inline refusal until a language is chosen.
// Remove empties the row's input, clears any server refusal on it while keeping the shared hint,
// fires a bubbling input event so brand-preview.js drops the label at once, hides the row, returns
// the language to the picker in built-in order (showing the picker again if it was hidden), moves
// focus to the next shown language's Remove in that link (else the one before, else the picker),
// and announces the removal in the status region. On pageshow (as after the browser's Back), any
// hidden row whose input the browser restored a non-blank label into is shown again and leaves the
// picker. Every word and language name shown comes from the template.

(function () {
  // Matches any character outside Unicode's White_Space property, matching Go's strings.TrimSpace
  // (where U+0085 is blank and U+FEFF is not, unlike JavaScript's String.prototype.trim).
  const nonWhiteSpace = /\P{White_Space}/u;

  // describedBy adds token to, or takes it from, a field's aria-describedby.
  function describedBy(field, token, on) {
    const tokens = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(function (t) {
      return t && t !== token;
    });
    if (on) {
      tokens.push(token);
    }
    if (tokens.length > 0) {
      field.setAttribute("aria-describedby", tokens.join(" "));
    } else {
      field.removeAttribute("aria-describedby");
    }
  }

  function setUp(group) {
    const rows = Array.from(group.querySelectorAll("[data-footer-language]"));
    const picker = group.querySelector("[data-footer-language-picker]");
    const select = group.querySelector("[data-footer-language-select]");
    const addBtn = group.querySelector("[data-footer-language-add]");
    const errorEl = group.querySelector("[data-footer-language-error]");
    const statusEl = group.querySelector("[data-footer-language-status]");
    const placeholder = select ? select.querySelector('option[value=""]') : null;
    if (!picker || !select || !addBtn || !errorEl || !statusEl || !placeholder) {
      return;
    }

    let statusTimer = 0;

    function clearStatus() {
      clearTimeout(statusTimer);
      statusTimer = 0;
      statusEl.textContent = "";
    }

    // announceRemoved clears the status region first and writes the removal message in a later
    // task so consecutive removals each change the live region's text instead of repeating it.
    function announceRemoved() {
      const message = statusEl.dataset.removed || "";
      clearStatus();
      if (!message) {
        return;
      }
      statusTimer = setTimeout(function () {
        statusTimer = 0;
        statusEl.textContent = message;
      }, 0);
    }

    function clearPickerRefusal() {
      errorEl.hidden = true;
      select.removeAttribute("aria-invalid");
      if (errorEl.id) {
        describedBy(select, errorEl.id, false);
      }
    }

    function refusePicker() {
      errorEl.hidden = false;
      select.setAttribute("aria-invalid", "true");
      if (errorEl.id) {
        describedBy(select, errorEl.id, true);
      }
      select.focus();
    }

    // syncPicker rebuilds the picker's options from the hidden rows in DOM (built-in) order and
    // hides the picker container while no row is hidden.
    function syncPicker(preserveSelection) {
      const prev = preserveSelection ? select.value : "";
      const hiddenRows = rows.filter(function (row) {
        return row.hidden;
      });
      const options = [placeholder];
      for (const row of hiddenRows) {
        const tag = row.dataset.footerLanguage || "";
        const opt = document.createElement("option");
        opt.value = tag;
        opt.setAttribute("lang", tag);
        opt.textContent = row.dataset.footerLanguageLabel || "";
        options.push(opt);
      }
      select.replaceChildren(...options);
      const keep = preserveSelection && prev !== "" && hiddenRows.some(function (row) {
        return row.dataset.footerLanguage === prev;
      });
      select.value = keep ? prev : "";
      picker.hidden = hiddenRows.length === 0;
      if (picker.hidden) {
        clearPickerRefusal();
      }
    }

    function clearRowRefusal(row, input) {
      input.removeAttribute("aria-invalid");
      input.removeAttribute("autofocus");
      const rowError = row.querySelector(".field-error");
      const errorId = (rowError && rowError.id) || (input.id ? input.id + "-error" : "");
      if (errorId) {
        describedBy(input, errorId, false);
      }
      if (rowError) {
        rowError.remove();
      }
    }

    function addLanguage() {
      const tag = select.value;
      if (!tag) {
        refusePicker();
        return;
      }
      const row = rows.find(function (r) {
        return r.dataset.footerLanguage === tag;
      });
      if (!row) {
        return;
      }
      clearPickerRefusal();
      row.hidden = false;
      syncPicker(false);
      clearStatus();
      const input = row.querySelector("input");
      if (input) {
        input.focus();
      }
    }

    function removeRow(row) {
      const shown = rows.filter(function (r) {
        return !r.hidden;
      });
      const index = shown.indexOf(row);
      const nextRow = shown[index + 1] || shown[index - 1] || null;
      const input = row.querySelector("input");
      if (input) {
        input.value = "";
        clearRowRefusal(row, input);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
      row.hidden = true;
      syncPicker(true);
      if (nextRow) {
        const nextRemove = nextRow.querySelector("[data-footer-language-remove]");
        if (nextRemove) {
          nextRemove.focus();
        }
      } else {
        select.focus();
      }
      announceRemoved();
    }

    function restoreRows() {
      let changed = false;
      for (const row of rows) {
        if (!row.hidden) {
          continue;
        }
        const input = row.querySelector("input");
        if (input && nonWhiteSpace.test(input.value)) {
          row.hidden = false;
          changed = true;
        }
      }
      if (changed) {
        syncPicker(true);
      }
    }

    addBtn.addEventListener("click", addLanguage);
    select.addEventListener("change", function () {
      if (select.value !== "") {
        clearPickerRefusal();
      }
    });
    group.addEventListener("click", function (event) {
      const removeBtn = event.target && event.target.closest ? event.target.closest("[data-footer-language-remove]") : null;
      if (!removeBtn) {
        return;
      }
      const row = removeBtn.closest("[data-footer-language]");
      if (row && rows.indexOf(row) >= 0 && !row.hidden) {
        removeRow(row);
      }
    });

    restoreRows();
    window.addEventListener("pageshow", restoreRows);
  }

  for (const group of document.querySelectorAll("[data-footer-languages]")) {
    setUp(group);
  }
})();
