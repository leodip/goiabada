// admin-settings-sessions.js updates the Sessions page's polite live hints as the administrator
// switches browser-restart modes or edits session durations (#1204 decision 8). It never disables,
// hides, dims or modifies any duration input when switching modes, and never moves focus or adds
// banners. With scripts off, the template's conditional sentences stay true through edits.

(function () {
  const form = document.querySelector("form[data-sessions-form]");
  if (!form) {
    return;
  }

  const regularWho = document.getElementById("regularSessionsWho");
  const keepWho = document.getElementById("keepSignedInSessionsWho");
  const inactiveBadge = document.getElementById("keepSignedInInactiveBadge");
  const equalNote = document.getElementById("sessionEqualLimitsNote");

  function parseFieldSeconds(baseId) {
    const amountId = baseId + "Amount";
    const container = document.querySelector('[data-duration-field][data-duration-amount-id="' + amountId + '"]');
    const amountEl = document.getElementById(amountId);
    if (!container || !amountEl) {
      return null;
    }
    const selectEl = container.querySelector("[data-duration-unit-select]");
    const hiddenEl = container.querySelector("[data-duration-unit-input]");
    const unit = selectEl && !selectEl.disabled ? selectEl.value : (hiddenEl ? hiddenEl.value : "seconds");
    const minSeconds = parseDurationBound(container.dataset.durationMin);
    const maxSeconds = parseDurationBound(container.dataset.durationMax);
    const parsed = parseDurationAmount(amountEl.value, unit, minSeconds !== null ? minSeconds : 1, maxSeconds);
    return parsed.ok ? parsed.seconds : null;
  }

  function setTextIfChanged(el, text) {
    if (el && el.textContent !== text) {
      el.textContent = text;
    }
  }

  function setHiddenIfChanged(el, hidden) {
    if (el && el.hidden !== hidden) {
      el.hidden = hidden;
    }
  }

  function updateSessionState() {
    const checked = form.querySelector('input[name="keepSignedIn"]:checked');
    const mode = checked ? checked.value : "";

    let regularWhoText = form.dataset.regularWhoConditional || "";
    if (mode === "ask") {
      regularWhoText = form.dataset.regularWhoAsk || "";
    } else if (mode === "always") {
      regularWhoText = form.dataset.regularWhoAlways || "";
    } else if (mode === "never") {
      regularWhoText = form.dataset.regularWhoNever || "";
    }
    setTextIfChanged(regularWho, regularWhoText);

    const inactive = mode === "always" || mode === "never";
    setHiddenIfChanged(inactiveBadge, !inactive);

    let keepWhoText = form.dataset.keepWhoConditional || "";
    if (mode === "ask") {
      keepWhoText = form.dataset.keepWhoAsk || "";
    } else if (mode === "always") {
      keepWhoText = form.dataset.keepWhoAlways || "";
    } else if (mode === "never") {
      keepWhoText = form.dataset.keepWhoNever || "";
    }
    setTextIfChanged(keepWho, keepWhoText);

    if (equalNote) {
      let showEqual = false;
      if (mode === "ask") {
        const regIdle = parseFieldSeconds("userSessionIdleTimeout");
        const regMax = parseFieldSeconds("userSessionMaxLifetime");
        const keepIdle = parseFieldSeconds("keepSignedInIdleTimeout");
        const keepMax = parseFieldSeconds("keepSignedInMaxLifetime");
        showEqual = regIdle !== null && regMax !== null && keepIdle !== null && keepMax !== null &&
          regIdle <= regMax && keepIdle <= keepMax &&
          regIdle === keepIdle && regMax === keepMax;
      }
      setHiddenIfChanged(equalNote, !showEqual);
      setTextIfChanged(equalNote, showEqual ? (form.dataset.equalLimitsActive || "") : "");
    }
  }

  form.addEventListener("change", updateSessionState);
  form.addEventListener("input", updateSessionState);
  form.addEventListener("durationchange", updateSessionState);
  // pageshow comes after the browser restores the form (as on Back), after utils.js has synced units.
  window.addEventListener("pageshow", updateSessionState);
  updateSessionState();
})();
