// remembered-browsers.js handles forgetting one or all remembered browsers and retrying a failed
// remembered-browser load on the Account Sessions page and a selected user's Sessions tab (#1170
// decision 7). Each destructive action confirms in its standard accessible dialog first, prevents
// double submission while a request is in flight, removes affected rows and switches to the
// server-rendered empty state on success, preserves controls for retry on failure, manages focus
// without stealing it when the person moved elsewhere, and announces outcomes in the dedicated
// status live region.

(function () {
  document.querySelectorAll("button[data-remembered-browsers-retry]").forEach(function (button) {
    button.addEventListener("click", function () {
      window.location.reload();
    });
  });

  const status = document.getElementById("remembered-browsers-status");
  if (!status) {
    return;
  }

  let bulkInFlight = false;
  let singleInFlight = 0;
  let focusOwner = null;

  function focusOnNothing() {
    const focused = document.activeElement;
    return !focused || focused === document.body || focused.closest("dialog:not([open])") !== null;
  }

  function ownsFocus(button) {
    return document.activeElement === button || (focusOnNothing() && focusOwner === button);
  }

  function rowButtons() {
    return Array.prototype.slice.call(
      document.querySelectorAll("button[data-forget-remembered-browser]")
    );
  }

  function bulkButton() {
    return document.getElementById("forget-all-remembered-browsers");
  }

  function syncBulkDisabled() {
    const bulk = bulkButton();
    if (bulk) {
      bulk.disabled = bulkInFlight || singleInFlight > 0;
    }
  }

  function showEmptyState(shouldFocus) {
    const tableWrap = document.getElementById("remembered-browsers-table-wrap");
    if (tableWrap) {
      tableWrap.remove();
    }
    const bulk = bulkButton();
    if (bulk) {
      bulk.remove();
    }
    const emptyPanel = document.getElementById("remembered-browsers-empty");
    if (emptyPanel) {
      emptyPanel.hidden = false;
    }
    if (shouldFocus) {
      const emptyText = document.getElementById("remembered-browsers-empty-text");
      if (emptyText) {
        emptyText.focus();
      }
    }
  }

  function nextFocusTarget(button) {
    const buttons = rowButtons();
    const index = buttons.indexOf(button);
    if (index < 0) {
      return null;
    }
    if (index + 1 < buttons.length) {
      return buttons[index + 1];
    }
    if (index - 1 >= 0) {
      return buttons[index - 1];
    }
    return null;
  }

  function forgetOne(button) {
    if (button.disabled || bulkInFlight) {
      return;
    }
    if (document.activeElement === button || focusOnNothing()) {
      focusOwner = button;
    }
    button.disabled = true;
    singleInFlight++;
    syncBulkDisabled();

    sendAjaxRequest({
      url: status.dataset.forgetUrl,
      method: "POST",
      bodyData: JSON.stringify({ managementId: button.dataset.forgetRememberedBrowser }),
      statusRegion: status,
      finished: function () {
        singleInFlight = Math.max(0, singleInFlight - 1);
        button.disabled = false;
        syncBulkDisabled();
        if (button.isConnected && !button.hidden && ownsFocus(button)) {
          button.focus();
        }
      },
      callback: function (result) {
        if (!result || !result.Success) {
          return;
        }
        const shouldFocus = ownsFocus(button);
        const siblingTarget = nextFocusTarget(button);
        const row = button.closest("tr[data-remembered-browser-row]");
        if (row) {
          row.remove();
        }
        if (rowButtons().length === 0) {
          showEmptyState(shouldFocus);
        } else {
          syncBulkDisabled();
          if (shouldFocus && siblingTarget && siblingTarget.isConnected) {
            siblingTarget.focus();
          }
        }
        showNotice(status, "positive", status.dataset.forgotten);
      }
    });
  }

  function forgetAll(button) {
    if (button.disabled || bulkInFlight || singleInFlight > 0) {
      return;
    }
    if (document.activeElement === button || focusOnNothing()) {
      focusOwner = button;
    }
    bulkInFlight = true;
    button.disabled = true;
    const rows = rowButtons();
    rows.forEach(function (rowButton) {
      rowButton.disabled = true;
    });

    sendAjaxRequest({
      url: status.dataset.forgetAllUrl,
      method: "POST",
      bodyData: null,
      statusRegion: status,
      finished: function () {
        bulkInFlight = false;
        button.disabled = false;
        rows.forEach(function (rowButton) {
          if (rowButton.isConnected) {
            rowButton.disabled = false;
          }
        });
        syncBulkDisabled();
        if (button.isConnected && !button.hidden && ownsFocus(button)) {
          button.focus();
        }
      },
      callback: function (result) {
        if (!result || !result.Success) {
          return;
        }
        showEmptyState(ownsFocus(button));
        showNotice(status, "positive", status.dataset.forgottenAll);
      }
    });
  }

  rowButtons().forEach(function (button) {
    button.addEventListener("click", function () {
      if (button.disabled || bulkInFlight) {
        return;
      }
      showModalDialog(
        button.dataset.dialog,
        status.dataset.confirmTitle,
        button.dataset.confirm,
        null,
        function () {
          forgetOne(button);
        }
      );
    });
  });

  const bulk = bulkButton();
  if (bulk) {
    bulk.addEventListener("click", function () {
      if (bulk.disabled || bulkInFlight || singleInFlight > 0) {
        return;
      }
      showModalDialog(
        bulk.dataset.dialog,
        status.dataset.confirmAllTitle,
        bulk.dataset.confirm,
        null,
        function () {
          forgetAll(bulk);
        }
      );
    });
  }
})();
