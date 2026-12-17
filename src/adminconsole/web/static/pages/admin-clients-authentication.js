// admin-clients-authentication.js is the client authentication tab's behaviour. The secret shows
// only for a confidential client, and choosing confidential for a client with none generates one.
// Show and Hide reveal the secret, which is drawn hidden, through utils.js's passwordToggle, whose
// controller for the Show button, reached here by id, shows a generated secret. Generate asks the
// console for a new one, which the field then shows, saying so in the tab's status region, as it
// says a failure. A type the browser restores, as on Back, is shown as chosen. The save, which asks
// first about a change of type and about a new secret, is shell.js's; Save is disabled while a secret
// is on its way, so a save never sends the field before the secret it is waiting for.

const secretPanel = document.getElementById("confidentialClientPanel");
const secretField = document.getElementById("clientSecret");
const showButton = document.getElementById("showSecretBtn");
const generateButton = document.getElementById("generateSecretBtn");
const saveButton = document.getElementById("btnSave");
const secretStatus = document.getElementById("secret-status");
const confidentialRadio = document.getElementById("confidentialClientRadio");
const secretToggle = showButton ? passwordToggle(showButton) : null;

// One generation runs at a time, Generate disabled meanwhile, so neither a second press nor a page
// restored from the back/forward cache mid-generation asks for a second secret that would replace
// one already shown, and perhaps copied.
let generating = false;
const copyButton = document.getElementById("copySecretBtn");
// A stored secret read and a generation both write to the same field.
const secretControls = [showButton, copyButton, generateButton, saveButton].filter(Boolean);
function setSecretBusy(busy) {
  secretControls.forEach(function (control) { control.disabled = busy; });
}

// Only generated replacements have a name and participate in form submission.
// An existing secret is fetched on demand, then discarded on Hide or navigation.
if (secretField && secretField.dataset.secretUrl) {
  const clearStored = function () {
    if (!secretField.name) {
      secretField.value = "";
    }
  };
  window.addEventListener("pagehide", clearStored);
  // A refused clipboard write leaves the value available for Show and manual copy.
  copyButton.addEventListener("copied", function () {
    if (secretField.type === "password") {
      clearStored();
    }
  });
  const loadSecret = function () {
    setSecretBusy(true);
    return new Promise(function (resolve) {
      sendAjaxRequest({
        url: secretField.dataset.secretUrl,
        method: "POST",
        bodyData: null,
        statusRegion: secretStatus,
        finished: function (succeeded) {
          setSecretBusy(false);
          if (!succeeded) {
            resolve(null);
          }
        },
        callback: function (result) {
          secretField.value = result.clientSecret || "";
          resolve(secretField.value || null);
        }
      });
    });
  };

  copyTextLoaders.set(copyButton, function () {
    return secretField.name || secretField.value ? null : loadSecret();
  });
  showButton.addEventListener("click", async function (event) {
    if (secretField.name || secretField.value) {
      if (secretField.type === "text") {
        clearStored();
      }
      return;
    }
    event.stopImmediatePropagation();
    if (await loadSecret()) {
      secretToggle.show(true);
    }
  }, true);
}

function generateSecret() {
  if (generating || !generateButton || !secretField) {
    return;
  }
  generating = true;
  setSecretBusy(true);
  sendAjaxRequest({
    url: "/admin/clients/generate-new-secret",
    method: "GET",
    bodyData: null,
    statusRegion: secretStatus,
    finished: function () {
      generating = false;
      setSecretBusy(false);
    },
    callback: function (result) {
      const hadSecret = secretField.value !== "" || secretField.dataset.secretUrl;
      secretField.name = "clientSecret";
      secretField.value = result.NewSecret;
      if (hadSecret) {
        if (secretToggle) {
          secretToggle.show(true);
        }
        if (secretStatus) {
          showNotice(secretStatus, "positive", secretStatus.dataset.generated);
        }
      }
    }
  });
}

function showType() {
  if (!secretPanel || !confidentialRadio) {
    return;
  }
  secretPanel.hidden = !confidentialRadio.checked;
  if (confidentialRadio.checked && secretField && !secretField.dataset.secretUrl && secretField.value === "") {
    generateSecret();
  }
}

document.querySelectorAll("input[name=publicConfidential]").forEach(function (radio) {
  radio.addEventListener("change", showType);
});
// pageshow comes after the browser restores the form, as on Back, which fires no change.
window.addEventListener("pageshow", showType);
if (generateButton) {
  generateButton.addEventListener("click", generateSecret);
}
