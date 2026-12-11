// role-new.js drives the Start from preset cards on the New role page (#1128): picking a preset
// shows its exact permissions and suggests the role's identifier and description while each field
// is still empty or holding a preset suggestion. Custom edits survive preset switches, refused
// redraws and browser restoration (pageshow).

const presetRadios = Array.prototype.slice.call(document.querySelectorAll('input[name="preset"]'));
const roleIdentifierInput = document.getElementById("roleIdentifier");
const roleDescriptionInput = document.getElementById("description");
const presetPermissionsBox = document.getElementById("presetPermissions");
const presetPermissionsList = document.getElementById("presetPermissionsList");

if (presetRadios.length > 0 && roleIdentifierInput && roleDescriptionInput && presetPermissionsBox && presetPermissionsList) {
  const suggestedIdentifiers = new Set([""]);
  const suggestedDescriptions = new Set([""]);
  presetRadios.forEach(function (radio) {
    suggestedIdentifiers.add(radio.dataset.presetIdentifier || "");
    suggestedDescriptions.add(radio.dataset.presetDescription || "");
  });

  const renderPermissions = function (radio) {
    const raw = radio && radio.dataset.presetPermissions ? radio.dataset.presetPermissions.trim() : "";
    const scopes = raw === "" ? [] : raw.split(/\s+/);
    const items = scopes.map(function (scope) {
      const li = document.createElement("li");
      li.className = "break-words";
      li.appendChild(isolatedText(scope, "ltr"));
      return li;
    });
    presetPermissionsList.replaceChildren.apply(presetPermissionsList, items);
    presetPermissionsBox.hidden = scopes.length === 0;
  };

  const applyPreset = function (radio) {
    renderPermissions(radio);
    if (suggestedIdentifiers.has(roleIdentifierInput.value)) {
      roleIdentifierInput.value = radio ? (radio.dataset.presetIdentifier || "") : "";
    }
    if (suggestedDescriptions.has(roleDescriptionInput.value)) {
      roleDescriptionInput.value = radio ? (radio.dataset.presetDescription || "") : "";
    }
  };

  const syncPermissions = function () {
    const checked = presetRadios.find(function (r) {
      return r.checked;
    });
    renderPermissions(checked || null);
  };

  // On initial load, sync the permissions list to the checked radio. If a different radio was
  // checked before this deferred script ran (!defaultChecked), apply its suggestions without
  // overwriting custom edits. On refused redraws (defaultChecked) and bfcache restoration
  // (pageshow), keep the field values as drawn or restored and sync only the permissions list.
  const initialChecked = presetRadios.find(function (r) {
    return r.checked;
  });
  if (initialChecked && !initialChecked.defaultChecked) {
    applyPreset(initialChecked);
  } else {
    renderPermissions(initialChecked || null);
  }
  window.addEventListener("pageshow", syncPermissions);

  presetRadios.forEach(function (radio) {
    radio.addEventListener("change", function () {
      if (!radio.checked) {
        return;
      }
      applyPreset(radio);
    });
  });
}
