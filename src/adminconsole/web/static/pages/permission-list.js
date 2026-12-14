// permission-list.js is the behaviour of a permissions tab: a resource is chosen, then one of its
// permissions, which Grant adds to the list, each field saying the chosen entry's description whole
// beneath it; permissions are removed from it in the page, and Save sends the set whole, beside the
// set as the page drew it, so the server refuses a save from an outdated page rather than undo
// another administrator's change (#428). The form names the save's route and fields in its data
// set: the owner's field, data-owner-key, only where the route takes the owner in the body, and
// the page to reload after a save, data-reload-url, where it is not the save's route.
//
// Grant with no permission chosen, or one in the list already, is refused at the permission field,
// which says why; a permission granted or removed is announced, since the change shows only in the
// list. Save asks first where the form says so, through confirmChanges, then reloads the tab,
// which says the permissions were saved; a refusal is said in the tab's status region, as is a
// failure to load a resource's permissions. Choices the browser restores, as on Back, are shown as
// chosen, with a restored resource's permissions.

const permissionForm = document.getElementById("permissionListForm");
const resourceSelect = permissionForm.querySelector("[data-resource-select]");
const permissionSelect = permissionForm.querySelector("[data-permission-select]");
const permissionError = permissionForm.querySelector("[data-permission-error]");
const permissionRows = permissionForm.querySelector("[data-list-rows]");
const permissionRegion = permissionForm.querySelector("[data-list-region]");
const permissionEmpty = permissionForm.querySelector("[data-list-empty]");
const permissionAnnounce = permissionForm.querySelector("[data-list-announce]");
const permissionStatus = document.getElementById("permissionListStatus");
const lockedScope = permissionForm.dataset.lockedScope || "";

// grantedIds reads the set as the page shows it now, from its rows.
function grantedIds() {
  return Array.from(permissionRows.querySelectorAll("tr")).map(function (row) {
    return Number(row.dataset.id);
  });
}

// rowScopes maps each row's permission id to its scope string when rows carry data-scope, so a
// confirmation step can name a chosen permission that was deleted meanwhile.
function rowScopes() {
  const scopes = {};
  permissionRows.querySelectorAll("tr").forEach(function (row) {
    if (row.dataset.id && row.dataset.scope) {
      scopes[row.dataset.id] = row.dataset.scope;
    }
  });
  return scopes;
}

const loadedIds = grantedIds();
const loadedScopes = rowScopes();

function showEmpty() {
  const empty = permissionRows.querySelector("tr") === null;
  permissionRegion.hidden = empty;
  permissionEmpty.hidden = !empty;
}

// refuse says why at the permission field, and puts the focus where the choice is made: the
// permission field, or the resource field while there is no permission to choose.
function refuse(message) {
  permissionError.textContent = message;
  permissionError.hidden = false;
  permissionSelect.setAttribute("aria-invalid", "true");
  if (permissionSelect.disabled) {
    resourceSelect.focus();
  } else {
    permissionSelect.focus();
  }
}

function clearRefusal() {
  permissionError.textContent = "";
  permissionError.hidden = true;
  permissionSelect.removeAttribute("aria-invalid");
}

// shorten cuts text to at most max characters, an ellipsis standing for what was cut, as the
// console's render.Shorten cuts a resource's description for its choice.
function shorten(text, max) {
  const characters = Array.from(text.trim());
  if (characters.length <= max) {
    return characters.join("");
  }
  return characters.slice(0, max - 1).join("").trimEnd() + "…";
}

// builtInPermissionHelp reads the local presentation data embedded by the four editable
// permission picker templates (#1192 decision 1): the exact resource identifier ("authserver"),
// the localized help label, and the map from exact built-in permission identifier to localized
// explanation. Missing or invalid data yields an empty map so stored descriptions still show.
let builtInPermissionHelpCache = null;

function builtInPermissionHelp() {
  if (builtInPermissionHelpCache !== null) {
    return builtInPermissionHelpCache;
  }
  const empty = { resource: "", label: "", permissions: {} };
  const block = document.getElementById("builtInPermissionHelp");
  if (!block || !block.textContent) {
    builtInPermissionHelpCache = empty;
    return builtInPermissionHelpCache;
  }
  try {
    const parsed = JSON.parse(block.textContent);
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.resource === "string" &&
      typeof parsed.label === "string" &&
      parsed.permissions &&
      typeof parsed.permissions === "object"
    ) {
      builtInPermissionHelpCache = {
        resource: parsed.resource,
        label: parsed.label.trim(),
        permissions: parsed.permissions
      };
      return builtInPermissionHelpCache;
    }
  } catch (err) {
    // Fall back to empty presentation data on malformed JSON.
  }
  builtInPermissionHelpCache = empty;
  return builtInPermissionHelpCache;
}

function builtInPermissionHelpFor(resourceIdentifier, permissionIdentifier) {
  const data = builtInPermissionHelp();
  if (!data.resource || resourceIdentifier !== data.resource || !permissionIdentifier) {
    return "";
  }
  if (!Object.prototype.hasOwnProperty.call(data.permissions, permissionIdentifier)) {
    return "";
  }
  const text = data.permissions[permissionIdentifier];
  return typeof text === "string" ? text.trim() : "";
}

// showChoiceDescriptions writes, under each field marked data-choice-description-for, the chosen
// option's description whole, which its label carries shortened, isolated in a <bdi> as the
// templates show a description (#936 decision 4). Permission descriptions use isolatedMultilineText
// so stored line breaks show without altering option data or built-in help comparisons (#1197
// decision 3). For the permission field, when the chosen permission is an exact built-in authserver
// permission, a labeled localized explanation follows the stored description unless the trimmed
// description and explanation match (#1192 decision 1).
function showChoiceDescriptions() {
  permissionForm.querySelectorAll("[data-choice-description-for]").forEach(function (hint) {
    const select = document.getElementById(hint.dataset.choiceDescriptionFor);
    const option = select && select.selectedOptions ? select.selectedOptions[0] : null;
    const chosen = Boolean(option && option.value !== "");
    const description = chosen ? (option.dataset.description || "") : "";
    const trimmedDescription = description.trim();
    const nodes = [];
    if (trimmedDescription) {
      const desc = select === permissionSelect
        ? isolatedMultilineText(trimmedDescription)
        : isolatedText(trimmedDescription);
      if (select === permissionSelect) {
        desc.dataset.choiceDescription = "";
      }
      nodes.push(desc);
    }
    if (select === permissionSelect && chosen) {
      const help = builtInPermissionHelpFor(
        option.dataset.resourceIdentifier || "",
        option.dataset.permissionIdentifier || ""
      );
      if (help && trimmedDescription !== help) {
        const helpBlock = document.createElement("span");
        helpBlock.className = trimmedDescription ? "block mt-1" : "block";
        helpBlock.dataset.builtinPermissionHelp = "";
        const label = builtInPermissionHelp().label;
        if (label) {
          const labelSpan = document.createElement("span");
          labelSpan.className = "block font-semibold";
          labelSpan.dataset.builtinPermissionHelpLabel = "";
          labelSpan.textContent = label;
          helpBlock.appendChild(labelSpan);
        }
        const textSpan = document.createElement("span");
        textSpan.className = "block";
        textSpan.dataset.builtinPermissionHelpText = "";
        textSpan.textContent = help;
        helpBlock.appendChild(textSpan);
        nodes.push(helpBlock);
      }
    }
    hint.replaceChildren(...nodes);
  });
}

// setPermissions fills the permission field with permissions of the resource resourceIdentifier
// names, after the option asking for one, each labelled with its identifier and its description
// shortened, the label isolated as the template isolates a resource's (isolateInSentence, #936), and
// carrying its resource's identifier, and disables it while there are none to choose. Any scope
// locked by the form's data-locked-scope is omitted so it cannot be added through the picker
// (#1033 decisions 5 and 11).
function setPermissions(permissions, resourceIdentifier) {
  const placeholder = new Option(permissionForm.dataset.choosePermission, "");
  const options = permissions
    .filter(function (permission) {
      return !lockedScope || resourceIdentifier + ":" + permission.permissionIdentifier !== lockedScope;
    })
    .map(function (permission) {
      const description = (permission.description || "").trim();
      const label = description ? permission.permissionIdentifier + " – " + shorten(description, 50) : permission.permissionIdentifier;
      const option = new Option(isolateInSentence(label), String(permission.id));
      option.dataset.permissionIdentifier = permission.permissionIdentifier;
      option.dataset.resourceIdentifier = resourceIdentifier;
      option.dataset.description = description;
      return option;
    });
  permissionSelect.replaceChildren(placeholder, ...options);
  permissionSelect.disabled = options.length === 0;
  showChoiceDescriptions();
}

// The resource the permission field was last asked to show, "" for none, and the number of that
// request: an answer to an earlier one, which a slow network can deliver last, is dropped, its
// refusal included, so the field never shows, nor grants, the permissions of a resource no longer
// chosen, and the page never says why a lookup no longer wanted failed.
let requestedResource = "";
let permissionsRequest = 0;

function loadPermissions() {
  const option = resourceSelect.selectedOptions[0];
  const resource = resourceSelect.value;
  const resourceIdentifier = option ? option.dataset.resourceIdentifier : "";
  const request = ++permissionsRequest;
  requestedResource = resource;
  clearRefusal();
  setPermissions([], "");
  if (resource === "") {
    return;
  }
  sendAjaxRequest({
    url: "/admin/get-permissions?" + new URLSearchParams({ resourceId: resource }),
    method: "GET",
    bodyData: null,
    statusRegion: permissionStatus,
    current: function () {
      return request === permissionsRequest && resourceSelect.value === resource;
    },
    callback: function (result) {
      setPermissions(result.Permissions, resourceIdentifier);
    }
  });
}

// showRestoredChoices brings the page in line with choices the browser restored without saying so,
// as it does on Back: the descriptions, and the permissions of a resource restored chosen.
function showRestoredChoices() {
  showChoiceDescriptions();
  if (resourceSelect.value !== requestedResource) {
    loadPermissions();
  }
}

// The row a permission is drawn in, built with DOM calls, so its scope is shown as text (#120), left
// to right in a <bdi dir="ltr"> as the template draws it (#936).
function rowFor(id, scope) {
  const row = document.createElement("tr");
  row.dataset.id = String(id);
  row.dataset.scope = scope;
  const cell = document.createElement("td");
  cell.className = "cell-mono cell-wrap";
  cell.appendChild(isolatedText(scope, "ltr"));
  const actions = document.createElement("td");
  actions.className = "cell-actions";
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "button button-sm";
  remove.dataset.listRemove = "";
  remove.textContent = permissionForm.dataset.removeLabel;
  const name = document.createElement("span");
  name.className = "sr-only";
  name.textContent = " " + scope;
  remove.appendChild(name);
  actions.appendChild(remove);
  row.append(cell, actions);
  return row;
}

function grant() {
  const option = permissionSelect.selectedOptions[0];
  if (permissionSelect.disabled || !option || option.value === "") {
    refuse(permissionForm.dataset.unchosen);
    return;
  }
  const id = Number(option.value);
  if (grantedIds().includes(id)) {
    refuse(permissionForm.dataset.duplicate);
    return;
  }
  clearRefusal();
  permissionRows.appendChild(rowFor(id, option.dataset.resourceIdentifier + ":" + option.dataset.permissionIdentifier));
  showEmpty();
  permissionSelect.value = "";
  showChoiceDescriptions();
  permissionSelect.focus();
  permissionAnnounce.textContent = permissionForm.dataset.added;
}

// nextRemoveButton finds the nearest removable row after row, or before it, skipping any row whose
// Remove button is absent or disabled (such as authserver:browser-sessions on admin-console-client).
function nextRemoveButton(row) {
  for (let cur = row.nextElementSibling; cur; cur = cur.nextElementSibling) {
    const btn = cur.querySelector("[data-list-remove]:not(:disabled)");
    if (btn) {
      return btn;
    }
  }
  for (let cur = row.previousElementSibling; cur; cur = cur.previousElementSibling) {
    const btn = cur.querySelector("[data-list-remove]:not(:disabled)");
    if (btn) {
      return btn;
    }
  }
  return null;
}

// removePermission takes row out of the set, and puts the focus on the next removable row's Remove,
// or else the one before, or else the resource field, so it is not lost with the button that had it.
function removePermission(row) {
  const nextBtn = nextRemoveButton(row);
  row.remove();
  showEmpty();
  if (nextBtn) {
    nextBtn.focus();
  } else {
    resourceSelect.focus();
  }
  permissionAnnounce.textContent = permissionForm.dataset.removed;
}

function save() {
  const body = {};
  if (permissionForm.dataset.ownerKey) {
    body[permissionForm.dataset.ownerKey] = Number(permissionForm.dataset.ownerId);
  }
  body[permissionForm.dataset.listKey] = grantedIds();
  body[permissionForm.dataset.expectedKey] = loadedIds;
  if (permissionForm.dataset.scopesKey) {
    body[permissionForm.dataset.scopesKey] = Object.assign({}, loadedScopes, rowScopes());
  }
  sendAjaxRequest({
    url: permissionForm.dataset.saveUrl,
    method: "POST",
    bodyData: JSON.stringify(body),
    statusRegion: permissionStatus,
    callback: function (result) {
      if (result.redirectUrl) {
        window.location.href = result.redirectUrl;
      } else if (result.Success) {
        window.location.href = permissionForm.dataset.reloadUrl || permissionForm.dataset.saveUrl;
      }
    }
  });
}

resourceSelect.addEventListener("change", function () {
  showChoiceDescriptions();
  loadPermissions();
});
permissionSelect.addEventListener("change", function () {
  showChoiceDescriptions();
  clearRefusal();
});
permissionForm.querySelector("[data-permission-grant]").addEventListener("click", grant);
permissionRows.addEventListener("click", function (event) {
  const remove = event.target.closest("[data-list-remove]");
  if (remove && !remove.disabled) {
    removePermission(remove.closest("tr"));
  }
});
permissionForm.addEventListener("submit", function (event) {
  event.preventDefault();
  confirmChanges(permissionForm, save);
});
if (typeof markFormReady === "function") {
  markFormReady(permissionForm);
}
// pageshow comes after the browser restores the form, on the first visit and on Back alike.
window.addEventListener("pageshow", showRestoredChoices);
