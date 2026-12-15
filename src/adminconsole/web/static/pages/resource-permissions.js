// resource-permissions.js is the behaviour of a resource's permissions tab: permissions are added,
// edited and removed in the page, and Save sends the list whole, beside the list as the page drew it,
// so the server refuses a save from an outdated page rather than undo another administrator's change
// (#428). The form names the save's route and fields, and the validation's route, in its data set.
//
// An identifier the list holds already is refused at its field; the rest the console's validation
// answers, naming the field it refuses, which says why, and returning the resolved description on
// success so unchanged edits preserve exact stored line endings (#1197). That answer applies the
// values it was asked about, never the fields as they are when it arrives, and is dropped once
// anything it was asked about has changed: a field typed in, Cancel, another row's Edit, the
// edit's end, or another ask, so a slow answer never adds or changes a permission no one asked
// for. The row the fields edit is marked while the edit lasts, its Edit giving way to a tag saying
// so. An entry added, updated or removed is announced, since the change shows only in the list.
// Save asks first where the form says so, through confirmChanges, then reloads the tab, which says
// the permissions were saved; a refusal is said in the tab's status region. On the auth server's
// own resource, there is no add form or identifier editor: built-in permissions are read-only,
// while operator-owned permissions keep an inline description field and Remove (#1126).

const permissionsForm = document.getElementById("resourcePermissionsForm");
const identifierInput = document.getElementById("permissionIdentifier");
const descriptionInput = document.getElementById("permissionDescription");
const addButton = document.getElementById("addPermissionBtn");
const updateButton = document.getElementById("updatePermissionBtn");
const cancelButton = document.getElementById("cancelEditBtn");
const entryRows = permissionsForm.querySelector("[data-list-rows]");
const entryRegion = permissionsForm.querySelector("[data-list-region]");
const entryEmpty = permissionsForm.querySelector("[data-list-empty]");
const entryAnnounce = permissionsForm.querySelector("[data-list-announce]");
const entryStatus = document.getElementById("resourcePermissionsStatus");
const fieldErrors = {
  permissionIdentifier: document.getElementById("permissionIdentifier-error"),
  description: document.getElementById("permissionDescription-error")
};
const fieldInputs = { permissionIdentifier: identifierInput, description: descriptionInput };

// storedEntries reads the list as the server sent it, preferring the JSON data block so stored
// line breaks (including CRLF) survive HTML parsing losslessly, and falling back to the rows' data
// attributes.
function storedEntries() {
  const dataEl = document.getElementById("resourcePermissionsLoaded");
  if (dataEl && dataEl.textContent && dataEl.textContent.trim() !== "") {
    return JSON.parse(dataEl.textContent);
  }
  return Array.from(entryRows.querySelectorAll("tr")).map(function (row) {
    return { id: Number(row.dataset.id), permissionIdentifier: row.dataset.identifier, description: row.dataset.description };
  });
}

const loadedEntries = storedEntries();

const loadedDescriptions = Object.create(null);
loadedEntries.forEach(function (entry) {
  loadedDescriptions[String(entry.id)] = entry.description;
});
const initialInlineDescriptions = Object.create(null);
Array.from(entryRows.querySelectorAll("tr")).forEach(function (row) {
  if (Object.prototype.hasOwnProperty.call(loadedDescriptions, row.dataset.id)) {
    row.dataset.description = loadedDescriptions[row.dataset.id];
  }
  const descriptionField = row.querySelector("[data-entry-description]");
  if (descriptionField) {
    initialInlineDescriptions[row.dataset.id] = descriptionField.value;
    const lines = descriptionField.value.split("\n").length;
    if (lines > 1) {
      descriptionField.rows = Math.min(lines, 4);
    }
  }
});

// entries reads the list as the page shows it now, from its rows. On the authserver resource, an
// untouched inline description keeps its stored value verbatim so control line-ending normalization
// never alters an unedited row.
function entries() {
  return Array.from(entryRows.querySelectorAll("tr")).map(function (row) {
    const descriptionField = row.querySelector("[data-entry-description]");
    let description = row.dataset.description;
    if (descriptionField && descriptionField.value !== initialInlineDescriptions[row.dataset.id]) {
      description = descriptionField.value;
    }
    return { id: Number(row.dataset.id), permissionIdentifier: row.dataset.identifier, description: description };
  });
}

// A permission added in the page has no id yet: each takes the next negative one, which the save
// sends as no id at all.
let nextNewId = 0;
// editingRow is the row the fields edit, null while they add one.
let editingRow = null;
// Advanced by every validation asked for and by every change to what the fields hold or edit; an
// answer to a validation asked before the latest advance is dropped.
let validation = 0;

function sizeDescriptionField(field) {
  if (!field) {
    return;
  }
  const lines = field.value.replace(/\r\n?/g, "\n").split("\n").length;
  field.rows = Math.max(1, Math.min(lines, 4));
}

sizeDescriptionField(descriptionInput);

function showEntriesEmpty() {
  const empty = entryRows.querySelector("tr") === null;
  entryRegion.hidden = empty;
  entryEmpty.hidden = !empty;
}

function clearRefusals() {
  Object.keys(fieldErrors).forEach(function (field) {
    fieldErrors[field].textContent = "";
    fieldErrors[field].hidden = true;
    fieldInputs[field].removeAttribute("aria-invalid");
  });
}

// refuse says why at the field named, or at the identifier when the answer names none, and puts
// the focus there.
function refuse(field, message) {
  const input = fieldInputs[field] ? field : "permissionIdentifier";
  clearRefusals();
  fieldErrors[input].textContent = message;
  fieldErrors[input].hidden = false;
  fieldInputs[input].setAttribute("aria-invalid", "true");
  fieldInputs[input].focus();
}

// The row a permission is drawn in, built with DOM calls, so its identifier and description are
// shown as text (#120).
function entryRow(id, identifier, description) {
  const row = document.createElement("tr");
  const identifierCell = document.createElement("td");
  identifierCell.className = "cell-mono cell-wrap";
  const descriptionCell = document.createElement("td");
  descriptionCell.className = "cell-wrap";
  descriptionCell.dataset.label = permissionsForm.dataset.descriptionLabel;
  const actions = document.createElement("td");
  actions.className = "cell-actions";
  const group = document.createElement("span");
  group.className = "inline-flex flex-wrap items-center justify-end gap-2";
  [["entryEdit", permissionsForm.dataset.editLabel], ["entryRemove", permissionsForm.dataset.removeLabel]].forEach(function (action) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "button button-sm";
    button.dataset[action[0]] = "";
    button.textContent = action[1];
    const name = document.createElement("span");
    name.className = "sr-only";
    button.appendChild(name);
    group.appendChild(button);
  });
  actions.appendChild(group);
  row.append(identifierCell, descriptionCell, actions);
  fillRow(row, id, identifier, description);
  return row;
}

// fillRow writes a permission into its row: the data the save reads, the cells, and the names its
// buttons carry for a screen reader. Its identifier reads left to right in a <bdi dir="ltr">, and its
// description uses the shared rowDescription helper so up to three logical lines show directly and
// longer descriptions expand in place behind a native disclosure while row.dataset.description
// keeps the stored value verbatim (#936, #1197, #1202 decision 8).
function fillRow(row, id, identifier, description) {
  row.dataset.id = String(id);
  row.dataset.identifier = identifier;
  row.dataset.description = description;
  row.cells[0].replaceChildren(isolatedText(identifier, "ltr"));
  const desc = rowDescription(description, identifier);
  if (desc) {
    row.cells[1].replaceChildren(desc);
  } else {
    row.cells[1].replaceChildren();
  }
  row.querySelectorAll(".sr-only").forEach(function (name) {
    name.textContent = " " + identifier;
  });
}

function takenByAnother(identifier) {
  return Array.from(entryRows.querySelectorAll("tr")).some(function (row) {
    return row !== editingRow && row.dataset.identifier === identifier;
  });
}

// validate asks the console whether identifier and description may be saved, sending any page-load
// originalDescription for a saved row so the server resolves line endings, and runs apply with
// the identifier and resolved Description string when valid, unless validation has advanced since.
function validate(identifier, description, originalDescription, apply) {
  const request = ++validation;
  const payload = { permissionIdentifier: identifier, description: description };
  if (typeof originalDescription === "string") {
    payload.originalDescription = originalDescription;
  }
  sendAjaxRequest({
    url: permissionsForm.dataset.validateUrl,
    method: "POST",
    bodyData: JSON.stringify(payload),
    statusRegion: entryStatus,
    current: function () {
      return request === validation;
    },
    callback: function (result) {
      if (request !== validation) {
        return;
      }
      if (!result.Valid) {
        refuse(result.Field, result.Error);
        return;
      }
      if (typeof result.Description !== "string") {
        clearRefusals();
        showNotice(entryStatus, "danger", permissionsForm.dataset.reloadRequired);
        return;
      }
      apply(identifier, result.Description);
    }
  });
}

// markEditing draws row as the one the fields edit, or, with on false, as any other row.
function markEditing(row, on) {
  const edit = row.querySelector("[data-entry-edit]");
  const tag = row.querySelector("[data-entry-editing]");
  edit.hidden = on;
  if (on) {
    row.dataset.editing = "";
    if (!tag) {
      const editing = document.createElement("span");
      editing.className = "tag";
      editing.dataset.entryEditing = "";
      editing.textContent = permissionsForm.dataset.editingLabel;
      edit.before(editing);
    }
  } else {
    delete row.dataset.editing;
    if (tag) {
      tag.remove();
    }
  }
}

function startAdding() {
  validation++;
  if (editingRow) {
    markEditing(editingRow, false);
  }
  editingRow = null;
  identifierInput.value = "";
  descriptionInput.value = "";
  sizeDescriptionField(descriptionInput);
  addButton.hidden = false;
  updateButton.hidden = true;
  cancelButton.hidden = true;
  clearRefusals();
}

function addEntry() {
  const identifier = identifierInput.value.trim();
  const description = descriptionInput.value;
  if (identifier !== "" && takenByAnother(identifier)) {
    refuse("permissionIdentifier", permissionsForm.dataset.duplicate);
    return;
  }
  validate(identifier, description, null, function (validIdentifier, validDescription) {
    nextNewId--;
    entryRows.appendChild(entryRow(nextNewId, validIdentifier, validDescription));
    showEntriesEmpty();
    startAdding();
    identifierInput.focus();
    entryAnnounce.textContent = permissionsForm.dataset.added;
  });
}

function editEntry(row) {
  validation++;
  if (editingRow) {
    markEditing(editingRow, false);
  }
  editingRow = row;
  markEditing(row, true);
  identifierInput.value = row.dataset.identifier;
  descriptionInput.value = row.dataset.description;
  sizeDescriptionField(descriptionInput);
  addButton.hidden = true;
  updateButton.hidden = false;
  cancelButton.hidden = false;
  clearRefusals();
  identifierInput.focus();
}

function updateEntry() {
  const row = editingRow;
  const identifier = identifierInput.value.trim();
  const description = descriptionInput.value;
  if (identifier !== "" && takenByAnother(identifier)) {
    refuse("permissionIdentifier", permissionsForm.dataset.duplicate);
    return;
  }
  const originalDescription = Object.prototype.hasOwnProperty.call(loadedDescriptions, row.dataset.id)
    ? loadedDescriptions[row.dataset.id]
    : null;
  validate(identifier, description, originalDescription, function (validIdentifier, validDescription) {
    fillRow(row, Number(row.dataset.id), validIdentifier, validDescription);
    startAdding();
    row.querySelector("[data-entry-edit]").focus();
    entryAnnounce.textContent = permissionsForm.dataset.updated;
  });
}

function cancelEdit() {
  const row = editingRow;
  startAdding();
  if (row) {
    row.querySelector("[data-entry-edit]").focus();
  }
}

// removeEntry takes row out of the list, ending its edit if the fields held it, and puts the focus
// on the next removable row's Remove, or else the one before, or else the identifier field or Save.
function removeEntry(row) {
  if (row === editingRow) {
    startAdding();
  }
  const next = row.nextElementSibling || row.previousElementSibling;
  row.remove();
  showEntriesEmpty();
  const nextRemove = (next ? next.querySelector("[data-entry-remove]") : null) ||
    entryRows.querySelector("[data-entry-remove]");
  if (nextRemove) {
    nextRemove.focus();
  } else if (identifierInput) {
    identifierInput.focus();
  } else {
    const saveButton = document.getElementById("btnSave");
    if (saveButton) {
      saveButton.focus();
    }
  }
  entryAnnounce.textContent = permissionsForm.dataset.removed;
}

function saveEntries() {
  const body = { resourceId: Number(permissionsForm.dataset.resourceId) };
  body[permissionsForm.dataset.listKey] = entries();
  body[permissionsForm.dataset.expectedKey] = loadedEntries;
  sendAjaxRequest({
    url: permissionsForm.dataset.saveUrl,
    method: "POST",
    bodyData: JSON.stringify(body),
    statusRegion: entryStatus,
    callback: function (result) {
      if (result.Success) {
        window.location.href = permissionsForm.dataset.saveUrl;
      }
    }
  });
}

if (addButton) {
  addButton.addEventListener("click", addEntry);
}
if (updateButton) {
  updateButton.addEventListener("click", updateEntry);
}
if (cancelButton) {
  cancelButton.addEventListener("click", cancelEdit);
}
if (identifierInput) {
  identifierInput.addEventListener("input", function () {
    validation++;
    clearRefusals();
  });
  identifierInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter" && !isCompositionKey(event)) {
      event.preventDefault();
      if (editingRow) {
        updateEntry();
      } else {
        addEntry();
      }
    }
  });
}
if (descriptionInput) {
  descriptionInput.addEventListener("input", function () {
    validation++;
    clearRefusals();
    sizeDescriptionField(descriptionInput);
  });
}
entryRows.addEventListener("click", function (event) {
  const edit = event.target.closest("[data-entry-edit]");
  if (edit) {
    editEntry(edit.closest("tr"));
    return;
  }
  const remove = event.target.closest("[data-entry-remove]");
  if (remove) {
    removeEntry(remove.closest("tr"));
  }
});
permissionsForm.addEventListener("submit", function (event) {
  event.preventDefault();
  confirmChanges(permissionsForm, saveEntries);
});
if (typeof markFormReady === "function") {
  markFormReady(permissionsForm);
}
