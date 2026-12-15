// holder-roles.js is the behaviour of a user's, a group's and a client's Roles tab: a role is
// chosen, its description shown whole beneath the field, and Add adds it to the holder's direct
// roles; roles are removed in the page too, and Save sends the set whole, beside the set as the
// page drew it, so the server refuses a save from an outdated page rather than undo another
// administrator's change (#428), together with each row's identifier so a role deleted meanwhile
// can be named in the refusal (#1117 decision 9). The form names the save's route, fields and
// reload URL in its data set.
//
// Add with no role chosen, or one in the list already, is refused at the field, which says why; a
// role added or removed is announced, since the change shows only in the list. Save asks first
// where the form says so, through confirmChanges, then reloads the tab, which says the roles were
// saved; a refusal is said in the tab's status region, keeping the list in the page. A choice the
// browser restores, as on Back, shows its description.

const rolesForm = document.getElementById("roleListForm");
const roleSelect = rolesForm.querySelector("[data-role-select]");
const roleError = rolesForm.querySelector("[data-role-error]");
const roleHint = rolesForm.querySelector("[data-role-description]");
const roleRows = rolesForm.querySelector("[data-list-rows]");
const roleRegion = rolesForm.querySelector("[data-list-region]");
const roleEmpty = rolesForm.querySelector("[data-list-empty]");
const roleAnnounce = rolesForm.querySelector("[data-list-announce]");
const roleStatus = document.getElementById("roleListStatus");

// assignedRoleIds reads the set as the page shows it now, from its rows.
function assignedRoleIds() {
  return Array.from(roleRows.querySelectorAll("tr")).map(function (row) {
    return Number(row.dataset.id);
  });
}

// assignedRoleIdentifiers maps each row's id to its identifier, so a refusal can name a chosen
// role that was deleted meanwhile.
function assignedRoleIdentifiers() {
  const identifiers = {};
  roleRows.querySelectorAll("tr").forEach(function (row) {
    if (row.dataset.identifier) {
      identifiers[row.dataset.id] = row.dataset.identifier;
    }
  });
  return identifiers;
}

const loadedRoleIds = assignedRoleIds();
const confirmedMissingRoleIds = new Set();

function showRolesEmpty() {
  const empty = roleRows.querySelector("tr") === null;
  roleRegion.hidden = empty;
  roleEmpty.hidden = !empty;
}

function refuseRole(message) {
  roleError.textContent = message;
  roleError.hidden = false;
  roleSelect.setAttribute("aria-invalid", "true");
  roleSelect.focus();
}

function clearRoleRefusal() {
  roleError.textContent = "";
  roleError.hidden = true;
  roleSelect.removeAttribute("aria-invalid");
}

// showRoleDescription writes the chosen role's description under the field, isolated in a
// <bdi class="whitespace-pre-line"> so stored line breaks show without altering option data
// (#936 decision 4, #1202 decision 8).
function showRoleDescription() {
  const option = roleSelect.selectedOptions[0];
  const description = option && option.value !== "" ? option.dataset.description || "" : "";
  roleHint.replaceChildren(...(description ? [isolatedMultilineText(description)] : []));
}

// The row a role is drawn in, built with DOM calls, so its identifier is shown as text (#120),
// left to right in a <bdi dir="ltr"> as the template draws it (#936).
function roleRow(id, identifier) {
  const row = document.createElement("tr");
  row.dataset.id = String(id);
  row.dataset.identifier = identifier;
  const cell = document.createElement("td");
  cell.className = "cell-mono cell-wrap";
  if (rolesForm.dataset.canLinkRoles === "false") {
    cell.appendChild(isolatedText(identifier, "ltr"));
  } else {
    const link = document.createElement("a");
    link.className = "text-link";
    link.href = "/admin/roles/" + id + "/details";
    link.appendChild(isolatedText(identifier, "ltr"));
    cell.appendChild(link);
  }
  const actions = document.createElement("td");
  actions.className = "cell-actions";
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "button button-sm";
  remove.dataset.listRemove = "";
  remove.textContent = rolesForm.dataset.removeLabel;
  const name = document.createElement("span");
  name.className = "sr-only";
  name.textContent = " " + identifier;
  remove.appendChild(name);
  actions.appendChild(remove);
  row.append(cell, actions);
  return row;
}

function addRole() {
  const option = roleSelect.selectedOptions[0];
  if (!option || option.value === "") {
    refuseRole(rolesForm.dataset.unchosen);
    return;
  }
  const id = Number(option.value);
  if (assignedRoleIds().includes(id)) {
    refuseRole(rolesForm.dataset.duplicate);
    return;
  }
  clearRoleRefusal();
  roleRows.appendChild(roleRow(id, option.dataset.roleIdentifier));
  showRolesEmpty();
  roleSelect.value = "";
  showRoleDescription();
  roleSelect.focus();
  roleAnnounce.textContent = rolesForm.dataset.added;
}

// removeRole takes row out of the set, and puts the focus on the next row's Remove, or else the
// one before, or else the role field, so it is not lost with the button that had it.
function removeRole(row) {
  const next = row.nextElementSibling || row.previousElementSibling;
  row.remove();
  showRolesEmpty();
  if (next) {
    next.querySelector("[data-list-remove]").focus();
  } else {
    roleSelect.focus();
  }
  roleAnnounce.textContent = rolesForm.dataset.removed;
}

function saveRoles() {
  const body = {};
  body[rolesForm.dataset.listKey] = assignedRoleIds();
  body[rolesForm.dataset.expectedKey] = loadedRoleIds.filter(function (id) {
    return !confirmedMissingRoleIds.has(id);
  });
  body.roleIdentifiers = assignedRoleIdentifiers();
  sendAjaxRequest({
    url: rolesForm.dataset.saveUrl,
    method: "POST",
    bodyData: JSON.stringify(body),
    statusRegion: roleStatus,
    onError: function (err) {
      if (err && err.error === "role_not_found" && Array.isArray(err.missingRoleIds)) {
        err.missingRoleIds.forEach(function (id) {
          confirmedMissingRoleIds.add(Number(id));
        });
      }
    },
    callback: function (result) {
      if (result.Success) {
        window.location.href = rolesForm.dataset.reloadUrl || rolesForm.dataset.saveUrl;
      }
    }
  });
}

roleSelect.addEventListener("change", function () {
  showRoleDescription();
  clearRoleRefusal();
});
rolesForm.querySelector("[data-role-add]").addEventListener("click", addRole);
roleRows.addEventListener("click", function (event) {
  const remove = event.target.closest("[data-list-remove]");
  if (remove) {
    removeRole(remove.closest("tr"));
  }
});
rolesForm.addEventListener("submit", function (event) {
  event.preventDefault();
  confirmChanges(rolesForm, saveRoles);
});
if (typeof markFormReady === "function") {
  markFormReady(rolesForm);
}
// pageshow comes after the browser restores the form, on the first visit and on Back alike.
window.addEventListener("pageshow", showRoleDescription);
