// client-groups.js is the behaviour of a client's Groups tab (#1120 decisions 10 and 12): choosing
// a group shows its description and fetches its limited holdings preview (its own permissions, its
// roles, and whether the caller may change client memberships on that group) before Add is enabled.
// A group whose preview reports canChangeMembership=false stays blocked with a manage-only notice.
// Added rows carry their previewed holdings into the table, Remove edits the set in the page, and
// Save sends the set whole beside the set as drawn so the server refuses a save from an outdated
// page (#428).

const clientGroupsForm = document.getElementById("clientGroupListForm");
const groupSelect = clientGroupsForm.querySelector("[data-group-select]");
const addGroupBtn = clientGroupsForm.querySelector("[data-group-add]");
const groupError = clientGroupsForm.querySelector("[data-group-error]");
const groupHint = clientGroupsForm.querySelector("[data-group-description]");
const previewBox = clientGroupsForm.querySelector("[data-group-preview]");
const previewLoading = clientGroupsForm.querySelector("[data-preview-loading]");
const previewContent = clientGroupsForm.querySelector("[data-preview-content]");
const previewPermissions = clientGroupsForm.querySelector("[data-preview-permissions]");
const previewRoles = clientGroupsForm.querySelector("[data-preview-roles]");
const previewBlocked = clientGroupsForm.querySelector("[data-preview-blocked]");
const groupRows = clientGroupsForm.querySelector("[data-list-rows]");
const groupRegion = clientGroupsForm.querySelector("[data-list-region]");
const groupEmpty = clientGroupsForm.querySelector("[data-list-empty]");
const groupAnnounce = clientGroupsForm.querySelector("[data-list-announce]");
const groupStatus = document.getElementById("clientGroupListStatus");

function memberOf() {
  return Array.from(groupRows.querySelectorAll("tr")).map(function (row) {
    return Number(row.dataset.id);
  });
}

const loadedGroupIds = memberOf();
let previewSeq = 0;
let loadedPreview = null;

function showGroupsEmpty() {
  const empty = groupRows.querySelector("tr") === null;
  groupRegion.hidden = empty;
  groupEmpty.hidden = !empty;
}

function refuseGroup(message) {
  if (!groupError || !groupSelect) {
    return;
  }
  groupError.textContent = message;
  groupError.hidden = false;
  groupSelect.setAttribute("aria-invalid", "true");
  groupSelect.focus();
}

function clearGroupRefusal() {
  if (!groupError || !groupSelect) {
    return;
  }
  groupError.textContent = "";
  groupError.hidden = true;
  groupSelect.removeAttribute("aria-invalid");
}

function showGroupDescription() {
  if (!groupSelect || !groupHint) {
    return;
  }
  const option = groupSelect.selectedOptions[0];
  const description = option && option.value !== "" ? option.dataset.description || "" : "";
  groupHint.replaceChildren(...(description ? [isolatedMultilineText(description)] : []));
}

function renderPermissionsContent(permissions) {
  if (!Array.isArray(permissions) || permissions.length === 0) {
    const none = document.createElement("span");
    none.className = "text-ink-muted";
    none.textContent = clientGroupsForm.dataset.noneShort || "";
    return none;
  }
  const list = document.createElement("ul");
  list.className = "grid gap-1 font-mono text-[0.8125rem]";
  permissions.forEach(function (scope) {
    const item = document.createElement("li");
    item.className = "break-words";
    item.appendChild(isolatedText(scope, "ltr"));
    list.appendChild(item);
  });
  return list;
}

function renderRolesContent(roles) {
  if (!Array.isArray(roles) || roles.length === 0) {
    const none = document.createElement("span");
    none.className = "text-ink-muted";
    none.textContent = clientGroupsForm.dataset.noneShort || "";
    return none;
  }
  const canLinkRoles = clientGroupsForm.dataset.canLinkRoles !== "false";
  const list = document.createElement("ul");
  list.className = "grid gap-1 font-mono text-[0.8125rem]";
  roles.forEach(function (role) {
    const item = document.createElement("li");
    item.className = "break-words";
    if (canLinkRoles) {
      const link = document.createElement("a");
      link.className = "text-link";
      link.href = "/admin/roles/" + role.id + "/details";
      link.appendChild(isolatedText(role.roleIdentifier, "ltr"));
      item.appendChild(link);
    } else {
      item.appendChild(isolatedText(role.roleIdentifier, "ltr"));
    }
    list.appendChild(item);
  });
  return list;
}

function resetPreview() {
  previewSeq += 1;
  loadedPreview = null;
  if (previewBox) {
    previewBox.hidden = true;
    previewBox.removeAttribute("aria-busy");
  }
  if (previewLoading) {
    previewLoading.hidden = true;
  }
  if (previewContent) {
    previewContent.hidden = true;
  }
  if (previewBlocked) {
    previewBlocked.hidden = true;
  }
  if (addGroupBtn) {
    addGroupBtn.disabled = false;
    addGroupBtn.removeAttribute("aria-describedby");
  }
}

function loadGroupPreview() {
  if (!groupSelect) {
    return;
  }
  showGroupDescription();
  clearGroupRefusal();

  const option = groupSelect.selectedOptions[0];
  if (!option || option.value === "") {
    resetPreview();
    return;
  }

  previewSeq += 1;
  const seq = previewSeq;
  loadedPreview = null;

  if (addGroupBtn) {
    addGroupBtn.disabled = true;
    addGroupBtn.removeAttribute("aria-describedby");
  }
  if (previewBox) {
    previewBox.hidden = false;
    previewBox.setAttribute("aria-busy", "true");
  }
  if (previewLoading) {
    previewLoading.hidden = false;
  }
  if (previewContent) {
    previewContent.hidden = true;
  }
  if (previewBlocked) {
    previewBlocked.hidden = true;
  }

  const holdingsUrl = (clientGroupsForm.dataset.holdingsUrl || "").replace(
    "{groupId}",
    encodeURIComponent(option.value)
  );

  sendAjaxRequest({
    url: holdingsUrl,
    method: "GET",
    statusRegion: groupStatus,
    current: function () {
      return seq === previewSeq;
    },
    finished: function () {
      if (seq !== previewSeq) {
        return;
      }
      if (previewLoading) {
        previewLoading.hidden = true;
      }
      if (previewBox) {
        previewBox.removeAttribute("aria-busy");
        if (!loadedPreview) {
          previewBox.hidden = true;
        }
      }
    },
    callback: function (result) {
      if (seq !== previewSeq) {
        return;
      }
      loadedPreview = result;
      if (previewLoading) {
        previewLoading.hidden = true;
      }
      if (previewBox) {
        previewBox.hidden = false;
        previewBox.removeAttribute("aria-busy");
      }
      if (groupHint && typeof result.description === "string") {
        groupHint.replaceChildren(...(result.description ? [isolatedMultilineText(result.description)] : []));
      }
      if (previewPermissions) {
        previewPermissions.replaceChildren(renderPermissionsContent(result.permissions));
      }
      if (previewRoles) {
        previewRoles.replaceChildren(renderRolesContent(result.roles));
      }
      if (previewContent) {
        previewContent.hidden = false;
      }
      const allowed = Boolean(result.canChangeMembership);
      if (previewBlocked) {
        previewBlocked.hidden = allowed;
      }
      if (addGroupBtn) {
        addGroupBtn.disabled = !allowed;
        if (!allowed && previewBlocked && previewBlocked.id) {
          addGroupBtn.setAttribute("aria-describedby", previewBlocked.id);
        } else {
          addGroupBtn.removeAttribute("aria-describedby");
        }
      }
    }
  });
}

// groupRow builds a staged group membership row with DOM calls: the identifier left to right in
// a <bdi dir="ltr">, and the description through the shared rowDescription helper so up to three
// logical lines show directly and longer descriptions expand in place (#936, #1202 decision 8).
function groupRow(preview) {
  const row = document.createElement("tr");
  row.dataset.id = String(preview.id);

  const nameCell = document.createElement("td");
  nameCell.className = "cell-wrap";
  if (clientGroupsForm.dataset.canLinkGroups === "false") {
    const label = document.createElement("span");
    label.className = "font-mono text-sm";
    label.appendChild(isolatedText(preview.groupIdentifier, "ltr"));
    nameCell.appendChild(label);
  } else {
    const link = document.createElement("a");
    link.className = "text-link font-mono text-sm";
    link.href = "/admin/groups/" + preview.id + "/settings";
    link.appendChild(isolatedText(preview.groupIdentifier, "ltr"));
    nameCell.appendChild(link);
  }
  const desc = rowDescription(preview.description, preview.groupIdentifier, "secondary");
  if (desc) {
    nameCell.appendChild(desc);
  }

  const permsCell = document.createElement("td");
  permsCell.className = "cell-wrap";
  if (clientGroupsForm.dataset.colPermissions) {
    permsCell.setAttribute("data-label", clientGroupsForm.dataset.colPermissions);
  }
  permsCell.appendChild(renderPermissionsContent(preview.permissions));

  const rolesCell = document.createElement("td");
  rolesCell.className = "cell-wrap";
  if (clientGroupsForm.dataset.colRoles) {
    rolesCell.setAttribute("data-label", clientGroupsForm.dataset.colRoles);
  }
  rolesCell.appendChild(renderRolesContent(preview.roles));

  const actions = document.createElement("td");
  actions.className = "cell-actions";
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "button button-sm";
  remove.dataset.listRemove = "";
  remove.textContent = clientGroupsForm.dataset.removeLabel;
  const name = document.createElement("span");
  name.className = "sr-only";
  name.textContent = " " + preview.groupIdentifier;
  remove.appendChild(name);
  actions.appendChild(remove);

  row.append(nameCell, permsCell, rolesCell, actions);
  return row;
}

function addGroup() {
  if (!groupSelect) {
    return;
  }
  const option = groupSelect.selectedOptions[0];
  if (!option || option.value === "") {
    refuseGroup(clientGroupsForm.dataset.unchosen);
    return;
  }
  const id = Number(option.value);
  if (!loadedPreview || Number(loadedPreview.id) !== id || !loadedPreview.canChangeMembership) {
    return;
  }
  if (memberOf().includes(id)) {
    refuseGroup(clientGroupsForm.dataset.duplicate);
    return;
  }
  clearGroupRefusal();
  groupRows.appendChild(groupRow(loadedPreview));
  showGroupsEmpty();
  groupSelect.value = "";
  showGroupDescription();
  resetPreview();
  groupSelect.focus();
  groupAnnounce.textContent = clientGroupsForm.dataset.added;
}

function removeGroup(row) {
  const next = row.nextElementSibling || row.previousElementSibling;
  row.remove();
  showGroupsEmpty();
  const nextBtn = next && next.querySelector("[data-list-remove]");
  if (nextBtn) {
    nextBtn.focus();
  } else if (groupSelect) {
    groupSelect.focus();
  }
  groupAnnounce.textContent = clientGroupsForm.dataset.removed;
}

function saveGroups() {
  const body = {};
  body[clientGroupsForm.dataset.listKey] = memberOf();
  body[clientGroupsForm.dataset.expectedKey] = loadedGroupIds;
  sendAjaxRequest({
    url: clientGroupsForm.dataset.saveUrl,
    method: "POST",
    bodyData: JSON.stringify(body),
    statusRegion: groupStatus,
    callback: function (result) {
      if (result.Success) {
        window.location.href = clientGroupsForm.dataset.reloadUrl || clientGroupsForm.dataset.saveUrl;
      }
    }
  });
}

if (groupSelect) {
  groupSelect.addEventListener("change", loadGroupPreview);
  window.addEventListener("pageshow", loadGroupPreview);
}
if (addGroupBtn) {
  addGroupBtn.addEventListener("click", addGroup);
}
groupRows.addEventListener("click", function (event) {
  const remove = event.target.closest("[data-list-remove]");
  if (remove) {
    removeGroup(remove.closest("tr"));
  }
});
clientGroupsForm.addEventListener("submit", function (event) {
  event.preventDefault();
  confirmChanges(clientGroupsForm, saveGroups);
});
if (typeof markFormReady === "function") {
  markFormReady(clientGroupsForm);
}
