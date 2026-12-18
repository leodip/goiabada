// user-search.js is the behaviour of a page that finds users to add to something: the search field
// asks as the person types, after a pause, and Enter asks at once instead, the form never
// submitting natively. The answer is drawn in the results table, each user with an Add button
// posting to the form's data-add-url with the user's id, which row-actions.js runs, or with a tag
// where the user is in already, which the answer's data-member-key field says.
//
// Only the latest request's answer is drawn, or its failure said, and only while the field still
// holds the words it asked about: a change to the field ends the search under way at once, clears
// superseded result rows, and clears the status region, so a slow or failing answer never leaves
// users and action buttons on screen for words the field no longer holds. At most data-max-rows
// users are drawn, and a note, data-truncated, says when the search found more.

const searchForm = document.getElementById("userSearchForm");
const searchInput = searchForm.querySelector("input[type=search]");
const searchStatus = document.getElementById("row-actions-status");
const resultsRegion = document.querySelector("[data-results-region]");
const resultsRows = document.querySelector("[data-results-rows]");
const resultsNote = document.querySelector("[data-results-note]");

let searchRequest = 0;

// The row a user is drawn in, built with DOM calls, so every value is shown as text (#120): the email,
// the username and the subject left to right in a <bdi dir="ltr">, and the full name isolated in a
// <bdi>, as the templates draw them (#936).
function resultRow(user) {
  const row = document.createElement("tr");

  const who = document.createElement("td");
  who.className = "cell-wrap sm:whitespace-nowrap";
  const link = document.createElement("a");
  link.className = "text-link";
  link.href = "/admin/users/" + Number(user.Id) + "/details";
  const mode = searchForm.dataset.signInIdentifier;
  const preferUsername = mode === "username" || mode === "email_or_username";
  const label = (preferUsername && user.Username) || user.Email || user.Username || user.Subject;
  const other = label === user.Email ? user.Username : user.Email;
  link.appendChild(isolatedText(label, "ltr"));
  who.appendChild(link);
  // The full name as the console's server wrote it, by the one rule every name the console shows
  // follows; the script joins no name of its own, so an answer with none draws none (#662).
  const name = user.FullName || "";
  if (name || other) {
    const secondary = document.createElement("span");
    secondary.className = "cell-secondary";
    if (name) {
      secondary.appendChild(isolatedText(name));
    }
    if (other) {
      if (name) {
        secondary.append(" · ");
      }
      secondary.appendChild(isolatedText(other, "ltr"));
    }
    who.appendChild(secondary);
  }

  const subject = document.createElement("td");
  subject.className = "cell-mono";
  subject.dataset.label = searchForm.dataset.subjectLabel;
  subject.appendChild(isolatedText(user.Subject, "ltr"));

  const action = document.createElement("td");
  action.className = "cell-actions";
  if (user[searchForm.dataset.memberKey]) {
    const tag = document.createElement("span");
    tag.className = "tag tag-positive";
    tag.textContent = searchForm.dataset.memberLabel;
    action.appendChild(tag);
  } else if (user.CanChange !== false) {
    const add = document.createElement("button");
    add.type = "button";
    add.className = "button button-sm";
    add.dataset.actionUrl = searchForm.dataset.addUrl.replace("{userId}", String(Number(user.Id)));
    add.dataset.actionBody = "{}";
    add.dataset.done = searchForm.dataset.added;
    add.dataset.doneLabel = searchForm.dataset.memberLabel;
    add.dataset.doneTone = "positive";
    add.textContent = searchForm.dataset.addLabel;
    const hidden = document.createElement("span");
    hidden.className = "sr-only";
    hidden.textContent = " " + label;
    add.appendChild(hidden);
    action.appendChild(add);
  }

  row.append(who, subject, action);
  return row;
}

function showResults(users) {
  const max = Number(searchForm.dataset.maxRows);
  const shown = users.slice(0, max);
  resultsRows.replaceChildren(...shown.map(resultRow));
  resultsRegion.hidden = shown.length === 0;
  if (searchInput.value.trim() === "") {
    resultsNote.textContent = searchForm.dataset.prompt;
  } else if (shown.length === 0) {
    resultsNote.textContent = searchForm.dataset.none;
  } else if (users.length > max) {
    resultsNote.textContent = searchForm.dataset.truncated;
  } else {
    resultsNote.textContent = "";
  }
  resultsNote.hidden = resultsNote.textContent === "";
}

function clearResults() {
  resultsRows.replaceChildren();
  resultsRegion.hidden = true;
  resultsNote.textContent = searchInput.value.trim() === "" ? searchForm.dataset.prompt : "";
  resultsNote.hidden = resultsNote.textContent === "";
}

function search() {
  const query = searchInput.value.trim();
  const request = ++searchRequest;
  if (query === "") {
    showResults([]);
    return;
  }
  clearResults();
  sendAjaxRequest({
    url: searchForm.dataset.searchUrl + "?" + new URLSearchParams({ query: query }),
    method: "GET",
    bodyData: null,
    statusRegion: searchStatus,
    current: function () {
      return request === searchRequest && searchInput.value.trim() === query;
    },
    callback: function (result) {
      showResults(result.Users || []);
    }
  });
}

// The search the pause after a change asks. Enter and a return to the page ask at once in its
// place, so no second search follows theirs.
let searchTimer = 0;

function searchNow() {
  clearTimeout(searchTimer);
  search();
}

searchInput.addEventListener("input", function () {
  searchRequest++;
  searchStatus.replaceChildren();
  clearResults();
  clearTimeout(searchTimer);
  searchTimer = setTimeout(search, 400);
});
searchForm.addEventListener("submit", function (event) {
  event.preventDefault();
  searchNow();
});
if (typeof markFormReady === "function") {
  markFormReady(searchForm);
}
// pageshow comes after the browser restores the field, on the first visit and on Back alike, so
// the results follow a search it restored.
window.addEventListener("pageshow", function () {
  if (searchInput.value.trim() !== "") {
    searchNow();
  }
});
