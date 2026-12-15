// role-holder-search.js is the behaviour of a page that finds groups or clients to give a role to,
// or clients to add to a group:
// the search field asks as the person types, after a pause, and Enter asks at once instead, the
// form never submitting natively. The answer is drawn in the results table, each holder with an
// add button posting to the form's data-add-url with the holder's id, which row-actions.js
// runs, or with a tag where the holder already belongs, which the answer's
// data-member-key field says.
//
// Only the latest request's answer is drawn, or its failure said, and only while the field still
// holds the words it asked about: a change to the field ends the search under way at once, clears
// superseded result rows, and clears the status region, so a slow or failing answer never leaves
// holders and Give role buttons on screen for words the field no longer holds. At most
// data-max-rows holders are drawn, and a note, data-truncated, says when the search found more.

const searchForm = document.getElementById("holderSearchForm");
const searchInput = searchForm.querySelector("input[type=search]");
const searchStatus = document.getElementById("row-actions-status");
const resultsRegion = document.querySelector("[data-results-region]");
const resultsRows = document.querySelector("[data-results-rows]");
const resultsNote = document.querySelector("[data-results-note]");

let searchRequest = 0;

// The row a group or client is drawn in, built with DOM calls, so every value is shown as text
// (#120): the identifier left to right in a <bdi dir="ltr">, and the description through the
// shared rowDescription helper so up to three logical lines show directly and longer descriptions
// expand in place (#936, #1202 decision 8).
function resultRow(holder) {
  const row = document.createElement("tr");

  const who = document.createElement("td");
  who.className = "cell-wrap";
  const link = document.createElement("a");
  link.className = "text-link font-mono text-sm";
  link.href = searchForm.dataset.detailUrl.replace("{id}", String(Number(holder.Id)));
  link.appendChild(isolatedText(holder.Identifier, "ltr"));
  who.appendChild(link);
  const desc = rowDescription(holder.Description, holder.Identifier, "secondary");
  if (desc) {
    who.appendChild(desc);
  }

  const action = document.createElement("td");
  action.className = "cell-actions";
  if (holder[searchForm.dataset.memberKey]) {
    const tag = document.createElement("span");
    tag.className = "tag tag-positive";
    tag.textContent = searchForm.dataset.memberLabel;
    action.appendChild(tag);
  } else if (holder.CanChange !== false) {
    const add = document.createElement("button");
    add.type = "button";
    add.className = "button button-sm";
    add.dataset.actionUrl = searchForm.dataset.addUrl.replace("{id}", String(Number(holder.Id)));
    add.dataset.actionBody = "{}";
    add.dataset.done = searchForm.dataset.added;
    add.dataset.doneLabel = searchForm.dataset.memberLabel;
    add.dataset.doneTone = "positive";
    add.textContent = searchForm.dataset.addLabel;
    const hidden = document.createElement("span");
    hidden.className = "sr-only";
    hidden.textContent = " " + holder.Identifier;
    add.appendChild(hidden);
    action.appendChild(add);
  }

  row.append(who, action);
  return row;
}

function showResults(holders) {
  const max = Number(searchForm.dataset.maxRows);
  const shown = holders.slice(0, max);
  resultsRows.replaceChildren(...shown.map(resultRow));
  resultsRegion.hidden = shown.length === 0;
  if (searchInput.value.trim() === "") {
    resultsNote.textContent = searchForm.dataset.prompt;
  } else if (shown.length === 0) {
    resultsNote.textContent = searchForm.dataset.none;
  } else if (holders.length > max) {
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
      showResults(result.Holders || []);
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
