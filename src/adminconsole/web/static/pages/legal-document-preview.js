// legal-document-preview.js updates the draft editor's preview as a writer types (#622): it sends
// the Markdown to the console, which asks the auth server's renderer, and puts the HTML that
// renderer answers into #legalDocumentPreview. That renderer is the one the public pages use, and
// it is what guards the HTML: it leaves raw HTML out, drops javascript:, vbscript:, file: and
// non-image data: addresses, and draws every image as a link to it, so a document never makes a
// page run code or fetch anything (decision 4). The line putting its answer in the page is the one
// audited exception web/html_sink_lint_test.go allows here.
//
// Initial HTML on page load comes from the Admin API's read (draft.html, or the current version's
// html when there is no draft, #1127 decision 17); this script fetches on load only when the page
// sets data-preview-initial="fetch" (after a refused save whose edited text was not stored), and
// otherwise renders a moment after each edit, dropping any answer but the latest. A refusal, a text
// too long, is said in #previewStatus, which an answer empties again.

const preview = document.getElementById("legalDocumentPreview");

if (preview && preview.dataset.previewUrl && preview.dataset.previewSource) {
  const source = document.getElementById(preview.dataset.previewSource);
  const previewStatus = document.getElementById("previewStatus");

  let latest = 0;
  const renderPreview = function () {
    latest++;
    const request = latest;
    sendAjaxRequest({
      url: preview.dataset.previewUrl,
      method: "POST",
      bodyData: JSON.stringify({ markdown: source.value }),
      statusRegion: previewStatus,
      current: function () { return request === latest; },
      callback: function (answer) {
        previewStatus.replaceChildren();
        preview.innerHTML = answer.html;
      },
    });
  };

  if (preview.dataset.previewInitial === "fetch") {
    renderPreview();
  }
  source.addEventListener("input", debounce(renderPreview, 400));
  // A browser restoring the form, as on Back, fires no input, and the text may have changed.
  window.addEventListener("pageshow", function (event) {
    if (event.persisted) {
      renderPreview();
    }
  });
}
