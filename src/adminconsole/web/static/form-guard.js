// form-guard.js is loaded first in menu_layout.html, without defer or async, so it runs before any
// form in the page exists. It stops the submission of every form whose submission a script takes
// over until that script has taken it over and marked it ready with markFormReady(form) (#995).

const markFormReady = (function () {
  const ready = new WeakSet();
  const heldSelector = "form[method=post][data-confirm-dialog], form[data-script-submit]";

  document.addEventListener(
    "submit",
    function (event) {
      const form = event.target;
      if (form && typeof form.matches === "function" && form.matches(heldSelector) && !ready.has(form)) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    },
    true
  );

  return function markFormReady(form) {
    if (form) {
      ready.add(form);
    }
  };
})();
