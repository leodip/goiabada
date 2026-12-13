package web

import "testing"

// submitOnceRun is the program TestUtilsJS_SubmitOnce runs under Node against the served utils.js.
// It exercises data-submit-once forms without navigation: a form with named submit buttons (such as
// the stay-signed-in choice), an empty-name submit button, and the existing password and code forms
// with unnamed buttons, checking duplicate blocking and back-forward cache restoration.
const submitOnceRun = utilsFakeDOM + `
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", function (chunk) { input += chunk; });
process.stdin.on("end", function () {
  const request = JSON.parse(input);
  const seen = {};

  // A form with named submit buttons: the clicked named submitter stays enabled so the browser
  // includes its name and value in the native POST entry list, while other buttons are disabled,
  // repeat submissions are still prevented, non-persisted pageshow leaves the lock intact, and
  // back-forward cache restoration re-enables every button for a fresh choice.
  {
    const doc = new FakeDocument();
    const yes = el(doc, "button", { class: "button button-block", type: "submit", name: "answer", value: "yes" }, "Yes");
    const no = el(doc, "button", { class: "button button-block", type: "submit", name: "answer", value: "no" }, "No");
    const form = el(doc, "form", { method: "post", "data-submit-once": "" }, "", [
      el(doc, "input", { type: "hidden", name: "ceremonyId", value: "c1" }),
      yes,
      no,
    ]);
    doc.body.append(form);
    const window = load(doc, request.utils);

    seen["named, first submit (yes): allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: yes }));
    seen["named, first submit (yes): submitted"] = form.getAttribute("data-submitted");
    seen["named, first submit (yes): yes disabled"] = yes.disabled;
    seen["named, first submit (yes): no disabled"] = no.disabled;

    seen["named, repeat submit (yes): allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: yes }));
    seen["named, repeat submit (yes): yes disabled"] = yes.disabled;
    seen["named, repeat submit (yes): no disabled"] = no.disabled;
    seen["named, repeat submit (no): allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: no }));

    window.fire("pageshow", { persisted: false });
    seen["named, non-persisted pageshow: submitted"] = form.getAttribute("data-submitted");
    seen["named, non-persisted pageshow: yes disabled"] = yes.disabled;
    seen["named, non-persisted pageshow: no disabled"] = no.disabled;
    seen["named, non-persisted pageshow: repeat allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: yes }));

    window.fire("pageshow", { persisted: true });
    seen["named, persisted pageshow: submitted"] = form.getAttribute("data-submitted");
    seen["named, persisted pageshow: yes disabled"] = yes.disabled;
    seen["named, persisted pageshow: no disabled"] = no.disabled;

    seen["named, submit after restore (no): allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: no }));
    seen["named, submit after restore (no): yes disabled"] = yes.disabled;
    seen["named, submit after restore (no): no disabled"] = no.disabled;
    seen["named, repeat after restore (no): allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: no }));
  }

  // A submit button whose name attribute is empty adds no entry to the form data set and is
  // disabled like any unnamed button.
  {
    const doc = new FakeDocument();
    const emptyName = el(doc, "button", { type: "submit", name: "", value: "yes" }, "Continue");
    const form = el(doc, "form", { method: "post", "data-submit-once": "" }, "", [emptyName]);
    doc.body.append(form);
    load(doc, request.utils);

    seen["empty name: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: emptyName }));
    seen["empty name: disabled"] = emptyName.disabled;
  }

  // The password form's unnamed submit button and show/hide button are both disabled on submit
  // and restored on back-forward cache pageshow.
  {
    const doc = new FakeDocument();
    const toggle = el(doc, "button", { class: "button", type: "button" }, "Show");
    const signIn = el(doc, "button", { class: "button button-primary button-block", type: "submit" }, "Sign in");
    const form = el(doc, "form", { method: "post", "data-submit-once": "" }, "", [toggle, signIn]);
    doc.body.append(form);
    const window = load(doc, request.utils);

    seen["password, first submit: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: signIn }));
    seen["password, first submit: sign in disabled"] = signIn.disabled;
    seen["password, first submit: toggle disabled"] = toggle.disabled;
    seen["password, repeat submit: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: signIn }));

    window.fire("pageshow", { persisted: true });
    seen["password, persisted pageshow: sign in disabled"] = signIn.disabled;
    seen["password, persisted pageshow: toggle disabled"] = toggle.disabled;

    seen["password, submit after restore: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: signIn }));
    seen["password, submit after restore: sign in disabled"] = signIn.disabled;
    seen["password, submit after restore: toggle disabled"] = toggle.disabled;
  }

  // A code form with an unnamed submit button and copy button disables every button whether the
  // submit event carries no submitter or the unnamed submit button, and restores them on bfcache.
  {
    const doc = new FakeDocument();
    const copy = el(doc, "button", { class: "button button-sm", type: "button" }, "Copy");
    const verify = el(doc, "button", { class: "button button-primary button-block", type: "submit" }, "Continue");
    const form = el(doc, "form", { method: "post", "data-submit-once": "" }, "", [copy, verify]);
    doc.body.append(form);
    const window = load(doc, request.utils);

    seen["code, null submitter: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: null }));
    seen["code, null submitter: copy disabled"] = copy.disabled;
    seen["code, null submitter: verify disabled"] = verify.disabled;
    seen["code, repeat null submitter: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: null }));

    window.fire("pageshow", { persisted: true });
    seen["code, persisted pageshow: copy disabled"] = copy.disabled;
    seen["code, persisted pageshow: verify disabled"] = verify.disabled;

    seen["code, submit after restore: allowed"] = form.dispatchEvent(new FakeEvent("submit", { submitter: verify }));
    seen["code, submit after restore: copy disabled"] = copy.disabled;
    seen["code, submit after restore: verify disabled"] = verify.disabled;
  }

  process.stdout.write(JSON.stringify(seen));
});
`

var submitOnceSeen = map[string]any{
	"named, first submit (yes): allowed":      true,
	"named, first submit (yes): submitted":    "true",
	"named, first submit (yes): yes disabled": false,
	"named, first submit (yes): no disabled":  true,

	"named, repeat submit (yes): allowed":      false,
	"named, repeat submit (yes): yes disabled": false,
	"named, repeat submit (yes): no disabled":  true,
	"named, repeat submit (no): allowed":       false,

	"named, non-persisted pageshow: submitted":      "true",
	"named, non-persisted pageshow: yes disabled":   false,
	"named, non-persisted pageshow: no disabled":    true,
	"named, non-persisted pageshow: repeat allowed": false,

	"named, persisted pageshow: submitted":    nil,
	"named, persisted pageshow: yes disabled": false,
	"named, persisted pageshow: no disabled":  false,

	"named, submit after restore (no): allowed":      true,
	"named, submit after restore (no): yes disabled": true,
	"named, submit after restore (no): no disabled":  false,
	"named, repeat after restore (no): allowed":      false,

	"empty name: allowed":  true,
	"empty name: disabled": true,

	"password, first submit: allowed":                  true,
	"password, first submit: sign in disabled":         true,
	"password, first submit: toggle disabled":          true,
	"password, repeat submit: allowed":                 false,
	"password, persisted pageshow: sign in disabled":   false,
	"password, persisted pageshow: toggle disabled":    false,
	"password, submit after restore: allowed":          true,
	"password, submit after restore: sign in disabled": true,
	"password, submit after restore: toggle disabled":  true,

	"code, null submitter: allowed":               true,
	"code, null submitter: copy disabled":         true,
	"code, null submitter: verify disabled":       true,
	"code, repeat null submitter: allowed":        false,
	"code, persisted pageshow: copy disabled":     false,
	"code, persisted pageshow: verify disabled":   false,
	"code, submit after restore: allowed":         true,
	"code, submit after restore: copy disabled":   true,
	"code, submit after restore: verify disabled": true,
}

// TestUtilsJS_SubmitOnce holds utils.js's data-submit-once wiring to its contract: a named submitter
// stays enabled so its name and value reach the native POST, other buttons disable, repeat
// submissions are prevented, back-forward cache restoration resets the form, and unnamed password
// and code form buttons keep their existing behaviour (#1167 decision 6).
func TestUtilsJS_SubmitOnce(t *testing.T) {
	runUtilsJSCheck(t, "submit-once.js", submitOnceRun, submitOnceSeen)
}
