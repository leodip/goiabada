// utils.js is the admin console's shared page behaviour, loaded by both layouts before any page's
// own script.

// i18nTable holds the client-side strings, keyed by catalog key: the JSON data block #js-i18n that
// both layouts write from JSBootstrap. It is read on first use rather than when this file loads,
// so the order of the two elements in the page does not matter.
let i18nTable = null;

// i18nStrings returns the client-side strings, reading the block on first use.
function i18nStrings() {
  if (i18nTable === null) {
    const block = document.getElementById("js-i18n");
    try {
      i18nTable = block ? JSON.parse(block.textContent) : {};
    } catch (err) {
      i18nTable = {};
    }
  }
  return i18nTable;
}

// t looks up a key among the client-side strings. It falls back to the key itself, so a missing
// entry shows as its key rather than as nothing.
function t(key) {
  return i18nStrings()[key] || key;
}

// The scripts written right to left whose letters make a value a right-to-left one, the scripts
// core/i18n's rightToLeftScripts names: a letter of one of them, and not a digit, such as an
// Arabic-Indic one. Yezidi is its block, U+10E80 to U+10EBF, since its script name is newer than the
// ES2020 syntax cap.
const RIGHT_TO_LEFT_LETTER = /(?=\p{L})[\p{Script=Adlam}\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Mandaic}\p{Script=Mende_Kikakui}\p{Script=Nko}\p{Script=Hanifi_Rohingya}\p{Script=Samaritan}\p{Script=Syriac}\p{Script=Thaana}\u{10E80}-\u{10EBF}]/u;

// isolateInSentence is the text a catalog sentence substitutes for one of its string values, by the
// rule core/i18n's T follows (#936 decision 2). In a right-to-left page, the html element's dir
// being rtl, a non-empty value is wrapped in U+2068 FIRST STRONG ISOLATE when it holds a
// right-to-left letter, so a name in Arabic keeps its own direction, and in U+2066 LEFT-TO-RIGHT
// ISOLATE otherwise, so an address or a phone number holds together left to right, either closed by
// U+2069 POP DIRECTIONAL ISOLATE. In a left-to-right page it is the value as given.
function isolateInSentence(text) {
  if (text === "" || document.documentElement.dir !== "rtl") {
    return text;
  }
  const open = RIGHT_TO_LEFT_LETTER.test(text) ? "\u2068" : "\u2066";
  return open + text + "\u2069";
}

// isolatedText is value drawn as text in a <bdi>, as the templates draw a value in a row, a cell or
// a line: with dir "ltr" it reads left to right, as an identifier, a scope, a URL or an email does,
// and with no dir it takes the direction of its first strong letter, as a name or a description
// does; either way its cell or line stays aligned with the page (#936 decisions 3 and 4).
function isolatedText(value, dir) {
  const bdi = document.createElement("bdi");
  if (dir) {
    bdi.dir = dir;
  }
  bdi.textContent = value;
  return bdi;
}

// isolatedMultilineText is value drawn as text in a <bdi class="whitespace-pre-line">, with each
// CRLF or lone CR converted to one LF for display because CSS treats a directly inserted CR as a
// space (CSS Text Level 3 §4, #1197 decision 3). Callers keep display conversion out of row data,
// comparisons and requests.
function isolatedMultilineText(value, dir) {
  const text = value == null ? "" : String(value).replace(/\r\n?/g, "\n");
  const bdi = isolatedText(text, dir);
  bdi.className = "whitespace-pre-line";
  return bdi;
}

const ROW_DESCRIPTION_MAX_LINES = 3;
const ANY_LETTER = /\p{L}/u;
// Strong RTL marks and Arabic-letter punctuation/kashida (Bidi_Class R/AL) that are either not
// letters or have Script=Common (such as U+0640 Arabic tatweel), used only as a fallback when the
// environment lacks native :dir() support.
const RIGHT_TO_LEFT_STRONG_NON_SCRIPT = /[\u0608\u060B\u060D\u061B\u061C\u061E\u061F\u0640\u066D\u200F]/;

// firstStrongDirection returns "rtl" or "ltr" from the first strong directional character of text,
// matching render.FirstStrongDirection and HTML Living Standard §3.2.6.4 for dir="auto".
// In browsers with :dir() support, a detached <bdi dir="auto"> delegates to the browser's Unicode
// Bidi first-strong algorithm; otherwise it falls back to a character scan.
function firstStrongDirection(text) {
  if (typeof document !== "undefined" && typeof document.createElement === "function") {
    const probe = document.createElement("bdi");
    if (typeof probe.matches === "function") {
      probe.dir = "auto";
      probe.textContent = text;
      try {
        if (probe.matches(":dir(rtl)")) {
          return "rtl";
        }
        if (probe.matches(":dir(ltr)")) {
          return "ltr";
        }
      } catch (err) {
        // Fall through when the environment does not support :dir().
      }
    }
  }
  for (const ch of text) {
    if (ch === "\u200E") {
      return "ltr";
    }
    if (RIGHT_TO_LEFT_STRONG_NON_SCRIPT.test(ch)) {
      return "rtl";
    }
    if (!ANY_LETTER.test(ch)) {
      continue;
    }
    return RIGHT_TO_LEFT_LETTER.test(ch) ? "rtl" : "ltr";
  }
  return "ltr";
}

// splitRowDescription normalizes CRLF and lone CR to LF (counting each as one break and blank
// lines as lines) and splits descriptions exceeding ROW_DESCRIPTION_MAX_LINES into a 3-line
// preview and remainder sharing the whole text's first-strong direction (#1202 decision 8).
function splitRowDescription(value) {
  const raw = value == null ? "" : String(value);
  if (raw === "") {
    return { preview: "", rest: "", hasMore: false, dir: "" };
  }
  const normalized = raw.replace(/\r\n?/g, "\n");
  const lines = normalized.split("\n");
  if (lines.length <= ROW_DESCRIPTION_MAX_LINES) {
    return { preview: normalized, rest: "", hasMore: false, dir: "" };
  }
  return {
    preview: lines.slice(0, ROW_DESCRIPTION_MAX_LINES).join("\n"),
    rest: lines.slice(ROW_DESCRIPTION_MAX_LINES).join("\n"),
    hasMore: true,
    dir: firstStrongDirection(normalized)
  };
}

// rowDescription builds the shared row description DOM matching partials/row_description.html:
// returns null for empty text; renders up to three logical lines inside a bare
// <bdi class="whitespace-pre-line"> when short; and splits longer descriptions into a preview and
// a native <details>/<summary> disclosure naming recordLabel with both <bdi> portions carrying the
// whole description's first-strong direction (#1202 decision 8).
function rowDescription(value, recordLabel, variant) {
  const raw = value == null ? "" : String(value);
  if (raw === "") {
    return null;
  }
  const desc = splitRowDescription(raw);
  const box = document.createElement("div");
  box.className = variant === "secondary"
    ? "row-description row-description-secondary"
    : "row-description";
  if (!desc.hasMore) {
    box.appendChild(isolatedMultilineText(desc.preview));
    return box;
  }

  const preview = document.createElement("div");
  preview.className = "row-description-preview";
  preview.appendChild(isolatedMultilineText(desc.preview, desc.dir));

  const details = document.createElement("details");
  details.className = "row-description-details";

  const summary = document.createElement("summary");
  summary.className = "row-description-summary";

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "row-description-chevron");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("fill", "currentColor");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svgNS, "path");
  path.setAttribute("fill-rule", "evenodd");
  path.setAttribute("clip-rule", "evenodd");
  path.setAttribute("d", "M5.22 8.22a.75.75 0 0 1 1.06 0L10 11.94l3.72-3.72a.75.75 0 1 1 1.06 1.06l-4.25 4.25a.75.75 0 0 1-1.06 0L5.22 9.28a.75.75 0 0 1 0-1.06Z");
  svg.appendChild(path);

  const more = document.createElement("span");
  more.className = "row-description-more";
  more.textContent = t("js.row_description.show_more");

  const less = document.createElement("span");
  less.className = "row-description-less";
  less.textContent = t("js.row_description.show_less");

  summary.append(svg, more, less);
  if (recordLabel) {
    const sr = document.createElement("span");
    sr.className = "sr-only";
    sr.textContent = " " + recordLabel;
    summary.appendChild(sr);
  }

  const rest = document.createElement("div");
  rest.className = "row-description-rest";
  rest.appendChild(isolatedMultilineText(desc.rest, desc.dir));

  details.append(summary, rest);
  box.append(preview, details);
  return box;
}

// tFormat substitutes {{name}} placeholders in the catalog value with the
// supplied params. Plain string-replace — does NOT HTML-escape values, so its
// result is text: show it as text, or use dialogMarkupFormat for a dialog. In a
// right-to-left page each string value is isolated (isolateInSentence); a number
// is substituted as it is.
function tFormat(key, params) {
  let s = t(key);
  if (params) {
    for (const k in params) {
      const value = params[k];
      const text = typeof value === "string" ? isolateInSentence(value) : String(value);
      s = s.split("{{" + k + "}}").join(text);
    }
  }
  return s;
}

// tCount writes the counted phrase key for count: the form "<key>.<category>" of the count's CLDR
// plural category (pluralCategory), or "<key>.other" when the strings hold no key for that category,
// with the count filling {{count}} and params the form's other placeholders, as tFormat fills them.
// The page hands over only the forms its own catalog has, with its other form, so a form is never
// another language's, and the chosen form is looked for before it is formatted, since t answers a
// missing key with its own name (#665 decision 1). A sentence for nothing, "<key>.none", is the
// caller's to choose.
function tCount(key, count, params) {
  const form = key + "." + pluralCategory(count);
  const chosen = Object.prototype.hasOwnProperty.call(i18nStrings(), form) ? form : key + ".other";
  return tFormat(chosen, Object.assign({}, params, { count: count }));
}

// pluralCategory returns the CLDR cardinal category, "zero", "one", "two", "few", "many" or "other",
// that count takes by the browser's plural rules for the catalog this page rendered from,
// data-catalog-lang, the language its strings are in: in Polish 1 is "one", 2 to 4 and 22 "few", and
// 5 to 21 and 25 "many". Where the browser has no rules for that language, or the tag is missing or
// one Intl refuses as malformed, it is English's, never the browser's own default language.
function pluralCategory(count) {
  const lang = document.documentElement.dataset.catalogLang;
  let language = "en";
  try {
    if (lang && Intl.PluralRules.supportedLocalesOf(lang).length > 0) {
      language = lang;
    }
  } catch (err) {
    // A malformed tag, which Intl refuses with a RangeError.
  }
  return new Intl.PluralRules(language).select(count);
}

// escapeHtml renders a string as text in a place that expects markup. dialogMarkupFormat calls it
// on every value it is given, because its is the one result showModalDialog parses as HTML; a
// plain message is shown as text and is never escaped first, or its entities would show as typed.
// Nothing else should need it: put data into the page as text instead (#120).
//
// The ampersand has to be replaced first, or the entities produced by the later
// replacements get their own ampersands escaped.
function escapeHtml(str) {
  return String(str)
    .split("&").join("&amp;")
    .split("<").join("&lt;")
    .split(">").join("&gt;")
    .split('"').join("&quot;")
    .split("'").join("&#39;");
}

// The error code the console answers a script's request with once its sign-in has ended, the admin
// API having refused its access token or the session holding none any more, and the route that then
// signs the administrator out and says why on the home page. Keep these equal to render's
// sessionEndedCode and sessionEndedPath. Every fetch site keys on the code rather than on the 403
// it arrives with, so no other 403 signs anybody out (#427).
const SESSION_ENDED_CODE = "session_ended";
const SESSION_ENDED_PATH = "/auth/session-ended";
const MAX_RETURN_PATH_LEN = 512;

// The error code the console answers a script's request with on HTTP 403 when the API refused the
// call under its step-up guard (render.HandleStepUpJSON). Keep equal to
// render.StepUpScriptErrorCode. Every consuming script recognizes this exact status and code,
// validates redirectUrl as an explicit http(s) URL, navigates the full page once, and fails
// visibly for any unusable answer (#1171 decision 6).
const STEP_UP_REQUIRED_CODE = "step_up_required";
let stepUpNavigating = false;
let stepUpConfirmPending = false;
let stepUpCancelCallbacks = [];
let stepUpNavigationConfirm = null;

// setStepUpNavigationConfirm lets a page with an unsaved-changes guard (the email template editor)
// resolve its discard-changes confirmation before committing to a step-up redirect, so cancelling
// restores controls and allows a later explicit attempt (#1171).
function setStepUpNavigationConfirm(confirmFn) {
  stepUpNavigationConfirm = typeof confirmFn === "function" ? confirmFn : null;
}

if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("pageshow", function () {
    stepUpNavigating = false;
  });
}

function isSessionEnded(err) {
  return err !== null && typeof err === "object" && err.error === SESSION_ENDED_CODE;
}

function isStepUpRequired(status, err) {
  return status === 403 && err !== null && typeof err === "object" && err.error === STEP_UP_REQUIRED_CODE;
}

// stepUpRedirectUrl extracts a usable full-page authorization URL from a 403 step_up_required
// payload. Only an explicit http: or https: URL in redirectUrl is accepted; relative paths, empty
// or non-string values, and other schemes (such as javascript: or data:) return "".
function stepUpRedirectUrl(err) {
  if (!err || typeof err !== "object" || typeof err.redirectUrl !== "string") {
    return "";
  }
  const raw = err.redirectUrl.trim();
  if (!raw) {
    return "";
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return parsed.href;
  } catch (e) {
    return "";
  }
}

// goToStepUp navigates the full page to err.redirectUrl once, suppressing repeat navigations from
// concurrent in-flight requests. If the page registered a confirmation guard (such as an
// unsaved-changes dialog), that guard resolves first; cancelling it invokes every waiting onCancel
// callback and leaves stepUpNavigating false so a later explicit attempt works. Returns true when
// a navigation or confirmation is under way, and false when redirectUrl is missing or unusable so
// the caller can fail visibly.
function goToStepUp(err, onCancel) {
  const target = stepUpRedirectUrl(err);
  if (!target) {
    return false;
  }
  if (stepUpNavigating) {
    return true;
  }
  if (stepUpConfirmPending) {
    if (typeof onCancel === "function") {
      stepUpCancelCallbacks.push(onCancel);
    }
    return true;
  }
  const navigate = function () {
    stepUpConfirmPending = false;
    stepUpCancelCallbacks = [];
    if (!stepUpNavigating) {
      stepUpNavigating = true;
      window.location.assign(target);
    }
  };
  if (typeof stepUpNavigationConfirm === "function") {
    stepUpConfirmPending = true;
    stepUpCancelCallbacks = typeof onCancel === "function" ? [onCancel] : [];
    const cancel = function () {
      const callbacks = stepUpCancelCallbacks.slice();
      stepUpConfirmPending = false;
      stepUpCancelCallbacks = [];
      callbacks.forEach(function (fn) { fn(); });
    };
    stepUpNavigationConfirm(navigate, cancel);
    return true;
  }
  navigate();
  return true;
}

// goToSessionEnded navigates to /auth/session-ended carrying the current console page path and
// query so the next sign-in from the home page returns to the page the script was on (#1127
// decision 20). The server validates and bounds return_to again before keeping it.
function goToSessionEnded() {
  const returnTo = window.location.pathname + window.location.search;
  if (returnTo && returnTo.startsWith("/") && !returnTo.startsWith("//") && returnTo.length <= MAX_RETURN_PATH_LEN) {
    window.location.assign(SESSION_ENDED_PATH + "?return_to=" + encodeURIComponent(returnTo));
    return;
  }
  window.location.assign(SESSION_ENDED_PATH);
}

// scriptRequestHeaders is the headers of every request a page's script sends, with the request's
// own in extra: X-Requested-With, by which the console tells the request from a navigation and
// answers one whose sign-in has ended with SESSION_ENDED_CODE rather than a redirect to sign in that
// fetch cannot follow (render.IsScriptRequest), and the CSRF token, when the page carries it.
function scriptRequestHeaders(extra) {
  const headers = Object.assign({ "X-Requested-With": "XMLHttpRequest" }, extra);
  const token = document.querySelector('input[name="gorilla.csrf.Token"]');
  if (token) {
    headers["X-CSRF-Token"] = token.value;
  }
  return headers;
}

// submitSignOut ends the administrator's session as the sign-out confirmation's own button does:
// a form posted to /auth/logout, which the origin check guards and passes as same-origin. A page
// whose own dialog has already confirmed ending the current session calls it rather than
// navigating to /auth/logout, whose GET only asks again (#411).
function submitSignOut() {
  const form = document.createElement("form");
  form.method = "post";
  form.action = "/auth/logout";
  document.body.appendChild(form);
  form.submit();
}

// withPageLanguage names the catalog this page rendered from, which the layout publishes as
// data-catalog-lang, as ui_locales on a request the page sends. The console resolves each request's
// language afresh, and ui_locales is the explicit intent the browser's Accept-Language does not
// override, so a refusal shown in this page's dialog, the API's or the console's own, is in the
// page's language (#559 decisions 3 and 7). A user's page language, which drew the page, wins over
// it on the console's side (#631). Every fetch site here and in image-upload.js sends its URL
// through it.
function withPageLanguage(url) {
  const lang = document.documentElement.dataset.catalogLang;
  if (!lang) {
    return url;
  }
  const target = new URL(url, window.location.href);
  target.searchParams.set("ui_locales", lang);
  if (target.origin !== window.location.origin) {
    return target.href;
  }
  return target.pathname + target.search + target.hash;
}

// The dialog's markup boundary. showModalDialog parses a message as HTML only when
// dialogMarkupFormat built it, and shows any other message as text, so a value reaching it by any
// route is never parsed (#120). What marks a message as built, the registry and the function that
// adds to it, is private to this closure: a page reaches the HTML branch through that builder,
// which escapes every value, and through nothing else.
const { dialogMarkupFormat, showModalDialog } = (function () {
  const built = new WeakSet();

  function seal(html) {
    const markup = Object.freeze({ html: html });
    built.add(markup);
    return markup;
  }

  // dialogMarkupFormat builds a dialog message from a client-side catalog sentence: it substitutes
  // the {{name}} placeholders of key's catalog value with params, each escaped, and keeps the
  // sentence's own markup (#120). In a right-to-left page each string value is isolated after it
  // is escaped, as tFormat isolates it, and a number is substituted as it is (#936 decision 2).
  function dialogMarkupFormat(key, params) {
    let html = t(key);
    for (const name in params) {
      const escaped = escapeHtml(params[name]);
      const text = typeof params[name] === "string" ? isolateInSentence(escaped) : escaped;
      html = html.split("{{" + name + "}}").join(text);
    }
    return seal(html);
  }

  // showModalDialog opens the dialog id with title and message. btn1callback runs when its first
  // button is clicked (Close, No or Cancel) and btn2callback when its second is (Yes or OK). A
  // message that is a list of sentences is shown as a list, one item each, and a list of one as
  // that sentence; each is text, built with DOM calls.
  function showModalDialog(id, title, message, btn1callback, btn2callback) {
    const dialog = document.getElementById(id + "_modalDialog");
    document.getElementById(id + "_modalDialogTitle").innerText = title;
    const messageElement = document.getElementById(id + "_modalDialogMessage");
    if (built.has(message)) {
      messageElement.innerHTML = message.html;
    } else if (Array.isArray(message) && message.length > 1) {
      const list = document.createElement("ul");
      message.forEach(function (sentence) {
        const item = document.createElement("li");
        item.textContent = sentence;
        list.appendChild(item);
      });
      messageElement.replaceChildren(list);
    } else if (Array.isArray(message)) {
      messageElement.textContent = message[0];
    } else {
      messageElement.textContent = message;
    }

    // A button's answer. The buttons sit in a form whose method is dialog, which closes the
    // dialog after the click's handler has run, and with it any question that handler asked:
    // the second confirmation of a chain was closed by the click that answered the first, and
    // its save dropped unasked. So the answer prevents the form's default, closes the dialog
    // itself, and only then runs the callback, which therefore finds the dialog closed and the
    // focus restored (#562). Escape closes the dialog without an answer, as before.
    function answer(callback) {
      return function (event) {
        event.preventDefault();
        dialog.close();
        if (callback) {
          callback(event);
        }
      };
    }

    // Every call sets both buttons, so a button given no callback just closes the dialog
    // rather than running the one a previous call left on it (#562).
    const btn1 = document.getElementById(id + "_btnModal1");
    if (btn1) {
      btn1.onclick = answer(btn1callback);
    }

    const btn2 = document.getElementById(id + "_btnModal2");
    if (btn2) {
      btn2.onclick = answer(btn2callback);
    }

    dialog.showModal();
  }

  return { dialogMarkupFormat, showModalDialog };
})();

// The icon each tone of notice shows, as ui.css's notice draws it in the templates.
const NOTICE_ICONS = {
  positive: "M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.857-9.809a.75.75 0 0 0-1.214-.882l-3.483 4.79-1.88-1.88a.75.75 0 1 0-1.06 1.061l2.5 2.5a.75.75 0 0 0 1.137-.089l4-5.5Z",
  caution: "M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 5Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z",
  danger: "M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-8-5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-1.5 0v-4.5A.75.75 0 0 1 10 5Zm0 10a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z",
  note: "M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-7-4a1 1 0 1 1-2 0 1 1 0 0 1 2 0ZM9 9a.75.75 0 0 0 0 1.5h.253a.25.25 0 0 1 .244.304l-.459 2.066A1.75 1.75 0 0 0 10.747 15H11a.75.75 0 0 0 0-1.5h-.253a.25.25 0 0 1-.244-.304l.459-2.066A1.75 1.75 0 0 0 9.253 9H9Z"
};

// showNotice puts a notice of tone, "positive", "caution", "danger" or "note", saying text, in
// region, in place of whatever it held. region is a live region the page draws empty, such as a
// div with role="status", so the notice is announced as it appears; a script's answer to an action
// goes there rather than into a dialog. The text is shown as text, and the notice is built with DOM
// calls, so no value reaches an HTML parser (#120).
function showNotice(region, tone, text) {
  const svgNS = "http://www.w3.org/2000/svg";
  const notice = document.createElement("div");
  notice.className = "notice notice-" + tone;

  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("fill", "currentColor");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svgNS, "path");
  path.setAttribute("fill-rule", "evenodd");
  path.setAttribute("clip-rule", "evenodd");
  path.setAttribute("d", NOTICE_ICONS[tone]);
  svg.appendChild(path);
  notice.appendChild(svg);

  const message = document.createElement("p");
  message.textContent = text;
  notice.appendChild(message);

  region.replaceChildren(notice);
}

// setUpCopyButtons gives each button marked data-copy-target the copy of the text of the element it
// names, or of its value when it is a field, for a secret a person would otherwise type again, such
// as an authenticator key or a client secret, and says so for a moment on itself and in the status
// element data-copy-status names. It stays hidden where the browser cannot write to the clipboard,
// where the text is still there to select. Where the browser has the clipboard but refuses the
// write, as a denied permission does, it selects the text instead and says so, with
// data-copy-failed-label on itself and data-copy-failed-status in the status element. The auth
// server's utils.js does the same for its pages.
function setUpCopyButtons() {
  document.querySelectorAll("button[data-copy-target]").forEach(function (button) {
    const source = document.getElementById(button.dataset.copyTarget);
    const status = document.getElementById(button.dataset.copyStatus);
    const label = button.querySelector("span");
    if (!source || !label || !navigator.clipboard) {
      return;
    }
    const isField = source instanceof HTMLInputElement;
    const idle = label.textContent;
    let timer = 0;
    const say = function (text, announcement) {
      label.textContent = text || idle;
      if (status) {
        status.textContent = announcement || "";
      }
      clearTimeout(timer);
      timer = setTimeout(function () {
        label.textContent = idle;
        if (status) {
          status.textContent = "";
        }
      }, 2000);
    };
    button.hidden = false;
    button.addEventListener("click", function () {
      navigator.clipboard.writeText((isField ? source.value : source.textContent).trim()).then(function () {
        say(button.dataset.copiedLabel, button.dataset.copiedLabel);
      }, function () {
        const selection = window.getSelection();
        if (isField) {
          source.select();
        } else if (selection) {
          selection.selectAllChildren(source);
        }
        say(button.dataset.copyFailedLabel, button.dataset.copyFailedStatus);
      });
    });
  });
}

// setUpPasswordToggles gives each button marked data-password-toggle the show/hide behaviour of the
// password field its aria-controls names (passwordToggle).
function setUpPasswordToggles() {
  document.querySelectorAll("button[data-password-toggle]").forEach(function (button) {
    passwordToggle(button);
  });
}

// passwordToggles holds the controller of each show/hide button already wired, so shell.js and a
// page's own script reaching the same button share one, and a press toggles the field once.
const passwordToggles = new WeakMap();

// passwordToggle wires a password field's show/hide button, once, and returns its controller, whose
// show(true) shows the field as text and show(false) as dots. The button, a button of type button
// drawn hidden, is shown, so without JavaScript it never appears. Pressing it switches the field's
// type, its visible word between its own text and data-hide-label, and its name between its
// aria-label and data-hide-name, such as "Show new password" and "Hide new password": a name that
// changes, so no aria-pressed (WAI-ARIA Authoring Practices, Button pattern). The new state is also
// written, data-shown-status or data-hidden-status, into a visually hidden role="status" region
// created beside the field's row before anything is written to it, since a screen reader may not
// speak a focused button's new name. A pointer press keeps the focus where it was, and the field's
// caret and selection survive the change of type; a keyboard press leaves the focus on the button.
// The field goes back to dots when its form is sent, a submission a confirmation holds back
// included, and when the browser brings the page back, as on Back.
function passwordToggle(button) {
  let toggle = passwordToggles.get(button);
  if (!toggle) {
    toggle = makePasswordToggle(button);
    passwordToggles.set(button, toggle);
  }
  return toggle;
}

function makePasswordToggle(button) {
  const field = document.getElementById(button.getAttribute("aria-controls"));
  if (!field) {
    return { show: function () {} };
  }
  const showLabel = button.textContent;
  const hideLabel = button.dataset.hideLabel || showLabel;
  const showName = button.getAttribute("aria-label");
  const hideName = button.dataset.hideName;
  const status = document.createElement("span");
  status.className = "sr-only";
  status.setAttribute("role", "status");
  (button.parentElement || button).after(status);
  let shown = false;

  const show = function (on) {
    if (on === shown) {
      return;
    }
    shown = on;
    const focused = document.activeElement === field;
    const start = field.selectionStart;
    const end = field.selectionEnd;
    const direction = field.selectionDirection;
    field.type = on ? "text" : "password";
    if (focused && start !== null) {
      field.setSelectionRange(start, end, direction || "none");
    }
    button.textContent = on ? hideLabel : showLabel;
    button.setAttribute("aria-label", on ? hideName : showName);
    status.textContent = on ? button.dataset.shownStatus : button.dataset.hiddenStatus;
  };

  // A pointer press would move the focus to the button, out of the field the person types in.
  button.addEventListener("mousedown", function (event) {
    event.preventDefault();
  });
  button.addEventListener("click", function () {
    show(!shown);
  });
  if (field.form) {
    field.form.addEventListener("submit", function () {
      show(false);
    });
  }
  window.addEventListener("pageshow", function () {
    show(false);
  });
  button.hidden = false;
  return { show: show };
}

// setUpSearchableSelects turns each select marked data-searchable, a long list such as the time
// zones, into a combobox: a field that filters the select's options by any part of their text as
// the person types, accents and case aside, and the matches in a list below it, the WAI-ARIA
// editable combobox with list autocomplete. The arrow keys move through the matches, Enter or a
// click chooses one, Escape closes the list and puts back the choice, and leaving the field keeps
// the option its text names by name (namedOption) or else puts back the choice too; an empty field
// chooses the select's empty option, whose text becomes the field's placeholder. The select stays
// in the form, hidden, and holds the value it posts; the field takes its id, so the label names it,
// and its aria-invalid, aria-describedby and autofocus.
//
// The field also takes the select's autocomplete token, off where it declares none (WCAG 2.2 SC
// 1.3.5), which the HTML Standard allows on a text input for each purpose the account pages use
// (4.10.19.7.1, Autofill: country, language and tel-country-code are in its Text control group).
// A browser's autofill then fills the field, not the hidden select, so a fill commits the option it
// names (filledOption) to the select, whose change fires, and the field shows the choice. A fill
// naming nothing, in a field without the focus, puts the choice back at once, so the field never
// names a value the form will not send; in the focused field it filters the list as typing does.
// Without JavaScript the select is what the page shows.
function setUpSearchableSelects() {
  document.querySelectorAll("select[data-searchable]").forEach(makeSearchable);
}

// searchableText folds a searchable option's text, or text a person or a fill put in its field, to
// the form the list is searched in: accents and case aside, and without the characters U+2066 to
// U+2069 that a right-to-left catalog puts around an option's calling code, zone or language tag
// (i18n.Isolate), which nobody types: "البرازيل (\u2066+55\u2069)" is found by
// "(+55)" and named by "البرازيل (+55)".
function searchableText(text) {
  return text.replace(/[\u2066-\u2069]/g, "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

// searchableName folds a searchable option's text, or text a person or a fill put in its field, to
// the form names are compared in: searchableText's, and without a leading flag and any dash after
// it, since a country reads "🇵🇹 Portugal" and a phone country "🇵🇹 - Portugal (+351)" while a
// person, or a browser, writes "Portugal". A flag is a pair of regional indicator symbols.
function searchableName(text) {
  return searchableText(text).trim().replace(/^(?:\uD83C[\uDDE6-\uDDFF]){2}\s*(?:[-–—]\s*)?/, "");
}

// namedOption returns the index of the first of a searchable list's options, each {value, text,
// callingCode}, whose name the text names (searchableName), or -1. A code is not a name: "PT" left
// in the field is a search, and choosing Portugal for it, or Germany for "de" while the person
// looks for Denmark, would be a guess.
function namedOption(options, text) {
  const name = searchableName(text);
  if (name === "") {
    return -1;
  }
  return options.findIndex(function (option) {
    return searchableName(option.text) === name;
  });
}

// filledOption returns the index of the option a browser's autofill of a searchable list's field
// names, or -1, given the select's autocomplete purpose. A tel-country-code fill is a calling code,
// "+" and digits (HTML Standard 4.10.19.7.1), matched exactly against each option's
// data-calling-code, since the option's value is an internal identifier and its text is
// translated; it names an option only when exactly one country has the code, as +44 or +1 name
// several. Any other fill first names the option whose value equals it, case aside, which is the
// form the standard gives country (an ISO 3166-1 alpha-2 code) and language (a BCP 47 tag), and
// then the one its name names, which is what browsers fill for a country in practice.
function filledOption(options, value, purpose) {
  const filled = value.trim();
  if (filled === "") {
    return -1;
  }
  if (purpose === "tel-country-code") {
    let found = -1;
    for (let i = 0; i < options.length; i++) {
      if (options[i].callingCode === filled) {
        if (found >= 0) {
          return -1;
        }
        found = i;
      }
    }
    return found;
  }
  const code = filled.toLowerCase();
  const byValue = options.findIndex(function (option) {
    return option.value !== "" && option.value.toLowerCase() === code;
  });
  return byValue >= 0 ? byValue : namedOption(options, filled);
}

// isAutofill tells a browser's fill of a field from a person typing in it, by the input event
// each fires: Chromium and WebKit fill through a plain Event (Blink's
// HTMLFormControlElementWithState::DispatchInputEvent, WebKit's Node::dispatchInputEvent), Firefox
// through an InputEvent of inputType insertReplacementText (TextControlState::SetValue for
// setUserInput), while typing, pasting and deleting fire InputEvents of their own input types.
function isAutofill(event) {
  return !(typeof InputEvent === "function" && event instanceof InputEvent) ||
    event.inputType === "insertReplacementText";
}

// isCompositionKey tells a key that belongs to an input method's composition, such as the Enter
// that accepts a kana-to-kanji candidate, from the page's own: it is the input method's, and no
// handler acts on it (#662 decision 8). Browsers mark it differently. Chromium and Firefox set
// isComposing (UI Events, KeyboardEvent), while Safari sends the Enter that ends a composition
// after compositionend, isComposing false, with the keyCode 229 every browser gives a key the input
// method processes.
function isCompositionKey(event) {
  return event.isComposing || event.keyCode === 229;
}

function makeSearchable(select) {
  const id = select.id;
  const listId = id + "-options";
  const label = document.querySelector('label[for="' + id + '"]');
  if (label && !label.id) {
    label.id = id + "-label";
  }

  const combobox = document.createElement("div");
  combobox.className = "combobox";
  const input = document.createElement("input");
  input.type = "text";
  input.className = "control combobox-input";
  const purpose = (select.getAttribute("autocomplete") || "").trim().toLowerCase();
  input.autocomplete = purpose || "off";
  input.spellcheck = false;
  // A keyboard's correction fires the insertReplacementText input isAutofill takes for Firefox's
  // fill, so it would commit a typed code; autocorrect is on by default (HTML §6.8.8).
  input.setAttribute("autocorrect", "off");
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-autocomplete", "list");
  input.setAttribute("aria-expanded", "false");
  input.setAttribute("aria-controls", listId);
  if (select.hasAttribute("aria-invalid")) {
    input.setAttribute("aria-invalid", select.getAttribute("aria-invalid"));
  }
  if (select.hasAttribute("aria-describedby")) {
    input.setAttribute("aria-describedby", select.getAttribute("aria-describedby"));
  }

  const popup = document.createElement("div");
  popup.className = "combobox-popup";
  popup.hidden = true;
  const list = document.createElement("ul");
  list.id = listId;
  list.setAttribute("role", "listbox");
  if (label) {
    list.setAttribute("aria-labelledby", label.id);
  }
  const empty = document.createElement("p");
  empty.className = "combobox-empty";
  empty.textContent = t("js.combobox.no_matches");
  empty.hidden = true;
  const status = document.createElement("span");
  status.className = "sr-only";
  status.setAttribute("role", "status");

  const entries = Array.from(select.options, function (option, index) {
    const item = document.createElement("li");
    item.id = listId + "-" + index;
    item.className = "combobox-option";
    item.setAttribute("role", "option");
    item.textContent = option.textContent.trim();
    list.appendChild(item);
    return { option: option, item: item, key: searchableText(item.textContent) };
  });
  const blank = entries.find(function (entry) {
    return entry.option.value === "";
  });
  if (blank) {
    input.placeholder = blank.item.textContent;
  }
  const choices = entries.map(function (entry) {
    return { value: entry.option.value, text: entry.item.textContent, callingCode: entry.option.dataset.callingCode || "" };
  });

  let shown = entries;
  let active = -1;
  // A press that began in the list and has not ended in a choice. On a touch screen the list
  // cannot always keep the focus in the field, so the blur such a press causes is not the person
  // leaving the field.
  let pressInList = false;

  function chosen() {
    return entries.find(function (entry) {
      return entry.option.selected;
    });
  }

  function showChoice() {
    const entry = chosen();
    input.value = entry && entry !== blank ? entry.item.textContent : "";
  }

  function setActive(index) {
    if (active >= 0 && shown[active]) {
      shown[active].item.removeAttribute("aria-selected");
    }
    active = index;
    if (active >= 0) {
      shown[active].item.setAttribute("aria-selected", "true");
      shown[active].item.scrollIntoView({ block: "nearest" });
      input.setAttribute("aria-activedescendant", shown[active].item.id);
    } else {
      input.removeAttribute("aria-activedescendant");
    }
  }

  function filter() {
    setActive(-1);
    const query = searchableText(input.value).trim();
    shown = entries.filter(function (entry) {
      const match = query === "" || entry.key.includes(query);
      entry.item.hidden = !match;
      entry.item.classList.toggle("combobox-option-chosen", entry.option.selected);
      return match;
    });
    empty.hidden = shown.length > 0;
    status.textContent = tCount("js.combobox.results", shown.length);
  }

  // place opens the list below the field, or above it when there is little room below and more
  // above, and caps its height at the room on that side within the visible part of the page,
  // which on a phone leaves out the on-screen keyboard.
  function place() {
    const viewport = window.visualViewport;
    const top = viewport ? viewport.offsetTop : 0;
    const height = viewport ? viewport.height : window.innerHeight;
    const box = input.getBoundingClientRect();
    const below = top + height - box.bottom;
    const above = box.top - top;
    const up = below < 192 && above > below;
    popup.classList.toggle("combobox-popup-up", up);
    popup.style.maxHeight = Math.max(96, Math.min(256, (up ? above : below) - 12)) + "px";
  }

  function open() {
    popup.hidden = false;
    input.setAttribute("aria-expanded", "true");
    filter();
    place();
  }

  function close() {
    setActive(-1);
    popup.hidden = true;
    input.setAttribute("aria-expanded", "false");
    status.textContent = "";
  }

  function choose(entry) {
    if (!entry.option.selected) {
      select.value = entry.option.value;
      select.dispatchEvent(new Event("change", { bubbles: true }));
    }
    showChoice();
    close();
  }

  // commit keeps the option the field's text names by name, the empty one when the field is empty,
  // and otherwise puts the choice back, and closes the list.
  function commit() {
    const named = input.value.trim() === "" ? blank : entries[namedOption(choices, input.value)];
    if (named) {
      choose(named);
    } else {
      showChoice();
      close();
    }
  }

  // A fill commits the option it names. One naming nothing puts the choice back in a field
  // without the focus, where nobody is typing; in the focused field it is text to search by, as
  // typed text is, and leaving the field puts the choice back.
  input.addEventListener("input", function (event) {
    if (isAutofill(event)) {
      const filled = entries[filledOption(choices, input.value, purpose.split(/\s+/).pop())];
      if (filled) {
        choose(filled);
        return;
      }
      if (document.activeElement !== input) {
        showChoice();
        close();
        return;
      }
    }
    open();
  });
  input.addEventListener("click", function () {
    if (popup.hidden) {
      open();
    }
  });
  input.addEventListener("keydown", function (event) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (popup.hidden) {
        open();
      }
      if (shown.length > 0 && active < 0) {
        // From the field, down reaches the first match and up the last.
        setActive(event.key === "ArrowDown" ? 0 : shown.length - 1);
      } else if (shown.length > 0) {
        const step = event.key === "ArrowDown" ? 1 : -1;
        setActive((active + step + shown.length) % shown.length);
      }
    } else if (event.key === "Enter" && !popup.hidden && !isCompositionKey(event)) {
      event.preventDefault();
      const entry = active >= 0 ? shown[active] : shown[0];
      if (entry) {
        choose(entry);
      }
    } else if (event.key === "Escape" && !popup.hidden) {
      event.preventDefault();
      showChoice();
      close();
    }
  });
  input.addEventListener("blur", function () {
    if (!pressInList) {
      commit();
    }
  });

  // A press on the list keeps the focus in the field where the browser lets it, and a tap chooses
  // on the click that ends it. A finger that scrolls the list instead is cancelled and chooses
  // nothing.
  popup.addEventListener("pointerdown", function () {
    pressInList = true;
  });
  popup.addEventListener("pointerup", function () {
    setTimeout(function () {
      pressInList = false;
    }, 400);
  });
  popup.addEventListener("pointercancel", function () {
    pressInList = false;
  });
  popup.addEventListener("mousedown", function (event) {
    event.preventDefault();
  });
  list.addEventListener("click", function (event) {
    pressInList = false;
    const entry = entries.find(function (candidate) {
      return candidate.item === event.target.closest(".combobox-option");
    });
    if (entry) {
      choose(entry);
    }
  });
  // A press anywhere else, on a touch screen too, where it does not always blur the field.
  document.addEventListener("pointerdown", function (event) {
    if (!popup.hidden && !combobox.contains(event.target)) {
      commit();
    }
  });
  // The room around the field changes as the page scrolls, and as a phone's keyboard opens.
  const replace = function () {
    if (!popup.hidden) {
      place();
    }
  };
  window.addEventListener("scroll", replace, { passive: true });
  window.addEventListener("resize", replace);
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", replace);
  }

  const hadFocus = document.activeElement === select || select.autofocus;
  select.id = id + "-select";
  select.hidden = true;
  input.id = id;
  popup.append(list, empty);
  combobox.append(input, popup, status);
  select.after(combobox);
  showChoice();
  // A page reached again through the browser's history can have the select's choice put back
  // after this has run, without a change event, so the field would name one option while the
  // form posts another. The field shows the select's choice again whenever the page is shown and
  // whenever the select changes.
  window.addEventListener("pageshow", showChoice);
  select.addEventListener("change", showChoice);
  if (hadFocus) {
    input.focus();
  }
}

// parseDurationBound reads a non-negative integer bound in seconds rendered from core/api's
// shared duration bounds (data-duration-min / data-duration-max), or returns null if absent or
// not a safe non-negative integer.
function parseDurationBound(raw) {
  if (typeof raw === "number") {
    return Number.isSafeInteger(raw) && raw >= 0 ? raw : null;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^[0-9]+$/.test(trimmed)) {
      const parsed = Number(trimmed);
      return Number.isSafeInteger(parsed) ? parsed : null;
    }
  }
  return null;
}

// parseWholeSeconds parses value as a whole number of seconds against optional inclusive bounds
// minSeconds and maxSeconds, matching adminconsole/internal/duration.ParseWholeSeconds (#1204
// decision 7). It trims surrounding whitespace, then accepts an optional leading '+' or '-' and
// one or more ASCII digits 0–9 (leading zeros allowed). All spellings of zero (0, +0, -0, 000)
// evaluate to 0 and succeed only when minSeconds allows 0. Negative non-zero values return
// "below_min"; values exceeding maxSeconds or Number.MAX_SAFE_INTEGER return "above_max"; blank,
// decimal, non-ASCII digit, or otherwise malformed text returns "malformed".
function parseWholeSeconds(value, minSeconds, maxSeconds) {
  const text = value == null ? "" : String(value).trim();
  if (!/^[+-]?[0-9]+$/.test(text)) {
    return { ok: false, reason: "malformed" };
  }
  const negative = text[0] === "-";
  const digits = (text[0] === "+" || text[0] === "-" ? text.slice(1) : text).replace(/^0+/, "");
  if (digits === "") {
    if (minSeconds !== null && 0 < minSeconds) {
      return { ok: false, reason: "below_min" };
    }
    if (maxSeconds !== null && 0 > maxSeconds) {
      return { ok: false, reason: "above_max" };
    }
    return { ok: true, seconds: 0 };
  }
  if (negative) {
    return { ok: false, reason: "below_min" };
  }
  if (digits.length > 16) {
    return { ok: false, reason: "above_max" };
  }
  const seconds = Number(digits);
  if (!Number.isSafeInteger(seconds) || (maxSeconds !== null && seconds > maxSeconds)) {
    return { ok: false, reason: "above_max" };
  }
  if (minSeconds !== null && seconds < minSeconds) {
    return { ok: false, reason: "below_min" };
  }
  return { ok: true, seconds: seconds };
}

// describeSecondsResult parses value against the bounds in messages and returns both validity and
// the localized readout text for setUpDurations and describeSeconds.
function describeSecondsResult(value, messages) {
  let minSeconds = parseDurationBound(messages.durationMin);
  if (minSeconds === null) {
    minSeconds = messages.durationZero ? 0 : 1;
  }
  const maxSeconds = parseDurationBound(messages.durationMax);
  const parsed = parseWholeSeconds(value, minSeconds, maxSeconds);
  if (!parsed.ok) {
    if (parsed.reason === "above_max") {
      return { valid: false, text: messages.durationTooLong };
    }
    if (parsed.reason === "below_min") {
      return { valid: false, text: messages.durationTooShort || messages.durationInvalid };
    }
    return { valid: false, text: messages.durationInvalid };
  }
  if (parsed.seconds === 0 && messages.durationZero) {
    if (/^[0-9]+$/.test(messages.durationGlobal || "") &&
        Object.prototype.hasOwnProperty.call(i18nStrings(), "js.duration.zero_global")) {
      const globalDuration = formatDuration(Number(messages.durationGlobal), settingsDurationUnits);
      return { valid: true, text: tFormat("js.duration.zero_global", { duration: globalDuration }) };
    }
    return { valid: true, text: messages.durationZero };
  }
  return { valid: true, text: formatDuration(parsed.seconds, settingsDurationUnits) };
}

// describeSeconds reads a number of seconds typed into a field as a duration a person reads, such
// as "2 hours, 30 minutes", in the page's language. messages carries the sentences the page gives
// for a value that is not a whole number of seconds using digits 0 to 9, below its minimum, or too
// long (the form's data-duration-invalid, data-duration-too-short and data-duration-too-long), the
// field's rendered bounds data-duration-min and data-duration-max, and, where zero inherits the
// global setting, data-duration-zero. Where data-duration-global gives the global setting's own
// duration, the script string js.duration.zero_global says it instead, filled by tFormat, as "Uses
// the global setting (1 hour)": the sentence, not the script, punctuates it, so a Japanese page
// writes "グローバル設定を使用（1 時間）", and on a right-to-left page the duration is isolated by
// its own letters (#667 decision 17). Without that string the bare data-duration-zero is said.
function describeSeconds(value, messages) {
  return describeSecondsResult(value, messages).text;
}

// settingsDurationUnits are the units a settings field's readout counts in, days down to seconds.
const settingsDurationUnits = ["day", "hour", "minute", "second"];

// durationUnitSeconds is how many seconds each unit formatDuration counts in holds.
const durationUnitSeconds = { day: 86400, hour: 3600, minute: 60, second: 1 };

// formatDuration writes a number of seconds as a duration a person reads, such as "1 hour, 30
// minutes", counted in units, the largest first and the last "second": each unit in its long form,
// those whose count is zero left out, and 0 written in seconds, joined as the language joins a list
// of units, with its own plural rules and digit grouping (#645 decision 2), in Western digits asked
// for by name, which the language's own data may not default to, as Egyptian Arabic's does not, so
// a duration's digits are those of every count and date the server writes (#667 decision 6). A
// fraction of a second counts as a whole second, the one direction that never says a wait is
// shorter than it is, and anything that is not a finite number of zero or more writes nothing
// rather than a false duration (#645 decision 3). The language is the one durationLanguage names.
function formatDuration(seconds, units) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) {
    return "";
  }
  const language = durationLanguage();
  const unitText = function (count, unit) {
    return new Intl.NumberFormat(language, { style: "unit", unit: unit, unitDisplay: "long", numberingSystem: "latn" }).format(count);
  };
  let rest = Math.ceil(seconds);
  const parts = [];
  units.forEach(function (unit) {
    const count = Math.floor(rest / durationUnitSeconds[unit]);
    rest -= count * durationUnitSeconds[unit];
    if (count > 0) {
      parts.push(unitText(count, unit));
    }
  });
  if (parts.length === 0) {
    parts.push(unitText(0, units[units.length - 1]));
  }
  return new Intl.ListFormat(language, { type: "unit", style: "long" }).format(parts);
}

// durationLanguage names the language formatDuration writes in: the catalog this page rendered
// from, data-catalog-lang, since a duration is a fragment of one of its sentences, rather than the
// page's lang (#645 decision 1). Its words come from the browser's own CLDR data, with nothing to
// translate. Where the browser has no data for that language, for its unit names or for its list
// joining, or the tag is missing or one Intl refuses as malformed, it is English, never the
// browser's own default language, so a duration is written wholly in one.
function durationLanguage() {
  const lang = document.documentElement.dataset.catalogLang;
  try {
    if (lang && Intl.NumberFormat.supportedLocalesOf(lang).length > 0 && Intl.ListFormat.supportedLocalesOf(lang).length > 0) {
      return lang;
    }
  } catch (err) {
    // A malformed tag, which Intl refuses with a RangeError.
  }
  return "en";
}

// DURATION_UNITS maps the six canonical duration unit values to their exact elapsed seconds and
// ECMA-402 Intl.NumberFormat simple unit identifiers (#1204 decision 4).
const DURATION_UNITS = {
  seconds: { mult: 1, intl: "second" },
  minutes: { mult: 60, intl: "minute" },
  hours: { mult: 3600, intl: "hour" },
  days: { mult: 86400, intl: "day" },
  weeks: { mult: 604800, intl: "week" },
  months: { mult: 2592000, intl: "month" }
};

// formatUnitCount formats count in one of the six canonical duration units using CLDR's long unit
// form with Western digits in the page's catalog language.
function formatUnitCount(count, unit) {
  const info = DURATION_UNITS[unit];
  if (!info || typeof count !== "number" || !Number.isFinite(count)) {
    return String(count);
  }
  return new Intl.NumberFormat(durationLanguage(), {
    style: "unit",
    unit: info.intl,
    unitDisplay: "long",
    numberingSystem: "latn"
  }).format(count);
}

// formatExactSeconds formats seconds in its largest exact whole unit through days, matching
// adminconsole/internal/duration.FormatExactSeconds (#1204 decisions 4 and 7).
function formatExactSeconds(seconds) {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds <= 0) {
    return formatUnitCount(seconds, "seconds");
  }
  if (seconds % 86400 === 0) {
    return formatUnitCount(seconds / 86400, "days");
  }
  if (seconds % 3600 === 0) {
    return formatUnitCount(seconds / 3600, "hours");
  }
  if (seconds % 60 === 0) {
    return formatUnitCount(seconds / 60, "minutes");
  }
  return formatUnitCount(seconds, "seconds");
}

// parseDurationAmount parses value as a whole number of unit against optional inclusive bounds
// minSeconds and maxSeconds, checking arithmetic before multiplication to match
// adminconsole/internal/duration.ParseAmount (#1204 decisions 6 and 7).
function parseDurationAmount(value, unit, minSeconds, maxSeconds) {
  const info = DURATION_UNITS[unit];
  if (!info) {
    return { ok: false, reason: "malformed" };
  }
  const text = value == null ? "" : String(value).trim();
  if (!/^[+-]?[0-9]+$/.test(text)) {
    return { ok: false, reason: "malformed" };
  }
  const negative = text[0] === "-";
  const digits = (text[0] === "+" || text[0] === "-" ? text.slice(1) : text).replace(/^0+/, "");
  if (digits === "") {
    if (minSeconds !== null && 0 < minSeconds) {
      return { ok: false, reason: "below_min" };
    }
    if (maxSeconds !== null && 0 > maxSeconds) {
      return { ok: false, reason: "above_max" };
    }
    return { ok: true, amount: 0, seconds: 0 };
  }
  if (negative) {
    return { ok: false, reason: "below_min" };
  }
  if (digits.length > 16) {
    return { ok: false, reason: "above_max" };
  }
  const amount = Number(digits);
  const mult = info.mult;
  const maxInUnit = maxSeconds !== null ? Math.floor(maxSeconds / mult) : Math.floor(Number.MAX_SAFE_INTEGER / mult);
  if (!Number.isSafeInteger(amount) || amount > maxInUnit) {
    return { ok: false, reason: "above_max" };
  }
  const minInUnit = minSeconds !== null && minSeconds > 0 ? Math.ceil(minSeconds / mult) : 0;
  if (minSeconds !== null && amount < minInUnit) {
    return { ok: false, reason: "below_min" };
  }
  return { ok: true, amount: amount, seconds: amount * mult };
}

// describeDurationAmountResult validates value in unit against rendered bounds and returns both
// validity and localized chosen-unit feedback (#1204 decisions 4 and 7).
function describeDurationAmountResult(value, unit, options) {
  let minSeconds = parseDurationBound(options.durationMin);
  if (minSeconds === null) {
    minSeconds = options.durationZero ? 0 : 1;
  }
  const maxSeconds = parseDurationBound(options.durationMax);
  const parsed = parseDurationAmount(value, unit, minSeconds, maxSeconds);
  const info = DURATION_UNITS[unit];
  if (!parsed.ok) {
    if (parsed.reason === "malformed" || !info) {
      return { valid: false, text: t("js.duration.invalid") };
    }
    const mult = info.mult;
    const maxInUnit = maxSeconds !== null ? Math.floor(maxSeconds / mult) : null;
    const minInUnit = minSeconds > 0 ? Math.ceil(minSeconds / mult) : 0;
    if (maxInUnit !== null && minSeconds > 0 && maxInUnit < minInUnit) {
      if (minSeconds > 1 && maxSeconds >= mult) {
        return {
          valid: false,
          text: tFormat("js.duration.no_unit_fit_range", {
            exactMin: formatExactSeconds(minSeconds),
            exactMax: formatExactSeconds(maxSeconds)
          })
        };
      }
      return {
        valid: false,
        text: tFormat("js.duration.no_unit_fit", { exactMax: formatExactSeconds(maxSeconds) })
      };
    }
    if (maxInUnit !== null && minSeconds === 0 && parsed.reason === "above_max" && maxInUnit < 1) {
      return {
        valid: false,
        text: tFormat("js.duration.no_unit_fit_inherit", { exactMax: formatExactSeconds(maxSeconds) })
      };
    }
    if (parsed.reason === "below_min") {
      const minLabel = formatUnitCount(minInUnit, unit);
      if (minSeconds % mult === 0) {
        return { valid: false, text: tFormat("js.duration.min_exact", { min: minLabel }) };
      }
      return {
        valid: false,
        text: tFormat("js.duration.min_indivisible", {
          min: minLabel,
          exactMin: formatExactSeconds(minSeconds)
        })
      };
    }
    if (maxSeconds !== null) {
      const maxLabel = formatUnitCount(maxInUnit, unit);
      if (maxSeconds % mult === 0) {
        return { valid: false, text: tFormat("js.duration.max_exact", { max: maxLabel }) };
      }
      return {
        valid: false,
        text: tFormat("js.duration.max_indivisible", {
          max: maxLabel,
          exactMax: formatExactSeconds(maxSeconds)
        })
      };
    }
    return { valid: false, text: t("js.duration.invalid") };
  }
  if (parsed.seconds === 0 && options.durationZero) {
    if (/^[0-9]+$/.test(options.durationGlobal || "") &&
        Object.prototype.hasOwnProperty.call(i18nStrings(), "js.duration.zero_global")) {
      const globalDuration = formatDuration(Number(options.durationGlobal), settingsDurationUnits);
      return { valid: true, text: tFormat("js.duration.zero_global", { duration: globalDuration }) };
    }
    return { valid: true, text: options.durationZero };
  }
  return { valid: true, text: formatDuration(parsed.seconds, settingsDurationUnits) };
}

// removeDescribedByToken removes one id token from element's aria-describedby attribute, removing
// the attribute altogether if no tokens remain.
function removeDescribedByToken(element, tokenToRemove) {
  if (!tokenToRemove) {
    return;
  }
  const tokens = (element.getAttribute("aria-describedby") || "").split(/\s+/).filter(function (token) {
    return token && token !== tokenToRemove;
  });
  if (tokens.length > 0) {
    element.setAttribute("aria-describedby", tokens.join(" "));
  } else {
    element.removeAttribute("aria-describedby");
  }
}

// setUpDurationFields enhances each [data-duration-field] control (#1204 decisions 4, 6 and 7):
// replaces the server-rendered fixed visible unit with the native unit <select> while keeping the
// single hidden unit input strictly in sync, converts valid amounts exactly in either direction,
// refuses incompatible units with an explanation naming both units, allows any unit when blank,
// preserves malformed drafts for correction, lets keyboard navigation skip across incompatible
// units (such as days to months past weeks), and hands server refusals back cleanly on edit.
// Returns the set of readout elements wired so legacy seconds-only fields do not wire them twice.
function setUpDurationFields() {
  const wiredOutputs = new Set();
  document.querySelectorAll("[data-duration-field]").forEach(function (field) {
    const amountId = field.dataset.durationAmountId;
    const input = document.getElementById(amountId);
    const select = field.querySelector("[data-duration-unit-select]");
    const hiddenUnit = field.querySelector("[data-duration-unit-input]");
    const fixedUnit = field.querySelector("[data-duration-fixed-unit]");
    const picker = field.querySelector("[data-duration-unit-picker]");
    const output = field.querySelector("[data-duration-for]");
    const note = field.querySelector("[data-duration-unit-note]");
    if (!input || !input.form || !select || !hiddenUnit || !output) {
      return;
    }
    wiredOutputs.add(output);

    const options = Object.assign({}, input.form.dataset, field.dataset, output.dataset);
    let minSeconds = parseDurationBound(options.durationMin);
    if (minSeconds === null) {
      minSeconds = options.durationZero ? 0 : 1;
    }
    const maxSeconds = parseDurationBound(options.durationMax);

    // Sync initial/restored unit from the single submitted hidden input.
    if (Object.prototype.hasOwnProperty.call(DURATION_UNITS, hiddenUnit.value)) {
      select.value = hiddenUnit.value;
    } else if (Object.prototype.hasOwnProperty.call(DURATION_UNITS, select.value)) {
      hiddenUnit.value = select.value;
    } else {
      select.value = "seconds";
      hiddenUnit.value = "seconds";
    }
    let currentUnit = select.value;
    const defaultUnit = Object.prototype.hasOwnProperty.call(DURATION_UNITS, hiddenUnit.defaultValue)
      ? hiddenUnit.defaultValue
      : currentUnit;

    // Reveal the native unit selector in place of the fixed fallback label.
    if (fixedUnit) {
      fixedUnit.hidden = true;
      removeDescribedByToken(input, fixedUnit.id);
    }
    if (picker) {
      picker.hidden = false;
    }
    select.disabled = false;

    const liveStatus = document.createElement("span");
    liveStatus.className = "sr-only";
    liveStatus.setAttribute("role", "status");
    liveStatus.setAttribute("data-duration-live-status", "");
    field.appendChild(liveStatus);

    const serverErrorId = input.id + "-error";
    const hadServerError = input.getAttribute("aria-invalid") === "true";
    let holdingServerError = hadServerError;
    let edited = false;

    const optionLabel = function (unitValue) {
      for (let i = 0; i < select.options.length; i++) {
        if (select.options[i].value === unitValue) {
          return select.options[i].textContent.trim();
        }
      }
      return unitValue;
    };

    const clearServerError = function () {
      holdingServerError = false;
      const serverError = document.getElementById(serverErrorId);
      if (serverError) {
        serverError.remove();
      }
      removeDescribedByToken(input, serverErrorId);
    };

    const update = function () {
      if (holdingServerError && (edited || input.value !== input.defaultValue || currentUnit !== defaultUnit)) {
        clearServerError();
      }
      const described = describeDurationAmountResult(input.value, currentUnit, options);
      const liveInvalid = !described.valid;
      if (holdingServerError) {
        output.textContent = liveInvalid ? "" : described.text;
        return;
      }
      output.textContent = described.text;
      if (hadServerError) {
        if (liveInvalid) {
          input.setAttribute("aria-invalid", "true");
        } else {
          input.removeAttribute("aria-invalid");
        }
      }
    };

    const applyUnitChange = function (targetUnit) {
      if (!Object.prototype.hasOwnProperty.call(DURATION_UNITS, targetUnit)) {
        select.value = currentUnit;
        hiddenUnit.value = currentUnit;
        return;
      }
      if (targetUnit === currentUnit) {
        hiddenUnit.value = currentUnit;
        return;
      }
      const trimmed = input.value.trim();
      if (trimmed === "") {
        currentUnit = targetUnit;
        select.value = currentUnit;
        hiddenUnit.value = currentUnit;
        if (fixedUnit) {
          fixedUnit.textContent = optionLabel(currentUnit);
        }
        if (note) {
          note.textContent = "";
        }
        liveStatus.textContent = "";
        edited = true;
        update();
        return;
      }
      const parsed = parseDurationAmount(input.value, currentUnit, minSeconds, maxSeconds);
      if (!parsed.ok) {
        // Keep malformed or out-of-range drafts untouched for correction.
        select.value = currentUnit;
        hiddenUnit.value = currentUnit;
        if (note) {
          note.textContent = "";
        }
        liveStatus.textContent = "";
        update();
        return;
      }
      const targetMult = DURATION_UNITS[targetUnit].mult;
      if (parsed.seconds % targetMult !== 0) {
        select.value = currentUnit;
        hiddenUnit.value = currentUnit;
        liveStatus.textContent = "";
        if (note) {
          note.textContent = tFormat("js.duration.cannot_convert", {
            value: formatUnitCount(parsed.amount, currentUnit),
            toUnit: optionLabel(targetUnit)
          });
        }
        return;
      }
      const convertedAmount = parsed.seconds / targetMult;
      input.value = String(convertedAmount);
      currentUnit = targetUnit;
      select.value = currentUnit;
      hiddenUnit.value = currentUnit;
      if (fixedUnit) {
        fixedUnit.textContent = optionLabel(currentUnit);
      }
      if (note) {
        note.textContent = "";
      }
      edited = true;
      update();
      liveStatus.textContent = tFormat("js.duration.converted", {
        value: formatUnitCount(convertedAmount, currentUnit)
      });
    };

    select.addEventListener("change", function () {
      applyUnitChange(select.value);
    });

    // Keyboard navigation on the unit selector skips incompatible options so every exact option
    // remains reachable (such as days to months past weeks) in Chromium, Firefox and WebKit
    // without moving focus or submitting (#1204 decision 4).
    select.addEventListener("keydown", function (event) {
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) {
        return;
      }
      const rtl = document.documentElement.dir === "rtl";
      let step = 0;
      let startIdx = -1;
      if (event.key === "ArrowDown" || (!rtl && event.key === "ArrowRight") || (rtl && event.key === "ArrowLeft")) {
        step = 1;
        startIdx = select.selectedIndex + 1;
      } else if (event.key === "ArrowUp" || (!rtl && event.key === "ArrowLeft") || (rtl && event.key === "ArrowRight")) {
        step = -1;
        startIdx = select.selectedIndex - 1;
      } else if (event.key === "Home") {
        step = 1;
        startIdx = 0;
      } else if (event.key === "End") {
        step = -1;
        startIdx = select.options.length - 1;
      } else {
        return;
      }
      event.preventDefault();
      const trimmed = input.value.trim();
      if (trimmed === "") {
        if (startIdx >= 0 && startIdx < select.options.length) {
          applyUnitChange(select.options[startIdx].value);
        }
        return;
      }
      const parsed = parseDurationAmount(input.value, currentUnit, minSeconds, maxSeconds);
      if (!parsed.ok) {
        return;
      }
      for (let i = startIdx; i >= 0 && i < select.options.length; i += step) {
        const candidate = select.options[i].value;
        const info = DURATION_UNITS[candidate];
        if (info && parsed.seconds % info.mult === 0) {
          applyUnitChange(candidate);
          return;
        }
      }
      // No compatible option exists in this direction; attempt the adjacent option so the user
      // gets the incompatibility explanation naming both units.
      if (startIdx >= 0 && startIdx < select.options.length && select.options[startIdx].value !== currentUnit) {
        applyUnitChange(select.options[startIdx].value);
      }
    });

    const onInput = debounce(update, 300);
    input.addEventListener("input", function () {
      edited = true;
      if (note) {
        note.textContent = "";
      }
      liveStatus.textContent = "";
      onInput();
    });

    window.addEventListener("pageshow", function () {
      if (Object.prototype.hasOwnProperty.call(DURATION_UNITS, hiddenUnit.value) && hiddenUnit.value !== currentUnit) {
        currentUnit = hiddenUnit.value;
        select.value = currentUnit;
        if (fixedUnit) {
          fixedUnit.textContent = optionLabel(currentUnit);
        }
      }
      if (note) {
        note.textContent = "";
      }
      update();
    });

    update();
  });
  return wiredOutputs;
}

// setUpDurations writes, under each duration field, the duration a person reads as the value
// changes and as the browser restores it. Fields marked [data-duration-field] use the exact
// amount-and-unit selector (setUpDurationFields); remaining legacy [data-duration-for] fields keep
// seconds-only live feedback until their slices cut them over (#1204).
function setUpDurations() {
  const wiredOutputs = setUpDurationFields();
  document.querySelectorAll("[data-duration-for]").forEach(function (output) {
    if (wiredOutputs.has(output)) {
      return;
    }
    const input = document.getElementById(output.dataset.durationFor);
    if (!input || !input.form) {
      return;
    }
    const messages = Object.assign({}, input.form.dataset, output.dataset);
    const serverErrorId = input.id + "-error";
    const hadServerError = input.getAttribute("aria-invalid") === "true";
    let holdingServerError = hadServerError;
    let edited = false;
    const clearServerError = function () {
      holdingServerError = false;
      const serverError = document.getElementById(serverErrorId);
      if (serverError) {
        serverError.remove();
      }
      removeDescribedByToken(input, serverErrorId);
    };
    const update = function () {
      if (holdingServerError && (edited || input.value !== input.defaultValue)) {
        clearServerError();
      }
      const described = describeSecondsResult(input.value, messages);
      const liveInvalid = !described.valid;
      if (holdingServerError) {
        output.textContent = liveInvalid ? "" : described.text;
        return;
      }
      output.textContent = described.text;
      if (hadServerError) {
        if (liveInvalid) {
          input.setAttribute("aria-invalid", "true");
        } else {
          input.removeAttribute("aria-invalid");
        }
      }
    };
    const onInput = debounce(update, 300);
    input.addEventListener("input", function () {
      edited = true;
      onInput();
    });
    // pageshow comes after the browser restores the form, as on Back, which fires no input.
    window.addEventListener("pageshow", update);
    update();
  });
}

// changesToConfirm lists what a save of form changes that its page asks about first: the sentence,
// data-confirm, of each control whose change it names, then the form's data-confirm-always, which
// every save of it asks. A field names a change when its value differs from the value stored when
// the page was drawn, data-stored-value, unless none was stored, since nothing then changes; an
// exact match is unchanged even if the stored value holds surrounding whitespace, while an edited
// value is trimmed before comparison, matching HandleGeneralPost (#713). A checkbox or a radio
// names a change when it is now checked, or now unchecked, as data-confirm-when says, and was not
// when the page was drawn, as data-stored-checked says. A control in a hidden part of the form
// names none, since the save does not take what it holds.
function changesToConfirm(form) {
  const changes = [];
  form.querySelectorAll("[data-confirm]").forEach(function (control) {
    if (control.closest("[hidden]")) {
      return;
    }
    let changed;
    if (control.type === "checkbox" || control.type === "radio") {
      const stored = control.dataset.storedChecked === "true";
      changed = control.dataset.confirmWhen === "unchecked" ? stored && !control.checked : !stored && control.checked;
    } else {
      const stored = control.dataset.storedValue || "";
      changed = stored !== "" && control.value !== stored && control.value.trim() !== stored;
    }
    if (changed) {
      changes.push(control.dataset.confirm);
    }
  });
  if (form.dataset.confirmAlways) {
    changes.push(form.dataset.confirmAlways);
  }
  return changes;
}

// confirmChanges runs save at once when changesToConfirm finds nothing to ask about form, and
// otherwise asks first, every change in one question, in the confirm_change dialog the form's
// data-confirm-dialog names, titled data-confirm-title, and runs save if the answer is its action.
function confirmChanges(form, save) {
  const changes = changesToConfirm(form);
  if (changes.length === 0) {
    save();
    return;
  }
  showModalDialog(form.dataset.confirmDialog, form.dataset.confirmTitle, changes, null, save);
}

// setUpSaveConfirmations makes each form posted by the browser, method="post", that is marked
// data-confirm-dialog ask through confirmChanges before it is sent, and marks it ready with
// form-guard.js once wired so early submissions are held until then (#995). A save with nothing to
// ask about is sent as it is; one the dialog asks about is sent again from its answer, since a
// browser ignores requestSubmit while the submit event it would fire is still being handled. The
// answer lets that one submission through, and a form once sent is sent no more, so a second click
// while the first is under way sends nothing, where it sent a second save nobody was asked about;
// both start over when the browser shows the page again from its cache, as on Back. A form a script
// saves calls confirmChanges itself.
function setUpSaveConfirmations() {
  document.querySelectorAll("form[method=post][data-confirm-dialog]").forEach(function (form) {
    let confirmed = false;
    let sent = false;
    window.addEventListener("pageshow", function () {
      confirmed = false;
      sent = false;
    });
    form.addEventListener("submit", function (event) {
      if (sent) {
        event.preventDefault();
        return;
      }
      if (confirmed || changesToConfirm(form).length === 0) {
        confirmed = false;
        sent = true;
        return;
      }
      event.preventDefault();
      const submitter = event.submitter;
      confirmChanges(form, function () {
        confirmed = true;
        form.requestSubmit(submitter);
      });
    });
    if (typeof markFormReady === "function") {
      markFormReady(form);
    }
  });
}

const debounce = (func, wait) => {
  let timeout;

  return function executedFunction(...args) {
    const later = () => {
      clearTimeout(timeout);
      func(...args);
    };

    clearTimeout(timeout);
    timeout = setTimeout(later, wait);
  };
};

// sendAjaxRequest sends a JSON request to the console and hands a success's answer to
// props.callback. A failure is said in the dialog props.modalId names, or, on a page that answers
// in a status region, the one props.statusRegion holds, as a notice, the way that page says its
// successes; there an access token the admin API refused signs out at once, as the image upload
// does, since the home page then says why. When the server answered a JSON error body and the
// request is still current, props.onError receives that parsed object after the notice or dialog
// is drawn. A page that may stop wanting the answer, having asked again meanwhile, gives
// props.current, and neither the failure nor the answer of a request it no longer wants is shown;
// props.finished is told, once, that the request is over, however it ended.
function sendAjaxRequest(props) {

  const stale = () => typeof props.current === "function" && !props.current();
  let over = false;
  const finish = () => {
    if (!over) {
      over = true;
      if (props.finished) {
        props.finished();
      }
    }
  };

  // fail says why the request failed: title and message in the dialog, message alone in a notice.
  const fail = (title, message) => {
    finish();
    if (stale()) {
      return;
    }
    if (props.statusRegion) {
      showNotice(props.statusRegion, "danger", message);
    } else {
      showModalDialog(props.modalId, title, message);
    }
  };

  // failUnexpected says that the request failed in a way the console did not answer.
  const failUnexpected = (detail) => {
    finish();
    if (stale()) {
      return;
    }
    if (props.statusRegion) {
      showNotice(props.statusRegion, "danger", tFormat("js.error.unexpected_text", { detail: detail }));
    } else {
      showModalDialog(props.modalId, t("js.error.error_title"),
        dialogMarkupFormat("js.error.unexpected", { detail: detail }));
    }
  };

  let setLoading = (isLoading) => {
    if (!props.loadingElement) {
      return;
    }

    if (isLoading) {
      // prevent multiple clicks
      if (props.loadingElement.dataset.loading == "true") {
        return;
      }
      props.loadingClasses.map((v) => props.loadingElement.classList.add(v));
      props.loadingElement.classList.remove("hidden");
      props.loadingElement.classList.add("inline-block");
      props.loadingElement.dataset.loading = "true";

    } else {
      props.loadingClasses.map((v) => props.loadingElement.classList.remove(v));
      props.loadingElement.classList.remove("inline-block");
      props.loadingElement.classList.add("hidden");
      props.loadingElement.dataset.loading = "false";
    }
  };

  try {

    setLoading(true);

    fetch(withPageLanguage(props.url), {
      method: props.method,
      headers: scriptRequestHeaders({
        "Content-Type": "application/json; charset=UTF-8",
        "Accept": "application/json",
      }),
      body: props.bodyData,
    })
      .then((response) => {
        if (!response.ok) {

          if(response.status == 401) {
            setLoading(false);
            fail(t("js.error.session_expired_title"), t("js.error.session_expired_body"));
            return;
          }

          // Returned, so a body that breaks off mid-read rejects into the catch below, which says
          // so and ends the request, rather than escaping the chain unhandled.
          return response.text().then((text) => {
            try {
              const err = JSON.parse(text);
              // The sign-in has ended: say so, and sign out once the dialog
              // closes, by its button or by Escape alike.
              if (isSessionEnded(err)) {
                setLoading(false);
                finish();
                if (props.statusRegion) {
                  goToSessionEnded();
                  return;
                }
                showModalDialog(props.modalId, t("js.error.session_expired_title"),
                  err.error_description);
                document.getElementById(props.modalId + "_modalDialog")
                  .addEventListener("close", goToSessionEnded, { once: true });
                return;
              }
              // Step-up required: navigate the full page once to redirectUrl without firing the
              // success callback or flashing an error; fail visibly if redirectUrl is unusable.
              if (isStepUpRequired(response.status, err)) {
                if (goToStepUp(err, function () {
                  setLoading(false);
                  finish();
                })) {
                  return;
                }
                setLoading(false);
                if (typeof err.error_description === "string" && err.error_description.trim()) {
                  fail(t("js.error.error_title"), err.error_description);
                } else {
                  failUnexpected(response.status);
                }
                if (typeof props.onError === "function" && !stale()) {
                  props.onError(err);
                }
                return;
              }
              // The title says whose mistake it was. A 5xx is the server's, so it is
              // "Server error"; a 400, 404, 409 or 429 is a rejected value, a stale record,
              // a conflict or too many attempts, and the sentence below already explains
              // it, so the title is the plain "Error" (#279, #562).
              const title = response.status >= 500
                ? t("js.error.server_error_title")
                : t("js.error.error_title");
              // error_description can echo back what the user typed: handlers now
              // forward the API's 400 description verbatim so a validation failure is
              // readable (#122). It goes to the dialog as a plain message, or to a notice,
              // each shown as text, so it is not escaped first (#120).
              fail(title, err.error_description);
              if (typeof props.onError === "function" && !stale()) {
                props.onError(err);
              }
              setLoading(false);
            } catch (err) {
              failUnexpected(response.status);
              setLoading(false);
            }
          });
        } else {
          setLoading(false);
          return response.json();
        }
      })
      .then((result) => {
        if (result !== undefined) {
          finish();
          if (!stale()) {
            props.callback(result);
          }
        }
      })
      .catch((err) => {
        failUnexpected(err);
        setLoading(false);
      });
  } catch (err) {
    failUnexpected(err);
    setLoading(false);
  }
}
