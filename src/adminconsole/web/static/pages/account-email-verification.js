// account-email-verification.js is the email verification page's behaviour: its Send code button
// asks the console to email a code, and the answer, or why it failed, is said in the page's status
// region, where the button's data-sent gives the sentence for a code sent to data-target. When the
// server reports a different EmailDestination than data-target (another tab replaced or cancelled a
// pending change, or it lapsed), the destination is stashed in sessionStorage and the page
// navigates to /account/email-verification with an explicit GET (never location.reload, which
// would replay a refused verification POST and charge the failure budget) so every displayed
// address, instruction and action matches the mailbox actually mailed. The sentence for a wait is
// the script string js.email_verification.wait, whose {{wait}} only the answer knows: a duration in
// the page's language, such as "4 minutes, 20 seconds", written by utils.js's formatDuration,
// counted in hours down to seconds, never days, and filled by tFormat, which isolates it by its own
// letters on a right-to-left page (#667 decision 17).

const EMAIL_VERIFICATION_PATH = "/account/email-verification";
const EMAIL_VERIFICATION_SENT_KEY = "emailVerificationSentTo";

function showSentNotice(button) {
  const status = document.getElementById("verification-status");
  const code = document.getElementById("verificationCode");
  if (status) {
    showNotice(status, "positive", button.dataset.sent);
  }
  if (code) {
    code.focus();
  }
}

function sendVerificationCode(button) {
  const status = document.getElementById("verification-status");
  sendAjaxRequest({
    url: "/account/email-send-verification",
    method: "POST",
    bodyData: JSON.stringify({}),
    statusRegion: status,
    callback: function (result) {
      if (result.EmailVerified) {
        // Verified since the page was drawn, in another tab: fetch the page fresh with GET.
        window.location.replace(EMAIL_VERIFICATION_PATH);
      } else if (result.TooManyRequests) {
        const wait = formatDuration(result.WaitInSeconds, ["hour", "minute", "second"]);
        showNotice(status, "caution", tFormat("js.email_verification.wait", { wait: wait }));
      } else if (result.EmailVerificationSent) {
        if (result.EmailDestination && button.dataset.target && result.EmailDestination !== button.dataset.target) {
          try {
            sessionStorage.setItem(EMAIL_VERIFICATION_SENT_KEY, result.EmailDestination);
          } catch (err) {
            // Storage may be unavailable; navigating still reconciles the page.
          }
          window.location.replace(EMAIL_VERIFICATION_PATH);
          return;
        }
        showSentNotice(button);
      }
    }
  });
}

(function restoreSentNoticeAfterReload() {
  let sentTo = "";
  try {
    sentTo = sessionStorage.getItem(EMAIL_VERIFICATION_SENT_KEY) || "";
    if (sentTo) {
      sessionStorage.removeItem(EMAIL_VERIFICATION_SENT_KEY);
    }
  } catch (err) {
    return;
  }
  if (!sentTo) {
    return;
  }
  const button = document.querySelector("button[data-send-verification]");
  if (button && button.dataset.target === sentTo) {
    showSentNotice(button);
  }
})();

document.querySelectorAll("button[data-send-verification]").forEach(function (button) {
  button.addEventListener("click", function () {
    sendVerificationCode(button);
  });
});
