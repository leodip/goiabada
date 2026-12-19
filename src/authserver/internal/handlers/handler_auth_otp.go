package handlers

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/i18n"
)

// recoveryCodeFormParameter and recoveryCodeFormValue are the query parameter, and its value, with
// which GET /auth/otp renders the recovery-code form in place of the code form; the code form's
// "Use a recovery code instead" link carries them (#257 decision 7). recoveryCodeField is the
// recovery-code form's field, which puts a submission on its arm of POST /auth/otp.
const (
	recoveryCodeFormParameter = "form"
	recoveryCodeFormValue     = "recovery-code"
	recoveryCodeField         = "recoveryCode"
	rememberBrowserField      = "rememberBrowser"
	rememberBrowserOfferField = "rememberBrowserOffer"
)

// HandleAuthOTPGet is GET /auth/otp, which accepts level2_otp, checks that the sign-in's level 1
// proof still stands, and renders the form authflow.OTPPrompt prepared: the code form for a user
// with an authenticator, or the recovery-code form in its place when the request asks for it, and
// the enrolment form, with its QR code and secret, for a user without one, whatever the request
// asks: a user with no authenticator has no recovery codes (#257 decision 7). When the proof no
// longer stands it restarts from the password (302 to /auth/level1), and when the account is
// disabled it answers access_denied through responder (#945 decisions 1 and 2).
func HandleAuthOTPGet(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	prompt *authflow.OTPPrompt,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel2OTP)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())
		isRecoveryCodeForm := r.URL.Query().Get(recoveryCodeFormParameter) == recoveryCodeFormValue
		result, err := prompt.Run(r.Context(), newBrowserSession(w, r, ceremonyStore), settings, authContext, sessionIdentifier, isRecoveryCodeForm)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if result.ClientError != nil {
			answerClientAfterStepClear(w, r, boundary, responder,
				redirectErrorFromAuthContext(authContext, result.ClientError.Client,
					result.ClientError.Code, result.ClientError.Description),
				result.ClearErr)
			return
		}
		if result.NextStep != "" {
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
			return
		}
		if result.SaveErr != nil {
			boundary.answerStepSaveFailure(w, r, result.SaveErr)
			return
		}

		bind := level2FormBind(authContext, result.Display, result.Choices, nil)
		template := "/auth_otp.html"
		if result.Form == authflow.OTPCodeForm && isRecoveryCodeForm {
			template = "/auth_otp_recovery_code.html"
		} else if result.Form == authflow.OTPCodeForm && result.RememberBrowserOffer != nil {
			bindRememberBrowserOffer(r, bind, result.RememberBrowserOffer)
		}
		if result.Form == authflow.OTPEnrolmentForm {
			template = "/auth_otp_enrollment.html"
			bind["base64Image"] = result.QRCodeImage
			bind["secretKey"] = result.EnrolmentSecret
		}

		if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", template, bind); err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}

// AccountNotifier emails a user about a change to their account, after the response. The sign-in
// code step calls it once the step's change has committed, for the notice the step reports (#724):
// SendRecoveryCodeUsed for a recovery code that signed in, which carries the count of codes left,
// and Send for the others. The notifier decides the rest: nothing is sent with SMTP off or to an
// unverified address, and a notice that cannot be rendered or sent is an Error record that never
// fails the sign-in. *accountnotice.Notifier is the one implementation.
type AccountNotifier interface {
	Send(r *http.Request, notice accountnotice.Notice, to accountnotice.Recipient)
	SendRecoveryCodeUsed(r *http.Request, to accountnotice.Recipient, remaining int)
}

// HandleAuthOTPPost is POST /auth/otp, which accepts level2_otp. It checks first that the
// sign-in's level 1 proof still stands, before extracting either credential field or selecting
// between the code and recovery-code forms: when the proof no longer stands it restarts from the
// password (303 to /auth/level1), and when the account is disabled it answers access_denied
// through responder (#945 decisions 1 and 2). Otherwise authflow.OTPSubmission reads the submitted
// form from the body alone and answers what it did: the form again beside a refusal, which on the
// setup form says to check the device's time for a code from the next step (#142, #950), the
// lost-enrolment page, or the
// redirect to /auth/completed (or /auth/recovery-codes for an enrolment). An authenticator set up
// by the submission, the refusal that disabled the authenticator, and a recovery code that signed
// in are then told to the user through notifier, after the response (#724, #737).
//
// A body carrying the recovery-code form's field is that form's submission: the same ceremony
// boundary, state gate, proof check and otp limiter apply, and a refusal draws the recovery-code
// form again (#257 decision 7).
//
// The boundary refuses a submission naming another ceremony before the state gate and before the
// code is looked at, so an OTP form left open in another tab gets the "no longer active" page and
// spends no step of a code the current ceremony still needs (#79, #111 decision 3).
func HandleAuthOTPPost(
	boundary *CeremonyBoundary,
	responder *ClientErrorResponder,
	pageRenderer PageRenderer,
	ceremonyStore CeremonyStore,
	credentialFailures CredentialFailureRecorder,
	submission *authflow.OTPSubmission,
	notifier AccountNotifier,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		settings, authContext, ok := boundary.beginStep(w, r, ceremony.AuthStateLevel2OTP)
		if !ok {
			return
		}

		sessionIdentifier, _ := reqctx.SessionIdentifierFrom(r.Context())

		// Deferred until submission.Run confirms that the sign-in's level 1 proof stands (#945
		// decision 1). The body alone: a code in the request target reaches the browser's history,
		// the Referer and every proxy's access log (#202), and query-only or duplicate opt-in
		// parameters must never grant remembering (#1172 decisions 2 and 3).
		readSubmission := func() authflow.OTPFormSubmission {
			recoveryCode := r.PostFormValue(recoveryCodeField)
			if _, recoveryForm := r.PostForm[recoveryCodeField]; recoveryForm {
				return authflow.OTPFormSubmission{Kind: authflow.OTPFormRecoveryCode, Code: recoveryCode}
			}
			otpCode := r.PostFormValue("otp")
			rememberValue := r.PostFormValue(rememberBrowserField)
			rememberValues := append([]string(nil), r.PostForm[rememberBrowserField]...)
			offerValue := r.PostFormValue(rememberBrowserOfferField)
			offerValues := append([]string(nil), r.PostForm[rememberBrowserOfferField]...)
			return authflow.OTPFormSubmission{
				Kind:                  authflow.OTPFormCode,
				Code:                  otpCode,
				RememberBrowserValue:  rememberValue,
				RememberBrowserValues: rememberValues,
				RememberBrowserOffer:  offerValue,
				RememberBrowserOffers: offerValues,
			}
		}

		result, err := submission.Run(r.Context(),
			newCredentialCheckingBrowserSession(w, r, ceremonyStore, credentialFailures), settings, authContext,
			sessionIdentifier, readSubmission)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			// A change that committed before the error is told all the same: the refusal that
			// disabled the authenticator, whose client block then failed to load (#724 decision 7).
			sendOTPNotice(r, notifier, result)
			return
		}

		renderRefusal := func(errorCode string) {
			if result.SaveErr != nil {
				boundary.answerStepSaveFailure(w, r, result.SaveErr)
				return
			}
			renderOTPFormAgain(w, r, pageRenderer, authContext, result,
				i18n.NewLocalizedError(errorCode, nil).Localize(r.Context()))
		}
		renderRecoveryRefusal := func(errorCode string) {
			if result.SaveErr != nil {
				boundary.answerStepSaveFailure(w, r, result.SaveErr)
				return
			}
			bind := level2FormBind(authContext, result.Display, result.Choices,
				i18n.NewLocalizedError(errorCode, nil).Localize(r.Context()))
			if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_otp_recovery_code.html", bind); err != nil {
				pageRenderer.InternalServerError(w, r, err)
			}
		}

		switch result.Answer {
		case authflow.OTPRestarted:
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
		case authflow.OTPClientError:
			answerClientAfterStepClear(w, r, boundary, responder,
				redirectErrorFromAuthContext(authContext, result.ClientError.Client,
					result.ClientError.Code, result.ClientError.Description),
				result.ClearErr)
		case authflow.OTPEnrolmentLost:
			answerLostEnrolment(w, r, boundary, pageRenderer, result.SaveErr)
		case authflow.OTPCodeMissing:
			renderRefusal(i18n.ErrCodeOTPCodeRequired)
		case authflow.OTPRefused:
			renderRefusal(i18n.ErrCodeOTPIncorrectCode)
		case authflow.OTPClockAhead:
			renderRefusal(errcode.OTPClockAhead)
		case authflow.OTPRecoveryCodeMissing:
			renderRecoveryRefusal(errcode.OTPRecoveryCodeRequired)
		case authflow.OTPRecoveryCodeRefused:
			renderRecoveryRefusal(errcode.OTPIncorrectRecoveryCode)
		case authflow.OTPAccepted:
			boundary.redirectAfterSave(w, r, authContext, result.NextStep, result.SaveErr)
		}

		sendOTPNotice(r, notifier, result)
	}
}

// sendOTPNotice hands the submission's notices to the notifier after the response.
// The operation reports committed changes as plain values and sends nothing itself
// (#724). A submission that changed nothing, or lost its change, reports none. The recipient is the
// user's row as the committing transaction read it, which a committed change always has.
func sendOTPNotice(r *http.Request, notifier AccountNotifier, result authflow.OTPSubmissionResult) {
	if result.NoticeTo == nil {
		return
	}
	switch result.Notice {
	case authflow.OTPNoticeAuthenticatorSetUp:
		to := accountnotice.To(result.NoticeTo)
		notifier.Send(r, accountnotice.OTPEnabled, to)
		if result.RecoveryCodesCreated {
			notifier.Send(r, accountnotice.RecoveryCodesCreated, to)
		}
	case authflow.OTPNoticeAuthenticatorLockedOut:
		notifier.Send(r, accountnotice.OTPLockout, accountnotice.To(result.NoticeTo))
	case authflow.OTPNoticeRecoveryCodeUsed:
		notifier.SendRecoveryCodeUsed(r, accountnotice.To(result.NoticeTo), result.NoticeRecoveryCodesLeft)
	}
}

// level2FormBind is the data every level-2 form renders with. The form names its ceremony, so the boundary
// reads the submission as that ceremony's, and refuses it once the browser no longer holds it (#79,
// #246).
func level2FormBind(authContext *ceremony.AuthContext, displayInfo *authflow.ClientDisplayInfo,
	choices []signinmethods.Level2Selection, message interface{}) map[string]interface{} {

	bind := map[string]interface{}{
		"error":                   message,
		"ceremonyId":              authContext.Request().CeremonyID,
		"layoutShowClientSection": displayInfo.ShowSection,
		"layoutClientName":        displayInfo.ClientName,
		"layoutHasClientLogo":     displayInfo.HasLogo,
		"layoutClientLogoUrl":     displayInfo.LogoURL,
		"layoutClientDescription": displayInfo.Description,
		"layoutClientWebsiteUrl":  displayInfo.WebsiteURL,
	}
	if len(choices) > 0 {
		bind["choices"] = choices
	}
	return bind
}

// bindRememberBrowserOffer attaches the active offer ID and localized counted checkbox label to
// an eligible enrolled code-form bind map (#1172 decisions 2 and 3).
func bindRememberBrowserOffer(r *http.Request, bind map[string]interface{}, offer *ceremony.RememberBrowserOffer) {
	if offer == nil || offer.OfferID == "" || offer.DisplayedDays <= 0 {
		return
	}
	bind["rememberBrowserOffer"] = offer.OfferID
	bind["rememberBrowserLabel"] = i18n.TCount(r.Context(), "auth.otp.remember_browser", offer.DisplayedDays)
}

// renderOTPFormAgain renders the OTP form again beside a refusal: the enrolment form, its QR code
// drawn from the ceremony's enrolment key, when the ceremony holds one, and the code form otherwise.
// A refusal leaves the key on the ceremony as it was.
func renderOTPFormAgain(w http.ResponseWriter, r *http.Request, pageRenderer PageRenderer,
	authContext *ceremony.AuthContext, result authflow.OTPSubmissionResult, message string) {

	bind := level2FormBind(authContext, result.Display, result.Choices, message)
	template := "/auth_otp.html"
	if authContext.OTPKeyURL != "" {
		image, err := otp.RenderQRCodeImage(authContext.OTPKeyURL)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		template = "/auth_otp_enrollment.html"
		bind["base64Image"] = image
		bind["secretKey"] = result.EnrolmentSecret
	} else if result.RememberBrowserOffer != nil {
		bindRememberBrowserOffer(r, bind, result.RememberBrowserOffer)
	}

	if err := pageRenderer.RenderTemplate(w, r, "/layouts/auth_layout.html", template, bind); err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}

// answerLostEnrolment answers authflow.OTPEnrolmentLost, whose ceremony the operation has cleared
// (#471 decision 2). A clear that found the ceremony no longer held is answerCeremonyReplaced's: the
// browser has moved on from this sign-in for another reason than the authenticator change (#579).
// Otherwise
// the page says the account's two-factor settings changed, at 409, since the request conflicted with
// the account's current state (RFC 9110 section 15.5.10), in the visitor's language. Not the
// enrolment form again, whose QR code is for an authenticator that was never stored, and not the "no
// longer active" page, which says a later sign-in or sign-out ended this one. A clear that failed
// otherwise does not change the page: a replay of the context left behind meets the same refusal or
// a state gate.
func answerLostEnrolment(w http.ResponseWriter, r *http.Request, boundary *CeremonyBoundary,
	pageRenderer PageRenderer, clearErr error) {

	if errors.Is(clearErr, ceremony.ErrCeremonyReplaced) {
		boundary.answerCeremonyReplaced(w, r)
		return
	}
	if clearErr != nil {
		slog.ErrorContext(r.Context(), "unable to clear the auth context while ending a lost enrolment, rendering the page anyway",
			"error", clearErr)
	}

	bind := map[string]interface{}{
		"title":       i18n.T(r.Context(), "auth_error.otp_changed.title"),
		"error":       i18n.T(r.Context(), "auth_error.otp_changed.message"),
		"_httpStatus": http.StatusConflict,
	}
	if err := pageRenderer.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/auth_error.html", bind); err != nil {
		pageRenderer.InternalServerError(w, r, err)
	}
}
