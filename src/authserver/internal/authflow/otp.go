package authflow

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// otpStepDatabase is what both OTP operations read: the ceremony's proof (session when relied on,
// user, and client provenance for a disabled account), and the client block for the form.
// data.Database satisfies it.
type otpStepDatabase interface {
	ceremonyClientDisplayDatabase
	stepProofDatabase
}

// loadOTPUser reads the ceremony's user, whom either OTP form is for. A failed read, or a user not
// found, is returned as an error.
func loadOTPUser(ctx context.Context, database otpStepDatabase, authContext *ceremony.AuthContext) (*record.User, error) {
	user, err := database.GetUserByID(ctx, nil, authContext.UserID)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errs.New("user not found")
	}
	return user, nil
}

// otpKeyGenerator mints the otpauth:// URL of a new TOTP key for an enrolling account label, under
// the application name the authenticator app shows. otp.KeyGenerator satisfies it.
type otpKeyGenerator interface {
	GenerateKeyURL(accountLabel string, appName string) (string, error)
}

// OTPForm is which of the two OTP forms a step shows.
type OTPForm int

const (
	// OTPCodeForm asks a user who has an authenticator for its code (auth_otp.html).
	OTPCodeForm OTPForm = iota + 1
	// OTPEnrolmentForm shows a user with no authenticator the key to set one up with, as a QR code
	// and as its base32 secret, and asks for the first code (auth_otp_enrollment.html).
	OTPEnrolmentForm
)

// OTPPrompt is GET /auth/otp in level2_otp: it checks that the sign-in's level 1 proof still
// stands, then decides which form the user sees and prepares the ceremony for it. The route table
// builds one.
type OTPPrompt struct {
	database        otpStepDatabase
	sessions        sessionValidity
	auditLogger     auditLogger
	keyGenerator    otpKeyGenerator
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewOTPPrompt builds the operation over the database it reads, the session validity check, the
// audit log, the generator of enrolment keys, and the trusted remembered-browser sign-in policy.
func NewOTPPrompt(database otpStepDatabase, sessions sessionValidity, auditLogger auditLogger,
	keyGenerator otpKeyGenerator, rememberBrowser rememberbrowser.SignInPolicy) *OTPPrompt {

	return &OTPPrompt{
		database:        database,
		sessions:        sessions,
		auditLogger:     auditLogger,
		keyGenerator:    keyGenerator,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *OTPPrompt) WithRegistry(registry *signinmethods.Registry) *OTPPrompt {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *OTPPrompt) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// WithNow configures the clock checkStepProof reads; nil uses time.Now().UTC().
func (o *OTPPrompt) WithNow(now func() time.Time) *OTPPrompt {
	o.now = now
	return o
}

// OTPPromptResult is what OTPPrompt.Run prepared.
type OTPPromptResult struct {
	Choices []signinmethods.Level2Selection
	Form    OTPForm
	Display *ClientDisplayInfo
	// EnrolmentSecret and QRCodeImage, on OTPEnrolmentForm, are the base32 secret and the base64
	// PNG of the ceremony's enrolment key, both drawn from the one URL the ceremony holds, so the
	// image cannot disagree with the secret a code is checked against (#247).
	EnrolmentSecret string
	QRCodeImage     string
	// RememberBrowserOffer, on an eligible OTPCodeForm render (never enrolment or recovery),
	// carries the fresh random offer ID and bounded displayed days saved onto the ceremony (#1172
	// decisions 2 and 3). Nil when the render is not eligible to offer remembering.
	RememberBrowserOffer *ceremony.RememberBrowserOffer

	// NextStep is /auth/level1 when the sign-in's proof no longer stands and the ceremony was
	// restarted (#945 decision 1).
	NextStep string
	// SaveErr is the save's failure: ceremony.ErrCeremonyReplaced when the browser session no
	// longer holds the ceremony. The handler renders the form or redirects only when it is nil.
	SaveErr error

	// ClientError is access_denied when the account is disabled (#945 decision 2); the ceremony
	// was cleared.
	ClientError *ClientError
	// ClearErr is the clear's failure when ClientError is set.
	ClearErr error
}

// Run prepares the OTP form for the ceremony. In order:
//
//  1. Checks that the sign-in's level 1 proof still stands (checkStepProof): a session-backed
//     sign-in whose session is gone, foreign or expired, any sign-in whose user's generation moved
//     on, or a password-backed sign-in whose password is missing a timestamp or more than 30
//     minutes old, restarts at /auth/level1 without loading the client or minting a key; a missing
//     user is an error; a disabled account audits EventUserDisabled, clears the ceremony and
//     answers access_denied (#945 decisions 1, 2 and 5).
//  2. Loads the client block (loadClientDisplay); a failure is returned as an error.
//  3. A user with an authenticator: clears the ceremony's enrolment key and saves the ceremony, for
//     OTPCodeForm. A key generated before the user enrolled elsewhere is dead, and the POST picks
//     the form it shows again by whether one is present (#242).
//  4. A user with none: keeps the ceremony's enrolment key, so a reload shows the QR code the user
//     has already scanned (#242 part 3). A ceremony with no key, or one that does not parse, gets a
//     new one: refusing an unusable key would wedge the ceremony on a 500 every reload repeats
//     (#247). Draws the QR code and only then saves the ceremony, for OTPEnrolmentForm. A key that
//     cannot be generated, parsed or drawn is returned as an error, and nothing is saved.
func (o *OTPPrompt) Run(ctx context.Context, browser stepProofBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string, recoveryCodeForm bool) (OTPPromptResult, error) {

	now := nowUTC(o.now)
	registry := o.registryOrDefault()
	proof, err := checkStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings,
		authContext, sessionIdentifier, now, registry)
	if err != nil {
		return OTPPromptResult{}, err
	}
	if proof.Restart {
		return OTPPromptResult{NextStep: "/auth/level1", SaveErr: proof.SaveErr}, nil
	}
	if proof.ClientError != nil {
		return OTPPromptResult{ClientError: proof.ClientError, ClearErr: proof.ClearErr}, nil
	}
	user := proof.User
	if !registry.AcceptsProofForUser(proof.Policy, signinmethods.Level2, signinmethods.IDOTP, user) {
		restarted := restartStepProof(ctx, browser, authContext, "method_disallowed")
		return OTPPromptResult{NextStep: "/auth/level1", SaveErr: restarted.SaveErr}, nil
	}

	client, err := proof.stepClient(ctx, o.database, authContext)
	if err != nil {
		return OTPPromptResult{}, err
	}
	if !proof.applyClient(registry, client, authContext) || !otpStepAllowed(registry, proof.Policy, authContext, client, user) {
		restarted := restartStepProof(ctx, browser, authContext, "method_disallowed")
		return OTPPromptResult{NextStep: "/auth/level1", SaveErr: restarted.SaveErr}, nil
	}
	choices := otherLevel2Choices(registry, proof.Policy, authContext, client, user)
	display := getClientDisplayInfo(ctx, o.database, client)
	if user.OTPEnabled {
		transition := captureRememberedBrowserTransition(authContext)
		authContext.OTPKeyURL = ""
		var offer *ceremony.RememberBrowserOffer
		if !recoveryCodeForm {
			offer = evaluateRememberBrowserOffer(o.rememberBrowser, settings, client, authContext, user, now)
		}
		authContext.RememberBrowserOffer = offer
		saveErr := saveStepTransition(browser, transition, authContext)
		if saveErr != nil {
			offer = nil
		}
		return OTPPromptResult{
			Choices: choices, Form: OTPCodeForm,
			Display:              display,
			RememberBrowserOffer: offer,
			SaveErr:              saveErr,
		}, nil
	}

	transition := captureRememberedBrowserTransition(authContext)
	authContext.RememberBrowserOffer = nil
	secret, err := otp.SecretFromKeyURL(authContext.OTPKeyURL)
	if err != nil {
		keyURL, genErr := o.keyGenerator.GenerateKeyURL(signinmethods.AccountLabel(settings, user), settings.AppName)
		if genErr != nil {
			return OTPPromptResult{}, genErr
		}
		authContext.OTPKeyURL = keyURL

		secret, err = otp.SecretFromKeyURL(keyURL)
		if err != nil {
			return OTPPromptResult{}, err
		}
	}

	image, err := otp.RenderQRCodeImage(authContext.OTPKeyURL)
	if err != nil {
		return OTPPromptResult{}, err
	}

	return OTPPromptResult{
		Choices: choices, Form: OTPEnrolmentForm,
		Display:         display,
		EnrolmentSecret: secret,
		QRCodeImage:     image,
		SaveErr:         saveStepTransition(browser, transition, authContext),
	}, nil
}

// otpSubmissionDatabase is what OTPSubmission reads and writes: the user and the client, the
// stored authenticator a code is verified against or established on (otpcredential, which owns the
// single-use step claim as well as the write, #387), and the user's recovery codes, one of which a
// recovery-code submission claims (#257). data.Database satisfies it.
type otpSubmissionDatabase interface {
	otpStepDatabase
	otpcredential.Database
	recoverycode.RecoveryCodeDatabase
}

// otpSubmissionBrowser is what OTPSubmission does through the handler's per-request adapter: charge
// a refused code to the rate limiter, end a ceremony whose enrolment was lost, and rotate the browser
// session's identifier and save the ceremony once a code is accepted.
type otpSubmissionBrowser interface {
	stepTransitionBrowser
	sessionRotator
	ceremonyClearer
	credentialFailureRecorder
}

// OTPSubmission is POST /auth/otp, the OTP form submitted in level2_otp: it checks that the
// sign-in's level 1 proof still stands, then checks the code against the user's authenticator, or
// against the ceremony's enrolment key and then stores that key as the user's authenticator, and
// records level 2 as performed by this ceremony. The route table builds one.
type OTPSubmission struct {
	clients         clientReader
	database        otpSubmissionDatabase
	sessions        sessionValidity
	auditLogger     auditLogger
	dataCipher      *encryption.DataCipher
	rememberBrowser rememberbrowser.SignInPolicy
	registry        *signinmethods.Registry
	now             func() time.Time
}

// NewOTPSubmission builds the operation over the database it reads and writes, the session validity
// check, the audit log, the cipher a stored authenticator's seed is encrypted under, and the
// trusted remembered-browser sign-in policy.
func NewOTPSubmission(database otpSubmissionDatabase, clients clientReader, sessions sessionValidity, auditLogger auditLogger,
	dataCipher *encryption.DataCipher, rememberBrowser rememberbrowser.SignInPolicy) *OTPSubmission {

	return &OTPSubmission{
		clients:         clients,
		database:        database,
		sessions:        sessions,
		auditLogger:     auditLogger,
		dataCipher:      dataCipher,
		rememberBrowser: rememberBrowser,
		registry:        signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *OTPSubmission) WithRegistry(registry *signinmethods.Registry) *OTPSubmission {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	o.rememberBrowser = o.rememberBrowser.WithRegistry(registry)
	return o
}

func (o *OTPSubmission) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// WithNow configures the clock checkStepProof and OTP verification read; nil uses time.Now().UTC().
func (o *OTPSubmission) WithNow(now func() time.Time) *OTPSubmission {
	o.now = now
	return o
}

// OTPFormKind distinguishes which form of POST /auth/otp was submitted: the authenticator code
// form (or setup form) or the recovery-code form (#257 decision 7).
type OTPFormKind int

const (
	// OTPFormCode is the authenticator code or enrolment setup form.
	OTPFormCode OTPFormKind = iota
	// OTPFormRecoveryCode is the recovery-code form.
	OTPFormRecoveryCode
)

// OTPFormSubmission is the submitted credential read from the POST /auth/otp body once the
// sign-in's level 1 proof has been confirmed to stand (#945 decision 1). RememberBrowser* fields
// carry the strict body-only opt-in values read via PostFormValue and r.PostForm (#1172 decisions
// 2 and 3).
type OTPFormSubmission struct {
	Kind                  OTPFormKind
	Code                  string
	RememberBrowserValue  string
	RememberBrowserValues []string
	RememberBrowserOffer  string
	RememberBrowserOffers []string
}

// OTPAnswer is how OTPSubmission answered a submission.
type OTPAnswer int

const (
	// OTPRestarted is a sign-in whose level 1 proof no longer stands: the ceremony was restarted
	// and saved towards /auth/level1, leaving the submitted code unused (#945 decision 1).
	OTPRestarted OTPAnswer = iota + 1
	// OTPClientError is a disabled account: EventUserDisabled was audited, the ceremony was
	// cleared, and access_denied is answered through the client-error responder (#945 decision 2).
	OTPClientError
	// OTPEnrolmentLost is an enrolment that can never be stored, because the account's authenticator
	// changed after the form was shown: the ceremony was cleared, and the sign-in ends on a page of
	// its own (#471 decision 2).
	OTPEnrolmentLost
	// OTPCodeMissing is a submission with no code. The form is shown again asking for one.
	OTPCodeMissing
	// OTPRefused is a wrong code, or a replayed one. The form is shown again with one message for
	// both: a code already spent proves nothing about who is submitting it.
	OTPRefused
	// OTPClockAhead is a code from the time step after the server's current one during enrolment
	// (the setup form), where the user holds the key. The form is shown again with a message to
	// check the device's time, and nothing was charged or counted for it (#142, #950). Against a
	// stored authenticator, a next-step code is answered OTPRefused instead.
	OTPClockAhead
	// OTPAccepted is a code or recovery code accepted, and for an enrolling user the authenticator
	// stored: the ceremony recorded it, the browser session's identifier was rotated, and the
	// ceremony saved in authentication_completed, or, for an enrolling user, in
	// level2_recovery_codes holding the account's first set of recovery codes.
	OTPAccepted
	// OTPRecoveryCodeMissing is a recovery-code submission with no code. The recovery-code form is
	// shown again asking for one.
	OTPRecoveryCodeMissing
	// OTPRecoveryCodeRefused is a recovery code that is wrong, of a replaced set, or already used.
	// The recovery-code form is shown again with one message for all three (#257 decision 6).
	OTPRecoveryCodeRefused
)

// OTPNotice is the account notice a submission's committed change calls for (#724). The operation
// names it as a plain value and sends nothing: the handler hands it to the notifier once the
// operation has returned, after the response.
type OTPNotice int

const (
	// OTPNoNotice is a submission that changed nothing worth telling the user.
	OTPNoNotice OTPNotice = iota
	// OTPNoticeAuthenticatorSetUp reports a committed authenticator enrollment.
	OTPNoticeAuthenticatorSetUp
	// OTPNoticeAuthenticatorLockedOut is the refused code whose count reached
	// record.OTPConsecutiveFailureLimit, which disabled the authenticator. Only that refusal reports
	// it, so it is told once per lockout (#724 decision 7).
	OTPNoticeAuthenticatorLockedOut
	// OTPNoticeRecoveryCodeUsed is a recovery code claimed, with NoticeRecoveryCodesLeft unused
	// codes left (#737).
	OTPNoticeRecoveryCodeUsed
)

// OTPSubmissionResult is what OTPSubmission.Run did.
type OTPSubmissionResult struct {
	Choices []signinmethods.Level2Selection
	Answer  OTPAnswer
	// Display is the client block, for the form shown again beside a refusal: set on
	// OTPCodeMissing, OTPRefused, OTPClockAhead, OTPRecoveryCodeMissing and
	// OTPRecoveryCodeRefused, and nil on the answers that show no form.
	Display *ClientDisplayInfo
	// EnrolmentSecret is the base32 secret of the ceremony's enrolment key, "" for a user with no key
	// on the ceremony. The form shown again beside a refusal is the enrolment form when it is set.
	EnrolmentSecret string
	// RememberBrowserOffer, on an eligible code-form refusal re-render, carries the fresh random
	// offer ID and bounded displayed days saved onto the ceremony after reassessing PurposeOffer
	// (#1172 decisions 2 and 3). Nil on enrolment, recovery, lockout, or any ineligible re-render.
	RememberBrowserOffer *ceremony.RememberBrowserOffer

	// NextStep is set on OTPAccepted (/auth/recovery-codes for an enrolling user, /auth/completed
	// otherwise) and on OTPRestarted (/auth/level1).
	NextStep string
	// SaveErr is the rotation's failure, or the save's, on OTPAccepted; the conditional offer or
	// invalidation save's on a code-form refusal re-render; the restart save's on OTPRestarted;
	// and the clear's on OTPEnrolmentLost: ceremony.ErrCeremonyReplaced when the browser session
	// no longer holds the ceremony or its expected remembered-browser state. A failed rotation is
	// never followed by the save.
	SaveErr error

	// ClientError is set on OTPClientError (access_denied when the account is disabled); the
	// ceremony was cleared.
	ClientError *ClientError
	// ClearErr is the clear's failure when ClientError is set.
	ClearErr error

	// Notice is the account notice the submission's committed change calls for, OTPNoNotice for
	// none. It is set whatever SaveErr holds: the change committed before the rotation and the
	// save were tried. It is also the one field set beside an error returned after the change
	// committed, the client block's read for the refusal that disabled the authenticator, so the
	// handler tells the user whatever it answers (#724 decision 7).
	Notice OTPNotice
	// NoticeTo is the user Notice is about, as the committing transaction read their row under its
	// lock, so the notice goes to the address the change committed beside, not one read before
	// (#724); nil with OTPNoNotice.
	NoticeTo *record.User
	// RecoveryCodesCreated reports whether enrollment also created a set of recovery codes.
	RecoveryCodesCreated bool
	// NoticeRecoveryCodesLeft is how many of the set's codes are unused after the one claimed, with
	// OTPNoticeRecoveryCodeUsed.
	NoticeRecoveryCodesLeft int
}

// Run checks first that the sign-in's level 1 proof still stands (checkStepProof), before calling
// readSubmission to read the submitted credential fields or select between the code form and the
// recovery-code form (#945 decision 1): a session-backed sign-in whose session is gone, foreign or
// expired, any sign-in whose user's generation moved on, or a password-backed sign-in whose
// password is missing a timestamp or more than 30 minutes old, restarts at /auth/level1
// (OTPRestarted); a missing user is an error; a disabled account audits EventUserDisabled, clears
// the ceremony and answers access_denied (OTPClientError) (#945 decisions 1, 2 and 5).
//
// Only once the proof stands does Run call readSubmission and dispatch to the recovery-code arm
// (runRecoveryCode) or the authenticator code/enrolment arm (runCode).
func (o *OTPSubmission) Run(ctx context.Context, browser otpSubmissionBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, sessionIdentifier string,
	readSubmission func() OTPFormSubmission) (OTPSubmissionResult, error) {

	now := nowUTC(o.now)
	registry := o.registryOrDefault()
	proof, err := checkStepProof(ctx, o.database, o.sessions, o.auditLogger, browser, settings,
		authContext, sessionIdentifier, now, registry)
	if err != nil {
		return OTPSubmissionResult{}, err
	}
	if proof.Restart {
		return OTPSubmissionResult{Answer: OTPRestarted, NextStep: "/auth/level1", SaveErr: proof.SaveErr}, nil
	}
	if proof.ClientError != nil {
		return OTPSubmissionResult{
			Answer:      OTPClientError,
			ClientError: proof.ClientError,
			ClearErr:    proof.ClearErr,
		}, nil
	}
	if !registry.AcceptsProofForUser(proof.Policy, signinmethods.Level2, signinmethods.IDOTP, proof.User) {
		restarted := restartStepProof(ctx, browser, authContext, "method_disallowed")
		return OTPSubmissionResult{Answer: OTPRestarted, NextStep: "/auth/level1", SaveErr: restarted.SaveErr}, nil
	}

	client, err := proof.stepClient(ctx, o.clients, authContext)
	if err != nil {
		return OTPSubmissionResult{}, err
	}
	if !proof.applyClient(registry, client, authContext) || !otpStepAllowed(registry, proof.Policy, authContext, client, proof.User) {
		restarted := restartStepProof(ctx, browser, authContext, "method_disallowed")
		return OTPSubmissionResult{Answer: OTPRestarted, NextStep: "/auth/level1", SaveErr: restarted.SaveErr}, nil
	}
	submitted := readSubmission()
	if submitted.Kind == OTPFormRecoveryCode {
		// A submission during setup with no held primary gets the same generic refusal
		// as a wrong code. The verifier checks holdings again under the user lock.
		if registry.HoldsAnyRegisteredAtLevel(signinmethods.Level2, proof.User) &&
			!registry.AcceptsProofForUser(proof.Policy, signinmethods.Level2, signinmethods.IDRecoveryCode, proof.User) {
			restarted := restartStepProof(ctx, browser, authContext, "method_disallowed")
			return OTPSubmissionResult{Answer: OTPRestarted, NextStep: "/auth/level1", SaveErr: restarted.SaveErr}, nil
		}
		return o.runRecoveryCode(ctx, browser, settings, authContext, proof.User, now, submitted.Code)
	}
	return o.runCode(ctx, browser, settings, authContext, proof.User, now, submitted)
}

// runCode checks an authenticator code against the ceremony's user once Run has confirmed that the
// sign-in's level 1 proof stands. In order:
//
//  1. Parses the ceremony's enrolment key, when it holds one; a key that does not parse is returned
//     as an error, before the code is looked at.
//  2. An enrolment key on the ceremony for a user who has an authenticator now, set up in another tab
//     or on the account page since the form was shown: ends the lost enrolment (below), before the
//     code is looked at, since the code was minted from a seed that can never be stored.
//  3. No code: OTPCodeMissing.
//  4. Verifies the code: an enrolled user's against the stored authenticator
//     (otpcredential.VerifyStored), an enrolling user's against the enrolment key
//     (otpcredential.VerifySupplied). Either claims the code's time step, so a code is accepted once
//     (#111). A failed verification is returned as an error.
//  5. A replayed code: reads the user again, since a claim on a user deleted since the proof read
//     matches no row either, and returns a user gone as proof checking does, charging and auditing
//     nothing (#796 decision 3). Not when the refusal disabled the authenticator: its count moved
//     the user's row, so the user was there for the claim. A replay by a user still there: charges
//     it to the rate limiter, audits EventOTPCodeReplayDetected and EventAuthFailedOTP, and answers
//     OTPRefused. A wrong code: charges it, audits EventAuthFailedOTP, and answers OTPRefused.
//     Every wrong code is a guess the OTP budget bounds (#219). The refusal that disabled the
//     authenticator also audits EventOTPAuthenticatorDisabled, after the others (#489), and reports
//     OTPNoticeAuthenticatorLockedOut for the handler to send (#724 decision 7). A code from the
//     next step audits EventAuthFailedOTP with the reason clock_ahead: against a stored
//     authenticator it is charged, counted (disabling at the limit as any wrong code does) and
//     answered OTPRefused (#950); on the setup form during sign-in it charges and counts nothing
//     and answers OTPClockAhead (#142).
//  6. An enrolling user: stores the key as the user's authenticator (otpcredential.Establish), which
//     lands only while the user's OTP configuration generation is still the one read with the proof.
//     A failed write is returned as an error; a write that did not land ends the lost enrolment
//     (below). Audits and reports the enrollment and any recovery codes created with it.
//  7. Accepted: audits EventAuthSuccessOTP, records the code on the ceremony (RecordOTPVerified) with
//     the generation of the authenticator it was checked against, rotates the browser session's
//     identifier, and only then saves the ceremony in authentication_completed, for /auth/completed.
//     An enrolling user's ceremony is saved instead in level2_recovery_codes, holding the set of
//     recovery codes created on first enrollment, for /auth/recovery-codes, which shows it once
//     before the sign-in goes on (#257 decision 14).
//
// An answer that shows the form again, OTPCodeMissing, OTPRefused or OTPClockAhead, loads the client
// block for it last (refuse), after everything else that answer does; a failed read, or a client not
// found, is returned as an error, with the lockout's notice still on the result when the refusal
// disabled the authenticator. An accepted code, a restart, a disabled account and a lost enrolment
// show no form.
//
// A lost enrolment (#471 decision 2, #144) logs a warn record and clears the ceremony, answering
// OTPEnrolmentLost: nothing was stored, so the ceremony has no second factor to claim. Nothing is
// audited, and the code's step stays spent, as #111 already accepts for a failed enable.
//
// The rotation comes the instant the code is accepted, before the save, for the reason
// PasswordSubmission.Run gives (#266): a ceremony that reached level 2 by reusing a session has not
// rotated at all, and its identifier names the session about to be raised.
func (o *OTPSubmission) runCode(ctx context.Context, browser otpSubmissionBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext, user *record.User, now time.Time,
	submitted OTPFormSubmission) (OTPSubmissionResult, error) {

	code := submitted.Code
	keyURL := authContext.OTPKeyURL
	var secret string
	var err error
	if keyURL != "" {
		secret, err = otp.SecretFromKeyURL(keyURL)
		if err != nil {
			return OTPSubmissionResult{}, err
		}
	}

	result := OTPSubmissionResult{EnrolmentSecret: secret}

	ceremonyID := authContext.Request().CeremonyID
	if keyURL != "" && user.OTPEnabled {
		return o.endLostEnrolment(ctx, browser, result, user.ID, ceremonyID), nil
	}

	if len(code) == 0 {
		return o.refuse(ctx, browser, settings, authContext, user, now, result, OTPCodeMissing)
	}

	var verified otpcredential.VerifyResult
	if user.OTPEnabled {
		verified, err = otpcredential.VerifyStored(ctx, o.database, o.dataCipher, user, code, now)
	} else {
		verified, err = otpcredential.VerifySupplied(ctx, o.database, user, secret, code, now)
	}
	if err != nil {
		return OTPSubmissionResult{}, err
	}

	switch verified.Outcome {
	case otpcredential.OutcomeReplayed:
		// No replay when the user is gone: the claim matched no row because there is none. A
		// refusal that disabled the authenticator counted against the user's row, so the user was
		// there for the claim, and its committed lockout is reported whatever a read now would say.
		refusalUser := user
		if !verified.Disabled {
			reloaded, loadErr := loadOTPUser(ctx, o.database, authContext)
			if loadErr != nil {
				return OTPSubmissionResult{}, loadErr
			}
			refusalUser = reloaded
		} else if verified.Current != nil {
			refusalUser = verified.Current
		}
		browser.RecordCredentialFailure()
		o.auditLogger.Log(ctx, audit.EventOTPCodeReplayDetected, map[string]interface{}{
			"user_id": user.ID,
			"step":    verified.Step,
		})
		o.registryOrDefault().LogAttempt(ctx, o.auditLogger, signinmethods.IDOTP, false, user.ID, "", nil)
		result = o.reportDisabled(ctx, verified, user, result)
		return o.refuse(ctx, browser, settings, authContext, refusalUser, now, result, OTPRefused)
	case otpcredential.OutcomeWrong:
		refusalUser := user
		if verified.Current != nil {
			refusalUser = verified.Current
		}
		browser.RecordCredentialFailure()
		o.registryOrDefault().LogAttempt(ctx, o.auditLogger, signinmethods.IDOTP, false, user.ID, "", nil)
		result = o.reportDisabled(ctx, verified, user, result)
		return o.refuse(ctx, browser, settings, authContext, refusalUser, now, result, OTPRefused)
	case otpcredential.OutcomeClockAhead:
		refusalUser := user
		if verified.Current != nil {
			refusalUser = verified.Current
		}
		if user.OTPEnabled {
			browser.RecordCredentialFailure()
		}
		o.registryOrDefault().LogAttempt(ctx, o.auditLogger, signinmethods.IDOTP, false, user.ID, "", map[string]any{"reason": audit.AuthFailedOTPClockAhead})
		if user.OTPEnabled {
			// Against a stored authenticator, a next-step code is indistinguishable from any wrong
			// code in response, charge and consecutive-failure count (#950 decision 1).
			result = o.reportDisabled(ctx, verified, user, result)
			return o.refuse(ctx, browser, settings, authContext, refusalUser, now, result, OTPRefused)
		}
		// On the setup form, where the person typing holds the key, the clock message stays and
		// nothing is charged or counted (#142).
		return o.refuse(ctx, browser, settings, authContext, refusalUser, now, result, OTPClockAhead)
	}

	verifiedGeneration := user.Level2Generation
	enrolled := false
	var recoveryCodes []string
	if !user.OTPEnabled {
		established, establishErr := otpcredential.Establish(ctx, o.database, o.dataCipher, user, secret)
		if establishErr != nil {
			return OTPSubmissionResult{}, establishErr
		}
		if !established.Established {
			return o.endLostEnrolment(ctx, browser, result, user.ID, ceremonyID), nil
		}
		verifiedGeneration = established.Generation
		enrolled = true
		recoveryCodes = established.RecoveryCodes
		// Committed: the user is told once the handler has answered, whatever the rotation and
		// the save then do (#724).
		result.Notice = OTPNoticeAuthenticatorSetUp
		result.NoticeTo = established.Current

		o.auditLogger.Log(ctx, audit.EventEnabledOTP, map[string]interface{}{
			"user_id": user.ID,
		})
		// Only the first Level 2 enrollment creates the account's recovery codes.
		result.RecoveryCodesCreated = len(established.RecoveryCodes) > 0
		if result.RecoveryCodesCreated {
			o.auditLogger.Log(ctx, audit.EventRecoveryCodesCreated, map[string]interface{}{
				"user_id": user.ID,
			})
		}
		// Beside the enable, after the commit, only when this call moved a password-grant
		// refresh token from live to revoked (#949 decision 5).
		if len(established.RevokedPasswordGrants.RevokedRefreshTokenJTIs) > 0 {
			revocation.LogRevokedPasswordGrants(ctx, o.auditLogger, user.ID,
				revocation.ReasonTwoFactorEnabled, "", established.RevokedPasswordGrants)
		}
	}

	o.registryOrDefault().LogAttempt(ctx, o.auditLogger, signinmethods.IDOTP, true, user.ID, "", nil)

	otpVerifiedAt := nowUTC(o.now)
	var pendingOptIn *ceremony.RememberBrowserOptIn
	// Evaluate PurposeCreate before RecordOTPVerified leaves level2_otp and clears
	// RememberBrowserOffer (#1172 decision 3). Only verified, already-enrolled TOTP with an exact
	// matching body choice and current saved offer can record pending opt-in work; any refusal or
	// client lookup failure leaves the genuine OTP sign-in intact (#1172 decisions 2, 3 and 5).
	if !enrolled && parseRememberBrowserOptInSubmission(authContext, submitted) {
		pendingOptIn = o.evaluateRememberBrowserOptIn(ctx, settings, authContext, user, otpVerifiedAt)
	}

	transition := captureRememberedBrowserTransition(authContext)
	authContext.RecordOTPVerified(otpVerifiedAt, verifiedGeneration, enrolled)
	if pendingOptIn != nil {
		authContext.RememberBrowserOptIn = pendingOptIn
	}

	result.Answer = OTPAccepted
	result.NextStep = "/auth/completed"
	if enrolled {
		// The new set of recovery codes waits on the ceremony for the page that shows it
		// once, the step before /auth/completed (#257 decision 14).
		holdRecoveryCodes(authContext, recoveryCodes)
		result.NextStep = recoveryCodesStep
	}
	if result.SaveErr = browser.RegenerateSession(ceremonyID, authContext.UserID); result.SaveErr != nil {
		return result, nil
	}
	result.SaveErr = saveStepTransition(browser, transition, authContext)
	return result, nil
}

// runRecoveryCode checks a recovery code in place of an authenticator code once Run has confirmed
// that the sign-in's level 1 proof stands (#257 decisions 4, 6 and 7). In order:
//
//  1. An enrolment key on the ceremony for a user who has an authenticator now: ends the lost
//     enrolment, as runCode does.
//  2. No code, once spaces and hyphens are taken out: OTPRecoveryCodeMissing.
//  3. Checks and claims the code (recoverycode.UseRecoveryCode), which leaves the authenticator and
//     its consecutive-failure count alone, so it works while the authenticator is disabled. A failed
//     read or write is returned as an error.
//  4. A used code of the current set: charges it to the rate limiter, audits
//     EventRecoveryCodeReplayDetected and EventAuthFailedRecoveryCode, and answers
//     OTPRecoveryCodeRefused. A wrong code, one of a replaced set included, and any code of a user
//     with no authenticator: charges it, audits EventAuthFailedRecoveryCode, and answers the same.
//     The recovery_code tier and the stored lockout count are independent of OTP.
//  5. Accepted: audits EventAuthSuccessRecoveryCode with the unused codes left, and reports
//     OTPNoticeRecoveryCodeUsed with that count for the handler to send (#737), whatever the rotation
//     and the save then do: the code is spent. Records recovery_code on the ceremony
//     (RecordRecoveryCodeVerified) with the locked account generation,
//     rotates the browser session's identifier, and only then saves the ceremony in
//     authentication_completed. It goes on to /auth/completed with no extra page (decision 7).
//
// An answer that shows a form again loads the client block for it last, as runCode's do. Neither
// the code nor its hash reaches an audit record or a log.
func (o *OTPSubmission) runRecoveryCode(ctx context.Context, browser otpSubmissionBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext, user *record.User, now time.Time,
	code string) (OTPSubmissionResult, error) {

	result := OTPSubmissionResult{}

	ceremonyID := authContext.Request().CeremonyID
	if authContext.OTPKeyURL != "" && user.OTPEnabled {
		return o.endLostEnrolment(ctx, browser, result, user.ID, ceremonyID), nil
	}

	if recoverycode.IsBlankRecoveryCode(code) {
		return o.refuse(ctx, browser, settings, authContext, user, now, result, OTPRecoveryCodeMissing)
	}

	used, err := recoverycode.UseRecoveryCode(ctx, o.database, user, code)
	if err != nil {
		return OTPSubmissionResult{}, err
	}

	if used.Outcome != recoverycode.RecoveryCodeAccepted {
		browser.RecordCredentialFailure()
		if used.Disabled {
			o.auditLogger.Log(ctx, audit.EventRecoveryCodesDisabled, map[string]interface{}{"user_id": user.ID})
		}
		if used.Outcome == recoverycode.RecoveryCodeReplayed {
			o.auditLogger.Log(ctx, audit.EventRecoveryCodeReplayDetected, map[string]interface{}{
				"user_id": user.ID,
			})
		}
		o.registryOrDefault().LogAttempt(ctx, o.auditLogger, signinmethods.IDRecoveryCode, false, user.ID, "", nil)
		return o.refuse(ctx, browser, settings, authContext, user, now, result, OTPRecoveryCodeRefused)
	}

	o.registryOrDefault().LogAttempt(ctx, o.auditLogger, signinmethods.IDRecoveryCode, true, user.ID, "", map[string]any{"remaining": used.Remaining})
	result.Notice = OTPNoticeRecoveryCodeUsed
	result.NoticeTo = used.Current
	result.NoticeRecoveryCodesLeft = used.Remaining

	transition := captureRememberedBrowserTransition(authContext)
	authContext.RecordRecoveryCodeVerified(nowUTC(o.now), used.Current.Level2Generation)

	result.Answer = OTPAccepted
	result.NextStep = "/auth/completed"
	if result.SaveErr = browser.RegenerateSession(ceremonyID, authContext.UserID); result.SaveErr != nil {
		return result, nil
	}
	result.SaveErr = saveStepTransition(browser, transition, authContext)
	return result, nil
}

// refuse answers a submission whose form is shown again, with the client block for it, loaded now
// (loadClientAndDisplay): a failed read, or a client not found, is returned as an error. The error
// comes with nothing of result but its notice: the refusal that disabled the authenticator
// committed before the read, and its notice is told whatever the read did (#724 decision 7).
//
// On every enrolled code-form refusal, refuse reassesses PurposeOffer, mints a fresh random offer
// ID (invalidating any earlier offer) when still eligible, or clears an obsolete offer when no
// longer eligible, saving the change through the conditional transition write (#1172 decisions 2,
// 3 and 4).
func (o *OTPSubmission) refuse(ctx context.Context, browser otpSubmissionBrowser, settings *record.Settings,
	authContext *ceremony.AuthContext, user *record.User, now time.Time, result OTPSubmissionResult,
	answer OTPAnswer) (OTPSubmissionResult, error) {

	client, display, err := loadClientAndDisplay(ctx, o.database, authContext)
	if err != nil {
		return OTPSubmissionResult{Notice: result.Notice, NoticeTo: result.NoticeTo}, err
	}

	var newOffer *ceremony.RememberBrowserOffer
	if (answer == OTPCodeMissing || answer == OTPRefused) && user != nil && user.OTPEnabled && authContext.OTPKeyURL == "" {
		newOffer = evaluateRememberBrowserOffer(o.rememberBrowser, settings, client, authContext, user, now)
	}
	if newOffer != nil || authContext.RememberBrowserOffer != nil {
		transition := captureRememberedBrowserTransition(authContext)
		authContext.RememberBrowserOffer = newOffer
		if saveErr := saveStepTransition(browser, transition, authContext); saveErr != nil {
			result.SaveErr = saveErr
			newOffer = nil
		}
	}

	result.Answer = answer
	result.Display = display
	registry := o.registryOrDefault()
	policy := registry.ParsePolicy(settings).Usable.ForClient(client)
	result.Choices = otherLevel2Choices(registry, policy, authContext, client, user)
	result.RememberBrowserOffer = newOffer
	return result, nil
}

// evaluateRememberBrowserOffer checks PurposeOffer for an enrolled code-form render and mints a
// fresh offer with a random OfferID and bounded DisplayedDays when eligible. Returns nil when
// ineligible or when the ceremony lacks revision tracking or already holds another work slot.
func evaluateRememberBrowserOffer(policy rememberbrowser.SignInPolicy, settings *record.Settings,
	client *record.Client, authContext *ceremony.AuthContext, user *record.User,
	now time.Time) *ceremony.RememberBrowserOffer {

	if authContext == nil || authContext.RememberBrowserRevision == "" ||
		authContext.RememberBrowserOptIn != nil ||
		authContext.RememberBrowserSkip != nil ||
		authContext.RememberBrowserSpent {
		return nil
	}
	decision := policy.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:          rememberbrowser.PurposeOffer,
		Now:              now,
		Settings:         settings,
		Client:           client,
		AuthContext:      authContext,
		User:             user,
		OTPSetupRequired: false,
	})
	if !decision.Allowed {
		return nil
	}
	offer, ok := ceremony.NewRememberBrowserOffer(authContext.Request().RememberBrowserMaxDays, decision.LifetimeDays)
	if !ok {
		return nil
	}
	return offer
}

// parseRememberBrowserOptInSubmission checks that POST /auth/otp carried exactly one body value
// "yes" for rememberBrowser (via both PostFormValue and r.PostForm) and exactly one body value for
// rememberBrowserOffer matching the current saved offer in constant time (#1172 decisions 2 and 3).
func parseRememberBrowserOptInSubmission(authContext *ceremony.AuthContext, sub OTPFormSubmission) bool {
	if sub.Kind != OTPFormCode || authContext == nil {
		return false
	}
	if sub.RememberBrowserValue != "yes" ||
		len(sub.RememberBrowserValues) != 1 ||
		sub.RememberBrowserValues[0] != "yes" {
		return false
	}
	if sub.RememberBrowserOffer == "" ||
		len(sub.RememberBrowserOffers) != 1 ||
		sub.RememberBrowserOffers[0] != sub.RememberBrowserOffer {
		return false
	}
	if !authContext.RememberBrowserOffer.ValidForCeiling(authContext.Request().RememberBrowserMaxDays) {
		return false
	}
	return authContext.RememberBrowserOffer.Matches(sub.RememberBrowserOffer)
}

// evaluateRememberBrowserOptIn evaluates PurposeCreate while the ceremony is still in level2_otp
// and constructs the pending RememberBrowserOptIn carrying bounded durations, trusted proof kind,
// verification instants, and original password generations (#1172 decision 3). Any client read
// failure or policy refusal returns nil so genuine OTP sign-in still finishes normally.
func (o *OTPSubmission) evaluateRememberBrowserOptIn(ctx context.Context, settings *record.Settings,
	authContext *ceremony.AuthContext, user *record.User, otpVerifiedAt time.Time) *ceremony.RememberBrowserOptIn {

	if authContext == nil || authContext.RememberBrowserRevision == "" ||
		authContext.RememberBrowserOptIn != nil ||
		authContext.RememberBrowserSkip != nil ||
		authContext.RememberBrowserSpent {
		return nil
	}
	client, err := o.database.GetClientByClientIdentifier(ctx, nil, authContext.Request().ClientID)
	if err != nil || client == nil {
		slog.WarnContext(ctx, "unable to load client while evaluating remembered-browser opt-in, finishing OTP sign-in normally",
			"user_id", authContext.UserID, "error", err)
		return nil
	}
	decision := o.rememberBrowser.Evaluate(rememberbrowser.EvaluationInput{
		Purpose:                rememberbrowser.PurposeCreate,
		Now:                    otpVerifiedAt,
		Settings:               settings,
		Client:                 client,
		AuthContext:            authContext,
		User:                   user,
		OTPSetupRequired:       false,
		OptIn:                  true,
		SecondFactorProof:      rememberbrowser.SecondFactorProofEnrolledTOTP,
		SecondFactorVerifiedAt: otpVerifiedAt,
	})
	if !decision.Allowed {
		return nil
	}
	optIn, ok := authContext.NewRememberBrowserOptIn(
		decision.LifetimeDays,
		ceremony.RememberBrowserProofKindPasswordAndExistingTOTP,
		otpVerifiedAt,
	)
	if !ok {
		return nil
	}
	return optIn
}

// reportDisabled audits EventOTPAuthenticatorDisabled, and reports OTPNoticeAuthenticatorLockedOut
// on result, when the refusal is the one that disabled the authenticator. Only the call whose count
// reached the limit reports it, so it is audited and told once; the submitter is answered as for
// any other refused code (#489, #724 decision 7).
func (o *OTPSubmission) reportDisabled(ctx context.Context, verified otpcredential.VerifyResult, user *record.User,
	result OTPSubmissionResult) OTPSubmissionResult {
	if !verified.Disabled {
		return result
	}
	o.auditLogger.Log(ctx, audit.EventOTPAuthenticatorDisabled, map[string]interface{}{
		"user_id": user.ID,
	})
	result.Notice = OTPNoticeAuthenticatorLockedOut
	result.NoticeTo = verified.Current
	return result
}

// endLostEnrolment logs the lost enrolment and clears the ceremony, answering OTPEnrolmentLost with
// the clear's failure in SaveErr.
func (o *OTPSubmission) endLostEnrolment(ctx context.Context, browser otpSubmissionBrowser,
	result OTPSubmissionResult, userID int64, ceremonyID string) OTPSubmissionResult {

	slog.WarnContext(ctx, "the account's authenticator changed during the enrolment, so nothing was stored and the sign-in ends",
		"user_id", userID)

	result.Answer = OTPEnrolmentLost
	result.SaveErr = browser.ClearAuthContext(ceremonyID)
	return result
}

// On a shared setup path, another method may have become available since
// selection. Recheck before showing an enrollment key or reading a code.
func otpStepAllowed(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, ac *ceremony.AuthContext, client *record.Client, user *record.User) bool {
	if !registry.AcceptsProofForUser(policy, signinmethods.Level2, signinmethods.IDOTP, user) {
		return false
	}
	if user.OTPEnabled || len(policy.Level2) == 1 {
		return true
	}
	choices, err := registry.Level2Choices(policy, ac.GetTargetACRLevel(client.DefaultACRLevel), user)
	return err == nil && slices.ContainsFunc(choices, func(c signinmethods.Level2Selection) bool {
		return c.Outcome == signinmethods.Level2Setup && c.Method.ID() == signinmethods.IDOTP
	})
}

// otherLevel2Choices excludes the current method and never offers setup
// alongside verification. The switch POST validates the selection afresh.
func otherLevel2Choices(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, ac *ceremony.AuthContext, client *record.Client, user *record.User) []signinmethods.Level2Selection {
	if len(policy.Level2) < 2 {
		return nil
	}
	choices, err := registry.Level2Choices(policy, ac.GetTargetACRLevel(client.DefaultACRLevel), user)
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(choices, func(c signinmethods.Level2Selection) bool {
		return c.Outcome == signinmethods.Level2Skip || c.Method.ID() == signinmethods.IDOTP
	})
}
