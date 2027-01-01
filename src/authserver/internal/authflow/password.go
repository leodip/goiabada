package authflow

import (
	"context"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
)

// PasswordPrompt is the client block of the password form, which GET /auth/pwd renders and POST
// /auth/pwd renders again beside a refusal, and only then: an accepted submission redirects. The
// route table builds one.
//
// No user session is read: the form prefills no address, because an ended session's address is
// what a shared machine should not show (#248, #436).
type PasswordPrompt struct {
	database ceremonyClientDisplayDatabase
	registry *signinmethods.Registry
}

// NewPasswordPrompt builds the operation over the database it reads.
func NewPasswordPrompt(database ceremonyClientDisplayDatabase) *PasswordPrompt {
	return &PasswordPrompt{
		database: database,
		registry: signinmethods.Default(),
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *PasswordPrompt) WithRegistry(registry *signinmethods.Registry) *PasswordPrompt {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	return o
}

func (o *PasswordPrompt) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// PasswordPromptResult is what PasswordPrompt.Run prepared: either Display for rendering the
// password form, or NextStep ("/auth/level1") when the active policy no longer accepts password
// at level 1 and the ceremony was restarted (#1110 decision 1).
type PasswordPromptResult struct {
	Choices  []signinmethods.Level1Selection
	Display  *ClientDisplayInfo
	NextStep string
	SaveErr  error
}

// passwordClient checks the current deployment and client before showing or accepting
// a password. allowed == false with no error means the ceremony needs a different method;
// client may be nil with allowed == true for a direct Hub internal account ceremony (#1275).
func passwordClient(ctx context.Context, registry *signinmethods.Registry, db clientReader, settings *record.Settings, ac *ceremony.AuthContext) (*record.Client, bool, error) {
	policy, err := registry.ResolveUsablePolicy(ctx, settings)
	if err != nil {
		return nil, false, err
	}
	if !registry.AcceptsAtLevelWithPolicy(policy.Usable, signinmethods.Level1, signinmethods.IDPassword) {
		return nil, false, nil
	}
	client, err := readStepClient(ctx, db, ac)
	if err != nil {
		return nil, false, err
	}
	policy = policy.ForClient(client)
	if !policy.IsUsable() {
		return nil, false, errs.WithStack(signinmethods.ErrUnusablePolicy)
	}
	if !registry.AcceptsAtLevelWithPolicy(policy.Usable, signinmethods.Level1, signinmethods.IDPassword) {
		return nil, false, nil
	}
	return client, true, nil
}

// Run resolves the active deployment policy, restarts at /auth/level1 when password is no longer
// accepted at level 1, and otherwise builds the ceremony's client display block
// (getClientDisplayInfo). An unusable policy or failed client read is returned as an error and
// writes nothing (#1110 decisions 1 and 2).
func (o *PasswordPrompt) Run(ctx context.Context, browser stepSaver, settings *record.Settings,
	authContext *ceremony.AuthContext) (PasswordPromptResult, error) {
	registry := o.registryOrDefault()
	client, allowed, err := passwordClient(ctx, registry, o.database, settings, authContext)
	if err != nil {
		return PasswordPromptResult{}, err
	}
	if !allowed {
		slog.WarnContext(ctx, "the selected level 1 sign-in method is no longer allowed, restarting level 1",
			"reason", "method_disallowed")
		authContext.Restart()
		return PasswordPromptResult{
			NextStep: "/auth/level1",
			SaveErr:  browser.SaveAuthContext(authContext),
		}, nil
	}
	display := getClientDisplayInfo(ctx, o.database, client)
	result := PasswordPromptResult{Display: display}
	if authContext.AuthState == ceremony.AuthStateLevel1Choice {
		result.Choices = registry.Level1Choices(registry.ParsePolicy(settings).Usable.ForClient(client))
	}
	return result, nil
}

// passwordSubmissionDatabase is what PasswordSubmission reads through the shared policy-aware
// sign-in account resolver. data.Database satisfies it.
type passwordSubmissionDatabase interface {
	signinmethods.AccountLookupDatabase
}

// passwordSubmissionBrowser is what PasswordSubmission does through the handler's per-request
// adapter: charge a refused guess to the rate limiter, rotate the browser session's identifier, and
// save the ceremony.
type passwordSubmissionBrowser interface {
	stepSaver
	sessionRotator
	credentialFailureRecorder
}

// PasswordSubmission is POST /auth/pwd, the password form submitted in level1_password or
// level1_choice: it checks the password and, when it is right and the account enabled, records
// level 1 as performed by this ceremony. The route table builds one.
type PasswordSubmission struct {
	database        clientReader
	accountResolver *signinmethods.AccountResolver
	auditLogger     auditLogger
	registry        *signinmethods.Registry
	// proof records an accepted password on the ceremony, as registration, activation and a
	// password reset carrying on the sign-in record theirs (#622 decision 9, #812).
	proof *PasswordProof
	// verifyPassword is the password comparison the form makes, a field so a test can see which
	// hash each refusal compared against (#681).
	verifyPassword func(hashedPassword string, password string) bool
}

// NewPasswordSubmission builds the operation over the database it reads and the audit log.
func NewPasswordSubmission(database passwordSubmissionDatabase, clients clientReader, auditLogger auditLogger) *PasswordSubmission {
	return &PasswordSubmission{
		database:        clients,
		accountResolver: signinmethods.NewAccountResolver(database),
		auditLogger:     auditLogger,
		registry:        signinmethods.Default(),
		proof:           NewPasswordProof(auditLogger),
		verifyPassword:  passwordhash.Verify,
	}
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (o *PasswordSubmission) WithRegistry(registry *signinmethods.Registry) *PasswordSubmission {
	if registry == nil {
		registry = signinmethods.Default()
	}
	o.registry = registry
	return o
}

func (o *PasswordSubmission) registryOrDefault() *signinmethods.Registry {
	if o.registry == nil {
		return signinmethods.Default()
	}
	return o.registry
}

// PasswordAnswer is how PasswordSubmission answered a submission.
type PasswordAnswer int

const (
	// PasswordRefused is an address naming no account, a password that is not the account's, or any
	// password for an account that has none yet (or does not meet account prerequisites). The form
	// is shown again with one message for all of them, in the request's locale, so neither the
	// wording nor the language says whether the account exists.
	PasswordRefused PasswordAnswer = iota + 1
	// PasswordAccountDisabled is the right password for a disabled account. The form is shown again
	// with the disabled message, in the user's page language. Nothing was written to the browser session.
	PasswordAccountDisabled
	// PasswordAccepted is the right password for an enabled account: the ceremony recorded it, the
	// browser session's identifier was rotated, and the ceremony saved in level1_password_completed.
	PasswordAccepted
	// PasswordRestarted is a submission arriving after password was removed from the active level 1
	// deployment policy: the ceremony was restarted towards /auth/level1 without verifying
	// credentials or spending rate-limit budget (#1110 decision 1).
	PasswordRestarted
)

// PasswordSubmissionResult is what PasswordSubmission.Run did.
type PasswordSubmissionResult struct {
	Answer PasswordAnswer
	// UserPageLanguage is the verified user's page language, set on PasswordAccountDisabled and
	// PasswordAccepted. From the verified password on, the handler answers in it
	// (i18n.WithPageLanguage), over the request's ui_locales and the browser; on Automatic it answers
	// in the request's language, never the user's Language and region (#631 decisions 2 and 5).
	UserPageLanguage string

	// NextStep is /auth/level1completed, set on PasswordAccepted.
	NextStep string
	// SaveErr is the rotation's failure, or the save's, on PasswordAccepted:
	// ceremony.ErrCeremonyReplaced when the browser session no longer holds the ceremony. A failed
	// rotation is never followed by the save. The handler redirects to NextStep only when it is nil.
	SaveErr error
}

// Run checks the password typed for identifier, normalizing it with
// signinmethods.NormalizeSignInIdentifier and resolving the account through the shared policy-aware
// sign-in resolver so lookup, rate-limit keys and audit digests agree (#219, #1109 decision 8). In
// order:
//
//  1. Checks the active deployment and client sign-in policy (passwordClient), restarting at
//     /auth/level1 (PasswordRestarted) if password is no longer accepted at level 1.
//  2. Resolves the account identifier names; a failed read is returned as an error, and nothing is audited.
//  3. No account: compares the password against a dummy hash, so the answer takes as long as for a
//     wrong password, charges the guess to the rate limiter, audits EventAuthFailedPwd with the
//     address's digest, and answers PasswordRefused.
//  4. A wrong password, or an account with no password yet, whose password is compared against
//     the dummy hash for the same reason and refused whatever that comparison says: charges the
//     guess, audits EventAuthFailedPwd with the digest and the account, and answers PasswordRefused.
//  5. A disabled account: audits EventUserDisabled and answers PasswordAccountDisabled. Not charged
//     to the rate limiter: the password was right, so there is no guess to bound (#219).
//  6. Accepted: records the proven password on the ceremony through PasswordProof (which calls
//     RecordLevel1Verified, clearing any prior KeepSignedIn answer), audits EventAuthSuccessPwd,
//     rotates the browser session's identifier, and only then saves the ceremony in
//     level1_password_completed.
//
// The address is audited only as its digest: the form collects whatever anyone types, and the audit
// table would otherwise keep every mistyped address and pasted password in plain text (#522
// decision 10).
func (o *PasswordSubmission) Run(ctx context.Context, browser passwordSubmissionBrowser,
	settings *record.Settings, authContext *ceremony.AuthContext, email string, password string) (PasswordSubmissionResult, error) {

	registry := o.registryOrDefault()
	_, allowed, err := passwordClient(ctx, registry, o.database, settings, authContext)
	if err != nil {
		return PasswordSubmissionResult{}, err
	}
	if !allowed {
		slog.WarnContext(ctx, "the selected level 1 sign-in method is no longer allowed, restarting level 1",
			"reason", "method_disallowed")
		authContext.Restart()
		return PasswordSubmissionResult{
			Answer:   PasswordRestarted,
			NextStep: "/auth/level1",
			SaveErr:  browser.SaveAuthContext(authContext),
		}, nil
	}

	user, err := o.accountResolver.ResolveCredential(ctx, settings.Identity(), email)
	if err != nil {
		return PasswordSubmissionResult{}, err
	}

	if user == nil {
		o.verifyPassword(passwordhash.DummyHash(), password)
		browser.RecordCredentialFailure()
		registry.LogAttempt(ctx, o.auditLogger, signinmethods.IDPassword, false, 0, email, nil)
		return PasswordSubmissionResult{Answer: PasswordRefused}, nil
	}

	// An account with no password yet (one an administrator created with the setup email keeps an
	// empty hash until its user sets one, and bcrypt refuses an empty hash without doing any work),
	// or an account that does not satisfy the method's account prerequisites (#1110 decision 3),
	// is compared against the dummy hash, so it takes as long to refuse as a wrong password and the
	// response time does not say whether its user has set a password. The comparison's result is
	// ignored: the dummy hash's plaintext signs no one in (#681).
	passwordMatches := false
	if !registry.IsHeld(signinmethods.IDPassword, user) || !registry.MethodAccountNeedsMet(signinmethods.IDPassword, user) {
		o.verifyPassword(passwordhash.DummyHash(), password)
	} else {
		passwordMatches = o.verifyPassword(user.PasswordHash, password)
	}
	if !passwordMatches {
		browser.RecordCredentialFailure()
		registry.LogAttempt(ctx, o.auditLogger, signinmethods.IDPassword, false, user.ID, email, nil)
		return PasswordSubmissionResult{Answer: PasswordRefused}, nil
	}

	if !user.Enabled {
		o.auditLogger.Log(ctx, audit.EventUserDisabled, map[string]interface{}{
			"user_id": user.ID,
		})
		return PasswordSubmissionResult{Answer: PasswordAccountDisabled, UserPageLanguage: user.PageLanguage}, nil
	}

	proven := o.proof.Record(ctx, browser, authContext, user)
	return PasswordSubmissionResult{
		Answer:           PasswordAccepted,
		UserPageLanguage: user.PageLanguage,
		NextStep:         proven.NextStep,
		SaveErr:          proven.SaveErr,
	}, nil
}

// passwordProofBrowser is what PasswordProof does through the handler's per-request adapter: rotate
// the browser session's identifier, and save the ceremony.
type passwordProofBrowser interface {
	stepSaver
	sessionRotator
}

// PasswordProof records on a sign-in that its user has just proven a password: the password page's
// accepted submission, and registration, activation and a password reset carrying on the sign-in
// that started them, where the user has just chosen it (#622 decision 9, #812). The rotation and
// the state change are
// security-critical, so they live here alone, and every page that proves a password makes them in
// the same order. Built by the route table, or by a handler over its audit log.
type PasswordProof struct {
	auditLogger auditLogger
	// now supplies the clock for recording the verified password instant; defaults to time.Now().UTC()
	// via nowUTC when nil.
	now func() time.Time
}

// NewPasswordProof builds the operation over the audit log.
func NewPasswordProof(auditLogger auditLogger) *PasswordProof {
	return &PasswordProof{auditLogger: auditLogger}
}

// PasswordProofResult is what PasswordProof.Record did.
type PasswordProofResult struct {
	// NextStep is /auth/level1completed, where the ceremony goes on once the save landed.
	NextStep string
	// SaveErr is the rotation's failure, or the save's: ceremony.ErrCeremonyReplaced when the
	// browser session no longer holds the ceremony. A failed rotation is never followed by the save.
	// The caller sends the browser to NextStep only when it is nil.
	SaveErr error
}

// Record audits EventAuthSuccessPwd, records the verified password on the ceremony
// (RecordLevel1Verified with signinmethods.IDPassword, clearing any prior KeepSignedIn answer),
// rotates the browser session's identifier, and only then saves the ceremony in
// level1_password_completed. The caller has established that user proved the password, that the
// account is enabled, and that the ceremony is at the password step (#1167, #1109 decision 5).
//
// The rotation comes the instant the password is accepted, and before the save. The steps between
// here and /auth/completed are GETs gated on the ceremony's state alone, so an attacker who planted
// the browser session's identifier and polls them could otherwise be handed the session minted for
// this user. Rotating before the save leaves a failure between the two on a fresh identifier whose
// ceremony is not yet password-completed, the harmless direction; saving first would leave the
// planted identifier naming a password-completed ceremony (#266). Both land only while the browser
// session still holds this ceremony (#579).
func (o *PasswordProof) Record(ctx context.Context, browser passwordProofBrowser, authContext *ceremony.AuthContext,
	user *record.User) PasswordProofResult {

	signinmethods.Default().LogAttempt(ctx, o.auditLogger, signinmethods.IDPassword, true, user.ID, "", nil)

	authContext.RecordLevel1Verified(signinmethods.IDPassword, user, nowUTC(o.now))

	result := PasswordProofResult{NextStep: "/auth/level1completed"}
	if result.SaveErr = browser.RegenerateSession(authContext.Request().CeremonyID, authContext.UserID); result.SaveErr != nil {
		return result
	}
	result.SaveErr = browser.SaveAuthContext(authContext)
	return result
}

func (o *PasswordSubmission) WithSubjectLimit(limit signinmethods.SubjectLimit) *PasswordSubmission {
	o.accountResolver.Limit = limit
	return o
}
