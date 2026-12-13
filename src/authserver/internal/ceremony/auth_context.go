package ceremony

import (
	"slices"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// AuthState is one state of the authorization ceremony's machine: the value AuthContext.AuthState
// holds between hops, and what each route's gate compares against. The roster in docs/development/authentication.md's
// "Auth States (State Machine)" section is held to these constants by AssertAgentDocs in
// core/guard, which reads them from this file's const block, so each is written as a typed
// string literal rather than a conversion (#436).
type AuthState string

const (
	AuthStateRequiresLevel1          AuthState = "requires_level_1"
	AuthStateRequiresLevel2          AuthState = "requires_level_2"
	AuthStateLevel1Password          AuthState = "level1_password"
	AuthStateLevel1PasswordCompleted AuthState = "level1_password_completed"
	AuthStateLevel1ExistingSession   AuthState = "level1_existing_session"
	AuthStateLevel2OTP               AuthState = "level2_otp"
	AuthStateLevel2RecoveryCodes     AuthState = "level2_recovery_codes"
	AuthStateAuthenticationCompleted AuthState = "authentication_completed"
	AuthStateRequiresKeepSignedIn    AuthState = "requires_keep_signed_in"
	AuthStateRequiresLegalAcceptance AuthState = "requires_legal_acceptance"
	AuthStateRequiresConsent         AuthState = "requires_consent"
	AuthStateReadyToIssueCode        AuthState = "ready_to_issue_code"
)

// AuthContext is a sign-in in progress, stored in the browser session as JSON by Store. The
// authorization request /auth/authorize accepted lives in the unexported request field — set once
// by NewAuthContext and read as a copy through Request() — while the exported fields hold the
// authentication attempt. Every stored field on Request and AuthContext declares its key with a
// json tag, and Store encodes and decodes them flat through storedAuthContext, always into fresh
// sign-ins; AuthContext itself exposes no JSON methods. A ceremony in flight across a deploy is
// decoded under those tags, so a field is respelled without touching its tag, and a field added
// takes a key of its own (#482 decision 5, #1089 decisions 1 and 6).
type AuthContext struct {
	request         Request
	Scope           string          `json:"Scope"`
	ConsentedScope  string          `json:"ConsentedScope"`
	ACRLevel        record.ACRLevel `json:"AcrLevel"`
	AuthMethods     string          `json:"AuthMethods"`
	UserID          int64           `json:"UserId"`
	AuthState       AuthState       `json:"AuthState"`
	AuthenticatedAt *time.Time      `json:"AuthenticatedAt"` // auth_time of what is issued: set by /auth/completed or prompt=none; issuance refuses nil
	// Level1AuthCompleted records that level 1 authentication happened in THIS ceremony,
	// as opposed to being inherited from a session the ceremony reused. It is written only
	// where level 1 is performed, today only authflow.PasswordSubmission, and read by
	// authflow.Completion to decide whether a ceremony with no valid session may create
	// one (#129 decision 15).
	//
	// AuthenticatedAt cannot answer that question, which is why this field exists: the OTP
	// handler sets it too, so a ceremony that stepped up to level 2 by reusing a session
	// and never saw the password form satisfies it on OTP alone. Any future level 1 method
	// must set this, or a ceremony using it is sent back to /auth/level1 when its session
	// is gone. Absent from an older cookie it unmarshals as false, which is the safe
	// direction.
	Level1AuthCompleted bool `json:"Level1AuthCompleted"`
	// AuthStateGeneration is the user's authentication generation as it stood when this
	// ceremony authenticated. Captured from the user at password verification, or
	// inherited from the reused session on the SSO path, and NEVER read from the current
	// user mid-ceremony: doing that would launder a ceremony that began before a
	// credential change into the generation that change established (#106 decision 11).
	AuthStateGeneration int64 `json:"AuthStateGeneration"`
	// OTPConfigGeneration is the user's otp_config_generation as this ceremony observed it
	// when it answered the level 2 question, and it is what /auth/completed promotes onto
	// the session this ceremony binds to. Captured at password verification and again on
	// every arm of /auth/level2, and overwritten with the value the increment returned
	// when the ceremony itself enrolls an authenticator (#242).
	//
	// **Living on the auth context is what makes an abandoned ceremony free.** The value
	// dies with the context, so a visitor who closes the browser at the OTP prompt has
	// discharged nothing and is asked again; the boolean this replaced was cleared by the
	// handler that decided to ask, so abandoning spent the re-prompt.
	//
	// Captured, never read live at /auth/completed: an authenticator change landing after
	// /auth/level2 must not be discharged by a ceremony that never saw it, which is #106
	// decision 11's rule applied to the same shape of counter.
	//
	// A pointer, so a context written by an older binary unmarshals as nil, which reads as
	// "this ceremony observed nothing, promote nothing" and leaves the session owing its
	// re-prompt. That is the fail-closed direction, exactly as Level1AuthCompleted,
	// Request.CeremonyID and Request.DeferredErrorCode each document for their own fields.
	OTPConfigGeneration *int64 `json:"OtpConfigGeneration"`
	// OTPKeyURL holds the otpauth:// URL of the TOTP key this ceremony's user is enrolling:
	// written by authflow.OTPPrompt when it generates it, read by authflow.OTPSubmission to
	// verify the code the user types.
	//
	// One field rather than the seed and its rendered QR code, because the URL is the
	// library's own record of the whole key and both are derived from it, otp.SecretFromKeyURL
	// for the verifier and otp.RenderQRCodeImage for the page. Two fields could disagree; one
	// cannot. It is also what keeps an enrolment small: the URL is about 150 bytes where the
	// base64 image was roughly 2.4 KB. That used to be an entire extra cookie chunk on every
	// request; since the session became a database row it is 2.4 KB written, read and, on the
	// admin console, carried over an internal hop instead, for the duration of the enrolment
	// (#247, #266).
	//
	// It lives on the ceremony rather than in a slot on the browser session, and that is what
	// fixes the enrolment reload. The session had ONE pair of slots for the whole browser,
	// written on every GET of /auth/otp, so reloading the page replaced the seed behind a QR
	// code the user had already scanned and every code from it was then refused. Generating
	// only when this field carries no usable key makes that GET idempotent (#242 part 3).
	//
	// The binding to the ceremony is structural rather than compared, which is the second
	// half of it: each /auth/authorize mints its own auth context, carrying its own key or
	// none, so there is no shared slot for one ceremony's seed to be read out of by another
	// and no ceremony id to check it against. ClearAuthContext at /auth/issue removes it, and
	// RecordOTPVerified blanks it once the enrolment has succeeded, so a spent credential
	// neither travels through the rest of the ceremony nor sits in the session of one
	// abandoned after enrolling (#247). An enrolment abandoned before that ends with the
	// ceremony: pushed out by newer ones, removed by the rotation of another user's sign-in
	// in the same browser (Store), or gone with the browser session (#246).
	//
	// Absent from a context written by an older binary it unmarshals as "", which reads as
	// "this ceremony has generated nothing" and makes the next render generate. So does a
	// value that will not parse, for the same reason. A user mid enrolment across a deploy is
	// shown a new QR code and scans it again, which is the safe direction: no code from the
	// seed they can no longer prove they were shown is accepted.
	OTPKeyURL string `json:"OTPKeyURL"`
	// PasswordVerifiedAt is when this ceremony verified the password, written only by
	// RecordPasswordVerified. AuthenticatedAt cannot carry it: a code entered after the password
	// moves that to the code's instant, which is the session's auth_time. /auth/completed writes it
	// as the session's password_auth_time, the time a removal of the authenticator lowers auth_time
	// to, so a session left claiming amr ["pwd"] says when the password was entered (#542).
	//
	// It is also what the 30-minute cap on a password-backed sign-in measures against before
	// /auth/completed records the sign-in in a user session (PasswordProofExpired, #945 decisions 5
	// and 6). Absent from a context written by an older binary it unmarshals as nil, which
	// PasswordProofExpired treats as expired (restarting from the password) and /auth/completed
	// refuses to bind without it rather than invent one.
	PasswordVerifiedAt *time.Time `json:"PasswordVerifiedAt"`
	// OTPClaimGeneration is the otp_config_generation of the authenticator the one-time code in
	// AuthMethods came from: the session's when the ceremony adopted it, the one the code was
	// checked against or enrolled at when the ceremony entered it. A claim stands only while the
	// user still has that authenticator (otpcredential.OTPClaim), so an authenticator removed and
	// another set up mid-ceremony does not let the first one's code reach a session or a token
	// (#542).
	//
	// Absent from a context written by an older binary it unmarshals as nil, and a claim with no
	// generation never stands: the ceremony starts over from the password.
	OTPClaimGeneration *int64 `json:"OtpClaimGeneration"`
	// AdoptedSessionAuthTime is the auth_time the session held when this ceremony adopted it
	// (AdoptSession), zero for a legacy row that never carried one, and nil when the ceremony adopted
	// no session. The reuse bind compares it with the session's current auth_time under the
	// transaction's row lock: a session a newer sign-in has reached since the adoption no longer holds
	// the authentication this ceremony was built on, so the bind refuses it, exactly as it refuses a
	// bind whose own credential predates the session's authentication (#538). A legacy row adopted
	// with no auth_time compares equal only while no bind has stamped one, so the first sign-in to
	// reach it still takes it.
	//
	// Absent from a context written by an older binary it unmarshals as nil, and the comparison does
	// not run: a ceremony in flight across the deploy binds as it did before #538.
	AdoptedSessionAuthTime *time.Time `json:"AdoptedSessionAuthTime"`
	// RecoveryCodes is the set of recovery codes the authenticator this ceremony set up came with,
	// as shown, held only until the page that shows them first renders: written by
	// authflow.OTPSubmission when it stores the authenticator, and cleared by
	// authflow.RecoveryCodesPrompt through Store.TakeRecoveryCodes, the one conditional write that
	// comes before that page renders, so a reload or an overlapping load shows them no more (#257
	// decisions 1 and 14). The browser-session row the ceremony is stored in is sealed, and the
	// codes are nowhere else: the database keeps only their hashes.
	//
	// Absent from a context written by an older binary it unmarshals as nil, which reads as "the
	// codes were already shown", the page a reload draws.
	RecoveryCodes []string `json:"RecoveryCodes"`
	// KeepSignedIn is the answer the user gave the post-authentication "Stay signed in on this
	// browser?" question (/auth/keep-signed-in): true for Yes, false for No, and nil until the
	// user answers. RecordPasswordVerified sets it to nil on every fresh password proof (clearing
	// any prior answer), and RecordKeepSignedInAnswer is the sole writer of a new affirmative or
	// negative choice (#1167). Carried to /auth/completed, which records it on the user session
	// (false for nil, #1107 decision 3) and in the browser session when the ceremony entered the
	// password, on either arm, so the session's next cookie write follows it; nil leaves the
	// browser session with no answer, which under Let each user choose (ask) ends with the browser
	// (Always still persists a non-administrator's cookie; #743 decisions 2 and 5, #1167). An SSO
	// pass verifies no password and records nothing, so the session keeps the answer it holds.
	//
	// Absent from a context written by an older binary it unmarshals as nil; an in-flight ceremony
	// from an older binary that already carries true or false skips the question.
	KeepSignedIn *bool `json:"KeepSignedIn"`
	// PasswordAuthStateGeneration is the user's auth_state_generation captured at password
	// verification, kept distinct from session adoption. Absent from an older binary it unmarshals
	// as nil, conferring no remembered-browser exception (#1172 decision 3).
	PasswordAuthStateGeneration *int64 `json:"PasswordAuthStateGeneration"`
	// PasswordOTPConfigGeneration is the user's otp_config_generation captured at password
	// verification, kept distinct from later level 2 capture and promotion (#1172 decision 3).
	// Absent from an older binary it unmarshals as nil, conferring no remembered-browser exception.
	PasswordOTPConfigGeneration *int64 `json:"PasswordOtpConfigGeneration"`
	// RememberBrowserRevision is a fresh random token assigned to each participating attempt before
	// selection and advanced on every conditional remembered-browser transition (#1172 decision 4).
	RememberBrowserRevision string `json:"RememberBrowserRevision"`
	// RememberBrowserOffer is the active offer shown on an eligible OTP form (#1172 decision 3).
	RememberBrowserOffer *RememberBrowserOffer `json:"RememberBrowserOffer"`
	// RememberBrowserOptIn is the accepted, single-use pending opt-in waiting to be consumed once
	// at binding (#1172 decisions 3 and 4).
	RememberBrowserOptIn *RememberBrowserOptIn `json:"RememberBrowserOptIn"`
	// RememberBrowserSkip is the single-use provisional skip recorded at level 2 selection waiting
	// to be consumed once at binding (#1172 decisions 3 and 4).
	RememberBrowserSkip *RememberBrowserSkip `json:"RememberBrowserSkip"`
	// RememberBrowserSpent records that pending remembered-browser work in this attempt has already
	// been consumed at binding (#1172 decision 4).
	RememberBrowserSpent bool `json:"RememberBrowserSpent"`
	// RememberBrowserSkipAttempted records that a provisional remembered-browser skip in this
	// attempt was consumed and declined before binding, so ordinary factor selection (/auth/level2)
	// will not select another skip in this attempt while genuine OTP completion can still proceed
	// (#1172 decision 5). Absent from an older binary it unmarshals as false.
	RememberBrowserSkipAttempted bool `json:"RememberBrowserSkipAttempted"`
	// RememberBrowserBoundSkip is the non-secret trusted bound snapshot saved only after a
	// confirmed fresh remembered-browser skip bound successfully to a user session, kept separate
	// from spent permission to bind (#1172 decision 8). Absent from an older binary it unmarshals
	// as nil, denying PurposeIssueBoundSkip.
	RememberBrowserBoundSkip *RememberBrowserBoundSkip `json:"RememberBrowserBoundSkip"`
}

func (ac *AuthContext) SetScope(scope string) {
	ac.Scope = oidc.NormalizeScope(scope)
}

// RecordPasswordVerified records that this ceremony verified user's password at now, which is
// level 1 performed here rather than inherited from a session.
//
//   - AuthStateGeneration is captured from the user the credentials were verified against. If a
//     credential change lands while the rest of this ceremony completes, the code it eventually
//     issues carries this older value and is rejected at redemption, which is the intended
//     direction (#106 decision 11 rule 1).
//   - OTPConfigGeneration is captured too. It is the value the create arm at /auth/completed stamps
//     onto a brand new session, always present there because that arm refuses to mint a session
//     without Level1AuthCompleted. /auth/level2 overwrites it on every arm with a value read no
//     earlier, so a ceremony that answers the level 2 question promotes what that answer was given
//     against (#242 decision 3).
//   - AuthenticatedAt marks that real authentication occurred, which /auth/completed reads to decide
//     whether to refresh the session's auth time.
//   - Level1AuthCompleted is written here and nowhere else, deliberately: RecordOTPVerified sets
//     AuthenticatedAt as well, and level 2 alone must not stand in for level 1 at /auth/completed's
//     create gate (#129 decisions 6 and 15).
//   - PasswordVerifiedAt is the same instant, kept where a code entered later cannot move it (#542).
//   - KeepSignedIn is replaced with keepSignedIn: fresh password proofs always pass nil so any
//     prior answer is cleared before the post-authentication question decides whether to ask (#1167).
func (ac *AuthContext) RecordPasswordVerified(user *record.User, now time.Time, keepSignedIn *bool) {
	ac.UserID = user.ID
	ac.AuthStateGeneration = user.AuthStateGeneration
	otpConfigGeneration := user.OTPConfigGeneration
	ac.OTPConfigGeneration = &otpConfigGeneration
	passwordAuthStateGeneration := user.AuthStateGeneration
	ac.PasswordAuthStateGeneration = &passwordAuthStateGeneration
	passwordOTPConfigGeneration := user.OTPConfigGeneration
	ac.PasswordOTPConfigGeneration = &passwordOTPConfigGeneration
	ac.AddAuthMethod(oidc.AuthMethodPassword)
	authenticatedAt := now.UTC()
	ac.AuthenticatedAt = &authenticatedAt
	passwordVerifiedAt := authenticatedAt
	ac.PasswordVerifiedAt = &passwordVerifiedAt
	ac.Level1AuthCompleted = true
	ac.AuthState = AuthStateLevel1PasswordCompleted
	ac.KeepSignedIn = keepSignedIn
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserOptIn = nil
	ac.RememberBrowserSkip = nil
	ac.RememberBrowserSpent = false
	ac.RememberBrowserSkipAttempted = false
	ac.RememberBrowserBoundSkip = nil
	if ac.request.RememberBrowserMaxDays > 0 {
		ac.RememberBrowserRevision = NewRememberBrowserToken()
	} else {
		ac.RememberBrowserRevision = ""
	}
}

// RecordKeepSignedInAnswer records the user's Yes or No answer to the post-authentication
// "Stay signed in on this browser?" question and returns the ceremony to authentication_completed
// so /auth/completed binds the session under the current policy. It is the sole writer of a new
// affirmative or negative choice (#1167).
func (ac *AuthContext) RecordKeepSignedInAnswer(keepSignedIn bool) {
	answer := keepSignedIn
	ac.KeepSignedIn = &answer
	ac.AuthState = AuthStateAuthenticationCompleted
}

// RecordOTPVerified records that this ceremony verified a one-time code at now. generation is the
// otp_config_generation of the authenticator the code was checked against: the stored one's, or
// the one an enrolment in this ceremony established, when enrolled is true.
//
//   - It becomes OTPClaimGeneration, whatever the ceremony adopted before: the otp claim is now this
//     code's, and stands while the user still has the authenticator it came from (#542).
//   - An enrolment also overwrites what /auth/level2 captured with the value the increment returned.
//     The ceremony asked the level 2 question against generation N and answered it by MOVING the
//     counter to N+1, so promoting N at /auth/completed would leave the session it binds owing
//     another second-factor prompt at once. The caller passes the read-back rather than N+1, so a
//     concurrent change cannot be laundered into it (#242).
//   - Level1AuthCompleted is deliberately left alone. OTP is level 2, and a ceremony can arrive here
//     having reused a session rather than entered a password, so verifying OTP is no proof of level
//     1 and must not let a ceremony recreate a session that was ended mid-flight (#129 decision 15).
//   - OTPKeyURL is cleared: the enrolment key has done its work, and leaving it set carries a spent
//     credential through the rest of the ceremony and leaves it in the session of one abandoned
//     after enrolling (#82, #247).
func (ac *AuthContext) RecordOTPVerified(now time.Time, generation int64, enrolled bool) {
	if enrolled {
		enrolledGeneration := generation
		ac.OTPConfigGeneration = &enrolledGeneration
	}
	ac.recordSecondFactor(now, generation, oidc.AuthMethodOTP)
}

// RecordRecoveryCodeVerified records that this ceremony accepted a recovery code at now, in place
// of an authenticator code. generation is the otp_config_generation of the authenticator the user
// was read with, the one the code's set came with: the claim stands only while the user still has
// that authenticator, so removing it lowers the session and restarts a sign-in in flight exactly
// as for a code (#257 decision 4, #542). Everything else is RecordOTPVerified's for a code checked
// against a stored authenticator: a recovery code never enrols one.
func (ac *AuthContext) RecordRecoveryCodeVerified(now time.Time, generation int64) {
	ac.recordSecondFactor(now, generation, oidc.AuthMethodRecoveryCode)
}

// recordSecondFactor is what both second factors record: the claim's generation, the method (after
// removing any remembered_browser skip marker adopted from a marked session, #1172 decision 7), the
// instant, the completed state, and the spent enrolment key cleared.
func (ac *AuthContext) recordSecondFactor(now time.Time, generation int64, method oidc.AuthMethod) {
	claimGeneration := generation
	ac.OTPClaimGeneration = &claimGeneration
	ac.ClearRememberedBrowserMethod()
	ac.AddAuthMethod(method)
	authenticatedAt := now.UTC()
	ac.AuthenticatedAt = &authenticatedAt
	ac.AuthState = AuthStateAuthenticationCompleted
	ac.OTPKeyURL = ""
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserBoundSkip = nil
}

// AdoptSession records that this ceremony reuses userSession rather than authenticating: the user,
// the level and methods the session reached, the auth_time it held, its authentication generation,
// and the generation of the authenticator its methods' one-time code came from, which is the
// session's OTP config snapshot. /auth/authorize's SSO path and prompt=none both reuse one this way.
//
// The generation is inherited from the SESSION, never read from the user. Neither path reaches the
// password handler, and reading the user's current generation here would launder an old session
// into a newer one (#106 decision 11(d)).
func (ac *AuthContext) AdoptSession(userSession *record.UserSession) {
	ac.UserID = userSession.UserID
	ac.ACRLevel = userSession.ACRLevel
	ac.AuthMethods = userSession.AuthMethods
	ac.AuthStateGeneration = userSession.AuthStateGeneration
	otpClaimGeneration := userSession.OTPConfigGeneration
	ac.OTPClaimGeneration = &otpClaimGeneration
	// The authentication this ceremony was built on: the ordering rule of the reuse bind (#538)
	// compares it with the row the bind locks, so a session a newer sign-in has reached since the
	// adoption no longer accepts this ceremony's write.
	adoptedSessionAuthTime := userSession.AuthTime
	ac.AdoptedSessionAuthTime = &adoptedSessionAuthTime
}

// Restart sends the ceremony back to requires_level_1 keeping the request and discarding the
// attempt. The request is what /auth/authorize accepted and is left untouched; everything an
// authentication wrote is set to its zero value, and Scope is put back to RequestedScope. The
// caller saves the context and redirects to /auth/level1.
//
// Discarding rather than relying on each field being overwritten before its next read is what
// keeps an abandoned attempt out of the second pass. AuthMethods is the field that proved it:
// AddAuthMethod appends and nothing recomputes it, so an otp from the attempt reached the session
// the second pass created and the amr of its tokens, although OIDC Core 1.0 section 2 has amr, like
// auth_time, describe the authentication that was performed (#140). Scope and ConsentedScope carried
// the first user's narrowing and consent to whoever signed in next.
//
// The two types hold the split: request fields live on Request (inside the unexported request
// field, untouched by Restart) and attempt fields live on AuthContext.
// TestRestart_KeepsTheRequestAndDiscardsTheAttempt fills every field of both and fails if a new
// attempt field is left non-zero after Restart (#436, #1089).
func (ac *AuthContext) Restart() {
	ac.AuthState = AuthStateRequiresLevel1
	ac.Scope = ac.Request().RequestedScope
	ac.ConsentedScope = ""
	ac.UserID = 0
	ac.ACRLevel = ""
	ac.AuthMethods = ""
	ac.AuthenticatedAt = nil
	ac.Level1AuthCompleted = false
	ac.AuthStateGeneration = 0
	ac.OTPConfigGeneration = nil
	ac.OTPKeyURL = ""
	ac.PasswordVerifiedAt = nil
	ac.OTPClaimGeneration = nil
	ac.AdoptedSessionAuthTime = nil
	ac.RecoveryCodes = nil
	ac.KeepSignedIn = nil
	ac.PasswordAuthStateGeneration = nil
	ac.PasswordOTPConfigGeneration = nil
	ac.RememberBrowserRevision = ""
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserOptIn = nil
	ac.RememberBrowserSkip = nil
	ac.RememberBrowserSpent = false
	ac.RememberBrowserSkipAttempted = false
	ac.RememberBrowserBoundSkip = nil
}

// AddAuthMethod records a completed factor on AuthMethods, the space-separated list that becomes
// the amr claim, once: a method already listed is not added again. It takes an AuthMethod rather
// than a string, so every value it can store is one String() spells; an out-of-range value, whose
// String() is "", adds nothing (#436).
func (ac *AuthContext) AddAuthMethod(method oidc.AuthMethod) {
	value := method.String()
	if value == "" {
		return
	}

	if ac.AuthMethods == "" {
		ac.AuthMethods = value
		return
	}

	if slices.Contains(strings.Fields(ac.AuthMethods), value) {
		return
	}

	ac.AuthMethods = ac.AuthMethods + " " + value
}

// HasRememberedBrowserMethod reports whether authMethods, a space-separated amr list, contains the
// private remembered_browser skip marker (#1168 decision 8, #1172 decisions 6 and 8).
func HasRememberedBrowserMethod(authMethods string) bool {
	return slices.Contains(strings.Fields(authMethods), oidc.AMRRememberedBrowser)
}

// ClearRememberedBrowserMethod removes every occurrence of oidc.AMRRememberedBrowser from
// AuthMethods while preserving the order of the remaining space-separated methods (#1172 decision
// 7). Called when genuine OTP or recovery proof replaces a skipped second factor, or when an
// optional level 2 ceremony skips OTP because the user no longer has an authenticator.
func (ac *AuthContext) ClearRememberedBrowserMethod() {
	if ac.AuthMethods == "" {
		return
	}
	fields := strings.Fields(ac.AuthMethods)
	kept := make([]string, 0, len(fields))
	for _, method := range fields {
		if method != oidc.AMRRememberedBrowser {
			kept = append(kept, method)
		}
	}
	ac.AuthMethods = strings.Join(kept, " ")
}

// ClaimsOTP reports whether AuthMethods names a second factor the authenticator backs, verified in
// this ceremony or adopted from the session it reuses: a one-time code, or a recovery code, whose
// set came with the authenticator and is counted as a code is wherever the claim is checked (#257
// decisions 4 and 5).
func (ac *AuthContext) ClaimsOTP() bool {
	return namesSecondFactor(ac.AuthMethods)
}

// namesSecondFactor reports whether authMethods, a space-separated amr list, names otp or
// recovery_code: whole names, case included.
func namesSecondFactor(authMethods string) bool {
	methods := strings.Fields(authMethods)
	return slices.Contains(methods, oidc.AuthMethodOTP.String()) ||
		slices.Contains(methods, oidc.AuthMethodRecoveryCode.String())
}

// LevelClaimsUnnamedFactor reports whether acrLevel claims a second factor that authMethods, the
// space-separated amr list, does not name. It is the one statement of the rule a sign-in's level
// keeps: urn:goiabada:level2_mandatory is earned only by methods naming otp or recovery_code, and
// the two lower levels claim no second factor. #828, which makes each level's methods configurable,
// replaces this definition.
//
// A method is named when the list, split on single spaces, holds exactly that name, case included:
// the boundaries migration 000097 matches in SQL, so issuance accepts no list the migration would
// lower. A tab or other whitespace is not a separator here, unlike in ClaimsOTP, which reads every
// whitespace as one so that the authenticator checks it guards fire on any list naming a code.
// AddAuthMethod writes single spaces, so the two readings differ only on a list no release wrote.
//
// Releases before 1.7.0 stored sign-ins breaking it, through three bugs since fixed (#133, #537),
// and migration 000097 lowered every one of them to level 1. /auth/issue refuses to issue a code or
// implicit tokens for a ceremony breaking it, so a bug that writes the pair again is refused there
// rather than carried into a grant (#199).
func LevelClaimsUnnamedFactor(acrLevel record.ACRLevel, authMethods string) bool {
	if acrLevel != record.ACRLevel2Mandatory {
		return false
	}
	methods := strings.Split(authMethods, " ")
	return !slices.Contains(methods, oidc.AuthMethodOTP.String()) &&
		!slices.Contains(methods, oidc.AuthMethodRecoveryCode.String())
}

// RequestedMaxAge is the client's max_age as every hop after /auth/authorize reads it: nil when
// the request carried none, otherwise the value oidc.ParseMaxAge reads from the raw parameter.
//
// Request.MaxAge stays the raw string on Request, so the wire shape every ceremony in flight at a
// deploy carries does not change. /auth/authorize refuses a malformed value before any session
// check, so the only context carrying one is a refusal #213 parked for /auth/level1completed,
// which answers it before asking about a session. Anything else reading one is read as 0, which
// forces re-authentication: the fail-closed direction, where ignoring it would let a value nobody
// validated relax a constraint the client asked for (#243).
func (ac *AuthContext) RequestedMaxAge() *int64 {
	requestedMaxAge, err := oidc.ParseMaxAge(ac.Request().MaxAge)
	if err != nil {
		forceReauthentication := int64(0)
		return &forceReauthentication
	}
	return requestedMaxAge
}

// SetACRLevel sets the AuthContext's ACR level, taking into account the user's
// existing session. The effective ACR is the maximum of the target and session ACR,
// ensuring we never downgrade the authentication level within a session, with one
// exception (#1172 decision 6): a level 1 target reusing a remembered-browser marked
// session projects urn:goiabada:level1 onto the grant without altering the session proof
// or stripping remembered_browser from AuthMethods, so the usual maximum never lends
// optional assurance to a level 1 grant.
//
// Uses record.ACRMax() as the single source of truth for ACR comparison.
func (ac *AuthContext) SetACRLevel(targetACRLevel record.ACRLevel, userSession *record.UserSession) error {
	if userSession == nil {
		ac.ACRLevel = targetACRLevel
		return nil
	}

	userSessionACRLevel, err := record.ACRLevelFromString(userSession.ACRLevel.String())
	if err != nil {
		return err
	}

	if targetACRLevel == record.ACRLevel1 && HasRememberedBrowserMethod(userSession.AuthMethods) {
		ac.ACRLevel = record.ACRLevel1
		return nil
	}

	// Use the higher of the two ACR levels (never downgrade)
	ac.ACRLevel = record.ACRMax(targetACRLevel, userSessionACRLevel)
	return nil
}

// ProjectedAuthTime returns the authentication instant a grant reusing userSession for
// targetACRLevel carries (#1172 decision 6): for a level 1 target reusing a remembered-browser
// marked session it projects the session's PasswordAuthTime when recorded (otherwise AuthTime);
// for every other session or target it returns userSession.AuthTime.
func ProjectedAuthTime(targetACRLevel record.ACRLevel, userSession *record.UserSession) time.Time {
	if userSession == nil {
		return time.Time{}
	}
	if targetACRLevel == record.ACRLevel1 &&
		HasRememberedBrowserMethod(userSession.AuthMethods) &&
		!userSession.PasswordAuthTime.IsZero() {
		return userSession.PasswordAuthTime
	}
	return userSession.AuthTime
}

// OwnsSession reports whether the browser's ambient session belongs to the user this ceremony
// authenticated. A ceremony may read, mutate or bind to that session only when it does: the
// browser can still be carrying user A's session cookie while user B authenticates (prompt=login,
// or an id_token_hint naming someone else), and reusing A's session for B's ceremony skips B's
// second factor, mints a code stamped with A's session identifier and overwrites A's session row.
//
// Both zero cases return false, which is the safe direction: a ceremony with no session and a
// ceremony with no authenticated user each have nothing to reuse. The UserID != 0 check in
// particular stops a future auth state reaching a call site before the user is known and matching
// an unsaved session by accident, since two zeros are not a match (#133).
func (ac *AuthContext) OwnsSession(userSession *record.UserSession) bool {
	return userSession != nil && ac.UserID != 0 && userSession.UserID == ac.UserID
}

// GetTargetACRLevel returns the authentication level this ceremony must reach: the snapshot taken
// when the request was accepted, or, when there is none to read, the level computed from the
// client's current default. It stays the only way a caller obtains a target, so no handler can
// compute one another way and be missed. See Request.TargetACRLevel for why the fallback is the
// safe direction.
func (ac *AuthContext) GetTargetACRLevel(defaultACRLevelFromClient record.ACRLevel) record.ACRLevel {
	req := ac.Request()
	if req.TargetACRLevel != "" {
		acr, err := record.ACRLevelFromString(req.TargetACRLevel)
		if err == nil {
			return acr
		}
	}
	return req.computeTargetACRLevel(defaultACRLevelFromClient)
}

// InState reports whether the ceremony is on one of the accepted states, the question every gated
// route asks before it reads anything else from the context. No accepted state accepts nothing
// (#436).
func (ac *AuthContext) InState(accepted ...AuthState) bool {
	return slices.Contains(accepted, ac.AuthState)
}

// PasswordProofMaxAge is how long a password entered in a ceremony stands before the ceremony is
// recorded in a user session (#945 decision 5). Once the password is more than 30 minutes old
// (exactly 30 minutes still stands), the ceremony starts over from the password, however often its
// pages were loaded.
const PasswordProofMaxAge = 30 * time.Minute

// PasswordProofExpired reports whether this ceremony's own password proof has passed
// PasswordProofMaxAge at now (#945 decision 5). It applies only to a ceremony that entered the
// password itself (Level1AuthCompleted): a ceremony that adopted an existing session relies on
// that session's own timeouts, so this returns false for it. A password-backed ceremony carrying
// no password time (nil or zero, such as one in flight across an upgrade) fails closed and returns
// true. A password exactly PasswordProofMaxAge old still stands; strictly older is expired.
func (ac *AuthContext) PasswordProofExpired(now time.Time) bool {
	if !ac.Level1AuthCompleted {
		return false
	}
	if ac.PasswordVerifiedAt == nil || ac.PasswordVerifiedAt.IsZero() {
		return true
	}
	return now.UTC().After(ac.PasswordVerifiedAt.UTC().Add(PasswordProofMaxAge))
}

// HasPromptValue checks if a specific prompt value was requested.
// Request.Prompt contains normalized, space-delimited prompt values.
func (ac *AuthContext) HasPromptValue(value string) bool {
	req := ac.Request()
	return req.HasPromptValue(value)
}
