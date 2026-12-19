package ceremony

import (
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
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
	AuthStateLevel1Choice            AuthState = "level1_choice"
	AuthStateLevel1Password          AuthState = "level1_password"
	AuthStateLevel1Completed         AuthState = "level1_password_completed"
	AuthStateLevel1ExistingSession   AuthState = "level1_existing_session"
	AuthStateLevel2OTP               AuthState = "level2_otp"
	AuthStateLevel2RecoveryCode      AuthState = "level2_recovery_code"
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
	// by RecordLevel1Verified where level 1 is performed, and read by authflow.Completion to
	// decide whether a ceremony with no valid session may create one (#129 decision 15).
	//
	// AuthenticatedAt cannot answer that question, which is why this field exists: the OTP
	// handler sets it too, so a ceremony that stepped up to level 2 by reusing a session
	// and never performed level 1 satisfies it on OTP alone. Absent from an older cookie it
	// unmarshals as false, which is the safe direction.
	Level1AuthCompleted bool `json:"Level1AuthCompleted"`
	// AuthStateGeneration is the user's authentication generation as it stood when this
	// ceremony authenticated. Captured from the user at level 1 verification, or
	// inherited from the reused session on the SSO path, and NEVER read from the current
	// user mid-ceremony: doing that would launder a ceremony that began before a
	// credential change into the generation that change established (#106 decision 11).
	AuthStateGeneration int64 `json:"AuthStateGeneration"`
	// Level2Generation is the user's level-2 configuration generation (otp_config_generation) as
	// this ceremony observed it when it answered the level 2 question, and it is what
	// /auth/completed promotes onto the session this ceremony binds to. Captured at level 1
	// verification and again on every arm of /auth/level2, and overwritten with the value the
	// increment returned when the ceremony itself enrolls a level-2 credential (#242, #1109
	// decision 6).
	//
	// **Living on the auth context is what makes an abandoned ceremony free.** The value
	// dies with the context, so a visitor who closes the browser at the level-2 prompt has
	// discharged nothing and is asked again; the boolean this replaced was cleared by the
	// handler that decided to ask, so abandoning spent the re-prompt.
	//
	// Captured, never read live at /auth/completed: a level-2 credential change landing after
	// /auth/level2 must not be discharged by a ceremony that never saw it, which is #106
	// decision 11's rule applied to the same shape of counter.
	//
	// A pointer, so a context written by an older binary unmarshals as nil, which reads as
	// "this ceremony observed nothing, promote nothing" and leaves the session owing its
	// re-prompt. That is the fail-closed direction, exactly as Level1AuthCompleted,
	// Request.CeremonyID and Request.DeferredErrorCode each document for their own fields.
	// The json tag keeps OtpConfigGeneration for in-flight wire compatibility.
	Level2Generation *int64 `json:"OtpConfigGeneration"`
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
	// Level1VerifiedAt is when this ceremony verified its first-level proof, written only by
	// RecordLevel1Verified. AuthenticatedAt cannot carry it: a second-level proof entered later
	// moves that to the later instant, which is the session's auth_time. /auth/completed writes it
	// as the session's password_auth_time (Level1AuthTime), the time a level-2 removal lowers
	// auth_time to, so a lowered session says when level 1 was verified (#542, #1109).
	//
	// It is also what the 30-minute cap on a fresh level-1 sign-in measures against before
	// /auth/completed records the sign-in in a user session (Level1ProofExpired, #945 decisions 5
	// and 6, #1109 decision 5). Absent from a context written by an older binary it unmarshals as
	// nil, which Level1ProofExpired treats as expired (restarting at level 1) and /auth/completed
	// refuses to bind without it rather than invent one. The json tag keeps the wire key
	// PasswordVerifiedAt for in-flight compatibility.
	Level1VerifiedAt *time.Time `json:"PasswordVerifiedAt"`
	// Level2EvidenceGeneration is the level-2 configuration generation (otp_config_generation) of
	// the credential the level-2 proof in AuthMethods came from: the session's when the ceremony
	// adopted it, or the verified/enrolled generation when the ceremony entered a fresh second
	// proof. Claimed evidence stands only while the user still holds a level-2 method at that
	// generation (signinmethods.Level2Evidence), so a credential removed and replaced mid-ceremony
	// does not let the old proof reach a session or a token (#542, #1109 decision 6).
	//
	// Absent from a context written by an older binary it unmarshals as nil, and claimed evidence
	// with no generation never stands: the ceremony starts over from level 1. The json tag keeps
	// OtpClaimGeneration for in-flight wire compatibility.
	Level2EvidenceGeneration *int64 `json:"OtpClaimGeneration"`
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
	// user answers. RecordLevel1Verified clears it to nil on every fresh level-1 proof, and
	// RecordKeepSignedInAnswer is the sole writer of a new affirmative or negative choice (#1167,
	// #1109 decision 5). Carried to /auth/completed, which records it on the user session
	// (false for nil, #1107 decision 3) and in the browser session when the ceremony verified
	// level 1 itself, on either arm, so the session's next cookie write follows it; nil leaves the
	// browser session with no answer, which under Let each user choose (ask) ends with the browser
	// (Always still persists a non-administrator's cookie; #743 decisions 2 and 5, #1167). An SSO
	// pass verifies no first-level proof and records nothing, so the session keeps the answer it holds.
	//
	// Absent from a context written by an older binary it unmarshals as nil; an in-flight ceremony
	// from an older binary that already carries true or false skips the question.
	KeepSignedIn *bool `json:"KeepSignedIn"`
	// Level1AuthStateGeneration is the user's auth_state_generation captured at level-1
	// verification, kept distinct from session adoption. Absent from an older binary it unmarshals
	// as nil, conferring no remembered-browser exception (#1172 decision 3, #1109 decision 5).
	// The json tag keeps PasswordAuthStateGeneration for wire compatibility.
	Level1AuthStateGeneration *int64 `json:"PasswordAuthStateGeneration"`
	// Level1Level2Generation is the user's level-2 configuration generation captured at level-1
	// verification, kept distinct from later level-2 selection capture and enrollment readback
	// (#1172 decision 3, #1109 decisions 5 and 6). Absent from an older binary it unmarshals as
	// nil, conferring no remembered-browser exception. The json tag keeps
	// PasswordOtpConfigGeneration for wire compatibility.
	Level1Level2Generation *int64 `json:"PasswordOtpConfigGeneration"`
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
	// FreshLevel1Method records the level-1 method identifier proved freshly during this ceremony
	// (written only by RecordLevel1Verified, cleared by Restart). Empty on SSO passes and ceremonies
	// encoded by an older binary, which fall back to checking AuthMethods when Level1AuthCompleted
	// is true (#1110 decision 1).
	FreshLevel1Method string `json:"FreshLevel1Method"`
	// FreshLevel2Method records the level-2 method identifier (primary or fallback) proved freshly
	// during this ceremony (written only by RecordLevel2Verified, cleared by Restart). Empty when
	// level 2 was adopted from an existing session rather than proved in this ceremony (#1110
	// decision 1).
	FreshLevel2Method string `json:"FreshLevel2Method"`
}

func (ac *AuthContext) SetScope(scope string) {
	ac.Scope = oidc.NormalizeScope(scope)
}

// RecordLevel1Verified records that this ceremony verified user with a first-level method at now,
// which is level 1 performed here rather than inherited from a session (#1109 decision 5).
//
//   - AuthStateGeneration is captured from the user the credential was verified against. If a
//     credential change lands while the rest of this ceremony completes, the code it eventually
//     issues carries this older value and is rejected at redemption, which is the intended
//     direction (#106 decision 11 rule 1).
//   - Level2Generation is captured too. It is the value the create arm at /auth/completed stamps
//     onto a brand new session, always present there because that arm refuses to mint a session
//     without Level1AuthCompleted. /auth/level2 overwrites it on every arm with a value read no
//     earlier, so a ceremony that answers the level 2 question promotes what that answer was given
//     against (#242 decision 3, #1109 decision 6).
//   - Level1AuthStateGeneration and Level1Level2Generation capture distinct first-proof snapshots
//     that later level-2 selection or enrollment readback cannot overwrite (#1172 decision 3).
//   - AuthenticatedAt marks that real authentication occurred, which /auth/completed reads to decide
//     whether to refresh the session's auth time.
//   - Level1AuthCompleted is written here and nowhere else, deliberately: RecordLevel2Verified sets
//     AuthenticatedAt as well, and level 2 alone must not stand in for level 1 at /auth/completed's
//     create gate (#129 decisions 6 and 15).
//   - Level1VerifiedAt is the same instant, kept where a later proof cannot move it (#542).
//   - KeepSignedIn is cleared to nil so any prior choice is discarded before the post-authentication
//     question decides whether to ask; only RecordKeepSignedInAnswer records Yes or No (#1167).
//   - Remembered-browser attempt state is reset and RememberBrowserRevision is refreshed when
//     RememberBrowserMaxDays > 0 (or cleared otherwise).
func (ac *AuthContext) RecordLevel1Verified(method string, user *record.User, now time.Time) {
	ac.UserID = user.ID
	ac.AuthStateGeneration = user.AuthStateGeneration
	level2Generation := user.Level2Generation
	ac.Level2Generation = &level2Generation
	level1AuthStateGeneration := user.AuthStateGeneration
	ac.Level1AuthStateGeneration = &level1AuthStateGeneration
	level1Level2Generation := user.Level2Generation
	ac.Level1Level2Generation = &level1Level2Generation
	ac.addAuthMethodID(method)
	ac.FreshLevel1Method = method
	ac.FreshLevel2Method = ""
	authenticatedAt := now.UTC()
	ac.AuthenticatedAt = &authenticatedAt
	level1VerifiedAt := authenticatedAt
	ac.Level1VerifiedAt = &level1VerifiedAt
	ac.Level1AuthCompleted = true
	ac.AuthState = AuthStateLevel1Completed
	ac.KeepSignedIn = nil
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserOptIn = nil
	ac.RememberBrowserSkip = nil
	ac.RememberBrowserSpent = false
	ac.RememberBrowserSkipAttempted = false
	ac.RememberBrowserBoundSkip = nil
	if ac.request.RememberBrowserMaxDays > 0 {
		ac.RememberBrowserRevision = newDistinctRevision(ac.RememberBrowserRevision)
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

// RecordLevel2Verified records that this ceremony verified a level-2 proof method at now.
// generation is the level-2 configuration generation of the credential the proof was checked
// against: the stored one's, or the one an enrollment in this ceremony established when enrolled is
// true (#1109 decision 6).
//
//   - It becomes Level2EvidenceGeneration, whatever the ceremony adopted before: the level-2
//     evidence is now this proof's, and stands while the user still holds a level-2 method at that
//     generation (#542).
//   - An enrollment also overwrites what /auth/level2 captured in Level2Generation with the value
//     the increment returned, leaving Level1Level2Generation untouched. The ceremony asked the
//     level 2 question against generation N and answered it by moving the counter to N+1, so
//     promoting N at /auth/completed would leave the session it binds owing another second-factor
//     prompt at once. The caller passes the read-back rather than N+1, so a concurrent change
//     cannot be laundered into it (#242).
//   - Level1AuthCompleted is deliberately left alone. Level 2 alone must not stand in for level 1
//     at /auth/completed's create gate (#129 decision 15).
//   - Any remembered_browser skip marker adopted from a marked session is cleared (#1172 decision 7),
//     and spent enrollment state (OTPKeyURL, RememberBrowserOffer, RememberBrowserBoundSkip) is
//     cleared (#82, #247).
func (ac *AuthContext) RecordLevel2Verified(method string, now time.Time, generation int64, enrolled bool) {
	if enrolled {
		enrolledGeneration := generation
		ac.Level2Generation = &enrolledGeneration
	}
	evidenceGeneration := generation
	ac.Level2EvidenceGeneration = &evidenceGeneration
	ac.ClearRememberedBrowserMethod()
	ac.addAuthMethodID(method)
	ac.FreshLevel2Method = method
	authenticatedAt := now.UTC()
	ac.AuthenticatedAt = &authenticatedAt
	ac.AuthState = AuthStateAuthenticationCompleted
	ac.OTPKeyURL = ""
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserBoundSkip = nil
}

// RecordOTPVerified records that this ceremony verified a TOTP authenticator code at now.
func (ac *AuthContext) RecordOTPVerified(now time.Time, generation int64, enrolled bool) {
	ac.RecordLevel2Verified(oidc.AuthMethodOTP.String(), now, generation, enrolled)
}

// RecordRecoveryCodeVerified records that this ceremony accepted a recovery code at now, in place
// of an authenticator code. A recovery code never enrolls an authenticator (#257 decision 4, #542).
func (ac *AuthContext) RecordRecoveryCodeVerified(now time.Time, generation int64) {
	ac.RecordLevel2Verified(oidc.AuthMethodRecoveryCode.String(), now, generation, false)
}

// AdoptSession records that this ceremony reuses userSession rather than authenticating: the user,
// the level and methods the session reached, the auth_time it held, its authentication generation,
// and the level-2 evidence generation from the session's level-2 generation snapshot.
// /auth/authorize's SSO path and prompt=none both reuse one this way.
//
// The generation is inherited from the SESSION, never read from the user. Neither path reaches the
// password handler, and reading the user's current generation here would launder an old session
// into a newer one (#106 decision 11(d), #1109 decision 6).
func (ac *AuthContext) AdoptSession(userSession *record.UserSession) {
	ac.UserID = userSession.UserID
	ac.ACRLevel = userSession.ACRLevel
	ac.AuthMethods = userSession.AuthMethods
	ac.AuthStateGeneration = userSession.AuthStateGeneration
	evidenceGeneration := userSession.Level2Generation
	ac.Level2EvidenceGeneration = &evidenceGeneration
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
	ac.Level2Generation = nil
	ac.OTPKeyURL = ""
	ac.Level1VerifiedAt = nil
	ac.Level2EvidenceGeneration = nil
	ac.AdoptedSessionAuthTime = nil
	ac.RecoveryCodes = nil
	ac.KeepSignedIn = nil
	ac.Level1AuthStateGeneration = nil
	ac.Level1Level2Generation = nil
	ac.RememberBrowserRevision = ""
	ac.RememberBrowserOffer = nil
	ac.RememberBrowserOptIn = nil
	ac.RememberBrowserSkip = nil
	ac.RememberBrowserSpent = false
	ac.RememberBrowserSkipAttempted = false
	ac.RememberBrowserBoundSkip = nil
	ac.FreshLevel1Method = ""
	ac.FreshLevel2Method = ""
}

// AddAuthMethod records a completed factor on AuthMethods, the space-separated list that becomes
// the amr claim, once: a method already listed is not added again. It takes an AuthMethod rather
// than a string, so every value it can store is one String() spells; an out-of-range value, whose
// String() is "", adds nothing (#436).
func (ac *AuthContext) AddAuthMethod(method oidc.AuthMethod) {
	ac.addAuthMethodID(method.String())
}

// addAuthMethodID records a completed method identifier on AuthMethods once, ignoring empty values
// or values containing whitespace.
func (ac *AuthContext) addAuthMethodID(value string) {
	if value == "" || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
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

// StripRememberedBrowserMethod returns authMethods with every occurrence of
// oidc.AMRRememberedBrowser removed while preserving the order of the remaining space-separated
// methods (#1172 decision 7, #1109).
func StripRememberedBrowserMethod(authMethods string) string {
	if authMethods == "" {
		return ""
	}
	fields := strings.Fields(authMethods)
	kept := make([]string, 0, len(fields))
	for _, method := range fields {
		if method != oidc.AMRRememberedBrowser {
			kept = append(kept, method)
		}
	}
	return strings.Join(kept, " ")
}

// ClearRememberedBrowserMethod removes every occurrence of oidc.AMRRememberedBrowser from
// AuthMethods while preserving the order of the remaining space-separated methods (#1172 decision
// 7). Called when genuine OTP or recovery proof replaces a skipped second factor, or when an
// optional level 2 ceremony skips OTP because the user no longer has an authenticator.
func (ac *AuthContext) ClearRememberedBrowserMethod() {
	ac.AuthMethods = StripRememberedBrowserMethod(ac.AuthMethods)
}

// ClaimsLevel2 reports whether AuthMethods names a registered level-2 proof method (including its
// fallbacks, such as recovery_code), verified in this ceremony or adopted from the session it
// reuses (#257 decisions 4 and 5, #1109 decision 6).
func (ac *AuthContext) ClaimsLevel2() bool {
	return ac.ClaimsLevel2WithRegistry(signinmethods.Default())
}

// ClaimsLevel2WithRegistry reports whether AuthMethods names a registered level-2 proof method
// (including its fallbacks) in registry (#1109, #1110). Nil uses signinmethods.Default().
func (ac *AuthContext) ClaimsLevel2WithRegistry(registry *signinmethods.Registry) bool {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return registry.ClaimsLevel2Method(ac.AuthMethods)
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
// marked session it projects the session's Level1AuthTime when recorded (otherwise AuthTime);
// for every other session or target it returns userSession.AuthTime.
func ProjectedAuthTime(targetACRLevel record.ACRLevel, userSession *record.UserSession) time.Time {
	if userSession == nil {
		return time.Time{}
	}
	if targetACRLevel == record.ACRLevel1 &&
		HasRememberedBrowserMethod(userSession.AuthMethods) &&
		!userSession.Level1AuthTime.IsZero() {
		return userSession.Level1AuthTime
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

// Level1ProofMaxAge is how long a fresh level-1 proof entered in a ceremony stands before the
// ceremony is recorded in a user session (#945 decision 5, #1109 decision 5). Once the proof is
// more than 30 minutes old (exactly 30 minutes still stands), the ceremony starts over at level 1,
// however often its pages were loaded.
const Level1ProofMaxAge = 30 * time.Minute

// Level1ProofExpired reports whether this ceremony's own first-level proof has passed
// Level1ProofMaxAge at now (#945 decision 5, #1109 decision 5). It applies only to a ceremony that
// performed level 1 itself (Level1AuthCompleted): a ceremony that adopted an existing session
// relies on that session's own timeouts, so this returns false for it. A fresh level-1 ceremony
// carrying no proof time (nil or zero, such as one in flight across an upgrade) fails closed and
// returns true. A proof exactly Level1ProofMaxAge old still stands; strictly older is expired.
func (ac *AuthContext) Level1ProofExpired(now time.Time) bool {
	if !ac.Level1AuthCompleted {
		return false
	}
	if ac.Level1VerifiedAt == nil || ac.Level1VerifiedAt.IsZero() {
		return true
	}
	return now.UTC().After(ac.Level1VerifiedAt.UTC().Add(Level1ProofMaxAge))
}

// HasPromptValue checks if a specific prompt value was requested.
// Request.Prompt contains normalized, space-delimited prompt values.
func (ac *AuthContext) HasPromptValue(value string) bool {
	req := ac.Request()
	return req.HasPromptValue(value)
}
