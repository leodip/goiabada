package ceremony

import (
	"slices"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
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
	AuthStateRequiresLegalAcceptance AuthState = "requires_legal_acceptance"
	AuthStateRequiresConsent         AuthState = "requires_consent"
	AuthStateReadyToIssueCode        AuthState = "ready_to_issue_code"
)

// AuthContext is a sign-in in progress, stored in the browser session as JSON by Store. Every field
// declares its key with a json tag, and the keys are the stored format: a ceremony in flight across
// a deploy is decoded under them, so a field is respelled without touching its tag, and a field
// added takes a key of its own (#482 decision 5).
type AuthContext struct {
	ClientID                      string          `json:"ClientId"`
	RedirectURI                   string          `json:"RedirectURI"`
	ResponseType                  string          `json:"ResponseType"`
	CodeChallengeMethod           string          `json:"CodeChallengeMethod"`
	CodeChallenge                 string          `json:"CodeChallenge"`
	ResponseMode                  string          `json:"ResponseMode"`
	Scope                         string          `json:"Scope"`
	ConsentedScope                string          `json:"ConsentedScope"`
	MaxAge                        string          `json:"MaxAge"`
	ACRValuesFromAuthorizeRequest string          `json:"AcrValuesFromAuthorizeRequest"`
	State                         string          `json:"State"`
	Nonce                         string          `json:"Nonce"`
	UserAgent                     string          `json:"UserAgent"`
	IPAddress                     string          `json:"IpAddress"`
	ACRLevel                      record.ACRLevel `json:"AcrLevel"`
	AuthMethods                   string          `json:"AuthMethods"`
	UserID                        int64           `json:"UserId"`
	AuthState                     AuthState       `json:"AuthState"`
	Prompt                        string          `json:"Prompt"`          // Normalized prompt values (space-delimited, deduplicated)
	AuthenticatedAt               *time.Time      `json:"AuthenticatedAt"` // auth_time of what is issued: set by /auth/completed or prompt=none; issuance refuses nil
	IDTokenHintSub                string          `json:"IdTokenHintSub"`  // sub claim from id_token_hint (empty if no hint provided)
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
	// CeremonyID and DeferredErrorCode each document for their own fields.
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
	// CeremonyID names this authorization ceremony, so a form this ceremony rendered, or a step
	// it redirected to, can say which ceremony it belongs to, and is read as that ceremony and no
	// other of the ones the browser holds.
	//
	// A browser holds several auth contexts side by side (Store, MaxHeldCeremonies), while every
	// form on screen posts to the same URL. No rule about WRITING the context can bind a page
	// that is already rendered, which is why the page has to carry the id and the POST has to
	// look it up: without that, a consent screen naming client A resolves its checkbox indices
	// against client B's scope list, and a password submitted at A's screen finishes B's
	// authorization outright (#79, the shape #112 records for emailed links). A page load is
	// bound the same way: every redirect between steps carries the id in the URL
	// (QueryParameter) and loadAuthContext reads that ceremony before anything else, so each
	// sign-in's tab moves its own sign-in, and one the browser no longer holds, finished or
	// pushed out, gets the "no longer active" page instead of acting on another (#246, #437).
	//
	// Generated only in authflow.Authorization.Run, through NewID, the sole creation site, so no other
	// path can mint one. Absent from a context written by an older binary it unmarshals as "", which
	// idMatches refuses rather than matching against an empty submission: a user mid-flow
	// across a deploy is refused once and restarts the authorization, bounded by the session
	// cookie's life. That is the fail-closed direction.
	CeremonyID string `json:"CeremonyId"`
	// UILocales carries the OIDC ui_locales hint as captured on /auth/authorize,
	// preserving the RP's stated preference across the multi-step auth flow.
	// Sanitized before storage (BCP 47 syntax filter, capped at 10 tags / 256 bytes).
	UILocales []string `json:"UILocales"`
	// DeferredErrorCode and DeferredErrorDescription park an authorization error that the
	// server refused to deliver until somebody had authenticated. RFC 9700 4.11.2 requires
	// that the user be authenticated before the server redirects them, so a validation
	// failure reaching a logged-out browser is carried across the login ceremony and
	// delivered to the client afterwards, instead of redirecting an anonymous visitor to a
	// host the client chose (#213).
	//
	// DeferredErrorCode != "" is the sentinel, and it is sound rather than merely convenient:
	// the five deferrable validations have 23 error returns between them and not one carries
	// an empty code, while the empty-code constructor oauth.NewErrorDetail("", ...) is
	// used only by ValidateClientAndRedirectURI, which answers a rendered page and never a
	// redirect. An edit that introduces an empty-coded error on a deferrable path silently
	// turns a parked error into no error at all, so it must mint a code instead.
	//
	// Absent from a context written by an older binary they unmarshal as "", which reads as
	// "no parked error" and is the safe direction, exactly as Level1AuthCompleted and
	// CeremonyID document for their own fields.
	DeferredErrorCode        string `json:"DeferredErrorCode"`
	DeferredErrorDescription string `json:"DeferredErrorDescription"`
	// TargetACRLevel is the authentication level this ceremony must reach, snapshotted at
	// /auth/authorize when the request was accepted and never recomputed afterwards.
	//
	// Without it the target is a live read of the client's default_acr_level at three later
	// handlers, so an administrator changing that row mid-ceremony retroactively redefines what
	// the ceremony was required to do. A raise landing after /auth/level1completed has already
	// decided no step-up is needed makes /auth/completed stamp acr: urn:goiabada:level2_mandatory
	// on a ceremony that only ever saw a password, and OIDC Core section 2 defines acr as the
	// class "the authentication performed satisfied", so the claim is false in the direction a
	// relying party trusts. A lowering landing before /auth/level2 takes its target outside that
	// handler's switch and answers 500 instead.
	//
	// Absent from a context written by an older binary it unmarshals as "", and an unparsable
	// value could only mean a later release dropped an ACR level. Both fall back to computing the
	// target from the client's current row, which is what every handler did before this field
	// existed and is never below what the request asked for, so a ceremony in flight across a
	// deploy finishes at that answer rather than at a 500 and the window closes as the session
	// cookies age out (#240).
	TargetACRLevel string `json:"TargetAcrLevel"`
	// RequestedScope is the scope as SetScope normalized it when /auth/authorize accepted the
	// request, and it is never narrowed. Scope is the working copy: /auth/completed and /auth/issue
	// narrow it in place to what the authenticated user holds, so after a restart it describes the
	// abandoned attempt's user rather than the request. Restart puts Scope back from this field, so
	// whoever completes the second pass is filtered against what the client asked for (#436).
	//
	// Absent from a context written by an older binary it unmarshals as "", and a restart of such a
	// context ends with an empty scope, which /auth/completed answers access_denied. There is no
	// fallback to the narrowed Scope: keeping it is the defect this field exists to remove, and the
	// window is one ceremony per browser across the deploy.
	RequestedScope string `json:"RequestedScope"`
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
	// KeepSignedIn is the answer the user gave the password page's Keep me signed in box when this
	// ceremony verified the password: true ticked, false unticked, and nil when the page showed no
	// box, under Always or Never, or when the password was proven elsewhere (registration,
	// activation). Written only by RecordPasswordVerified, and carried to /auth/completed, which
	// records it in the browser session when the ceremony entered the password, on either arm, so
	// the session's next cookie write follows it; nil leaves the session with no answer, which
	// counts as unticked (#743 decisions 2 and 5). An SSO pass verifies no password and records
	// nothing, so the session keeps the answer it holds.
	//
	// Absent from a context written by an older binary it unmarshals as nil: no answer, the
	// unticked direction.
	KeepSignedIn *bool `json:"KeepSignedIn"`
	// DPoPJkt is the authorization request's dpop_jkt: the RFC 7638 thumbprint of the DPoP key the
	// code this ceremony issues is bound to, empty for none (RFC 9449 section 10, #42 decision 14).
	// A request field, written at /auth/authorize and kept by Restart, so it reaches the code
	// whatever steps the sign-in takes. Absent from a context written by an older binary it
	// unmarshals as "", a code bound to no key, which is what that ceremony asked for.
	DPoPJkt string `json:"DPoPJkt"`
	// SafeMode is whether the authorization request asked for safe mode, goiabada_safe_mode=true
	// (#816 decision 3): every page of this sign-in is then drawn without what an administrator
	// authors freely. A request field, written at /auth/authorize and kept by Restart.
	//
	// Absent from a context written by an older binary it unmarshals as false, a sign-in drawn as
	// usual.
	SafeMode bool `json:"SafeMode"`
}

func (ac *AuthContext) SetScope(scope string) {
	ac.Scope = oidc.NormalizeScope(scope)
}

// ParkDeferredError carries an authorization error across the login ceremony instead of
// redirecting an anonymous visitor to a host the client chose, and sends the ceremony to
// requires_level_1; /auth/level1completed delivers it once level 1 credentials are verified (RFC
// 9700 4.11.2, #213).
//
// The description is conformed HERE and not only at the emitter. RFC 6749 Appendix A.8's character
// set is enforced when the redirect is written as well, and that filter is idempotent so the two
// paths stay byte-identical, but a bound applied at emission does nothing for a string already
// parked in the session: descriptions interpolate request text, so an unbounded one would be carried
// by every request of the ceremony that parked it (#213 decision 10, #266).
//
// Both fields are request fields, so this is a setter the request-field guard holds to
// authflow.Authorization.Run like a direct write (#437).
func (ac *AuthContext) ParkDeferredError(code, description string) {
	ac.DeferredErrorCode = code
	ac.DeferredErrorDescription = oauth.ConformErrorDescription(description)
	ac.AuthState = AuthStateRequiresLevel1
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
//   - KeepSignedIn is the answer keepSignedIn the password was entered with, replacing any earlier
//     one: true or false when the page asked Keep me signed in, nil when it showed no box (#743).
func (ac *AuthContext) RecordPasswordVerified(user *record.User, now time.Time, keepSignedIn *bool) {
	ac.UserID = user.ID
	ac.AuthStateGeneration = user.AuthStateGeneration
	otpConfigGeneration := user.OTPConfigGeneration
	ac.OTPConfigGeneration = &otpConfigGeneration
	ac.AddAuthMethod(oidc.AuthMethodPassword)
	authenticatedAt := now.UTC()
	ac.AuthenticatedAt = &authenticatedAt
	passwordVerifiedAt := authenticatedAt
	ac.PasswordVerifiedAt = &passwordVerifiedAt
	ac.Level1AuthCompleted = true
	ac.AuthState = AuthStateLevel1PasswordCompleted
	ac.KeepSignedIn = keepSignedIn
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

// recordSecondFactor is what both second factors record: the claim's generation, the method, the
// instant, the completed state, and the spent enrolment key cleared.
func (ac *AuthContext) recordSecondFactor(now time.Time, generation int64, method oidc.AuthMethod) {
	claimGeneration := generation
	ac.OTPClaimGeneration = &claimGeneration
	ac.AddAuthMethod(method)
	authenticatedAt := now.UTC()
	ac.AuthenticatedAt = &authenticatedAt
	ac.AuthState = AuthStateAuthenticationCompleted
	ac.OTPKeyURL = ""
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
// Which fields are request and which attempt is held by the classification test beside this file,
// which fails on a field in neither list, so a new field cannot pass the unit tier until it is
// placed in one (#436).
func (ac *AuthContext) Restart() {
	ac.AuthState = AuthStateRequiresLevel1
	ac.Scope = ac.RequestedScope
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
// MaxAge stays the raw string on the context, so the wire shape every ceremony in flight at a
// deploy carries does not change. /auth/authorize refuses a malformed value before any session
// check, so the only context carrying one is a refusal #213 parked for /auth/level1completed,
// which answers it before asking about a session. Anything else reading one is read as 0, which
// forces re-authentication: the fail-closed direction, where ignoring it would let a value nobody
// validated relax a constraint the client asked for (#243).
func (ac *AuthContext) RequestedMaxAge() *int64 {
	requestedMaxAge, err := oidc.ParseMaxAge(ac.MaxAge)
	if err != nil {
		forceReauthentication := int64(0)
		return &forceReauthentication
	}
	return requestedMaxAge
}

// SetACRLevel sets the AuthContext's ACR level, taking into account the user's
// existing session. The effective ACR is the maximum of the target and session ACR,
// ensuring we never downgrade the authentication level within a session.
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

	// Use the higher of the two ACR levels (never downgrade)
	ac.ACRLevel = record.ACRMax(targetACRLevel, userSessionACRLevel)
	return nil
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

// parseACRValuesFromAuthorizeRequest reads acr_values, which OIDC Core 1.0 section 3.1.2.1 defines
// as a space-separated string, through oauth.SplitSpaceDelimited, the one splitter for the
// space-delimited parameters, keeping each recognised level once in request order.
//
// A value that is not well formed (oauth.IsWellFormedSpaceDelimited: one space between each two
// levels, none at either end) is read as no acr_values at all, and is not refused: OIDC Core makes
// acr_values a request the server may decline to honour (sections 3.1.2.1 and 5.5.1.1), and declining
// can only leave the target at the client's default, the floor computeTargetACRLevel sets. A level
// padded with a tab or a no-break space is not recognised either, where a trim used to admit it
// (#244, #436).
func (ac *AuthContext) parseACRValuesFromAuthorizeRequest() []record.ACRLevel {
	arr := []record.ACRLevel{}
	if !oauth.IsWellFormedSpaceDelimited(ac.ACRValuesFromAuthorizeRequest) {
		return arr
	}
	for _, v := range oauth.SplitSpaceDelimited(ac.ACRValuesFromAuthorizeRequest) {
		acr, err := record.ACRLevelFromString(v)
		if err == nil && !slices.Contains(arr, acr) {
			arr = append(arr, acr)
		}
	}
	return arr
}

// SetTargetACRLevel snapshots the level this ceremony must reach. Called once, at the point the
// authorization request is accepted, because a target recomputed later is a target an
// administrator can move underneath a ceremony that is already in progress. See TargetACRLevel
// for what that costs (#240).
func (ac *AuthContext) SetTargetACRLevel(defaultACRLevelFromClient record.ACRLevel) {
	ac.TargetACRLevel = ac.computeTargetACRLevel(defaultACRLevelFromClient).String()
}

// GetTargetACRLevel returns the authentication level this ceremony must reach: the snapshot taken
// when the request was accepted, or, when there is none to read, the level computed from the
// client's current default. It stays the only way a caller obtains a target, so no handler can
// compute one another way and be missed. See TargetACRLevel for why the fallback is the safe
// direction.
func (ac *AuthContext) GetTargetACRLevel(defaultACRLevelFromClient record.ACRLevel) record.ACRLevel {
	if ac.TargetACRLevel != "" {
		acr, err := record.ACRLevelFromString(ac.TargetACRLevel)
		if err == nil {
			return acr
		}
	}
	return ac.computeTargetACRLevel(defaultACRLevelFromClient)
}

// computeTargetACRLevel raises the level the request asked for to the client's configured level
// and never lowers it, so the client's configuration is a floor.
//
// acr_values arrives on the front channel with no client authentication, so undo this and whoever
// composes the URL chooses the authentication policy: appending &acr_values=urn:goiabada:level1
// then turns off the second factor of a client configured to demand one, for anybody who can get
// the end user to follow a link. A request asking for MORE than the client's level still gets it,
// which is what makes this a floor rather than the client default always winning, and dropping
// that half would leave step-up broken while every clamp case still passed.
//
// record.ACRMax is the codebase's existing comparison, already used by SetACRLevel one layer up for
// the same never-downgrade rule against a session's ACR (#240).
func (ac *AuthContext) computeTargetACRLevel(defaultACRLevelFromClient record.ACRLevel) record.ACRLevel {
	acrValuesFromAuthorizeRequest := ac.parseACRValuesFromAuthorizeRequest()
	if len(acrValuesFromAuthorizeRequest) > 0 {
		return record.ACRMax(acrValuesFromAuthorizeRequest[0], defaultACRLevelFromClient)
	}
	return defaultACRLevelFromClient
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
// The Prompt field contains normalized, space-delimited prompt values.
func (ac *AuthContext) HasPromptValue(value string) bool {
	return slices.Contains(oauth.SplitSpaceDelimited(ac.Prompt), value)
}
