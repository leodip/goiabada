package ceremony

import (
	"slices"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

// Request holds the 26 immutable fields that describe the sign-in request accepted by
// /auth/authorize or an internal authserver account step-up ceremony (#1275):
// set once when NewAuthContext creates the sign-in and kept unchanged across restarts.
// Every field declares its stored JSON key, matching Store's flat wire format.
type Request struct {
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
	// Generated only in authflow.Authorization.Run and authflow.AccountCeremony.Start, through NewID,
	// so no other path can mint one. Absent from a context written by an older binary it unmarshals as "", which
	// idMatches refuses rather than matching against an empty submission: a user mid-flow
	// across a deploy is refused once and restarts the authorization, bounded by the session
	// cookie's life. That is the fail-closed direction.
	CeremonyID                    string `json:"CeremonyId"`
	ClientID                      string `json:"ClientId"`
	RedirectURI                   string `json:"RedirectURI"`
	ResponseType                  string `json:"ResponseType"`
	CodeChallengeMethod           string `json:"CodeChallengeMethod"`
	CodeChallenge                 string `json:"CodeChallenge"`
	ResponseMode                  string `json:"ResponseMode"`
	MaxAge                        string `json:"MaxAge"`
	ACRValuesFromAuthorizeRequest string `json:"AcrValuesFromAuthorizeRequest"`
	State                         string `json:"State"`
	Nonce                         string `json:"Nonce"`
	UserAgent                     string `json:"UserAgent"`
	IPAddress                     string `json:"IpAddress"`
	// UILocales carries the OIDC ui_locales hint as captured on /auth/authorize,
	// preserving the RP's stated preference across the multi-step auth flow.
	// Sanitized before storage (BCP 47 syntax filter, capped at 10 tags / 256 bytes).
	UILocales      []string `json:"UILocales"`
	Prompt         string   `json:"Prompt"`         // Normalized prompt values (space-delimited, deduplicated)
	IDTokenHintSub string   `json:"IdTokenHintSub"` // sub claim from id_token_hint (empty if no hint provided)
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
	// RememberBrowserMaxDays is the immutable upper bound (0 to 90 whole days) on remembered-browser
	// eligibility snapshotted once at /auth/authorize after validation succeeds, before either
	// interactive or silent handling (#1168 decision 6). Kept unchanged across storage and Restart.
	//
	// Zero, absent legacy fields, and values outside 1-90 confer no permission. A later enable or
	// lifetime increase cannot open a closed request or exceed this ceiling; a mid-ceremony
	// restriction or shortening still takes effect when the shared policy rechecks current state.
	RememberBrowserMaxDays int `json:"RememberBrowserMaxDays"`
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
	// AccountReturnPath is the validated local /account... path on authserver that an internal
	// account step-up ceremony returns to after binding its session, skipping keep-signed-in,
	// legal acceptance, consent, and /auth/issue (#1275). Empty for normal OAuth ceremonies.
	AccountReturnPath string `json:"AccountReturnPath"`
	// RequireFreshAuth marks an internal account ceremony that must verify a fresh credential in
	// this ceremony (stale auth_time, Delete Account, or no live owned session). Completion
	// restarts at level 1 rather than completing when no credential was entered (#1275).
	RequireFreshAuth bool `json:"RequireFreshAuth"`
	// AccountFlowID identifies a Delete Account flow on an internal account ceremony so Completion
	// mints a flow-scoped, single-use 5-minute confirmation proof bound to the fresh authentication
	// (#1275). Empty for all other ceremonies.
	AccountFlowID string `json:"AccountFlowId"`
}

// IsInternalAccount reports whether this request belongs to an internal authserver account
// step-up ceremony rather than an OAuth2/OIDC client authorization ceremony (#1275).
func (r *Request) IsInternalAccount() bool {
	return r.AccountReturnPath != ""
}

// NewAuthContext creates a sign-in from the authorization request /auth/authorize collected. It
// copies UILocales (keeping nil as nil and empty as empty), so a later edit to the caller's slice
// cannot change the stored request.
func NewAuthContext(request Request) *AuthContext {
	request.UILocales = slices.Clone(request.UILocales)
	return &AuthContext{request: request}
}

// Request returns a copy of the authorization request this sign-in carries. UILocales is copied
// (keeping nil as nil and empty as empty), so editing the returned value changes nothing stored.
func (ac *AuthContext) Request() Request {
	req := ac.request
	req.UILocales = slices.Clone(req.UILocales)
	return req
}

// ParkDeferredError records an authorization error to be carried across the login ceremony instead
// of redirecting an anonymous visitor to a host the client chose; the caller saves the ceremony in
// requires_level_1 and /auth/level1completed delivers the error once level 1 credentials are
// verified (RFC 9700 4.11.2, #213).
//
// The description is conformed HERE and not only at the emitter. RFC 6749 Appendix A.8's character
// set is enforced when the redirect is written as well, and that filter is idempotent so the two
// paths stay byte-identical, but a bound applied at emission does nothing for a string already
// parked in the session: descriptions interpolate request text, so an unbounded one would be carried
// by every request of the ceremony that parked it (#213 decision 10, #266).
func (r *Request) ParkDeferredError(code, description string) {
	r.DeferredErrorCode = code
	r.DeferredErrorDescription = oauth.ConformErrorDescription(description)
}

// SetTargetACRLevel snapshots the level this ceremony must reach. Called once, at the point the
// authorization request is accepted, because a target recomputed later is a target an
// administrator can move underneath a ceremony that is already in progress. See TargetACRLevel
// for what that costs (#240).
func (r *Request) SetTargetACRLevel(defaultACRLevelFromClient record.ACRLevel) {
	r.TargetACRLevel = r.computeTargetACRLevel(defaultACRLevelFromClient).String()
}

// HasPromptValue reports whether a specific prompt value was requested.
// The Prompt field contains normalized, space-delimited prompt values.
func (r *Request) HasPromptValue(value string) bool {
	return slices.Contains(oauth.SplitSpaceDelimited(r.Prompt), value)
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
func (r *Request) parseACRValuesFromAuthorizeRequest() []record.ACRLevel {
	arr := []record.ACRLevel{}
	if !oauth.IsWellFormedSpaceDelimited(r.ACRValuesFromAuthorizeRequest) {
		return arr
	}
	for _, v := range oauth.SplitSpaceDelimited(r.ACRValuesFromAuthorizeRequest) {
		acr, err := record.ACRLevelFromString(v)
		if err == nil && !slices.Contains(arr, acr) {
			arr = append(arr, acr)
		}
	}
	return arr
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
func (r *Request) computeTargetACRLevel(defaultACRLevelFromClient record.ACRLevel) record.ACRLevel {
	acrValuesFromAuthorizeRequest := r.parseACRValuesFromAuthorizeRequest()
	if len(acrValuesFromAuthorizeRequest) > 0 {
		return record.ACRMax(acrValuesFromAuthorizeRequest[0], defaultACRLevelFromClient)
	}
	return defaultACRLevelFromClient
}

// RecognizedACRValues returns the recognized Goiabada ACR levels from acr_values in request order,
// deduplicated, using the authorization request's existing ACR parser. Malformed lists and unknown
// URNs yield an empty slice (#1168 decision 7).
func (r *Request) RecognizedACRValues() []record.ACRLevel {
	return r.parseACRValuesFromAuthorizeRequest()
}

// RequestsExplicitLevel2ACR reports whether acr_values names either recognized level 2 URN
// (urn:goiabada:level2_optional or urn:goiabada:level2_mandatory) anywhere in its recognized
// preferences, even after urn:goiabada:level1 (#1168 decision 7).
func (r *Request) RequestsExplicitLevel2ACR() bool {
	for _, acr := range r.parseACRValuesFromAuthorizeRequest() {
		if TargetRequiresSecondFactor(acr) {
			return true
		}
	}
	return false
}
