package ceremony

import (
	"slices"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

// Request holds the 22 fields that describe the authorization request /auth/authorize accepted:
// set once when NewAuthContext creates the sign-in and kept unchanged across restarts.
// Every field declares its stored JSON key, matching AuthContext's wire format.
type Request struct {
	CeremonyID                    string   `json:"CeremonyId"`
	ClientID                      string   `json:"ClientId"`
	RedirectURI                   string   `json:"RedirectURI"`
	ResponseType                  string   `json:"ResponseType"`
	CodeChallengeMethod           string   `json:"CodeChallengeMethod"`
	CodeChallenge                 string   `json:"CodeChallenge"`
	ResponseMode                  string   `json:"ResponseMode"`
	MaxAge                        string   `json:"MaxAge"`
	ACRValuesFromAuthorizeRequest string   `json:"AcrValuesFromAuthorizeRequest"`
	State                         string   `json:"State"`
	Nonce                         string   `json:"Nonce"`
	UserAgent                     string   `json:"UserAgent"`
	IPAddress                     string   `json:"IpAddress"`
	UILocales                     []string `json:"UILocales"`
	Prompt                        string   `json:"Prompt"`
	IDTokenHintSub                string   `json:"IdTokenHintSub"`
	TargetACRLevel                string   `json:"TargetAcrLevel"`
	DeferredErrorCode             string   `json:"DeferredErrorCode"`
	DeferredErrorDescription      string   `json:"DeferredErrorDescription"`
	RequestedScope                string   `json:"RequestedScope"`
	DPoPJkt                       string   `json:"DPoPJkt"`
	SafeMode                      bool     `json:"SafeMode"`
}

// NewAuthContext creates a sign-in from the authorization request /auth/authorize collected. It
// copies UILocales (keeping nil as nil and empty as empty), so a later edit to the caller's slice
// cannot change the stored request.
func NewAuthContext(request Request) *AuthContext {
	return &AuthContext{
		CeremonyID:                    request.CeremonyID,
		ClientID:                      request.ClientID,
		RedirectURI:                   request.RedirectURI,
		ResponseType:                  request.ResponseType,
		CodeChallengeMethod:           request.CodeChallengeMethod,
		CodeChallenge:                 request.CodeChallenge,
		ResponseMode:                  request.ResponseMode,
		MaxAge:                        request.MaxAge,
		ACRValuesFromAuthorizeRequest: request.ACRValuesFromAuthorizeRequest,
		State:                         request.State,
		Nonce:                         request.Nonce,
		UserAgent:                     request.UserAgent,
		IPAddress:                     request.IPAddress,
		UILocales:                     slices.Clone(request.UILocales),
		Prompt:                        request.Prompt,
		IDTokenHintSub:                request.IDTokenHintSub,
		TargetACRLevel:                request.TargetACRLevel,
		DeferredErrorCode:             request.DeferredErrorCode,
		DeferredErrorDescription:      request.DeferredErrorDescription,
		RequestedScope:                request.RequestedScope,
		DPoPJkt:                       request.DPoPJkt,
		SafeMode:                      request.SafeMode,
	}
}

// Request returns a copy of the authorization request this sign-in carries. UILocales is copied
// (keeping nil as nil and empty as empty), so editing the returned value changes nothing stored.
func (ac *AuthContext) Request() Request {
	return Request{
		CeremonyID:                    ac.CeremonyID,
		ClientID:                      ac.ClientID,
		RedirectURI:                   ac.RedirectURI,
		ResponseType:                  ac.ResponseType,
		CodeChallengeMethod:           ac.CodeChallengeMethod,
		CodeChallenge:                 ac.CodeChallenge,
		ResponseMode:                  ac.ResponseMode,
		MaxAge:                        ac.MaxAge,
		ACRValuesFromAuthorizeRequest: ac.ACRValuesFromAuthorizeRequest,
		State:                         ac.State,
		Nonce:                         ac.Nonce,
		UserAgent:                     ac.UserAgent,
		IPAddress:                     ac.IPAddress,
		UILocales:                     slices.Clone(ac.UILocales),
		Prompt:                        ac.Prompt,
		IDTokenHintSub:                ac.IDTokenHintSub,
		TargetACRLevel:                ac.TargetACRLevel,
		DeferredErrorCode:             ac.DeferredErrorCode,
		DeferredErrorDescription:      ac.DeferredErrorDescription,
		RequestedScope:                ac.RequestedScope,
		DPoPJkt:                       ac.DPoPJkt,
		SafeMode:                      ac.SafeMode,
	}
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
