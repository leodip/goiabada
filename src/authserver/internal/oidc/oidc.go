// Package oidc holds the OpenID Connect vocabulary the auth server publishes: which
// scopes are OIDC's own rather than a resource permission, the grant types it knows and
// what each is allowed (grant_type.go), the amr values (auth_method.go), and the shape of
// the discovery document served at /.well-known/openid-configuration.
//
// It belongs to the auth server rather than to the shared kernel because that is the
// process that publishes both. WellKnownConfig is a contract with arbitrary OIDC
// clients, not a contract between this server and the admin console, and the admin
// console consumes nothing here (#360).
//
// dcr.go is here on that same test. RFC 7591 registration is OAuth rather than OIDC
// proper, but both ends this server exposes are the OIDC-flavoured ones: /connect/register,
// announced as registration_endpoint in the discovery document above (#385).
package oidc

import (
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/oauth"
)

const (
	OpenIDScope        = "openid"
	OfflineAccessScope = "offline_access"
)

// claimScopes is openid and the claim scopes: the set that is answered from the user's own
// profile rather than a resource permission, and that puts the userinfo audience in an access
// token. It is the one definition the predicate, the consent descriptions and the discovery
// document's scopes_supported all read, where each used to carry its own copy (#425).
var claimScopes = []string{"openid", "profile", "email", "address", "phone", "groups", "attributes", "roles"}

func IsClaimScope(scope string) bool {
	return slices.Contains(claimScopes, scope)
}

// IsOfflineAccessScope matches offline_access exactly. RFC 6749 section 3.3 makes scope values
// case-sensitive strings, so OFFLINE_ACCESS is not this scope, and every site now agrees on that:
// the validators used to accept it case-folded and trimmed while consent and issuance matched it
// exactly, and the prompt=none path matched it as a substring (#425).
func IsOfflineAccessScope(scope string) bool {
	return scope == OfflineAccessScope
}

// HasOfflineAccessScope reports whether a whole scope string, space-delimited per RFC 6749
// section 3.3, carries offline_access as one of its values, read through SplitScope like every
// other reader of a scope's values. A resource scope that merely contains the text, such as
// res:offline_access_read, is not offline access.
func HasOfflineAccessScope(scope string) bool {
	return slices.ContainsFunc(SplitScope(scope), IsOfflineAccessScope)
}

// HasOpenIDScope reports whether a whole scope string, space-delimited per RFC 6749 section 3.3,
// carries openid as one of its values, read through SplitScope like every other reader of a
// scope's values. A resource scope that merely contains the text, such as res:openid or
// openid:read, is not openid.
func HasOpenIDScope(scope string) bool {
	return slices.Contains(SplitScope(scope), OpenIDScope)
}

// ScopeGrantsNothing reports whether a whole space-delimited scope string grants nothing on its
// own: it holds no values, or every value in it is offline_access. offline_access asks only for a
// refresh token that outlives the user's session (OpenID Connect Core 1.0 section 11) and names
// no claim and no permission, so a scope holding nothing else grants nothing anywhere in the
// server (#903). Values are read through SplitScope, matching HasOfflineAccessScope and every
// other scope reader.
func ScopeGrantsNothing(scope string) bool {
	return !slices.ContainsFunc(SplitScope(scope), func(s string) bool {
		return !IsOfflineAccessScope(s)
	})
}

// SplitScope splits a scope string, space-delimited per RFC 6749 section 3.3, into its values,
// through oauth.SplitSpaceDelimited, the one splitter every space-delimited parameter reads
// through (#244). Duplicates are kept; NormalizeScope drops them. Every site that reads a scope's
// values goes through here or through NormalizeScope, where each used to carry its own copy of the
// rule and three of them disagreed on the edges (#116). It judges no grammar: a scope entering at
// either endpoint is held to oauth.IsWellFormedSpaceDelimited where it enters, and a stored one was
// written with single spaces.
func SplitScope(scope string) []string {
	return oauth.SplitSpaceDelimited(scope)
}

// NormalizeScope is SplitScope with duplicates dropped, keeping each value's first occurrence,
// joined with one space. It is what ValidateTokenRequest applies to the token endpoint's `scope`
// parameter after authenticating the client and checking its syntax, and what AuthContext.SetScope
// stores, so the value validated is the value the issuer later splits on spaces alone. Before 74d96cc4 the token endpoint validated a
// whitespace-collapsed copy and carried the raw value onward, and a tab-separated scope passed
// validation and then answered 500 from the issuer.
//
// A value holding nothing but spaces normalizes to "", the same as an absent one. Neither endpoint
// lets one get this far: each refuses it as malformed first, and the token endpoint must, since an
// empty client credentials scope grants everything the client holds.
func NormalizeScope(scope string) string {
	unique := []string{}
	for _, value := range SplitScope(scope) {
		if !slices.Contains(unique, value) {
			unique = append(unique, value)
		}
	}
	return strings.Join(unique, " ")
}

// SupportedScopes is the scopes_supported the discovery document publishes: the claim scopes and
// offline_access. It returns a fresh slice, so a caller appending to it cannot reach the roster.
func SupportedScopes() []string {
	return append(slices.Clone(claimScopes), OfflineAccessScope)
}

// ScopeDescriptionKey returns the i18n catalog key for a built-in scope's description
// (consent.scope.<scope>.description): a claim scope or offline_access. It returns "" for any
// other scope; the caller describes resource-permission scopes itself.
//
// It returns a key rather than the localized string because the locale is the request's, and
// the caller holds the request context that i18n.T reads it from.
func ScopeDescriptionKey(scope string) string {
	if IsClaimScope(scope) || IsOfflineAccessScope(scope) {
		return "consent.scope." + scope + ".description"
	}
	return ""
}
