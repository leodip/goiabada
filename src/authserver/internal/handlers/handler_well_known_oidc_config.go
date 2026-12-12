package handlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// HandleWellKnownOIDCConfigGet serves the discovery document. It describes what the server
// implements, which no setting changes: every grant and response type is listed whether or not the
// implicit or password switch is on, because OIDC Discovery 1.0 section 3 and RFC 8414 section 2
// define both fields as what the server supports, and a client not allowed a flow is refused
// unauthorized_client at the endpoint. The two settings read here are the issuer and whether the
// registration endpoint exists at all (#437).
func HandleWellKnownOIDCConfigGet(
	jsonWriter JSONWriter,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			jsonWriter.JSONError(w, r, reqctx.ErrNoSettings)
			return
		}

		wellKnownConfig := oidc.WellKnownConfig{
			Issuer:                           settings.Issuer,
			AuthorizationEndpoint:            baseURL + "/auth/authorize",
			TokenEndpoint:                    baseURL + "/auth/token",
			UserInfoEndpoint:                 baseURL + "/userinfo",
			EndSessionEndpoint:               baseURL + "/auth/logout",
			JWKSURI:                          baseURL + "/certs",
			GrantTypesSupported:              oidc.GrantTypesSupported(),
			ResponseTypesSupported:           protocolvalidation.SupportedResponseTypes(),
			ResponseModesSupported:           protocolvalidation.SupportedResponseModes(),
			PromptValuesSupported:            []string{"none", "login", "consent"},
			ACRValuesSupported:               []string{"urn:goiabada:level1", "urn:goiabada:level2_optional", "urn:goiabada:level2_mandatory"},
			SubjectTypesSupported:            []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
			ScopesSupported:                  oidc.SupportedScopes(),
			ClaimsSupported: []string{
				"iss", "iat", "nbf", "auth_time", "jti", "acr", "amr", "sid", "aud", "typ", "exp", "nonce", "auth_state_generation",
				"sub",                                                                                                                                                                            // openid
				"name", "given_name", "middle_name", "family_name", "nickname", "preferred_username", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at", // profile
				"email", "email_verified", // email
				"address",                               // address
				"phone_number", "phone_number_verified", // phone
				"groups",     // groups
				"attributes", // attributes
				"roles",      // roles
			},
			// none is a public client, which authenticates with its client_id alone (RFC 7591
			// section 2) and which DCR registers.
			TokenEndpointAuthMethodsSupported: []string{"client_secret_post", "client_secret_basic", "none"},
			// RFC 7009 (#676 decision 9): a confidential client authenticates as at the token
			// endpoint, and a public client names itself with its client_id alone (section 5).
			RevocationEndpoint:                     baseURL + "/auth/revoke",
			RevocationEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post", "none"},
			// RFC 7662 (#676 decision 9): a caller MUST authenticate (section 4), so none is not
			// among them.
			IntrospectionEndpoint:                     baseURL + "/auth/introspect",
			IntrospectionEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post"},
			CodeChallengeMethodsSupported:             []string{"S256"},
			RequestParameterSupported:                 false,
			RequestURIParameterSupported:              false,
			// Every authorization response carries iss, whatever form the issuer setting has: the
			// value is the issuer above, so the three that RFC 9207 section 2.4 has a client compare
			// are one (#576, decision 2).
			AuthorizationResponseIssParameterSupported: true,
			// Back-Channel Logout 1.0 section 2.1: the server sends logout tokens, and every one about
			// a session names it with sid, which ID tokens carry too. Capabilities of the server,
			// advertised whether or not any client has registered a URI (#784 decision 4).
			BackchannelLogoutSupported:        true,
			BackchannelLogoutSessionSupported: true,
			// RFC 9449 section 5.1: the fixed list a DPoP proof's alg is checked against (#42
			// decision 4).
			DPoPSigningAlgValuesSupported: dpop.SigningAlgorithms(),
		}

		// Include registration endpoint if DCR is enabled (RFC 7591 §4)
		if settings.DynamicClientRegistrationEnabled {
			wellKnownConfig.RegistrationEndpoint = baseURL + "/connect/register"
		}

		setMetadataCacheLifetime(w)
		jsonWriter.EncodeJSON(w, r, wellKnownConfig)
	}
}

// setMetadataCacheLifetime lets any cache keep the discovery document or the key set for five
// minutes (RFC 9111 section 5.2.2.1), written on the success path only, so a fault keeps the no-store
// its error writer gives it (#714). Five minutes holds across a key rotation: the next key is
// published before it signs, so a cached set already carries it, and only two rotations within five
// minutes would leave a cached set without the key that signs.
func setMetadataCacheLifetime(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "public, max-age=300")
}
