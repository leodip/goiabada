package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/dpop/dpoptest"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
)

// The token endpoint authenticates the client before it reads grant_type and before it judges the
// grant (#905): on the client credentials, password and authorization code grants, and on a request
// with no grant_type or one the endpoint does not accept, a confidential client with a wrong or
// missing secret is answered 401 invalid_client with the Basic challenge whatever else is wrong with
// the request, the grant off, a parameter missing, grant_type missing or not accepted or, on the code
// grant, anything about the code, whether the secret came by HTTP Basic or in the body; the same
// request with the right secret gets the request's own answer. RFC 6749 section 5.2 words unauthorized_client for "the authenticated client".

// orderAnswer is what the token endpoint answered: the status, the challenge and the JSON body.
type orderAnswer struct {
	status    int
	challenge string
	body      map[string]any
}

// secretTransport is how a request sends the client's secret.
type secretTransport string

const (
	byBasic  secretTransport = "basic"
	inBody   secretTransport = "body"
	noSecret secretTransport = "none"
)

// postClientRequest posts form to the token endpoint for clientID, with secret sent by transport.
func postClientRequest(t *testing.T, form url.Values, clientID, secret string, transport secretTransport) orderAnswer {
	t.Helper()
	sent := url.Values{}
	for k, v := range form {
		sent[k] = v
	}
	if transport != byBasic {
		sent.Set("client_id", clientID)
	}
	if transport == inBody {
		sent.Set("client_secret", secret)
	}
	req, err := http.NewRequest(http.MethodPost, appConfig.AuthServer.BaseURL+"/auth/token", strings.NewReader(sent.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if transport == byBasic {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body), "status %d, body %s", resp.StatusCode, string(raw))
	return orderAnswer{status: resp.StatusCode, challenge: resp.Header.Get("WWW-Authenticate"), body: body}
}

// assertOrderAnswer holds answer to status, the challenge, and exactly the error and its description.
func assertOrderAnswer(t *testing.T, answer orderAnswer, status int, challenge, code, description string) {
	t.Helper()
	assert.Equal(t, status, answer.status, "%v", answer.body)
	assert.Equal(t, challenge, answer.challenge)
	assert.Equal(t, map[string]any{"error": code, "error_description": description}, answer.body)
}

const (
	basicRealmChallenge        = `Basic realm="goiabada"`
	wrongClientSecretMessage   = "Client authentication failed. Please review your client_secret."
	missingClientSecretMessage = "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed."
	superfluousSecretMessage   = "This client is configured as public, which means a client_secret is not required. To proceed, please remove the client_secret from your request."
	clientCredentialsOff       = "The client associated with the provided client_id does not support client credentials flow."
	authorizationCodeOff       = "The client associated with the provided client_id does not support authorization code flow."
	ropcOffMessage             = "The client is not authorized to use the resource owner password credentials grant type. " +
		"To enable it, go to the client's settings in the admin console under 'OAuth2 flows'. " +
		"The switch in 'Admin > General' enables it only for a client set to inherit the global setting."
)

// assertAuthenticatedFirst holds the pairing for one request wrong in a second way: a wrong secret,
// by Basic and in the body, and a missing one are invalid_client with the challenge; the right
// secret, by Basic and in the body, is the second fault's answer, so the test fails if that fault was
// never there.
func assertAuthenticatedFirst(t *testing.T, form url.Values, clientID, secret string, code, description string) {
	t.Helper()
	for _, transport := range []secretTransport{byBasic, inBody} {
		t.Run("a wrong secret, "+string(transport), func(t *testing.T) {
			answer := postClientRequest(t, form, clientID, "not-"+secret, transport)
			assertOrderAnswer(t, answer, http.StatusUnauthorized, basicRealmChallenge, "invalid_client", wrongClientSecretMessage)
		})
		t.Run("the right secret, "+string(transport), func(t *testing.T) {
			answer := postClientRequest(t, form, clientID, secret, transport)
			assertOrderAnswer(t, answer, http.StatusBadRequest, "", code, description)
		})
	}
	t.Run("no secret", func(t *testing.T) {
		answer := postClientRequest(t, form, clientID, "", noSecret)
		assertOrderAnswer(t, answer, http.StatusUnauthorized, basicRealmChallenge, "invalid_client", missingClientSecretMessage)
	})
}

// createClientWithSecret creates an enabled confidential client with a secret and the flows edit
// sets, deleted when the test ends.
func createClientWithSecret(t *testing.T, edit func(client *record.Client)) (*record.Client, string) {
	t.Helper()
	secret := fake.Password(32)
	encrypted, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:         "authenticates-first-" + fake.LetterN(8),
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		ClientSecretEncrypted:    encrypted,
	}
	edit(client)
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	return client, secret
}

// The issue's case on the client credentials grant: the flow off.
func TestToken_ClientCred_FlowOff_TheClientIsAuthenticatedFirst(t *testing.T) {
	client, secret := createClientWithSecret(t, func(c *record.Client) { c.ClientCredentialsEnabled = false })

	assertAuthenticatedFirst(t, url.Values{"grant_type": {"client_credentials"}}, client.ClientIdentifier, secret,
		"unauthorized_client", clientCredentialsOff)
}

// A public client that sends a secret is told to remove it before the grant is judged, as on every
// other grant; without one it is refused as before, the flow being off for every public client (#905
// decision 3).
func TestToken_ClientCred_APublicClientIsToldToRemoveItsSecretFirst(t *testing.T) {
	client := &record.Client{
		ClientIdentifier:         "public-client-" + fake.LetterN(8),
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: false,
		DefaultACRLevel:          record.ACRLevel2Optional,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	form := url.Values{"grant_type": {"client_credentials"}}

	answer := postClientRequest(t, form, client.ClientIdentifier, "a-secret-it-does-not-have", inBody)
	assertOrderAnswer(t, answer, http.StatusBadRequest, "", "invalid_request", superfluousSecretMessage)

	answer = postClientRequest(t, form, client.ClientIdentifier, "", noSecret)
	assertOrderAnswer(t, answer, http.StatusBadRequest, "", "unauthorized_client", clientCredentialsOff)
}

// The issue's case on the password grant, and its missing parameters: each is answered only once
// the client has authenticated.
func TestROPC_TheClientIsAuthenticatedFirst(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ResourceOwnerPasswordCredentialsEnabled = true })
	password := fake.Password(12)
	user := createROPCUser(t, password)
	ropcOff, ropcOn := false, true
	disabled, disabledSecret := createClientWithSecret(t, func(c *record.Client) {
		c.ResourceOwnerPasswordCredentialsEnabled = &ropcOff
	})
	enabled, enabledSecret := createClientWithSecret(t, func(c *record.Client) {
		c.ResourceOwnerPasswordCredentialsEnabled = &ropcOn
	})

	t.Run("the grant off", func(t *testing.T) {
		assertAuthenticatedFirst(t,
			url.Values{"grant_type": {"password"}, "username": {user.Email}, "password": {password}, "scope": {"openid"}},
			disabled.ClientIdentifier, disabledSecret, "unauthorized_client", ropcOffMessage)
	})
	t.Run("no username", func(t *testing.T) {
		assertAuthenticatedFirst(t,
			url.Values{"grant_type": {"password"}, "password": {password}, "scope": {"openid"}},
			enabled.ClientIdentifier, enabledSecret, "invalid_request", "Missing required username parameter.")
	})
	t.Run("no password", func(t *testing.T) {
		assertAuthenticatedFirst(t,
			url.Values{"grant_type": {"password"}, "username": {user.Email}, "scope": {"openid"}},
			enabled.ClientIdentifier, enabledSecret, "invalid_request", "Missing required password parameter.")
	})
}

// insertCode stores an unused authorization code issued to client for user and redirectURI, with a
// PKCE challenge, and returns its value.
func insertCode(t *testing.T, client *record.Client, user *record.User, redirectURI string) string {
	t.Helper()
	value := "authenticates-first-code-" + fake.LetterN(24)
	code := &record.Code{
		CodeHash:            hashutil.HashString(value),
		ClientID:            client.ID,
		CodeChallenge:       sql.NullString{String: oauth.GeneratePKCECodeChallenge(testCodeVerifier), Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		Scope:               "openid",
		State:               "a-state",
		Nonce:               "a-nonce",
		RedirectURI:         redirectURI,
		UserID:              user.ID,
		IPAddress:           "203.0.113.7",
		UserAgent:           "integration-test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC(),
		SessionIdentifier:   fake.UUID(),
		ACRLevel:            record.ACRLevel1,
		AuthMethods:         "pwd",
		AuthStateGeneration: user.AuthStateGeneration,
	}
	require.NoError(t, database.CreateCode(context.Background(), nil, code))
	return value
}

// #942 and the code grant's own switch: the flow off, a missing code or redirect_uri, an unknown
// code, a code issued for another redirect URI and another client's code are each answered only
// once the client has authenticated (RFC 6749 section 4.1.3 authenticates the client before it
// verifies the code). The code is left unredeemed by every request, so each pairing reuses it.
func TestToken_AuthCode_TheClientIsAuthenticatedFirst(t *testing.T) {
	const redirectURI = "https://authenticates-first.example.com/callback"
	user := createROPCUser(t, fake.Password(12))
	client, secret := createClientWithSecret(t, func(*record.Client) {})
	other, _ := createClientWithSecret(t, func(*record.Client) {})
	flowOff, flowOffSecret := createClientWithSecret(t, func(c *record.Client) { c.AuthorizationCodeEnabled = false })

	redemption := func(code, redirectURI string) url.Values {
		form := url.Values{"grant_type": {"authorization_code"}, "code_verifier": {testCodeVerifier}}
		if code != "" {
			form.Set("code", code)
		}
		if redirectURI != "" {
			form.Set("redirect_uri", redirectURI)
		}
		return form
	}
	itsCode := insertCode(t, client, user, redirectURI)

	t.Run("the flow off", func(t *testing.T) {
		assertAuthenticatedFirst(t, redemption(insertCode(t, flowOff, user, redirectURI), redirectURI),
			flowOff.ClientIdentifier, flowOffSecret, "unauthorized_client", authorizationCodeOff)
	})
	t.Run("no code", func(t *testing.T) {
		assertAuthenticatedFirst(t, redemption("", redirectURI), client.ClientIdentifier, secret,
			"invalid_request", "Missing required code parameter.")
	})
	t.Run("no redirect_uri", func(t *testing.T) {
		assertAuthenticatedFirst(t, redemption(itsCode, ""), client.ClientIdentifier, secret,
			"invalid_request", "Missing required redirect_uri parameter.")
	})
	t.Run("an unknown code", func(t *testing.T) {
		assertAuthenticatedFirst(t, redemption("not-a-code-this-server-issued", redirectURI), client.ClientIdentifier, secret,
			"invalid_grant", "Code is invalid.")
	})
	t.Run("a code issued for another redirect URI", func(t *testing.T) {
		assertAuthenticatedFirst(t, redemption(itsCode, "https://authenticates-first.example.com/elsewhere"),
			client.ClientIdentifier, secret, "invalid_grant", "Invalid redirect_uri.")
	})
	t.Run("another client's code", func(t *testing.T) {
		assertAuthenticatedFirst(t, redemption(insertCode(t, other, user, redirectURI), redirectURI),
			client.ClientIdentifier, secret, "invalid_grant", "The client_id provided does not match the client_id from code.")
	})
}

// grant_type is read only once the client has authenticated: a missing one and one the token
// endpoint does not accept are answered after the secret, as a fault of the grant is, and a public
// client that sends a secret is told to remove it first (#905 decisions 2 and 3).
func TestToken_TheClientIsAuthenticatedBeforeGrantTypeIsRead(t *testing.T) {
	client, secret := createClientWithSecret(t, func(*record.Client) {})

	t.Run("no grant_type", func(t *testing.T) {
		assertAuthenticatedFirst(t, url.Values{"scope": {"openid"}}, client.ClientIdentifier, secret,
			"invalid_request", "Missing required grant_type parameter.")
	})
	t.Run("a grant_type the token endpoint does not accept", func(t *testing.T) {
		assertAuthenticatedFirst(t, url.Values{"grant_type": {"implicit"}}, client.ClientIdentifier, secret,
			"unsupported_grant_type", "Unsupported grant_type.")
	})

	t.Run("a public client", func(t *testing.T) {
		public := &record.Client{
			ClientIdentifier:         "public-client-" + fake.LetterN(8),
			Enabled:                  true,
			IsPublic:                 true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
		}
		require.NoError(t, database.CreateClient(context.Background(), nil, public))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, public.ID) })

		for _, form := range []url.Values{{}, {"grant_type": {"implicit"}}} {
			answer := postClientRequest(t, form, public.ClientIdentifier, "a-secret-it-does-not-have", inBody)
			assertOrderAnswer(t, answer, http.StatusBadRequest, "", "invalid_request", superfluousSecretMessage)
		}
		answer := postClientRequest(t, url.Values{}, public.ClientIdentifier, "", noSecret)
		assertOrderAnswer(t, answer, http.StatusBadRequest, "", "invalid_request", "Missing required grant_type parameter.")
		answer = postClientRequest(t, url.Values{"grant_type": {"implicit"}}, public.ClientIdentifier, "", noSecret)
		assertOrderAnswer(t, answer, http.StatusBadRequest, "", "unsupported_grant_type", "Unsupported grant_type.")
	})
}

const malformedScopeMessage = "The 'scope' parameter is malformed. Separate its values with a single space, with no space before the first value or after the last."

// A malformed scope is judged only once the client has authenticated, on each grant that reads the
// scope: a wrong secret is invalid_client whatever the scope's syntax, and the right one is told the
// scope is malformed (#905 decision 2).
func TestToken_TheClientIsAuthenticatedBeforeTheScopeIsJudged(t *testing.T) {
	client, secret := createClientWithSecret(t, func(c *record.Client) { c.ClientCredentialsEnabled = true })

	for _, tc := range []struct {
		name string
		form url.Values
	}{
		{"client credentials, a leading space", url.Values{"grant_type": {"client_credentials"}, "scope": {" authserver:userinfo"}}},
		{"password, a run of spaces", url.Values{"grant_type": {"password"}, "username": {"someone@example.com"},
			"password": {"a password"}, "scope": {"openid  profile"}}},
		{"refresh token, a trailing space", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"not-a-refresh-token"},
			"scope": {"openid "}}},
		{"client credentials, spaces alone", url.Values{"grant_type": {"client_credentials"}, "scope": {"   "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticatedFirst(t, tc.form, client.ClientIdentifier, secret, "invalid_scope", malformedScopeMessage)
		})
	}
}

// A client that requires DPoP and authenticates without a proof is refused for the missing proof
// before its grant is judged, and before grant_type is read; with a wrong secret it is still invalid_client, and with a proof it gets
// the grant's own answer (#905 decision 4).
func TestDPoPRequirement_IsAnsweredBeforeTheGrantIsJudged(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) { settings.ResourceOwnerPasswordCredentialsEnabled = true })
	ropcOff := false
	password := fake.Password(12)
	user := createROPCUser(t, password)

	cases := []struct {
		name        string
		edit        func(client *record.Client)
		form        url.Values
		code        string
		description string
	}{
		{
			name:        "client credentials, the flow off",
			edit:        func(c *record.Client) { c.ClientCredentialsEnabled = false },
			form:        url.Values{"grant_type": {"client_credentials"}},
			code:        "unauthorized_client",
			description: clientCredentialsOff,
		},
		{
			name:        "authorization code, the flow off",
			edit:        func(c *record.Client) { c.AuthorizationCodeEnabled = false },
			form:        url.Values{"grant_type": {"authorization_code"}, "code": {"not-a-code-this-server-issued"}, "redirect_uri": {"https://authenticates-first.example.com/callback"}},
			code:        "unauthorized_client",
			description: authorizationCodeOff,
		},
		{
			name:        "authorization code, an unknown code",
			edit:        func(*record.Client) {},
			form:        url.Values{"grant_type": {"authorization_code"}, "code": {"not-a-code-this-server-issued"}, "redirect_uri": {"https://authenticates-first.example.com/callback"}},
			code:        "invalid_grant",
			description: "Code is invalid.",
		},
		{
			name:        "password, the grant off",
			edit:        func(c *record.Client) { c.ResourceOwnerPasswordCredentialsEnabled = &ropcOff },
			form:        url.Values{"grant_type": {"password"}, "username": {user.Email}, "password": {password}, "scope": {"openid"}},
			code:        "unauthorized_client",
			description: ropcOffMessage,
		},
		{
			name:        "no grant_type",
			edit:        func(*record.Client) {},
			form:        url.Values{"scope": {"openid"}},
			code:        "invalid_request",
			description: "Missing required grant_type parameter.",
		},
		{
			name:        "a grant_type the token endpoint does not accept",
			edit:        func(*record.Client) {},
			form:        url.Values{"grant_type": {"urn:example:not-a-grant"}},
			code:        "unsupported_grant_type",
			description: "Unsupported grant_type.",
		},
		{
			name:        "client credentials, a malformed scope",
			edit:        func(c *record.Client) { c.ClientCredentialsEnabled = true },
			form:        url.Values{"grant_type": {"client_credentials"}, "scope": {" authserver:userinfo"}},
			code:        "invalid_scope",
			description: malformedScopeMessage,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, secret := createClientWithSecret(t, c.edit)
			requireDPoPFor(t, client.ID)

			resp, body := postWithProof(t, c.form, client.ClientIdentifier, secret, "")
			assertRefusedForNoProof(t, resp, body)

			resp, body = postWithProof(t, c.form, client.ClientIdentifier, "not-"+secret, "")
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			assert.Equal(t, basicRealmChallenge, resp.Header.Get("WWW-Authenticate"))
			assert.Equal(t, map[string]any{"error": "invalid_client", "error_description": wrongClientSecretMessage}, body)

			key := dpoptest.RFC7517Key(t)
			resp, body = postWithProof(t, c.form, client.ClientIdentifier, secret, key.Proof(t, "POST", dpopTokenURL(), time.Now(), ""))
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
			require.Equal(t, "use_dpop_nonce", body["error"])
			nonce := resp.Header.Get("DPoP-Nonce")
			resp, body = postWithProof(t, c.form, client.ClientIdentifier, secret, key.Proof(t, "POST", dpopTokenURL(), time.Now(), nonce))
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Equal(t, map[string]any{"error": c.code, "error_description": c.description}, body)
		})
	}
}
