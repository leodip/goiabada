package protocolvalidation

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/clientauth"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
)

// TestValidateTokenRequest_ClientAuthentication is client authentication's table, one row per grant
// that authenticates and per way a secret can be wrong. It is driven through the exported method
// (seam 2), so every row also proves where in its grant's order authentication sits: it comes
// before grant_type is read and before any read of the grant (#905 decisions 1 and 2), so no grant's
// fixture arms a read, and a row that passes arms the one read or refusal that comes next.
//
// Every grant answers a wrong secret with the one text, and every invalid_client carries
// BasicChallenge. How the secret arrived reaches the validator as the method the handler read, so a
// client that registered itself is held to its registered method at every grant (#708): the method
// and the registered method are columns. The handler's and the integration tier's cases cover the
// transports themselves.
func TestValidateTokenRequest_ClientAuthentication(t *testing.T) {
	const theSecret = "the_client_secret"

	type refusal struct {
		code        string
		description string
		status      int
		challenge   string
	}

	// A grant's fixture: arrange fills in the client's switches and the request's grant-specific
	// fields and arms no read, since authentication comes before any; passed asserts that
	// authentication let the request through to what comes after, which the row's test arms.
	type grantFixture struct {
		grant   oidc.GrantType
		arrange func(t *testing.T, mockDB *datamocks.Database, client *record.Client, input *ValidateTokenRequestInput)
		passed  func(t *testing.T, mockDB *datamocks.Database, client *record.Client,
			result TokenGrant, err error)
	}

	refusedWith := func(t *testing.T, err error, want refusal) {
		t.Helper()
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, want.code, detail.Code())
		assert.Equal(t, want.description, detail.Description())
		assert.Equal(t, want.status, detail.HTTPStatus())
		assert.Equal(t, want.challenge, detail.WWWAuthenticate())
	}

	fixtures := []grantFixture{
		{
			grant: oidc.GrantTypeAuthorizationCode,
			// Authentication comes before the code is read (#905 decision 1), so nothing is armed
			// here: a row refused by authentication fails if it reads the code, and a passing row
			// arms the code's reads below.
			arrange: func(t *testing.T, _ *datamocks.Database, client *record.Client, input *ValidateTokenRequestInput) {
				client.AuthorizationCodeEnabled = true
				input.Code = "the_code"
				input.RedirectURI = "https://example.com/callback"
				// A verifier for a code that stored no challenge: the first refusal below
				// authentication for a confidential client, so a passing row needs no further read.
				input.CodeVerifier = "a_verifier"
			},
			passed: func(t *testing.T, _ *datamocks.Database, client *record.Client, result TokenGrant, err error) {
				assert.Nil(t, result)
				if client.IsPublic {
					refusedWith(t, err, refusal{"invalid_grant",
						"This code was issued without PKCE, and public clients are required to use PKCE. Please start a new authorization request with a code_challenge.",
						http.StatusBadRequest, ""})
					return
				}
				refusedWith(t, err, refusal{"invalid_request",
					"The code_verifier parameter was provided, but PKCE was not used during authorization.",
					http.StatusBadRequest, ""})
			},
		},
		{
			grant: oidc.GrantTypeClientCredentials,
			arrange: func(t *testing.T, _ *datamocks.Database, client *record.Client, _ *ValidateTokenRequestInput) {
				client.ClientCredentialsEnabled = true
			},
			// The client holds no permissions and the request names no scope, so the first answer
			// past authentication is the refusal of an empty default (RFC 6749 section 3.3), which
			// a client that failed authentication never reaches.
			passed: func(t *testing.T, _ *datamocks.Database, _ *record.Client, result TokenGrant, err error) {
				assert.Nil(t, result)
				refusedWith(t, err, refusal{"invalid_scope",
					"The client holds no permissions, so a request without a scope has nothing to grant.",
					http.StatusBadRequest, ""})
			},
		},
		{
			grant: oidc.GrantTypeRefreshToken,
			// Authentication is the first thing the refresh grant does; no refresh_token is sent,
			// so the refusal that follows it is the missing parameter.
			arrange: func(*testing.T, *datamocks.Database, *record.Client, *ValidateTokenRequestInput) {},
			passed: func(t *testing.T, _ *datamocks.Database, _ *record.Client, result TokenGrant, err error) {
				assert.Nil(t, result)
				refusedWith(t, err, refusal{"invalid_request", "Missing required refresh_token parameter.",
					http.StatusBadRequest, ""})
			},
		},
		{
			grant: oidc.GrantTypePassword,
			arrange: func(t *testing.T, _ *datamocks.Database, client *record.Client, input *ValidateTokenRequestInput) {
				enabled := true
				client.ResourceOwnerPasswordCredentialsEnabled = &enabled
				input.Username = "someone@example.com"
				input.Password = "a password"
			},
			passed: func(t *testing.T, _ *datamocks.Database, _ *record.Client, result TokenGrant, err error) {
				assert.Nil(t, result)
				refusedWith(t, err, refusal{"invalid_grant", "Invalid resource owner credentials.",
					http.StatusBadRequest, ""})
			},
		},
	}

	type row struct {
		name     string
		isPublic bool
		secret   string
		// method is how the request sent the secret; registered is the client's stored method,
		// empty for a client not held to one.
		method     clientauth.Method
		registered string
		// want is the refusal authentication gives; nil means it lets the request through.
		want *refusal
	}

	required := &refusal{"invalid_client", "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}
	// The one wrong-secret answer, for every grant (#437 decision 8).
	wrong := &refusal{"invalid_client", "Client authentication failed. Please review your client_secret.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}
	// A public client that sends a secret is refused without a challenge, because it is not a
	// failed authentication (#245 decision 11).
	superfluous := &refusal{"invalid_request", "This client is configured as public, which means a client_secret is not required. To proceed, please remove the client_secret from your request.",
		http.StatusBadRequest, ""}

	// A client held to one method, refused the other before its secret is compared (#708 decision 2).
	registeredForBasic := &refusal{"invalid_client",
		"Client authentication failed: this client is registered for client_secret_basic. Send the client_secret in the Authorization header.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}
	registeredForPost := &refusal{"invalid_client",
		"Client authentication failed: this client is registered for client_secret_post. Send the client_secret in the request body.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}

	post, basic, none := clientauth.ClientSecretPost, clientauth.ClientSecretBasic, clientauth.MethodNone
	rows := []row{
		{"confidential, no secret", false, "", none, "", required},
		{"confidential, wrong secret", false, "not_the_secret", post, "", wrong},
		// One byte short and one byte over: the comparison is of the whole value.
		{"confidential, secret missing its last byte", false, theSecret[:len(theSecret)-1], post, "", wrong},
		{"confidential, secret with a byte appended", false, theSecret + "x", post, "", wrong},
		{"confidential, right secret", false, theSecret, post, "", nil},
		{"confidential, right secret by basic", false, theSecret, basic, "", nil},
		{"held to basic, right secret by basic", false, theSecret, basic, "client_secret_basic", nil},
		{"held to basic, right secret by post", false, theSecret, post, "client_secret_basic", registeredForBasic},
		{"held to post, right secret by post", false, theSecret, post, "client_secret_post", nil},
		{"held to post, right secret by basic", false, theSecret, basic, "client_secret_post", registeredForPost},
		{"held to post, no secret", false, "", none, "client_secret_post", required},
		{"public, superfluous secret", true, "any_secret", post, "", superfluous},
		{"public, no secret", true, "", none, "", nil},
	}

	for _, f := range fixtures {
		for _, r := range rows {
			t.Run(f.grant.String()+": "+r.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
					protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

				encryptedSecret, err := testDataCipher.Encrypt(theSecret)
				require.NoError(t, err)
				client := &record.Client{
					ID:                      7,
					ClientIdentifier:        "the_client",
					Enabled:                 true,
					IsPublic:                r.isPublic,
					ClientSecretEncrypted:   encryptedSecret,
					TokenEndpointAuthMethod: r.registered,
				}
				input := &ValidateTokenRequestInput{
					GrantType:        f.grant,
					ClientID:         "the_client",
					ClientSecret:     r.secret,
					ClientAuthMethod: r.method,
				}
				settings := &record.Settings{ResourceOwnerPasswordCredentialsEnabled: true}

				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "the_client").Return(client, nil).Once()
				f.arrange(t, mockDB, client, input)

				// The client credentials grant authenticates a public client as every grant does, so a
				// superfluous secret is refused as it is everywhere; one that sends none goes on to be
				// refused as no client of the grant (#905 decision 3).
				if f.grant == oidc.GrantTypeClientCredentials && r.isPublic && r.want == nil {
					result, refusedErr := validator.ValidateTokenRequest(context.Background(), settings, input)
					assert.Nil(t, result)
					refusedWith(t, refusedErr, refusal{"unauthorized_client",
						"A public client is not eligible for the client credentials flow. Please review the client configuration.",
						http.StatusBadRequest, ""})
					return
				}

				want := r.want
				if want == nil && f.grant == oidc.GrantTypeAuthorizationCode {
					code := &record.Code{
						RedirectURI: "https://example.com/callback",
						Client:      record.Client{ClientIdentifier: client.ClientIdentifier},
						User:        record.User{Enabled: true},
						CreatedAt:   sql.NullTime{Time: time.Now().UTC(), Valid: true},
					}
					mockDB.On("GetCodeByCodeHash", mock.Anything, mock.Anything, mock.Anything, false).Return(code, nil).Once()
					mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).Return(nil).Once()
					mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil).Once()
				}
				if want == nil && f.grant == oidc.GrantTypeClientCredentials {
					mockDB.On("ClientLoadPermissions", mock.Anything, mock.Anything, client).Return(nil).Once()
					mockDB.On("PermissionsLoadResources", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				}
				if want == nil && f.grant == oidc.GrantTypePassword {
					mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "someone@example.com").Return(nil, nil).Once()
				}

				result, err := validator.ValidateTokenRequest(context.Background(), settings, input)

				if want == nil {
					f.passed(t, mockDB, client, result, err)
					return
				}
				assert.Nil(t, result)
				refusedWith(t, err, *want)
			})
		}
	}
}

// TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant holds the order #905 sets on the
// client credentials, password and authorization code grants, and on a missing grant_type or one
// the endpoint does not accept: the client's authentication is answered before grant_type is read,
// before the grant's switch, its missing parameters and, on the code grant, everything about the
// code, so a request wrong in both ways is answered the failed authentication, and the same request
// with the right secret is answered the grant's fault. RFC 6749 section 5.2 words
// unauthorized_client for "the authenticated client", and section 4.1.3 authenticates the client
// before it verifies the code (#942). Each fault is paired with every way a secret can fail, with
// the right secret, and with a public client with and without a superfluous secret (#905
// decision 3).
//
// The strict database mock arms only the client's lookup for a row refused by authentication, so
// the row fails if any grant read comes before the answer; a fault about the code arms the code's
// reads only for a row whose client authenticates. On the password grant no password is compared
// for any row.
func TestValidateTokenRequest_AuthenticationIsAnsweredBeforeTheGrant(t *testing.T) {
	const theSecret = "the_client_secret"
	off, on := false, true

	type refusal struct {
		code        string
		description string
		status      int
		challenge   string
	}

	// A fault of the grant, answered only once the client has authenticated. arm, when set, arms
	// the reads the grant makes once the client has authenticated, up to the fault.
	type fault struct {
		name    string
		grant   oidc.GrantType
		arrange func(client *record.Client, input *ValidateTokenRequestInput, settings *record.Settings)
		arm     func(mockDB *datamocks.Database, client *record.Client)
		want    refusal
	}

	// The code grant's request, with every parameter it needs; a fault takes one away or arms a code
	// that refuses it.
	const theCode, theRedirectURI = "the_code", "https://example.com/callback"
	codeRequest := func(client *record.Client, input *ValidateTokenRequestInput, _ *record.Settings) {
		client.AuthorizationCodeEnabled = true
		input.Code, input.RedirectURI, input.CodeVerifier = theCode, theRedirectURI, "a_verifier"
	}
	// armCode arms the code's lookup to find code, its client named clientIdentifier.
	armCode := func(mockDB *datamocks.Database, code *record.Code, clientIdentifier string) {
		mockDB.On("GetCodeByCodeHash", mock.Anything, mock.Anything, hashutil.HashString(theCode), false).Return(code, nil).Once()
		mockDB.On("CodeLoadClient", mock.Anything, mock.Anything, code).
			Run(func(args mock.Arguments) { args.Get(2).(*record.Code).Client.ClientIdentifier = clientIdentifier }).
			Return(nil).Maybe()
		mockDB.On("CodeLoadUser", mock.Anything, mock.Anything, code).Return(nil).Maybe()
	}

	malformedScope := refusal{"invalid_scope",
		"The 'scope' parameter is malformed. Separate its values with a single space, with no space before the first value or after the last.",
		http.StatusBadRequest, ""}

	ropcOff := refusal{"unauthorized_client",
		"The client is not authorized to use the resource owner password credentials grant type. " +
			"To enable it, go to the client's settings in the admin console under 'OAuth2 flows'. " +
			"The switch in 'Admin > General' enables it only for a client set to inherit the global setting.",
		http.StatusBadRequest, ""}

	faults := []fault{
		{
			name:  "the flow off",
			grant: oidc.GrantTypeClientCredentials,
			arrange: func(client *record.Client, _ *ValidateTokenRequestInput, _ *record.Settings) {
				client.ClientCredentialsEnabled = false
			},
			want: refusal{"unauthorized_client",
				"The client associated with the provided client_id does not support client credentials flow.",
				http.StatusBadRequest, ""},
		},
		{
			name:  "the grant off for the client",
			grant: oidc.GrantTypePassword,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, settings *record.Settings) {
				client.ResourceOwnerPasswordCredentialsEnabled = &off
				settings.ResourceOwnerPasswordCredentialsEnabled = true
				input.Username, input.Password = "someone@example.com", "a password"
			},
			want: ropcOff,
		},
		{
			name:  "the grant off by the global setting",
			grant: oidc.GrantTypePassword,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, settings *record.Settings) {
				client.ResourceOwnerPasswordCredentialsEnabled = nil
				settings.ResourceOwnerPasswordCredentialsEnabled = false
				input.Username, input.Password = "someone@example.com", "a password"
			},
			want: ropcOff,
		},
		{
			name:  "no username",
			grant: oidc.GrantTypePassword,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, _ *record.Settings) {
				client.ResourceOwnerPasswordCredentialsEnabled = &on
				input.Password = "a password"
			},
			want: refusal{"invalid_request", "Missing required username parameter.", http.StatusBadRequest, ""},
		},
		{
			name:  "no password",
			grant: oidc.GrantTypePassword,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, _ *record.Settings) {
				client.ResourceOwnerPasswordCredentialsEnabled = &on
				input.Username = "someone@example.com"
			},
			want: refusal{"invalid_request", "Missing required password parameter.", http.StatusBadRequest, ""},
		},
		{
			name:  "the flow off",
			grant: oidc.GrantTypeAuthorizationCode,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, settings *record.Settings) {
				codeRequest(client, input, settings)
				client.AuthorizationCodeEnabled = false
			},
			want: refusal{"unauthorized_client",
				"The client associated with the provided client_id does not support authorization code flow.",
				http.StatusBadRequest, ""},
		},
		{
			name:  "no code",
			grant: oidc.GrantTypeAuthorizationCode,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, settings *record.Settings) {
				codeRequest(client, input, settings)
				input.Code = ""
			},
			want: refusal{"invalid_request", "Missing required code parameter.", http.StatusBadRequest, ""},
		},
		{
			name:  "no redirect_uri",
			grant: oidc.GrantTypeAuthorizationCode,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, settings *record.Settings) {
				codeRequest(client, input, settings)
				input.RedirectURI = ""
			},
			want: refusal{"invalid_request", "Missing required redirect_uri parameter.", http.StatusBadRequest, ""},
		},
		{
			name:    "an unknown code",
			grant:   oidc.GrantTypeAuthorizationCode,
			arrange: codeRequest,
			arm: func(mockDB *datamocks.Database, _ *record.Client) {
				mockDB.On("GetCodeByCodeHash", mock.Anything, mock.Anything, hashutil.HashString(theCode), false).Return(nil, nil).Once()
				mockDB.On("GetCodeByCodeHash", mock.Anything, mock.Anything, hashutil.HashString(theCode), true).Return(nil, nil).Once()
			},
			want: refusal{"invalid_grant", "Code is invalid.", http.StatusBadRequest, ""},
		},
		{
			name:    "a code issued for another redirect URI",
			grant:   oidc.GrantTypeAuthorizationCode,
			arrange: codeRequest,
			arm: func(mockDB *datamocks.Database, client *record.Client) {
				armCode(mockDB, &record.Code{ID: 31, RedirectURI: "https://example.com/another-callback"}, client.ClientIdentifier)
			},
			want: refusal{"invalid_grant", "Invalid redirect_uri.", http.StatusBadRequest, ""},
		},
		{
			name:    "another client's code",
			grant:   oidc.GrantTypeAuthorizationCode,
			arrange: codeRequest,
			arm: func(mockDB *datamocks.Database, _ *record.Client) {
				armCode(mockDB, &record.Code{ID: 32, RedirectURI: theRedirectURI}, "another_client")
			},
			want: refusal{"invalid_grant", "The client_id provided does not match the client_id from code.",
				http.StatusBadRequest, ""},
		},
		// grant_type is read only once the client has authenticated: a missing one and one the token
		// endpoint does not accept are answered after the secret, like a fault of the grant (#905
		// decision 2).
		{
			name:    "no grant_type",
			grant:   "",
			arrange: func(*record.Client, *ValidateTokenRequestInput, *record.Settings) {},
			want:    refusal{"invalid_request", "Missing required grant_type parameter.", http.StatusBadRequest, ""},
		},
		{
			name:    "a grant_type the token endpoint does not accept",
			grant:   "urn:ietf:params:oauth:grant-type:device_code",
			arrange: func(*record.Client, *ValidateTokenRequestInput, *record.Settings) {},
			want:    refusal{"unsupported_grant_type", "Unsupported grant_type.", http.StatusBadRequest, ""},
		},
		// The scope's syntax is judged only once the client has authenticated, on each grant that
		// reads the scope: a malformed one is a fault of the request like the ones above (#905
		// decision 2).
		{
			name:  "a malformed scope",
			grant: oidc.GrantTypeClientCredentials,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, _ *record.Settings) {
				client.ClientCredentialsEnabled = true
				input.Scope = " billing-api:read"
			},
			want: malformedScope,
		},
		{
			name:  "a malformed scope",
			grant: oidc.GrantTypePassword,
			arrange: func(client *record.Client, input *ValidateTokenRequestInput, _ *record.Settings) {
				client.ResourceOwnerPasswordCredentialsEnabled = &on
				input.Username, input.Password, input.Scope = "someone@example.com", "a password", "openid  profile"
			},
			want: malformedScope,
		},
		{
			name:  "a malformed scope",
			grant: oidc.GrantTypeRefreshToken,
			arrange: func(_ *record.Client, input *ValidateTokenRequestInput, _ *record.Settings) {
				input.RefreshToken, input.Scope = "a_refresh_token", "openid "
			},
			want: malformedScope,
		},
	}

	required := &refusal{"invalid_client", "This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}
	wrong := &refusal{"invalid_client", "Client authentication failed. Please review your client_secret.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}
	registeredForBasic := &refusal{"invalid_client",
		"Client authentication failed: this client is registered for client_secret_basic. Send the client_secret in the Authorization header.",
		http.StatusUnauthorized, `Basic realm="goiabada"`}
	superfluous := &refusal{"invalid_request", "This client is configured as public, which means a client_secret is not required. To proceed, please remove the client_secret from your request.",
		http.StatusBadRequest, ""}

	post, basic, none := clientauth.ClientSecretPost, clientauth.ClientSecretBasic, clientauth.MethodNone
	credentials := []struct {
		name       string
		isPublic   bool
		secret     string
		method     clientauth.Method
		registered string
		// want is the authentication's refusal; nil means the client authenticates, and the
		// grant's fault is the answer.
		want *refusal
	}{
		{"confidential, no secret", false, "", none, "", required},
		{"confidential, wrong secret by basic", false, "not_the_secret", basic, "", wrong},
		{"confidential, wrong secret in the body", false, "not_the_secret", post, "", wrong},
		{"held to basic, right secret in the body", false, theSecret, post, "client_secret_basic", registeredForBasic},
		{"confidential, right secret by basic", false, theSecret, basic, "", nil},
		{"confidential, right secret in the body", false, theSecret, post, "", nil},
		{"public, superfluous secret", true, "any_secret", post, "", superfluous},
		{"public, no secret", true, "", none, "", nil},
	}

	for _, f := range faults {
		label := f.name
		if f.grant != "" {
			label = f.grant.String() + ", " + f.name
		}
		for _, c := range credentials {
			t.Run(label+": "+c.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
					protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)
				passwords := &passwordVerifierRecorder{answer: true}
				validator.verifyPassword = passwords.verify

				encryptedSecret, err := testDataCipher.Encrypt(theSecret)
				require.NoError(t, err)
				client := &record.Client{
					ID:                      7,
					ClientIdentifier:        "the_client",
					Enabled:                 true,
					IsPublic:                c.isPublic,
					ClientSecretEncrypted:   encryptedSecret,
					TokenEndpointAuthMethod: c.registered,
				}
				input := &ValidateTokenRequestInput{
					GrantType:        f.grant,
					ClientID:         "the_client",
					ClientSecret:     c.secret,
					ClientAuthMethod: c.method,
				}
				settings := &record.Settings{}
				f.arrange(client, input, settings)
				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "the_client").Return(client, nil).Once()
				if f.arm != nil && c.want == nil {
					f.arm(mockDB, client)
				}

				result, err := validator.ValidateTokenRequest(context.Background(), settings, input)

				assert.Nil(t, result)
				want := f.want
				if c.want != nil {
					want = *c.want
				}
				var detail *oauth.ErrorDetail
				require.ErrorAs(t, err, &detail)
				assert.Equal(t, want.code, detail.Code())
				assert.Equal(t, want.description, detail.Description())
				assert.Equal(t, want.status, detail.HTTPStatus())
				assert.Equal(t, want.challenge, detail.WWWAuthenticate())
				assert.Empty(t, passwords.calls, "no password is compared for a request refused here")
			})
		}
	}
}

// TestValidateTokenRequest_PreludeInvalidClient pins the checks ValidateTokenRequest runs before it
// looks at the grant: an unknown and a disabled client are invalid_client, 401, with the Basic
// challenge and their descriptions unchanged, for every grant and for a grant the token endpoint
// does not accept, which shows the prelude answers ahead of the grant check. A missing client_id is
// the one prelude refusal that stays invalid_request, 400, with no challenge: no client was named, so
// none failed to authenticate (#437 decision 9).
func TestValidateTokenRequest_PreludeInvalidClient(t *testing.T) {
	const basicChallenge = `Basic realm="goiabada"`
	// The secret every request below sends, and the one the passing control's client holds, so that
	// client authenticates and reaches grant_type, read only once it has (#905 decision 2).
	encryptedSecret, err := testDataCipher.Encrypt("a_secret")
	require.NoError(t, err)

	grants := []oidc.GrantType{
		oidc.GrantTypeAuthorizationCode,
		oidc.GrantTypeClientCredentials,
		oidc.GrantTypeRefreshToken,
		oidc.GrantTypePassword,
		oidc.GrantTypeImplicit,
		"not_a_grant",
	}

	rows := []struct {
		name string
		// client is what the lookup returns; nil is an unknown client.
		client      *record.Client
		code        string
		description string
		status      int
		challenge   string
	}{
		{"unknown client", nil,
			"invalid_client", "Client does not exist.", http.StatusUnauthorized, basicChallenge},
		{"disabled confidential client", &record.Client{ClientIdentifier: "the_client", Enabled: false},
			"invalid_client", "Client is disabled.", http.StatusUnauthorized, basicChallenge},
		// A public client has no secret to fail, and is still refused the same way when disabled.
		{"disabled public client", &record.Client{ClientIdentifier: "the_client", Enabled: false, IsPublic: true},
			"invalid_client", "Client is disabled.", http.StatusUnauthorized, basicChallenge},
		// The passing control: the same client enabled, with the secret the request sends, gets past
		// the prelude, to the grant check for a grant the endpoint does not accept.
		{"enabled client, unaccepted grant",
			&record.Client{ClientIdentifier: "the_client", Enabled: true, ClientSecretEncrypted: encryptedSecret},
			"unsupported_grant_type", "Unsupported grant_type.", http.StatusBadRequest, ""},
	}

	for _, grant := range grants {
		for _, r := range rows {
			if r.code == "unsupported_grant_type" && grant.AcceptedAtTokenEndpoint() {
				continue
			}
			t.Run(grant.String()+": "+r.name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
					protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)
				mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "the_client").Return(r.client, nil).Once()

				result, err := validator.ValidateTokenRequest(context.Background(), &record.Settings{},
					&ValidateTokenRequestInput{GrantType: grant, ClientID: "the_client", ClientSecret: "a_secret"})

				assert.Nil(t, result)
				var detail *oauth.ErrorDetail
				require.ErrorAs(t, err, &detail)
				assert.Equal(t, r.code, detail.Code())
				assert.Equal(t, r.description, detail.Description())
				assert.Equal(t, r.status, detail.HTTPStatus())
				assert.Equal(t, r.challenge, detail.WWWAuthenticate())
			})
		}

		t.Run(grant.String()+": missing client_id", func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
				protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)

			result, err := validator.ValidateTokenRequest(context.Background(), &record.Settings{},
				&ValidateTokenRequestInput{GrantType: grant, ClientSecret: "a_secret"})

			assert.Nil(t, result)
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, "invalid_request", detail.Code())
			assert.Equal(t, "Missing required client_id parameter.", detail.Description())
			assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
			assert.Empty(t, detail.WWWAuthenticate())
		})
	}
}
