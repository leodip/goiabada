package protocolvalidation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestValidateScopes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	tests := []struct {
		name          string
		scope         string
		mockSetup     func()
		expectedError string
	}{
		{
			name:          "Empty scope",
			scope:         "",
			expectedError: "The 'scope' parameter is missing. Ensure to include one or more scopes, separated by spaces. Scopes can be an OpenID Connect scope, a resource:permission scope, or a combination of both.",
		},
		{
			name:          "Valid OpenID Connect scope",
			scope:         "openid profile email",
			expectedError: "",
		},
		{
			// offline_access alone grants nothing (#244, #903): keep the two rows below, which pin
			// what is still accepted: offline_access is a fine scope beside another one, whichever
			// side it sits on.
			name:          "offline_access alone is refused",
			scope:         "offline_access",
			expectedError: "The 'scope' parameter holds only 'offline_access', which grants nothing by itself. Include at least one other scope, such as 'openid' or a resource:permission scope.",
		},
		{
			name:          "offline_access repeated is still alone",
			scope:         "offline_access offline_access",
			expectedError: "The 'scope' parameter holds only 'offline_access', which grants nothing by itself. Include at least one other scope, such as 'openid' or a resource:permission scope.",
		},
		{
			name:          "offline_access beside a claim scope",
			scope:         "openid offline_access",
			expectedError: "",
		},
		{
			name:          "offline_access before a claim scope",
			scope:         "offline_access profile",
			expectedError: "",
		},
		{
			// A claim scope without openid is admitted as asked (#449 decision 2): OIDC Core 1.0
			// section 3.1.2.1 leaves it unspecified, and such a token cannot reach /userinfo.
			name:          "profile alone, without openid",
			scope:         "profile",
			expectedError: "",
		},
		{
			// groups puts a claim into the access token without openid, so refusing it would
			// break a request that works (#449 decision 2).
			name:          "groups alone, without openid",
			scope:         "groups",
			expectedError: "",
		},
		{
			// Scope values are case-sensitive (RFC 6749 section 3.3). This spelling used to be
			// case-folded into offline_access and skipped; it is now some other scope, and not
			// one in resource:permission form (#425).
			name:          "Uppercase OFFLINE_ACCESS is not offline_access",
			scope:         "OFFLINE_ACCESS",
			expectedError: "Invalid scope format: 'OFFLINE_ACCESS'. Scopes must adhere to the resource-identifier:permission-identifier format. For instance: backend-service:create-product.",
		},
		{
			// The authserver resource has no userinfo permission since #449, so an explicit
			// request for it gets the answer any unknown permission gets, not a refusal of its own.
			name:  "authserver:userinfo, a permission the authserver resource no longer has",
			scope: "openid authserver:userinfo",
			mockSetup: func() {
				builtIns := make([]record.Permission, 0, len(builtin.AuthServerPermissionIdentifiers()))
				for i, identifier := range builtin.AuthServerPermissionIdentifiers() {
					builtIns = append(builtIns, record.Permission{ID: int64(40 + i), PermissionIdentifier: identifier, ResourceID: 4})
				}
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, builtin.AuthServerResourceIdentifier).
					Return(&record.Resource{ID: 4, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(4)).Return(builtIns, nil).Once()
			},
			expectedError: "Scope 'authserver:userinfo' is invalid. The resource identified by 'authserver' does not have a permission with identifier 'userinfo'.",
		},
		{
			name:          "Invalid scope format",
			scope:         "invalid:scope:format",
			expectedError: "Invalid scope format: 'invalid:scope:format'. Scopes must adhere to the resource-identifier:permission-identifier format. For instance: backend-service:create-product.",
		},
		{
			name:  "Valid resource:permission scope",
			scope: "resource1:permission1",
			mockSetup: func() {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "resource1").Return(&record.Resource{ID: 1}, nil)
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return([]record.Permission{{PermissionIdentifier: "permission1"}}, nil)
			},
			expectedError: "",
		},
		{
			name:  "Invalid resource",
			scope: "invalid-resource:permission",
			mockSetup: func() {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "invalid-resource").Return(nil, nil)
			},
			expectedError: "Invalid scope: 'invalid-resource:permission'. Could not find a resource with identifier 'invalid-resource'.",
		},
		{
			name:  "Invalid permission",
			scope: "resource1:invalid-permission",
			mockSetup: func() {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "resource1").Return(&record.Resource{ID: 1}, nil)
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return([]record.Permission{{PermissionIdentifier: "valid-permission"}}, nil)
			},
			expectedError: "Scope 'resource1:invalid-permission' is invalid. The resource identified by 'resource1' does not have a permission with identifier 'invalid-permission'.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.mockSetup != nil {
				tt.mockSetup()
			}

			err := validator.ValidateScopes(context.Background(), tt.scope)

			if tt.expectedError == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				var customErr *oauth.ErrorDetail
				require.ErrorAs(t, err, &customErr)
				assert.Equal(t, tt.expectedError, customErr.Description())
			}
		})
	}
}

// A database failure while resolving a scope must propagate as an error (a 500), not be swallowed
// into an invalid_scope denial: the two are indistinguishable to a client reading only the status
// code, and a swallowed error would deny a legitimate authorization request for the duration of a
// database fault. The token endpoint's client credentials arm pins the same property; this is the
// authorize endpoint's, and both now run through one resolver (#124).
func TestValidateScopes_DatabaseFailurePropagates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*datamocks.Database)
	}{
		{
			name: "GetResourceByResourceIdentifier error propagates",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "billing-api").
					Return(nil, errors.New("database is down"))
			},
		},
		{
			name: "GetPermissionsByResourceID error propagates",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "billing-api").
					Return(&record.Resource{ID: 1, ResourceIdentifier: "billing-api"}, nil)
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).
					Return(nil, errors.New("database is down"))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			tc.setup(mockDB)

			err := NewAuthorizeValidator(mockDB).ValidateScopes(context.Background(), "billing-api:read")

			require.EqualError(t, err, "database is down")
			var errorDetail *oauth.ErrorDetail
			isErrorDetail := errors.As(err, &errorDetail)
			assert.False(t, isErrorDetail, "a database failure must not be reported as an OAuth error")
		})
	}
}

// A failed read is returned as an error and never as a refusal. One of the redirect URIs comes
// after the client was read, so it names that client in a *ClientKnownError, its cause preserved;
// one of the client itself names none, so its page is drawn in the default brand (#812).
func TestValidateClientAndRedirectURI_AReadFaultNamesTheClientOnlyOnceItWasRead(t *testing.T) {
	t.Run("the redirect URIs' read failing", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		client := &record.Client{ID: 1, ClientIdentifier: "known-client", Enabled: true}
		readErr := errors.New("redirect URIs read fault")
		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "known-client").Return(client, nil).Once()
		mockDB.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(readErr).Once()

		err := NewAuthorizeValidator(mockDB).ValidateClientAndRedirectURI(context.Background(),
			&ValidateClientAndRedirectURIInput{ClientID: "known-client", RedirectURI: "https://example.com/callback",
				ResponseType: "code"})

		require.ErrorIs(t, err, readErr)
		require.EqualError(t, err, "redirect URIs read fault")
		var clientKnown *ClientKnownError
		require.ErrorAs(t, err, &clientKnown)
		assert.Equal(t, "known-client", clientKnown.ClientID)
		var locErr *i18n.LocalizedError
		assert.NotErrorAs(t, err, &locErr, "a read fault must not be reported as a refusal")
	})

	t.Run("the client's read failing", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		readErr := errors.New("client read fault")
		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "known-client").Return(nil, readErr).Once()

		err := NewAuthorizeValidator(mockDB).ValidateClientAndRedirectURI(context.Background(),
			&ValidateClientAndRedirectURIInput{ClientID: "known-client", RedirectURI: "https://example.com/callback",
				ResponseType: "code"})

		require.ErrorIs(t, err, readErr)
		var clientKnown *ClientKnownError
		assert.NotErrorAs(t, err, &clientKnown, "no client was read, so none is known")
		var locErr *i18n.LocalizedError
		assert.NotErrorAs(t, err, &locErr, "a read fault must not be reported as a refusal")
	})
}

func TestValidateClientAndRedirectURI_MissingClientID(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateClientAndRedirectURIInput{ClientID: "", RedirectURI: "http://example.com"}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.Error(t, err)
	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeClientIDMissing, locErr.Code)
	assert.Equal(t, "The client_id parameter is missing.", locErr.EnglishFallback())
}

func TestValidateClientAndRedirectURI_NonExistentClient(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "non-existent").Return(nil, nil)

	input := ValidateClientAndRedirectURIInput{ClientID: "non-existent", RedirectURI: "http://example.com"}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.Error(t, err)
	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeClientNotFound, locErr.Code)
	assert.Equal(t, "Invalid client_id parameter. The application does not exist.", locErr.EnglishFallback())
}

func TestValidateClientAndRedirectURI_DisabledClient(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "disabled-client").Return(&record.Client{Enabled: false}, nil)

	input := ValidateClientAndRedirectURIInput{ClientID: "disabled-client", RedirectURI: "http://example.com"}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.Error(t, err)
	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeClientDisabled, locErr.Code)
	assert.Equal(t, "Invalid client_id parameter. The application is disabled.", locErr.EnglishFallback())
}

// The code flow's enablement is no longer this layer's question (#573): a client with the flow
// off passes here as long as its identifier is valid and its redirect URI is registered, and
// ValidateRequest refuses it at the redirect URI as unauthorized_client instead. The page keeps
// only RFC 6749 4.1.2.1's answers: a missing or invalid client identifier or redirect URI.
func TestValidateClientAndRedirectURI_TheCodeFlowsEnablementIsNotAskedHere(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	client := &record.Client{
		ID:                       1,
		ClientIdentifier:         "no-auth-code-client",
		Enabled:                  true,
		AuthorizationCodeEnabled: false,
		RedirectURIs: []record.RedirectURI{
			{ClientID: 1, URI: "https://example.com/callback"},
		},
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "no-auth-code-client").Return(client, nil)
	mockDB.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil)

	input := ValidateClientAndRedirectURIInput{ClientID: "no-auth-code-client", RedirectURI: "https://example.com/callback", ResponseType: "code"}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.NoError(t, err)
	mockDB.AssertExpectations(t)
}

func TestValidateClientAndRedirectURI_MissingRedirectURI(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid-client").Return(&record.Client{Enabled: true, AuthorizationCodeEnabled: true}, nil)

	input := ValidateClientAndRedirectURIInput{ClientID: "valid-client", RedirectURI: ""}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.Error(t, err)
	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeRedirectURIMissing, locErr.Code)
	assert.Equal(t, "The redirect_uri parameter is missing.", locErr.EnglishFallback())
}

func TestValidateClientAndRedirectURI_ValidClientAndRedirectURI(t *testing.T) {
	// The exhaustive loopback matching tables live with the helper in authserver/internal/urlmatch. These
	// cases cover only what a pure-function test cannot: that the validator is wired to it,
	// and that the flow gate scoping port flexibility to the code flow holds (#41).
	tests := []struct {
		name         string
		registered   string
		requested    string
		responseType string
	}{
		{
			name:       "exact match",
			registered: "https://example.com",
			requested:  "https://example.com",
		},
		{
			// The insecure-http gate's other side: http on a loopback host is RFC 8252 section
			// 7.3's exception, so a stored one keeps working (#590).
			name:       "http on localhost is accepted",
			registered: "http://localhost:8080/callback",
			requested:  "http://localhost:8080/callback",
		},
		{
			name:         "http loopback accepts any port on a code request",
			registered:   "http://127.0.0.1/cb",
			requested:    "http://127.0.0.1:54321/cb",
			responseType: "code",
		},
		{
			// RFC 6749 section 3.1.2: the endpoint URI "MAY include an
			// 'application/x-www-form-urlencoded' formatted query component". The
			// absolute-URI gate must not read a query as anything else.
			name:       "a query component is permitted",
			registered: "http://127.0.0.1/cb?a=1",
			requested:  "http://127.0.0.1/cb?a=1",
		},
		{
			// KEEP THIS. It is the row that catches the absolute-URI gate overshooting
			// into rejecting a percent-encoded %23, which is an ordinary path character
			// and not a fragment delimiter. Its value is invisible once the predicate is
			// right, which is exactly why it is easy to delete as redundant.
			name:       "a percent-encoded %23 is not a fragment",
			registered: "http://127.0.0.1/cb%23frag",
			requested:  "http://127.0.0.1/cb%23frag",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewAuthorizeValidator(mockDB)

			client := &record.Client{
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
			}
			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid-client").Return(client, nil)
			mockDB.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
				client := args.Get(2).(*record.Client)
				client.RedirectURIs = []record.RedirectURI{{URI: tc.registered}}
			}).Return(nil)

			input := ValidateClientAndRedirectURIInput{
				ClientID:     "valid-client",
				RedirectURI:  tc.requested,
				ResponseType: tc.responseType,
			}
			err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

			assert.NoError(t, err)
		})
	}
}

func TestValidateClientAndRedirectURI_InvalidRedirectURI(t *testing.T) {
	// Two distinct rejections are asserted here, which is why every row carries the exact
	// message it expects rather than the table asserting one string: "not registered" and
	// "not an absolute URI" are different diagnoses, and telling an administrator a URI is
	// not registered when it plainly is sends them looking in the wrong place (#122).
	const notRegistered = "Invalid redirect_uri parameter. The application does not have this redirect URI registered."
	const notAbsolute = "Invalid redirect_uri parameter. The redirect URI must be an absolute URI: a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host."
	const insecureHTTP = "Invalid redirect_uri parameter. The redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost)."

	tests := []struct {
		name         string
		registered   string
		requested    string
		responseType string
		wantMessage  string
	}{
		{
			name:        "unregistered URI",
			registered:  "https://example.com",
			requested:   "https://invalid.com",
			wantMessage: notRegistered,
		},
		{
			// Must differ only in port. Pairing it with an unrelated requested URI would
			// pass even if the scheme and host gates were deleted.
			name:         "port flexibility is not granted to non-loopback hosts",
			registered:   "https://example.com/cb",
			requested:    "https://example.com:8443/cb",
			responseType: "code",
			wantMessage:  notRegistered,
		},
		{
			name:         "implicit, token",
			registered:   "http://127.0.0.1/cb",
			requested:    "http://127.0.0.1:54321/cb",
			responseType: "token",
			wantMessage:  notRegistered,
		},
		{
			name:         "implicit, id_token",
			registered:   "http://127.0.0.1/cb",
			requested:    "http://127.0.0.1:54321/cb",
			responseType: "id_token",
			wantMessage:  notRegistered,
		},
		{
			// Rejected by ValidateRequest later, so this asserts that *this* function does
			// not grant flexibility on a parameter it has not validated.
			name:         "hybrid on an unvalidated parameter",
			registered:   "http://127.0.0.1/cb",
			requested:    "http://127.0.0.1:54321/cb",
			responseType: "code token",
			wantMessage:  notRegistered,
		},
		{
			// ValidateRequest refuses "code foo" and "code code" since #244, but it runs after
			// this function, so IsCodeOnly is what stands between them and port flexibility
			// here, and the rows keep asserting that and not the later refusal.
			name:         "unrecognised token alongside code",
			registered:   "http://127.0.0.1/cb",
			requested:    "http://127.0.0.1:54321/cb",
			responseType: "code foo",
			wantMessage:  notRegistered,
		},
		{
			name:         "duplicate code token",
			registered:   "http://127.0.0.1/cb",
			requested:    "http://127.0.0.1:54321/cb",
			responseType: "code code",
			wantMessage:  notRegistered,
		},

		// The absolute-URI gate (#122). EVERY ROW BELOW REGISTERS THE VALUE IT REQUESTS,
		// and that is the whole difficulty of this seam: pairing a legitimate registered
		// URI with a hostile requested one produces a case the not-registered branch
		// refuses anyway, so it would pass with the gate deleted and prove nothing. These
		// rows are refusable only by the gate.
		//
		// The exhaustive table for the predicate lives in authserver/internal/urlmatch. These are the thin
		// proof that this validator consults it, one row per rule the gate enforces.
		{
			name:        "scheme-relative, the reported shape",
			registered:  "//evil.example/cb",
			requested:   "//evil.example/cb",
			wantMessage: notAbsolute,
		},
		{
			name:        "path-absolute with no scheme",
			registered:  "/relative/cb",
			requested:   "/relative/cb",
			wantMessage: notAbsolute,
		},
		{
			// Carries a scheme, so it catches an implementation that only tests for one.
			name:        "fragment",
			registered:  "http://127.0.0.1/cb#frag",
			requested:   "http://127.0.0.1/cb#frag",
			wantMessage: notAbsolute,
		},
		{
			// Varies from the accepted "http://127.0.0.1/cb" by the fragment delimiter
			// alone. url.URL.Fragment is "" for both, so this is the row that fails an
			// implementation testing the parsed fragment instead of the raw string.
			name:        "bare trailing fragment delimiter",
			registered:  "http://127.0.0.1/cb#",
			requested:   "http://127.0.0.1/cb#",
			wantMessage: notAbsolute,
		},
		{
			// Decision 8's sharpest member. This IS a valid RFC 3986 absolute-URI, so the
			// grammar rule accepts it and only the empty-host rule refuses it: Go parses
			// it with no host and a browser resolves the emitted Location to
			// evil.example, on a production https deployment. This row is what proves the
			// validator inherits the host rule and not merely the grammar one.
			name:        "https with an empty authority",
			registered:  "https:///evil.example/cb",
			requested:   "https:///evil.example/cb",
			wantMessage: notAbsolute,
		},
		{
			// The single-slash shape, and also the configuration this change knowingly
			// breaks: on an https deployment a browser resolves it to the named host, so
			// it delivers codes today over cleartext.
			name:        "http path-absolute with an empty authority",
			registered:  "http:/evil.example/cb",
			requested:   "http:/evil.example/cb",
			wantMessage: notAbsolute,
		},
		{
			// RFC 9110 sections 4.2.1-4.2.2 require a non-empty host identifier on http and https
			// URIs. Even if a port-only row was stored earlier, sign-in refuses it rather than
			// matching or redirecting to it.
			name:        "stored https with a port and no hostname",
			registered:  "https://:443/return",
			requested:   "https://:443/return",
			wantMessage: notAbsolute,
		},
		{
			name:        "stored https with a bare port colon and no hostname",
			registered:  "https://:/return",
			requested:   "https://:/return",
			wantMessage: notAbsolute,
		},
		{
			name:        "stored http with a port and no hostname fails host check before loopback",
			registered:  "http://:80/return",
			requested:   "http://:80/return",
			wantMessage: notAbsolute,
		},

		// The insecure-http gate (#590). RFC 9700 section 2.6: authorization responses "MUST NOT
		// be transmitted over unencrypted network connections", RFC 8252 section 7.3's loopback
		// exception aside. As with the absolute-URI rows, each registers what it requests, so
		// only the gate can refuse it: a row stored before intake began refusing the shape.
		{
			name:        "plain http off loopback, registered",
			registered:  "http://app.example.com/callback",
			requested:   "http://app.example.com/callback",
			wantMessage: insecureHTTP,
		},
		{
			// The parse lower-cases the scheme, so the rule cannot be dodged by its case.
			name:        "plain http with an uppercase scheme",
			registered:  "HTTP://app.example.com/callback",
			requested:   "HTTP://app.example.com/callback",
			wantMessage: insecureHTTP,
		},
		{
			// The prefix-match bug the shared loopback test exists to avoid.
			name:        "a host that only begins with localhost",
			registered:  "http://localhost.attacker.com/callback",
			requested:   "http://localhost.attacker.com/callback",
			wantMessage: insecureHTTP,
		},
		{
			// On a code request, where loopback port flexibility would apply: a non-loopback host
			// gets none of it, and is still refused for its scheme.
			name:         "plain http off loopback on a code request",
			registered:   "http://192.168.1.50:8080/callback",
			requested:    "http://192.168.1.50:8080/callback",
			responseType: "code",
			wantMessage:  insecureHTTP,
		},
		{
			// The gate runs before the registered list is read, so an unregistered plain-http
			// URI is named for its scheme rather than called unregistered.
			name:        "plain http off loopback, not registered",
			registered:  "https://app.example.com/callback",
			requested:   "http://app.example.com/callback",
			wantMessage: insecureHTTP,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewAuthorizeValidator(mockDB)

			client := &record.Client{
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
			}
			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid-client").Return(client, nil)
			// Maybe, not a mandatory expectation. datamocks.NewDatabase registers
			// AssertExpectations on cleanup, and the absolute-URI gate short-circuits
			// before this load, so a mandatory expectation would fail every gate row for
			// the wrong reason.
			//
			// This does not weaken those rows. With the gate deleted the load does happen,
			// the registered value matches the requested one exactly, no error comes back,
			// and require.Error below fails. Verified by mutation.
			mockDB.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
				client := args.Get(2).(*record.Client)
				client.RedirectURIs = []record.RedirectURI{{URI: tc.registered}}
			}).Return(nil).Maybe()

			input := ValidateClientAndRedirectURIInput{
				ClientID:     "valid-client",
				RedirectURI:  tc.requested,
				ResponseType: tc.responseType,
			}
			err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

			// require, not assert: on a regression err is nil, and the type assertion
			// below would panic and take the remaining rows down with it.
			require.Error(t, err)
			var locErr *i18n.LocalizedError
			ok := errors.As(err, &locErr)
			require.True(t, ok)

			// The code and the sentence are asserted together because only the catalog
			// entry ties them, and the handler keys off the code while the page shows the
			// sentence. A row whose code says "not registered" and whose text says "not
			// absolute" is the #122 diagnosis-swap this table exists to refuse, and after
			// #213 that swap can happen in the catalog rather than in the validator.
			wantCode := errcode.AuthorizeRedirectURINotRegistered
			switch tc.wantMessage {
			case notAbsolute:
				wantCode = errcode.AuthorizeRedirectURINotAbsolute
			case insecureHTTP:
				wantCode = errcode.AuthorizeRedirectURIInsecureHTTP
			}
			assert.Equal(t, wantCode, locErr.Code)
			assert.Equal(t, tc.wantMessage, locErr.EnglishFallback())
		})
	}
}

// The insecure-http refusal writes a Warn record naming the client and never the URI (#590, #159):
// the identifier is a bounded stored value, and the requested URI is unbounded input the operator
// reads off the client's page instead. It is also refused before the registered list is read, as
// the absolute-URI gate is, so the mock carries no ClientLoadRedirectURIs expectation and a read
// fails the case.
func TestValidateClientAndRedirectURI_InsecureHTTPIsLoggedByClientBeforeAnyRead(t *testing.T) {
	const requested = "http://app.example.com/callback?marker=do-not-log"

	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)
	client := &record.Client{ClientIdentifier: "legacy-http-client", Enabled: true, AuthorizationCodeEnabled: true}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "legacy-http-client").Return(client, nil)

	logs := logtest.CaptureSlog(t)
	err := validator.ValidateClientAndRedirectURI(context.Background(), &ValidateClientAndRedirectURIInput{
		ClientID: "legacy-http-client", RedirectURI: requested, ResponseType: "code",
	})

	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeRedirectURIInsecureHTTP, locErr.Code)

	var warnings []logtest.CapturedRecord
	for _, rec := range logs.Records() {
		if rec.Level == slog.LevelWarn {
			warnings = append(warnings, rec)
		}
	}
	require.Len(t, warnings, 1, "one Warn record for the refusal")
	assert.Contains(t, warnings[0].Message, "plain http")
	assert.Equal(t, "legacy-http-client", warnings[0].Attrs["client_identifier"])
	assert.NotContains(t, logs.Text(), "do-not-log", "the requested URI is never logged")
	mockDB.AssertNotCalled(t, "ClientLoadRedirectURIs", mock.Anything, mock.Anything, mock.Anything)
}

func TestValidateRequest_InvalidResponseType(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "invalid_type",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            "valid_challenge",
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "The authorization server does not support this response_type. Supported values: code, token, id_token, id_token token.", customErr.Description())
}

func TestValidateRequest_ImplicitFlowNotEnabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "token",
		ImplicitGrantEnabled:     false,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Contains(t, customErr.Description(), "The client is not authorized to use the implicit grant type.")
	assert.Contains(t, customErr.Description(), "admin console")
}

// A client that requires DPoP is refused the response types that return an access token, "token" and
// "id_token token", with unauthorized_client (RFC 6749 section 4.2.2.1: "not authorized to request an
// access token using this method"): an implicit access token leaves in the redirect, with no token
// request and so no proof, and would be a plain Bearer token (#42 decision 13). "id_token" alone and
// "code" return no access token, and keep their usual rules; a client not requiring DPoP is answered
// as before.
func TestValidateRequest_AClientRequiringDPoPIsRefusedImplicitAccessTokens(t *testing.T) {
	for _, tc := range []struct {
		responseType string
		requiresDPoP bool
		refused      bool
	}{
		{"token", true, true},
		{"id_token token", true, true},
		{"token id_token", true, true},
		{"id_token", true, false},
		{"code", true, false},
		{"token", false, false},
		{"id_token token", false, false},
	} {
		t.Run(fmt.Sprintf("%s, requires DPoP %v", tc.responseType, tc.requiresDPoP), func(t *testing.T) {
			validator := NewAuthorizeValidator(datamocks.NewDatabase(t))

			err := validator.ValidateRequest(&ValidateRequestInput{
				ResponseType:             tc.responseType,
				AuthorizationCodeEnabled: true,
				ImplicitGrantEnabled:     true,
				DPoPBoundAccessTokens:    tc.requiresDPoP,
				Scope:                    "openid",
				Nonce:                    "the-nonce",
			})

			if !tc.refused {
				require.NoError(t, err)
				return
			}
			var customErr *oauth.ErrorDetail
			require.ErrorAs(t, err, &customErr)
			assert.Equal(t, "unauthorized_client", customErr.Code())
			assert.Equal(t, http.StatusBadRequest, customErr.HTTPStatus())
			assert.Equal(t, "This client requires DPoP for its access tokens, so it can't receive one through the "+
				"implicit grant. Use the authorization code flow with PKCE instead.", customErr.Description())
			assert.Equal(t, ImplicitDPoPRequiredErrorMsg, customErr.Description(), "the message issuance gives too")
		})
	}

	// The implicit grant switched off is still answered first, with its own description.
	err := NewAuthorizeValidator(datamocks.NewDatabase(t)).ValidateRequest(&ValidateRequestInput{
		ResponseType: "token", AuthorizationCodeEnabled: true, DPoPBoundAccessTokens: true,
	})
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, ImplicitNotAuthorizedErrorMsg, customErr.Description())
}

// The code flow's own question, asked beside the implicit one since #573: a client whose code
// flow is off is answered unauthorized_client with the description the token endpoint and
// issuance give for the same condition, so the client hears one answer wherever it asks (#197).
func TestValidateRequest_TheCodeFlowsEnablement(t *testing.T) {
	for name, tc := range map[string]struct {
		responseType             string
		authorizationCodeEnabled bool
		implicitGrantEnabled     bool
		wantErr                  bool
	}{
		"a code request against a client with the flow off is refused as unauthorized_client": {"code", false, false, true},
		"a code request against a client with the flow on passes":                             {"code", true, false, false},
		"the question is not asked of the implicit flow":                                      {"token", false, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewAuthorizeValidator(mockDB)

			input := ValidateRequestInput{
				ResponseType:             tc.responseType,
				AuthorizationCodeEnabled: tc.authorizationCodeEnabled,
				ImplicitGrantEnabled:     tc.implicitGrantEnabled,
			}
			err := validator.ValidateRequest(&input)

			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			var customErr *oauth.ErrorDetail
			require.ErrorAs(t, err, &customErr)
			assert.Equal(t, "unauthorized_client", customErr.Code())
			assert.Equal(t, AuthorizationCodeNotSupportedErrorMsg, customErr.Description())
		})
	}
}

func TestValidateRequest_InvalidCodeChallengeMethod(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional but provided, invalid method should be rejected
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "plain",
		CodeChallenge:            "valid_challenge",
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "Invalid code_challenge_method. Only 'S256' is supported.", customErr.Description())
}

func TestValidateRequest_InvalidCodeChallengeMethod_PKCERequired(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is required, missing or invalid method should show different message
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "plain",
		CodeChallenge:            "valid_challenge",
		PKCERequired:             true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "PKCE is required. Ensure code_challenge_method is set to 'S256'.", customErr.Description())
}

func TestValidateRequest_CodeChallengeTooShort(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional but provided, invalid challenge length should be rejected
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            "short",
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, challengeRefusedOffered, customErr.Description())
}

func TestValidateRequest_CodeChallengeTooShort_PKCERequired(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is required, invalid challenge length shows different message
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            "short",
		PKCERequired:             true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, challengeRefusedRequired, customErr.Description())
}

func TestValidateRequest_CodeChallengeTooLong(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional but provided, invalid challenge length should be rejected
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            string(make([]byte, 129)),
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, challengeRefusedOffered, customErr.Description())
}

func TestValidateRequest_CodeChallengeTooLong_PKCERequired(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is required, invalid challenge length shows different message
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            string(make([]byte, 129)),
		PKCERequired:             true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, challengeRefusedRequired, customErr.Description())
}

func TestValidateRequest_InvalidResponseMode(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "invalid_mode",
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "Invalid response_mode parameter. Supported values are: query, fragment, form_post.", customErr.Description())
}

// IsSupportedResponseMode is the single definition of the set, and it has two callers that must
// agree: ValidateRequest above, and the authorize handler, which answers an unsupported value with
// a local 400 instead of a redirect (#213 decision 11). The table lives here, with the set, so
// neither caller re-tests the rule.
func TestIsSupportedResponseMode(t *testing.T) {
	// Absence is supported rather than merely tolerated: response_mode is OPTIONAL, and a request
	// that omits it takes the default for its response type. A predicate that answered false here
	// would make the handler refuse almost every authorization request this server receives.
	assert.True(t, IsSupportedResponseMode(""), "an absent response_mode selects the default")

	for _, mode := range []string{"query", "fragment", "form_post"} {
		assert.True(t, IsSupportedResponseMode(mode), "%q is implemented and must be accepted", mode)
	}

	// jwt, query.jwt and friends are JARM (RFC 9101 family) modes this server does not implement,
	// and they are what a real client is most likely to ask for by mistake. The rest cover the
	// shapes a typo takes: wrong case, whitespace, a value that merely contains a supported one.
	for _, mode := range []string{
		"invalid_mode", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt",
		"QUERY", "Fragment", "form-post", "formpost", " query", "query ", "query fragment", "web_message",
	} {
		assert.False(t, IsSupportedResponseMode(mode), "%q is not implemented and must be refused", mode)
	}
}

// SupportedResponseModes is discovery's response_modes_supported. Pinned literally and in order,
// and each value must be one IsSupportedResponseMode accepts, so the document cannot advertise a
// mode the endpoint refuses (#437).
func TestSupportedResponseModes(t *testing.T) {
	modes := SupportedResponseModes()
	assert.Equal(t, []string{"query", "fragment", "form_post"}, modes)
	for _, mode := range modes {
		assert.True(t, IsSupportedResponseMode(mode), "%q is advertised and must be accepted", mode)
	}

	// A caller overwriting the returned slice must not reach the set the validator reads.
	modes[0] = "jwt"
	assert.False(t, IsSupportedResponseMode("jwt"))
	assert.True(t, IsSupportedResponseMode("query"))
}

// SupportedResponseTypes is discovery's response_types_supported. Every value is advertised
// whatever the implicit switch says (#437); each must pass ValidateRequest for a client allowed
// the implicit grant, and the description of unsupported_response_type lists the same values.
func TestSupportedResponseTypes(t *testing.T) {
	types := SupportedResponseTypes()
	assert.Equal(t, []string{"code", "token", "id_token", "id_token token"}, types)

	validator := NewAuthorizeValidator(datamocks.NewDatabase(t))
	for _, responseType := range types {
		input := ValidateRequestInput{
			AuthorizationCodeEnabled: true,
			ResponseType:             responseType,
			ImplicitGrantEnabled:     true,
			Scope:                    "openid",
			Nonce:                    "test-nonce-123",
			CodeChallengeMethod:      "S256",
			CodeChallenge:            rfc7636Challenge,
		}
		require.NoError(t, validator.ValidateRequest(&input), "%q is advertised and must be accepted", responseType)
	}

	types[0] = "tampered"
	assert.Equal(t, "code", SupportedResponseTypes()[0])
}

func TestValidateRequest_ValidInput(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "query",
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

// TestValidateRequest_MaxAge pins that the validator consults oidc.ParseMaxAge, whose table owns
// every shape: an accepted value passes, a refused one answers invalid_request with the one
// description, and nothing else about the request decides it (#243).
func TestValidateRequest_MaxAge(t *testing.T) {
	validator := NewAuthorizeValidator(datamocks.NewDatabase(t))
	inputWith := func(maxAge string) *ValidateRequestInput {
		return &ValidateRequestInput{
			AuthorizationCodeEnabled: true,
			ResponseType:             "code",
			CodeChallengeMethod:      "S256",
			CodeChallenge:            rfc7636Challenge,
			ResponseMode:             "query",
			MaxAge:                   maxAge,
		}
	}

	for _, accepted := range []string{"", "0", "3600", "9999999999999999999999"} {
		require.NoError(t, validator.ValidateRequest(inputWith(accepted)), "max_age=%q must be accepted", accepted)
	}

	for _, refused := range []string{"abc", "-1", "+5", " 5", "1.5"} {
		err := validator.ValidateRequest(inputWith(refused))
		var customErr *oauth.ErrorDetail
		require.ErrorAs(t, err, &customErr, "max_age=%q must be refused", refused)
		assert.Equal(t, "invalid_request", customErr.Code())
		assert.Equal(t, "The max_age parameter must be a non-negative integer.", customErr.Description())
		assert.Equal(t, http.StatusBadRequest, customErr.HTTPStatus())
	}
}

func TestValidateScopes_MultipleScopesInSingleRequest(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "resource1").Return(&record.Resource{ID: 1}, nil)
	mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return([]record.Permission{{PermissionIdentifier: "permission1"}}, nil)
	mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "resource2").Return(&record.Resource{ID: 2}, nil)
	mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(2)).Return([]record.Permission{{PermissionIdentifier: "permission2"}}, nil)

	scope := "openid profile resource1:permission1 resource2:permission2"
	err := validator.ValidateScopes(context.Background(), scope)

	assert.NoError(t, err)
}

// RFC 6749 3.3's grammar is one space between each two scopes and none at either end, so a scope
// padded or doubled with spaces is refused as malformed before any lookup: the strict database has
// nothing registered, and reaching it fails the case. It used to be accepted as the scopes inside
// (#244).
func TestValidateScopes_WithLeadingAndTrailingSpaces(t *testing.T) {
	for _, scope := range []string{
		"  openid  profile  resource1:permission1  ",
		" openid", "openid ", "openid  profile", " ", "   ",
	} {
		t.Run(scope, func(t *testing.T) {
			validator := NewAuthorizeValidator(datamocks.NewDatabase(t))

			err := validator.ValidateScopes(context.Background(), scope)

			var detail *oauth.ErrorDetail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, "invalid_scope", detail.Code())
			assert.Equal(t, malformedText("scope"), detail.Description())
			assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
		})
	}
}

func TestValidateClientAndRedirectURI_ExtremelyLongClientID(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	longClientID := strings.Repeat("a", 1000)
	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, longClientID).Return(nil, nil)

	input := ValidateClientAndRedirectURIInput{ClientID: longClientID, RedirectURI: "http://example.com"}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.Error(t, err)
	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeClientNotFound, locErr.Code)
	assert.Equal(t, "Invalid client_id parameter. The application does not exist.", locErr.EnglishFallback())
}

func TestValidateClientAndRedirectURI_ExtremelyLongRedirectURI(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	client := &record.Client{
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "valid-client").Return(client, nil)
	mockDB.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
		client := args.Get(2).(*record.Client)
		client.RedirectURIs = []record.RedirectURI{{URI: "https://example.com"}}
	}).Return(nil)

	longRedirectURI := "https://example.com/" + strings.Repeat("a", 2000)
	input := ValidateClientAndRedirectURIInput{ClientID: "valid-client", RedirectURI: longRedirectURI}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.Error(t, err)
	var locErr *i18n.LocalizedError
	require.ErrorAs(t, err, &locErr)
	assert.Equal(t, errcode.AuthorizeRedirectURINotRegistered, locErr.Code)
	assert.Equal(t, "Invalid redirect_uri parameter. The application does not have this redirect URI registered.", locErr.EnglishFallback())
}

func TestValidateRequest_EmptyResponseMode(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "",
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateScopes_MaximumNumberOfScopes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// Assuming a theoretical maximum of 100 scopes. The names are short so the whole scope stays
	// under record.ScopeMaxBytes; the bound has its own cases in parameter_bounds_test.go (#437).
	scopes := make([]string, 100)
	for i := 0; i < 100; i++ {
		resourceName := fmt.Sprintf("r%d", i)
		permissionName := fmt.Sprintf("p%d", i)
		scopes[i] = fmt.Sprintf("%s:%s", resourceName, permissionName)

		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, resourceName).Return(&record.Resource{ID: int64(i)}, nil)
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(i)).Return([]record.Permission{{PermissionIdentifier: permissionName}}, nil)
	}

	scope := strings.Join(scopes, " ")
	err := validator.ValidateScopes(context.Background(), scope)

	assert.NoError(t, err)
}

// ============================================================================
// PKCE Optional Tests - Testing the optional PKCE behavior
// ============================================================================

func TestValidateRequest_PKCEOptional_NoPKCEParams_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional and no PKCE params provided, should succeed
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "",
		CodeChallenge:            "",
		ResponseMode:             "query",
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_PKCEOptional_ValidPKCEParams_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional and valid PKCE params provided, should succeed
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "query",
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_PKCEOptional_OnlyCodeChallenge_Fails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional but only code_challenge is provided (partial PKCE),
	// should fail because pkceProvided is true but method is invalid
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "query",
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "Invalid code_challenge_method. Only 'S256' is supported.", customErr.Description())
}

func TestValidateRequest_PKCEOptional_OnlyCodeChallengeMethod_Fails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is optional but only code_challenge_method is provided (partial PKCE),
	// should fail because pkceProvided is true but challenge is missing/invalid
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            "",
		ResponseMode:             "query",
		PKCERequired:             false,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, challengeRefusedOffered, customErr.Description())
}

func TestValidateRequest_PKCERequired_NoPKCEParams_Fails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is required and no PKCE params provided, should fail
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "",
		CodeChallenge:            "",
		ResponseMode:             "query",
		PKCERequired:             true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "PKCE is required. Ensure code_challenge_method is set to 'S256'.", customErr.Description())
}

func TestValidateRequest_PKCERequired_ValidPKCEParams_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// When PKCE is required and valid PKCE params provided, should succeed
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "query",
		PKCERequired:             true,
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ValidResponseModes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	validModes := []string{"query", "fragment", "form_post"}

	for _, mode := range validModes {
		t.Run(fmt.Sprintf("ResponseMode_%s", mode), func(t *testing.T) {
			input := ValidateRequestInput{
				AuthorizationCodeEnabled: true,
				ResponseType:             "code",
				CodeChallengeMethod:      "S256",
				CodeChallenge:            rfc7636Challenge,
				ResponseMode:             mode,
				PKCERequired:             false,
			}
			err := validator.ValidateRequest(&input)

			assert.NoError(t, err)
		})
	}
}

// ============================================================================
// Implicit Flow Tests
// ============================================================================

func TestValidateRequest_ImplicitFlow_ResponseTypeToken_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ImplicitFlow_ResponseTypeIDToken_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "id_token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		Nonce:                    "test-nonce-123",
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ImplicitFlow_ResponseTypeIDTokenToken_Success(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "id_token token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		Nonce:                    "test-nonce-123",
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ImplicitFlow_ResponseTypeTokenIDToken_OrderIndependent(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// Test that "token id_token" works the same as "id_token token"
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "token id_token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		Nonce:                    "test-nonce-123",
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ImplicitFlow_IDToken_RequiresOpenIDScope(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "id_token",
		ImplicitGrantEnabled:     true,
		Scope:                    "profile email", // Missing "openid" scope
		Nonce:                    "test-nonce-123",
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "The 'openid' scope is required when requesting an id_token.", customErr.Description())
}

func TestValidateRequest_ImplicitFlow_IDTokenToken_RequiresOpenIDScope(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "id_token token",
		ImplicitGrantEnabled:     true,
		Scope:                    "profile", // Missing "openid" scope
		Nonce:                    "test-nonce-123",
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "The 'openid' scope is required when requesting an id_token.", customErr.Description())
}

func TestValidateRequest_ImplicitFlow_IDToken_RequiresNonce(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "id_token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		Nonce:                    "", // Missing nonce
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "The 'nonce' parameter is required for implicit flow when requesting an id_token.", customErr.Description())
}

func TestValidateRequest_ImplicitFlow_IDTokenToken_RequiresNonce(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "id_token token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		Nonce:                    "", // Missing nonce
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "The 'nonce' parameter is required for implicit flow when requesting an id_token.", customErr.Description())
}

func TestValidateRequest_ImplicitFlow_Token_DoesNotRequireNonce(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// response_type=token does NOT require nonce (only id_token does)
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		Nonce:                    "", // No nonce - should still work for token-only
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ImplicitFlow_NoPKCERequired(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// Implicit flow should NOT require PKCE (PKCE is for authorization code flow only)
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "token",
		ImplicitGrantEnabled:     true,
		Scope:                    "openid",
		PKCERequired:             true, // Even if PKCE is "required", it shouldn't affect implicit flow
		// No CodeChallenge or CodeChallengeMethod provided
	}
	err := validator.ValidateRequest(&input)

	assert.NoError(t, err)
}

func TestValidateRequest_ImplicitFlow_ClientNotEnabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	testCases := []struct {
		name         string
		responseType string
	}{
		{"token", "token"},
		{"id_token", "id_token"},
		{"id_token token", "id_token token"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			input := ValidateRequestInput{
				AuthorizationCodeEnabled: true,
				ResponseType:             tc.responseType,
				ImplicitGrantEnabled:     false,
				Scope:                    "openid",
				Nonce:                    "test-nonce",
			}
			err := validator.ValidateRequest(&input)

			require.Error(t, err)
			var customErr *oauth.ErrorDetail
			require.ErrorAs(t, err, &customErr)
			assert.Equal(t, "unauthorized_client", customErr.Code())
			assert.Contains(t, customErr.Description(), "The client is not authorized to use the implicit grant type.")
			assert.Contains(t, customErr.Description(), "admin console")
		})
	}
}

func TestValidateRequest_UnsupportedResponseTypeCombination_CodeToken(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// "code token" is a hybrid flow - not supported
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code token",
		ImplicitGrantEnabled:     true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "unsupported_response_type", customErr.Code())
	assert.Contains(t, customErr.Description(), "Supported values: code, token, id_token, id_token token")
}

func TestValidateRequest_UnsupportedResponseTypeCombination_CodeIDToken(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// "code id_token" is a hybrid flow - not supported
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code id_token",
		ImplicitGrantEnabled:     true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "unsupported_response_type", customErr.Code())
}

func TestValidateRequest_UnsupportedResponseTypeCombination_CodeIDTokenToken(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// "code id_token token" is a hybrid flow - not supported
	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code id_token token",
		ImplicitGrantEnabled:     true,
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "unsupported_response_type", customErr.Code())
}

func TestValidateRequest_MissingResponseType(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	input := ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "",
	}
	err := validator.ValidateRequest(&input)

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "The response_type parameter is missing.", customErr.Description())
}

func TestValidateRequest_AllSupportedResponseTypes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	testCases := []struct {
		name           string
		responseType   string
		isImplicitFlow bool
		requiresNonce  bool
	}{
		{"code", "code", false, false},
		{"token", "token", true, false},
		{"id_token", "id_token", true, true},
		{"id_token token", "id_token token", true, true},
		{"token id_token", "token id_token", true, true}, // Order independence
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			input := ValidateRequestInput{
				AuthorizationCodeEnabled: true,
				ResponseType:             tc.responseType,
				ImplicitGrantEnabled:     true,
				Scope:                    "openid",
				Nonce:                    "test-nonce",
			}
			if !tc.isImplicitFlow {
				// For code flow, provide PKCE
				input.CodeChallengeMethod = "S256"
				input.CodeChallenge = rfc7636Challenge
			}

			err := validator.ValidateRequest(&input)
			assert.NoError(t, err, "response_type=%s should be valid", tc.responseType)
		})
	}
}

func TestValidateClientAndRedirectURI_ImplicitFlow_DoesNotRequireAuthCodeEnabled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	client := &record.Client{
		ID:                       1,
		ClientIdentifier:         "implicit-only-client",
		Enabled:                  true,
		AuthorizationCodeEnabled: false, // Auth code disabled
		RedirectURIs: []record.RedirectURI{
			{ClientID: 1, URI: "https://example.com/callback"},
		},
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "implicit-only-client").Return(client, nil)
	mockDB.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil)

	// For implicit flow, AuthorizationCodeEnabled is not required
	input := ValidateClientAndRedirectURIInput{
		ClientID:     "implicit-only-client",
		RedirectURI:  "https://example.com/callback",
		ResponseType: "token", // Implicit flow
	}
	err := validator.ValidateClientAndRedirectURI(context.Background(), &input)

	require.NoError(t, err)
	mockDB.AssertExpectations(t)
}

// ============================================================================
// ValidatePrompt Tests - OIDC prompt parameter validation
// ============================================================================

func TestValidatePrompt_EmptyString(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("")

	require.NoError(t, err)
	assert.Empty(t, result)
}

// A prompt of spaces alone was trimmed and read as absent; it is malformed (#244).
func TestValidatePrompt_WhitespaceOnly(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("   ")

	assertPromptMalformed(t, result, err)
}

// assertPromptMalformed requires ValidatePrompt's refusal of a prompt whose spaces the grammar does
// not allow.
func assertPromptMalformed(t *testing.T, result string, err error) {
	t.Helper()
	var detail *oauth.ErrorDetail
	require.ErrorAs(t, err, &detail)
	assert.Equal(t, "invalid_request", detail.Code())
	assert.Equal(t, malformedText("prompt"), detail.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_SingleValue_None(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("none")

	require.NoError(t, err)
	assert.Equal(t, "none", result)
}

func TestValidatePrompt_SingleValue_Login(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("login")

	require.NoError(t, err)
	assert.Equal(t, "login", result)
}

func TestValidatePrompt_SingleValue_Consent(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("consent")

	require.NoError(t, err)
	assert.Equal(t, "consent", result)
}

func TestValidatePrompt_MultipleValues_LoginConsent(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("login consent")

	require.NoError(t, err)
	assert.Equal(t, "login consent", result)
}

// A run of spaces between two values used to be collapsed; it is malformed (#244).
// TestValidatePrompt_MultipleValues_LoginConsent is the single-space control.
func TestValidatePrompt_MultipleSpaces(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("login  consent")

	assertPromptMalformed(t, result, err)
}

// Spaces around a value used to be trimmed; they are malformed (#244).
// TestValidatePrompt_SingleValue_Login is the control.
func TestValidatePrompt_LeadingTrailingSpaces(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	for _, prompt := range []string{"  login  ", " login", "login "} {
		result, err := validator.ValidatePrompt(prompt)

		assertPromptMalformed(t, result, err)
	}
}

func TestValidatePrompt_Duplicates(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("login login")

	require.NoError(t, err)
	assert.Equal(t, "login", result)
}

func TestValidatePrompt_DuplicatesWithMultiple(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("login consent login")

	require.NoError(t, err)
	assert.Equal(t, "login consent", result)
}

func TestValidatePrompt_InvalidValue(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("foo")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "Invalid prompt value: foo", customErr.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_CaseSensitive_Uppercase(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("LOGIN")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "Invalid prompt value: LOGIN", customErr.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_CaseSensitive_MixedCase(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("Login")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "Invalid prompt value: Login", customErr.Description())
	assert.Empty(t, result)
}

// select_account is a value the specification defines and this server cannot honour, so it is
// answered account_selection_required and not as an unknown value (#244). The combinations are in
// authorize_request_syntax_test.go.
func TestValidatePrompt_SelectAccountIsKnownButNotSupported(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("select_account")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "account_selection_required", customErr.Code())
	assert.Equal(t, "prompt=select_account is not supported: the authorization server cannot ask the end user to select an account.", customErr.Description())
	assert.Equal(t, http.StatusBadRequest, customErr.HTTPStatus())
	assert.Empty(t, result)
}

func TestValidatePrompt_ConflictNoneWithLogin(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("none login")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "prompt=none cannot be combined with other values", customErr.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_ConflictNoneWithConsent(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("none consent")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "prompt=none cannot be combined with other values", customErr.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_ConflictNoneWithLoginConsent(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("none login consent")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "prompt=none cannot be combined with other values", customErr.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_ConflictLoginNone_OrderMatters(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	// Order shouldn't matter for conflict detection
	result, err := validator.ValidatePrompt("login none")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "prompt=none cannot be combined with other values", customErr.Description())
	assert.Empty(t, result)
}

func TestValidatePrompt_InvalidValueInCombination(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	result, err := validator.ValidatePrompt("login foo")

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "invalid_request", customErr.Code())
	assert.Equal(t, "Invalid prompt value: foo", customErr.Description())
	assert.Empty(t, result)
}

func TestValidateUnsupportedRequestParameters_HasRequest(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	err := validator.ValidateUnsupportedRequestParameters(&ValidateUnsupportedRequestParametersInput{
		HasRequest: true,
	})

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "request_not_supported", customErr.Code())
	assert.Equal(t, "The request parameter is not supported.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
}

func TestValidateUnsupportedRequestParameters_HasRequestURI(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	err := validator.ValidateUnsupportedRequestParameters(&ValidateUnsupportedRequestParametersInput{
		HasRequestURI: true,
	})

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "request_uri_not_supported", customErr.Code())
	assert.Equal(t, "The request_uri parameter is not supported.", customErr.Description())
	assert.Equal(t, 400, customErr.HTTPStatus())
}

func TestValidateUnsupportedRequestParameters_BothFalse(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	err := validator.ValidateUnsupportedRequestParameters(&ValidateUnsupportedRequestParametersInput{})

	assert.NoError(t, err)
}

func TestValidateUnsupportedRequestParameters_BothTrue_RequestWins(t *testing.T) {
	// When both parameters are present, request_not_supported is returned (checked first).
	mockDB := datamocks.NewDatabase(t)
	validator := NewAuthorizeValidator(mockDB)

	err := validator.ValidateUnsupportedRequestParameters(&ValidateUnsupportedRequestParametersInput{
		HasRequest:    true,
		HasRequestURI: true,
	})

	require.Error(t, err)
	var customErr *oauth.ErrorDetail
	require.ErrorAs(t, err, &customErr)
	assert.Equal(t, "request_not_supported", customErr.Code())
}
