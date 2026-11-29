package protocolvalidation

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	protocolvalidationmocks "github.com/leodip/goiabada/authserver/internal/protocolvalidation/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// TestValidateTokenRequest_ScopeSyntax pins where the token request's scope is judged and
// normalized: in the validator, once the client has authenticated and grant_type is accepted, and
// before the grant's own method reads it (#905 decisions 2 and 4). The handler hands the scope over
// as the request gave it.
//
// A scope that is not well formed, one space between each two values and none at either end (RFC
// 6749 section 3.3), is refused with ErrMalformedScope on each grant that reads the scope (#244), a
// scope of spaces alone included, so that it is not taken for an omitted one: on the client
// credentials grant an omitted scope asks for everything the client holds. A well-formed one
// reaches the grant normalized by oidc.NormalizeScope, whose own table pins the rule; the rows here
// are the validator's, the consumer's (#116). The authorization code grant never reads the scope,
// so a malformed one is ignored there rather than break a valid exchange.
//
// The client is public with every flow off, so each grant's first check refuses it and the scope it
// was handed is what the input holds afterwards: the scope the audit of a refusal reads.
func TestValidateTokenRequest_ScopeSyntax(t *testing.T) {
	grantOff := map[oidc.GrantType]wantRefusal{
		oidc.GrantTypeClientCredentials: {code: "unauthorized_client", status: 400,
			description: "The client associated with the provided client_id does not support client credentials flow."},
		oidc.GrantTypePassword: {code: "unauthorized_client", status: 400, description: ROPCNotAuthorizedErrorMsg},
		oidc.GrantTypeRefreshToken: {code: "invalid_request", status: 400,
			description: "Missing required refresh_token parameter."},
		oidc.GrantTypeAuthorizationCode: {code: "unauthorized_client", status: 400,
			description: AuthorizationCodeNotSupportedErrorMsg},
	}

	testCases := []struct {
		name      string
		grantType oidc.GrantType
		scope     string
		// refused: the scope is refused as malformed; otherwise the grant receives wantScope.
		refused   bool
		wantScope string
	}{
		{name: "one space between two values reaches the grant unchanged", grantType: oidc.GrantTypeClientCredentials,
			scope: "billing-api:read billing-api:write", wantScope: "billing-api:read billing-api:write"},
		// The space alone separates (#244): a tab is part of the value it sits in.
		{name: "a tab is not a separator", grantType: oidc.GrantTypeClientCredentials,
			scope: "billing-api:read\tbilling-api:write", wantScope: "billing-api:read\tbilling-api:write"},
		{name: "a duplicate value is dropped", grantType: oidc.GrantTypeClientCredentials,
			scope: "billing-api:read billing-api:read", wantScope: "billing-api:read"},
		// Nothing is trimmed (#244): a U+00A0 after a single space stays on its value.
		{name: "a U+00A0 after a space is kept with its value", grantType: oidc.GrantTypeRefreshToken,
			scope: "billing-api:read  billing-api:write", wantScope: "billing-api:read  billing-api:write"},
		{name: "surrounding spaces are refused, client credentials", grantType: oidc.GrantTypeClientCredentials,
			scope: "  billing-api:read  ", refused: true},
		{name: "a run of spaces is refused, refresh", grantType: oidc.GrantTypeRefreshToken,
			scope: "billing-api:read  billing-api:write", refused: true},
		{name: "a trailing space is refused, password", grantType: oidc.GrantTypePassword,
			scope: "openid ", refused: true},
		{name: "spaces alone are refused, client credentials", grantType: oidc.GrantTypeClientCredentials,
			scope: "   ", refused: true},
		{name: "spaces alone are refused, refresh", grantType: oidc.GrantTypeRefreshToken,
			scope: "   ", refused: true},
		{name: "spaces alone are refused, password", grantType: oidc.GrantTypePassword,
			scope: "   ", refused: true},
		// LOAD-BEARING: fails if the refusal is applied to every grant type.
		{name: "spaces alone are ignored by the authorization code grant", grantType: oidc.GrantTypeAuthorizationCode,
			scope: "   ", wantScope: ""},
		// LOAD-BEARING: an omitted scope, and an explicitly empty `scope=`, which the handler cannot
		// tell apart, still reach the grant as empty, which is what selects the client credentials
		// grant's "everything the client holds".
		{name: "an omitted scope reaches the grant empty", grantType: oidc.GrantTypeClientCredentials,
			scope: "", wantScope: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
				protocolvalidationmocks.NewPermissionChecker(t), testDataCipher)
			client := &record.Client{ID: 3, ClientIdentifier: "scope-syntax", Enabled: true, IsPublic: true}
			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "scope-syntax").Return(client, nil).Once()
			input := &ValidateTokenRequestInput{GrantType: tc.grantType, ClientID: "scope-syntax", Scope: tc.scope}

			grant, err := validator.ValidateTokenRequest(context.Background(), &record.Settings{}, input)

			assert.Nil(t, grant)
			if tc.refused {
				assertRefusal(t, err, wantRefusal{code: "invalid_scope", status: 400,
					description: "The 'scope' parameter is malformed. Separate its values with a single space, with no space before the first value or after the last."})
				require.ErrorIs(t, err, ErrMalformedScope, "the audit of a refusal tells this one apart by value")
				return
			}
			assertRefusal(t, err, grantOff[tc.grantType])
			require.NotErrorIs(t, err, ErrMalformedScope)
			assert.Equal(t, tc.wantScope, input.Scope)
		})
	}
}
