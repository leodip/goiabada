package protocolvalidation

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

// The bounds are storage's (record.StateMaxBytes, NonceMaxBytes, ScopeMaxBytes): the widths of the
// columns the values are stored in, which the data tier writes to every engine at exactly that many
// bytes. What follows holds the validators to them, on both sides of the edge and in bytes (#437).

// boundedValue is a candidate value for a bounded parameter.
type boundedValue struct {
	name    string
	value   string
	refused bool
}

// boundedValues returns the values every bounded parameter is held to: each side of the bound in
// one-byte characters, then filling and passing it in two- and four-byte characters, where a count
// of characters and a count of bytes part ways. A bound counted in characters would accept the two
// "one over" rows below, since each holds fewer characters than the bound.
func boundedValues(t *testing.T, bound int) []boundedValue {
	t.Helper()
	require.Zero(t, bound%4, "the two- and four-byte rows need a bound both widths divide")
	return []boundedValue{
		{"absent", "", false},
		{"one byte", "a", false},
		{"one byte under the bound", strings.Repeat("a", bound-1), false},
		{"exactly the bound", strings.Repeat("a", bound), false},
		{"one byte over the bound", strings.Repeat("a", bound+1), true},
		{"twice the bound", strings.Repeat("a", 2*bound), true},
		{"two-byte characters filling the bound", strings.Repeat("é", bound/2), false},
		{"one two-byte character over the bound", strings.Repeat("é", bound/2+1), true},
		{"four-byte characters filling the bound", strings.Repeat("😀", bound/4), false},
		{"one four-byte character over the bound", strings.Repeat("😀", bound/4+1), true},
	}
}

// requireTooLong asserts that err is the bound's refusal for a value of length bytes: the code, the
// 400, the exact text, and that the text carries no part of the value.
func requireTooLong(t *testing.T, err error, code, parameter string, length, bound int, value string) {
	t.Helper()
	var detail *oauth.ErrorDetail
	require.ErrorAs(t, err, &detail)
	assert.Equal(t, code, detail.Code())
	assert.Equal(t, http.StatusBadRequest, detail.HTTPStatus())
	assert.Equal(t, fmt.Sprintf("The '%s' parameter is too long (%d bytes, the maximum is %d).", parameter, length, bound),
		detail.Description())
	assert.NotContains(t, detail.Description(), value[:8], "the description must not repeat the value")
}

// claimScopesOfBytes returns a scope of exactly n bytes made only of the claim scopes openid and
// email, which are accepted without a lookup. The duplicates are deliberate: ValidateScopes
// normalizes what it is handed and so counts it as two values.
func claimScopesOfBytes(t *testing.T, n int) string {
	t.Helper()
	// Each token costs its length plus one separator, less one for the last: n+1 = 7a + 6b.
	for a := 0; a < 6; a++ {
		if rest := n + 1 - 7*a; rest >= 0 && rest%6 == 0 {
			tokens := slices.Concat(slices.Repeat([]string{"openid"}, a), slices.Repeat([]string{"email"}, rest/6))
			scope := strings.Join(tokens, " ")
			require.Len(t, scope, n)
			return scope
		}
	}
	require.FailNow(t, "no scope of claim scopes has that many bytes", "%d", n)
	return ""
}

// resourceScopesOfBytes returns a scope of n bytes, ScopeMaxBytes or one more, made of distinct
// scopes of the resource r, which normalize to themselves, and the permissions of r that name them:
// 255 scopes of seven bytes and a last one that brings the total to n, joined by 255 spaces.
func resourceScopesOfBytes(t *testing.T, n int) (string, []record.Permission) {
	t.Helper()
	permissionList := make([]record.Permission, 0, 256)
	scopes := make([]string, 0, 256)
	for i := 0; i < 255; i++ {
		identifier := fmt.Sprintf("p%04d", i)
		scopes = append(scopes, "r:"+identifier)
		permissionList = append(permissionList, record.Permission{PermissionIdentifier: identifier})
	}
	last := "p00255" + strings.Repeat("5", n-record.ScopeMaxBytes)
	scopes = append(scopes, "r:"+last)
	permissionList = append(permissionList, record.Permission{PermissionIdentifier: last})
	scope := strings.Join(scopes, " ")
	require.Len(t, scope, n, "the fixture is off the bound, so the case no longer observes the edge")
	return scope, permissionList
}

func validCodeFlowInput() ValidateRequestInput {
	return ValidateRequestInput{
		AuthorizationCodeEnabled: true,
		ResponseType:             "code",
		CodeChallengeMethod:      "S256",
		CodeChallenge:            rfc7636Challenge,
		ResponseMode:             "query",
		Scope:                    "openid",
	}
}

// TestValidateRequest_StateAndNonceAreBoundedInBytes is the authorization endpoint's half of the
// state and nonce bound: a value over the width of its column is invalid_request, counted in bytes,
// and one that fits goes on. Each refused row differs from a passing row in the one parameter it
// names, and the gate that refuses it is the bound.
func TestValidateRequest_StateAndNonceAreBoundedInBytes(t *testing.T) {
	validator := NewAuthorizeValidator(datamocks.NewDatabase(t))

	for _, parameter := range []struct {
		name  string
		bound int
		set   func(*ValidateRequestInput, string)
	}{
		{"state", record.StateMaxBytes, func(in *ValidateRequestInput, v string) { in.State = v }},
		{"nonce", record.NonceMaxBytes, func(in *ValidateRequestInput, v string) { in.Nonce = v }},
	} {
		for _, candidate := range boundedValues(t, parameter.bound) {
			t.Run(parameter.name+"/"+candidate.name, func(t *testing.T) {
				input := validCodeFlowInput()
				parameter.set(&input, candidate.value)

				err := validator.ValidateRequest(&input)

				if !candidate.refused {
					assert.NoError(t, err)
					return
				}
				requireTooLong(t, err, "invalid_request", parameter.name, len(candidate.value), parameter.bound, candidate.value)
			})
		}
	}
}

// The ceremony carries state and nonce whatever the response type, so the bound is not the code
// flow's alone: an implicit request that works with a short value is refused with a long one, and
// served at the bound.
func TestValidateRequest_StateAndNonceBoundHoldsForImplicitRequests(t *testing.T) {
	validator := NewAuthorizeValidator(datamocks.NewDatabase(t))
	implicit := func(responseType, state, nonce string) *ValidateRequestInput {
		return &ValidateRequestInput{
			AuthorizationCodeEnabled: true,
			ResponseType:             responseType,
			ImplicitGrantEnabled:     true,
			Scope:                    "openid",
			State:                    state,
			Nonce:                    nonce,
		}
	}
	over := func(bound int) string { return strings.Repeat("a", bound+1) }
	atTheBound := func(bound int) string { return strings.Repeat("a", bound) }

	for _, tc := range []struct {
		name         string
		input        *ValidateRequestInput
		wantRefusing string
	}{
		{"token, state at the bound", implicit("token", atTheBound(record.StateMaxBytes), ""), ""},
		{"token, state over", implicit("token", over(record.StateMaxBytes), ""), "state"},
		{"id_token, nonce at the bound", implicit("id_token", "", atTheBound(record.NonceMaxBytes)), ""},
		{"id_token, nonce over", implicit("id_token", "", over(record.NonceMaxBytes)), "nonce"},
		{"id_token token, both at the bound", implicit("id_token token", atTheBound(record.StateMaxBytes), atTheBound(record.NonceMaxBytes)), ""},
		{"id_token token, state over beside a nonce that fits", implicit("id_token token", over(record.StateMaxBytes), "n"), "state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validator.ValidateRequest(tc.input)

			if tc.wantRefusing == "" {
				assert.NoError(t, err)
				return
			}
			var detail *oauth.ErrorDetail
			require.ErrorAs(t, err, &detail)
			assert.Equal(t, "invalid_request", detail.Code())
			assert.Contains(t, detail.Description(), "The '"+tc.wantRefusing+"' parameter is too long")
		})
	}
}

// TestValidateScopes_BoundIsInBytesAndComesBeforeAnyLookup holds the authorization endpoint to the
// scope bound. The strict database registers nothing in the refusing rows, so a lookup made before
// the bound fails the case, and the accepting rows show a scope filling the bound is resolved
// whole.
func TestValidateScopes_BoundIsInBytesAndComesBeforeAnyLookup(t *testing.T) {
	t.Run("distinct resource:permission scopes filling the bound are resolved and accepted", func(t *testing.T) {
		// 255 scopes of seven bytes and one of eight, joined by 255 spaces.
		permissionList := make([]record.Permission, 0, 256)
		scopes := make([]string, 0, 256)
		for i := 0; i < 255; i++ {
			identifier := fmt.Sprintf("p%04d", i)
			scopes = append(scopes, "r:"+identifier)
			permissionList = append(permissionList, record.Permission{PermissionIdentifier: identifier})
		}
		scopes = append(scopes, "r:p00255")
		permissionList = append(permissionList, record.Permission{PermissionIdentifier: "p00255"})
		scope := strings.Join(scopes, " ")
		require.Len(t, scope, record.ScopeMaxBytes, "the fixture is off the bound, so the case no longer observes the edge")

		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "r").
			Return(&record.Resource{ID: 1, ResourceIdentifier: "r"}, nil)
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return(permissionList, nil)

		assert.NoError(t, NewAuthorizeValidator(mockDB).ValidateScopes(context.Background(), scope))
	})

	// ValidateScopes takes the scope as sent, to judge its grammar, and counts it as it is stored,
	// with duplicates dropped: a raw scope over the bound that normalizes under it is accepted (#244).
	t.Run("claim scopes over the bound that normalize under it are accepted", func(t *testing.T) {
		scope := claimScopesOfBytes(t, record.ScopeMaxBytes+1)
		assert.NoError(t, NewAuthorizeValidator(datamocks.NewDatabase(t)).ValidateScopes(context.Background(), scope))
	})

	t.Run("one byte over the bound is invalid_scope before any lookup", func(t *testing.T) {
		// 255 distinct scopes of seven bytes and one of nine, joined by 255 spaces: 2049 bytes that
		// normalize to themselves.
		scopes := make([]string, 0, 256)
		for i := 0; i < 255; i++ {
			scopes = append(scopes, fmt.Sprintf("r:p%04d", i))
		}
		scopes = append(scopes, "r:p002555")
		scope := strings.Join(scopes, " ")
		require.Len(t, scope, record.ScopeMaxBytes+1, "the fixture is off the bound, so the case no longer observes the edge")

		err := NewAuthorizeValidator(datamocks.NewDatabase(t)).ValidateScopes(context.Background(), scope)
		requireTooLong(t, err, "invalid_scope", "scope", record.ScopeMaxBytes+1, record.ScopeMaxBytes, scope)
	})

	t.Run("an over-long scope of resource:permission scopes is refused without resolving any", func(t *testing.T) {
		scopes := make([]string, 0, 300)
		for i := 0; i < 300; i++ {
			scopes = append(scopes, fmt.Sprintf("r:p%04d", i))
		}
		scope := strings.Join(scopes, " ")
		require.Greater(t, len(scope), record.ScopeMaxBytes)

		err := NewAuthorizeValidator(datamocks.NewDatabase(t)).ValidateScopes(context.Background(), scope)

		requireTooLong(t, err, "invalid_scope", "scope", len(scope), record.ScopeMaxBytes, scope)
	})

	// A count of characters would accept the second row (1025 characters); a count of bytes refuses
	// it. The first fills the bound in bytes, so it passes the bound and is then refused for what it
	// is: not a scope in resource:permission form. That is a different error, which is the proof
	// that the bound admitted it.
	t.Run("bytes are counted, not characters", func(t *testing.T) {
		filling := strings.Repeat("é", record.ScopeMaxBytes/2)
		err := NewAuthorizeValidator(datamocks.NewDatabase(t)).ValidateScopes(context.Background(), filling)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, "invalid_scope", detail.Code())
		assert.Contains(t, detail.Description(), "Invalid scope format", "the bound admitted it, so the refusal is the format's")

		over := strings.Repeat("é", record.ScopeMaxBytes/2+1)
		err = NewAuthorizeValidator(datamocks.NewDatabase(t)).ValidateScopes(context.Background(), over)
		requireTooLong(t, err, "invalid_scope", "scope", len(over), record.ScopeMaxBytes, over)
	})
}

// TestValidateTokenRequest_ROPC_ScopeBound is the scope bound's other door. The bound sits in the
// scope validation, which the password grant reaches only once the client and the password are
// proved, so a request that has not proved them is told nothing about its scope: a wrong password
// with an over-long scope is invalid_grant, exactly as with a short one, and is charged as one
// (#137, #219).
func TestValidateTokenRequest_ROPC_ScopeBound(t *testing.T) {
	setup := func(t *testing.T) (*TokenValidator, *datamocks.Database, *protocolvalidationmocks.PermissionChecker, *record.Settings) {
		t.Helper()
		mockDB := datamocks.NewDatabase(t)
		permissionChecker := protocolvalidationmocks.NewPermissionChecker(t)
		validator := NewTokenValidator(mockDB, protocolvalidationmocks.NewTokenParser(t),
			permissionChecker, testDataCipher)

		passwordHash, err := passwordhash.Hash("correctpassword")
		require.NoError(t, err)
		user := &record.User{ID: 1, Email: "user@example.com", PasswordHash: passwordHash, Enabled: true}
		ropcEnabled := true
		client := &record.Client{
			ID: 1, ClientIdentifier: "ropc-client", Enabled: true, IsPublic: true,
			ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
		}
		mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ropc-client").Return(client, nil).Once()
		mockDB.On("GetUserByEmail", mock.Anything, mock.Anything, "user@example.com").Return(user, nil).Once()
		return validator, mockDB, permissionChecker, &record.Settings{ResourceOwnerPasswordCredentialsEnabled: true}
	}
	request := func(password, scope string) *ValidateTokenRequestInput {
		return &ValidateTokenRequestInput{
			GrantType: "password", ClientID: "ropc-client", Username: "user@example.com",
			Password: password, Scope: scope,
		}
	}

	// The scopes are distinct: the token validator normalizes the scope before the grant counts it,
	// as it is stored, so duplicates would count once (#905 moved the normalization from the handler
	// into the validator).
	t.Run("a scope filling the bound is granted whole", func(t *testing.T) {
		validator, mockDB, permissionChecker, settings := setup(t)
		expectNoLegalDocumentsOwed(mockDB)
		mockDB.On("UserLoadPermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		scope, permissionList := resourceScopesOfBytes(t, record.ScopeMaxBytes)
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "r").
			Return(&record.Resource{ID: 1, ResourceIdentifier: "r"}, nil)
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(1)).Return(permissionList, nil)
		permissionChecker.On("UserHasScopePermission", mock.Anything, int64(1), mock.Anything).Return(true, nil)

		result, err := validator.ValidateTokenRequest(context.Background(), settings, request("correctpassword", scope))

		require.NoError(t, err)
		assert.Equal(t, scope, grantAs[*PasswordGrant](t, result).Scope)
	})

	t.Run("one byte over the bound, with the right password, is invalid_scope", func(t *testing.T) {
		validator, mockDB, _, settings := setup(t)
		expectNoLegalDocumentsOwed(mockDB)
		mockDB.On("UserLoadPermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		mockDB.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		scope, _ := resourceScopesOfBytes(t, record.ScopeMaxBytes+1)

		result, err := validator.ValidateTokenRequest(context.Background(), settings, request("correctpassword", scope))

		assert.Nil(t, result)
		requireTooLong(t, err, "invalid_scope", "scope", record.ScopeMaxBytes+1, record.ScopeMaxBytes, scope)
	})

	t.Run("one byte over the bound, with a wrong password, is still invalid_grant", func(t *testing.T) {
		validator, _, _, settings := setup(t)
		scope, _ := resourceScopesOfBytes(t, record.ScopeMaxBytes+1)

		result, err := validator.ValidateTokenRequest(context.Background(), settings, request("wrongpassword", scope))

		assert.Nil(t, result)
		var detail *oauth.ErrorDetail
		require.ErrorAs(t, err, &detail)
		assert.Equal(t, "invalid_grant", detail.Code())
		assert.Equal(t, "Invalid resource owner credentials.", detail.Description())
	})
}
