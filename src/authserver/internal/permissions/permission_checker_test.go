package permissions

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
)

// =============================================================================
// Tests for UserHasScopePermission
//
// This is the authorization gate: handler_authorize.go and
// handler_auth_completed.go use it (via FilterOutScopesWhereUserIsNotAuthorized)
// to decide which scopes end up in a token, and the token validator uses it
// directly for the ROPC and refresh token flows. A regression here is a
// privilege escalation, so the tests below pin both the grant paths and the
// deny-by-default paths.
//
// Checker answers from GetUserPermissionScopes alone, in one read, with no
// scope resolution (#1116 decision 7).
// =============================================================================

func TestUserHasScopePermission_GrantedWhenInHeldScopes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"other-svc:write", "backend-svc:read"}, nil).Once()

	result, err := pc.UserHasScopePermission(context.Background(), 1, "backend-svc:read")

	require.NoError(t, err)
	assert.True(t, result)
	mockDB.AssertExpectations(t)
}

func TestUserHasScopePermission_DeniedWhenNotInHeldScopes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:other", "other-svc:another"}, nil).Once()

	result, err := pc.UserHasScopePermission(context.Background(), 1, "backend-svc:read")

	require.NoError(t, err)
	assert.False(t, result)
	mockDB.AssertExpectations(t)
}

// A permission identifier such as "read" is only unique within its resource.
// Matching compares the full resource:permission scope string so holding "read"
// on one resource does not grant "read" on another.
func TestUserHasScopePermission_DeniedWhenIdentifierMatchesButResourceDiffers(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"other-svc:read"}, nil).Once()

	result, err := pc.UserHasScopePermission(context.Background(), 1, "backend-svc:read")

	require.NoError(t, err)
	assert.False(t, result, "holding the same permission identifier on a different resource must not grant access")
	mockDB.AssertExpectations(t)
}

// A user deleted meanwhile (or holding nothing) yields an empty scope list from
// GetUserPermissionScopes, which is denied.
func TestUserHasScopePermission_UserNotFoundOrHoldsNothing(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(42)).
		Return([]string(nil), nil).Once()

	result, err := pc.UserHasScopePermission(context.Background(), 42, "backend-svc:read")

	require.NoError(t, err)
	assert.False(t, result, "a missing user must be denied")
	mockDB.AssertExpectations(t)
}

// A malformed scope is an error decided without reading the database: a strict
// mock with no stubs proves no read runs (#1116 decision 7).
func TestUserHasScopePermission_MalformedScope(t *testing.T) {
	testCases := []struct {
		name  string
		scope string
	}{
		{"no separator", "backendsvc"},
		{"too many separators", "backend-svc:read:extra"},
		{"empty scope", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			pc := NewChecker(mockDB)

			result, err := pc.UserHasScopePermission(context.Background(), 1, tc.scope)

			assert.False(t, result)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid scope format")
			mockDB.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A bare ":" splits into two empty parts, so it passes the format check and is
// compared against the held set; it is never treated as a wildcard.
func TestUserHasScopePermission_SeparatorOnlyScopeIsDenied(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:read"}, nil).Once()

	result, err := pc.UserHasScopePermission(context.Background(), 1, ":")

	require.NoError(t, err)
	assert.False(t, result)
	mockDB.AssertExpectations(t)
}

// An unknown resource or an unknown permission on a known resource is outside
// the held set, denied in one read with no scope resolution (#1116 decision 7).
func TestUserHasScopePermission_UnknownResourceOrPermissionDeniedWithoutResolution(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope string
	}{
		{"unknown resource", "ghost:read"},
		{"unknown permission on resource", "backend-svc:delete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			pc := NewChecker(mockDB)

			mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
				Return([]string{"backend-svc:read"}, nil).Once()

			result, err := pc.UserHasScopePermission(context.Background(), 1, tc.scope)

			require.NoError(t, err)
			assert.False(t, result)
			mockDB.AssertExpectations(t)
		})
	}
}

// A database failure surfaces its error rather than being swallowed into a plain deny.
func TestUserHasScopePermission_DatabaseErrorsPropagate(t *testing.T) {
	dbErr := errors.New("database is down")
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return(nil, dbErr).Once()

	result, err := pc.UserHasScopePermission(context.Background(), 1, "backend-svc:read")

	require.ErrorIs(t, err, dbErr)
	assert.False(t, result, "an error must never produce a grant")
	mockDB.AssertExpectations(t)
}

// =============================================================================
// Tests for FilterOutScopesWhereUserIsNotAuthorized
//
// This is what strips scopes a user is not entitled to before a token is
// issued. OIDC scopes and offline_access are intentionally exempt from the
// permission check; everything else must be verified.
// =============================================================================

func TestFilterOutScopes_NilUser(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "backend-svc:read", nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "user is nil")
	assert.Empty(t, result)
}

// OIDC and offline_access scopes are returned without any database lookup.
// NewDatabase(t) asserts no unexpected calls, so this also proves no lookup happens.
func TestFilterOutScopes_OIDCAndOfflineAccessBypassPermissionCheck(t *testing.T) {
	testCases := []struct {
		name  string
		scope string
		want  string
	}{
		{"openid", "openid", "openid"},
		{"profile", "profile", "profile"},
		{"email", "email", "email"},
		{"address", "address", "address"},
		{"phone", "phone", "phone"},
		{"groups", "groups", "groups"},
		{"attributes", "attributes", "attributes"},
		{"offline_access", "offline_access", "offline_access"},
		{"all id token scopes together", "openid profile email", "openid profile email"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			pc := NewChecker(mockDB)

			result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), tc.scope, &record.User{ID: 1})

			require.NoError(t, err)
			assert.Equal(t, tc.want, result)
		})
	}
}

func TestFilterOutScopes_EmptyScope(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "", &record.User{ID: 1})

	require.NoError(t, err)
	assert.Empty(t, result)
}

func TestFilterOutScopes_KeepsAuthorizedStripsUnauthorized(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:read"}, nil).Once()

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "backend-svc:read backend-svc:write", &record.User{ID: 1})

	require.NoError(t, err)
	assert.Equal(t, "backend-svc:read", result, "the unauthorized scope must be dropped")
	mockDB.AssertExpectations(t)
}

func TestFilterOutScopes_PreservesOrderAndMixesOIDCWithResourceScopes(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:read"}, nil).Once()

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(),
		"openid backend-svc:write profile backend-svc:read offline_access", &record.User{ID: 1})

	require.NoError(t, err)
	assert.Equal(t, "openid profile backend-svc:read offline_access", result)
	mockDB.AssertExpectations(t)
}

// Extra whitespace produces empty elements, which are skipped. The result is
// also trimmed, so no leading or trailing space survives.
func TestFilterOutScopes_HandlesExtraWhitespace(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "  openid   profile  ", &record.User{ID: 1})

	require.NoError(t, err)
	assert.Equal(t, "openid profile", result)
}

// The filter does not deduplicate. Callers normalize upstream via
// AuthContext.SetScope, so this pins current behavior rather than asserting
// that duplicates are desirable.
func TestFilterOutScopes_DoesNotDeduplicate(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "openid openid", &record.User{ID: 1})

	require.NoError(t, err)
	assert.Equal(t, "openid openid", result)
}

// A malformed element anywhere in the scope string is an error decided without
// reading the database (#1116 decision 7).
func TestFilterOutScopes_MalformedScopeElementReturnsErrorWithoutRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope string
	}{
		{"after OIDC scope", "openid not-a-valid-scope"},
		{"after valid resource scope", "backend-svc:read not-a-valid-scope"},
		{"too many separators", "backend-svc:read:extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			pc := NewChecker(mockDB)

			result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), tc.scope, &record.User{ID: 1})

			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid scope format")
			assert.Empty(t, result, "a malformed element must not yield a partial scope string")
			mockDB.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A database failure propagates unwrapped, and no partial scope string comes back with it.
func TestFilterOutScopes_DatabaseErrorPropagates(t *testing.T) {
	dbErr := errors.New("database is down")
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return(nil, dbErr).Once()

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "openid backend-svc:read", &record.User{ID: 1})

	require.ErrorIs(t, err, dbErr)
	assert.Empty(t, result)
	mockDB.AssertExpectations(t)
}

// A user deleted since the caller read them yields no scopes from
// GetUserPermissionScopes, so every resource scope is stripped regardless of
// whatever the caller's copy of *record.User still claims.
func TestFilterOutScopes_StripsEveryResourceScopeWhenUserNotInDatabase(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string(nil), nil).Once()

	callersCopy := &record.User{ID: 1, Permissions: []record.Permission{{ID: 5}, {ID: 6}}}
	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(),
		"openid backend-svc:read backend-svc:write offline_access", callersCopy)

	require.NoError(t, err)
	assert.Equal(t, "openid offline_access", result)
	mockDB.AssertExpectations(t)
}

// One read for the whole scope string (#1116 decision 7): several resource
// scopes across multiple resources, with an unknown resource and an unknown
// permission among them, make one GetUserPermissionScopes read and zero scope
// lookups, and never mutate the caller's struct.
func TestFilterOutScopes_ReadsUserPermissionScopesOnceWithoutScopeResolution(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:read", "billing-api:read"}, nil).Once()

	callersCopy := &record.User{ID: 1}
	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(),
		"openid backend-svc:read ghost:read backend-svc:write billing-api:read backend-svc:delete", callersCopy)

	require.NoError(t, err)
	assert.Equal(t, "openid backend-svc:read billing-api:read", result)
	assert.Empty(t, callersCopy.Permissions, "the caller's struct must not be mutated")
	assert.Empty(t, callersCopy.Groups, "the caller's struct must not be mutated")
	mockDB.AssertExpectations(t)
}

// RFC 6749 section 3.3 makes scope values case-sensitive, so OFFLINE_ACCESS is not
// offline_access and is not exempt: it is a bare word where a resource:permission
// scope belongs, answered as any other malformed element, with no read at all. It
// used to be case-folded through as offline access (#425).
func TestFilterOutScopes_UppercaseOfflineAccessIsNotExempt(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	result, err := pc.FilterOutScopesWhereUserIsNotAuthorized(context.Background(), "openid OFFLINE_ACCESS", &record.User{ID: 1})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid scope format")
	assert.Empty(t, result)
	mockDB.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
}

// =============================================================================
// Tests for ResolveScope
//
// The one resolver the checker and both protocol validators share. The validators'
// own tests reach it through their rejection wording; these own its outcomes.
// =============================================================================

func TestResolveScope_Outcomes(t *testing.T) {
	resource := &record.Resource{ID: 10, ResourceIdentifier: "backend-svc"}
	onResource := []record.Permission{
		{ID: 5, PermissionIdentifier: "read", ResourceID: 10},
		{ID: 6, PermissionIdentifier: "write", ResourceID: 10},
	}

	testCases := []struct {
		name          string
		scope         string
		setup         func(mockDB *datamocks.Database)
		want          ScopeOutcome
		wantResource  string
		wantPerm      string
		wantPermRowID int64
	}{
		{name: "no separator", scope: "backendsvc", want: ScopeMalformed},
		{name: "two separators", scope: "backend-svc:read:extra", want: ScopeMalformed},
		{name: "empty", scope: "", want: ScopeMalformed},
		{
			name:  "unknown resource",
			scope: "ghost:read",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "ghost").Return(nil, nil).Once()
			},
			want: ScopeResourceUnknown, wantResource: "ghost", wantPerm: "read",
		},
		{
			name:  "unknown permission on a known resource",
			scope: "backend-svc:delete",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "backend-svc").Return(resource, nil).Once()
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(10)).Return(onResource, nil).Once()
			},
			want: ScopePermissionUnknown, wantResource: "backend-svc", wantPerm: "delete",
		},
		{
			name:  "resolved carries the row",
			scope: "backend-svc:write",
			setup: func(mockDB *datamocks.Database) {
				mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "backend-svc").Return(resource, nil).Once()
				mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(10)).Return(onResource, nil).Once()
			},
			want: ScopeOK, wantResource: "backend-svc", wantPerm: "write", wantPermRowID: 6,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// A strict mock with no stubs is the proof that a malformed scope reads nothing.
			mockDB := datamocks.NewDatabase(t)
			if tc.setup != nil {
				tc.setup(mockDB)
			}

			resolution, err := ResolveScope(context.Background(), mockDB, tc.scope)

			require.NoError(t, err)
			assert.Equal(t, tc.want, resolution.Outcome)
			assert.Equal(t, tc.wantResource, resolution.ResourceIdentifier)
			assert.Equal(t, tc.wantPerm, resolution.PermissionIdentifier)
			if tc.want == ScopeOK {
				if assert.NotNil(t, resolution.Permission) {
					assert.Equal(t, tc.wantPermRowID, resolution.Permission.ID)
				}
			} else {
				assert.Nil(t, resolution.Permission)
			}
		})
	}
}

// IsResourceScope is the shape alone, exactly one ':', and it is the rule ResolveScope refuses by:
// every row the predicate rejects is also resolved against a strict mock with no stubs, and must
// come back ScopeMalformed without a read. The accepted shapes reaching the lookups are
// TestResolveScope_Outcomes' rows. The refresh arm relies on the two agreeing: a value this
// rejects is answered there as a scope this server does not issue, and one it accepts goes on to
// the permission check (#425).
func TestIsResourceScope(t *testing.T) {
	testCases := []struct {
		name  string
		scope string
		want  bool
	}{
		{name: "resource and permission", scope: "backend-svc:read", want: true},
		// A refresh token issued before #449 can still name this in its stored grant. It is
		// resource-shaped, so the refresh arm takes it to the permission check, which refuses it
		// now that the permission is gone, rather than answering it as a scope never issued.
		{name: "the legacy authserver:userinfo grant", scope: "authserver:userinfo", want: true},
		{name: "a resource scope containing the offline text", scope: "res:offline_access_read", want: true},
		{name: "separator only, two empty halves", scope: ":", want: true},
		{name: "uppercase offline access", scope: "OFFLINE_ACCESS", want: false},
		{name: "offline_access itself", scope: "offline_access", want: false},
		{name: "a claim scope", scope: "openid", want: false},
		{name: "two separators", scope: "backend-svc:read:extra", want: false},
		{name: "empty", scope: "", want: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsResourceScope(tc.scope))

			if tc.want {
				return
			}
			resolution, err := ResolveScope(context.Background(), datamocks.NewDatabase(t), tc.scope)
			require.NoError(t, err)
			assert.Equal(t, ScopeMalformed, resolution.Outcome)
		})
	}
}

// A database failure is an error and never an outcome: a caller reading only the
// outcome would otherwise deny a legitimate scope for the length of a fault.
func TestResolveScope_DatabaseErrorsPropagate(t *testing.T) {
	dbErr := errors.New("database is down")

	t.Run("resource lookup", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "backend-svc").Return(nil, dbErr).Once()

		_, err := ResolveScope(context.Background(), mockDB, "backend-svc:read")

		assert.ErrorIs(t, err, dbErr)
	})

	t.Run("permission lookup", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetResourceByResourceIdentifier", mock.Anything, mock.Anything, "backend-svc").
			Return(&record.Resource{ID: 10, ResourceIdentifier: "backend-svc"}, nil).Once()
		mockDB.On("GetPermissionsByResourceID", mock.Anything, mock.Anything, int64(10)).Return(nil, dbErr).Once()

		_, err := ResolveScope(context.Background(), mockDB, "backend-svc:read")

		assert.ErrorIs(t, err, dbErr)
	})
}

// TestUserHasScopePermission_CarriesTheCallersContextToEveryRead is the cascade half of #386's
// seam 4. The checker holds no request and takes one context, so the only thing to establish is
// that it hands THAT context to each of its reads rather than manufacturing one; a handler above
// it has already been shown to supply the request's own.
//
// The sentinel is a value on the context, not a request id, because nothing here has a request.
// A read that received context.Background() matches nothing and the strict mock reports an
// unexpected call, which is how this fails for its stated reason.
func TestUserHasScopePermission_CarriesTheCallersContextToEveryRead(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")
	callersContext := mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	})

	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", callersContext, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:read"}, nil).Once()

	granted, err := pc.UserHasScopePermission(ctx, 1, "backend-svc:read")

	require.NoError(t, err)
	assert.True(t, granted)
	mockDB.AssertExpectations(t)
}

// The scope filter reaches the database through its single GetUserPermissionScopes
// read, so the context it was given has to survive that hop as well. An OIDC scope
// is answered without any read at all, which is the reject arm: nothing to carry,
// nothing to get wrong.
func TestFilterOutScopesWhereUserIsNotAuthorized_CarriesTheCallersContextAndSkipsOIDCScopes(t *testing.T) {
	type marker struct{}
	ctx := context.WithValue(context.Background(), marker{}, "the caller's own")
	callersContext := mock.MatchedBy(func(got context.Context) bool {
		return got.Value(marker{}) == "the caller's own"
	})

	mockDB := datamocks.NewDatabase(t)
	pc := NewChecker(mockDB)

	mockDB.On("GetUserPermissionScopes", callersContext, (*sql.Tx)(nil), int64(1)).
		Return([]string{"backend-svc:read"}, nil).Once()

	filtered, err := pc.FilterOutScopesWhereUserIsNotAuthorized(ctx, "openid backend-svc:read", &record.User{ID: 1})

	require.NoError(t, err)
	assert.Equal(t, "openid backend-svc:read", filtered)
	mockDB.AssertExpectations(t)
}
