package confirmationdraft

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testDraft struct {
	id        string
	expiresAt int64
}

func (d testDraft) DraftID() string       { return d.id }
func (d testDraft) DraftExpiresAt() int64 { return d.expiresAt }

type fakeStoredIDTokenValidator struct {
	calls int
	last  string
	token *oauth.JWTToken
	err   error
}

func (f *fakeStoredIDTokenValidator) DecodeAndValidateStoredIDToken(_ context.Context, raw string) (*oauth.JWTToken, error) {
	f.calls++
	f.last = raw
	return f.token, f.err
}

func TestNewID_ReturnsOpaqueRandomURLSafeIdentifier(t *testing.T) {
	t.Parallel()

	first, err := NewID()
	require.NoError(t, err)
	second, err := NewID()
	require.NoError(t, err)

	assert.Len(t, first, 22)
	assert.Len(t, second, 22)
	assert.NotEqual(t, first, second)
	assert.NotContains(t, first, "=")
	assert.NotContains(t, first, "+")
	assert.NotContains(t, first, "/")

	decoded, err := base64.RawURLEncoding.DecodeString(first)
	require.NoError(t, err)
	assert.Len(t, decoded, 16)
}

func TestPruneExpired_DropsEmptyAndExpiredAtBoundaryPreservingOrder(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()

	t.Run("empty input returns nil without pruning", func(t *testing.T) {
		t.Parallel()
		live, pruned := PruneExpired[testDraft](nil, now)
		assert.Nil(t, live)
		assert.False(t, pruned)
	})

	t.Run("all live entries stay untouched in order", func(t *testing.T) {
		t.Parallel()
		in := []testDraft{
			{id: "a", expiresAt: 1_700_000_001},
			{id: "b", expiresAt: 1_700_000_600},
		}
		live, pruned := PruneExpired(in, now)
		assert.False(t, pruned)
		assert.Equal(t, in, live)
	})

	t.Run("drops past, exact boundary and empty ID while keeping live entries in order", func(t *testing.T) {
		t.Parallel()
		in := []testDraft{
			{id: "past", expiresAt: 1_699_999_999},
			{id: "live-1", expiresAt: 1_700_000_001},
			{id: "exact-boundary", expiresAt: 1_700_000_000},
			{id: "", expiresAt: 1_700_001_000},
			{id: "live-2", expiresAt: 1_700_000_500},
		}
		live, pruned := PruneExpired(in, now)
		assert.True(t, pruned)
		assert.Equal(t, []testDraft{
			{id: "live-1", expiresAt: 1_700_000_001},
			{id: "live-2", expiresAt: 1_700_000_500},
		}, live)
	})
}

func TestKeepLatest_BoundsCountEvictingOldestFirst(t *testing.T) {
	t.Parallel()

	t.Run("non-positive limits return nil", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, KeepLatest([]string{"a", "b"}, 0))
		assert.Nil(t, KeepLatest([]string{"a", "b"}, -3))
	})

	t.Run("empty slice returns nil", func(t *testing.T) {
		t.Parallel()
		assert.Nil(t, KeepLatest[string](nil, 5))
		assert.Nil(t, KeepLatest([]string{}, 5))
	})

	t.Run("within or at limit keeps every entry in order", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []string{"d1", "d2"}, KeepLatest([]string{"d1", "d2"}, 5))
		assert.Equal(t, []string{"d1", "d2", "d3", "d4", "d5"}, KeepLatest([]string{"d1", "d2", "d3", "d4", "d5"}, 5))
	})

	t.Run("over limit evicts oldest entries and keeps newest in order", func(t *testing.T) {
		t.Parallel()
		in := []string{"d1", "d2", "d3", "d4", "d5", "d6", "d7"}
		assert.Equal(t, []string{"d3", "d4", "d5", "d6", "d7"}, KeepLatest(in, 5))
		assert.Equal(t, []string{"d6", "d7"}, KeepLatest(in, 2))
	})
}

func TestClearOnSubjectChange_PreservesOnlyMatchingVerifiedSubject(t *testing.T) {
	t.Parallel()

	const (
		draftKeyA = sessionkeys.RolePermissionsDrafts
		draftKeyB = "SecondConfirmationDrafts"
		subA      = "subject-a"
		subB      = "subject-b"
	)

	storedJWT := func(idToken string) sessionkeys.StoredTokenResponse {
		return sessionkeys.StoreTokenResponse(oauth.TokenResponse{
			AccessToken: "access-token",
			IDToken:     idToken,
		})
	}

	t.Run("nil session, empty keys or absent draft keys do not call validator", func(t *testing.T) {
		t.Parallel()
		v := &fakeStoredIDTokenValidator{}
		ClearOnSubjectChange(t.Context(), v, nil, subA, draftKeyA)
		assert.Equal(t, 0, v.calls)

		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sess.Values[sessionkeys.JWT] = storedJWT("prior-id-token")
		sess.Values[sessionkeys.PageLanguage] = "en"

		ClearOnSubjectChange(t.Context(), v, sess, subB)
		ClearOnSubjectChange(t.Context(), v, sess, subB, draftKeyA, draftKeyB)
		assert.Equal(t, 0, v.calls)
		assert.Equal(t, "en", sess.Values[sessionkeys.PageLanguage])
	})

	t.Run("same verified subject preserves every draft key and validates stored ID token once", func(t *testing.T) {
		t.Parallel()
		v := &fakeStoredIDTokenValidator{
			token: &oauth.JWTToken{Claims: jwt.MapClaims{"sub": subA}},
		}
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sess.Values[sessionkeys.JWT] = storedJWT("prior-id-token")
		sess.Values[draftKeyA] = `[{"id":"a1"}]`
		sess.Values[draftKeyB] = `[{"id":"b1"}]`
		sess.Values[sessionkeys.PageLanguage] = "pt-BR"

		ClearOnSubjectChange(t.Context(), v, sess, subA, draftKeyA, draftKeyB)

		assert.Equal(t, 1, v.calls)
		assert.Equal(t, "prior-id-token", v.last)
		assert.Equal(t, `[{"id":"a1"}]`, sess.Values[draftKeyA])
		assert.Equal(t, `[{"id":"b1"}]`, sess.Values[draftKeyB])
		assert.Equal(t, "pt-BR", sess.Values[sessionkeys.PageLanguage])
	})

	t.Run("different verified subject clears all draft keys and keeps unrelated session keys", func(t *testing.T) {
		t.Parallel()
		v := &fakeStoredIDTokenValidator{
			token: &oauth.JWTToken{Claims: jwt.MapClaims{"sub": subA}},
		}
		sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
		sess.Values[sessionkeys.JWT] = storedJWT("prior-id-token")
		sess.Values[draftKeyA] = `[{"id":"a1"}]`
		sess.Values[draftKeyB] = `[{"id":"b1"}]`
		sess.Values[sessionkeys.PageLanguage] = "en"

		ClearOnSubjectChange(t.Context(), v, sess, subB, draftKeyA, draftKeyB)

		assert.Equal(t, 1, v.calls)
		assert.NotContains(t, sess.Values, draftKeyA)
		assert.NotContains(t, sess.Values, draftKeyB)
		assert.Equal(t, "en", sess.Values[sessionkeys.PageLanguage])
		assert.Contains(t, sess.Values, sessionkeys.JWT)
	})

	failClosedCases := []struct {
		name       string
		newSubject string
		validator  StoredIDTokenValidator
		seedJWT    any
		hasJWT     bool
		wantCalls  int
	}{
		{
			name:       "unauthenticated session without JWT",
			newSubject: subA,
			validator:  &fakeStoredIDTokenValidator{},
			hasJWT:     false,
			wantCalls:  0,
		},
		{
			name:       "corrupt non-token JWT session entry",
			newSubject: subA,
			validator:  &fakeStoredIDTokenValidator{},
			hasJWT:     true,
			seedJWT:    "not-a-stored-token",
			wantCalls:  0,
		},
		{
			name:       "stored token response without ID token",
			newSubject: subA,
			validator:  &fakeStoredIDTokenValidator{},
			hasJWT:     true,
			seedJWT:    storedJWT(""),
			wantCalls:  0,
		},
		{
			name:       "stored ID token validation error",
			newSubject: subA,
			validator:  &fakeStoredIDTokenValidator{err: errors.New("invalid signature")},
			hasJWT:     true,
			seedJWT:    storedJWT("bad-id-token"),
			wantCalls:  1,
		},
		{
			name:       "validator returns nil token",
			newSubject: subA,
			validator:  &fakeStoredIDTokenValidator{token: nil},
			hasJWT:     true,
			seedJWT:    storedJWT("nil-id-token"),
			wantCalls:  1,
		},
		{
			name:       "empty new subject fails closed",
			newSubject: "",
			validator:  &fakeStoredIDTokenValidator{token: &oauth.JWTToken{Claims: jwt.MapClaims{"sub": ""}}},
			hasJWT:     true,
			seedJWT:    storedJWT("prior-id-token"),
			wantCalls:  0,
		},
		{
			name:       "nil validator fails closed",
			newSubject: subA,
			validator:  nil,
			hasJWT:     true,
			seedJWT:    storedJWT("prior-id-token"),
			wantCalls:  0,
		},
	}

	for _, tc := range failClosedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sess := sessionstore.NewSession(nil, builtin.AdminConsoleSessionName)
			if tc.hasJWT {
				sess.Values[sessionkeys.JWT] = tc.seedJWT
			}
			sess.Values[draftKeyA] = `[{"id":"a1"}]`
			sess.Values[draftKeyB] = `[{"id":"b1"}]`

			ClearOnSubjectChange(t.Context(), tc.validator, sess, tc.newSubject, draftKeyA, draftKeyB)

			assert.NotContains(t, sess.Values, draftKeyA)
			assert.NotContains(t, sess.Values, draftKeyB)
			if fake, ok := tc.validator.(*fakeStoredIDTokenValidator); ok {
				assert.Equal(t, tc.wantCalls, fake.calls)
			}
		})
	}
}
