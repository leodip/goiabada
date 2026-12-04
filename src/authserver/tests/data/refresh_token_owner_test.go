package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGetRefreshTokenOwnerClientIDByJTI checks the narrow ownership projection on every engine
// (#949 decision 4): password-grant rows project refresh_tokens.client_id, code-descended rows
// project codes.client_id, both live and revoked rows answer their owner, absent and trailing-space
// JTIs answer not found, and an empty JTI is an error.
func TestGetRefreshTokenOwnerClientIDByJTI(t *testing.T) {
	ctx := context.Background()
	user := createTestUser(t)
	passwordClient := createTestClient(t)
	codeClient := createTestClient(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	createROPC := func(revoked bool) *record.RefreshToken {
		jti := fake.UUID()
		rt := &record.RefreshToken{
			UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
			ClientID:             sql.NullInt64{Int64: passwordClient.ID, Valid: true},
			RefreshTokenJTI:      jti,
			FirstRefreshTokenJTI: jti,
			RefreshTokenType:     "Offline",
			Scope:                "openid offline_access",
			IssuedAt:             sql.NullTime{Time: now, Valid: true},
			ExpiresAt:            sql.NullTime{Time: now.Add(time.Hour), Valid: true},
			MaxLifetime:          sql.NullTime{Time: now.Add(2 * time.Hour), Valid: true},
			Revoked:              revoked,
		}
		require.NoError(t, database.CreateRefreshToken(ctx, nil, rt))
		return rt
	}

	createCodeToken := func(revoked bool) *record.RefreshToken {
		code := createTestCode(t, codeClient.ID, user.ID)
		jti := fake.UUID()
		rt := &record.RefreshToken{
			CodeID:               sql.NullInt64{Int64: code.ID, Valid: true},
			RefreshTokenJTI:      jti,
			FirstRefreshTokenJTI: jti,
			SessionIdentifier:    code.SessionIdentifier,
			RefreshTokenType:     "Refresh",
			Scope:                "openid",
			IssuedAt:             sql.NullTime{Time: now, Valid: true},
			ExpiresAt:            sql.NullTime{Time: now.Add(time.Hour), Valid: true},
			MaxLifetime:          sql.NullTime{Time: now.Add(2 * time.Hour), Valid: true},
			Revoked:              revoked,
		}
		require.NoError(t, database.CreateRefreshToken(ctx, nil, rt))
		return rt
	}

	t.Run("password grant projection returns refresh_tokens.client_id whether live or revoked", func(t *testing.T) {
		for _, revoked := range []bool{false, true} {
			rt := createROPC(revoked)
			ownerID, found, err := database.GetRefreshTokenOwnerClientIDByJTI(ctx, nil, rt.RefreshTokenJTI)
			require.NoError(t, err)
			assert.True(t, found)
			assert.Equal(t, passwordClient.ID, ownerID)
		}
	})

	t.Run("code-descended projection returns codes.client_id whether live or revoked", func(t *testing.T) {
		for _, revoked := range []bool{false, true} {
			rt := createCodeToken(revoked)
			ownerID, found, err := database.GetRefreshTokenOwnerClientIDByJTI(ctx, nil, rt.RefreshTokenJTI)
			require.NoError(t, err)
			assert.True(t, found)
			assert.Equal(t, codeClient.ID, ownerID)
		}
	})

	t.Run("absent row and trailing-space jti are not found", func(t *testing.T) {
		rt := createROPC(false)

		ownerID, found, err := database.GetRefreshTokenOwnerClientIDByJTI(ctx, nil, fake.UUID())
		require.NoError(t, err)
		assert.False(t, found)
		assert.Zero(t, ownerID)

		ownerID, found, err = database.GetRefreshTokenOwnerClientIDByJTI(ctx, nil, rt.RefreshTokenJTI+" ")
		require.NoError(t, err)
		assert.False(t, found, "trailing-space padding must not match a stored jti")
		assert.Zero(t, ownerID)
	})

	t.Run("empty jti is an error", func(t *testing.T) {
		ownerID, found, err := database.GetRefreshTokenOwnerClientIDByJTI(ctx, nil, "")
		require.Error(t, err)
		assert.False(t, found)
		assert.Zero(t, ownerID)
	})
}
