package datatests

import (
	"context"
	"database/sql"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A password change advances the generation while leaving the account enabled.
// Only a grant validated against the new generation may write a token (#1206).
func TestPasswordGrant_PasswordChangedSinceValidation(t *testing.T) {
	ctx := context.Background()
	withRealSigningKeyOn(t, database)
	client := createTestClient(t)
	user := createEnrollableUser(t)
	pending := passwordGrantInput(client, user)
	issuer := passwordGrantIssuerOn(database)

	newHash := fake.Password(64)
	_, err := revocation.RevokeUserAuthStateTx(ctx, database, user.ID, "", revocation.LogoutNotice{}, func(tx *sql.Tx) error {
		return database.SetUserPasswordHash(ctx, tx, user.ID, newHash)
	})
	require.NoError(t, err)

	response, err := issuer.IssuePasswordGrant(ctx, rotationSettings(), pending)
	require.ErrorIs(t, err, issuance.ErrPasswordGrantStale)
	assert.Nil(t, response)
	require.Empty(t, refreshTokensOfClientOn(t, database, client.ID))

	current := reloadUser(t, user.ID)
	require.Equal(t, user.AuthStateGeneration+1, current.AuthStateGeneration)
	response, err = issuer.IssuePasswordGrant(ctx, rotationSettings(), passwordGrantInput(client, current))
	require.NoError(t, err)
	require.NotNil(t, response)
	tokens := refreshTokensOfClientOn(t, database, client.ID)
	require.Len(t, tokens, 1)
	assert.Equal(t, current.AuthStateGeneration, tokens[0].AuthStateGeneration)
}
