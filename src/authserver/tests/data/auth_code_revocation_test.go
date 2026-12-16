package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Authorization-code redemption takes the user's row lock (GetUserByIDForUpdate) and inserts its
// first refresh token in one transaction after claiming the code (#1220). Account revocation
// (disable, password change, password reset, admin password set, recover) takes the same user row
// first, so the two serialize deterministically:
//
//   - Account revocation commits first: the exchange fails, writes no refresh token, and leaves the
//     claimed code spent — even for an offline grant or a grant tied to the session kept across a
//     self-service password change.
//   - Issuance commits first: the exchange succeeds and the revocation's sweep sees the new refresh
//     token and applies the account change to it.

type authCodeRedemptionResult struct {
	response *oauth.TokenResponse
	err      error
}

type authCodeFixture struct {
	client  *record.Client
	user    *record.User
	session *record.UserSession
	code    *record.Code
}

func newAuthCodeFixture(t *testing.T, db data.Database, offline bool) *authCodeFixture {
	t.Helper()
	ctx := context.Background()

	client := createTestClientOn(t, db)
	user := createEnrollableUserOn(t, db)

	// IssueAuthCode always requires and records the originating browser session, even when
	// offline_access is granted; only the resulting offline refresh token omits SessionIdentifier.
	session := createTestUserSessionOn(t, db, user.ID)
	session.AuthStateGeneration = user.AuthStateGeneration
	require.NoError(t, db.UpdateUserSession(ctx, nil, session))

	scope := "openid"
	if offline {
		scope = "openid offline_access"
	}

	code := createCodeForFixture(t, db, client.ID, user.ID, scope, session.SessionIdentifier, user.AuthStateGeneration)
	return &authCodeFixture{
		client:  client,
		user:    user,
		session: session,
		code:    code,
	}
}

func createCodeForFixture(t *testing.T, db data.Database, clientID, userID int64, scope, sessionID string, authStateGeneration int64) *record.Code {
	t.Helper()
	random := fake.LetterN(8)
	code := &record.Code{
		ClientID:            clientID,
		UserID:              userID,
		Code:                "authcode_" + random,
		CodeHash:            "authcodehash_" + random,
		CodeChallenge:       sql.NullString{String: "challenge_" + random, Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               scope,
		State:               "state_" + random,
		Nonce:               "nonce_" + random,
		IPAddress:           "192.168.1.1",
		UserAgent:           "Mozilla/5.0",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   sessionID,
		ACRLevel:            record.ACRLevel1,
		AuthMethods:         "pwd",
		AuthStateGeneration: authStateGeneration,
		Used:                false,
	}
	require.NoError(t, db.CreateCode(context.Background(), nil, code))
	return code
}

func readValidatedCode(t *testing.T, db data.Database, code *record.Code) *record.Code {
	t.Helper()
	read, err := db.GetCodeByCodeHash(context.Background(), nil, code.CodeHash, false)
	require.NoError(t, err)
	require.NotNil(t, read)
	require.NoError(t, db.CodeLoadClient(context.Background(), nil, read))
	require.NoError(t, db.CodeLoadUser(context.Background(), nil, read))
	return read
}

func revokePassword(ctx context.Context, db data.Database, userID int64, exceptSid string, pause func(tx *sql.Tx)) error {
	_, err := revocation.RevokeUserAuthStateTx(ctx, db, userID, exceptSid, revocation.LogoutNotice{}, func(tx *sql.Tx) error {
		if err := db.SetUserPasswordHash(ctx, tx, userID, fake.Password(64)); err != nil {
			return err
		}
		if pause != nil {
			pause(tx)
		}
		return nil
	})
	return err
}

func disableUserAccount(ctx context.Context, db data.Database, userID int64, pause func(tx *sql.Tx)) error {
	_, err := revocation.RevokeUserAuthStateTx(ctx, db, userID, "", revocation.LogoutNotice{}, func(tx *sql.Tx) error {
		locked, readErr := db.GetUserByIDForUpdate(ctx, tx, userID)
		if readErr != nil {
			return readErr
		}
		locked.Enabled = false
		if updateErr := db.UpdateUser(ctx, tx, locked); updateErr != nil {
			return updateErr
		}
		if pause != nil {
			pause(tx)
		}
		return nil
	})
	return err
}

func startCodeRedemption(t *testing.T, ctx context.Context, pause *pausingInserts, code *record.Code) (*sql.Tx, chan authCodeRedemptionResult) {
	t.Helper()
	outcome := make(chan authCodeRedemptionResult, 1)
	go func() {
		response, err := refreshIssuerOn(pause).IssueAuthorizationCodeGrant(ctx, rotationSettings(), code, "")
		outcome <- authCodeRedemptionResult{response: response, err: err}
	}()

	select {
	case tx := <-pause.paused:
		return tx, outcome
	case result := <-outcome:
		t.Fatalf("the code redemption finished before inserting its refresh token: %v", result.err)
	case <-time.After(blockedCeiling):
		t.Fatal("the code redemption never reached its refresh token insert")
	}
	return nil, nil
}

// Account revocation commits between validation and redemption: the exchange is refused with no
// refresh token written and the claimed code stays spent, even for an offline grant or a grant
// tied to the session kept across a self-service password change. A fresh code issued under the
// current generation still succeeds (#1220).
func TestAuthorizationCodeGrant_RevocationBeforeRedemption(t *testing.T) {
	t.Run("offline grant after password reset and fresh success control", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, database)

		f := newAuthCodeFixture(t, database, true)
		before := userGenerationOn(t, database, f.user.ID)
		pending := readValidatedCode(t, database, f.code)

		require.NoError(t, revokePassword(ctx, database, f.user.ID, "", nil))

		response, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), pending, "")
		require.ErrorIs(t, err, issuance.ErrAuthorizationCodeStale)
		assert.Nil(t, response)

		spent, err := database.GetCodeByID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.True(t, spent.Used, "a refused redemption after claim leaves the code spent")
		tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.Empty(t, tokens, "a refused redemption inserts no refresh token")

		// Success control: a fresh code authorized under the new generation succeeds.
		current := reloadUser(t, f.user.ID)
		require.Equal(t, before+1, current.AuthStateGeneration)
		freshSession := createTestUserSessionOn(t, database, f.user.ID)
		freshSession.AuthStateGeneration = current.AuthStateGeneration
		require.NoError(t, database.UpdateUserSession(ctx, nil, freshSession))
		freshCode := createCodeForFixture(t, database, f.client.ID, f.user.ID, "openid offline_access", freshSession.SessionIdentifier, current.AuthStateGeneration)
		freshResp, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), readValidatedCode(t, database, freshCode), "")
		require.NoError(t, err)
		require.NotNil(t, freshResp)
		freshTokens, err := database.GetRefreshTokensByCodeID(ctx, nil, freshCode.ID)
		require.NoError(t, err)
		require.Len(t, freshTokens, 1)
		assert.Equal(t, issuance.TokenTypeOffline.String(), freshTokens[0].RefreshTokenType)
		assert.Empty(t, freshTokens[0].SessionIdentifier)
		assert.Equal(t, current.AuthStateGeneration, freshTokens[0].AuthStateGeneration)
	})

	t.Run("kept session after self-service password change and fresh success control", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, database)

		f := newAuthCodeFixture(t, database, false)
		before := userGenerationOn(t, database, f.user.ID)
		pending := readValidatedCode(t, database, f.code)

		require.NoError(t, revokePassword(ctx, database, f.user.ID, f.session.SessionIdentifier, nil))

		// The session survived and was promoted, so any refusal comes from the generation check,
		// not a missing session row.
		keptSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, f.session.SessionIdentifier)
		require.NoError(t, err)
		require.NotNil(t, keptSession, "the self-service password change kept this session")
		assert.Equal(t, before+1, keptSession.AuthStateGeneration)

		response, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), pending, "")
		require.ErrorIs(t, err, issuance.ErrAuthorizationCodeStale)
		assert.Nil(t, response)

		spent, err := database.GetCodeByID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.True(t, spent.Used)
		tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.Empty(t, tokens)

		// Success control: a new code issued on the kept session at the new generation succeeds.
		current := reloadUser(t, f.user.ID)
		require.Equal(t, before+1, current.AuthStateGeneration)
		freshCode := createCodeForFixture(t, database, f.client.ID, f.user.ID, "openid", f.session.SessionIdentifier, current.AuthStateGeneration)
		freshResp, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), readValidatedCode(t, database, freshCode), "")
		require.NoError(t, err)
		require.NotNil(t, freshResp)
		freshTokens, err := database.GetRefreshTokensByCodeID(ctx, nil, freshCode.ID)
		require.NoError(t, err)
		require.Len(t, freshTokens, 1)
		assert.Equal(t, current.AuthStateGeneration, freshTokens[0].AuthStateGeneration)
	})

	t.Run("offline grant after admin disables user", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, database)

		f := newAuthCodeFixture(t, database, true)
		pending := readValidatedCode(t, database, f.code)

		require.NoError(t, disableUserAccount(ctx, database, f.user.ID, nil))

		response, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), pending, "")
		require.ErrorIs(t, err, issuance.ErrAuthorizationCodeUserDisabled)
		assert.Nil(t, response)

		spent, err := database.GetCodeByID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.True(t, spent.Used)
		tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.Empty(t, tokens)
	})

	t.Run("session-bound grant after admin disables user preserves disabled error", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, database)

		f := newAuthCodeFixture(t, database, false)
		pending := readValidatedCode(t, database, f.code)

		require.NoError(t, disableUserAccount(ctx, database, f.user.ID, nil))

		response, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), pending, "")
		require.ErrorIs(t, err, issuance.ErrAuthorizationCodeUserDisabled)
		assert.Nil(t, response)

		spent, err := database.GetCodeByID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.True(t, spent.Used)
		tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		assert.Empty(t, tokens)
	})
}

// Issuance commits first, then account revocation runs: the revocation covers the newly committed
// grant according to the existing rules (#1220).
func TestAuthorizationCodeGrant_RedemptionBeforeRevocation(t *testing.T) {
	t.Run("offline grant then unconditional revocation revokes the grant", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, database)

		f := newAuthCodeFixture(t, database, true)
		before := userGenerationOn(t, database, f.user.ID)

		response, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), readValidatedCode(t, database, f.code), "")
		require.NoError(t, err)
		require.NotNil(t, response)

		require.NoError(t, revokePassword(ctx, database, f.user.ID, "", nil))

		assert.Equal(t, before+1, userGenerationOn(t, database, f.user.ID))
		tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.Equal(t, issuance.TokenTypeOffline.String(), tokens[0].RefreshTokenType)
		assert.Empty(t, tokens[0].SessionIdentifier)
		assert.True(t, tokens[0].Revoked, "unconditional revocation sweeps the committed grant")
	})

	t.Run("session-bound grant then self-service password change promotes the kept session grant", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, database)

		f := newAuthCodeFixture(t, database, false)
		before := userGenerationOn(t, database, f.user.ID)

		response, err := refreshIssuerOn(database).IssueAuthorizationCodeGrant(ctx, rotationSettings(), readValidatedCode(t, database, f.code), "")
		require.NoError(t, err)
		require.NotNil(t, response)

		require.NoError(t, revokePassword(ctx, database, f.user.ID, f.session.SessionIdentifier, nil))

		assert.Equal(t, before+1, userGenerationOn(t, database, f.user.ID))
		tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
		require.NoError(t, err)
		require.Len(t, tokens, 1)
		assert.False(t, tokens[0].Revoked, "kept session's committed grant stays live")
		assert.Equal(t, before+1, tokens[0].AuthStateGeneration, "and is promoted to the new generation")
	})
}

// Redemption holds the user row at its first refresh token insert when account revocation arrives
// on another connection: revocation waits for the user row, redemption commits, and revocation
// sweeps or promotes the newly inserted grant without deadlock (#1220).
func TestAuthorizationCodeGrant_RevocationArrivingWhileRedemptionHoldsTheRow(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)

	for _, tc := range []struct {
		name         string
		offline      bool
		keepSession  bool
		expectRevoke bool
	}{
		{"offline grant and unconditional revocation", true, false, true},
		{"kept session grant and self-service password change", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := secondDatabase(t)
			withRealSigningKeyOn(t, database)
			logs := logtest.CaptureSlog(t)
			ctx, cancel := context.WithTimeout(context.Background(), lockWaitCeiling)
			defer cancel()

			f := newAuthCodeFixture(t, database, tc.offline)
			before := userGenerationOn(t, database, f.user.ID)
			pause := newPausingInserts(t, database)
			tx, redemption := startCodeRedemption(t, ctx, pause, readValidatedCode(t, database, f.code))

			exceptSid := ""
			if tc.keepSession {
				exceptSid = f.session.SessionIdentifier
			}
			change := goBlocked(t, "the account revocation", tx, func(reached func()) error {
				reached()
				return revokePassword(ctx, other, f.user.ID, exceptSid, nil)
			})
			change.requireBlocked(t)
			change.requireStillWaiting(t)

			pause.proceed()
			result := <-redemption
			require.NoError(t, result.err)
			require.NotNil(t, result.response)
			require.NoError(t, change.await(t), "revocation commits once redemption releases the user row")

			assert.Equal(t, before+1, userGenerationOn(t, database, f.user.ID))
			tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
			require.NoError(t, err)
			require.Len(t, tokens, 1)
			if tc.expectRevoke {
				assert.Equal(t, issuance.TokenTypeOffline.String(), tokens[0].RefreshTokenType)
				assert.Empty(t, tokens[0].SessionIdentifier)
				assert.True(t, tokens[0].Revoked, "revocation swept the newly committed grant")
			} else {
				assert.False(t, tokens[0].Revoked, "self-service password change kept the preserved session's grant")
				assert.Equal(t, before+1, tokens[0].AuthStateGeneration)
			}
			requireNoDeadlockRerun(t, logs)
		})
	}
}

// Account revocation holds the user row after its write when redemption arrives on another
// connection: redemption claims the code outside the transaction and waits behind the account
// update; once revocation commits, redemption checks the committed state before insertion and
// refuses with no refresh token written while leaving the code spent (#1220).
func TestAuthorizationCodeGrant_RedemptionArrivingWhileRevocationHoldsTheRow(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)

	for _, tc := range []struct {
		name        string
		offline     bool
		disable     bool
		keepSession bool
	}{
		{"offline grant while password reset holds the row", true, false, false},
		{"offline grant while admin disable holds the row", true, true, false},
		{"kept session grant while self-service password change holds the row", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := secondDatabase(t)
			withRealSigningKeyOn(t, database)
			logs := logtest.CaptureSlog(t)
			ctx, cancel := context.WithTimeout(context.Background(), lockWaitCeiling)
			defer cancel()

			f := newAuthCodeFixture(t, database, tc.offline)
			before := userGenerationOn(t, database, f.user.ID)
			pending := readValidatedCode(t, database, f.code)

			held := newBarrier(t, "the account revocation")
			changed := make(chan error, 1)
			go func() {
				if tc.disable {
					changed <- disableUserAccount(ctx, database, f.user.ID, held.arriveBefore)
					return
				}
				exceptSid := ""
				if tc.keepSession {
					exceptSid = f.session.SessionIdentifier
				}
				changed <- revokePassword(ctx, database, f.user.ID, exceptSid, held.arriveBefore)
			}()
			changeTx := held.awaitParked(t)

			redemption := goBlocked(t, "the code redemption", changeTx, func(reached func()) authCodeRedemptionResult {
				reached()
				resp, err := refreshIssuerOn(other).IssueAuthorizationCodeGrant(ctx, rotationSettings(), pending, "")
				return authCodeRedemptionResult{response: resp, err: err}
			})
			redemption.requireBlocked(t)
			redemption.requireStillWaiting(t)

			held.releaseParked()
			require.NoError(t, awaitWorker(t, "the account revocation", changed))
			result := redemption.await(t)

			if tc.disable {
				require.ErrorIs(t, result.err, issuance.ErrAuthorizationCodeUserDisabled)
			} else {
				require.ErrorIs(t, result.err, issuance.ErrAuthorizationCodeStale)
			}
			assert.Nil(t, result.response)
			assert.Equal(t, before+1, userGenerationOn(t, database, f.user.ID))

			spent, err := database.GetCodeByID(ctx, nil, f.code.ID)
			require.NoError(t, err)
			assert.True(t, spent.Used, "the code claim committed before the wait and stays spent")
			tokens, err := database.GetRefreshTokensByCodeID(ctx, nil, f.code.ID)
			require.NoError(t, err)
			assert.Empty(t, tokens, "the refused redemption inserted no refresh token")

			if tc.keepSession {
				keptSession, err := database.GetUserSessionBySessionIdentifier(ctx, nil, f.session.SessionIdentifier)
				require.NoError(t, err)
				require.NotNil(t, keptSession)
				assert.Equal(t, before+1, keptSession.AuthStateGeneration)
			}
			requireNoDeadlockRerun(t, logs)
		})
	}
}
