package issuance

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 3 for the authorization code grant's redemption: the claim on the code comes before anything
// is minted, and a claim that did not change the row mints nothing (#77). These assertions were the
// token handler's until the redemption moved into the issuer (#437); the mint itself is pinned by
// the TestMintAuthorizationCodeTokens_* cases.

// codeGrantTx is the transaction the authorization code grant checks the account and writes its
// first refresh token in (#1220).
var codeGrantTx = &sql.Tx{}

// expectCodeGrantUserRow registers the grant transaction and the locking user read for a code
// whose account is still enabled at the code's authorization generation.
func expectCodeGrantUserRow(db *datamocks.Database, code *record.Code) *datamocks.RunInTransactionStub {
	stub := datamocks.ExpectRunInTransaction(db, codeGrantTx)
	db.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
		Return(&record.User{ID: code.UserID, Enabled: true, AuthStateGeneration: code.AuthStateGeneration}, nil).Once()
	return stub
}

// armCodeMint arms every read and write minting a code's tokens makes, on a fixture whose scope is
// openid alone, and notes each milestone along the path.
func armCodeMint(t *testing.T, mockDB *datamocks.Database, note func(string)) *record.Code {
	t.Helper()
	now := time.Now().UTC()
	code := &record.Code{
		ID:                  2,
		ClientID:            2,
		UserID:              2,
		Scope:               "openid",
		AuthenticatedAt:     now.Add(-2 * time.Minute),
		SessionIdentifier:   "sid-2",
		ACRLevel:            "urn:goiabada:level1",
		AuthMethods:         "pwd",
		AuthStateGeneration: 3,
		Client:              record.Client{ID: 2, ClientIdentifier: "the-client"},
		User:                record.User{ID: 2, Subject: fake.UUID(), Email: "someone@example.com", Enabled: true, AuthStateGeneration: 3},
	}
	mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Run(func(mock.Arguments) { note("mint") }).Return(nil).Once()
	mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
	}, nil).Once()
	mockDB.On("CodeLoadUser", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
	datamocks.ExpectRunInTransaction(mockDB, codeGrantTx, note)
	mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
		Run(func(mock.Arguments) { note("lock-user") }).
		Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}, nil).Once()
	mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, codeGrantTx, "sid-2").Return(&record.UserSession{
		ID: 1, UserID: 2, Started: now.Add(-30 * time.Minute), LastAccessed: now.Add(-5 * time.Minute),
	}, nil).Once()
	mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
		Run(func(mock.Arguments) { note("insert") }).Return(nil).Once()
	return code
}

// armCodeMintBeforeTx arms the code claim and token signing steps that run before the grant
// transaction opens, returning the code fixture.
func armCodeMintBeforeTx(t *testing.T, mockDB *datamocks.Database, scope string, sessionID string) *record.Code {
	t.Helper()
	now := time.Now().UTC()
	code := &record.Code{
		ID:                  2,
		ClientID:            2,
		UserID:              2,
		Scope:               scope,
		AuthenticatedAt:     now.Add(-2 * time.Minute),
		SessionIdentifier:   sessionID,
		ACRLevel:            "urn:goiabada:level1",
		AuthMethods:         "pwd",
		AuthStateGeneration: 3,
		Client:              record.Client{ID: 2, ClientIdentifier: "the-client"},
		User:                record.User{ID: 2, Subject: fake.UUID(), Email: "someone@example.com", Enabled: true, AuthStateGeneration: 3},
	}
	mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(true, nil).Once()
	mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
	mockDB.On("GetCurrentSigningKey", mock.Anything, (*sql.Tx)(nil)).Return(&record.KeyPair{
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
	}, nil).Once()
	mockDB.On("CodeLoadUser", mock.Anything, (*sql.Tx)(nil), code).Return(nil).Once()
	return code
}

func codeGrantSettings() *record.Settings {
	return &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		UserSessionIdleTimeoutInSeconds:         1200,
		UserSessionMaxLifetimeInSeconds:         2400,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}
}

func TestIssueAuthorizationCodeGrant_ClaimsBeforeMinting(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	var order []string
	note := func(what string) { order = append(order, what) }
	code := armCodeMint(t, mockDB, note)
	mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).
		Run(func(mock.Arguments) { note("claim") }).Return(true, nil).Once()

	response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

	require.NoError(t, err)
	assert.Equal(t, "openid", response.Scope)
	assert.NotEmpty(t, response.AccessToken)
	assert.NotEmpty(t, response.IDToken)
	assert.NotEmpty(t, response.RefreshToken)
	assert.Equal(t, []string{"claim", "mint", "begin", "lock-user", "insert", "commit"}, order,
		"the code is claimed outside the grant transaction, then the user is locked before the first refresh token is inserted (#77, #1220)")
	mockDB.AssertExpectations(t)
}

// A redemption that lost the claim mints nothing and says so with the sentinel the token handler
// answers. The strict double is the assertion that nothing else was read or written: no signing
// key, no user, no refresh token row.
func TestIssueAuthorizationCodeGrant_ALostClaimMintsNothing(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
	logs := logtest.CaptureSlog(t)

	code := &record.Code{ID: 42}
	mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(false, nil).Once()

	response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

	require.ErrorIs(t, err, ErrCodeNotClaimed)
	assert.Nil(t, response)
	mockDB.AssertExpectations(t)

	// A lost claim is an ordinary outcome of a race, traced at Debug and never raised.
	records := logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, slog.LevelDebug, records[0].Level)
	assert.Equal(t, "code could not be claimed, rejecting the redemption", records[0].Message)
	assert.Equal(t, int64(42), records[0].Attrs["code_id"])
	assert.Equal(t, "authorization_code", records[0].Attrs["grant_type"])
}

// A claim the database could not make is a fault, not a lost race: it comes back as itself, never
// as ErrCodeNotClaimed, and nothing is minted.
func TestIssueAuthorizationCodeGrant_AClaimFailureIsAFault(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	failure := errs.New("connection refused")
	code := &record.Code{ID: 1}
	mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(false, failure).Once()

	response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

	require.ErrorIs(t, err, failure)
	require.NotErrorIs(t, err, ErrCodeNotClaimed)
	assert.Nil(t, response)
	mockDB.AssertExpectations(t)
}

// A mint that fails after a won claim leaves the code spent: the failure comes back and nothing
// gives the code back, which is the price of never issuing two token sets from one code (#77).
func TestIssueAuthorizationCodeGrant_AFailedMintAfterTheClaimIsAFault(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	failure := errs.New("connection refused")
	code := &record.Code{ID: 1}
	mockDB.On("MarkCodeAsUsed", mock.Anything, (*sql.Tx)(nil), code.ID).Return(true, nil).Once()
	mockDB.On("CodeLoadClient", mock.Anything, (*sql.Tx)(nil), code).Return(failure).Once()

	response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

	require.ErrorIs(t, err, failure)
	assert.Nil(t, response)
	mockDB.AssertExpectations(t)
}

// Account state is rechecked under the user row lock before the first refresh token is inserted
// (#1220). Missing, disabled and superseded accounts are refused without writing a refresh token,
// for both session-bound and offline grants, even when CodeLoadUser already saw a newer generation
// on code.User.
func TestIssueAuthorizationCodeGrant_RevokedBeforeIssuance(t *testing.T) {
	for _, tc := range []struct {
		name       string
		scope      string
		sessionID  string
		loadedUser *record.User
		current    *record.User
		wantErr    error
	}{
		{
			name:       "deleted account",
			scope:      "openid",
			sessionID:  "sid-2",
			current:    nil,
			loadedUser: &record.User{ID: 2, Subject: fake.UUID(), Enabled: true, AuthStateGeneration: 3},
			wantErr:    ErrAuthorizationCodeStale,
		},
		{
			name:       "disabled account with same generation",
			scope:      "openid",
			sessionID:  "sid-2",
			current:    &record.User{ID: 2, Enabled: false, AuthStateGeneration: 3},
			loadedUser: &record.User{ID: 2, Subject: fake.UUID(), Enabled: true, AuthStateGeneration: 3},
			wantErr:    ErrAuthorizationCodeUserDisabled,
		},
		{
			name:       "disabled account with advanced generation preserves disabled reason",
			scope:      "openid",
			sessionID:  "sid-2",
			current:    &record.User{ID: 2, Enabled: false, AuthStateGeneration: 4},
			loadedUser: &record.User{ID: 2, Subject: fake.UUID(), Enabled: true, AuthStateGeneration: 4},
			wantErr:    ErrAuthorizationCodeUserDisabled,
		},
		{
			name:       "disabled then enabled again is refused on advanced generation without disabled reason",
			scope:      "openid",
			sessionID:  "sid-2",
			current:    &record.User{ID: 2, Enabled: true, AuthStateGeneration: 4},
			loadedUser: &record.User{ID: 2, Subject: fake.UUID(), Enabled: true, AuthStateGeneration: 4},
			wantErr:    ErrAuthorizationCodeStale,
		},
		{
			name:       "offline grant with superseded generation",
			scope:      "openid offline_access",
			sessionID:  "",
			current:    &record.User{ID: 2, Enabled: true, AuthStateGeneration: 4},
			loadedUser: &record.User{ID: 2, Subject: fake.UUID(), Enabled: true, AuthStateGeneration: 4},
			wantErr:    ErrAuthorizationCodeStale,
		},
		{
			name:       "offline grant with disabled account",
			scope:      "openid offline_access",
			sessionID:  "",
			current:    &record.User{ID: 2, Enabled: false, AuthStateGeneration: 4},
			loadedUser: &record.User{ID: 2, Subject: fake.UUID(), Enabled: false, AuthStateGeneration: 4},
			wantErr:    ErrAuthorizationCodeUserDisabled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

			code := armCodeMintBeforeTx(t, mockDB, tc.scope, tc.sessionID)
			code.User = *tc.loadedUser
			stub := datamocks.ExpectRunInTransaction(mockDB, codeGrantTx)
			mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
				Return(tc.current, nil).Once()

			response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

			require.ErrorIs(t, err, tc.wantErr)
			require.ErrorIs(t, stub.BodyErr, tc.wantErr)
			if errors.Is(tc.wantErr, ErrAuthorizationCodeStale) {
				require.NotErrorIs(t, err, ErrAuthorizationCodeUserDisabled)
			} else {
				require.NotErrorIs(t, err, ErrAuthorizationCodeStale)
			}
			assert.Nil(t, response)
			mockDB.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
			mockDB.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
			mockDB.AssertExpectations(t)
		})
	}
}

// A failed locking read of the user's row is a fault, never a refusal, and writes no refresh token.
func TestIssueAuthorizationCodeGrant_AFailedReadOfTheUsersRowIsAFault(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	code := armCodeMintBeforeTx(t, mockDB, "openid offline_access", "")
	datamocks.ExpectRunInTransaction(mockDB, codeGrantTx)
	boom := errs.New("connection reset")
	mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).Return(nil, boom).Once()

	response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

	require.ErrorIs(t, err, boom)
	require.NotErrorIs(t, err, ErrAuthorizationCodeUserDisabled)
	require.NotErrorIs(t, err, ErrAuthorizationCodeStale)
	assert.Nil(t, response)
	mockDB.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
	mockDB.AssertExpectations(t)
}

// A failed or uncertain commit cannot return tokens even when the transaction body succeeded.
func TestIssueAuthorizationCodeGrant_AFailedCommitReturnsNoTokens(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

	code := armCodeMintBeforeTx(t, mockDB, "openid offline_access", "")
	commitErr := errs.New("commit outcome unknown")
	stub := datamocks.ExpectRunInTransactionThenFail(mockDB, codeGrantTx, commitErr)
	mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
		Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}, nil).Once()
	mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
		Return(nil).Once()

	response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

	require.ErrorIs(t, err, commitErr)
	require.NoError(t, stub.BodyErr)
	assert.Nil(t, response)
	mockDB.AssertExpectations(t)
}

// A deadlock retry rechecks the user on the new attempt and exposes only the final attempt's outcome.
func TestIssueAuthorizationCodeGrant_DeadlockRetryExposesOnlyFinalOutcome(t *testing.T) {
	t.Run("first attempt succeeds then retry sees revoked user", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

		code := armCodeMintBeforeTx(t, mockDB, "openid offline_access", "")
		stub := datamocks.ExpectRunInTransactionRerun(mockDB, codeGrantTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
			Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}, nil).Once()
		mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()
		mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
			Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 4}, nil).Once()

		response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

		require.ErrorIs(t, err, ErrAuthorizationCodeStale)
		require.ErrorIs(t, stub.BodyErr, ErrAuthorizationCodeStale)
		assert.Nil(t, response)
		mockDB.AssertNumberOfCalls(t, "CreateRefreshToken", 1)
		mockDB.AssertExpectations(t)
	})

	t.Run("retry succeeds on second attempt", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		issuer := NewTokenIssuer(mockDB, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)

		code := armCodeMintBeforeTx(t, mockDB, "openid offline_access", "")
		stub := datamocks.ExpectRunInTransactionRerun(mockDB, codeGrantTx)
		mockDB.On("GetUserByIDForUpdate", mock.Anything, codeGrantTx, code.UserID).
			Return(&record.User{ID: 2, Enabled: true, AuthStateGeneration: 3}, nil).Twice()
		mockDB.On("CreateRefreshToken", mock.Anything, codeGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Twice()

		response, err := issuer.IssueAuthorizationCodeGrant(context.Background(), codeGrantSettings(), code, "")

		require.NoError(t, err)
		require.NoError(t, stub.BodyErr)
		require.NotNil(t, response)
		assert.NotEmpty(t, response.RefreshToken)
		mockDB.AssertExpectations(t)
	})
}
