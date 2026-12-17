package issuance

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A rename of a client revokes its grants in the rename's transaction (#710 decision 5). A password
// grant has no code for that sweep to mark and, until its first refresh token is written, no family
// to record, so the grant is ordered against the rename through the client's row: it writes its
// first refresh token in a transaction that takes that row, without changing it, and reads the
// identifier again. Committed first, the rename's sweep finds its token; run after the rename, it
// finds the identifier it was asked for is no longer the client's and issues nothing. What an
// engine does with the two transactions is the data tier's; this file holds the statements and
// their order.

// passwordGrantTx is the transaction the password grant writes its first refresh token in.
var passwordGrantTx = &sql.Tx{}

// expectPasswordGrantClientRow registers that transaction and the locking reads of the user and
// client in it, answering row for the client and an account without two-factor authentication.
func expectPasswordGrantClientRow(db *datamocks.Database, clientID int64, row *record.Client) *datamocks.RunInTransactionStub {
	return expectPasswordGrantRows(db, &record.User{Enabled: true}, clientID, row)
}

func expectPasswordGrantRows(db *datamocks.Database, user *record.User, clientID int64, row *record.Client) *datamocks.RunInTransactionStub {
	stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
	db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, mock.Anything).
		Return(user, nil).Once()
	db.On("GetClientByIDForUpdate", mock.Anything, passwordGrantTx, clientID).Return(row, nil).Once()
	return stub
}

// passwordGrantIssuer is a password grant's issuer over a strict mock, with what every grant reads
// before its first refresh token registered.
func passwordGrantIssuer(t *testing.T) (*TokenIssuer, *datamocks.Database, *ROPCGrantInput, *record.Settings) {
	t.Helper()

	db := datamocks.NewDatabase(t)
	user := &record.User{ID: 1, Subject: fake.UUID(), Email: "user@example.com", Enabled: true}
	client := &record.Client{ID: 5, ClientIdentifier: "ropc-client"}

	db.On("GetCurrentSigningKey", mock.Anything, mock.Anything).Return(&record.KeyPair{
		ID:            1,
		KeyIdentifier: "test-key-id",
		PrivateKeyPEM: encryptPEM(t, getTestPrivateKey(t)),
		PublicKeyPEM:  getTestPublicKey(t),
	}, nil)

	settings := &record.Settings{
		Issuer:                                  "https://test-issuer.com",
		TokenExpirationInSeconds:                600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 3600,
	}
	issuer := NewTokenIssuer(db, "http://localhost:8081", "http://localhost:9091", testDataCipher, nil)
	return issuer, db, &ROPCGrantInput{Client: client, User: user, Scope: "openid"}, settings
}

// The first refresh token is written on the transaction that read the client's row with its lock,
// after that read, and the client's identifier is unchanged, so the grant is issued.
func TestIssuePasswordGrant_WritesItsFirstRefreshTokenUnderTheClientsRow(t *testing.T) {
	issuer, db, input, settings := passwordGrantIssuer(t)
	stub := expectPasswordGrantClientRow(db, 5, &record.Client{ID: 5, ClientIdentifier: "ropc-client"})
	var written *record.RefreshToken
	db.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
		Run(func(args mock.Arguments) { written = args.Get(2).(*record.RefreshToken) }).
		Return(nil).Once()

	response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

	require.NoError(t, err)
	require.NotNil(t, response)
	assert.NotEmpty(t, response.AccessToken)
	assert.NotEmpty(t, response.IDToken)
	assert.NotEmpty(t, response.RefreshToken)
	require.NoError(t, stub.BodyErr)
	require.NotNil(t, written)
	assert.Equal(t, int64(5), written.ClientID.Int64)
	assert.Less(t, callIndexOn(t, db, "GetUserByIDForUpdate"), callIndexOn(t, db, "GetClientByIDForUpdate"),
		"the user's row is taken before the client's row, matching IssueAuthCode's lock order (#949 decision 8)")
	assert.Less(t, callIndexOn(t, db, "GetClientByIDForUpdate"), callIndexOn(t, db, "CreateRefreshToken"),
		"the client's row is read under its lock before the refresh token is written")
}

func TestIssuePasswordGrant_RevokedBeforeIssuance(t *testing.T) {
	for _, tc := range []struct {
		name    string
		current *record.User
	}{
		{"deleted", nil},
		{"disabled", &record.User{ID: 1, Enabled: false}},
		{"authentication generation advanced", &record.User{ID: 1, Enabled: true, AuthStateGeneration: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, db, input, settings := passwordGrantIssuer(t)
			stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
			db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
				Return(tc.current, nil).Once()

			response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

			require.ErrorIs(t, err, ErrPasswordGrantStale)
			require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantStale)
			assert.Nil(t, response)
			db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// Two-factor authentication was turned on after validation read the user row and before this
// grant wrote its first refresh token: the grant is refused with ErrPasswordGrantTwoFactorEnabled,
// reads no client row, writes no refresh token and hands back no token at all (#949 decision 8,
// #1109 decision 7).
func TestIssuePasswordGrant_TwoFactorEnabledMeanwhileIsRefused(t *testing.T) {
	t.Run("OTP enabled", func(t *testing.T) {
		issuer, db, input, settings := passwordGrantIssuer(t)
		stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
		db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true}, nil).Once()

		response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

		require.ErrorIs(t, err, ErrPasswordGrantTwoFactorEnabled)
		assert.Nil(t, response, "nothing is issued")
		require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantTwoFactorEnabled, "the transaction is rolled back")
		db.AssertNotCalled(t, "GetClientByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("locked-out OTP still counts as held", func(t *testing.T) {
		issuer, db, input, settings := passwordGrantIssuer(t)
		stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
		db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{
				ID:                     1,
				Enabled:                true,
				OTPEnabled:             true,
				OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
			}, nil).Once()

		response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

		require.ErrorIs(t, err, ErrPasswordGrantTwoFactorEnabled)
		assert.Nil(t, response)
		require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantTwoFactorEnabled)
		db.AssertNotCalled(t, "GetClientByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("uses shared level-2 holding predicate independent of selection", func(t *testing.T) {
		reg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: nil},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Held:          func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
					Step:          signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "security_key", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
					Step:               signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				},
			},
		)
		require.NoError(t, err)

		// Locked user holds unselected registered level-2 method (OTPEnabled is false): refused.
		issuer, db, input, settings := passwordGrantIssuer(t)
		issuer.WithRegistry(reg)
		stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
		db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false, PhoneNumberVerified: true}, nil).Once()

		response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

		require.ErrorIs(t, err, ErrPasswordGrantTwoFactorEnabled)
		assert.Nil(t, response)
		require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantTwoFactorEnabled)
		db.AssertNotCalled(t, "GetClientByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)

		// Locked user has OTPEnabled=true, holds no level-2 method in this registry, and generation matches: issued.
		issuer2, db2, input2, settings2 := passwordGrantIssuer(t)
		issuer2.WithRegistry(reg)
		stub2 := datamocks.ExpectRunInTransaction(db2, passwordGrantTx)
		db2.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, PhoneNumberVerified: false}, nil).Once()
		db2.On("GetClientByIDForUpdate", mock.Anything, passwordGrantTx, int64(5)).
			Return(&record.Client{ID: 5, ClientIdentifier: "ropc-client"}, nil).Once()
		db2.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		response2, err := issuer2.IssuePasswordGrant(context.Background(), settings2, input2)

		require.NoError(t, err)
		require.NotNil(t, response2)
		assert.NotEmpty(t, response2.RefreshToken)
		require.NoError(t, stub2.BodyErr)
	})
}

// Two-factor authentication was turned on AND removed again between password validation and the
// grant's locking read: otp_enabled is false again, while otp_config_generation advanced twice.
// The stale grant must still be refused before touching the client row or writing any token; a
// fresh grant validated after the removal matches the new generation and succeeds (#949 decision 8,
// #1109 decision 7).
func TestIssuePasswordGrant_InterveningEnrolmentAndRemovalIsRefusedAndFreshRequestSucceeds(t *testing.T) {
	t.Run("stale request validated before enrolment and removal is refused", func(t *testing.T) {
		issuer, db, input, settings := passwordGrantIssuer(t)
		input.User.Level2Generation = 4
		stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
		db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false, Level2Generation: 6}, nil).Once()

		response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

		require.ErrorIs(t, err, ErrPasswordGrantTwoFactorEnabled)
		assert.Nil(t, response, "nothing is issued")
		require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantTwoFactorEnabled, "the transaction is rolled back")
		db.AssertNotCalled(t, "GetClientByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("ahead generation snapshot mismatch is also refused", func(t *testing.T) {
		issuer, db, input, settings := passwordGrantIssuer(t)
		input.User.Level2Generation = 6
		stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
		db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false, Level2Generation: 4}, nil).Once()

		response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

		require.ErrorIs(t, err, ErrPasswordGrantTwoFactorEnabled)
		assert.Nil(t, response, "nothing is issued")
		require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantTwoFactorEnabled, "the transaction is rolled back")
		db.AssertNotCalled(t, "GetClientByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("fresh request validated after removal succeeds", func(t *testing.T) {
		issuer, db, input, settings := passwordGrantIssuer(t)
		input.User.Level2Generation = 6
		stub := datamocks.ExpectRunInTransaction(db, passwordGrantTx)
		db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false, Level2Generation: 6}, nil).Once()
		db.On("GetClientByIDForUpdate", mock.Anything, passwordGrantTx, int64(5)).
			Return(&record.Client{ID: 5, ClientIdentifier: "ropc-client"}, nil).Once()
		db.On("CreateRefreshToken", mock.Anything, passwordGrantTx, mock.AnythingOfType("*record.RefreshToken")).
			Return(nil).Once()

		response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

		require.NoError(t, err)
		require.NotNil(t, response)
		assert.NotEmpty(t, response.RefreshToken)
		require.NoError(t, stub.BodyErr)
	})
}

// A failed read of the user's row is a fault, never read as two-factor enabled or off.
func TestIssuePasswordGrant_AFailedReadOfTheUsersRowIsAFault(t *testing.T) {
	issuer, db, input, settings := passwordGrantIssuer(t)
	datamocks.ExpectRunInTransaction(db, passwordGrantTx)
	boom := errors.New("connection reset")
	db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).Return(nil, boom).Once()

	response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

	require.ErrorIs(t, err, boom)
	require.NotErrorIs(t, err, ErrPasswordGrantTwoFactorEnabled)
	assert.Nil(t, response)
	db.AssertNotCalled(t, "GetClientByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
	db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
}

// The client was renamed, or deleted, after the request named it: the grant is refused with the
// sentinel the token endpoint answers invalid_client for, writes no refresh token and hands back
// no token at all.
func TestIssuePasswordGrant_AClientNoLongerHoldingTheIdentifierIsRefused(t *testing.T) {
	cases := []struct {
		name string
		row  *record.Client
	}{
		{"renamed meanwhile", &record.Client{ID: 5, ClientIdentifier: "renamed-client"}},
		{"renamed by case only", &record.Client{ID: 5, ClientIdentifier: "ROPC-client"}},
		{"deleted meanwhile", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer, db, input, settings := passwordGrantIssuer(t)
			stub := expectPasswordGrantClientRow(db, 5, tc.row)

			response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

			require.ErrorIs(t, err, ErrPasswordGrantClientRenamed)
			assert.Nil(t, response, "nothing is issued")
			require.ErrorIs(t, stub.BodyErr, ErrPasswordGrantClientRenamed, "the transaction is rolled back")
			db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A failed read of the row is a fault, never read as a client that is still there.
func TestIssuePasswordGrant_AFailedReadOfTheClientsRowIsAFault(t *testing.T) {
	issuer, db, input, settings := passwordGrantIssuer(t)
	datamocks.ExpectRunInTransaction(db, passwordGrantTx)
	db.On("GetUserByIDForUpdate", mock.Anything, passwordGrantTx, int64(1)).
		Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false}, nil).Once()
	boom := errors.New("connection reset")
	db.On("GetClientByIDForUpdate", mock.Anything, passwordGrantTx, int64(5)).Return(nil, boom).Once()

	response, err := issuer.IssuePasswordGrant(context.Background(), settings, input)

	require.ErrorIs(t, err, boom)
	require.NotErrorIs(t, err, ErrPasswordGrantClientRenamed)
	assert.Nil(t, response)
	db.AssertNotCalled(t, "CreateRefreshToken", mock.Anything, mock.Anything, mock.Anything)
}

// callIndexOn answers the position of a method's first call on the mock.
func callIndexOn(t *testing.T, db *datamocks.Database, method string) int {
	t.Helper()
	for i, call := range db.Calls {
		if call.Method == method {
			return i
		}
	}
	t.Fatalf("%s was never called", method)
	return -1
}
