package issuance

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
)

// A code naming a one-time code is checked on the user under the user's row, first in the
// transaction, before the session's row is taken and the code written: a removal of the
// authenticator takes the user's row first, so it either waits for this code or is seen here (#542).
func TestIssueAuthCodeTx_ChecksTheOTPClaimUnderTheUserRowFirst(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	generation := int64(4)
	input := issueCodeInput()
	input.AuthMethods = "pwd otp"
	input.Level2Evidence = signinmethods.Level2Evidence{Claimed: true, Generation: &generation}

	var order []string
	note := func(what string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, what) }
	}
	datamocks.ExpectRunInTransaction(mockDB, issueTx, func(edge string) { order = append(order, edge) })
	mockDB.On("AcquireUserRow", mock.Anything, issueTx, int64(123)).Run(note("user row")).Return(nil).Once()
	mockDB.On("GetUserByID", mock.Anything, issueTx, int64(123)).Run(note("user")).
		Return(&record.User{ID: 123, OTPEnabled: true, Level2Generation: 4}, nil).Once()
	mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Run(note("session row")).Return(true, nil).Once()
	mockDB.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").Run(note("client")).
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
	mockDB.On("GetClientByIDForShare", mock.Anything, issueTx, int64(1)).Run(note("client lock")).
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
	mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).Run(note("insert")).
		Return(nil).Once()

	code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), input)

	require.NoError(t, err)
	assert.Equal(t, "pwd otp mfa", code.AuthMethods)
	assert.Equal(t, []string{"begin", "user row", "user", "session row", "client", "client lock", "insert", "commit"}, order)
}

// A code from an authenticator removed, or removed and replaced, since /auth/issue checked it writes
// no code, and the refusal reaches the caller after the rollback, as the gone session's does (#542).
func TestIssueAuthCodeTx_AClaimThatNoLongerStandsWritesNoCode(t *testing.T) {
	gen := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		name     string
		evidence signinmethods.Level2Evidence
		user     *record.User
	}{
		{
			name:     "the authenticator removed",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(4)},
			user:     &record.User{ID: 123, Level2Generation: 5},
		},
		{
			name:     "the authenticator removed and another set up",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(4)},
			user:     &record.User{ID: 123, OTPEnabled: true, Level2Generation: 6},
		},
		{
			name:     "missing level-2 evidence generation",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: nil},
			user:     &record.User{ID: 123, OTPEnabled: true, Level2Generation: 4},
		},
		{
			name:     "ahead level-2 evidence generation",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(9)},
			user:     &record.User{ID: 123, OTPEnabled: true, Level2Generation: 4},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			input := issueCodeInput()
			input.AuthMethods = "pwd otp"
			input.Level2Evidence = tc.evidence

			var order []string
			stub := datamocks.ExpectRunInTransaction(mockDB, issueTx, func(edge string) { order = append(order, edge) })
			mockDB.On("AcquireUserRow", mock.Anything, issueTx, int64(123)).Return(nil).Once()
			mockDB.On("GetUserByID", mock.Anything, issueTx, int64(123)).Return(tc.user, nil).Once()

			code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), input)
			order = append(order, "returned")

			require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
			require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
			assert.Nil(t, code)
			assert.Equal(t, []string{"begin", "rollback", "returned"}, order)
			mockDB.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
			mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The implicit grant's tokens are checked the same way, before the session's row and before
// anything is signed (#542).
func TestIssueImplicitTx_AClaimThatNoLongerStandsSignsNothing(t *testing.T) {
	gen := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		name     string
		evidence signinmethods.Level2Evidence
		user     *record.User
	}{
		{
			name:     "the authenticator removed",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(4)},
			user:     &record.User{Level2Generation: 5},
		},
		{
			name:     "missing level-2 evidence generation",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: nil},
			user:     &record.User{OTPEnabled: true, Level2Generation: 4},
		},
		{
			name:     "ahead level-2 evidence generation",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(9)},
			user:     &record.User{OTPEnabled: true, Level2Generation: 4},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImplicitFixture(t)
			user := *tc.user
			user.ID = f.input.User.ID
			f.input.AuthMethods = "pwd otp"
			f.input.Level2Evidence = tc.evidence

			stub := datamocks.ExpectRunInTransaction(f.mockDB, issueTx)
			f.mockDB.On("AcquireUserRow", mock.Anything, issueTx, f.input.User.ID).Return(nil).Once()
			f.mockDB.On("GetUserByID", mock.Anything, issueTx, f.input.User.ID).
				Return(&user, nil).Once()

			response, err := f.issuer.IssueImplicitTx(context.Background(), f.settings, f.input, true, true)

			require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
			require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
			assert.Nil(t, response)
			f.mockDB.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
			f.mockDB.AssertNotCalled(t, "GetCurrentSigningKey", mock.Anything, mock.Anything)
		})
	}
}

// And with the authenticator the code came from, the user's row comes first and the tokens are
// signed as before.
func TestIssueImplicitTx_ChecksTheOTPClaimUnderTheUserRowFirst(t *testing.T) {
	f := newImplicitFixture(t)
	generation := int64(4)
	f.input.AuthMethods = "pwd otp"
	f.input.Level2Evidence = signinmethods.Level2Evidence{Claimed: true, Generation: &generation}

	var order []string
	datamocks.ExpectRunInTransaction(f.mockDB, issueTx, func(edge string) { order = append(order, edge) })
	f.mockDB.On("AcquireUserRow", mock.Anything, issueTx, f.input.User.ID).
		Run(func(mock.Arguments) { order = append(order, "user row") }).Return(nil).Once()
	f.mockDB.On("GetUserByID", mock.Anything, issueTx, f.input.User.ID).
		Run(func(mock.Arguments) { order = append(order, "user") }).
		Return(&record.User{ID: f.input.User.ID, OTPEnabled: true, Level2Generation: 4}, nil).Once()
	f.mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, "sid-implicit").
		Run(func(mock.Arguments) { order = append(order, "session row") }).Return(true, nil).Once()
	f.expectProfileReads(&order, true)

	response, err := f.issuer.IssueImplicitTx(context.Background(), f.settings, f.input, true, true)

	require.NoError(t, err)
	require.NotNil(t, response)
	assert.Equal(t, []string{"begin", "user row", "user", "session row"}, order[:4])
}

func TestIssueAuthCodeAndImplicitTx_ActivePolicyLockedRecheck(t *testing.T) {
	reg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
			Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, Step: signinmethods.Step{State: "level1_password", Path: "/auth/pwd"}},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDOTP, FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level2,
				Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "security_key", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level2,
				Held:          func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
				Step:          signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				SetupStep:     signinmethods.Step{State: "level2_key", Path: "/auth/key"},
			},
		},
	)
	require.NoError(t, err)

	keyOnly := signinmethods.LevelPolicy{
		Level1: []string{signinmethods.IDPassword},
		Level2: []string{"security_key"},
	}
	generation := int64(4)

	t.Run("code issuer rejects fresh disallowed otp under user row lock even when user also holds security_key", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		input := issueCodeInput()
		input.AuthMethods = "pwd otp"
		input.Level2Evidence = signinmethods.Level2Evidence{
			Claimed:      true,
			Generation:   &generation,
			Policy:       &keyOnly,
			FreshMethods: []string{signinmethods.IDOTP},
		}

		stub := datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("AcquireUserRow", mock.Anything, issueTx, int64(123)).Return(nil).Once()
		mockDB.On("GetUserByID", mock.Anything, issueTx, int64(123)).
			Return(&record.User{ID: 123, OTPEnabled: true, PhoneNumberVerified: true, Level2Generation: 4}, nil).Once()

		code, err := NewCodeIssuer(mockDB).WithRegistry(reg).IssueAuthCodeTx(context.Background(), input)
		require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
		require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
		assert.Nil(t, code)
		mockDB.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
		mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("implicit issuer rejects held otp excluded by active settings under user row lock", func(t *testing.T) {
		f := newImplicitFixture(t)
		f.issuer.WithRegistry(reg)
		f.settings.SignInMethodsLevel1 = `["pwd"]`
		f.settings.SignInMethodsLevel2 = `["security_key"]`
		f.input.AuthMethods = "pwd otp"
		f.input.Level2Evidence = signinmethods.Level2Evidence{
			Claimed:    true,
			Generation: &generation,
		}

		stub := datamocks.ExpectRunInTransaction(f.mockDB, issueTx)
		f.mockDB.On("AcquireUserRow", mock.Anything, issueTx, f.input.User.ID).Return(nil).Once()
		f.mockDB.On("GetUserByID", mock.Anything, issueTx, f.input.User.ID).
			Return(&record.User{ID: f.input.User.ID, OTPEnabled: true, PhoneNumberVerified: false, Level2Generation: 4}, nil).Once()

		resp, err := f.issuer.IssueImplicitTx(context.Background(), f.settings, f.input, true, true)
		require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
		require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
		assert.Nil(t, resp)
		f.mockDB.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
		f.mockDB.AssertNotCalled(t, "GetCurrentSigningKey", mock.Anything, mock.Anything)
	})
}
