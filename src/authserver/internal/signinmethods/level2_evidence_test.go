package signinmethods

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
)

func TestLevel2Evidence_StandsFor(t *testing.T) {
	generation := func(g int64) *int64 { return &g }
	enrolledAt := func(g int64) *record.User { return &record.User{OTPEnabled: true, Level2Generation: g} }

	testCases := []struct {
		name     string
		evidence Level2Evidence
		user     *record.User
		want     bool
	}{
		{"unclaimed stands for any user", Level2Evidence{}, &record.User{Level2Generation: 3}, true},
		{"unclaimed stands with nil user", Level2Evidence{}, nil, true},
		{"held method at matching generation", Level2Evidence{Claimed: true, Generation: generation(3)}, enrolledAt(3), true},
		{"held method at matching generation zero", Level2Evidence{Claimed: true, Generation: generation(0)}, enrolledAt(0), true},
		{
			"held method at matching generation even during consecutive-failure lockout",
			Level2Evidence{Claimed: true, Generation: generation(3)},
			&record.User{OTPEnabled: true, OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit, Level2Generation: 3},
			true,
		},
		{"method removed even when generation matches", Level2Evidence{Claimed: true, Generation: generation(3)}, &record.User{OTPEnabled: false, Level2Generation: 3}, false},
		{"method removed and generation advanced", Level2Evidence{Claimed: true, Generation: generation(3)}, &record.User{OTPEnabled: false, Level2Generation: 4}, false},
		{"stale generation after replacement", Level2Evidence{Claimed: true, Generation: generation(3)}, enrolledAt(5), false},
		{"ahead generation fails closed", Level2Evidence{Claimed: true, Generation: generation(6)}, enrolledAt(5), false},
		{"missing generation fails closed", Level2Evidence{Claimed: true}, enrolledAt(3), false},
		{"nil user fails closed", Level2Evidence{Claimed: true, Generation: generation(3)}, nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.evidence.StandsFor(tc.user))
		})
	}

	t.Run("consults registry holding predicate rather than hardcoding OTP", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{ID: "security_key", FactorKinds: FactorPossession, AMRValues: []string{"hwk"}},
				Flow: Flow{
					AllowedLevels: Level2,
					Held:          func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
					Step:          Step{State: "level2_key", Path: "/auth/key"},
				},
			},
		)
		require.NoError(t, err)

		ev := Level2Evidence{Claimed: true, Generation: generation(4)}
		assert.True(t, ev.StandsForWithRegistry(reg, &record.User{
			OTPEnabled:          false,
			PhoneNumberVerified: true,
			Level2Generation:    4,
		}))
		assert.False(t, ev.StandsForWithRegistry(reg, &record.User{
			OTPEnabled:          true,
			PhoneNumberVerified: false,
			Level2Generation:    4,
		}))
	})

	t.Run("active policy and fresh level-2 method checks", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{ID: IDPassword, FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow: Flow{
					AllowedLevels: Level1,
					Held:          func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
					Step:          Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			Method{
				Protocol: Protocol{ID: IDOTP, FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
				Flow: Flow{
					AllowedLevels: Level2,
					Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:          Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:     Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
			Method{
				Protocol: Protocol{ID: IDRecoveryCode, FactorKinds: FactorPossession, AMRValues: []string{"recovery_code"}},
				Flow:     Flow{AccountFallback: true, AllowedLevels: Level2, Step: Step{State: "level2_recovery_code", Path: "/auth/recovery-code"}},
			},
			Method{
				Protocol: Protocol{ID: "sms_code", FactorKinds: FactorPossession, AMRValues: []string{"sms"}},
				Flow: Flow{
					AllowedLevels: Level2,
					Needs:         Needs{VerifiedPhone: true},
					Held:          func(u *record.User) bool { return u != nil && u.PhoneNumber != "" },
					Step:          Step{State: "level2_sms", Path: "/auth/sms"},
				},
			},
		)
		require.NoError(t, err)

		smsOnly := LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"sms_code"}}
		otpOnly := LevelPolicy{Level1: []string{IDPassword}, Level2: []string{IDOTP}}

		// User only holds OTP; active policy switched to sms_code -> fails.
		ev := Level2Evidence{Claimed: true, Generation: generation(4), Policy: &smsOnly}
		assert.False(t, ev.StandsForWithRegistry(reg, &record.User{OTPEnabled: true, Level2Generation: 4}))

		// User holds sms_code but account need (VerifiedPhone) is unmet -> fails.
		assert.False(t, ev.StandsForWithPolicy(reg, smsOnly, &record.User{PhoneNumber: "+15551234", PhoneNumberVerified: false, Level2Generation: 4}))

		// User holds sms_code and VerifiedPhone is met -> stands.
		assert.True(t, ev.StandsForWithPolicy(reg, smsOnly, &record.User{PhoneNumber: "+15551234", PhoneNumberVerified: true, Level2Generation: 4}))

		// Fresh otp proof is rejected when active policy switched to sms_code,
		// even if the user also holds sms_code with VerifiedPhone=true.
		bothUser := &record.User{OTPEnabled: true, PhoneNumber: "+15551234", PhoneNumberVerified: true, Level2Generation: 4}
		freshOTP := Level2Evidence{Claimed: true, Generation: generation(4), Policy: &smsOnly, FreshMethods: []string{IDOTP}}
		assert.False(t, freshOTP.StandsForWithRegistry(reg, bothUser))
		freshRecovery := Level2Evidence{Claimed: true, Generation: generation(4), Policy: &smsOnly, FreshMethods: []string{IDRecoveryCode}}
		assert.True(t, freshRecovery.StandsForWithRegistry(reg, bothUser))
		assert.True(t, freshRecovery.StandsForWithRegistry(reg, &record.User{PhoneNumberVerified: true, PhoneNumber: "+15551234", Level2Generation: 4}))
		assert.False(t, freshRecovery.StandsForWithRegistry(reg, &record.User{OTPEnabled: true, Level2Generation: 4}))

		// The last code still stands even when the accepted primary is locked out.
		freshRecoveryAllowed := Level2Evidence{Claimed: true, Generation: generation(4), Policy: &otpOnly, FreshMethods: []string{IDRecoveryCode}}
		bothUser.OTPConsecutiveFailures = 100
		assert.True(t, freshRecoveryAllowed.StandsForWithRegistry(reg, bothUser))
		bothUser.Level2Generation++
		assert.False(t, freshRecoveryAllowed.StandsForWithRegistry(reg, bothUser))
	})
}

func TestLevel2Evidence_Recheck(t *testing.T) {
	tx := &sql.Tx{}
	generation := int64(3)
	evidence := Level2Evidence{Claimed: true, Generation: &generation}

	t.Run("unclaimed takes nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		require.NoError(t, Level2Evidence{}.Recheck(context.Background(), database, tx, 7))
	})

	t.Run("held method at matching generation locks then reads", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		var order []string
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Run(func(mock.Arguments) { order = append(order, "lock") }).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: true, Level2Generation: 3}, nil).
			Run(func(mock.Arguments) { order = append(order, "read") }).Once()
		require.NoError(t, evidence.Recheck(context.Background(), database, tx, 7))
		assert.Equal(t, []string{"lock", "read"}, order, "the user is read under its row lock")
	})

	t.Run("stale generation returns ErrLevel2EvidenceStale", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: true, Level2Generation: 5}, nil).Once()
		require.ErrorIs(t, evidence.Recheck(context.Background(), database, tx, 7), ErrLevel2EvidenceStale)
	})

	t.Run("ahead generation returns ErrLevel2EvidenceStale", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		ahead := int64(6)
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: true, Level2Generation: 5}, nil).Once()
		require.ErrorIs(t, (Level2Evidence{Claimed: true, Generation: &ahead}).Recheck(context.Background(), database, tx, 7), ErrLevel2EvidenceStale)
	})

	t.Run("missing generation returns ErrLevel2EvidenceStale", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: true, Level2Generation: 3}, nil).Once()
		require.ErrorIs(t, (Level2Evidence{Claimed: true}).Recheck(context.Background(), database, tx, 7), ErrLevel2EvidenceStale)
	})

	t.Run("unheld method returns ErrLevel2EvidenceStale", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: false, Level2Generation: 3}, nil).Once()
		require.ErrorIs(t, evidence.Recheck(context.Background(), database, tx, 7), ErrLevel2EvidenceStale)
	})

	t.Run("lock failure reads nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		fault := assert.AnError
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(fault).Once()
		require.ErrorIs(t, evidence.Recheck(context.Background(), database, tx, 7), fault)
		database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("read failure propagates", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		fault := assert.AnError
		database.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetUserByID", mock.Anything, tx, int64(7)).Return(nil, fault).Once()
		require.ErrorIs(t, evidence.Recheck(context.Background(), database, tx, 7), fault)
	})

	t.Run("RecheckWithPolicy rejects held method excluded by active policy or fresh disallowed method", func(t *testing.T) {
		reg, err := NewRegistry(
			Method{
				Protocol: Protocol{ID: IDPassword, FactorKinds: FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow: Flow{
					AllowedLevels: Level1,
					Step:          Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			Method{
				Protocol: Protocol{ID: IDOTP, FactorKinds: FactorPossession, AMRValues: []string{"otp"}},
				Flow: Flow{
					AllowedLevels: Level2,
					Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:          Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:     Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
			Method{
				Protocol: Protocol{ID: "security_key", FactorKinds: FactorPossession, AMRValues: []string{"hwk"}},
				Flow: Flow{
					AllowedLevels: Level2,
					Held:          func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
					Step:          Step{State: "level2_key", Path: "/auth/key"},
					SetupStep:     Step{State: "level2_key", Path: "/auth/key"},
				},
			},
		)
		require.NoError(t, err)

		keyOnly := LevelPolicy{Level1: []string{IDPassword}, Level2: []string{"security_key"}}

		// Locked user only holds OTP while active policy only accepts security_key.
		db1 := datamocks.NewDatabase(t)
		db1.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		db1.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: true, Level2Generation: 3}, nil).Once()
		require.ErrorIs(t, evidence.RecheckWithPolicy(context.Background(), db1, tx, 7, reg, keyOnly), ErrLevel2EvidenceStale)

		// Locked user holds both OTP and security_key, but fresh proof came from disallowed OTP.
		db2 := datamocks.NewDatabase(t)
		db2.On("AcquireUserRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		db2.On("GetUserByID", mock.Anything, tx, int64(7)).Return(&record.User{ID: 7, OTPEnabled: true, PhoneNumberVerified: true, Level2Generation: 3}, nil).Once()
		freshEvidence := Level2Evidence{Claimed: true, Generation: &generation, FreshMethods: []string{IDOTP}}
		require.ErrorIs(t, freshEvidence.RecheckWithPolicy(context.Background(), db2, tx, 7, reg, keyOnly), ErrLevel2EvidenceStale)
	})
}
