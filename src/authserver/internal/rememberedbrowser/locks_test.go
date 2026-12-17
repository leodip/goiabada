package rememberedbrowser

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestAcquireLocksTx_RefusesMissingFactsBeforeTouchingDatabase(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	gen := int64(2)

	for _, tc := range []struct {
		name string
		tx   *sql.Tx
		req  LockRequest
	}{
		{"nil transaction", nil, LockRequest{UserIDs: []int64{1}}},
		{"no users", tx, LockRequest{SettingsID: 1}},
		{"zero user id", tx, LockRequest{UserIDs: []int64{5, 0}}},
		{"negative user id", tx, LockRequest{UserIDs: []int64{-3}}},
		{"negative settings id", tx, LockRequest{UserIDs: []int64{1}, SettingsID: -1}},
		{"negative client id", tx, LockRequest{UserIDs: []int64{1}, ClientID: -1}},
		{"claimed otp missing user id", tx, LockRequest{
			UserIDs:        []int64{5},
			Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &gen},
		}},
		{"claimed otp user id not in locked user set", tx, LockRequest{
			UserIDs:              []int64{5},
			Level2EvidenceUserID: 9,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: &gen},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			_, err := AcquireLocksTx(ctx, db, tc.tx, tc.req)
			require.ErrorIs(t, err, ErrMissingEligibilityFacts)
		})
	}
}

func TestAcquireLocksTx_LocksInDecision7OrderAndDeduplicatesUsers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	db := datamocks.NewDatabase(t)

	user5 := testEligibleUser(5)
	user20 := testEligibleUser(20)
	settings := &record.Settings{ID: 1, AppName: "Goiabada"}
	client := &record.Client{ID: 77, ClientIdentifier: "demo-app"}

	var order []string
	db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(5)).
		Run(func(context.Context, *sql.Tx, int64) { order = append(order, "user:5") }).
		Return(user5, nil).Once()
	db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(20)).
		Run(func(context.Context, *sql.Tx, int64) { order = append(order, "user:20") }).
		Return(user20, nil).Once()
	db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).
		Run(func(context.Context, *sql.Tx, int64) { order = append(order, "settings:1") }).
		Return(settings, nil).Once()
	db.EXPECT().GetClientByIDForPolicyShare(ctx, tx, int64(77)).
		Run(func(context.Context, *sql.Tx, int64) { order = append(order, "client:77") }).
		Return(client, nil).Once()

	inputIDs := []int64{20, 5, 20}
	acquired, err := AcquireLocksTx(ctx, db, tx, LockRequest{
		UserIDs:    inputIDs,
		SettingsID: 1,
		ClientID:   77,
	})
	require.NoError(t, err)

	assert.Equal(t, []string{"user:5", "user:20", "settings:1", "client:77"}, order)
	assert.Equal(t, []int64{5, 20}, acquired.UserOrder)
	assert.Equal(t, []int64{20, 5, 20}, inputIDs, "caller slice must not be mutated")
	assert.Same(t, user5, acquired.User(5))
	assert.Same(t, user20, acquired.User(20))
	assert.Nil(t, acquired.User(99))
	assert.Same(t, settings, acquired.Settings)
	assert.Same(t, client, acquired.Client)
}

func TestAcquireLocksTx_LocksSigningInUserWithoutOTPClaimAndOmitsOptionalLocks(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tx := new(sql.Tx)
	db := datamocks.NewDatabase(t)

	user := testEligibleUser(11)
	db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(11)).Return(user, nil).Once()

	acquired, err := AcquireLocksTx(ctx, db, tx, LockRequest{
		UserIDs:        []int64{11},
		Level2Evidence: signinmethods.Level2Evidence{Claimed: false},
	})
	require.NoError(t, err)
	assert.Same(t, user, acquired.User(11))
	assert.Nil(t, acquired.Settings)
	assert.Nil(t, acquired.Client)
}

func TestAcquireLocksTx_RechecksOTPClaimUnderLockedUserBeforeSettingsAndClient(t *testing.T) {
	t.Parallel()

	t.Run("matching claim proceeds to settings and client", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		user := testEligibleUser(12)
		user.Level2Generation = 6
		gen := int64(6)
		settings := &record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}
		client := &record.Client{ID: 3}

		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(12)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(settings, nil).Once()
		db.EXPECT().GetClientByIDForPolicyShare(ctx, tx, int64(3)).Return(client, nil).Once()

		acquired, err := AcquireLocksTx(ctx, db, tx, LockRequest{
			UserIDs:              []int64{12},
			SettingsID:           1,
			ClientID:             3,
			Level2EvidenceUserID: 12,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: &gen},
		})
		require.NoError(t, err)
		assert.Same(t, user, acquired.User(12))
		assert.Same(t, settings, acquired.Settings)
		assert.Same(t, client, acquired.Client)
	})

	t.Run("stale claim returns ErrLevel2EvidenceStale before settings and client locks", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		user := testEligibleUser(12)
		user.Level2Generation = 7
		staleGen := int64(6)

		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(12)).Return(user, nil).Once()
		// Neither GetSettingsByIDForShare nor GetClientByIDForPolicyShare may be called.

		_, err := AcquireLocksTx(ctx, db, tx, LockRequest{
			UserIDs:              []int64{12},
			SettingsID:           1,
			ClientID:             3,
			Level2EvidenceUserID: 12,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: &staleGen},
		})
		require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
	})

	t.Run("storage error stops acquisition immediately", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)
		boom := errors.New("lock wait timeout")

		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(5)).Return(testEligibleUser(5), nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(nil, boom).Once()
		db.AssertNotCalled(t, "GetClientByIDForPolicyShare", mock.Anything, mock.Anything, mock.Anything)

		_, err := AcquireLocksTx(ctx, db, tx, LockRequest{
			UserIDs:    []int64{5},
			SettingsID: 1,
			ClientID:   3,
		})
		require.ErrorIs(t, err, boom)
	})

	t.Run("locked policy vetoes earlier level-2 evidence", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		tx := new(sql.Tx)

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

		user := testEligibleUser(12)
		user.Level2Generation = 6
		gen := int64(6)
		earlierPolicy := signinmethods.LevelPolicy{
			Level1: []string{signinmethods.IDPassword},
			Level2: []string{signinmethods.IDOTP},
		}
		for _, tc := range []struct{ name, level2, disabled string }{
			{"settings exclude OTP before the client lock", `["security_key"]`, ""},
			{"only the locked client excludes OTP", `["otp","security_key"]`, `["otp"]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				lockedSettings := &record.Settings{
					ID:                  1,
					SignInMethodsLevel1: `["pwd"]`,
					SignInMethodsLevel2: tc.level2,
				}

				db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(12)).Return(user, nil).Once()
				db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(lockedSettings, nil).Once()
				if tc.disabled != "" {
					client := &record.Client{ID: 3, DisabledSignInMethods: tc.disabled}
					db.EXPECT().GetClientByIDForPolicyShare(ctx, tx, int64(3)).Return(client, nil).Once()
				}

				_, err := AcquireLocksTx(ctx, db, tx, LockRequest{
					UserIDs:              []int64{12},
					SettingsID:           1,
					ClientID:             3,
					Level2EvidenceUserID: 12,
					Level2Evidence: signinmethods.Level2Evidence{
						Claimed:      true,
						Generation:   &gen,
						Policy:       &earlierPolicy,
						FreshMethods: []string{signinmethods.IDOTP},
					},
					Registry: reg,
				})
				require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
			})
		}
	})

	t.Run("locked unusable settings returns ErrUnusablePolicy before locking client", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		tx := new(sql.Tx)
		db := datamocks.NewDatabase(t)

		user := testEligibleUser(12)
		user.Level2Generation = 6
		gen := int64(6)
		lockedSettings := &record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `[]`,
		}

		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(12)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(ctx, tx, int64(1)).Return(lockedSettings, nil).Once()
		db.AssertNotCalled(t, "GetClientByIDForPolicyShare", mock.Anything, mock.Anything, mock.Anything)

		_, err := AcquireLocksTx(ctx, db, tx, LockRequest{
			UserIDs:              []int64{12},
			SettingsID:           1,
			ClientID:             3,
			Level2EvidenceUserID: 12,
			Level2Evidence:       signinmethods.Level2Evidence{Claimed: true, Generation: &gen},
		})
		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
	})
}
