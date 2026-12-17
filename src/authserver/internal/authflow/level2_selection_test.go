package authflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// decideLevel2Arm adapts signinmethods.Registry.SelectLevel2 to ceremony states and routes. The
// default level-2 policy matrix lives in internal/signinmethods (TestDefaultRegistry_SelectLevel1AndLevel2);
// this test covers the adapter's skip mapping, error propagation, and default-registry fallback,
// while TestDecideLevel2Arm_SyntheticRegistrySelectionAndSetup covers custom verify/setup routing (#1109).
func TestDecideLevel2Arm(t *testing.T) {
	t.Run("nil registry uses default and maps skip to authentication_completed", func(t *testing.T) {
		sel, state, path, err := decideLevel2Arm(nil, record.ACRLevel2Optional, &record.User{OTPEnabled: false})

		require.NoError(t, err)
		assert.Equal(t, signinmethods.Level2Skip, sel.Outcome)
		assert.Equal(t, ceremony.AuthStateAuthenticationCompleted, state)
		assert.Equal(t, "/auth/completed", path)
	})

	t.Run("propagates selection error with empty state and path", func(t *testing.T) {
		_, state, path, err := decideLevel2Arm(signinmethods.Default(), record.ACRLevel1, &record.User{OTPEnabled: true})

		require.EqualError(t, err, "invalid targetAcrLevel: urn:goiabada:level1")
		assert.Empty(t, state)
		assert.Empty(t, path)
	})
}

func TestDecideLevel2Arm_SyntheticRegistrySelectionAndSetup(t *testing.T) {
	reg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "webauthn",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"hwk"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: false,
				Held:               func(u *record.User) bool { return u != nil && u.Username == "has-key" },
				Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDOTP,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"otp"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:          signinmethods.Step{State: "level2_otp_setup", Path: "/auth/otp/setup"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDRecoveryCode,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"recovery_code"},
			},
			Flow: signinmethods.Flow{
				FallbackOf: signinmethods.IDOTP,
			},
		},
	)
	require.NoError(t, err)

	sel, state, path, err := decideLevel2Arm(reg, record.ACRLevel2Optional, &record.User{Username: "has-key", OTPEnabled: true})
	require.NoError(t, err)
	assert.Equal(t, signinmethods.Level2Verify, sel.Outcome)
	assert.Equal(t, "webauthn", sel.Method.ID())
	assert.Equal(t, ceremony.AuthState("level2_webauthn"), state)
	assert.Equal(t, "/auth/webauthn", path)

	sel, state, path, err = decideLevel2Arm(reg, record.ACRLevel2Mandatory, &record.User{})
	require.NoError(t, err)
	assert.Equal(t, signinmethods.Level2Setup, sel.Outcome)
	assert.Equal(t, signinmethods.IDOTP, sel.Method.ID())
	assert.Equal(t, ceremony.AuthState("level2_otp_setup"), state)
	assert.Equal(t, "/auth/otp/setup", path)

	// Shared ordinary step (zero SetupStep) and account-need filtering in mandatory setup.
	regShared, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "sms_setup",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"sms"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return false },
				Needs:              signinmethods.Needs{VerifiedPhone: true},
				Step:               signinmethods.Step{State: "level2_sms", Path: "/auth/sms"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "shared_step_l2",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"otp"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return false },
				Step:               signinmethods.Step{State: "level2_shared", Path: "/auth/shared"},
			},
		},
	)
	require.NoError(t, err)

	sel, state, path, err = decideLevel2Arm(regShared, record.ACRLevel2Mandatory, &record.User{})
	require.NoError(t, err)
	assert.Equal(t, signinmethods.Level2Setup, sel.Outcome)
	assert.Equal(t, "shared_step_l2", sel.Method.ID())
	assert.Equal(t, ceremony.AuthState("level2_shared"), state)
	assert.Equal(t, "/auth/shared", path)
}
