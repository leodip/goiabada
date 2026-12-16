package authflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// The whole table for /auth/level2's choice of arm. The cases of HandleAuthLevel2Get in handlers each
// drive one arm to its save and redirect; which arm a target and user holding get is decided through
// the sign-in method registry here (#437 seam 1, #1109).
func TestDecideLevel2Arm(t *testing.T) {
	testCases := []struct {
		name        string
		target      record.ACRLevel
		user        *record.User
		wantOutcome signinmethods.Level2Outcome
		wantState   ceremony.AuthState
		wantPath    string
		wantErr     string
	}{
		{"optional with OTP asks for it", record.ACRLevel2Optional, &record.User{OTPEnabled: true}, signinmethods.Level2Verify, ceremony.AuthStateLevel2OTP, "/auth/otp", ""},
		{"optional with locked-out OTP still asks for it", record.ACRLevel2Optional, &record.User{OTPEnabled: true, OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit}, signinmethods.Level2Verify, ceremony.AuthStateLevel2OTP, "/auth/otp", ""},
		{"optional without OTP skips it", record.ACRLevel2Optional, &record.User{OTPEnabled: false}, signinmethods.Level2Skip, ceremony.AuthStateAuthenticationCompleted, "/auth/completed", ""},
		{"mandatory with OTP asks for it", record.ACRLevel2Mandatory, &record.User{OTPEnabled: true}, signinmethods.Level2Verify, ceremony.AuthStateLevel2OTP, "/auth/otp", ""},
		{"mandatory without OTP enrols", record.ACRLevel2Mandatory, &record.User{OTPEnabled: false}, signinmethods.Level2Setup, ceremony.AuthStateLevel2OTP, "/auth/otp", ""},
		{"level1 never reaches this hop", record.ACRLevel1, &record.User{OTPEnabled: true}, 0, "", "", "invalid targetAcrLevel: urn:goiabada:level1"},
		{"an unknown level is refused", "urn:goiabada:level3", &record.User{OTPEnabled: false}, 0, "", "", "invalid targetAcrLevel: urn:goiabada:level3"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			sel, state, path, err := decideLevel2Arm(signinmethods.Default(), tc.target, tc.user)

			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				assert.Empty(t, state)
				assert.Empty(t, path)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantOutcome, sel.Outcome)
			assert.Equal(t, tc.wantState, state)
			assert.Equal(t, tc.wantPath, path)
		})
	}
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
}
