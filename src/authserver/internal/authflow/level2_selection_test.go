package authflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

func TestLevel2Destination_Skip(t *testing.T) {
	state, path := level2Destination(signinmethods.Level2Selection{Outcome: signinmethods.Level2Skip})
	assert.Equal(t, ceremony.AuthStateAuthenticationCompleted, state)
	assert.Equal(t, "/auth/completed", path)
}

func TestLevel2Destination_SyntheticRegistry(t *testing.T) {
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

	sel, err := reg.SelectLevel2(record.ACRLevel2Optional, &record.User{Username: "has-key", OTPEnabled: true})
	require.NoError(t, err)
	state, path := level2Destination(sel)
	assert.Equal(t, signinmethods.Level2Verify, sel.Outcome)
	assert.Equal(t, "webauthn", sel.Method.ID())
	assert.Equal(t, ceremony.AuthState("level2_webauthn"), state)
	assert.Equal(t, "/auth/webauthn", path)

	sel, err = reg.SelectLevel2(record.ACRLevel2Mandatory, &record.User{})
	require.NoError(t, err)
	state, path = level2Destination(sel)
	assert.Equal(t, signinmethods.Level2Setup, sel.Outcome)
	assert.Equal(t, signinmethods.IDOTP, sel.Method.ID())
	assert.Equal(t, ceremony.AuthState("level2_otp_setup"), state)
	assert.Equal(t, "/auth/otp/setup", path)
}
