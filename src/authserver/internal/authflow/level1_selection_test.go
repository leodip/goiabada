package authflow

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

type spyLevel1StepSaver struct {
	saves []*ceremony.AuthContext
}

func (s *spyLevel1StepSaver) SaveAuthContext(authContext *ceremony.AuthContext) error {
	s.saves = append(s.saves, authContext)
	return nil
}

func TestLevel1Selection_Run(t *testing.T) {
	t.Run("default registry selects password without checking user holdings", func(t *testing.T) {
		saver := &spyLevel1StepSaver{}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c1"})
		ac.AuthState = ceremony.AuthStateRequiresLevel1
		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}

		result, err := NewLevel1Selection(&fakePasswordSubmissionDatabase{}, nil).Run(context.Background(), saver, settings, ac)

		require.NoError(t, err)
		require.NoError(t, result.SaveErr)
		assert.Equal(t, "/auth/pwd", result.NextStep)
		assert.Equal(t, ceremony.AuthStateLevel1Password, ac.AuthState)
		assert.Len(t, saver.saves, 1)
	})

	t.Run("synthetic registry drives chosen level 1 state and path", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "passkey",
					FactorKinds: signinmethods.FactorPossession | signinmethods.FactorInherence,
					AMRValues:   []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Held:          func(*record.User) bool { return false },
					Step:          signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDOTP,
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"otp"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level2,
					Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
					Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
					SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				},
			},
		)
		require.NoError(t, err)

		saver := &spyLevel1StepSaver{}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c2"})
		ac.AuthState = ceremony.AuthStateRequiresLevel1
		settings := &record.Settings{
			SignInMethodsLevel1: `["passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
		}

		result, err := NewLevel1Selection(&fakePasswordSubmissionDatabase{}, reg).Run(context.Background(), saver, settings, ac)

		require.NoError(t, err)
		require.NoError(t, result.SaveErr)
		assert.Equal(t, "/auth/passkey", result.NextStep)
		assert.Equal(t, ceremony.AuthState("level1_passkey"), ac.AuthState)
		assert.Len(t, saver.saves, 1)
	})

	t.Run("empty level 1 policy fails without saving", func(t *testing.T) {
		reg, err := signinmethods.NewRegistryWithDefaults(signinmethods.LevelPolicy{})
		require.NoError(t, err)

		saver := &spyLevel1StepSaver{}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c3"})
		ac.AuthState = ceremony.AuthStateRequiresLevel1
		settings := &record.Settings{
			SignInMethodsLevel1: `[]`,
			SignInMethodsLevel2: `[]`,
		}

		_, err = NewLevel1Selection(&fakePasswordSubmissionDatabase{}, reg).Run(context.Background(), saver, settings, ac)

		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
		assert.Empty(t, saver.saves)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
	})

	t.Run("active settings order and SMTP availability drive level 1 selection and empty level 2 refuses", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, Step: signinmethods.Step{State: "level1_password", Path: "/auth/pwd"}},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "email_otp", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1,
					Needs:         signinmethods.Needs{EmailDelivery: true},
					Step:          signinmethods.Step{State: "level1_email_otp", Path: "/auth/email-otp"},
				},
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
		)
		require.NoError(t, err)

		// With SMTP enabled and email_otp ordered first, offers both in order.
		saver1 := &spyLevel1StepSaver{}
		ac1 := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c4"})
		ac1.AuthState = ceremony.AuthStateRequiresLevel1
		res1, err := NewLevel1Selection(&fakePasswordSubmissionDatabase{}, reg).Run(context.Background(), saver1, &record.Settings{
			SignInMethodsLevel1: `["email_otp","pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         true,
		}, ac1)
		require.NoError(t, err)
		require.Len(t, res1.Choices, 2)
		assert.Equal(t, "email_otp", res1.Choices[0].Method.ID())
		assert.Equal(t, "pwd", res1.Choices[1].Method.ID())
		assert.Equal(t, ceremony.AuthStateLevel1Choice, ac1.AuthState)

		// The client excludes the first choice even while it is usable globally.
		db := &fakePasswordSubmissionDatabase{client: record.Client{DisabledSignInMethods: `["email_otp"]`}}
		narrowed, err := NewLevel1Selection(db, reg).Run(context.Background(), &spyLevel1StepSaver{}, &record.Settings{
			SignInMethodsLevel1: `["email_otp","pwd"]`, SignInMethodsLevel2: `["otp"]`, SMTPEnabled: true,
		}, ceremony.NewAuthContext(ceremony.Request{CeremonyID: "narrowed"}))
		require.NoError(t, err)
		assert.Equal(t, "/auth/pwd", narrowed.NextStep)

		// With SMTP disabled, email_otp is excluded from usable list so selection falls through to pwd.
		saver2 := &spyLevel1StepSaver{}
		ac2 := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c5"})
		ac2.AuthState = ceremony.AuthStateRequiresLevel1
		res2, err := NewLevel1Selection(&fakePasswordSubmissionDatabase{}, reg).Run(context.Background(), saver2, &record.Settings{
			SignInMethodsLevel1: `["email_otp","pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			SMTPEnabled:         false,
		}, ac2)
		require.NoError(t, err)
		assert.Equal(t, "/auth/pwd", res2.NextStep)
		assert.Equal(t, ceremony.AuthStateLevel1Password, ac2.AuthState)

		// Empty usable level 2 refuses level 1 selection without saving.
		saver3 := &spyLevel1StepSaver{}
		ac3 := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c6"})
		ac3.AuthState = ceremony.AuthStateRequiresLevel1
		_, err = NewLevel1Selection(&fakePasswordSubmissionDatabase{}, reg).Run(context.Background(), saver3, &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `[]`,
		}, ac3)
		require.ErrorIs(t, err, signinmethods.ErrUnusablePolicy)
		assert.Empty(t, saver3.saves)
	})
}
