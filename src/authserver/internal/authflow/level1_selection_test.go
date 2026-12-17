package authflow

import (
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

		result, err := NewLevel1Selection(nil).Run(saver, ac)

		require.NoError(t, err)
		require.NoError(t, result.SaveErr)
		assert.Equal(t, "/auth/pwd", result.NextStep)
		assert.Equal(t, ceremony.AuthStateLevel1Password, ac.AuthState)
		assert.Len(t, saver.saves, 1)
	})

	t.Run("synthetic registry drives chosen level 1 state and path", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(signinmethods.Method{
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
		})
		require.NoError(t, err)

		saver := &spyLevel1StepSaver{}
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "c2"})
		ac.AuthState = ceremony.AuthStateRequiresLevel1

		result, err := NewLevel1Selection(reg).Run(saver, ac)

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

		_, err = NewLevel1Selection(reg).Run(saver, ac)

		require.Error(t, err)
		assert.Empty(t, saver.saves)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, ac.AuthState)
	})
}
