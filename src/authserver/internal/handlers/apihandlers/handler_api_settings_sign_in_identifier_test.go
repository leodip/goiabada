package apihandlers

import (
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/identity"
	"github.com/stretchr/testify/require"
)

func TestSignInIdentifierSwitch(t *testing.T) {
	counts := record.IdentifierCounts{MissingEmail: 3, MissingUsername: 4, MissingBoth: 1}
	require.EqualValues(t, 6, counts.Missing(identity.Resolve(identity.Username, identity.Required)))
	mixed := identity.Resolve(identity.Mixed, identity.Optional)
	require.Error(t, validateIdentifierSwitch(mixed, &counts))
	counts.MissingBoth = 0
	require.NoError(t, validateIdentifierSwitch(mixed, &counts))
	for _, c := range []record.IdentifierCounts{{Emails: 1}, {Pending: 1}, {Registrations: 1}} {
		require.Error(t, validateIdentifierSwitch(identity.Resolve(identity.Username, identity.None), &c))
	}
	s := record.Settings{SelfRegistrationRequiresEmailVerification: true}
	require.True(t, s.SignupCompatible(mixed))
	s.SelfRegistrationEnabled = true
	require.False(t, s.SignupCompatible(mixed))
	require.True(t, s.SignupCompatible(identity.Resolve(identity.Username, identity.Required)))
}
