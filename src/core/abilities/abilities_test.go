package abilities

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFullAdministrator pins full-administrator to authserver:manage alone. It has no Admin API
// route of its own, so the route table does not guard it (#1131).
func TestFullAdministrator(t *testing.T) {
	t.Parallel()

	assert.True(t, IsValid(FullAdministrator))
	assert.Equal(t, "full-administrator", FullAdministrator.String())
	assert.Equal(t, [][]string{{"authserver:manage"}}, ScopeSets(FullAdministrator))
}

// TestScopeSets_EachCallIsItsOwnCopy verifies that mutating a returned outer slice or any inner
// scope set does not change what subsequent callers observe.
func TestScopeSets_EachCallIsItsOwnCopy(t *testing.T) {
	t.Parallel()

	first := ScopeSets(FullAdministrator)
	require.Len(t, first, 1)
	require.Len(t, first[0], 1)

	first[0][0] = "overwritten"
	first[0] = append(first[0], "extra")
	_ = append(first, []string{"another"})

	assert.Equal(t, [][]string{{"authserver:manage"}}, ScopeSets(FullAdministrator))
}

// TestScopeSets_UnknownAbility verifies that undeclared and empty abilities are rejected.
func TestScopeSets_UnknownAbility(t *testing.T) {
	t.Parallel()

	for _, ability := range []Ability{"", "unknown.ability", "users.find ", "USERS.FIND"} {
		assert.False(t, IsValid(ability), "ability %q must not be valid", ability)
		assert.Nil(t, ScopeSets(ability), "ability %q must have no scope sets", ability)
	}
}
