//go:build !race

package guard

import "testing"

// TestAgentDocsAreCurrent checks the canonical instructions, matching Claude copy, root budgets and
// references, and the authentication guide's state roster against auth_context.go. Core's unit
// tier runs this guard; its own rule tests exercise the failure paths.
func TestAgentDocsAreCurrent(t *testing.T) {
	AssertAgentDocs(t)
}
