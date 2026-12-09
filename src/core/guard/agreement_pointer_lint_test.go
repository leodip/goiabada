//go:build !race

package guard

import "testing"

// TestNoAgreementPointers fails the core unit tier when a Go comment anywhere in the repository
// points at an issue's agreement or a probe file instead of stating the fact.
// AssertNoAgreementPointers carries the reasoning.
func TestNoAgreementPointers(t *testing.T) {
	AssertNoAgreementPointers(t)
}
