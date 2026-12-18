//go:build !race

package web

import (
	"testing"

	"github.com/leodip/goiabada/core/guard"
)

// TestStaticScripts_ParseWithinTheSyntaxCap holds every script this server serves to JavaScript the
// floor browsers run, through core/guard.AssertScriptSyntax, which carries the cap and why (#617).
func TestStaticScripts_ParseWithinTheSyntaxCap(t *testing.T) {
	t.Parallel()
	guard.AssertScriptSyntax(t, staticFS, "static")
}
