package signinmethods

import (
	"context"
	"time"

	"github.com/leodip/goiabada/core/hashutil"
)

// CredentialLimits is required for a credential check. Failure counts the typed
// identifier, or the signing-in user after level 1. A stored consecutive count
// is enforced by the credential verifier separately from these sliding rates.
type CredentialLimits struct {
	Failure     FailureTier
	ByUser      bool
	Network, IP FailureTier // additional address-dependent password limits
	Consecutive int
}

type FailureTier struct {
	Name   string
	Limit  int
	Window time.Duration
}

func (c CredentialLimits) valid(m Method) bool {
	// A first step has no signing-in user yet. A dedicated second step
	// counts the user the ceremony already identified.
	if !m.IsFallback() && c.ByUser == m.AllowsLevel(Level1) {
		return false
	}
	if m.ID() != IDPassword && (c.Network != (FailureTier{}) || c.IP != (FailureTier{})) {
		return false
	}
	if c.Consecutive < 0 || c.Consecutive > 100 || c.Failure == (FailureTier{}) {
		return false
	}
	for _, t := range []FailureTier{c.Failure, c.Network, c.IP} {
		if t != (FailureTier{}) && (t.Name == "" || t.Limit < 1 || t.Limit > 100 || t.Window <= 0) {
			return false
		}
	}
	return true
}

// LogAttempt uses only a registered ID. Pass the typed name on a level-1
// refusal, never an address read back from the account.
func (r *Registry) LogAttempt(ctx context.Context, logger AuditLogger, id string, success bool, userID int64, typed string, details map[string]any) {
	m, ok := r.lookup(id)
	if !ok {
		panic("unregistered sign-in method")
	}
	event := "auth_failed_" + m.ID()
	if success {
		event = "auth_success_" + m.ID()
	}
	if details == nil {
		details = map[string]any{}
	}
	if userID != 0 {
		details["user_id"] = userID
	}
	if name := NormalizeSignInIdentifier(typed); name != "" {
		details["identifier_digest"] = hashutil.HashString(name)
	}
	logger.Log(ctx, event, details)
}
