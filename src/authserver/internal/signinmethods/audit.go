package signinmethods

import (
	"context"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// AuditLogger is the narrow port for emitting committed sign-in method settings audit events
// (#1110 decisions 7 and 14).
type AuditLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// PolicyChange captures the committing transaction attempt's locked prior policy, saved policy
// and whether a meaningful change occurred (#1110 decisions 7 and 14).
//
// Changed is true when stored data required repair (OldInvalid non-empty) or when the ordered
// Configured lists differ from New (including reorders and removal of unavailable choices).
// Formatting-only differences between valid stored JSON and canonical JSON produce Changed == false.
type PolicyChange struct {
	ConsoleReset bool
	Changed      bool
	Old          LevelPolicy
	OldInvalid   []int
	New          LevelPolicy
}

// PolicyChangeAudit describes a committed sign-in method policy change for auditing (#1110
// decisions 7 and 14). Callers pass only the committing attempt's PolicyChange after commit.
type PolicyChangeAudit struct {
	Change       PolicyChange
	ActorSource  string
	LoggedInUser string
	Command      string
}

// DetectPolicyChange parses locked settings with r and compares the stored policy against
// newPolicy (#1110 decision 7). It counts additions, removals (including unavailable configured
// choices), reorders and explicit repairs of invalid stored content while ignoring pure JSON
// formatting differences.
func (r *Registry) DetectPolicyChange(settings *record.Settings, newPolicy LevelPolicy) PolicyChange {
	if r == nil {
		r = Default()
	}

	parsed := r.ParsePolicy(settings)
	oldPolicy := LevelPolicy{
		Level1: nonNilStrings(parsed.Configured.Level1),
		Level2: nonNilStrings(parsed.Configured.Level2),
	}
	target := LevelPolicy{
		Level1: nonNilStrings(newPolicy.Level1),
		Level2: nonNilStrings(newPolicy.Level2),
	}
	invalid := normalizeInvalidLevels(parsed.InvalidLevels)

	changed := len(invalid) > 0 ||
		!slices.Equal(oldPolicy.Level1, target.Level1) ||
		!slices.Equal(oldPolicy.Level2, target.Level2)

	return PolicyChange{
		Changed:    changed,
		Old:        oldPolicy,
		OldInvalid: invalid,
		New:        target,
	}
}

// LogPolicyChange emits one updated_sign_in_methods_settings audit event after a committed change,
// repair or reorder (#1110 decisions 7 and 14). It emits nothing on a true no-op, nil logger,
// unrecognized actor source, or recovery_command with an empty Command.
//
// Both API and recovery callers share this function so old.invalid_levels (present only on
// repairs), level1/level2 ordering, and data minimisation rules always agree.
func LogPolicyChange(ctx context.Context, auditLogger AuditLogger, entry PolicyChangeAudit) {
	if auditLogger == nil || (!entry.Change.Changed && !entry.Change.ConsoleReset) {
		return
	}

	oldDetails := map[string]interface{}{
		"level1": nonNilStrings(entry.Change.Old.Level1),
		"level2": nonNilStrings(entry.Change.Old.Level2),
	}
	if invalid := normalizeInvalidLevels(entry.Change.OldInvalid); len(invalid) > 0 {
		oldDetails["invalid_levels"] = invalid
	}

	newDetails := map[string]interface{}{
		"level1": nonNilStrings(entry.Change.New.Level1),
		"level2": nonNilStrings(entry.Change.New.Level2),
	}

	details := map[string]interface{}{
		"old":          oldDetails,
		"new":          newDetails,
		"actor_source": entry.ActorSource,
	}

	if entry.Change.ConsoleReset {
		details["admin_console_exclusions_cleared"] = true
	}
	switch entry.ActorSource {
	case audit.SignInMethodsActorSourceAdministrator, audit.SignInMethodsActorSourceClient:
		details["logged_in_user"] = entry.LoggedInUser
	case audit.SignInMethodsActorSourceRecoveryCommand:
		if entry.Command == "" {
			return
		}
		details["command"] = entry.Command
	default:
		return
	}

	auditLogger.Log(ctx, audit.EventUpdatedSignInMethodsSettings, details)
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return slices.Clone(in)
}

func normalizeInvalidLevels(levels []int) []int {
	var has1, has2 bool
	for _, lvl := range levels {
		switch lvl {
		case 1:
			has1 = true
		case 2:
			has2 = true
		}
	}
	var out []int
	if has1 {
		out = append(out, 1)
	}
	if has2 {
		out = append(out, 2)
	}
	return out
}
