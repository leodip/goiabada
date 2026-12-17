package signinmethods

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// DisabledMethods reads the client's exclusions. A zero-value client follows the deployment.
// A malformed list must never silently enable a method.
func DisabledMethods(client *record.Client) ([]string, bool) {
	if client == nil || client.DisabledSignInMethods == "" {
		return []string{}, true
	}
	var ids []string
	if json.Unmarshal([]byte(client.DisabledSignInMethods), &ids) != nil || ids == nil || slices.Contains(ids, "") {
		return []string{}, false
	}
	return ids, true
}

// ForClient preserves the deployment's priority at both levels. Fallbacks are never
// listed independently and continue to follow their primary method.
func (p LevelPolicy) ForClient(client *record.Client) LevelPolicy {
	disabled, ok := DisabledMethods(client)
	if !ok {
		return LevelPolicy{}
	}
	return p.Excluding(disabled)
}

// Excluding also lets the console determine which individual methods must stay enabled.
func (p LevelPolicy) Excluding(disabled []string) LevelPolicy {
	if len(disabled) == 0 {
		return p
	}
	excluded := func(id string) bool { return slices.Contains(disabled, id) }
	narrowed := p.Clone()
	narrowed.Level1 = slices.DeleteFunc(narrowed.Level1, excluded)
	narrowed.Level2 = slices.DeleteFunc(narrowed.Level2, excluded)
	return narrowed
}

func (p DeploymentPolicy) ForClient(client *record.Client) DeploymentPolicy {
	p.Usable = p.Usable.ForClient(client)
	return p
}

func (r *Registry) ResolveClientPolicy(ctx context.Context, settings *record.Settings, client *record.Client) (DeploymentPolicy, error) {
	p := r.ResolvePolicy(ctx, settings).ForClient(client)
	if !p.IsUsable() {
		return p, errs.WithStack(ErrUnusablePolicy)
	}
	return p, nil
}

// ValidExclusions accepts registered primary methods even while they are off globally.
func (r *Registry) ValidExclusions(ids []string) bool {
	for i, id := range ids {
		method, ok := r.lookup(id)
		if !ok || !method.IsSelectable() || slices.Contains(ids[:i], id) {
			return false
		}
	}
	return true
}

// BlockedLevel returns the first level without a usable method or universal setup route.
func (r *Registry) BlockedLevel(accepted LevelPolicy, settings *record.Settings) int {
	if len(accepted.Level1) == 0 {
		return 1
	}
	for _, id := range accepted.Level2 {
		if r.HasUniversalLevel2SetupRoute(id, settings) {
			return 0
		}
	}
	return 2
}
