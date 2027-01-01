package authflow

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// Level1Selection is GET /auth/level1, the choice of level 1 method for a ceremony in
// requires_level_1 or level1_choice under the client-narrowed policy. Holdings and account needs are not checked
// here because the account is unknown at selection; the selected method's submission step checks
// them (#1109, #1110 decisions 1 to 3).
type Level1Selection struct {
	registry *signinmethods.Registry
	database ceremonyClientDisplayDatabase
}

// NewLevel1Selection builds the operation over registry; nil uses signinmethods.Default().
func NewLevel1Selection(database ceremonyClientDisplayDatabase, registry *signinmethods.Registry) *Level1Selection {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return &Level1Selection{database: database, registry: registry}
}

// Level1SelectionResult is what Level1Selection.Run did: the step it saved the ceremony towards,
// and how that save went.
type Level1SelectionResult struct {
	// NextStep is the route the ceremony was saved to go to, e.g. /auth/pwd.
	NextStep string
	Choices  []signinmethods.Level1Selection
	Display  *ClientDisplayInfo
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error
}

// Run resolves the policy from settings and the client, offers all usable methods in order,
// or goes directly to the only method. An unusable policy or
// selection error saves nothing (#1110 decisions 1 and 2).
func (o *Level1Selection) Run(ctx context.Context, browser stepSaver, settings *record.Settings,
	authContext *ceremony.AuthContext) (Level1SelectionResult, error) {
	registry := o.registry
	if registry == nil {
		registry = signinmethods.Default()
	}
	client, err := readStepClient(ctx, o.database, authContext)
	if err != nil {
		return Level1SelectionResult{}, err
	}
	policy, err := registry.ResolveClientPolicy(ctx, settings, client)
	if err != nil {
		return Level1SelectionResult{}, err
	}
	choices := registry.Level1Choices(policy.Usable)
	if len(choices) > 1 {
		result := Level1SelectionResult{Choices: choices, Display: getClientDisplayInfo(ctx, o.database, client)}
		if authContext.AuthState != ceremony.AuthStateLevel1Choice {
			authContext.AuthState = ceremony.AuthStateLevel1Choice
			result.SaveErr = browser.SaveAuthContext(authContext)
		}
		return result, nil
	}
	// ResolveClientPolicy requires a nonempty usable list at both levels.
	selected := choices[0]
	authContext.AuthState = ceremony.AuthState(selected.Step.State)
	return Level1SelectionResult{
		NextStep: selected.Step.Path,
		SaveErr:  browser.SaveAuthContext(authContext),
	}, nil
}
