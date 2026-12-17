package authflow

import (
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// Level1Selection is GET /auth/level1, the choice of level 1 method for a ceremony in
// requires_level_1. Holdings are not checked here because the account is unknown at selection;
// the selected method's submission step checks holdings (#1109).
type Level1Selection struct {
	registry *signinmethods.Registry
}

// NewLevel1Selection builds the operation over registry; nil uses signinmethods.Default().
func NewLevel1Selection(registry *signinmethods.Registry) *Level1Selection {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return &Level1Selection{registry: registry}
}

// Level1SelectionResult is what Level1Selection.Run did: the step it saved the ceremony towards,
// and how that save went.
type Level1SelectionResult struct {
	// NextStep is the route the ceremony was saved to go to, e.g. /auth/pwd.
	NextStep string
	// SaveErr is the save's failure, ceremony.ErrCeremonyReplaced when the browser session no longer
	// holds the ceremony. The handler redirects to NextStep only when it is nil.
	SaveErr error
}

// Run selects the level 1 method from the registry, moves the ceremony to its step state and saves
// it. A selection error saves nothing.
func (o *Level1Selection) Run(browser stepSaver, authContext *ceremony.AuthContext) (Level1SelectionResult, error) {
	registry := o.registry
	if registry == nil {
		registry = signinmethods.Default()
	}
	selected, err := registry.SelectLevel1()
	if err != nil {
		return Level1SelectionResult{}, err
	}
	authContext.AuthState = ceremony.AuthState(selected.Step.State)
	return Level1SelectionResult{
		NextStep: selected.Step.Path,
		SaveErr:  browser.SaveAuthContext(authContext),
	}, nil
}
