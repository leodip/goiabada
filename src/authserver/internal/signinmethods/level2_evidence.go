package signinmethods

import (
	"context"
	"database/sql"
	"errors"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// ErrLevel2EvidenceStale is returned by a write that refused to bind or issue a level-2 proof that
// the user's current enrolled level-2 method and generation no longer back (Level2Evidence.Recheck).
// Nothing was written; the caller starts the sign-in over, or answers login_required to a silent one.
var ErrLevel2EvidenceStale = errors.New("the level 2 method this sign-in's proof came from is no longer current")

// Level2Evidence is what an authentication claims of a level-2 proof: whether its methods name a
// registered level-2 method (including a fallback), the level-2 configuration generation
// recorded when the proof was verified or adopted from a session (#542, #1109 decision 6), the
// active usable deployment policy snapshot when supplied (#1110 decision 1), and any level-2
// method(s) proved freshly in the current ceremony.
type Level2Evidence struct {
	Claimed      bool
	Generation   *int64
	Policy       *LevelPolicy
	FreshMethods []string
}

// Level2EvidenceDatabase is what Level2Evidence.Recheck reads the user through.
type Level2EvidenceDatabase interface {
	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

// StandsFor reports whether the level-2 evidence still stands for user under the default registry
// (using e.Policy when set, else the default registry's default policy).
// Unclaimed evidence always stands. Claimed evidence stands only while user holds an accepted
// level-2 method under the active policy, any fresh level-2 method proved in this ceremony remains
// accepted and usable by user, and the recorded generation matches user.Level2Generation: the
// generation moves at every level-2 establishment and removal, so evidence from a removed or
// replaced credential stands for nothing, and so does a claim with a missing or ahead generation
// (#542, #1109 decision 6, #1110 decision 1).
func (e Level2Evidence) StandsFor(user *record.User) bool {
	return e.StandsForWithRegistry(Default(), user)
}

// StandsForWithRegistry reports whether the level-2 evidence still stands for user under registry,
// using e.Policy when non-nil or registry's default policy otherwise.
func (e Level2Evidence) StandsForWithRegistry(registry *Registry, user *record.User) bool {
	if registry == nil {
		registry = Default()
	}
	policy := registry.defaultPolicy
	if e.Policy != nil {
		policy = *e.Policy
	}
	return e.StandsForWithPolicy(registry, policy, user)
}

// StandsForWithPolicy reports whether the level-2 evidence still stands for user under registry
// and policy, overriding any earlier snapshot stored on e.Policy (#1110 decision 1).
func (e Level2Evidence) StandsForWithPolicy(registry *Registry, policy LevelPolicy, user *record.User) bool {
	if !e.Claimed {
		return true
	}
	if registry == nil {
		registry = Default()
	}
	if user == nil || e.Generation == nil || *e.Generation != user.Level2Generation {
		return false
	}
	if !registry.HoldsAnyAtLevelWithPolicy(policy, Level2, user) {
		return false
	}
	for _, method := range e.FreshMethods {
		if !registry.AcceptsProofForUser(policy, Level2, method, user) {
			return false
		}
		if !registry.IsHeld(method, user) {
			return false
		}
	}
	return true
}

// Recheck takes userID's row in tx and answers ErrLevel2EvidenceStale unless the evidence stands
// for the user read under it under the default registry (and e.Policy when set). Unclaimed evidence
// takes nothing. The session writes at /auth/completed and both issuers call it first in their
// transactions, before any other read or lock.
//
// The row lock is what makes asking again worth it, after /auth/completed or /auth/issue already
// asked. Level-2 removal takes the user's row first and lowers the user's sessions in the same
// transaction, so a removal committing between that question and the write either waits for the
// write's transaction, and then lowers what it wrote, or committed before the lock was granted,
// and the read below sees it (#542, #1109 decision 6, #1110 decision 1).
//
// First, before any read, because MySQL's REPEATABLE READ fixes a transaction's snapshot at its
// first plain read: a read before the lock would hide a removal that committed while the
// transaction waited for it. And the user's row before the session's, the order a removal and a
// credential change take them in.
func (e Level2Evidence) Recheck(ctx context.Context, db Level2EvidenceDatabase, tx *sql.Tx, userID int64) error {
	return e.RecheckWithRegistry(ctx, db, tx, userID, Default())
}

// RecheckWithRegistry takes userID's row in tx and answers ErrLevel2EvidenceStale unless the
// evidence stands for the user read under it under registry (using e.Policy when set, else
// registry's default policy).
func (e Level2Evidence) RecheckWithRegistry(ctx context.Context, db Level2EvidenceDatabase, tx *sql.Tx, userID int64, registry *Registry) error {
	if registry == nil {
		registry = Default()
	}
	policy := registry.defaultPolicy
	if e.Policy != nil {
		policy = *e.Policy
	}
	return e.RecheckWithPolicy(ctx, db, tx, userID, registry, policy)
}

// RecheckWithPolicy takes userID's row in tx and answers ErrLevel2EvidenceStale unless the
// evidence stands for the user read under it under registry and policy (#1110 decision 1).
func (e Level2Evidence) RecheckWithPolicy(ctx context.Context, db Level2EvidenceDatabase, tx *sql.Tx, userID int64, registry *Registry, policy LevelPolicy) error {
	if !e.Claimed {
		return nil
	}
	if err := db.AcquireUserRow(ctx, tx, userID); err != nil {
		return err
	}
	user, err := db.GetUserByID(ctx, tx, userID)
	if err != nil {
		return err
	}
	if !e.StandsForWithPolicy(registry, policy, user) {
		return errs.WithStack(ErrLevel2EvidenceStale)
	}
	return nil
}
