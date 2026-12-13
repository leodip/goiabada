package rememberedbrowser

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/core/errs"
)

// policyTransitionDatabase is the narrow port required by ApplyPolicyTransitionTx inside a
// caller-owned transaction that already holds the exclusive settings row lock
// (AcquireSettingsRow; #1169 decisions 1, 4 and 7).
type policyTransitionDatabase interface {
	DeleteAllRememberedBrowsers(ctx context.Context, tx *sql.Tx) (int64, error)
	CapRememberedBrowserExpiries(ctx context.Context, tx *sql.Tx, lifetimeDays int) (int64, error)
}

// PolicyTransitionResult is the safe committed-effect summary returned by ApplyPolicyTransitionTx
// (#1169 decisions 1, 4 and 7).
//
// Only effective row changes set Changed = true, a non-empty Reason, and a positive AffectedCount.
// Disables or shortenings that affect zero rows, as well as increases, re-enables, already-disabled
// saves, and unrelated settings saves, return the zero value so callers never emit a phantom audit
// event. Callers running inside RunInTransaction must reset any captured result at the start of
// each retry attempt and publish only the committing attempt's result.
type PolicyTransitionResult struct {
	Changed       bool
	Reason        ChangeReason
	AffectedCount int64
}

// ApplyPolicyTransitionTx applies the durable remembered-browser storage effects of transitioning
// the global remembered-browser policy from oldPolicy to newPolicy inside the caller's transaction
// (#1169 decisions 1, 4 and 7).
//
// Callers must hold the exclusive settings row lock (AcquireSettingsRow) in tx and write the
// settings row in the same transaction without taking user locks, so the settings save and its
// remembered-browser effects commit or roll back atomically:
//   - Switching off (oldPolicy.Enabled && !newPolicy.Enabled) physically deletes all rows in
//     remembered_browsers (leaving user_sessions untouched).
//   - Shortening while enabled (oldPolicy.Enabled && newPolicy.Enabled &&
//     newPolicy.LifetimeDays < oldPolicy.LifetimeDays) permanently caps each row's expires_at to
//     min(expires_at, created_at + newPolicy.LifetimeDays * 24h) at UTC microsecond precision,
//     never increasing an earlier deadline.
//   - Increasing, re-enabling, saving while already disabled, or saving an unchanged policy leaves
//     remembered_browsers untouched and issues no database write.
func ApplyPolicyTransitionTx(ctx context.Context, db policyTransitionDatabase, tx *sql.Tx,
	oldPolicy Policy, newPolicy Policy) (PolicyTransitionResult, error) {

	if tx == nil {
		return PolicyTransitionResult{}, errs.Wrap(ErrMissingEligibilityFacts, "applying a remembered-browser policy transition requires a transaction")
	}
	if err := oldPolicy.Validate(); err != nil {
		return PolicyTransitionResult{}, err
	}
	if err := newPolicy.Validate(); err != nil {
		return PolicyTransitionResult{}, err
	}

	if oldPolicy.Enabled && !newPolicy.Enabled {
		deletedCount, err := db.DeleteAllRememberedBrowsers(ctx, tx)
		if err != nil {
			return PolicyTransitionResult{}, err
		}
		if deletedCount == 0 {
			return PolicyTransitionResult{}, nil
		}
		return PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyDisabled,
			AffectedCount: deletedCount,
		}, nil
	}

	if oldPolicy.Enabled && newPolicy.Enabled && newPolicy.LifetimeDays < oldPolicy.LifetimeDays {
		cappedCount, err := db.CapRememberedBrowserExpiries(ctx, tx, newPolicy.LifetimeDays)
		if err != nil {
			return PolicyTransitionResult{}, err
		}
		if cappedCount == 0 {
			return PolicyTransitionResult{}, nil
		}
		return PolicyTransitionResult{
			Changed:       true,
			Reason:        ChangeReasonPolicyShortened,
			AffectedCount: cappedCount,
		}, nil
	}

	return PolicyTransitionResult{}, nil
}
