package apihandlers

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// settingsSaveDatabase is what a settings section's save needs: the transaction, the settings row's
// lock, the read under it and the write.
type settingsSaveDatabase interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	AcquireSettingsRow(ctx context.Context, tx *sql.Tx, settingsID int64) error
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	UpdateSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error
}

// saveSettingsSection writes one settings section and answers the row as committed. UpdateSettings
// writes every mutable column, so a save written from the row its request started with would carry
// every other section back from that copy and undo a save of another section committed meanwhile
// (#407). This takes the row first, reads it again under that lock, hands it to apply, which sets
// this section's columns and nothing else, and writes it.
//
// The caller has parsed, validated and checked the ceiling before it calls this, so the transaction
// holds the settings row and touches no other table. apply runs again if the engine reruns the body
// as a deadlock victim, on that attempt's own read, so it must set its columns from values it was
// given rather than accumulate anything; a value it records, such as what the section held before,
// is the committed attempt's. The settings on the request's context are left as the request started
// with them, which is what the audit logger reads its switches from.
func saveSettingsSection(ctx context.Context, database settingsSaveDatabase, settingsID int64,
	apply func(stored *record.Settings)) (*record.Settings, error) {
	return saveSettingsSectionOrRefuse(ctx, database, settingsID, func(stored *record.Settings) error {
		apply(stored)
		return nil
	})
}

// saveSettingsSectionOrRefuse is saveSettingsSection for a section whose write depends on what the
// row holds under the lock: apply may refuse the save, and its error is answered unchanged, with
// nothing written.
func saveSettingsSectionOrRefuse(ctx context.Context, database settingsSaveDatabase, settingsID int64,
	apply func(stored *record.Settings) error) (*record.Settings, error) {
	return saveSettingsSectionInTx(ctx, database, settingsID, apply, nil)
}

// saveSettingsSectionInTx is saveSettingsSectionOrRefuse for a section that also writes dependent
// rows in the same AcquireSettingsRow transaction after UpdateSettings succeeds (such as deleting
// or shortening remembered_browsers on a remembered-browser policy transition). If afterUpdate
// returns an error, the whole transaction rolls back so the settings row and its dependent writes
// commit or fail atomically.
func saveSettingsSectionInTx(ctx context.Context, database settingsSaveDatabase, settingsID int64,
	apply func(stored *record.Settings) error,
	afterUpdate func(tx *sql.Tx, saved *record.Settings) error) (*record.Settings, error) {
	return saveSettingsSectionWithTxHooks(ctx, database, settingsID, nil,
		func(_ *sql.Tx, stored *record.Settings) error {
			return apply(stored)
		},
		afterUpdate,
	)
}

// saveSettingsSectionWithTxHooks is saveSettingsSectionInTx for a section that must acquire an
// additional lock before AcquireSettingsRow (such as the acting user row on sign-in-methods
// updates) or perform locking reads on tx inside apply before UpdateSettings runs (#1110
// decision 4). Every hook runs fresh on deadlock retries.
func saveSettingsSectionWithTxHooks(ctx context.Context, database settingsSaveDatabase, settingsID int64,
	beforeSettingsLock func(tx *sql.Tx) error,
	apply func(tx *sql.Tx, stored *record.Settings) error,
	afterUpdate func(tx *sql.Tx, saved *record.Settings) error) (*record.Settings, error) {

	var saved *record.Settings
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		saved = nil
		if beforeSettingsLock != nil {
			if beforeErr := beforeSettingsLock(tx); beforeErr != nil {
				return beforeErr
			}
		}
		if acquireErr := database.AcquireSettingsRow(ctx, tx, settingsID); acquireErr != nil {
			return errs.Wrap(acquireErr, "unable to acquire the settings row")
		}
		stored, readErr := database.GetSettingsByID(ctx, tx, settingsID)
		if readErr != nil {
			return errs.Wrap(readErr, "unable to read the settings row")
		}
		if stored == nil {
			return errs.New("the settings row no longer exists")
		}
		if applyErr := apply(tx, stored); applyErr != nil {
			return applyErr
		}
		if updateErr := database.UpdateSettings(ctx, tx, stored); updateErr != nil {
			return errs.Wrap(updateErr, "unable to save the settings")
		}
		if afterUpdate != nil {
			if afterErr := afterUpdate(tx, stored); afterErr != nil {
				return afterErr
			}
		}
		saved = stored
		return nil
	})
	if err != nil {
		return nil, err
	}
	return saved, nil
}
