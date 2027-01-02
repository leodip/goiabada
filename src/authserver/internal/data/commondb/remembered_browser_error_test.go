package commondb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertNoLeak(t *testing.T, rendered, sensitive, label string) {
	t.Helper()
	if strings.Contains(rendered, sensitive) {
		t.Errorf("%s leaked sensitive value", label)
	}
}

func TestSanitizeRememberedBrowserError_SuppressesDriverDetailsWhilePreservingClassification(t *testing.T) {
	const (
		leakedDigest       = "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"
		leakedManagementID = "0123456789abcdef0123456789abcdef"
	)

	d := New(nil, data.MySQL, false)
	d.IsUniqueViolation = func(err error) bool {
		var u *driverUniqueError
		return errors.As(err, &u)
	}
	d.IsDeadlock = func(err error) bool {
		var dl *driverDeadlockError
		return errors.As(err, &dl)
	}

	t.Run("unique violation drops echoed key values from formatted errors and logs", func(t *testing.T) {
		raw := d.wrapSQLError(&driverUniqueError{
			msg: fmt.Sprintf("Error 1062 (23000): Duplicate entry '%s' for key 'remembered_browsers.idx_remembered_browsers_secret_hash'", leakedDigest),
		}, "unable to execute SQL")

		sanitized := d.sanitizeRememberedBrowserError(raw, "unable to insert remembered browser")
		require.ErrorIs(t, sanitized, data.ErrUniqueViolation)

		for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
			rendered := fmt.Sprintf(verb, sanitized)
			assertNoLeak(t, rendered, leakedDigest, "verb "+verb+" digest")
			assertNoLeak(t, rendered, "Duplicate entry", "verb "+verb+" driver text")
		}

		logs := logtest.CaptureSlog(t)
		slog.ErrorContext(context.Background(), "remembered browser write failed", "error", sanitized)
		records := logs.Records()
		if len(records) != 1 {
			t.Fatalf("expected 1 log record, got %d", len(records))
		}
		loggedErr := fmt.Sprint(records[0].Attrs["error"])
		assertNoLeak(t, loggedErr, leakedDigest, "logged error digest")
		assertNoLeak(t, loggedErr, "Duplicate entry", "logged error driver text")
	})

	t.Run("deadlock stays retryable without exposing driver details", func(t *testing.T) {
		raw := &driverDeadlockError{msg: "Error 1213: Deadlock found holding key " + leakedManagementID}
		sanitized := d.sanitizeRememberedBrowserError(raw, "unable to insert remembered browser")

		assert.True(t, d.deadlock(sanitized), "RunInTransaction must still recognize sanitized deadlocks")
		require.NotErrorIs(t, sanitized, data.ErrUniqueViolation)
		assertNoLeak(t, fmt.Sprintf("%+v", sanitized), leakedManagementID, "%+v management_id")
		assertNoLeak(t, fmt.Sprintf("%#v", sanitized), leakedManagementID, "%#v management_id")
	})

	t.Run("context cancellation, deadline exceeded, and ErrTxDone stay classified", func(t *testing.T) {
		for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded, sql.ErrTxDone} {
			raw := fmt.Errorf("driver detail %s: %w", leakedDigest, sentinel)
			sanitized := d.sanitizeRememberedBrowserError(raw, "unable to query remembered browser")
			require.ErrorIs(t, sanitized, sentinel)
			assertNoLeak(t, fmt.Sprintf("%+v", sanitized), leakedDigest, "%+v digest")
			assertNoLeak(t, fmt.Sprintf("%#v", sanitized), leakedDigest, "%#v digest")
		}
	})

	t.Run("generic database errors suppress raw driver text", func(t *testing.T) {
		raw := errors.New("driver detail with " + leakedDigest + " and " + leakedManagementID)
		sanitized := d.sanitizeRememberedBrowserError(raw, "unable to query remembered browser")
		require.Error(t, sanitized)
		require.NotErrorIs(t, sanitized, data.ErrUniqueViolation)
		assert.False(t, d.deadlock(sanitized))
		assertNoLeak(t, fmt.Sprintf("%+v", sanitized), leakedDigest, "%+v digest")
		assertNoLeak(t, fmt.Sprintf("%+v", sanitized), leakedManagementID, "%+v management_id")
		assertNoLeak(t, fmt.Sprintf("%#v", sanitized), leakedDigest, "%#v digest")
	})

	t.Run("nil stays nil", func(t *testing.T) {
		assert.NoError(t, d.sanitizeRememberedBrowserError(nil, "unable to insert remembered browser"))
	})
}

type driverDeadlockError struct{ msg string }

func (e *driverDeadlockError) Error() string { return e.msg }

func TestRememberedBrowserPolicyMutations_ValidationAndErrorSanitization(t *testing.T) {
	ctx := context.Background()

	t.Run("nil tx and non-positive lifetime days refused without touching database", func(t *testing.T) {
		script := &scriptedDriver{}
		db := scriptedDBFor(t, script, data.Postgres)

		_, err := db.DeleteAllRememberedBrowsers(ctx, nil)
		require.Error(t, err)

		_, err = db.CapRememberedBrowserExpiries(ctx, nil, 7)
		require.Error(t, err)

		tx, txErr := db.BeginTransaction(ctx)
		require.NoError(t, txErr)
		defer func() { _ = db.RollbackTransaction(ctx, tx) }()

		_, err = db.CapRememberedBrowserExpiries(ctx, tx, 0)
		require.Error(t, err)

		_, err = db.CapRememberedBrowserExpiries(ctx, tx, -3)
		require.Error(t, err)

		assert.Empty(t, script.statements)
	})

	t.Run("driver errors from bulk policy writes are sanitized while keeping deadlock classification", func(t *testing.T) {
		const sensitiveDetail = "secret-detail-a8ae6e6ee929abea"
		for _, dialect := range allDialects {
			t.Run("delete/"+string(dialect), func(t *testing.T) {
				script := &scriptedDriver{
					execs: []*scriptedExec{{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}},
				}
				db := scriptedDBFor(t, script, dialect)
				db.IsDeadlock = func(err error) bool {
					var dl *driverDeadlockError
					return errors.As(err, &dl)
				}
				tx, txErr := db.BeginTransaction(ctx)
				require.NoError(t, txErr)
				defer func() { _ = db.RollbackTransaction(ctx, tx) }()

				_, err := db.DeleteAllRememberedBrowsers(ctx, tx)
				require.Error(t, err)
				assert.True(t, db.deadlock(err), "deadlock classification must be preserved")
				assertNoLeak(t, fmt.Sprintf("%+v", err), sensitiveDetail, "sanitized error")
			})

			t.Run("cap/"+string(dialect), func(t *testing.T) {
				script := &scriptedDriver{
					execs: []*scriptedExec{{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}},
					rows:  []*scriptedRows{{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}},
				}
				db := scriptedDBFor(t, script, dialect)
				db.IsDeadlock = func(err error) bool {
					var dl *driverDeadlockError
					return errors.As(err, &dl)
				}
				tx, txErr := db.BeginTransaction(ctx)
				require.NoError(t, txErr)
				defer func() { _ = db.RollbackTransaction(ctx, tx) }()

				_, err := db.CapRememberedBrowserExpiries(ctx, tx, 7)
				require.Error(t, err)
				assert.True(t, db.deadlock(err), "deadlock classification must be preserved")
				assertNoLeak(t, fmt.Sprintf("%+v", err), sensitiveDetail, "sanitized error")
			})
		}
	})
}

func TestGetRememberedBrowserBySecretHashForUpdate_ValidationAndErrorSanitization(t *testing.T) {
	ctx := context.Background()
	validHash, ok := record.ParseRememberedBrowserSecretHash(rememberedDigestHex)
	require.True(t, ok)

	t.Run("nil tx and zero secret hash refused without touching database", func(t *testing.T) {
		script := &scriptedDriver{}
		db := scriptedDBFor(t, script, data.Postgres)

		_, err := db.GetRememberedBrowserBySecretHashForUpdate(ctx, nil, validHash)
		require.Error(t, err)

		tx, txErr := db.BeginTransaction(ctx)
		require.NoError(t, txErr)
		defer func() { _ = db.RollbackTransaction(ctx, tx) }()

		_, err = db.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, record.RememberedBrowserSecretHash{})
		require.Error(t, err)

		assert.Empty(t, script.statements)
	})

	t.Run("driver errors are sanitized while preserving deadlock classification", func(t *testing.T) {
		const sensitiveDetail = "secret-digest-a8ae6e6ee929abea"
		for _, dialect := range allDialects {
			t.Run(string(dialect), func(t *testing.T) {
				script := &scriptedDriver{
					rows: []*scriptedRows{{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}},
				}
				db := scriptedDBFor(t, script, dialect)
				db.IsDeadlock = func(err error) bool {
					var dl *driverDeadlockError
					return errors.As(err, &dl)
				}
				tx, txErr := db.BeginTransaction(ctx)
				require.NoError(t, txErr)
				defer func() { _ = db.RollbackTransaction(ctx, tx) }()

				_, err := db.GetRememberedBrowserBySecretHashForUpdate(ctx, tx, validHash)
				require.Error(t, err)
				assert.True(t, db.deadlock(err), "deadlock classification must be preserved")
				assertNoLeak(t, fmt.Sprintf("%+v", err), sensitiveDetail, "sanitized error")
			})
		}
	})
}

func TestRecordRememberedBrowserLastUsedAt_ValidationAndErrorSanitization(t *testing.T) {
	ctx := context.Background()
	validMgmtID := "0123456789abcdef0123456789abcdef"
	usedAt := time.Date(2026, 8, 20, 10, 15, 0, 123_456_000, time.UTC)

	t.Run("nil tx, non-positive userID, zero usedAt, and noncanonical managementID are handled without touching database", func(t *testing.T) {
		script := &scriptedDriver{}
		db := scriptedDBFor(t, script, data.Postgres)

		_, err := db.RecordRememberedBrowserLastUsedAt(ctx, nil, 7, validMgmtID, usedAt)
		require.Error(t, err)

		tx, txErr := db.BeginTransaction(ctx)
		require.NoError(t, txErr)
		defer func() { _ = db.RollbackTransaction(ctx, tx) }()

		_, err = db.RecordRememberedBrowserLastUsedAt(ctx, tx, 0, validMgmtID, usedAt)
		require.Error(t, err)

		_, err = db.RecordRememberedBrowserLastUsedAt(ctx, tx, -1, validMgmtID, usedAt)
		require.Error(t, err)

		_, err = db.RecordRememberedBrowserLastUsedAt(ctx, tx, 7, validMgmtID, time.Time{})
		require.Error(t, err)

		updated, err := db.RecordRememberedBrowserLastUsedAt(ctx, tx, 7, "NOT-CANONICAL", usedAt)
		require.NoError(t, err)
		assert.False(t, updated)

		assert.Empty(t, script.statements)
	})

	t.Run("driver errors are sanitized while preserving deadlock classification", func(t *testing.T) {
		const sensitiveDetail = "secret-mgmt-0123456789abcdef"
		for _, dialect := range allDialects {
			t.Run(string(dialect), func(t *testing.T) {
				script := &scriptedDriver{
					execs: []*scriptedExec{{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}},
					rows:  []*scriptedRows{{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}},
				}
				db := scriptedDBFor(t, script, dialect)
				db.IsDeadlock = func(err error) bool {
					var dl *driverDeadlockError
					return errors.As(err, &dl)
				}
				tx, txErr := db.BeginTransaction(ctx)
				require.NoError(t, txErr)
				defer func() { _ = db.RollbackTransaction(ctx, tx) }()

				_, err := db.RecordRememberedBrowserLastUsedAt(ctx, tx, 7, validMgmtID, usedAt)
				require.Error(t, err)
				assert.True(t, db.deadlock(err), "deadlock classification must be preserved")
				assertNoLeak(t, fmt.Sprintf("%+v", err), sensitiveDetail, "sanitized error")
			})
		}
	})
}

func TestDeleteExpiredOrInvalidatedRememberedBrowsers_ValidationAndErrorSanitization(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 8, 20, 10, 15, 0, 123_456_000, time.UTC)

	t.Run("zero now refused without touching database", func(t *testing.T) {
		script := &scriptedDriver{}
		db := scriptedDBFor(t, script, data.Postgres)

		_, err := db.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, time.Time{})
		require.Error(t, err)
		assert.Empty(t, script.statements)
	})

	t.Run("driver errors are sanitized while preserving cancellation and deadlock classification", func(t *testing.T) {
		const sensitiveDetail = "secret-sweep-a8ae6e6ee929abea"
		for _, dialect := range allDialects {
			t.Run("deadlock/"+string(dialect), func(t *testing.T) {
				deadlock := &scriptedExec{err: &driverDeadlockError{msg: "driver error " + sensitiveDetail}}
				script := &scriptedDriver{execs: []*scriptedExec{deadlock, deadlock, deadlock}}
				db := scriptedDBFor(t, script, dialect)
				db.IsDeadlock = func(err error) bool {
					var dl *driverDeadlockError
					return errors.As(err, &dl)
				}
				recordBackoff(db)

				_, err := db.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, now)
				require.Error(t, err)
				assert.True(t, db.deadlock(err), "deadlock classification must be preserved")
				assertNoLeak(t, fmt.Sprintf("%+v", err), sensitiveDetail, "sanitized error")
			})

			t.Run("canceled/"+string(dialect), func(t *testing.T) {
				script := &scriptedDriver{
					execs: []*scriptedExec{{err: fmt.Errorf("driver detail %s: %w", sensitiveDetail, context.Canceled)}},
				}
				db := scriptedDBFor(t, script, dialect)

				_, err := db.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, now)
				require.ErrorIs(t, err, context.Canceled)
				assertNoLeak(t, fmt.Sprintf("%+v", err), sensitiveDetail, "sanitized error")
			})
		}
	})
}
