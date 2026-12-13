package commondb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
			assert.NotContains(t, rendered, leakedDigest, "verb %s leaked digest", verb)
			assert.NotContains(t, rendered, "Duplicate entry", "verb %s leaked driver text", verb)
		}

		logs := logtest.CaptureSlog(t)
		slog.ErrorContext(context.Background(), "remembered browser write failed", "error", sanitized)
		records := logs.Records()
		require.Len(t, records, 1)
		loggedErr := fmt.Sprint(records[0].Attrs["error"])
		assert.NotContains(t, loggedErr, leakedDigest)
		assert.NotContains(t, loggedErr, "Duplicate entry")
		assert.Contains(t, loggedErr, "unique constraint violation")
	})

	t.Run("deadlock stays retryable without exposing driver details", func(t *testing.T) {
		raw := &driverDeadlockError{msg: "Error 1213: Deadlock found holding key " + leakedManagementID}
		sanitized := d.sanitizeRememberedBrowserError(raw, "unable to insert remembered browser")

		assert.True(t, d.deadlock(sanitized), "RunInTransaction must still recognize sanitized deadlocks")
		require.NotErrorIs(t, sanitized, data.ErrUniqueViolation)
		assert.NotContains(t, fmt.Sprintf("%+v", sanitized), leakedManagementID)
		assert.NotContains(t, fmt.Sprintf("%#v", sanitized), leakedManagementID)
	})

	t.Run("context cancellation, deadline exceeded, and ErrTxDone stay classified", func(t *testing.T) {
		for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded, sql.ErrTxDone} {
			raw := fmt.Errorf("driver detail %s: %w", leakedDigest, sentinel)
			sanitized := d.sanitizeRememberedBrowserError(raw, "unable to query remembered browser")
			require.ErrorIs(t, sanitized, sentinel)
			assert.NotContains(t, fmt.Sprintf("%+v", sanitized), leakedDigest)
			assert.NotContains(t, fmt.Sprintf("%#v", sanitized), leakedDigest)
		}
	})

	t.Run("generic database errors suppress raw driver text", func(t *testing.T) {
		raw := errors.New("driver detail with " + leakedDigest + " and " + leakedManagementID)
		sanitized := d.sanitizeRememberedBrowserError(raw, "unable to query remembered browser")
		require.Error(t, sanitized)
		require.NotErrorIs(t, sanitized, data.ErrUniqueViolation)
		assert.False(t, d.deadlock(sanitized))
		assert.NotContains(t, fmt.Sprintf("%+v", sanitized), leakedDigest)
		assert.NotContains(t, fmt.Sprintf("%+v", sanitized), leakedManagementID)
		assert.NotContains(t, fmt.Sprintf("%#v", sanitized), leakedDigest)
	})

	t.Run("nil stays nil", func(t *testing.T) {
		assert.NoError(t, d.sanitizeRememberedBrowserError(nil, "unable to insert remembered browser"))
	})
}

type driverDeadlockError struct{ msg string }

func (e *driverDeadlockError) Error() string { return e.msg }
