package rememberedbrowser

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type recordedAuditEvent struct {
	event   string
	details map[string]interface{}
}

type capturingAuditLogger struct {
	events []recordedAuditEvent
}

func (l *capturingAuditLogger) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	l.events = append(l.events, recordedAuditEvent{event: auditEvent, details: details})
}

type staticAuditSwitches struct {
	switches audit.Switches
}

func (s staticAuditSwitches) AuditSwitches(context.Context) (audit.Switches, error) {
	return s.switches, nil
}

type noActingUser struct{}

func (noActingUser) ActingUserID(context.Context) (int64, bool) { return 0, false }

// TestLogCreated_EmitsLiteralSignInContract verifies remembered_browser_created writes the exact
// literal keys and values from #1172 decision 9 and omits logged_in_user, cross-owner links, and
// entry handles.
func TestLogCreated_EmitsLiteralSignInContract(t *testing.T) {
	logger := &capturingAuditLogger{}
	LogCreated(context.Background(), logger, 42, 100)

	require.Len(t, logger.events, 1)
	assert.Equal(t, "remembered_browser_created", logger.events[0].event)
	assert.Equal(t, map[string]interface{}{
		"actor_source":   "sign_in",
		"user_id":        int64(42),
		"reason":         "opt_in",
		"affected_count": int64(1),
		"client_id":      int64(100),
	}, logger.events[0].details)
	assert.NotContains(t, logger.events[0].details, "logged_in_user")
	assert.NotContains(t, logger.events[0].details, "initiating_user_id")
}

// TestLogCreated_IgnoresInvalidInputs ensures no speculative event is emitted when the logger or
// required positive identifiers are absent.
func TestLogCreated_IgnoresInvalidInputs(t *testing.T) {
	assert.NotPanics(t, func() { LogCreated(context.Background(), nil, 42, 100) })

	logger := &capturingAuditLogger{}
	LogCreated(context.Background(), logger, 0, 100)
	LogCreated(context.Background(), logger, -1, 100)
	LogCreated(context.Background(), logger, 42, 0)
	LogCreated(context.Background(), logger, 42, -5)
	assert.Empty(t, logger.events)
}

// TestLogUsed_EmitsLiteralSignInContract verifies remembered_browser_used writes the exact literal
// keys and values from #1172 decision 9 with reason=code_skipped and no entry handles or secrets.
func TestLogUsed_EmitsLiteralSignInContract(t *testing.T) {
	logger := &capturingAuditLogger{}
	LogUsed(context.Background(), logger, 42, 100)

	require.Len(t, logger.events, 1)
	assert.Equal(t, "remembered_browser_used", logger.events[0].event)
	assert.Equal(t, map[string]interface{}{
		"actor_source":   "sign_in",
		"user_id":        int64(42),
		"reason":         "code_skipped",
		"affected_count": int64(1),
		"client_id":      int64(100),
	}, logger.events[0].details)
	assert.NotContains(t, logger.events[0].details, "logged_in_user")
	assert.NotContains(t, logger.events[0].details, "initiating_user_id")
}

// TestLogUsed_IgnoresInvalidInputs ensures no speculative event is emitted when the logger or
// required positive identifiers are absent.
func TestLogUsed_IgnoresInvalidInputs(t *testing.T) {
	assert.NotPanics(t, func() { LogUsed(context.Background(), nil, 42, 100) })

	logger := &capturingAuditLogger{}
	LogUsed(context.Background(), logger, 0, 100)
	LogUsed(context.Background(), logger, 42, 0)
	assert.Empty(t, logger.events)
}

// TestLogSignInRemovals_AggregatesPerOwnerAndCauseAndIsolatesInitiatingUserID verifies #1172
// decision 9 and D1/D2:
//   - Cross-owner replacement attributes user_id to the displaced owner and carries
//     initiating_user_id only in that event's internal details.
//   - Same-owner replacement omits initiating_user_id.
//   - Evictions aggregate per owner and omit initiating_user_id.
//   - Entry management IDs never appear in any audit payload.
func TestLogSignInRemovals_AggregatesPerOwnerAndCauseAndIsolatesInitiatingUserID(t *testing.T) {
	const (
		mgmtReplaced = "0123456789abcdef0123456789abcdef"
		mgmtEvict1   = "fedcba9876543210fedcba9876543210"
		mgmtEvict2   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)

	t.Run("cross-owner replacement plus new-owner evictions emits one event per owner and cause", func(t *testing.T) {
		logger := &capturingAuditLogger{}
		LogSignInRemovals(context.Background(), logger, 42, 100, []Removal{
			{UserID: 7, ManagementID: mgmtReplaced, Reason: ChangeReasonReplaced},
			{UserID: 42, ManagementID: mgmtEvict1, Reason: ChangeReasonEvicted},
			{UserID: 42, ManagementID: mgmtEvict2, Reason: ChangeReasonEvicted},
		})

		require.Len(t, logger.events, 2)

		assert.Equal(t, "remembered_browser_forgotten", logger.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"actor_source":       "sign_in",
			"user_id":            int64(7),
			"reason":             "replaced",
			"affected_count":     int64(1),
			"client_id":          int64(100),
			"initiating_user_id": int64(42),
		}, logger.events[0].details)

		assert.Equal(t, "remembered_browser_forgotten", logger.events[1].event)
		assert.Equal(t, map[string]interface{}{
			"actor_source":   "sign_in",
			"user_id":        int64(42),
			"reason":         "evicted",
			"affected_count": int64(2),
			"client_id":      int64(100),
		}, logger.events[1].details)
		assert.NotContains(t, logger.events[1].details, "initiating_user_id")

		encoded, err := json.Marshal(logger.events)
		require.NoError(t, err)
		for _, handle := range []string{mgmtReplaced, mgmtEvict1, mgmtEvict2, "logged_in_user", "management_id"} {
			assert.NotContains(t, string(encoded), handle)
		}
	})

	t.Run("same-owner replacement omits initiating_user_id", func(t *testing.T) {
		logger := &capturingAuditLogger{}
		LogSignInRemovals(context.Background(), logger, 42, 100, []Removal{
			{UserID: 42, ManagementID: mgmtReplaced, Reason: ChangeReasonReplaced},
			{UserID: 42, ManagementID: mgmtEvict1, Reason: ChangeReasonEvicted},
		})

		require.Len(t, logger.events, 2)
		assert.Equal(t, "remembered_browser_forgotten", logger.events[0].event)
		assert.Equal(t, map[string]interface{}{
			"actor_source":   "sign_in",
			"user_id":        int64(42),
			"reason":         "replaced",
			"affected_count": int64(1),
			"client_id":      int64(100),
		}, logger.events[0].details)
		assert.NotContains(t, logger.events[0].details, "initiating_user_id")

		assert.Equal(t, "remembered_browser_forgotten", logger.events[1].event)
		assert.Equal(t, map[string]interface{}{
			"actor_source":   "sign_in",
			"user_id":        int64(42),
			"reason":         "evicted",
			"affected_count": int64(1),
			"client_id":      int64(100),
		}, logger.events[1].details)
		assert.NotContains(t, logger.events[1].details, "initiating_user_id")
	})

	t.Run("skips empty, invalid, and non-sign-in removal inputs", func(t *testing.T) {
		assert.NotPanics(t, func() {
			LogSignInRemovals(context.Background(), nil, 42, 100, []Removal{{UserID: 7, Reason: ChangeReasonReplaced}})
		})

		logger := &capturingAuditLogger{}
		LogSignInRemovals(context.Background(), logger, 42, 100, nil)
		LogSignInRemovals(context.Background(), logger, 42, 0, []Removal{{UserID: 7, Reason: ChangeReasonReplaced}})
		LogSignInRemovals(context.Background(), logger, 42, 100, []Removal{
			{UserID: 0, Reason: ChangeReasonReplaced},
			{UserID: 7, Reason: ChangeReasonNone},
			{UserID: 7, Reason: ChangeReasonForgotten},
			{UserID: 7, Reason: ChangeReasonForgottenAll},
			{UserID: 7, Reason: ChangeReasonPolicyDisabled},
			{UserID: 7, Reason: ChangeReasonPolicyShortened},
		})
		assert.Empty(t, logger.events)
	})
}

// TestLogSignInAudit_PersistsAffectedUserAndNullActorThroughAuditLogger verifies the real
// audit.Logger persists the affected user in user_id, keeps logged_in_user_id NULL on tokenless
// sign-in actions, respects audit switches, and writes the exact JSON details (#1172 decision 9).
func TestLogSignInAudit_PersistsAffectedUserAndNullActorThroughAuditLogger(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	var rows []*record.AuditLog
	mockDB := datamocks.NewDatabase(t)
	mockDB.On("CreateAuditLog", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			rows = append(rows, args.Get(2).(*record.AuditLog))
		}).
		Return(nil).Times(3)

	realLogger := audit.NewLogger(mockDB, staticAuditSwitches{switches: audit.Switches{Console: true, Database: true}}, noActingUser{})

	LogCreated(context.Background(), realLogger, 42, 100)
	LogUsed(context.Background(), realLogger, 42, 100)
	LogSignInRemovals(context.Background(), realLogger, 42, 100, []Removal{
		{UserID: 7, ManagementID: "0123456789abcdef0123456789abcdef", Reason: ChangeReasonReplaced},
	})

	mockDB.AssertExpectations(t)
	require.Len(t, rows, 3)
	require.Len(t, logs.Records(), 3)

	assert.Equal(t, "remembered_browser_created", rows[0].AuditEvent)
	assert.Equal(t, sql.NullInt64{Int64: 42, Valid: true}, rows[0].UserID)
	assert.Equal(t, sql.NullInt64{}, rows[0].LoggedInUserID)
	assert.JSONEq(t, `{"actor_source":"sign_in","affected_count":1,"client_id":100,"reason":"opt_in","user_id":42}`, rows[0].Details)

	assert.Equal(t, "remembered_browser_used", rows[1].AuditEvent)
	assert.Equal(t, sql.NullInt64{Int64: 42, Valid: true}, rows[1].UserID)
	assert.Equal(t, sql.NullInt64{}, rows[1].LoggedInUserID)
	assert.JSONEq(t, `{"actor_source":"sign_in","affected_count":1,"client_id":100,"reason":"code_skipped","user_id":42}`, rows[1].Details)

	assert.Equal(t, "remembered_browser_forgotten", rows[2].AuditEvent)
	assert.Equal(t, sql.NullInt64{Int64: 7, Valid: true}, rows[2].UserID)
	assert.Equal(t, sql.NullInt64{}, rows[2].LoggedInUserID)
	assert.JSONEq(t, `{"actor_source":"sign_in","affected_count":1,"client_id":100,"initiating_user_id":42,"reason":"replaced","user_id":7}`, rows[2].Details)
}
