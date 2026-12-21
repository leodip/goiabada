package apihandlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleUserRecoveryCodes_MissingUserAndLockoutBoundary(t *testing.T) {
	t.Run("missing user returns 404 NOT_FOUND with no writes, audits or notices", func(t *testing.T) {
		cases := []struct {
			name   string
			method string
			serve  func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, notifier *recordingAccountNotifier) http.Handler
		}{
			{
				name:   "GET /users/{id}/recovery-codes",
				method: http.MethodGet,
				serve: func(database *datamocks.Database, _ *handlersmocks.AuditLogger, _ *recordingAccountNotifier) http.Handler {
					return HandleUserRecoveryCodesGet(database)
				},
			},
			{
				name:   "DELETE /users/{id}/recovery-codes",
				method: http.MethodDelete,
				serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, notifier *recordingAccountNotifier) http.Handler {
					return HandleUserRecoveryCodesDelete(database, auditLogger, notifier)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				notifier := &recordingAccountNotifier{}
				tx := &sql.Tx{}

				datamocks.ExpectRunInTransaction(database, tx)
				database.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, targetUserID).Return(nil, nil).Once()

				req := targetRequest(tc.method, "/api/v1/admin/users/52/recovery-codes", "", "authserver:manage", map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				tc.serve(database, auditLogger, notifier).ServeHTTP(rr, req)

				require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
				assert.Equal(t, "NOT_FOUND", errorCodeOf(t, rr))
				database.AssertNotCalled(t, "DeleteUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "CountUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				assert.Empty(t, notifier.sent)
			})
		}
	})

	t.Run("GET lockout boundary and counts", func(t *testing.T) {
		cases := []struct {
			name             string
			failures         int64
			total, remaining int
			want             string
		}{
			{
				name:     "total 0 skips CountUnusedUserRecoveryCodes",
				failures: 0,
				total:    0,
				want:     `{"total":0,"remaining":0,"lockedOut":false}`,
			},
			{
				name:      "99 consecutive failures is not locked out",
				failures:  99,
				total:     10,
				remaining: 4,
				want:      `{"total":10,"remaining":4,"lockedOut":false}`,
			},
			{
				name:      "100 consecutive failures is locked out",
				failures:  100,
				total:     10,
				remaining: 4,
				want:      `{"total":10,"remaining":4,"lockedOut":true}`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				tx := &sql.Tx{}
				user := &record.User{ID: targetUserID, RecoveryCodeConsecutiveFailures: tc.failures}

				datamocks.ExpectRunInTransaction(database, tx)
				database.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, targetUserID).Return(user, nil).Once()
				database.EXPECT().CountUserRecoveryCodes(mock.Anything, tx, targetUserID).Return(tc.total, nil).Once()
				if tc.total > 0 {
					database.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, tx, targetUserID).Return(tc.remaining, nil).Once()
				}

				req := targetRequest(http.MethodGet, "/api/v1/admin/users/52/recovery-codes", "", "authserver:manage", map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserRecoveryCodesGet(database).ServeHTTP(rr, req)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.JSONEq(t, tc.want, rr.Body.String())
				if tc.total == 0 {
					database.AssertNotCalled(t, "CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				}
			})
		}
	})
}
