package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func accountEmailPendingDeleteRequest(subject string, smtpEnabled bool) *http.Request {
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/account/email/pending", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: smtpEnabled}))
	return setTokenContext(req, subject)
}

// TestHandleAccountEmailPendingDelete_CancelsActivePendingChange pins decisions 3, 5, 9 and 16:
// DELETE /api/v1/account/email/pending removes an active pending change with its code, works
// whether SMTP is on or off, asks for no password, writes cancelled_own_email_change with user_id
// and logged_in_user, and answers 200 with the updated user.
func TestHandleAccountEmailPendingDelete_CancelsActivePendingChange(t *testing.T) {
	for _, tc := range []struct {
		name        string
		smtpEnabled bool
	}{
		{"with SMTP enabled", true},
		{"with SMTP disabled", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			const subject = "user-subject-cancel"
			sealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode("ABCD1234", "new@example.com"))
			require.NoError(t, err)
			issuedAt := time.Now().UTC().Add(-2 * time.Hour)

			user := &record.User{
				ID:                             42,
				Subject:                        subject,
				Enabled:                        true,
				Email:                          "current@example.com",
				EmailVerified:                  true,
				PendingEmail:                   sql.NullString{String: "new@example.com", Valid: true},
				EmailVerificationCodeEncrypted: sealed,
				EmailVerificationCodeIssuedAt:  sql.NullTime{Time: issuedAt, Valid: true},
			}

			var capturedLapsedBefore time.Time
			persistedUpdatedAt := time.Date(2026, 12, 3, 15, 5, 0, 654321000, time.UTC)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
			database.On("TryCancelPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(42),
				"current@example.com", "new@example.com", sealed, mock.AnythingOfType("time.Time")).
				Run(func(args mock.Arguments) {
					capturedLapsedBefore = args.Get(6).(time.Time)
				}).
				Return(true, persistedUpdatedAt, nil).Once()

			var audited map[string]interface{}
			auditLogger.On("Log", mock.Anything, audit.EventCancelledOwnEmailChange, mock.Anything).
				Run(func(args mock.Arguments) {
					audited = args.Get(2).(map[string]interface{})
				}).
				Return().Once()

			before := time.Now().UTC()
			rr := httptest.NewRecorder()
			HandleAccountEmailPendingDelete(database, auditLogger).
				ServeHTTP(rr, accountEmailPendingDeleteRequest(subject, tc.smtpEnabled))
			after := time.Now().UTC()

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			var resp api.UpdateUserResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, int64(42), resp.User.ID)
			assert.Equal(t, "current@example.com", resp.User.Email)
			assert.True(t, resp.User.EmailVerified)
			assert.Empty(t, resp.User.PendingEmail)
			require.NotNil(t, resp.User.UpdatedAt)
			assert.True(t, persistedUpdatedAt.Equal(*resp.User.UpdatedAt), "response updatedAt must match the persisted timestamp")

			// Allow a wall-clock step of up to a minute either way (#872).
			assert.False(t, capturedLapsedBefore.Before(before.Add(-24*time.Hour-time.Minute)),
				"lapsedBefore %v is more than a minute older than 24 hours before request start %v", capturedLapsedBefore, before)
			assert.False(t, capturedLapsedBefore.After(after.Add(-24*time.Hour+time.Minute)),
				"lapsedBefore %v is more than a minute newer than 24 hours before request end %v", capturedLapsedBefore, after)

			assert.Equal(t, map[string]interface{}{
				"user_id":        int64(42),
				"logged_in_user": subject,
			}, audited)

			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	}
}

// TestHandleAccountEmailPendingDelete_NothingPendingChangesNothingAndAuditsNothing pins decisions
// 4, 5 and 9: with nothing pending, with a verification code waiting for the current address, or
// with a lapsed or undated pending change, cancelling answers 200 with the user, touches no row
// (leaving any code for the current address in place) and writes no audit entry.
func TestHandleAccountEmailPendingDelete_NothingPendingChangesNothingAndAuditsNothing(t *testing.T) {
	currentCode, err := testDataCipher.Encrypt("ABCD1234")
	require.NoError(t, err)
	pendingCode, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode("WXYZ5678", "lapsed@example.com"))
	require.NoError(t, err)

	now := time.Now().UTC()
	cases := []struct {
		name string
		user *record.User
	}{
		{
			name: "no pending change and verified current address",
			user: &record.User{
				ID:            11,
				Subject:       "sub-none",
				Enabled:       true,
				Email:         "current@example.com",
				EmailVerified: true,
			},
		},
		{
			name: "no pending change and a code waiting for the unverified current address",
			user: &record.User{
				ID:                             12,
				Subject:                        "sub-current-code",
				Enabled:                        true,
				Email:                          "unverified@example.com",
				EmailVerified:                  false,
				EmailVerificationCodeEncrypted: currentCode,
				EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now.Add(-time.Minute), Valid: true},
			},
		},
		{
			name: "lapsed pending change older than 24 hours",
			user: &record.User{
				ID:                             13,
				Subject:                        "sub-lapsed",
				Enabled:                        true,
				Email:                          "current@example.com",
				EmailVerified:                  true,
				PendingEmail:                   sql.NullString{String: "lapsed@example.com", Valid: true},
				EmailVerificationCodeEncrypted: pendingCode,
				EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now.Add(-24*time.Hour - time.Minute), Valid: true},
			},
		},
		{
			name: "undated pending change",
			user: &record.User{
				ID:                             14,
				Subject:                        "sub-undated",
				Enabled:                        true,
				Email:                          "current@example.com",
				EmailVerified:                  true,
				PendingEmail:                   sql.NullString{String: "undated@example.com", Valid: true},
				EmailVerificationCodeEncrypted: pendingCode,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), tc.user.Subject).Return(tc.user, nil).Once()

			rr := httptest.NewRecorder()
			HandleAccountEmailPendingDelete(database, auditLogger).
				ServeHTTP(rr, accountEmailPendingDeleteRequest(tc.user.Subject, true))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			var resp api.UpdateUserResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, tc.user.Email, resp.User.Email)
			assert.Equal(t, tc.user.EmailVerified, resp.User.EmailVerified)
			assert.Empty(t, resp.User.PendingEmail)

			database.AssertNotCalled(t, "TryCancelPendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
		})
	}
}

// TestHandleAccountEmailPendingDelete_ConcurrentMiss pins what happens when the conditional
// cancel matches no row: if nothing is pending on reread (twin cancel, lapse, confirmation or
// admin clear), answers 200 with the reread user and writes no audit entry; if another active
// pending change replaced it, answers 409 CONCURRENT_UPDATE and writes no audit entry.
func TestHandleAccountEmailPendingDelete_ConcurrentMiss(t *testing.T) {
	const subject = "sub-race"
	sealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode("ABCD1234", "first@example.com"))
	require.NoError(t, err)
	now := time.Now().UTC()

	initialUser := func() *record.User {
		return &record.User{
			ID:                             55,
			Subject:                        subject,
			Enabled:                        true,
			Email:                          "current@example.com",
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: "first@example.com", Valid: true},
			EmailVerificationCodeEncrypted: sealed,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
		}
	}

	t.Run("twin cancel already removed it answers 200 without auditing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		afterCancel := &record.User{
			ID:            55,
			Subject:       subject,
			Enabled:       true,
			Email:         "current@example.com",
			EmailVerified: true,
		}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(initialUser(), nil).Once()
		database.On("TryCancelPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(55),
			"current@example.com", "first@example.com", sealed, mock.AnythingOfType("time.Time")).Return(false, time.Time{}, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(afterCancel, nil).Once()

		rr := httptest.NewRecorder()
		HandleAccountEmailPendingDelete(database, auditLogger).
			ServeHTTP(rr, accountEmailPendingDeleteRequest(subject, true))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.UpdateUserResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "current@example.com", resp.User.Email)
		assert.Empty(t, resp.User.PendingEmail)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("a newer pending change replaced it answers 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		otherSealed, encErr := testDataCipher.Encrypt(sealPendingEmailVerificationCode("WXYZ5678", "second@example.com"))
		require.NoError(t, encErr)
		replaced := &record.User{
			ID:                             55,
			Subject:                        subject,
			Enabled:                        true,
			Email:                          "current@example.com",
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: "second@example.com", Valid: true},
			EmailVerificationCodeEncrypted: otherSealed,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now, Valid: true},
		}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(initialUser(), nil).Once()
		database.On("TryCancelPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(55),
			"current@example.com", "first@example.com", sealed, mock.AnythingOfType("time.Time")).Return(false, time.Time{}, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(replaced, nil).Once()

		rr := httptest.NewRecorder()
		HandleAccountEmailPendingDelete(database, auditLogger).
			ServeHTTP(rr, accountEmailPendingDeleteRequest(subject, true))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("user vanished before reread answers 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(initialUser(), nil).Once()
		database.On("TryCancelPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(55),
			"current@example.com", "first@example.com", sealed, mock.AnythingOfType("time.Time")).Return(false, time.Time{}, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(nil, nil).Once()

		rr := httptest.NewRecorder()
		HandleAccountEmailPendingDelete(database, auditLogger).
			ServeHTTP(rr, accountEmailPendingDeleteRequest(subject, true))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

func TestHandleAccountEmailPendingDelete_Errors(t *testing.T) {
	const subject = "sub-err"
	sealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode("ABCD1234", "new@example.com"))
	require.NoError(t, err)

	t.Run("unknown user answers 404", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(nil, nil).Once()

		rr := httptest.NewRecorder()
		HandleAccountEmailPendingDelete(database, auditLogger).
			ServeHTTP(rr, accountEmailPendingDeleteRequest(subject, true))

		require.Equal(t, http.StatusNotFound, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("write failure answers 500 and audits nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := &record.User{
			ID:                             66,
			Subject:                        subject,
			Enabled:                        true,
			Email:                          "current@example.com",
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: "new@example.com", Valid: true},
			EmailVerificationCodeEncrypted: sealed,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).Return(user, nil).Once()
		database.On("TryCancelPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(66),
			"current@example.com", "new@example.com", sealed, mock.AnythingOfType("time.Time")).
			Return(false, time.Time{}, errs.New("db down")).Once()

		rr := httptest.NewRecorder()
		HandleAccountEmailPendingDelete(database, auditLogger).
			ServeHTTP(rr, accountEmailPendingDeleteRequest(subject, true))

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
