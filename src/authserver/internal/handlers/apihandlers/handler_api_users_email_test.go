package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 4 of #425 for the duplicate email (#414 item 1). The administrator's email PUT checks the
// address before it writes, and the check answers the ordinary duplicate; these cases are the race
// it cannot close, where the engine refuses the UPDATE on users.email. That arrives as
// data.ErrUniqueViolation on every engine (the data tier's TestSetUserEmail_Refusals and
// TestTryConfirmPendingEmailChange_DuplicateEmailIsErrUniqueViolation; self-service email changes
// check uniqueness only on confirmation under #947 decision 6), and the PUT answers it 409
// EMAIL_ALREADY_EXISTS, as user creation and pending-change confirmation do, where it answered 500.

const (
	emailTestUserID  = int64(42)
	emailTestSubject = "sub-42"
	emailTestAddress = "taken@example.com"
)

// uniqueViolationOnUpdate is the shape commondb hands back for a duplicate key: wrapSQLError's
// sentinel join under ExecSQL, wrapped again by the write.
var uniqueViolationOnUpdate = errs.Wrap(
	errs.Errorf("%w: %w", data.ErrUniqueViolation, errs.New("duplicate key value violates unique constraint \"idx_email\"")),
	"unable to set user email")

// requireEmailTaken asserts the 409 the create endpoint already answers for the same race.
func requireEmailTaken(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusConflict, rr.Code)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, "EMAIL_ALREADY_EXISTS", body["error_code"])
	assert.Equal(t, "This email address is already registered", body["error_description"])
}

func adminEmailPutRequest(t *testing.T) *http.Request {
	t.Helper()
	body, err := json.Marshal(api.UpdateUserEmailRequest{Email: emailTestAddress, EmailVerified: true})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/email", bytes.NewReader(body))
	req.SetPathValue("id", "42")
	return setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject})
}

// stubAdminEmailUpdate answers every read before the write, the validator's included, as an
// address no other user holds, and the write with updateErr.
func stubAdminEmailUpdate(database *datamocks.Database, updateErr error) {
	database.On("GetUserByID", mock.Anything, mock.Anything, emailTestUserID).
		Return(&record.User{ID: emailTestUserID, Subject: emailTestSubject, Email: "old@example.com"}, nil).Once()
	database.On("GetUserBySubject", mock.Anything, mock.Anything, emailTestSubject).
		Return(&record.User{ID: emailTestUserID, Subject: emailTestSubject}, nil).Once()
	database.On("GetUserByEmail", mock.Anything, mock.Anything, emailTestAddress).Return(nil, nil).Once()
	tx := expectIdentifierWrite(database, &record.User{ID: emailTestUserID, Subject: emailTestSubject, Email: "old@example.com"})
	database.On("SetUserEmail", mock.Anything, tx, mock.Anything).Return(updateErr).Once()
}

func TestHandleUserEmailPut_ALostRaceForTheAddressAnswers409(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	stubAdminEmailUpdate(database, uniqueViolationOnUpdate)

	rr := httptest.NewRecorder()
	HandleUserEmailPut(database, accountvalidation.NewEmailValidator(database), auditLogger, &recordingAccountNotifier{}).
		ServeHTTP(rr, adminEmailPutRequest(t))

	requireEmailTaken(t, rr)
	// Nothing changed, so nothing is recorded as having changed.
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// The reject arm: only the unique-key refusal is a conflict. Any other write failure is the
// server's, and a 409 for it would send the caller to change an address that was never the
// problem.
func TestHandleUserEmailPut_AnyOtherWriteFailureAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	stubAdminEmailUpdate(database, errs.New("the connection was reset"))

	rr := httptest.NewRecorder()
	HandleUserEmailPut(database, accountvalidation.NewEmailValidator(database), auditLogger, &recordingAccountNotifier{}).
		ServeHTTP(rr, adminEmailPutRequest(t))

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// The administrator's email change stores through SetUserEmail, the narrow write of the address
// group, and never through UpdateUser, which wrote back the row the request read at its start and
// so undid a disable, a password change or an OTP change made while it was in flight (#471). What
// the write leaves untouched, and the reset code it clears, are the data tier's to show
// (tests/data/user_email_writes_test.go); here, the route hands its write the address and the
// verified flag the administrator sent, and answers with them as it always has.
func TestHandleUserEmailPut_SavesTheEmailNarrowly(t *testing.T) {
	for _, verified := range []bool{true, false} {
		t.Run(fmt.Sprintf("emailVerified %v", verified), func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetUserByID", mock.Anything, mock.Anything, emailTestUserID).
				Return(&record.User{
					ID:                             emailTestUserID,
					Subject:                        emailTestSubject,
					Email:                          "old@example.com",
					EmailVerified:                  !verified,
					PendingEmail:                   sql.NullString{String: "pending@example.com", Valid: true},
					EmailVerificationCodeEncrypted: []byte("a-pending-code"),
					EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
					Enabled:                        true,
					PasswordHash:                   "the-hash-as-read",
				}, nil).Once()
			database.On("GetUserBySubject", mock.Anything, mock.Anything, emailTestSubject).
				Return(&record.User{ID: emailTestUserID, Subject: emailTestSubject}, nil).Once()
			database.On("GetUserByEmail", mock.Anything, mock.Anything, emailTestAddress).Return(nil, nil).Once()
			tx := expectIdentifierWrite(database, &record.User{ID: emailTestUserID, Subject: emailTestSubject, Email: "old@example.com", Enabled: true, PasswordHash: "the-hash-as-read", PendingEmail: sql.NullString{String: "pending@example.com", Valid: true}, EmailVerificationCodeEncrypted: []byte("code")})
			saved := expectNarrowSaveOn(database, tx, "SetUserEmail")
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserEmail, mock.Anything).Return().Once()

			body, err := json.Marshal(api.UpdateUserEmailRequest{Email: emailTestAddress, EmailVerified: verified})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/email", bytes.NewReader(body))
			req.SetPathValue("id", "42")
			req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject})

			rr := httptest.NewRecorder()
			HandleUserEmailPut(database, accountvalidation.NewEmailValidator(database), auditLogger, &recordingAccountNotifier{}).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
			require.NotNil(t, *saved, "the narrow write was not reached")
			assert.Equal(t, emailTestUserID, (*saved).ID)
			assert.Equal(t, emailTestAddress, (*saved).Email)
			assert.Equal(t, verified, (*saved).EmailVerified)
			assert.False(t, (*saved).PendingEmail.Valid, "an administrator's email save clears any pending email change")
			assert.Empty(t, (*saved).EmailVerificationCodeEncrypted)
			assert.False(t, (*saved).EmailVerificationCodeIssuedAt.Valid)

			var resp api.UpdateUserResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, emailTestAddress, resp.User.Email)
			assert.Equal(t, verified, resp.User.EmailVerified)
			assert.Empty(t, resp.User.PendingEmail)
		})
	}
}

func TestHandleUserEmailPut_DisabledAccountKeepsSubject(t *testing.T) {
	for _, mode := range []string{"username", "email_or_username"} {
		t.Run(mode, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			logger := handlersmocks.NewAuditLogger(t)
			u := &record.User{ID: 42, Subject: emailTestSubject, Email: "ana@example.org", EmailVerified: true}
			tx := &sql.Tx{}
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), u.ID).Return(u, nil).Once()
			datamocks.ExpectRunInTransaction(db, tx)
			db.On("GetUserByIDForUpdate", mock.Anything, tx, u.ID).Return(u, nil).Once()
			db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{SignInIdentifier: mode, EmailCollection: "optional"}, nil).Once()
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/email", bytes.NewBufferString(`{"remove":true}`))
			req.SetPathValue("id", "42")
			req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})
			want := 400
			if mode == "username" {
				want = 200
				db.On("SetUserEmail", mock.Anything, tx, mock.MatchedBy(func(saved *record.User) bool {
					return !saved.Enabled && saved.ID == u.ID && saved.Subject == u.Subject && saved.Username == "" && saved.Email == "" && !saved.EmailVerified
				})).Return(nil).Once()
				logger.On("Log", mock.Anything, audit.EventUpdatedUserEmail, mock.Anything).Return().Once()
			}
			rr := httptest.NewRecorder()
			HandleUserEmailPut(db, accountvalidation.NewEmailValidator(db), logger, &recordingAccountNotifier{}).ServeHTTP(rr, req)
			require.Equal(t, want, rr.Code, rr.Body.String())
			if want == http.StatusBadRequest {
				var resp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.Equal(t, i18n.ErrCodeEmailRemovalRequiresUsername, resp.ErrorCode)
			}
		})
	}
}

func TestHandleUserEmailPut_IdentifierPolicyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		mode       string
		collection string
		user       record.User
		preTx      bool
		wantCode   string
	}{
		{
			name:     "remove with email address",
			body:     `{"remove":true,"email":"ana@example.org"}`,
			user:     record.User{ID: 42, Subject: emailTestSubject, Email: "ana@example.org", Username: "Ana23", Enabled: true},
			preTx:    true,
			wantCode: i18n.ErrCodeRemoveEmailConflicts,
		},
		{
			name:     "remove with emailVerified true",
			body:     `{"remove":true,"emailVerified":true}`,
			user:     record.User{ID: 42, Subject: emailTestSubject, Email: "ana@example.org", Username: "Ana23", Enabled: true},
			preTx:    true,
			wantCode: i18n.ErrCodeRemoveEmailConflicts,
		},
		{
			name:       "remove when email required",
			body:       `{"remove":true}`,
			mode:       "username",
			collection: "required",
			user:       record.User{ID: 42, Subject: emailTestSubject, Email: "ana@example.org", Username: "Ana23", Enabled: true},
			wantCode:   i18n.ErrCodeEmailRequiredToRemove,
		},
		{
			name:       "remove when email collection disabled",
			body:       `{"remove":true}`,
			mode:       "username",
			collection: "none",
			user:       record.User{ID: 42, Subject: emailTestSubject, Username: "Ana23", Enabled: true},
			wantCode:   i18n.ErrCodeEmailCollectionDisabled,
		},
		{
			name:       "set email when email collection disabled",
			body:       `{"email":"ana@example.org","emailVerified":true}`,
			mode:       "username",
			collection: "none",
			user:       record.User{ID: 42, Subject: emailTestSubject, Username: "Ana23", Enabled: true},
			wantCode:   i18n.ErrCodeEmailCollectionDisabled,
		},
		{
			name:       "remove without username on enabled user",
			body:       `{"remove":true}`,
			mode:       "username",
			collection: "optional",
			user:       record.User{ID: 42, Subject: emailTestSubject, Email: "ana@example.org", Enabled: true},
			wantCode:   i18n.ErrCodeEmailRemovalRequiresUsername,
		},
		{
			name:       "remove without username in mixed mode",
			body:       `{"remove":true}`,
			mode:       "email_or_username",
			collection: "optional",
			user:       record.User{ID: 42, Subject: emailTestSubject, Email: "ana@example.org", Enabled: false},
			wantCode:   i18n.ErrCodeEmailRemovalRequiresUsername,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			logger := handlersmocks.NewAuditLogger(t)
			u := tc.user
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), u.ID).Return(&u, nil).Once()
			if !tc.preTx {
				if !strings.Contains(tc.body, `"remove":true`) {
					db.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), u.Subject).Return(&u, nil).Once()
					db.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), "ana@example.org").Return(nil, nil).Once()
				}
				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(db, tx)
				db.On("GetUserByIDForUpdate", mock.Anything, tx, u.ID).Return(&u, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).
					Return(&record.Settings{SignInIdentifier: tc.mode, EmailCollection: tc.collection}, nil).Once()
			}
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/email", bytes.NewBufferString(tc.body))
			req.SetPathValue("id", "42")
			req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})

			rr := httptest.NewRecorder()
			HandleUserEmailPut(db, accountvalidation.NewEmailValidator(db), logger, &recordingAccountNotifier{}).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var resp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, tc.wantCode, resp.ErrorCode)
			assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
			db.AssertNotCalled(t, "SetUserEmail", mock.Anything, mock.Anything, mock.Anything)
			logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}
