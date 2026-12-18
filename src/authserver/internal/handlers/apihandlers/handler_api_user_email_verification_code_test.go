package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The administrator's email verification code generation stores the code, unverifies the address
// and reports the address in its response and its audit record, so it stores only while the
// account still holds the address the request read (#471 decision 1). It used to write back the
// whole row it read through UpdateUser, which undid a disable, a password change or an OTP change
// made in between, and could answer with an address the code was never stored for.

const (
	codeGenUserID  = int64(73)
	codeGenAddress = "read@example.com"
)

func codeGenRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/73/email/verification-code", nil)
	req.SetPathValue("id", "73")
	return setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject})
}

func expectCodeGenRead(database *datamocks.Database) *sql.Tx {
	tx := &sql.Tx{}
	user := &record.User{ID: codeGenUserID, Subject: "sub-73", Email: codeGenAddress, EmailVerified: true, Enabled: true}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), codeGenUserID).Return(user, nil).Once()
	expectUserWriteTx(database, tx, &record.User{ID: codeGenUserID, Subject: "sub-73", Email: codeGenAddress, EmailVerified: true, Enabled: true})
	return tx
}

func TestHandleUserEmailVerificationCodePost_StoresTheCodeForTheAddressItRead(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	tx := expectCodeGenRead(database)

	var storedCode []byte
	var storedAt time.Time
	database.On("TryIssueEmailVerificationCode", mock.Anything, tx, codeGenUserID, codeGenAddress,
		mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			storedCode = args.Get(4).([]byte)
			storedAt = args.Get(5).(time.Time)
		}).
		Return(true, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventGeneratedEmailVerificationCode, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, codeGenRequest())

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	database.AssertExpectations(t)

	var resp api.GenerateUserEmailVerificationCodeResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, codeGenUserID, resp.UserID)
	assert.Equal(t, codeGenAddress, resp.Email)

	// The code answered is the code stored, encrypted, and it expires five minutes after the
	// instant stored with it.
	decrypted, err := testDataCipher.Decrypt(storedCode)
	require.NoError(t, err)
	assert.Equal(t, resp.VerificationCode, decrypted)
	require.NotNil(t, resp.VerificationCodeExpiresAt)
	assert.True(t, resp.VerificationCodeExpiresAt.Equal(storedAt.Add(5*time.Minute)),
		"expires at %v, want five minutes after %v", resp.VerificationCodeExpiresAt, storedAt)
}

// When the account no longer holds the address the request read, nothing is stored and the
// request answers 409 CONCURRENT_UPDATE in the self-service send's wording, with no code in the
// response and nothing audited as generated.
func TestHandleUserEmailVerificationCodePost_TheAddressMovedUnderTheRequestAnswers409(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	tx := &sql.Tx{}
	const movedAddress = "moved@example.com"
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), codeGenUserID).
		Return(&record.User{ID: codeGenUserID, Subject: "sub-73", Email: codeGenAddress, EmailVerified: true, Enabled: true}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("GetUserByIDForUpdate", mock.Anything, tx, codeGenUserID).
		Return(&record.User{ID: codeGenUserID, Subject: "sub-73", Email: movedAddress, EmailVerified: true, Enabled: true}, nil).Once()
	// The conditional write must pass the original preflight address (codeGenAddress), never
	// locked.Email (movedAddress), on tx so the database rejects a moved address.
	database.On("TryIssueEmailVerificationCode", mock.Anything, tx, codeGenUserID, codeGenAddress,
		mock.Anything, mock.Anything).Return(false, nil).Once()

	rr := httptest.NewRecorder()
	HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, codeGenRequest())

	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	require.ErrorIs(t, stub.BodyErr, errEmailVerificationAccountChanged, "the transaction must roll back on a moved address")
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
	assert.Equal(t, "The account was changed by another request while the code was being sent. Nothing was sent: try again.",
		body["error_description"])
	assert.NotContains(t, rr.Body.String(), "verificationCode")

	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	database.AssertExpectations(t)
}

func TestHandleUserEmailVerificationCodePost_NoEmailAddressReturnsSpecificRefusal(t *testing.T) {
	cases := []struct {
		name     string
		settings *record.Settings
		wantCode string
	}{
		{
			name:     "email collection allowed without address",
			settings: &record.Settings{SignInIdentifier: string(identity.Username), EmailCollection: string(identity.Optional)},
			wantCode: i18n.ErrCodeEmailNotSet,
		},
		{
			name:     "email collection disabled",
			settings: &record.Settings{SignInIdentifier: string(identity.Username), EmailCollection: string(identity.None)},
			wantCode: i18n.ErrCodeEmailCollectionDisabled,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), codeGenUserID).
				Return(&record.User{ID: codeGenUserID, Subject: "sub-73", Username: "NoMailUser", Enabled: true}, nil).Once()

			req := codeGenRequest()
			req = req.WithContext(reqctx.WithSettings(req.Context(), tc.settings))
			rr := httptest.NewRecorder()
			HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var resp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, tc.wantCode, resp.ErrorCode)
			assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleUserEmailVerificationCodePost_AWriteFailureAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	tx := expectCodeGenRead(database)
	database.On("TryIssueEmailVerificationCode", mock.Anything, tx, codeGenUserID, codeGenAddress,
		mock.Anything, mock.Anything).Return(false, errs.New("the connection was reset")).Once()

	rr := httptest.NewRecorder()
	HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, codeGenRequest())

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	database.AssertExpectations(t)
}
