package apihandlers

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// No audit entry records an email address: an entry about one records email_digest, the SHA-256
// hex digest of the address lowercased and trimmed, and the entries about an account name it by
// user_id too (#779 decision 1). Each test pins the whole details map its event is handed, so a
// left-over email, email_destination or to fails.

// lowercaseAddressDigest is the SHA-256 hex digest of an address the test writes already
// lowercased and trimmed, computed here rather than by the production hash helper.
func lowercaseAddressDigest(lowercaseAddress string) string {
	sum := sha256.Sum256([]byte(lowercaseAddress))
	return hex.EncodeToString(sum[:])
}

// captureAuditDetails expects one entry of event and returns where its details map lands.
func captureAuditDetails(auditLogger *handlersmocks.AuditLogger, event string) *map[string]interface{} {
	var details map[string]interface{}
	auditLogger.On("Log", mock.Anything, event, mock.Anything).
		Run(func(args mock.Arguments) { details = args.Get(2).(map[string]interface{}) }).
		Return().Once()
	return &details
}

func TestHandleUserCreatePost_AuditsTheCreatedUsersIDAndAddressDigest(t *testing.T) {
	database := datamocks.NewDatabase(t)
	userCreator := accounthandlersmocks.NewUserCreator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserCreatePost(handlersmocks.NewPageRenderer(t), database, userCreator,
		accountvalidation.NewEmailValidator(database),
		accountvalidation.NewProfileValidator(database),
		accountvalidation.NewPasswordValidator(),
		auditLogger, accounthandlersmocks.NewEmailSender(t), testDataCipher, testBaseURL)

	body, err := json.Marshal(map[string]interface{}{
		"email":           "newuser@example.com",
		"setPasswordType": "now",
		"password":        "a-long-enough-password-1",
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "TestApp"}))

	database.On("GetUserByEmail", mock.Anything, mock.Anything, "newuser@example.com").Return(nil, nil).Once()
	userCreator.On("CreateUser", mock.Anything, mock.Anything).
		Return(&usercreation.Result{
			User: &record.User{ID: 41, Email: "newuser@example.com"},
			Defaults: record.NewUserDefaults{
				Roles:  []record.NewUserDefaultRoleItem{{ID: 15, RoleIdentifier: "customer"}},
				Groups: []record.NewUserDefaultGroupItem{{ID: 25, GroupIdentifier: "everyone"}},
			},
		}, nil).Once()
	details := captureAuditDetails(auditLogger, audit.EventCreatedUser)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"user_id":        int64(41),
		"email_digest":   lowercaseAddressDigest("newuser@example.com"),
		"logged_in_user": adminSubject,
		"default_roles": []map[string]interface{}{
			{"id": int64(15), "role_identifier": "customer"},
		},
		"default_groups": []map[string]interface{}{
			{"id": int64(25), "group_identifier": "everyone"},
		},
	}, *details)
}

func TestHandleUserEmailVerificationCodePost_AuditsTheAddressDigest(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	tx := expectCodeGenRead(database)
	database.On("TryIssueEmailVerificationCode", mock.Anything, tx, codeGenUserID, codeGenAddress,
		mock.Anything, mock.Anything).Return(true, nil).Once()
	details := captureAuditDetails(auditLogger, audit.EventGeneratedEmailVerificationCode)

	rr := httptest.NewRecorder()
	HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, codeGenRequest())

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"user_id":        codeGenUserID,
		"email_digest":   lowercaseAddressDigest("read@example.com"),
		"logged_in_user": adminSubject,
	}, *details)
	database.AssertExpectations(t)
}

func TestHandleAccountEmailVerificationSendPost_AuditsTheAddressDigest(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{ID: 7, Subject: verificationSubject, Email: "someone@example.com"}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com",
		mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Once()
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil).Once()
	emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).Return(emaildelivery.SendResult{}, nil).Once()
	details := captureAuditDetails(auditLogger, audit.EventSentEmailVerificationMessage)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}))
	rr := httptest.NewRecorder()

	HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
		testDataCipher, testAdminConsoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"user_id":        int64(7),
		"email_digest":   lowercaseAddressDigest("someone@example.com"),
		"logged_in_user": verificationSubject,
	}, *details)
}

func TestHandleAccountEmailVerificationSendPost_PendingChangeAuditsPendingAddressDigest(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{
		ID:                            7,
		Subject:                       verificationSubject,
		Email:                         "current@example.com",
		EmailVerified:                 true,
		PendingEmail:                  sql.NullString{String: "pending@example.com", Valid: true},
		EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC().Add(-6 * time.Minute), Valid: true},
	}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	database.On("TryStorePendingEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7),
		"current@example.com", "pending@example.com", mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Once()
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil).Once()
	emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).Return(emaildelivery.SendResult{}, nil).Once()
	details := captureAuditDetails(auditLogger, audit.EventSentEmailVerificationMessage)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}))
	rr := httptest.NewRecorder()

	HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
		testDataCipher, testAdminConsoleBaseURL).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"user_id":        int64(7),
		"email_digest":   lowercaseAddressDigest("pending@example.com"),
		"logged_in_user": verificationSubject,
	}, *details)
}

func TestHandleAccountEmailVerificationPost_ConfirmPendingChangeAuditsNewAddressDigest(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := pendingChangeUser(t, true, testDataCipher)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
		"current@example.com", true, "pending@example.com", user.EmailVerificationCodeEncrypted).
		Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
	updatedDetails := captureAuditDetails(auditLogger, audit.EventUpdatedOwnEmail)
	verifiedDetails := captureAuditDetails(auditLogger, audit.EventVerifiedEmail)

	rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, &countingCredentials{},
		&recordingAccountNotifier{}, verificationCode)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"user_id":        int64(7),
		"email_digest":   lowercaseAddressDigest("pending@example.com"),
		"logged_in_user": verificationSubject,
	}, *updatedDetails)
	assert.Equal(t, map[string]interface{}{
		"user_id":        int64(7),
		"logged_in_user": verificationSubject,
	}, *verifiedDetails)
}

func TestHandleAccountEmailPut_AuditsThePendingAddressDigest(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{
		ID:            emailTestUserID,
		Subject:       emailTestSubject,
		Enabled:       true,
		Email:         "old@example.com",
		EmailVerified: true,
		PasswordHash:  accountEmailTestPasswordHash(t),
	}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).Return(user, nil).Once()
	database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
		"old@example.com", true, user.PasswordHash, sql.NullString{}, []byte(nil), "pending@example.com",
		mock.Anything, mock.Anything).Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil).Once()
	emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).Return(emaildelivery.SendResult{}, nil).Once()
	requestedDetails := captureAuditDetails(auditLogger, audit.EventRequestedOwnEmailChange)
	sentDetails := captureAuditDetails(auditLogger, audit.EventSentEmailVerificationMessage)

	rr := httptest.NewRecorder()
	HandleAccountEmailPut(pageRenderer, database, accountvalidation.NewEmailValidator(database),
		emailSender, auditLogger, unlimitedCredentials{}, testDataCipher, testAdminConsoleBaseURL).
		ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
			Email: "  Pending@Example.COM ", CurrentPassword: accountEmailTestPassword,
		}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"user_id":        emailTestUserID,
		"email_digest":   lowercaseAddressDigest("pending@example.com"),
		"logged_in_user": emailTestSubject,
	}, *requestedDetails)
	assert.Equal(t, map[string]interface{}{
		"user_id":        emailTestUserID,
		"email_digest":   lowercaseAddressDigest("pending@example.com"),
		"logged_in_user": emailTestSubject,
	}, *sentDetails)
}

// The test email's recipient is typed, so it is normalized as stored addresses are before it is
// digested: a test email sent to a person's address is found by the same digest as their entries.
func TestHandleSettingsEmailSendTestPost_AuditsTheLowercasedRecipientsDigest(t *testing.T) {
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.MatchedBy(func(input *emaildelivery.SendEmailInput) bool {
		return input.To == "Ana.Lima@Example.COM"
	})).Return(emaildelivery.SendResult{}, nil).Once()
	details := captureAuditDetails(auditLogger, audit.EventSentTestEmail)

	body, err := json.Marshal(map[string]string{"to": "Ana.Lima@Example.COM"})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/settings/email/send-test", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": adminSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true}))
	rr := httptest.NewRecorder()

	HandleSettingsEmailSendTestPost(accountvalidation.NewEmailValidator(nil), emailSender, testEmailRenderer(), auditLogger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, map[string]interface{}{
		"email_digest":   lowercaseAddressDigest("ana.lima@example.com"),
		"logged_in_user": adminSubject,
		"email_template": "test",
		"language":       "en",
	}, *details)
}
