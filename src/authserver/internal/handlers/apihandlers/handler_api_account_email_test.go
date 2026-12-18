package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	accounthandlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// accountEmailTestPassword is the default fixture password for the caller's account.
const accountEmailTestPassword = "C0rrect!Pass"

func accountEmailTestPasswordHash(t *testing.T) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(accountEmailTestPassword), bcrypt.MinCost)
	require.NoError(t, err)
	return string(hash)
}

// accountEmailPut builds the request: the body as the account API's caller sends it, and a token
// naming the caller.
func accountEmailPut(t *testing.T, body any) *http.Request {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/email", bytes.NewReader(encoded))
	ctx := requestid.NewContext(req.Context(), accountEmailRequestID)
	req = req.WithContext(reqctx.WithSettings(ctx, accountEmailSettings()))
	return setTokenContextWithClaims(req, map[string]interface{}{"sub": emailTestSubject})
}

// accountEmailRequestID is the request id accountEmailPut carries, as requestid.Middleware
// puts one on every request.
const accountEmailRequestID = "req-email-0001"

// accountEmailSettings are the settings middleware.Settings puts on the request, with SMTP on.
func accountEmailSettings() *record.Settings {
	return &record.Settings{
		AppName:       "TestApp",
		SMTPEnabled:   true,
		SMTPHost:      "smtp.example.com",
		SMTPPort:      587,
		SMTPFromEmail: "noreply@example.com",
	}
}

// accountEmailHandler is the handler as routes.go wires it, with a strict renderer and sender that
// expect nothing: a case that expects a verification email uses accountEmailHandlerWith.
func accountEmailHandler(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger,
	credentials CredentialFailureRecorder) http.Handler {
	t.Helper()
	return accountEmailHandlerWith(database, auditLogger, credentials,
		handlersmocks.NewPageRenderer(t), accounthandlersmocks.NewEmailSender(t))
}

func accountEmailHandlerWith(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger,
	credentials CredentialFailureRecorder, pageRenderer PageRenderer,
	emailSender *accounthandlersmocks.EmailSender) http.Handler {
	return HandleAccountEmailPut(pageRenderer, database, accountvalidation.NewEmailValidator(database),
		emailSender, auditLogger, credentials, testDataCipher, testAdminConsoleBaseURL)
}

// heldNotifier is the notifier as routes.go builds it, over jobs and a renderer and a sender that
// expect nothing, for a case that runs no notice it hands off.
func heldNotifier(t *testing.T, jobs *heldJobs) *accountnotice.Notifier {
	t.Helper()
	return accountnotice.New(handlersmocks.NewPageRenderer(t), accounthandlersmocks.NewEmailSender(t), jobs)
}

// heldJobs is the after-response runner as these tests drive it: it holds every job handed to it
// rather than starting it, so a case asserts what the request did before its response, and then
// runs the jobs and asserts what they did. Each job runs under the context it was handed, which is
// the request's.
type heldJobs struct {
	ctxs    []context.Context
	classes []afterresponse.Class
	jobs    []func(ctx context.Context)
}

func (h *heldJobs) Go(ctx context.Context, class afterresponse.Class, job func(ctx context.Context)) {
	h.ctxs = append(h.ctxs, ctx)
	h.classes = append(h.classes, class)
	h.jobs = append(h.jobs, job)
}

// runAll runs every job held and requires exactly one, admitted against class: a completed change
// hands off its one notice or nothing.
func (h *heldJobs) runAll(t *testing.T, class afterresponse.Class) {
	t.Helper()
	require.Len(t, h.jobs, 1, "a completed change hands exactly one job to run after its response")
	for i, job := range h.jobs {
		assert.Equal(t, class, h.classes[i], "the notice is admitted against its class's budget")
		job(h.ctxs[i])
	}
}

func accountEmailPutRequest(t *testing.T) *http.Request {
	t.Helper()
	return accountEmailPut(t, api.UpdateAccountEmailRequest{
		Email: emailTestAddress, CurrentPassword: accountEmailTestPassword})
}

func accountEmailTestUser(t *testing.T) *record.User {
	t.Helper()
	return &record.User{
		ID:            emailTestUserID,
		Subject:       emailTestSubject,
		Enabled:       true,
		GivenName:     "Ana",
		FamilyName:    "Silva",
		Locale:        "en",
		Email:         "old@example.com",
		EmailVerified: true,
		PasswordHash:  accountEmailTestPasswordHash(t),
	}
}

var verificationCodeFormat = regexp.MustCompile(`^[A-Z]{4}[0-9]{4}$`)

// TestHandleAccountEmailPut_StoresPendingChangeAndMailsSealedCode pins decisions 1, 5, 6, 7, 9,
// 13 and 15 on the success path: asking stores the new address as pending with a fresh code sealed
// together with that address through TryStorePendingEmailChange (never UpdateUser, never
// GetUserByEmail), mails the code immediately even inside the resend cooldown, answers 200 with
// email and emailVerified unchanged and pendingEmail set, and writes both requested_own_email_change
// and sent_email_verification_message with the new address's digest.
func TestHandleAccountEmailPut_StoresPendingChangeAndMailsSealedCode(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)

	priorCode := []byte("prior-code-ciphertext")
	// Inside the 5-minute resend cooldown: asking must still store and mail immediately (decision 7).
	// Two minutes ago stays inside the cooldown while leaving a minute of headroom for a wall-clock
	// step backwards (#872).
	before := time.Now().UTC().Truncate(time.Microsecond)
	priorIssuedAt := before.Add(-2 * time.Minute)
	user := accountEmailTestUser(t)
	user.EmailVerificationCodeEncrypted = priorCode
	user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: priorIssuedAt, Valid: true}

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).Return(user, nil).Once()

	var storedCiphertext []byte
	var storedIssuedAt time.Time
	persistedUpdatedAt := time.Date(2026, 12, 3, 15, 0, 0, 123456000, time.UTC)
	database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
		"old@example.com", true, user.PasswordHash, sql.NullString{}, priorCode, "new@example.com",
		mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			storedCiphertext = args.Get(9).([]byte)
			storedIssuedAt = args.Get(10).(time.Time)
		}).Return(true, persistedUpdatedAt, nil).Once()

	var renderedValues emailtemplate.Values
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Run(func(args mock.Arguments) {
			renderedValues = args.Get(2).(emailtemplate.Values)
		}).Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>code</p>"}, nil).Once()

	var sent *emaildelivery.SendEmailInput
	emailSender.On("SendEmail", mock.Anything,
		emaildelivery.SMTPConfig{Host: "smtp.example.com", Port: 587, FromEmail: "noreply@example.com"},
		mock.Anything).
		Run(func(args mock.Arguments) {
			sent = args.Get(2).(*emaildelivery.SendEmailInput)
		}).Return(emaildelivery.SendResult{}, nil).Once()

	wantDetails := map[string]interface{}{
		"user_id":        emailTestUserID,
		"email_digest":   lowercaseAddressDigest("new@example.com"),
		"logged_in_user": emailTestSubject,
	}
	auditLogger.On("Log", mock.Anything, audit.EventRequestedOwnEmailChange, wantDetails).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, wantDetails).Return().Once()

	credentials := &countingCredentials{}
	rr := httptest.NewRecorder()
	accountEmailHandlerWith(database, auditLogger, credentials, pageRenderer, emailSender).
		ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
			Email: "  New@Example.COM ", CurrentPassword: accountEmailTestPassword,
		}))
	after := time.Now().UTC()

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.UpdateUserResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "old@example.com", resp.User.Email, "current address stays unchanged until confirmed")
	assert.True(t, resp.User.EmailVerified, "current address keeps its verified flag")
	assert.Equal(t, "new@example.com", resp.User.PendingEmail, "pendingEmail holds the requested address")
	require.NotNil(t, resp.User.UpdatedAt)
	assert.True(t, persistedUpdatedAt.Equal(*resp.User.UpdatedAt), "response updatedAt must match the persisted timestamp")
	assert.Equal(t, 0, credentials.failures, "the right password spends nothing")

	// Restarted cooldown: issuedAt is fresh (allowing a minute of wall-clock slack, #872) and past
	// the prior timestamp.
	assert.False(t, storedIssuedAt.Before(before.Add(-time.Minute)), "issuedAt must be fresh")
	assert.False(t, storedIssuedAt.After(after.Add(time.Minute)), "issuedAt must not be in the future")
	assert.True(t, storedIssuedAt.After(priorIssuedAt), "asking restarts the resend cooldown")

	// Decision 13: the encrypted value stored in the column is sealed with the pending address,
	// not the bare code mailed to the user, and cannot match any uppercased bare submission on an
	// old server.
	require.True(t, verificationCodeFormat.MatchString(renderedValues.Code), "mailed code = %q", renderedValues.Code)
	opened, err := testDataCipher.Decrypt(storedCiphertext)
	require.NoError(t, err)
	assert.NotEqual(t, renderedValues.Code, opened, "a pending change's code must not be stored bare")
	assert.Contains(t, opened, "new@example.com", "the stored value must name the pending address")
	assert.Contains(t, opened, renderedValues.Code, "the stored value must carry the mailed code")
	assert.NotEqual(t, strings.ToUpper(opened), opened, "carrying lowercase prevents an old server's uppercased comparison from ever matching")

	// Mail went to the pending address, with the verification link and 5-minute expiry, greeting
	// the pending address rather than the account's name or current address.
	require.NotNil(t, sent)
	assert.Equal(t, "new@example.com", sent.To)
	assert.Equal(t, "new@example.com", renderedValues.Name)
	assert.Equal(t, testAdminConsoleBaseURL+"/account/email-verification", renderedValues.Link)
	assert.Equal(t, emailVerificationCodeLifetime, renderedValues.Expiry)

	database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventUpdatedOwnEmail, mock.Anything)
}

// TestHandleAccountEmailPut_GreetsThePendingAddressInRenderedMail pins decision 15 through the
// real email renderer: the rendered subject and HTML body greet the pending address itself for
// both an account with a name and an account without one, in the user's page language, else their
// stored locale, else English, and carry neither the profile name nor the current address.
func TestHandleAccountEmailPut_GreetsThePendingAddressInRenderedMail(t *testing.T) {
	for _, tc := range []struct {
		name         string
		pageLanguage string
		locale       string
		givenName    string
		familyName   string
		wantSubject  string
		wantGreeting string
	}{
		{"English user with a name", "", "en", "Ana", "Silva", "Email verification - code ", "Hello new@example.com,"},
		{"English user with no name", "", "en", "", "", "Email verification - code ", "Hello new@example.com,"},
		{"Brazilian Portuguese user with a name", "", "pt-BR", "Ana", "Silva", "Verificação de e-mail - código ", "Olá new@example.com,"},
		{"page language beats locale", "pt-BR", "fr", "Ana", "Silva", "Verificação de e-mail - código ", "Olá new@example.com,"},
		{"kanji-named user", "", "en", "太郎", "山田", "Email verification - code ", "Hello new@example.com,"},
		{"user with no stored locale falls back to English", "", "", "Ana", "Silva", "Email verification - code ", "Hello new@example.com,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			emailSender := accounthandlersmocks.NewEmailSender(t)

			user := accountEmailTestUser(t)
			user.PageLanguage = tc.pageLanguage
			user.Locale = tc.locale
			user.GivenName = tc.givenName
			user.FamilyName = tc.familyName

			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).Return(user, nil).Once()
			database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
				"old@example.com", true, user.PasswordHash, sql.NullString{}, []byte(nil), "new@example.com",
				mock.Anything, mock.Anything).Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
			var sent *emaildelivery.SendEmailInput
			emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) { sent = args.Get(2).(*emaildelivery.SendEmailInput) }).
				Return(emaildelivery.SendResult{}, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventRequestedOwnEmailChange, mock.Anything).Return().Once()
			auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return().Once()

			rr := httptest.NewRecorder()
			accountEmailHandlerWith(database, auditLogger, unlimitedCredentials{}, testEmailRenderer(), emailSender).
				ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
					Email: "new@example.com", CurrentPassword: accountEmailTestPassword,
				}))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, sent)
			assert.Equal(t, "new@example.com", sent.To)
			assert.True(t, strings.HasPrefix(sent.Subject, tc.wantSubject), "subject = %q", sent.Subject)
			assert.Contains(t, sent.HTMLBody, tc.wantGreeting)
			assert.Contains(t, sent.HTMLBody, testAdminConsoleBaseURL+"/account/email-verification")
			combined := strings.ToLower(sent.Subject + "\n" + sent.HTMLBody)
			assert.NotContains(t, combined, "old@example.com", "the mail must not reveal the account's current address")
			if tc.givenName != "" {
				assert.NotContains(t, sent.Subject+"\n"+sent.HTMLBody, tc.givenName, "the mail must not reveal the account holder's given name")
			}
			if tc.familyName != "" {
				assert.NotContains(t, sent.Subject+"\n"+sent.HTMLBody, tc.familyName, "the mail must not reveal the account holder's family name")
			}
		})
	}
}

// TestHandleAccountEmailPut_RefusesWithSMTPOffBeforeAnythingIsReadOrWritten pins decision 2: with
// email off, asking answers 400 SMTP_NOT_ENABLED before reading the account, checking the
// password, writing anything, auditing or sending mail.
func TestHandleAccountEmailPut_RefusesWithSMTPOffBeforeAnythingIsReadOrWritten(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	credentials := &countingCredentials{}

	req := accountEmailPut(t, api.UpdateAccountEmailRequest{
		Email: "new@example.com", CurrentPassword: "wrong-password",
	})
	settings := accountEmailSettings()
	settings.SMTPEnabled = false
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))

	rr := httptest.NewRecorder()
	accountEmailHandler(t, database, auditLogger, credentials).ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "SMTP_NOT_ENABLED", errorCodeOf(t, rr))
	assert.Equal(t, "SMTP is not enabled", descriptionOf(t, rr))
	assert.Equal(t, 0, credentials.failures, "SMTP off refuses before comparing the password")
	database.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleAccountEmailPut_NoCollectionWithWorkingSMTP(t *testing.T) {
	req := accountEmailPutRequest(t)
	settings := accountEmailSettings()
	settings.SignInIdentifier = "username"
	settings.EmailCollection = "none"
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
	rr := httptest.NewRecorder()
	accountEmailHandler(t, datamocks.NewDatabase(t), handlersmocks.NewAuditLogger(t), &countingCredentials{}).ServeHTTP(rr, req)
	require.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
	assert.Equal(t, "This site does not collect account email addresses.", descriptionOf(t, rr))
}

func TestHandleAccountEmailPut_RechecksEmailCollectionUnderTxLock(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	credentials := &countingCredentials{}

	user := accountEmailTestUser(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).Return(user, nil).Once()
	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(database, tx)
	database.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Return(user, nil).Once()
	database.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "none",
	}, nil).Once()

	rr := httptest.NewRecorder()
	accountEmailHandlerWith(database, auditLogger, credentials, pageRenderer, emailSender).
		ServeHTTP(rr, accountEmailPutRequest(t))

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
	assert.Equal(t, "This site does not collect account email addresses.", descriptionOf(t, rr))
	assert.Equal(t, 0, credentials.failures)
	database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	emailSender.AssertNotCalled(t, "SendEmail", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountEmailPut_ValidationErrorsRefuseBeforeWriting pins decision 6's remaining address
// checks: present, well-formed, local part <= 64, total length <= 254. None consults GetUserByEmail
// or writes anything.
func TestHandleAccountEmailPut_ValidationErrorsRefuseBeforeWriting(t *testing.T) {
	tooLong := emailOf(255)
	require.Len(t, tooLong, 255)
	originalTooLong := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 186) + ".com"
	require.Len(t, originalTooLong, 255)
	overlongMalformed := "user@" + strings.Repeat("b", 250) + ".1"
	require.Greater(t, len(overlongMalformed), 254)

	for _, tc := range []struct {
		name     string
		address  string
		wantCode string
	}{
		{"blank", "   ", i18n.ErrCodeEmailRequired},
		{"malformed", "not-an-address", i18n.ErrCodeEmailInvalidFormat},
		{"local part over 64", strings.Repeat("a", 65) + "@example.com", i18n.ErrCodeEmailInvalidFormat},
		{"previously malformed overlong address", overlongMalformed, i18n.ErrCodeEmailInvalidFormat},
		{"over 254 characters with valid labels", tooLong, i18n.ErrCodeEmailTooLong},
		{"over 254 characters rejected only by new label rule", originalTooLong, i18n.ErrCodeEmailTooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			user := accountEmailTestUser(t)
			if tc.name == "blank" {
				// Absence of an address is not an address that can be resubmitted.
				user.Email, user.EmailVerified, user.Username = "", false, "Ana23"
			}
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).
				Return(user, nil).Once()

			rr := httptest.NewRecorder()
			accountEmailHandler(t, database, auditLogger, &countingCredentials{}).
				ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
					Email: tc.address, CurrentPassword: accountEmailTestPassword,
				}))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, tc.wantCode, errorCodeOf(t, rr))
			database.AssertNotCalled(t, "GetUserByEmail", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestHandleAccountEmailPut_WriteFailureAnswers500AndAuditsNothing verifies that a database error
// on TryStorePendingEmailChange answers 500, logs no audit entry and sends no mail.
func TestHandleAccountEmailPut_WriteFailureAnswers500AndAuditsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := accountEmailTestUser(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).
		Return(user, nil).Once()
	database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
		"old@example.com", true, user.PasswordHash, sql.NullString{}, []byte(nil), emailTestAddress,
		mock.Anything, mock.Anything).
		Return(false, time.Time{}, errs.New("the connection was reset")).Once()

	rr := httptest.NewRecorder()
	accountEmailHandler(t, database, auditLogger, unlimitedCredentials{}).
		ServeHTTP(rr, accountEmailPutRequest(t))

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountEmailPut_AMailFailureAnswers500AndKeepsTheRequestAudit pins decisions 7 and 9:
// once TryStorePendingEmailChange succeeds, requested_own_email_change is written whether or not
// the verification email can be rendered or sent; a render or send failure answers 500 and writes
// no sent_email_verification_message.
func TestHandleAccountEmailPut_AMailFailureAnswers500AndKeepsTheRequestAudit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		renderErr error
		sendErr   error
	}{
		{"the render fails", errs.New("template fault"), nil},
		{"the send fails", nil, errs.New("smtp unavailable")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			pageRenderer := handlersmocks.NewPageRenderer(t)
			emailSender := accounthandlersmocks.NewEmailSender(t)

			user := accountEmailTestUser(t)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).
				Return(user, nil).Once()
			database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
				"old@example.com", true, user.PasswordHash, sql.NullString{}, []byte(nil), "new@example.com",
				mock.Anything, mock.Anything).Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventRequestedOwnEmailChange, map[string]interface{}{
				"user_id":        emailTestUserID,
				"email_digest":   lowercaseAddressDigest("new@example.com"),
				"logged_in_user": emailTestSubject,
			}).Return().Once()

			if tc.renderErr != nil {
				pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
					Return(emailtemplate.Message{}, tc.renderErr).Once()
			} else {
				pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
					Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>code</p>"}, nil).Once()
				emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
					Return(emaildelivery.SendResult{}, tc.sendErr).Once()
			}

			rr := httptest.NewRecorder()
			accountEmailHandlerWith(database, auditLogger, unlimitedCredentials{}, pageRenderer, emailSender).
				ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
					Email: "new@example.com", CurrentPassword: accountEmailTestPassword,
				}))

			require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			assert.Equal(t, "INTERNAL_SERVER_ERROR", errorCodeOf(t, rr))
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything)
			if tc.renderErr != nil {
				emailSender.AssertNotCalled(t, "SendEmail", mock.Anything, mock.Anything, mock.Anything)
			}
		})
	}
}

// TestHandleAccountEmailPut_AnEmptyCurrentPasswordIsRefusedAndChargesNothing is #404 decision
// 3: a request carrying an empty or absent password is refused 400 VALIDATION_ERROR before the
// account is read, and spends nothing of the budget, since no password was compared (#219, #719).
// The mock database has no expectations, so a read or a write fails the case.
func TestHandleAccountEmailPut_AnEmptyCurrentPasswordIsRefusedAndChargesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		body any
	}{
		{"absent", map[string]string{"email": "new@example.com"}},
		{"empty", api.UpdateAccountEmailRequest{Email: "new@example.com", CurrentPassword: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			credentials := &countingCredentials{}

			rr := httptest.NewRecorder()
			accountEmailHandler(t, database, auditLogger, credentials).
				ServeHTTP(rr, accountEmailPut(t, tc.body))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
			assert.Equal(t, "Current password is required.", descriptionOf(t, rr))
			assert.Equal(t, 0, credentials.failures, "no password was compared, so nothing is charged")
			database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A whitespace-only current password is compared against the stored hash: the right one stores the
// pending email change and spends nothing; a wrong one is answered AUTHENTICATION_FAILED, recorded
// as one credential failure, and audited once as auth_failed_pwd with user_id and logged_in_user (#719).
func TestHandleAccountEmailPut_WhitespaceCurrentPasswordIsCompared(t *testing.T) {
	const fifteenSpaces = "               "
	const fourteenSpaces = "              "

	t.Run("right whitespace-only password is accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			password string
		}{
			{"15 spaces", fifteenSpaces},
			{"tab", "\t"},
			{"carriage return and line feed", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				pageRenderer := handlersmocks.NewPageRenderer(t)
				emailSender := accounthandlersmocks.NewEmailSender(t)
				credentials := &countingCredentials{}

				rawHash, err := bcrypt.GenerateFromPassword([]byte(tc.password), bcrypt.MinCost)
				require.NoError(t, err)
				hash := string(rawHash)
				user := &record.User{
					ID:           emailTestUserID,
					Subject:      emailTestSubject,
					Enabled:      true,
					Email:        "old@example.com",
					PasswordHash: hash,
				}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).Return(user, nil).Once()
				database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
					"old@example.com", false, hash, sql.NullString{}, []byte(nil), "new@example.com",
					mock.Anything, mock.Anything).Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
				pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
					Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>code</p>"}, nil).Once()
				emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
					Return(emaildelivery.SendResult{}, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventRequestedOwnEmailChange, mock.Anything).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return().Once()

				rr := httptest.NewRecorder()
				accountEmailHandlerWith(database, auditLogger, credentials, pageRenderer, emailSender).
					ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
						Email: "new@example.com", CurrentPassword: tc.password,
					}))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Zero(t, credentials.failures)
			})
		}
	})

	t.Run("wrong whitespace-only password is refused and charged", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			stored    string
			submitted string
		}{
			{"spaces against a non-whitespace password", accountEmailTestPassword, "   "},
			{"14 spaces against 15 spaces", fifteenSpaces, fourteenSpaces},
			{"tab against 15 spaces", fifteenSpaces, "\t"},
			{"CRLF against 15 spaces", fifteenSpaces, "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				credentials := &countingCredentials{}

				rawHash, err := bcrypt.GenerateFromPassword([]byte(tc.stored), bcrypt.MinCost)
				require.NoError(t, err)
				hash := string(rawHash)
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).
					Return(&record.User{
						ID:           emailTestUserID,
						Subject:      emailTestSubject,
						Email:        "old@example.com",
						PasswordHash: hash,
					}, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"user_id":        emailTestUserID,
					"logged_in_user": emailTestSubject,
				}).Return().Once()

				rr := httptest.NewRecorder()
				accountEmailHandler(t, database, auditLogger, credentials).
					ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
						Email: "new@example.com", CurrentPassword: tc.submitted,
					}))

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
				assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
				assert.Equal(t, 1, credentials.failures, "a wrong whitespace-only password is charged once")
				database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
					mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

// TestHandleAccountEmailPut_AWrongPasswordIsRefusedBeforeTheAddressIsLookedAt is #404
// decision 3 and #719 decision 6: a wrong password is refused 400 AUTHENTICATION_FAILED, charged
// exactly once, and audited once as auth_failed_pwd with exactly user_id and logged_in_user. It
// is checked before the address, so a caller without the password learns nothing about the
// address: whether it is well formed or whether it is the account's own. Nothing is written or sent.
func TestHandleAccountEmailPut_AWrongPasswordIsRefusedBeforeTheAddressIsLookedAt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		address string
	}{
		{"a well-formed address", emailTestAddress},
		{"a malformed address", "not-an-address"},
		{"a blank address", ""},
		{"the account's own address", "old@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).
				Return(&record.User{ID: emailTestUserID, Subject: emailTestSubject, Email: "old@example.com",
					PasswordHash: accountEmailTestPasswordHash(t)}, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
				"user_id":        emailTestUserID,
				"logged_in_user": emailTestSubject,
			}).Return().Once()
			credentials := &countingCredentials{}

			rr := httptest.NewRecorder()
			accountEmailHandler(t, database, auditLogger, credentials).
				ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
					Email: tc.address, CurrentPassword: "wrong-password",
				}))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
			assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
			assert.Equal(t, 1, credentials.failures, "a wrong password is charged exactly once")
			database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestHandleAccountEmailPut_ResubmittingTheCurrentAddressChangesNothing pins that submitting the
// address the account already holds, trimmed and lowercased, answers 200 with the user as stored,
// writes nothing, mails nothing, logs no audit event, and leaves any live pending change pending.
func TestHandleAccountEmailPut_ResubmittingTheCurrentAddressChangesNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).
		Return(&record.User{
			ID:                             emailTestUserID,
			Subject:                        emailTestSubject,
			Enabled:                        true,
			Email:                          "same@example.com",
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: "other@example.com", Valid: true},
			EmailVerificationCodeEncrypted: []byte("pending-code"),
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
			PasswordHash:                   accountEmailTestPasswordHash(t),
		}, nil).Once()
	credentials := &countingCredentials{}

	rr := httptest.NewRecorder()
	accountEmailHandler(t, database, auditLogger, credentials).
		ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
			Email: "  Same@Example.COM ", CurrentPassword: accountEmailTestPassword,
		}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.UpdateUserResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, emailTestUserID, resp.User.ID)
	assert.Equal(t, "same@example.com", resp.User.Email)
	assert.True(t, resp.User.EmailVerified, "re-saving the address keeps it verified")
	assert.Equal(t, "other@example.com", resp.User.PendingEmail, "submitting the current address leaves a pending change pending")
	assert.Equal(t, 0, credentials.failures)
	database.AssertNotCalled(t, "TryStorePendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountEmailPut_AChangeThatLostTheRowAnswers409AndSendsNothing pins concurrency on
// the conditional write: when TryStorePendingEmailChange reports no row matched, the handler
// answers 409 CONCURRENT_UPDATE, audits nothing, sends no mail, and charges no credential failure.
func TestHandleAccountEmailPut_AChangeThatLostTheRowAnswers409AndSendsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := accountEmailTestUser(t)
	user.PendingEmail = sql.NullString{String: "first@example.com", Valid: true}
	user.EmailVerificationCodeEncrypted = []byte("first-cipher")
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), emailTestSubject).Return(user, nil).Once()
	database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: emailTestUserID}), emailTestUserID,
		"old@example.com", true, user.PasswordHash, sql.NullString{String: "first@example.com", Valid: true},
		[]byte("first-cipher"), "new@example.com", mock.Anything, mock.Anything).
		Return(false, time.Time{}, nil).Once()
	credentials := &countingCredentials{}

	rr := httptest.NewRecorder()
	accountEmailHandler(t, database, auditLogger, credentials).
		ServeHTTP(rr, accountEmailPut(t, api.UpdateAccountEmailRequest{
			Email: "new@example.com", CurrentPassword: accountEmailTestPassword,
		}))

	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	assert.Equal(t, "CONCURRENT_UPDATE", errorCodeOf(t, rr))
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	assert.Equal(t, 0, credentials.failures, "the password was right; losing the row is not a failure")
}

func TestAccountIdentifierChanges(t *testing.T) {
	base := accountEmailTestUser(t)
	for _, c := range []struct {
		name, mode, collection, email, username, newName string
		remove                                           bool
		want                                             int
		wantCode                                         string
	}{
		{name: "remove without SMTP", mode: "email_or_username", collection: "optional", email: base.Email, username: "Ana23", remove: true, want: 200},
		{name: "keep last email", mode: "email_or_username", collection: "optional", email: base.Email, remove: true, want: 400, wantCode: i18n.ErrCodeEmailRemovalRequiresUsername},
		{name: "remove when email required", mode: "username", collection: "required", email: base.Email, username: "Ana23", remove: true, want: 400, wantCode: i18n.ErrCodeEmailRequiredToRemove},
		{name: "remove when email collection disabled", mode: "username", collection: "none", username: "Ana23", remove: true, want: 400, wantCode: i18n.ErrCodeEmailCollectionDisabled},
		{name: "add username", mode: "email_or_username", collection: "optional", email: base.Email, newName: "Ana23", want: 200},
		{name: "rename", mode: "email_or_username", collection: "optional", email: base.Email, username: "Ana23", newName: "Ana24", want: 200},
		{name: "username change under email-only mode", mode: "email", collection: "required", email: base.Email, username: "Ana23", newName: "Ana24", want: 400, wantCode: i18n.ErrCodeUsernameSignInDisabled},
		{name: "clear username under username mode", mode: "username", collection: "optional", email: base.Email, username: "Ana23", newName: "", want: 400, wantCode: i18n.ErrCodeUsernameRequired},
		{name: "clear only identifier under mixed mode", mode: "email_or_username", collection: "optional", email: "", username: "Ana23", newName: "", want: 400, wantCode: i18n.ErrCodeUsernameRequiredWithoutEmail},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			logger := handlersmocks.NewAuditLogger(t)
			notifier := &recordingAccountNotifier{}
			u := *base
			u.Email = c.email
			u.Username = c.username
			u.PendingEmail = sql.NullString{String: "next@example.org", Valid: true}
			u.ForgotPasswordCodeHash = "reset"
			u.EmailVerificationCodeEncrypted = []byte("change")
			req := accountEmailPut(t, api.ChangeUsernameRequest{CurrentPassword: accountEmailTestPassword, Username: &c.newName})
			if c.remove {
				req.Method = http.MethodDelete
			}
			db.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), u.Subject).Return(&u, nil).Once()
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(db, tx)
			db.On("GetUserByIDForUpdate", mock.Anything, tx, u.ID).Return(&u, nil).Once()
			db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{SignInIdentifier: c.mode, EmailCollection: c.collection}, nil).Once()
			if c.want == 200 {
				event := audit.EventUpdatedOwnUsername
				if c.remove {
					event = audit.EventUpdatedOwnEmail
					db.On("SetUserEmail", mock.Anything, tx, mock.MatchedBy(func(saved *record.User) bool {
						return saved.Email == "" && !saved.EmailVerified && !saved.PendingEmail.Valid && saved.ForgotPasswordCodeHash == "" && saved.EmailVerificationCodeEncrypted == nil
					})).Return(nil).Once()
				} else {
					db.On("SetUserProfile", mock.Anything, tx, mock.MatchedBy(func(saved *record.User) bool { return saved.Username == c.newName && saved.Subject == u.Subject }), false).Return(nil).Once()
				}
				logger.On("Log", mock.Anything, event, mock.Anything).Return().Once()
			}
			rr := httptest.NewRecorder()
			HandleAccountIdentifierChange(db, logger, nil, notifier).ServeHTTP(rr, req)
			require.Equal(t, c.want, rr.Code, rr.Body.String())
			if c.want == 200 {
				require.Len(t, notifier.sent, 1)
				require.Equal(t, base.Email, notifier.sent[0].to.Email)
			} else {
				require.Empty(t, notifier.sent)
				assert.Equal(t, c.wantCode, errorCodeOf(t, rr))
				assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", descriptionOf(t, rr))
			}
		})
	}
}

func TestHandleAccountIdentifierChange_PasswordValidationAndConcurrency(t *testing.T) {
	base := accountEmailTestUser(t)
	base.Username = "Ana23"

	t.Run("empty currentPassword refuses without reading user or recording a failure", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)
		credentials := &countingCredentials{}
		notifier := &recordingAccountNotifier{}

		newName := "Ana24"
		req := accountEmailPut(t, api.ChangeUsernameRequest{CurrentPassword: "", Username: &newName})
		rr := httptest.NewRecorder()
		HandleAccountIdentifierChange(db, logger, credentials, notifier).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
		assert.Equal(t, 0, credentials.failures)
		assert.Empty(t, notifier.sent)
		db.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("wrong currentPassword records failure and audits auth_failed_pwd without writing or notifying", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)
		credentials := &countingCredentials{}
		notifier := &recordingAccountNotifier{}

		u := *base
		db.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), u.Subject).Return(&u, nil).Once()
		logger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]any{
			"user_id":        u.ID,
			"logged_in_user": u.Subject,
		}).Return().Once()

		newName := "Ana24"
		req := accountEmailPut(t, api.ChangeUsernameRequest{CurrentPassword: "wrong-password", Username: &newName})
		rr := httptest.NewRecorder()
		HandleAccountIdentifierChange(db, logger, credentials, notifier).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
		assert.Equal(t, 1, credentials.failures)
		assert.Empty(t, notifier.sent)
		db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "SetUserProfile", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "SetUserEmail", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("invalid username returns USERNAME_INVALID before opening a transaction", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)
		credentials := &countingCredentials{}
		notifier := &recordingAccountNotifier{}

		u := *base
		db.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), u.Subject).Return(&u, nil).Once()

		badName := "bad name!"
		req := accountEmailPut(t, api.ChangeUsernameRequest{CurrentPassword: accountEmailTestPassword, Username: &badName})
		rr := httptest.NewRecorder()
		HandleAccountIdentifierChange(db, logger, credentials, notifier).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, "USERNAME_INVALID", errorCodeOf(t, rr))
		assert.Equal(t, 0, credentials.failures)
		assert.Empty(t, notifier.sent)
		db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unique violation returns 409 USERNAME_ALREADY_EXISTS", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)
		credentials := &countingCredentials{}
		notifier := &recordingAccountNotifier{}

		u := *base
		db.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), u.Subject).Return(&u, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, u.ID).Return(&u, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{
			SignInIdentifier: "email_or_username",
			EmailCollection:  "optional",
		}, nil).Once()
		db.On("SetUserProfile", mock.Anything, tx, mock.Anything, false).Return(data.ErrUniqueViolation).Once()

		newName := "TakenName"
		req := accountEmailPut(t, api.ChangeUsernameRequest{CurrentPassword: accountEmailTestPassword, Username: &newName})
		rr := httptest.NewRecorder()
		HandleAccountIdentifierChange(db, logger, credentials, notifier).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		assert.Equal(t, "USERNAME_ALREADY_EXISTS", errorCodeOf(t, rr))
		assert.Equal(t, 0, credentials.failures)
		assert.Empty(t, notifier.sent)
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	for _, tc := range []struct {
		name   string
		mutate func(locked *record.User)
	}{
		{"locked row disabled", func(locked *record.User) { locked.Enabled = false }},
		{"locked row password hash changed", func(locked *record.User) { locked.PasswordHash = "other-hash" }},
		{"locked row email changed", func(locked *record.User) { locked.Email = "other@example.com" }},
		{"locked row username changed", func(locked *record.User) { locked.Username = "OtherName" }},
	} {
		t.Run(tc.name+" returns 409 CONCURRENT_UPDATE", func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			logger := handlersmocks.NewAuditLogger(t)
			credentials := &countingCredentials{}
			notifier := &recordingAccountNotifier{}

			u := *base
			locked := *base
			tc.mutate(&locked)

			db.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), u.Subject).Return(&u, nil).Once()
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(db, tx)
			db.On("GetUserByIDForUpdate", mock.Anything, tx, u.ID).Return(&locked, nil).Once()
			db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{
				SignInIdentifier: "email_or_username",
				EmailCollection:  "optional",
			}, nil).Once()

			newName := "Ana24"
			req := accountEmailPut(t, api.ChangeUsernameRequest{CurrentPassword: accountEmailTestPassword, Username: &newName})
			rr := httptest.NewRecorder()
			HandleAccountIdentifierChange(db, logger, credentials, notifier).ServeHTTP(rr, req)

			require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
			assert.Equal(t, "CONCURRENT_UPDATE", errorCodeOf(t, rr))
			assert.Equal(t, 0, credentials.failures)
			assert.Empty(t, notifier.sent)
			db.AssertNotCalled(t, "SetUserProfile", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			db.AssertNotCalled(t, "SetUserEmail", mock.Anything, mock.Anything, mock.Anything)
			logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}
