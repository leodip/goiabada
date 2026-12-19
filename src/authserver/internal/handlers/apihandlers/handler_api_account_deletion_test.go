package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// POST /api/v1/account/deletion (#783 decisions 2, 3, 4, 7 and 9): a user deletes their own account
// with their password and, while two-factor authentication is on, an authenticator code or a
// recovery code. The refusals come in decision 3's order: the setting off, the last administrator,
// checked before any credential and again under the administrators' lock, the password, then the
// second factor. A wrong password, authenticator code or recovery code spends the account_password
// budget; an empty one spends nothing, and a refused deletion spends no recovery code. The deletion
// is DeleteUser in a transaction whose first statement takes the administrators' lock, which reads the
// apps that knew the user before the delete; after the commit it writes deleted_own_account, sends
// those apps their logout tokens and hands off the "Your account was deleted" notice.
//
// The mocks are strict, so a write the case does not name, an audit entry it does not expect or a
// notice handed off by a refusal fails it.

const (
	deletionSubject      = "the-deleting-subject"
	deletionPassword     = "D3lete!Me-now"
	deletionAddress      = "rui.costa@example.com"
	deletionRequestID    = "req-deletion-0001"
	deletionRecoveryCode = "abcd-efgh-jkmn-pqrs-tvwx-yz01"
	deletionUserID       = int64(91)
)

// deletionCheckTx is the early check's transaction and deletionTx the deletion's. Distinct and not
// nil, so a statement made on the wrong one, or outside both, is an unexpected call.
var (
	deletionCheckTx = &sql.Tx{}
	deletionTx      = &sql.Tx{}
)

// deletionUser is the caller: an ordinary enabled user with a verified address, a name and
// deletionPassword, and no authenticator.
func deletionUser(t *testing.T) *record.User {
	t.Helper()
	hash := hashTestPassword(t, deletionPassword)
	return &record.User{
		ID: deletionUserID, Subject: deletionSubject, Enabled: true,
		GivenName: "Rui", FamilyName: "Costa", Email: deletionAddress, EmailVerified: true,
		PasswordHash: hash,
	}
}

// enrolledDeletionUser is deletionUser with an authenticator on otpTestSecret.
func enrolledDeletionUser(t *testing.T) *record.User {
	t.Helper()
	user := deletionUser(t)
	secret, err := testDataCipher.Encrypt(otpTestSecret)
	require.NoError(t, err)
	user.OTPEnabled = true
	user.OTPSecretEncrypted = secret
	user.Level2Generation = 6
	return user
}

// deletionSettings are the request's settings: deletion on, and SMTP on so a case that expects no
// notice asserts it where one could have been sent.
func deletionSettings() *record.Settings {
	settings := passwordNoticeSettings()
	settings.AccountDeletionEnabled = true
	return settings
}

// deletionRequest is the deletion as the console sends it, carrying the caller's token, the
// request's id and settings.
func deletionRequest(t *testing.T, settings *record.Settings, body map[string]string) *http.Request {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/deletion", bytes.NewReader(encoded))
	req.Header.Set("Content-Type", "application/json")
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": deletionSubject})
	ctx := requestid.NewContext(req.Context(), deletionRequestID)
	return req.WithContext(reqctx.WithSettings(ctx, settings))
}

// deletionFixture is one case's doubles.
type deletionFixture struct {
	database     *datamocks.Database
	auditLogger  *handlersmocks.AuditLogger
	credentials  *countingCredentials
	jobs         *heldJobs
	pageRenderer *handlersmocks.PageRenderer
	emailSender  *accounthandlersmocks.EmailSender
	logoutTokens *deletionLogoutTokens
}

// deletionLogoutTokens records the logout tokens the deletion sends, noting the send when the case
// gives it a note.
type deletionLogoutTokens struct {
	recordingLogoutTokens
	note func(string)
}

func (d *deletionLogoutTokens) Send(ctx context.Context, issuer string, deliveries []backchannel.Delivery) {
	if d.note != nil {
		d.note("send")
	}
	d.recordingLogoutTokens.Send(ctx, issuer, deliveries)
}

func newDeletionFixture(t *testing.T) *deletionFixture {
	return &deletionFixture{
		database:     datamocks.NewDatabase(t),
		auditLogger:  handlersmocks.NewAuditLogger(t),
		credentials:  &countingCredentials{},
		jobs:         &heldJobs{},
		pageRenderer: handlersmocks.NewPageRenderer(t),
		emailSender:  accounthandlersmocks.NewEmailSender(t),
		logoutTokens: &deletionLogoutTokens{},
	}
}

func (f *deletionFixture) serve(req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	HandleAccountDeletionPost(f.database, f.auditLogger, f.credentials, testDataCipher,
		accountnotice.New(f.pageRenderer, f.emailSender, f.jobs), f.logoutTokens).ServeHTTP(rr, req)
	return rr
}

// expectCaller answers the request's read of the caller.
func (f *deletionFixture) expectCaller(user *record.User) {
	f.database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), deletionSubject).Return(user, nil).Once()
}

// expectGuardReads answers the reads, on tx, that decide whether the user holds manage: a direct
// grant when holdsManage, else no grant, no role and no group.
func (f *deletionFixture) expectGuardReads(tx *sql.Tx, holdsManage bool) {
	if holdsManage {
		f.database.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, tx, deletionUserID, permManage).
			Return(&record.UserPermission{UserID: deletionUserID, PermissionID: permManage}, nil).Once()
		return
	}
	f.database.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, tx, deletionUserID, permManage).
		Return((*record.UserPermission)(nil), nil).Once()
	f.database.On("GetUserRolesByUserID", mock.Anything, tx, deletionUserID).Return([]record.UserRole{}, nil).Once()
	f.database.On("GetUserGroupsByUserID", mock.Anything, tx, deletionUserID).Return([]record.UserGroup{}, nil).Once()
}

// expectEarlyCheck answers the last-administrator check made before any credential, in a
// transaction of its own that writes nothing: an ordinary user, or a holder of manage among
// holders enabled holders.
func (f *deletionFixture) expectEarlyCheck(holdsManage bool, holders int) *datamocks.RunInTransactionStub {
	stub := datamocks.ExpectRunInTransaction(f.database, deletionCheckTx)
	expectAdministratorsLock(f.database, deletionCheckTx)
	f.expectGuardReads(deletionCheckTx, holdsManage)
	if holdsManage {
		f.database.On("CountEnabledUsersHoldingPermission", mock.Anything, deletionCheckTx, permManage).
			Return(holders, nil).Once()
	}
	return stub
}

// expectDeletionOpened answers the deletion's transaction up to the user's row, read under its lock
// after the administrators' lock, which is the first statement.
func (f *deletionFixture) expectDeletionOpened(current *record.User, note ...func(string)) *datamocks.RunInTransactionStub {
	stub := datamocks.ExpectRunInTransaction(f.database, deletionTx, note...)
	expectAdministratorsLock(f.database, deletionTx)
	f.database.On("GetUserByIDForUpdate", mock.Anything, deletionTx, deletionUserID).Return(current, nil).Once()
	return stub
}

// expectDeletionTellsNoApp answers the reads, on the deletion's transaction before the delete, that
// name the apps the deletion tells (#784 decision 3): the user has no session and no grant.
func (f *deletionFixture) expectDeletionTellsNoApp() {
	f.database.On("GetUserSessionsByUserID", mock.Anything, deletionTx, deletionUserID).
		Return([]record.UserSession{}, nil).Once()
	f.database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, deletionTx, deletionUserID, mock.Anything).
		Return([]int64{}, nil).Once()
}

// expectDeletionCompleted answers the rest of a deletion of an ordinary user that commits.
func (f *deletionFixture) expectDeletionCompleted(note ...func(string)) {
	f.expectGuardReads(deletionTx, false)
	f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(0), nil).Once()
	f.expectDeletionTellsNoApp()
	f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(nil).
		Run(func(mock.Arguments) {
			for _, n := range note {
				n("delete")
			}
		}).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventDeletedOwnAccount, map[string]interface{}{
		"user_id":        deletionUserID,
		"logged_in_user": deletionSubject,
	}).Return().Run(func(mock.Arguments) {
		for _, n := range note {
			n("audit")
		}
	}).Once()
}

// assertDeleted checks the 200 and that the deletion committed, and runs the one notice it handed
// off, answering what was sent.
func (f *deletionFixture) assertDeleted(t *testing.T, rr *httptest.ResponseRecorder, stub *datamocks.RunInTransactionStub) *capturedNotice {
	t.Helper()
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.JSONEq(t, `{"success":true}`, rr.Body.String())
	require.NoError(t, stub.BodyErr, "the deletion commits")
	assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(f.database, deletionTx),
		"the administrators' lock is the deletion's first statement")
	// The renderer and the sender had no expectation until now, so a notice sent inside the
	// request would already have failed the case.
	captured := expectNotice(f.pageRenderer, f.emailSender, emailtemplate.AccountDeleted)
	f.jobs.runAll(t, afterresponse.ClassSecurityNotice)
	return captured
}

func TestHandleAccountDeletionPost_DeletesTheAccountWithThePassword(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	var order []string
	note := func(edge string) { order = append(order, edge) }
	stub := f.expectDeletionOpened(user, note)
	f.expectDeletionCompleted(note)

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

	captured := f.assertDeleted(t, rr, stub)
	assert.Equal(t, []string{"begin", "delete", "commit", "audit"}, order,
		"deleted_own_account is written after the commit")
	assert.Zero(t, f.credentials.failures, "the right password spends nothing")
	require.NotNil(t, captured.sent)
	assert.Equal(t, deletionAddress, captured.sent.To)
	assert.Equal(t, "Your account was deleted", captured.sent.Subject)
	assert.Equal(t, "Rui Costa", captured.values.Name)
	assert.Empty(t, captured.values.Link, "the notice carries no link")
}

// The notice is in the user's language, the subject from the catalog of each built-in language.
func TestHandleAccountDeletionPost_TellsTheUserInTheirLanguage(t *testing.T) {
	for _, tc := range []struct{ locale, subject string }{
		{"pt-BR", "Sua conta foi excluída"},
		{"de", "Ihr Konto wurde gelöscht"},
		{"es", "Se ha eliminado tu cuenta"},
		{"fr", "Votre compte a été supprimé"},
		{"id-ID", "Akun Anda telah dihapus"},
		{"it", "Il tuo account è stato eliminato"}, //nolint:misspell // the it catalog's text: "eliminato" is Italian, not a misspelling of "elimination"
		{"pl-PL", "Usunięto Twoje konto"},
		{"ru-RU", "Ваш аккаунт удален"},
		{"ja-JP", "アカウントが削除されました"},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			f := newDeletionFixture(t)
			user := deletionUser(t)
			user.Locale = tc.locale
			f.expectCaller(user)
			f.expectEarlyCheck(false, 0)
			stub := f.expectDeletionOpened(user)
			f.expectDeletionCompleted()

			rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

			captured := f.assertDeleted(t, rr, stub)
			assert.Equal(t, tc.locale, captured.renderLocale)
			assert.Equal(t, tc.subject, captured.sent.Subject)
		})
	}
}

// The notice goes to the user's row as the deletion's transaction read it under the row's lock,
// not as read before the password was checked.
func TestHandleAccountDeletionPost_TellsTheAddressTheDeletionRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verified bool
		wantSent bool
	}{
		{"an address changed and verified before the deletion", true, true},
		{"an address whose verification was revoked before the deletion", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			user := deletionUser(t)
			f.expectCaller(user)
			f.expectEarlyCheck(false, 0)
			current := *user
			current.Email = "current-address@example.com"
			current.EmailVerified = tc.verified
			stub := f.expectDeletionOpened(&current)
			f.expectDeletionCompleted()

			rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NoError(t, stub.BodyErr)
			if !tc.wantSent {
				assert.Empty(t, f.jobs.jobs, "an unverified address is sent nothing")
				return
			}
			captured := expectNotice(f.pageRenderer, f.emailSender, emailtemplate.AccountDeleted)
			f.jobs.runAll(t, afterresponse.ClassSecurityNotice)
			assert.Equal(t, "current-address@example.com", captured.sent.To)
		})
	}
}

// With SMTP off the deletion is made and nothing is handed off.
func TestHandleAccountDeletionPost_SendsNoNoticeWithSMTPOff(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	stub := f.expectDeletionOpened(user)
	f.expectDeletionCompleted()
	settings := deletionSettings()
	settings.SMTPEnabled = false

	rr := f.serve(deletionRequest(t, settings, map[string]string{"password": deletionPassword}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	assert.Empty(t, f.jobs.jobs)
}

func TestHandleAccountDeletionPost_DeletesWithAnAuthenticatorCode(t *testing.T) {
	f := newDeletionFixture(t)
	user := enrolledDeletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	// The code is claimed against the authenticator it was checked against: the generation read
	// with the seed.
	f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, (*sql.Tx)(nil), deletionUserID, mock.Anything,
		user.Level2Generation).Return(true, nil).Once()
	stub := f.expectDeletionOpened(user)
	f.expectDeletionCompleted()

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
		"password": deletionPassword, "otpCode": currentOTPCode(t)}))

	f.assertDeleted(t, rr, stub)
	assert.Zero(t, f.credentials.failures)
}

// A recovery code stands in for the authenticator code (decision 2). It is claimed inside the
// deletion's transaction, so a deletion that does not commit leaves it unspent, and one that does
// deletes it with the account. The user is sent one email, the deletion's, and no recovery-code
// notice beside it.
func TestHandleAccountDeletionPost_DeletesWithARecoveryCode(t *testing.T) {
	f := newDeletionFixture(t)
	user := enrolledDeletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	var order []string
	note := func(edge string) { order = append(order, edge) }
	stub := f.expectDeletionOpened(user, note)
	f.database.On("CountUnusedUserRecoveryCodes", mock.Anything, deletionTx, deletionUserID).Return(9, nil).Once()
	f.database.On("TryUseUserRecoveryCode", mock.Anything, deletionTx, deletionUserID,
		recoverycode.HashRecoveryCode(deletionRecoveryCode)).Return(true, nil).
		Run(func(mock.Arguments) { order = append(order, "claim") }).Once()
	f.expectDeletionCompleted(note)

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
		"password": deletionPassword, "recoveryCode": deletionRecoveryCode}))

	captured := f.assertDeleted(t, rr, stub)
	assert.Equal(t, []string{"begin", "claim", "delete", "commit", "audit"}, order,
		"the code is claimed on the deletion's transaction, before the delete")
	assert.Equal(t, "Your account was deleted", captured.sent.Subject)
	assert.Zero(t, f.credentials.failures)
}

// A holder of manage deletes their own account while another enabled holder remains.
func TestHandleAccountDeletionPost_AnAdministratorDeletesWhileAnotherRemains(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(true, 2)
	stub := f.expectDeletionOpened(user)
	f.expectGuardReads(deletionTx, true)
	expectHoldersCounted(f.database, deletionTx, 2, 1)
	f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(0), nil).Once()
	f.expectDeletionTellsNoApp()
	f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(nil).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventDeletedOwnAccount, mock.Anything).Return().Once()

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

	f.assertDeleted(t, rr, stub)
}

// The refusals answered before the deletion's transaction, in decision 3's order. Each case sends
// what would also be refused later in the order, so answering a later refusal first fails it.
func TestHandleAccountDeletionPost_RefusesInDecisionThreesOrder(t *testing.T) {
	disabled := "Account deletion is turned off. Ask your administrator to delete your account."
	lastAdministrator := "You're the last administrator, so you can't delete your account. Give another user authserver:manage first."
	wrongPassword := "That password isn't right. Try again."
	codeRequired := "Enter the 6-digit code from your authenticator app."
	wrongCode := "That code isn't right. Codes change every 30 seconds, so enter the one your app shows now. " +
		"If your codes keep being refused, check that your device sets its date and time automatically."

	for _, tc := range []struct {
		name        string
		settingOff  bool
		body        func(t *testing.T) map[string]string
		arrange     func(t *testing.T, f *deletionFixture)
		status      int
		code        string
		description string
		failures    int
	}{
		{
			name: "the setting off, before the body is read", settingOff: true,
			body:   func(*testing.T) map[string]string { return map[string]string{"password": "Wr0ng!pass"} },
			status: http.StatusForbidden, code: "ACCOUNT_DELETION_DISABLED", description: disabled,
		},
		{
			name: "the last administrator, before the password is checked",
			body: func(*testing.T) map[string]string { return map[string]string{"password": "Wr0ng!pass"} },
			arrange: func(t *testing.T, f *deletionFixture) {
				f.expectCaller(deletionUser(t))
				f.expectEarlyCheck(true, 1)
			},
			status: http.StatusConflict, code: "LAST_ADMINISTRATOR", description: lastAdministrator,
		},
		{
			name: "an empty password spends nothing",
			body: func(*testing.T) map[string]string { return map[string]string{"password": ""} },
			arrange: func(t *testing.T, f *deletionFixture) {
				f.expectCaller(deletionUser(t))
				f.expectEarlyCheck(false, 0)
			},
			status: http.StatusBadRequest, code: "AUTHENTICATION_FAILED", description: wrongPassword,
		},
		{
			name: "an omitted password spends nothing",
			body: func(*testing.T) map[string]string { return map[string]string{} },
			arrange: func(t *testing.T, f *deletionFixture) {
				f.expectCaller(deletionUser(t))
				f.expectEarlyCheck(false, 0)
			},
			status: http.StatusBadRequest, code: "AUTHENTICATION_FAILED", description: wrongPassword,
		},
		{
			name: "a wrong password, before the code",
			body: func(t *testing.T) map[string]string {
				return map[string]string{"password": "Wr0ng!pass", "otpCode": currentOTPCode(t)}
			},
			arrange: func(t *testing.T, f *deletionFixture) {
				f.expectCaller(enrolledDeletionUser(t))
				f.expectEarlyCheck(false, 0)
				f.auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"user_id":        deletionUserID,
					"logged_in_user": deletionSubject,
				}).Return().Once()
			},
			status: http.StatusBadRequest, code: "AUTHENTICATION_FAILED", description: wrongPassword, failures: 1,
		},
		{
			name: "two-factor on and no code spends nothing",
			body: func(*testing.T) map[string]string {
				return map[string]string{"password": deletionPassword, "recoveryCode": " - "}
			},
			arrange: func(t *testing.T, f *deletionFixture) {
				f.expectCaller(enrolledDeletionUser(t))
				f.expectEarlyCheck(false, 0)
			},
			status: http.StatusBadRequest, code: "OTP_CODE_REQUIRED", description: codeRequired,
		},
		{
			name: "a wrong authenticator code advances the authenticator's failure count",
			body: func(t *testing.T) map[string]string {
				return map[string]string{"password": deletionPassword, "otpCode": wrongButWellFormedCode(t)}
			},
			arrange: func(t *testing.T, f *deletionFixture) {
				user := enrolledDeletionUser(t)
				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)
				countTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(f.database, countTx)
				f.database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, deletionUserID,
					user.Level2Generation).Return(false, nil).Once()
			},
			status: http.StatusBadRequest, code: "INVALID_OTP_CODE", description: wrongCode, failures: 1,
		},
		{
			name: "a replayed authenticator code is answered as a wrong one, and audited",
			body: func(t *testing.T) map[string]string {
				return map[string]string{"password": deletionPassword, "otpCode": currentOTPCode(t)}
			},
			arrange: func(t *testing.T, f *deletionFixture) {
				user := enrolledDeletionUser(t)
				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)
				f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, (*sql.Tx)(nil), deletionUserID,
					mock.Anything, user.Level2Generation).Return(false, nil).Once()
				countTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(f.database, countTx)
				f.database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, deletionUserID,
					user.Level2Generation).Return(false, nil).Once()
				// The refused claim's re-read finds the account still there, so it is a replay.
				f.database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), deletionUserID).Return(user, nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventOTPCodeReplayDetected, mock.MatchedBy(
					func(details map[string]interface{}) bool {
						return details["user_id"] == deletionUserID && details["logged_in_user"] == deletionSubject &&
							details["step"] != nil
					})).Return().Once()
			},
			status: http.StatusBadRequest, code: "INVALID_OTP_CODE", description: wrongCode, failures: 1,
		},
		{
			// The claim matches no row because the account was deleted after the request read it:
			// no replay, and the 404 a request a moment later would get (#796 decision 3).
			name: "a code claimed on an account deleted meanwhile answers 404, spending and auditing nothing",
			body: func(t *testing.T) map[string]string {
				return map[string]string{"password": deletionPassword, "otpCode": currentOTPCode(t)}
			},
			arrange: func(t *testing.T, f *deletionFixture) {
				user := enrolledDeletionUser(t)
				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)
				f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, (*sql.Tx)(nil), deletionUserID,
					mock.Anything, user.Level2Generation).Return(false, nil).Once()
				countTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(f.database, countTx)
				f.database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, deletionUserID,
					user.Level2Generation).Return(false, nil).Once()
				f.database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), deletionUserID).
					Return((*record.User)(nil), nil).Once()
			},
			status: http.StatusNotFound, code: "NOT_FOUND", description: "User not found",
		},
		{
			name: "a code from the next step is answered, charged and counted as a wrong code, and audited as clock_ahead",
			body: func(t *testing.T) map[string]string {
				return map[string]string{"password": deletionPassword, "otpCode": otptest.NextStepCode(t, otpTestSecret)}
			},
			arrange: func(t *testing.T, f *deletionFixture) {
				user := enrolledDeletionUser(t)
				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)
				countTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(f.database, countTx)
				f.database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, deletionUserID,
					user.Level2Generation).Return(false, nil).Once()
				f.auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, map[string]interface{}{
					"user_id": deletionUserID, "logged_in_user": deletionSubject, "reason": audit.AuthFailedOTPClockAhead,
				}).Return().Once()
			},
			status: http.StatusBadRequest, code: "INVALID_OTP_CODE", description: wrongCode, failures: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			if tc.arrange != nil {
				tc.arrange(t, f)
			}
			settings := deletionSettings()
			settings.AccountDeletionEnabled = !tc.settingOff

			rr := f.serve(deletionRequest(t, settings, tc.body(t)))

			require.Equal(t, tc.status, rr.Code, rr.Body.String())
			assert.Equal(t, tc.code, errorCodeOf(t, rr))
			assert.Equal(t, tc.description, descriptionOf(t, rr))
			assert.Equal(t, tc.failures, f.credentials.failures, "the failure budget spent")
			assert.Empty(t, f.jobs.jobs, "a refusal tells nobody")
		})
	}
}

// The refusals are in the request's language, as the other account refusals are (#559).
func TestHandleAccountDeletionPost_RefusalsAreInTheRequestsLanguage(t *testing.T) {
	f := newDeletionFixture(t)
	f.expectCaller(deletionUser(t))
	f.expectEarlyCheck(true, 1)
	req := deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword})
	req = inRequestLanguage(req, "pt-BR")

	rr := f.serve(req)

	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	assert.Equal(t, "Você é o último administrador, então não pode excluir a sua conta. Conceda authserver:manage a outro usuário primeiro.",
		descriptionOf(t, rr))
}

// Both codes at once is a request the caller has to fix, refused before anything is read.
func TestHandleAccountDeletionPost_BothCodesAtOnceIsRefused(t *testing.T) {
	f := newDeletionFixture(t)

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
		"password": deletionPassword, "otpCode": "123456", "recoveryCode": deletionRecoveryCode}))

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
	assert.Equal(t, "Send a one-time code or a recovery code, not both.", descriptionOf(t, rr))
	assert.Zero(t, f.credentials.failures)
}

// A wrong recovery code and a used one get the same answer (decision 2), and each spends the
// budget; a used one is audited as a replay. The claim is on the deletion's transaction, which
// commits just the failure count.
func TestHandleAccountDeletionPost_AWrongOrUsedRecoveryCodeIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		used bool
	}{
		{"a wrong recovery code", false},
		{"a used recovery code", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			user := enrolledDeletionUser(t)
			f.expectCaller(user)
			f.expectEarlyCheck(false, 0)
			stub := f.expectDeletionOpened(user)
			codeHash := recoverycode.HashRecoveryCode(deletionRecoveryCode)
			f.database.On("TryUseUserRecoveryCode", mock.Anything, deletionTx, deletionUserID, codeHash).
				Return(false, nil).Once()
			f.database.On("IncrementUserRecoveryCodeConsecutiveFailures", mock.Anything, deletionTx, deletionUserID).Return(false, nil).Once()
			f.database.On("UserRecoveryCodeExists", mock.Anything, deletionTx, deletionUserID, codeHash).
				Return(tc.used, nil).Once()
			if tc.used {
				f.auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodeReplayDetected, map[string]interface{}{
					"user_id": deletionUserID, "logged_in_user": deletionSubject,
				}).Return().Once()
			}

			rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
				"password": deletionPassword, "recoveryCode": deletionRecoveryCode}))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "INVALID_RECOVERY_CODE", errorCodeOf(t, rr))
			assert.Equal(t, "That recovery code isn't right, or it was already used.", descriptionOf(t, rr))
			assert.Equal(t, 1, f.credentials.failures)
			require.NoError(t, stub.BodyErr, "the failure count commits without deleting the account")
			assert.Empty(t, f.jobs.jobs)
		})
	}
}

// The last administrator is checked again under the lock: a holder whose fellow administrator was
// removed after the early check is refused there, with the deletion and the recovery code's claim
// rolled back, nothing audited and no notice.
func TestHandleAccountDeletionPost_TheLastAdministratorUnderTheLockIsRefused(t *testing.T) {
	f := newDeletionFixture(t)
	user := enrolledDeletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(true, 2)
	stub := f.expectDeletionOpened(user)
	f.database.On("CountUnusedUserRecoveryCodes", mock.Anything, deletionTx, deletionUserID).Return(9, nil).Once()
	f.database.On("TryUseUserRecoveryCode", mock.Anything, deletionTx, deletionUserID,
		recoverycode.HashRecoveryCode(deletionRecoveryCode)).Return(true, nil).Once()
	f.expectGuardReads(deletionTx, true)
	expectHoldersCounted(f.database, deletionTx, 1, 0)
	f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(2), nil).Once()
	f.expectDeletionTellsNoApp()
	f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(nil).Once()

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
		"password": deletionPassword, "recoveryCode": deletionRecoveryCode}))

	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	assert.Equal(t, "LAST_ADMINISTRATOR", errorCodeOf(t, rr))
	assert.Equal(t, "You're the last administrator, so you can't delete your account. Give another user authserver:manage first.",
		descriptionOf(t, rr))
	require.ErrorIs(t, stub.BodyErr, errLastAdministrator,
		"the body refuses, so the deletion and the code's claim roll back")
	assert.Zero(t, f.credentials.failures)
	assert.Empty(t, f.jobs.jobs)
	assert.Empty(t, f.logoutTokens.sent, "no app is told")
}

// Two-factor authentication turned on after the request read the account, with no code sent: the
// deletion is refused as a request arriving a moment later would be, and rolled back.
func TestHandleAccountDeletionPost_TwoFactorTurnedOnMeanwhileNeedsACode(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	enrolled := *user
	enrolled.OTPEnabled = true
	stub := f.expectDeletionOpened(&enrolled)

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "OTP_CODE_REQUIRED", errorCodeOf(t, rr))
	require.Error(t, stub.BodyErr, "nothing is deleted")
	assert.Empty(t, f.jobs.jobs)
}

// A deletion that rolls back answers the one 500, audits nothing and tells nobody.
func TestHandleAccountDeletionPost_ARolledBackDeletionTellsNobody(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	stub := f.expectDeletionOpened(user)
	f.expectGuardReads(deletionTx, false)
	f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(2), nil).Once()
	f.expectDeletionTellsNoApp()
	f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(errors.New("delete failed")).Once()

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

	require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	require.Error(t, stub.BodyErr)
	assert.Empty(t, f.jobs.jobs)
	assert.Empty(t, f.logoutTokens.sent, "no app is told")
}

// The deletion ends every session the user has, so every app that knew the user is told (#784
// decision 3): the apps are read on the deletion's transaction before the delete takes the sessions
// and grants with it, and sent their logout tokens once it has committed. Here the user has no
// session, and the one app holds a usable refresh token of theirs and has a back-channel logout URI.
func TestHandleAccountDeletionPost_TellsTheAppsThatKnewTheUser(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	var order []string
	note := func(edge string) { order = append(order, edge) }
	f.logoutTokens.note = note
	stub := f.expectDeletionOpened(user, note)
	f.expectGuardReads(deletionTx, false)
	f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(0), nil).
		Run(func(mock.Arguments) { note("purge browsers") }).Once()
	app := record.Client{ID: 31, ClientIdentifier: "the-app", BackchannelLogoutURI: "https://app.example.com/bcl"}
	f.database.On("GetUserSessionsByUserID", mock.Anything, deletionTx, deletionUserID).
		Return([]record.UserSession{}, nil).Once()
	f.database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, deletionTx, deletionUserID, mock.Anything).
		Return([]int64{app.ID}, nil).Run(func(mock.Arguments) { note("read the apps") }).Once()
	f.database.On("GetClientsByIDs", mock.Anything, deletionTx, []int64{app.ID}).Return([]record.Client{app}, nil).Once()
	f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(nil).
		Run(func(mock.Arguments) { note("delete") }).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventDeletedOwnAccount, mock.Anything).Return().
		Run(func(mock.Arguments) { note("audit") }).Once()
	settings := deletionSettings()
	settings.Issuer = "https://auth.example.com"

	rr := f.serve(deletionRequest(t, settings, map[string]string{"password": deletionPassword}))

	f.assertDeleted(t, rr, stub)
	assert.Equal(t, []string{"begin", "purge browsers", "read the apps", "delete", "commit", "audit", "send"}, order,
		"browsers are purged before session reads and delete, and apps are told after the commit")
	assert.Equal(t, [][]backchannel.Delivery{{{
		ClientID: app.ID, ClientIdentifier: app.ClientIdentifier, URI: app.BackchannelLogoutURI,
		UserID: deletionUserID, Subject: deletionSubject,
	}}}, f.logoutTokens.sent, "one token naming the user and no session")
	assert.Equal(t, settings.Issuer, f.logoutTokens.issuer)
}

// The wrong code that disables the authenticator is audited and told once, as at sign-in (#489,
// #724 decision 7), and the deletion is refused. A code from the next step that reaches the limit
// disables and notifies the same way, beside its clock_ahead audit entry (#950 decision 1).
func TestHandleAccountDeletionPost_TheCodeThatDisablesTheAuthenticatorIsTold(t *testing.T) {
	for _, tc := range []struct {
		name         string
		code         func(t *testing.T) string
		expectFailed bool
	}{
		{name: "a wrong code", code: wrongButWellFormedCode},
		{name: "a code from the next step", code: func(t *testing.T) string {
			return otptest.NextStepCode(t, otpTestSecret)
		}, expectFailed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			user := enrolledDeletionUser(t)
			f.expectCaller(user)
			f.expectEarlyCheck(false, 0)
			countTx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(f.database, countTx)
			f.database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, deletionUserID,
				user.Level2Generation).Return(true, nil).Once()
			f.database.On("GetUserByIDForUpdate", mock.Anything, countTx, deletionUserID).Return(user, nil).Once()
			if tc.expectFailed {
				f.auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, map[string]interface{}{
					"user_id": deletionUserID, "logged_in_user": deletionSubject, "reason": audit.AuthFailedOTPClockAhead,
				}).Return().Once()
			}
			f.auditLogger.On("Log", mock.Anything, audit.EventOTPAuthenticatorDisabled, map[string]interface{}{
				"user_id": deletionUserID, "logged_in_user": deletionSubject,
			}).Return().Once()

			rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
				"password": deletionPassword, "otpCode": tc.code(t)}))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "INVALID_OTP_CODE", errorCodeOf(t, rr))
			assert.Equal(t, 1, f.credentials.failures)
			captured := expectNotice(f.pageRenderer, f.emailSender, emailtemplate.OTPLockout)
			f.jobs.runAll(t, afterresponse.ClassSecurityNotice)
			assert.Equal(t, deletionAddress, captured.sent.To)
		})
	}
}

// A replayed code whose count disabled the authenticator counted against the account's row, so the
// account was there when the code was claimed: a replay, whose committed lockout is audited and
// told whatever a read of the account now would say, gone or failing (#796 decision 3, #724
// decision 7).
func TestHandleAccountDeletionPost_TheReplayThatDisablesTheAuthenticatorIsTold(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reread  *record.User
		readErr error
	}{
		{name: "the account deleted since", reread: nil},
		{name: "the account unreadable", readErr: assert.AnError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeletionFixture(t)
			user := enrolledDeletionUser(t)
			f.expectCaller(user)
			f.expectEarlyCheck(false, 0)
			f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, (*sql.Tx)(nil), deletionUserID,
				mock.Anything, user.Level2Generation).Return(false, nil).Once()
			countTx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(f.database, countTx)
			f.database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, deletionUserID,
				user.Level2Generation).Return(true, nil).Once()
			f.database.On("GetUserByIDForUpdate", mock.Anything, countTx, deletionUserID).Return(user, nil).Once()
			f.database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), deletionUserID).
				Return(tc.reread, tc.readErr).Maybe()
			f.auditLogger.On("Log", mock.Anything, audit.EventOTPCodeReplayDetected, mock.Anything).Return().Once()
			f.auditLogger.On("Log", mock.Anything, audit.EventOTPAuthenticatorDisabled, map[string]interface{}{
				"user_id": deletionUserID, "logged_in_user": deletionSubject,
			}).Return().Once()

			rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
				"password": deletionPassword, "otpCode": currentOTPCode(t)}))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Equal(t, "INVALID_OTP_CODE", errorCodeOf(t, rr))
			assert.Equal(t, 1, f.credentials.failures)
			captured := expectNotice(f.pageRenderer, f.emailSender, emailtemplate.OTPLockout)
			f.jobs.runAll(t, afterresponse.ClassSecurityNotice)
			assert.Equal(t, deletionAddress, captured.sent.To)
		})
	}
}

// A password changed after the request checked it, committed before the deletion locks the row: the
// password the deletion was asked with is no longer the account's, so it is refused as a wrong one
// and rolled back. It was right when checked, so it spends and audits nothing.
func TestHandleAccountDeletionPost_APasswordReplacedMeanwhileIsRefused(t *testing.T) {
	f := newDeletionFixture(t)
	user := deletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	current := *user
	current.PasswordHash = hashTestPassword(t, "A-different-current-password-123!")
	current.AuthStateGeneration++
	stub := f.expectDeletionOpened(&current)

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
	require.Error(t, stub.BodyErr, "nothing is deleted")
	f.database.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	assert.Zero(t, f.credentials.failures)
	assert.Empty(t, f.jobs.jobs)
}

// An authenticator removed and enrolled again after the request accepted its code: the code belongs
// to an authenticator the account no longer has, so it is refused as a wrong one and rolled back.
func TestHandleAccountDeletionPost_AnAuthenticatorReplacedMeanwhileIsRefused(t *testing.T) {
	f := newDeletionFixture(t)
	user := enrolledDeletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, (*sql.Tx)(nil), deletionUserID, mock.Anything,
		user.Level2Generation).Return(true, nil).Once()
	current := *user
	current.Level2Generation = 8
	var err error
	current.OTPSecretEncrypted, err = testDataCipher.Encrypt("JBSWY3DPEHPK3PXP")
	require.NoError(t, err)
	stub := f.expectDeletionOpened(&current)

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
		"password": deletionPassword, "otpCode": currentOTPCode(t)}))

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "INVALID_OTP_CODE", errorCodeOf(t, rr))
	require.Error(t, stub.BodyErr, "nothing is deleted")
	f.database.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	assert.Zero(t, f.credentials.failures)
	assert.Empty(t, f.jobs.jobs)
}

// Two-factor removed after the request accepted its code leaves the password alone enough, as
// removing it on Account → Two-factor does (decision 1), so the deletion goes on.
func TestHandleAccountDeletionPost_TwoFactorRemovedMeanwhileStillDeletes(t *testing.T) {
	f := newDeletionFixture(t)
	user := enrolledDeletionUser(t)
	f.expectCaller(user)
	f.expectEarlyCheck(false, 0)
	f.database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, (*sql.Tx)(nil), deletionUserID, mock.Anything,
		user.Level2Generation).Return(true, nil).Once()
	current := *user
	current.OTPEnabled = false
	current.OTPSecretEncrypted = nil
	current.Level2Generation = 7
	stub := f.expectDeletionOpened(&current)
	f.expectDeletionCompleted()

	rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{
		"password": deletionPassword, "otpCode": currentOTPCode(t)}))

	f.assertDeleted(t, rr, stub)
}

// A whitespace-only password is compared against the stored hash: the right one deletes the
// account and spends nothing; a wrong one is answered AUTHENTICATION_FAILED, recorded as one
// credential failure, and audited once as auth_failed_pwd with user_id and logged_in_user (#719).
func TestHandleAccountDeletionPost_WhitespacePasswordIsCompared(t *testing.T) {
	const fifteenSpaces = "               "
	const fourteenSpaces = "              "

	t.Run("right whitespace-only password deletes the account", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			password string
		}{
			{"15 spaces", fifteenSpaces},
			{"tab", "\t"},
			{"carriage return and line feed", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newDeletionFixture(t)
				user := deletionUser(t)
				user.PasswordHash = hashTestPassword(t, tc.password)

				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)
				stub := f.expectDeletionOpened(user)
				f.expectDeletionCompleted()

				rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": tc.password}))

				f.assertDeleted(t, rr, stub)
				assert.Zero(t, f.credentials.failures)
			})
		}
	})

	t.Run("wrong whitespace-only password is refused and charged", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			stored    string
			submitted string
		}{
			{"spaces against a non-whitespace password", deletionPassword, "  "},
			{"14 spaces against 15 spaces", fifteenSpaces, fourteenSpaces},
			{"tab against 15 spaces", fifteenSpaces, "\t"},
			{"CRLF against 15 spaces", fifteenSpaces, "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newDeletionFixture(t)
				user := deletionUser(t)
				user.PasswordHash = hashTestPassword(t, tc.stored)

				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)
				f.auditLogger.On("Log", mock.Anything, audit.EventAuthFailedPwd, map[string]interface{}{
					"user_id":        deletionUserID,
					"logged_in_user": deletionSubject,
				}).Return().Once()

				rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": tc.submitted}))

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "AUTHENTICATION_FAILED", errorCodeOf(t, rr))
				assert.Equal(t, "That password isn't right. Try again.", descriptionOf(t, rr))
				assert.Equal(t, 1, f.credentials.failures, "a wrong whitespace-only password is charged once")
				f.database.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

func TestHandleAccountDeletionPost_RememberedBrowserPurgeAndAudit(t *testing.T) {
	t.Run("positive committed purge emits account_deleted with self actor_source after commit", func(t *testing.T) {
		f := newDeletionFixture(t)
		user := deletionUser(t)
		f.expectCaller(user)
		f.expectEarlyCheck(false, 0)

		var order []string
		note := func(edge string) { order = append(order, edge) }
		stub := f.expectDeletionOpened(user, note)
		f.expectGuardReads(deletionTx, false)
		f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).
			Return(int64(3), nil).Run(func(mock.Arguments) { note("purge") }).Once()
		f.database.On("GetUserSessionsByUserID", mock.Anything, deletionTx, deletionUserID).
			Return([]record.UserSession{}, nil).Run(func(mock.Arguments) { note("sessions") }).Once()
		f.database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, deletionTx, deletionUserID, mock.Anything).
			Return([]int64{}, nil).Once()
		f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).
			Return(nil).Run(func(mock.Arguments) { note("delete") }).Once()

		f.auditLogger.On("Log", mock.Anything, audit.EventDeletedOwnAccount, map[string]interface{}{
			"user_id":        deletionUserID,
			"logged_in_user": deletionSubject,
		}).Return().Run(func(mock.Arguments) { note("audit-deleted") }).Once()
		var forgottenDetails map[string]interface{}
		f.auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything).
			Run(func(args mock.Arguments) {
				note("audit-browsers")
				forgottenDetails = args.Get(2).(map[string]interface{})
			}).Return().Once()

		rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

		f.assertDeleted(t, rr, stub)
		assert.Equal(t, []string{"begin", "purge", "sessions", "delete", "commit", "audit-deleted", "audit-browsers"}, order)
		assert.Equal(t, map[string]interface{}{
			"user_id":        deletionUserID,
			"reason":         audit.RememberedBrowserReasonAccountDeleted,
			"affected_count": int64(3),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": deletionSubject,
		}, forgottenDetails)
	})

	t.Run("zero remembered browsers emits deleted_own_account only", func(t *testing.T) {
		f := newDeletionFixture(t)
		user := deletionUser(t)
		f.expectCaller(user)
		f.expectEarlyCheck(false, 0)
		stub := f.expectDeletionOpened(user)
		f.expectDeletionCompleted()

		rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

		f.assertDeleted(t, rr, stub)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
	})

	t.Run("purge failure rolls back before session reads or DeleteUser without audit, logout tokens, or notice", func(t *testing.T) {
		f := newDeletionFixture(t)
		user := deletionUser(t)
		f.expectCaller(user)
		f.expectEarlyCheck(false, 0)
		purgeErr := errors.New("purge failed")
		stub := f.expectDeletionOpened(user)
		f.expectGuardReads(deletionTx, false)
		f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).
			Return(int64(0), purgeErr).Once()

		rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		require.ErrorIs(t, stub.BodyErr, purgeErr)
		f.database.AssertNotCalled(t, "GetUserSessionsByUserID", mock.Anything, mock.Anything, mock.Anything)
		f.database.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, f.jobs.jobs)
		assert.Empty(t, f.logoutTokens.sent)
	})

	t.Run("deadlock rerun resets remembered-browser count so only committing attempt is reported", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			secondCount int64
		}{
			{"second attempt deletes zero", 0},
			{"second attempt deletes one", 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newDeletionFixture(t)
				user := deletionUser(t)
				f.expectCaller(user)
				f.expectEarlyCheck(false, 0)

				stub := datamocks.ExpectRunInTransactionRerun(f.database, deletionTx)
				expectAdministratorsLock(f.database, deletionTx)
				expectAdministratorsLock(f.database, deletionTx)
				f.database.On("GetUserByIDForUpdate", mock.Anything, deletionTx, deletionUserID).Return(user, nil).Twice()
				f.expectGuardReads(deletionTx, false)
				f.expectGuardReads(deletionTx, false)
				f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(3), nil).Once()
				f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(tc.secondCount, nil).Once()
				f.database.On("GetUserSessionsByUserID", mock.Anything, deletionTx, deletionUserID).Return([]record.UserSession{}, nil).Twice()
				f.database.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, deletionTx, deletionUserID, mock.Anything).Return([]int64{}, nil).Twice()
				f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(nil).Twice()

				f.auditLogger.On("Log", mock.Anything, audit.EventDeletedOwnAccount, mock.Anything).Return().Once()
				if tc.secondCount > 0 {
					f.auditLogger.On("Log", mock.Anything, audit.EventRememberedBrowserForgotten, map[string]interface{}{
						"user_id":        deletionUserID,
						"reason":         audit.RememberedBrowserReasonAccountDeleted,
						"affected_count": tc.secondCount,
						"actor_source":   audit.RememberedBrowserActorSourceSelf,
						"logged_in_user": deletionSubject,
					}).Return().Once()
				}

				rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

				f.assertDeleted(t, rr, stub)
				if tc.secondCount == 0 {
					f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserForgotten, mock.Anything)
				}
			})
		}
	})

	t.Run("commit failure emits no audit events, logout tokens, or notice", func(t *testing.T) {
		f := newDeletionFixture(t)
		user := deletionUser(t)
		f.expectCaller(user)
		f.expectEarlyCheck(false, 0)
		commitErr := errors.New("commit failed")

		datamocks.ExpectRunInTransactionThenFail(f.database, deletionTx, commitErr)
		expectAdministratorsLock(f.database, deletionTx)
		f.database.On("GetUserByIDForUpdate", mock.Anything, deletionTx, deletionUserID).Return(user, nil).Once()
		f.expectGuardReads(deletionTx, false)
		f.database.On("DeleteRememberedBrowsersByUserID", mock.Anything, deletionTx, deletionUserID).Return(int64(2), nil).Once()
		f.expectDeletionTellsNoApp()
		f.database.On("DeleteUser", mock.Anything, deletionTx, deletionUserID).Return(nil).Once()

		rr := f.serve(deletionRequest(t, deletionSettings(), map[string]string{"password": deletionPassword}))

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, f.jobs.jobs)
		assert.Empty(t, f.logoutTokens.sent)
	})
}
