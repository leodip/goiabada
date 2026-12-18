package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	accounthandlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// The refusals of the account API: email, email verification, password, two-factor authentication
// and the logout request, served once with no language and once in pt-BR through
// assertRefusalLanguages (#559 decisions 1 and 2). The body that does not parse and the missing or
// malformed session and consent ids are an integrator's, and stay English. The phone save's own
// country check is a second line behind ValidatePhone, which refuses an unknown country first, so no
// request reaches it.

const accountRefusalSubject = "account-refusal-subject"

// accountRefusalRequest is a request to one account endpoint from accountRefusalSubject, under the
// settings the handler reads.
func accountRefusalRequest(t *testing.T, method, target string, body any, settings *record.Settings, acceptLanguage string) *http.Request {
	t.Helper()
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		require.NoError(t, err)
	}
	r := httptest.NewRequest(method, target, bytes.NewReader(encoded))
	r = r.WithContext(reqctx.WithSettings(r.Context(), settings))
	r = setTokenContextWithClaims(r, map[string]interface{}{"sub": accountRefusalSubject, "sid": logoutSid})
	return inRequestLanguage(r, acceptLanguage)
}

// accountRefusalUser is the caller's row, holding password.
func accountRefusalUser(t *testing.T, password string) *record.User {
	t.Helper()
	hash, err := passwordhash.Hash(password)
	require.NoError(t, err)
	return &record.User{ID: 42, Subject: accountRefusalSubject, Enabled: true, Email: "old@example.com", PasswordHash: hash}
}

// callerIs answers the caller's row, as many times as the handler reads it.
func callerIs(user *record.User) func(database *datamocks.Database) {
	return func(database *datamocks.Database) {
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).Return(user, nil)
	}
}

// serveAccount answers one request to the handler built over a database expecting what expect
// registers.
func serveAccount(method, target string, body any, settings *record.Settings, expect func(database *datamocks.Database),
	handler func(t *testing.T, database *datamocks.Database) http.Handler,
) func(*testing.T, string) *httptest.ResponseRecorder {
	return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
		database := datamocks.NewDatabase(t)
		if expect != nil {
			expect(database)
		}
		rr := httptest.NewRecorder()
		handler(t, database).ServeHTTP(rr, accountRefusalRequest(t, method, target, body, settings, acceptLanguage))
		return rr
	}
}

// TestAccountEmailAndPasswordRefusals_AreInTheRequestsLanguage covers the email change, the password
// change and the email verification's send and check.
func TestAccountEmailAndPasswordRefusals_AreInTheRequestsLanguage(t *testing.T) {
	const password = "C0rrect!Pass"
	smtpOn := &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}
	smtpOff := &record.Settings{}

	email := func(settings *record.Settings, body api.UpdateAccountEmailRequest, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveAccount(http.MethodPut, "/api/v1/account/email", body, settings, expect,
			func(t *testing.T, database *datamocks.Database) http.Handler {
				auditLogger := handlersmocks.NewAuditLogger(t)
				auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
				return HandleAccountEmailPut(handlersmocks.NewPageRenderer(t), database, accountvalidation.NewEmailValidator(database),
					accounthandlersmocks.NewEmailSender(t), auditLogger, unlimitedCredentials{}, testDataCipher, testAdminConsoleBaseURL)
			})
	}
	passwordChange := func(current, next string, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		body := api.UpdateAccountPasswordRequest{CurrentPassword: current, NewPassword: next}
		return serveAccount(http.MethodPut, "/api/v1/account/password", body, &record.Settings{PasswordPolicy: record.PasswordPolicyLow}, expect,
			func(t *testing.T, database *datamocks.Database) http.Handler {
				auditLogger := handlersmocks.NewAuditLogger(t)
				auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
				return HandleAccountPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger, unlimitedCredentials{},
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})
			})
	}
	send := func(settings *record.Settings, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveAccount(http.MethodPost, "/api/v1/account/email/verification/send", nil, settings, expect,
			func(t *testing.T, database *datamocks.Database) http.Handler {
				return HandleAccountEmailVerificationSendPost(handlersmocks.NewPageRenderer(t), database, accounthandlersmocks.NewEmailSender(t),
					handlersmocks.NewAuditLogger(t), testDataCipher, testAdminConsoleBaseURL)
			})
	}
	verify := func(settings *record.Settings, code string, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveAccount(http.MethodPost, "/api/v1/account/email/verification", api.VerifyAccountEmailRequest{VerificationCode: code}, settings, expect,
			func(t *testing.T, database *datamocks.Database) http.Handler {
				auditLogger := handlersmocks.NewAuditLogger(t)
				auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
				return HandleAccountEmailVerificationPost(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}))
			})
	}
	cancelPending := func(expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveAccount(http.MethodDelete, "/api/v1/account/email/pending", nil, smtpOn, expect,
			func(t *testing.T, database *datamocks.Database) http.Handler {
				auditLogger := handlersmocks.NewAuditLogger(t)
				auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
				return HandleAccountEmailPendingDelete(database, auditLogger)
			})
	}
	pendingCode := func(t *testing.T) *record.User {
		user := pendingCodeUser(t)
		user.Subject = accountRefusalSubject
		return user
	}

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "an email change with SMTP off",
			serve:      email(smtpOff, api.UpdateAccountEmailRequest{Email: "new@example.com", CurrentPassword: password}, nil),
			status:     http.StatusBadRequest,
			code:       "SMTP_NOT_ENABLED",
			english:    "SMTP is not enabled",
			portuguese: "O SMTP não está habilitado",
		},
		{
			name:       "an email change with no current password",
			serve:      email(smtpOn, api.UpdateAccountEmailRequest{Email: "new@example.com", CurrentPassword: ""}, nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "Current password is required.",
			portuguese: "A senha atual é obrigatória.",
		},
		{
			name:       "an email change with a wrong current password",
			serve:      email(smtpOn, api.UpdateAccountEmailRequest{Email: "new@example.com", CurrentPassword: "wrong"}, callerIs(accountRefusalUser(t, password))),
			status:     http.StatusBadRequest,
			code:       "AUTHENTICATION_FAILED",
			english:    "That password isn't right. Try again.",
			portuguese: "Essa senha não está correta. Tente novamente.",
		},
		{
			name: "an email change losing to a concurrent change",
			serve: email(smtpOn, api.UpdateAccountEmailRequest{Email: "new@example.com", CurrentPassword: password},
				func(database *datamocks.Database) {
					user := accountRefusalUser(t, password)
					callerIs(user)(database)
					database.On("TryStorePendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(42)}), int64(42),
						"old@example.com", false, user.PasswordHash, sql.NullString{}, []byte(nil), "new@example.com",
						mock.Anything, mock.Anything).
						Return(false, time.Time{}, nil).Once()
				}),
			status:     http.StatusConflict,
			code:       "CONCURRENT_UPDATE",
			english:    "The account was changed by another request after it was loaded. Nothing was saved: reload it and make the change again.",
			portuguese: "A conta foi alterada por outra requisição depois de ser carregada. Nada foi salvo: recarregue-a e faça a alteração novamente.",
		},
		{
			name:       "a password change with no current password",
			serve:      passwordChange("", "N3wP4ss!word", nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "Current password is required.",
			portuguese: "A senha atual é obrigatória.",
		},
		{
			name:       "a password change with no new password",
			serve:      passwordChange(password, "", nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "New password is required.",
			portuguese: "A nova senha é obrigatória.",
		},
		{
			name:       "a password change with a wrong current password",
			serve:      passwordChange("wrong", "N3wP4ss!word", callerIs(accountRefusalUser(t, password))),
			status:     http.StatusBadRequest,
			code:       "AUTHENTICATION_FAILED",
			english:    "That password isn't right. Try again.",
			portuguese: "Essa senha não está correta. Tente novamente.",
		},
		{
			name:       "a verification code sent with SMTP off",
			serve:      send(smtpOff, nil),
			status:     http.StatusBadRequest,
			code:       "SMTP_NOT_ENABLED",
			english:    "SMTP is not enabled",
			portuguese: "O SMTP não está habilitado",
		},
		{
			name: "a verification code send losing to an email change",
			serve: send(smtpOn, func(database *datamocks.Database) {
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).
					Return(&record.User{ID: 7, Subject: accountRefusalSubject, Email: "anyone@example.com"}, nil).Once()
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).
					Return(&record.User{ID: 7, Subject: accountRefusalSubject, Email: "elsewhere@example.com"}, nil).Once()
				database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "anyone@example.com",
					mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Once()
			}),
			status:     http.StatusConflict,
			code:       "CONCURRENT_UPDATE",
			english:    "The account was changed by another request while the code was being sent. Nothing was sent: try again.",
			portuguese: "A conta foi alterada por outra requisição enquanto o código era enviado. Nada foi enviado: tente novamente.",
		},
		{
			name:       "a verification code checked with SMTP off",
			serve:      verify(smtpOff, verificationCode, nil),
			status:     http.StatusBadRequest,
			code:       "SMTP_NOT_ENABLED",
			english:    "SMTP is not enabled",
			portuguese: "O SMTP não está habilitado",
		},
		{
			name: "a wrong verification code",
			serve: verify(smtpOn, "WRONG123", func(database *datamocks.Database) {
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).Return(pendingCode(t), nil).Once()
			}),
			status:     http.StatusBadRequest,
			code:       "INVALID_OR_EXPIRED_VERIFICATION_CODE",
			english:    "That code isn't right, or it has expired. Send a new one if you need to.",
			portuguese: "Esse código não está correto, ou expirou. Envie um novo, se precisar.",
		},
		{
			name: "a right verification code replaced before it was spent",
			serve: verify(smtpOn, verificationCode, func(database *datamocks.Database) {
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).Return(pendingCode(t), nil).Once()
				// The row read again holds another code, which a new send put there.
				replaced := pendingCode(t)
				anotherCode, err := testDataCipher.Encrypt("WXYZ5678")
				require.NoError(t, err)
				replaced.EmailVerificationCodeEncrypted = anotherCode
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).Return(replaced, nil).Once()
				database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", mock.Anything).
					Return(false, time.Time{}, nil).Once()
			}),
			status:     http.StatusBadRequest,
			code:       "INVALID_OR_EXPIRED_VERIFICATION_CODE",
			english:    "That code isn't right, or it has expired. Send a new one if you need to.",
			portuguese: "Esse código não está correto, ou expirou. Envie um novo, se precisar.",
		},
		{
			name: "a pending email change confirmation whose address another account took",
			serve: verify(smtpOn, verificationCode, func(database *datamocks.Database) {
				sealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "taken@example.com"))
				require.NoError(t, err)
				user := &record.User{
					ID:                             7,
					Subject:                        accountRefusalSubject,
					Enabled:                        true,
					Email:                          "old@example.com",
					EmailVerified:                  true,
					PendingEmail:                   sql.NullString{String: "taken@example.com", Valid: true},
					EmailVerificationCodeEncrypted: sealed,
					EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
				}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).Return(user, nil).Once()
				database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
					"old@example.com", true, "taken@example.com", sealed).Return(false, time.Time{}, data.ErrUniqueViolation).Once()
				database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
					"taken@example.com", sealed).Return(true, nil).Once()
			}),
			status:     http.StatusConflict,
			code:       "EMAIL_ALREADY_EXISTS",
			english:    "This email address is already registered",
			portuguese: "Este endereço de e-mail já está cadastrado",
		},
		{
			name: "a pending email cancel losing to a newer pending change",
			serve: cancelPending(func(database *datamocks.Database) {
				sealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "first@example.com"))
				require.NoError(t, err)
				otherSealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode("WXYZ5678", "second@example.com"))
				require.NoError(t, err)
				now := time.Now().UTC()
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).
					Return(&record.User{
						ID:                             7,
						Subject:                        accountRefusalSubject,
						Enabled:                        true,
						Email:                          "old@example.com",
						EmailVerified:                  true,
						PendingEmail:                   sql.NullString{String: "first@example.com", Valid: true},
						EmailVerificationCodeEncrypted: sealed,
						EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now, Valid: true},
					}, nil).Once()
				database.On("TryCancelPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
					"old@example.com", "first@example.com", sealed, mock.AnythingOfType("time.Time")).Return(false, time.Time{}, nil).Once()
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), accountRefusalSubject).
					Return(&record.User{
						ID:                             7,
						Subject:                        accountRefusalSubject,
						Enabled:                        true,
						Email:                          "old@example.com",
						EmailVerified:                  true,
						PendingEmail:                   sql.NullString{String: "second@example.com", Valid: true},
						EmailVerificationCodeEncrypted: otherSealed,
						EmailVerificationCodeIssuedAt:  sql.NullTime{Time: now, Valid: true},
					}, nil).Once()
			}),
			status:     http.StatusConflict,
			code:       "CONCURRENT_UPDATE",
			english:    "The account was changed by another request after it was loaded. Nothing was saved: reload it and make the change again.",
			portuguese: "A conta foi alterada por outra requisição depois de ser carregada. Nada foi salvo: recarregue-a e faça a alteração novamente.",
		},
	})
}

// TestAccountOTPRefusals_AreInTheRequestsLanguage covers the enrolment, enabling and disabling the
// authenticator, and the answers of an enable or a disable that lost to a concurrent change.
func TestAccountOTPRefusals_AreInTheRequestsLanguage(t *testing.T) {
	const password = "P4ss!word"
	settings := &record.Settings{AppName: "Goiabada"}

	enrollment := func(user *record.User) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveAccount(http.MethodGet, "/api/v1/account/otp/enrollment", nil, settings, callerIs(user),
			func(t *testing.T, database *datamocks.Database) http.Handler {
				return HandleAccountOTPEnrollmentGet(database, handlersmocks.NewOTPSecretGenerator(t), testDataCipher)
			})
	}
	put := func(body map[string]interface{}, user func(t *testing.T) *record.User) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			var expect func(database *datamocks.Database)
			if user != nil {
				expect = callerIs(user(t))
			}
			return serveAccount(http.MethodPut, "/api/v1/account/otp", body, settings, expect,
				func(t *testing.T, database *datamocks.Database) http.Handler {
					auditLogger := handlersmocks.NewAuditLogger(t)
					auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
					return HandleAccountOTPPut(database, auditLogger, unlimitedCredentials{}, testDataCipher, heldNotifier(t, &heldJobs{}), admitEveryClient, admitEveryClient)
				})(t, acceptLanguage)
		}
	}
	enrolling := func(t *testing.T) *record.User {
		user := otpTestUser(t, password)
		user.Subject = accountRefusalSubject
		return user
	}
	enrolled := func(t *testing.T) *record.User {
		user := accountRefusalUser(t, password)
		user.OTPEnabled = true
		return user
	}
	noEnrollment := func(t *testing.T) *record.User { return accountRefusalUser(t, password) }
	lostChange := func(current *record.User, wantEnabled bool) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			database := datamocks.NewDatabase(t)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(42)).Return(current, nil).Once()
			rr := httptest.NewRecorder()
			writeLostOTPChange(rr, inRequestLanguage(httptest.NewRequest(http.MethodPut, "/api/v1/account/otp", nil), acceptLanguage),
				database, 42, wantEnabled)
			return rr
		}
	}

	const alreadyEnabledEnglish = "OTP is already enabled"
	const alreadyEnabledPortuguese = "O OTP já está habilitado"
	const notEnabledEnglish = "User does not have OTP enabled"
	const notEnabledPortuguese = "O usuário não tem o OTP habilitado"
	const invalidCodeEnglish = "The code is 6 digits. Enter the one your authenticator app shows."
	const invalidCodePortuguese = "O código tem 6 dígitos. Digite o que o seu aplicativo autenticador mostra."

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "an enrolment with OTP already enabled",
			serve:      enrollment(enrolled(t)),
			status:     http.StatusBadRequest,
			code:       "OTP_ALREADY_ENABLED",
			english:    alreadyEnabledEnglish,
			portuguese: alreadyEnabledPortuguese,
		},
		{
			name:    "an enable naming a secretKey",
			serve:   put(map[string]interface{}{"enabled": true, "password": password, "secretKey": otpTestSecret}, nil),
			status:  http.StatusBadRequest,
			code:    "SECRET_KEY_NOT_ACCEPTED",
			english: "This endpoint no longer accepts a secretKey. Start an enrollment with GET /api/v1/account/otp/enrollment and submit only the code from your authenticator app.",
			portuguese: "Este endpoint não aceita mais um secretKey. Inicie um cadastro com GET /api/v1/account/otp/enrollment " +
				"e envie apenas o código do seu aplicativo autenticador.",
		},
		{
			name:       "a change with no password",
			serve:      put(map[string]interface{}{"enabled": false, "password": ""}, noEnrollment),
			status:     http.StatusBadRequest,
			code:       "AUTHENTICATION_FAILED",
			english:    "That password isn't right. Try again.",
			portuguese: "Essa senha não está correta. Tente novamente.",
		},
		{
			name:       "a change with a wrong password",
			serve:      put(map[string]interface{}{"enabled": false, "password": "wrong"}, noEnrollment),
			status:     http.StatusBadRequest,
			code:       "AUTHENTICATION_FAILED",
			english:    "That password isn't right. Try again.",
			portuguese: "Essa senha não está correta. Tente novamente.",
		},
		{
			name:       "an enable with OTP already enabled",
			serve:      put(map[string]interface{}{"enabled": true, "password": password, "otpCode": "123456"}, enrolled),
			status:     http.StatusBadRequest,
			code:       "OTP_ALREADY_ENABLED",
			english:    alreadyEnabledEnglish,
			portuguese: alreadyEnabledPortuguese,
		},
		{
			name:       "an enable with no code",
			serve:      put(map[string]interface{}{"enabled": true, "password": password, "otpCode": " "}, enrolling),
			status:     http.StatusBadRequest,
			code:       "OTP_CODE_REQUIRED",
			english:    "Enter the 6-digit code from your authenticator app.",
			portuguese: "Digite o código de 6 dígitos do seu aplicativo autenticador.",
		},
		{
			name:       "an enable with a code of five digits",
			serve:      put(map[string]interface{}{"enabled": true, "password": password, "otpCode": "12345"}, enrolling),
			status:     http.StatusBadRequest,
			code:       "INVALID_OTP_CODE",
			english:    invalidCodeEnglish,
			portuguese: invalidCodePortuguese,
		},
		{
			name:       "an enable with a code that is not digits",
			serve:      put(map[string]interface{}{"enabled": true, "password": password, "otpCode": "12345a"}, enrolling),
			status:     http.StatusBadRequest,
			code:       "INVALID_OTP_CODE",
			english:    invalidCodeEnglish,
			portuguese: invalidCodePortuguese,
		},
		{
			name:    "an enable with no enrolment pending",
			serve:   put(map[string]interface{}{"enabled": true, "password": password, "otpCode": "123456"}, noEnrollment),
			status:  http.StatusBadRequest,
			code:    "OTP_ENROLLMENT_NOT_PENDING",
			english: "No OTP enrollment is pending, or the one you started has expired. Request a new one with GET /api/v1/account/otp/enrollment and try again.",
			portuguese: "Nenhum cadastro de OTP está pendente, ou o que você iniciou expirou. Solicite um novo com " +
				"GET /api/v1/account/otp/enrollment e tente novamente.",
		},
		{
			name: "an enable with a wrong code",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				return put(map[string]interface{}{"enabled": true, "password": password, "otpCode": wrongButWellFormedCode(t)}, enrolling)(t, acceptLanguage)
			},
			status: http.StatusBadRequest,
			code:   "INVALID_OTP_CODE",
			english: "That code isn't right. Codes change every 30 seconds, so enter the one your app shows now. " +
				"If your codes keep being refused, check that your device sets its date and time automatically.",
			portuguese: "Esse código não está correto. Os códigos mudam a cada 30 segundos, então digite o que o aplicativo mostra agora. " +
				"Se os seus códigos continuarem sendo recusados, verifique se o seu dispositivo define a data e a hora automaticamente.",
		},
		{
			name:       "a disable with OTP not enabled",
			serve:      put(map[string]interface{}{"enabled": false, "password": password}, noEnrollment),
			status:     http.StatusBadRequest,
			code:       "OTP_NOT_ENABLED",
			english:    notEnabledEnglish,
			portuguese: notEnabledPortuguese,
		},
		{
			name:       "an enable that lost to another enable",
			serve:      lostChange(&record.User{ID: 42, OTPEnabled: true}, true),
			status:     http.StatusBadRequest,
			code:       "OTP_ALREADY_ENABLED",
			english:    alreadyEnabledEnglish,
			portuguese: alreadyEnabledPortuguese,
		},
		{
			name:       "a disable that lost to another disable",
			serve:      lostChange(&record.User{ID: 42, OTPEnabled: false}, false),
			status:     http.StatusBadRequest,
			code:       "OTP_NOT_ENABLED",
			english:    notEnabledEnglish,
			portuguese: notEnabledPortuguese,
		},
		{
			name:       "a change that lost to a change it cannot account for",
			serve:      lostChange(&record.User{ID: 42, OTPEnabled: true}, false),
			status:     http.StatusConflict,
			code:       "CONCURRENT_UPDATE",
			english:    "The account was changed by another request after it was loaded. Nothing was saved: reload it and make the change again.",
			portuguese: "A conta foi alterada por outra requisição depois de ser carregada. Nada foi salvo: recarregue-a e faça a alteração novamente.",
		},
	})
}

// TestAccountLogoutRefusals_AreInTheRequestsLanguage covers the logout request's parameters, which
// decision 1 translates although only a hand-made request sends them wrong.
func TestAccountLogoutRefusals_AreInTheRequestsLanguage(t *testing.T) {
	settings := &record.Settings{Issuer: "https://auth.example.com"}
	logout := func(postLogout, clientIdentifier string, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		body := api.AccountLogoutRequest{PostLogoutRedirectURI: postLogout, ClientIdentifier: clientIdentifier}
		return serveAccount(http.MethodPost, "/api/v1/account/logout-request", body, settings, expect,
			func(t *testing.T, database *datamocks.Database) http.Handler {
				return HandleAccountLogoutRequestPost(database, testDataCipher, testBaseURL)
			})
	}

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "no post-logout redirect URI",
			serve:      logout("", logoutClientIdent, nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri is required",
			portuguese: "postLogoutRedirectUri é obrigatório",
		},
		{
			name: "a client identifier naming no client",
			serve: logout(logoutPostLogoutURI, logoutClientIdent, func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), logoutClientIdent).Return(nil, nil).Once()
			}),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "Invalid client identifier",
			portuguese: "Identificador de cliente inválido",
		},
		{
			name: "a sign-out redirect URI no client holds",
			serve: logout(logoutPostLogoutURI, "", func(database *datamocks.Database) {
				database.On("GetClientsByPostLogoutRedirectURI", mock.Anything, (*sql.Tx)(nil), logoutPostLogoutURI).
					Return([]record.Client{}, nil).Once()
			}),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "Unable to resolve client from postLogoutRedirectUri; supply clientIdentifier.",
			portuguese: "Não foi possível identificar o cliente a partir do postLogoutRedirectUri; informe o clientIdentifier.",
		},
		{
			name: "a sign-out redirect URI the client does not hold",
			serve: logout(logoutPostLogoutURI, logoutClientIdent, func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), logoutClientIdent).
					Return(&record.Client{ID: 7, ClientIdentifier: logoutClientIdent}, nil).Once()
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
			}),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri is not registered for the client",
			portuguese: "O postLogoutRedirectUri não está registrado para o cliente",
		},
		// The two rules /auth/logout applies to a target before it redirects, so a caller is never
		// handed a sign-out URL that cannot take the user back. Both run before the client is
		// resolved, by identifier or by URI, so the expectations are nil: the strict mock fails
		// the row on any query (#590 decision 13).
		{
			name:       "a plain-http redirect URI off loopback, with a client identifier",
			serve:      logout("http://app.example.com/after-logout", logoutClientIdent, nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost)",
			portuguese: "O postLogoutRedirectUri não pode usar http simples em um host que não seja a interface de loopback (127.0.0.1, [::1] ou localhost)",
		},
		{
			name:       "a plain-HTTP redirect URI off loopback, resolved by URI",
			serve:      logout("HTTP://localhost.attacker.example/after-logout", "", nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost)",
			portuguese: "O postLogoutRedirectUri não pode usar http simples em um host que não seja a interface de loopback (127.0.0.1, [::1] ou localhost)",
		},
		{
			name:       "a scheme-relative redirect URI, with a client identifier",
			serve:      logout("//app.example.com/after-logout", logoutClientIdent, nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host)",
			portuguese: "O postLogoutRedirectUri precisa ser uma URI absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host)",
		},
		{
			name:       "a redirect URI with a fragment, resolved by URI",
			serve:      logout("https://app.example.com/after-logout#frag", "", nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host)",
			portuguese: "O postLogoutRedirectUri precisa ser uma URI absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host)",
		},
		{
			// The http rule is the absolute-URI rule's successor, not its replacement: a hostless
			// http URI fails the absolute-URI rule first and is named for that.
			name:       "a hostless http redirect URI",
			serve:      logout("http:///after-logout", logoutClientIdent, nil),
			status:     http.StatusBadRequest,
			code:       "VALIDATION_ERROR",
			english:    "postLogoutRedirectUri must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host)",
			portuguese: "O postLogoutRedirectUri precisa ser uma URI absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host)",
		},
	})
}
