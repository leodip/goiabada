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

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// unusedRenderer satisfies the ErrorRenderer the limiter's constructor takes. The API reject
// class writes JSON and never renders, so a call here is a wiring defect rather than an
// outcome to assert on.
type unusedRenderer struct{ t *testing.T }

func (u unusedRenderer) RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string,
	templateName string, data map[string]interface{}) error {

	u.t.Errorf("the API reject class rendered %s instead of writing JSON", templateName)
	return nil
}

func (u unusedRenderer) InternalServerError(w http.ResponseWriter, r *http.Request, err error) {
	u.t.Errorf("the API reject class rendered the error page instead of writing JSON: %v", err)
}

// verificationEnv is one handler wired to its limiter the way routes.go wires them, plus the
// user row the database hands back. The row is shared rather than rebuilt per request
// because the handler mutates it on success, exactly as the real row is mutated: a case
// driving repeated verifications resets it, which in production is a fresh code each time.
type verificationEnv struct {
	handler  http.Handler
	database *datamocks.Database
	user     *record.User
}

const (
	verificationSubject = "33333333-3333-3333-3333-333333333333"
	verificationCode    = "ABCD1234"
)

// newVerificationEnv builds the handler behind a live, enabled middleware.RateLimiter.
//
// Through the middleware rather than called directly, and that is the point of this seam:
// the reservation the handler converts is placed by the limiter and lives in the request
// context, so a handler invoked on a bare request has nothing to convert and
// RecordCredentialFailure is a no-op. A case written that way passes while proving nothing
// (#219).
func newVerificationEnv(t *testing.T) *verificationEnv {
	t.Helper()

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	encrypted, err := testDataCipher.Encrypt(verificationCode)
	require.NoError(t, err)

	user := &record.User{
		ID:                             7,
		Enabled:                        true,
		Email:                          "someone@example.com",
		EmailVerificationCodeEncrypted: encrypted,
		EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
	}

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Maybe()
	database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", mock.Anything).
		Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Maybe()
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

	rateLimiter := middleware.NewRateLimiter(nil, unusedRenderer{t}, nil, nil, true, nil, metrics.NewRegistry())
	handler := HandleAccountEmailVerificationPost(database, auditLogger, rateLimiter, testDataCipher, heldNotifier(t, &heldJobs{}))

	return &verificationEnv{
		handler:  rateLimiter.LimitEmailVerification(handler),
		database: database,
		user:     user,
	}
}

// reset puts the row back to "a code was sent and is still pending", which the handler
// clears on a successful verification.
func (e *verificationEnv) reset(t *testing.T) {
	t.Helper()
	encrypted, err := testDataCipher.Encrypt(verificationCode)
	require.NoError(t, err)
	e.user.EmailVerified = false
	e.user.EmailVerificationCodeEncrypted = encrypted
	e.user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
}

// post submits one verification attempt and reports the status.
func (e *verificationEnv) post(t *testing.T, submitted string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(api.VerifyAccountEmailRequest{VerificationCode: submitted})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.7:5000"
	// The handler reads SMTPEnabled straight off the context and panics on the type
	// assertion without it, and middleware.Settings puts it there in production.
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true})
	req = setTokenContextWithClaims(req.WithContext(ctx),
		map[string]interface{}{"sub": verificationSubject})

	rr := httptest.NewRecorder()
	e.handler.ServeHTTP(rr, req)
	return rr
}

// TestHandleAccountEmailVerificationPost_SpendsTheLimiterBudgetOnFailuresOnly is seam 2
// for the email verification check. The budget itself is pinned at seam 1 in authserver/internal/middleware;
// what is new here is the wiring, that a wrong code reaches the counter at all and that a
// right one does not.
func TestHandleAccountEmailVerificationPost_SpendsTheLimiterBudgetOnFailuresOnly(t *testing.T) {
	const budget = 5 // failures per 15 minutes per token subject

	t.Run("wrong codes fill the budget and the next attempt is refused", func(t *testing.T) {
		env := newVerificationEnv(t)
		for i := 0; i < budget; i++ {
			rr := env.post(t, "ZZZZ9999")
			assert.Equal(t, http.StatusBadRequest, rr.Code, "attempt %d should reach the handler", i+1)
		}

		rr := env.post(t, "ZZZZ9999")
		assert.Equal(t, http.StatusTooManyRequests, rr.Code,
			"attempt %d should be refused by the limiter", budget+1)

		var body api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "TOO_MANY_REQUESTS", body.ErrorCode)

		// The refused request never reached the handler, so it never looked the account
		// up: 5 lookups for 6 attempts.
		env.database.AssertNumberOfCalls(t, "GetUserBySubject", budget)
	})

	t.Run("a correct code spends nothing", func(t *testing.T) {
		env := newVerificationEnv(t)
		// Well past the budget. A tier that counted every request would refuse the sixth,
		// which is a user locked out of verifying their own address by verifying it.
		for i := 0; i < budget*2; i++ {
			env.reset(t)
			assert.Equal(t, http.StatusOK, env.post(t, verificationCode).Code,
				"verification %d should succeed", i+1)
		}
		// And the whole budget is still there.
		env.reset(t)
		for i := 0; i < budget; i++ {
			assert.Equal(t, http.StatusBadRequest, env.post(t, "ZZZZ9999").Code,
				"failure %d should still reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, env.post(t, "ZZZZ9999").Code)
	})
}

// TestHandleAccountEmailVerificationPost_CodeComparison pins what the move from
// strings.EqualFold to subtle.ConstantTimeCompare kept and what it narrowed.
//
// Kept: a code submitted in the wrong case still verifies, which the single-case alphabet
// relies on. Narrowed: an empty submission no longer verifies against a stored code that
// failed to decrypt, which EqualFold("", "") accepted (#219).
func TestHandleAccountEmailVerificationPost_CodeComparison(t *testing.T) {
	t.Run("a lowercase submission still verifies", func(t *testing.T) {
		env := newVerificationEnv(t)
		rr := env.post(t, strings.ToLower(verificationCode))
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.True(t, env.user.EmailVerified, "the address should have been verified")
	})

	t.Run("surrounding whitespace still verifies", func(t *testing.T) {
		env := newVerificationEnv(t)
		assert.Equal(t, http.StatusOK, env.post(t, "  "+verificationCode+"\t").Code)
	})

	t.Run("an empty submission is refused when the stored code cannot be decrypted", func(t *testing.T) {
		env := newVerificationEnv(t)
		// A ciphertext this process cannot read, with a code issued a moment ago: the
		// shape a data-key rotation leaves behind. The stored code decrypts to "", and an
		// empty submission compared with EqualFold matched it, so the two checks behind
		// the comparison were the only thing left refusing the request, and both pass here.
		env.user.EmailVerificationCodeEncrypted = []byte("not a ciphertext this key can read")
		env.user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

		rr := env.post(t, "")
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.False(t, env.user.EmailVerified, "an empty code must never verify an address")
	})

	t.Run("an empty submission is refused against a readable stored code", func(t *testing.T) {
		env := newVerificationEnv(t)
		assert.Equal(t, http.StatusBadRequest, env.post(t, "").Code)
		assert.False(t, env.user.EmailVerified)
	})
}

// The emailed verification link points at the admin console base URL the handler was handed,
// not at the configured one (#434).
func TestHandleAccountEmailVerificationSendPost_LinksToTheAdminConsoleItWasHanded(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
		testDataCipher, testAdminConsoleBaseURL)

	user := &record.User{ID: 7, Subject: verificationSubject, Email: "someone@example.com"}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil)
	database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com",
		mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
	var emailed emailtemplate.Values
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Run(func(args mock.Arguments) {
			emailed = args.Get(2).(emailtemplate.Values)
		}).Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil)
	emailSender.On("SendEmail", mock.Anything, emaildelivery.SMTPConfig{Host: "smtp.example.com"}, mock.Anything).Return(emaildelivery.SendResult{}, nil)
	auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}))
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, "https://admin.test/account/email-verification", emailed.Link)
	// The user has no name, so the email greets them by their address, and it says the code lasts
	// five minutes (#818 decisions 4 and 15).
	assert.Equal(t, "someone@example.com", emailed.Name)
	assert.Equal(t, 5*time.Minute, emailed.Expiry)
	assert.NotEmpty(t, emailed.Code)
}

// The verification email is written in the user's page language, else their Language and region,
// else English, subject and body alike: the request's own language, the console's page, plays no
// part (#631).
func TestHandleAccountEmailVerificationSendPost_IsWrittenInTheRecipientsLanguage(t *testing.T) {
	for _, tc := range []struct {
		name         string
		pageLanguage string
		locale       string
		renderLocale string
	}{
		{"a user who chose Portuguese, over a French locale", "pt-BR", "fr", "pt-BR"},
		{"a user on Automatic, with a French locale", "", "fr", "fr"},
		{"a user on Automatic with no locale", "", "", "en"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			database := datamocks.NewDatabase(t)
			emailSender := accounthandlersmocks.NewEmailSender(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
				testDataCipher, testAdminConsoleBaseURL)

			user := &record.User{ID: 7, Subject: verificationSubject, Email: "someone@example.com",
				PageLanguage: tc.pageLanguage, Locale: tc.locale}
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil)
			database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com",
				mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
			var renderLocale string
			pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
				Run(func(args mock.Arguments) {
					renderLocale = i18n.LocaleTag(args.Get(0).(*http.Request).Context())
				}).Return(emailtemplate.Message{Subject: "the rendered subject", HTML: "<p>x</p>"}, nil)
			var sent *emaildelivery.SendEmailInput
			emailSender.On("SendEmail", mock.Anything, emaildelivery.SMTPConfig{Host: "smtp.example.com"}, mock.Anything).
				Run(func(args mock.Arguments) {
					sent = args.Get(2).(*emaildelivery.SendEmailInput)
				}).Return(emaildelivery.SendResult{}, nil)
			auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return()

			// The console asks in its page's language, German here, which loses to the recipient's.
			req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
			req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
			ctx := i18n.WithLocale(req.Context(), true, "de")
			ctx = reqctx.WithSettings(ctx, &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"})
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, sent)
			assert.Equal(t, "the rendered subject", sent.Subject, "the subject is the rendered email's")
			assert.Equal(t, tc.renderLocale, renderLocale, "the email is rendered in the recipient's language")
		})
	}
}

// TestHandleAccountEmailVerificationPost_KeepsTheIssuedAt is the verify's half of the resend
// cooldown's bound: a verified code is spent, and its issued-at stays for the cooldown to read,
// so verifying an address the caller holds does not let the next send, to whatever address they
// change to, go out at once (#404).
func TestHandleAccountEmailVerificationPost_KeepsTheIssuedAt(t *testing.T) {
	env := newVerificationEnv(t)
	issuedAt := env.user.EmailVerificationCodeIssuedAt

	require.Equal(t, http.StatusOK, env.post(t, verificationCode).Code)

	assert.True(t, env.user.EmailVerified)
	assert.Nil(t, env.user.EmailVerificationCodeEncrypted, "the verified code is spent")
	assert.Equal(t, issuedAt, env.user.EmailVerificationCodeIssuedAt, "the issued-at stays for the resend cooldown")
}

// TestHandleAccountEmailVerificationSendPost_TheCooldownIsTheAccounts is the resend
// cooldown's bound (#404): one code per five minutes, the code's own lifetime, read from when a
// code was last issued whether or not that code is still pending. An email change and a verification both clear the code and keep the issued-at,
// so neither reopens a send; before, either cleared both, and setting an address, changing away
// and back again had a code mailed to it on every cycle, to any address the caller named.
func TestHandleAccountEmailVerificationSendPost_TheCooldownIsTheAccounts(t *testing.T) {
	pending, err := testDataCipher.Encrypt(verificationCode)
	require.NoError(t, err)

	send := func(t *testing.T, user *record.User, database *datamocks.Database, pageRenderer *handlersmocks.PageRenderer,
		emailSender *accounthandlersmocks.EmailSender, auditLogger *handlersmocks.AuditLogger) api.AccountEmailVerificationSendResponse {
		t.Helper()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
		req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}))
		rr := httptest.NewRecorder()
		HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
			testDataCipher, testAdminConsoleBaseURL).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.AccountEmailVerificationSendResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		return resp
	}

	for _, tc := range []struct {
		name string
		code []byte
	}{
		{"a code still pending", pending},
		{"no code pending, as an email change or a verification leaves it", nil},
	} {
		t.Run("a code issued two minutes ago refuses the send, with "+tc.name, func(t *testing.T) {
			// Past the minute the cooldown used to be, so this is the five minutes refusing.
			before := time.Now().UTC()
			user := &record.User{ID: 7, Subject: verificationSubject, Email: "anyone@example.com",
				EmailVerificationCodeEncrypted: tc.code,
				EmailVerificationCodeIssuedAt:  sql.NullTime{Time: before.Add(-2 * time.Minute), Valid: true}}

			// The renderer, the sender and the logger expect nothing, so a send fails the case.
			database := datamocks.NewDatabase(t)
			resp := send(t, user, database, handlersmocks.NewPageRenderer(t), accounthandlersmocks.NewEmailSender(t),
				handlersmocks.NewAuditLogger(t))
			database.AssertNotCalled(t, "TryStoreEmailVerificationCode", mock.Anything, mock.Anything, mock.Anything,
				mock.Anything, mock.Anything, mock.Anything, mock.Anything)

			assert.True(t, resp.TooManyRequests)
			assertWaitLeft(t, resp.WaitInSeconds, 180, before, "the wait is what is left of the five minutes")
			assert.False(t, resp.EmailVerificationSent)
		})
	}

	t.Run("a code issued over five minutes ago, none pending, lets the send through", func(t *testing.T) {
		user := &record.User{ID: 7, Subject: verificationSubject, Email: "anyone@example.com",
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC().Add(-5*time.Minute - time.Second), Valid: true}}
		pageRenderer := handlersmocks.NewPageRenderer(t)
		emailSender := accounthandlersmocks.NewEmailSender(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
			Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil).Once()
		emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).Return(emaildelivery.SendResult{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return().Once()
		database := datamocks.NewDatabase(t)
		database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "anyone@example.com",
			mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Once()

		resp := send(t, user, database, pageRenderer, emailSender, auditLogger)

		assert.True(t, resp.EmailVerificationSent)
		assert.False(t, resp.TooManyRequests)
	})
}

// sendVerification drives one send through the handler on database and returns the response.
func sendVerification(t *testing.T, database *datamocks.Database, pageRenderer *handlersmocks.PageRenderer,
	emailSender *accounthandlersmocks.EmailSender, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}))
	rr := httptest.NewRecorder()
	HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
		testDataCipher, testAdminConsoleBaseURL).ServeHTTP(rr, req)
	return rr
}

// TestHandleAccountEmailVerificationSendPost_ClaimsTheCodeInOneConditionalWrite is the
// cooldown under concurrency (#404). The check the handler reads first cannot bound concurrent
// sends, which all read the same old issued-at; the write decides. It is keyed on the address
// the mail goes to, its cutoff is exactly one code lifetime before the issued-at it stores, and
// what it stores is the code the mail carries, encrypted.
func TestHandleAccountEmailVerificationSendPost_ClaimsTheCodeInOneConditionalWrite(t *testing.T) {
	database := datamocks.NewDatabase(t)
	pageRenderer := handlersmocks.NewPageRenderer(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	user := &record.User{ID: 7, Subject: verificationSubject, Email: "anyone@example.com"}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	var stored []byte
	var issuedAt, issuedNotAfter time.Time
	database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "anyone@example.com",
		mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			stored = args.Get(4).([]byte)
			issuedAt = args.Get(5).(time.Time)
			issuedNotAfter = args.Get(6).(time.Time)
		}).Return(true, nil).Once()
	var mailedCode string
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Run(func(args mock.Arguments) {
			mailedCode = args.Get(2).(emailtemplate.Values).Code
		}).Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil).Once()
	emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).Return(emaildelivery.SendResult{}, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return().Once()

	before := time.Now().UTC()
	rr := sendVerification(t, database, pageRenderer, emailSender, auditLogger)
	after := time.Now().UTC()

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	// Allow a wall-clock step of up to a minute either way (#872); the lifetime below is exact.
	assert.WithinRange(t, issuedAt, before.Add(-time.Minute), after.Add(time.Minute), "the code is stamped during the request")
	assert.Equal(t, issuedAt.Add(-5*time.Minute), issuedNotAfter, "the cutoff is one code lifetime before the issue")
	decrypted, err := testDataCipher.Decrypt(stored)
	require.NoError(t, err)
	require.NotEmpty(t, mailedCode)
	assert.Equal(t, mailedCode, decrypted, "the code stored is the code mailed")
}

// assertWaitLeft holds a cooldown answer to the seconds left of a wait that was full seconds long
// at from, read by the handler between from and now and rounded up, allowing up to a minute of
// wall-clock step either way (#872).
func assertWaitLeft(t *testing.T, got, full int, from time.Time, msg string) {
	t.Helper()
	const wallClockSlack = 60
	elapsed := max(0, int(time.Since(from)/time.Second))
	assert.GreaterOrEqual(t, got, full-elapsed-wallClockSlack, msg)
	assert.LessOrEqual(t, got, full+wallClockSlack, msg)
}

// TestHandleAccountEmailVerificationSendPost_ALostClaimSendsNothing is the other side of
// the claim: a send whose write matched no row mails nothing and answers what the row says now,
// read again. A concurrent send that claimed the code leaves a cooldown, a verification leaves
// the address verified, and an email change leaves neither, which is a 409 (#404).
func TestHandleAccountEmailVerificationSendPost_ALostClaimSendsNothing(t *testing.T) {
	claimedAt := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		reread *record.User
		check  func(t *testing.T, rr *httptest.ResponseRecorder)
	}{
		{
			name: "a concurrent send claimed the code",
			reread: &record.User{ID: 7, Subject: verificationSubject, Email: "anyone@example.com",
				EmailVerificationCodeIssuedAt: sql.NullTime{Time: claimedAt, Valid: true}},
			check: func(t *testing.T, rr *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				var resp api.AccountEmailVerificationSendResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.True(t, resp.TooManyRequests)
				assertWaitLeft(t, resp.WaitInSeconds, 300, claimedAt, "the whole five minutes, less the time since the claim")
				assert.False(t, resp.EmailVerificationSent)
			},
		},
		{
			name:   "a concurrent verification verified the address",
			reread: &record.User{ID: 7, Subject: verificationSubject, Email: "anyone@example.com", EmailVerified: true},
			check: func(t *testing.T, rr *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				var resp api.AccountEmailVerificationSendResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.True(t, resp.EmailVerified)
				assert.False(t, resp.EmailVerificationSent)
			},
		},
		{
			name:   "a concurrent email change moved the address",
			reread: &record.User{ID: 7, Subject: verificationSubject, Email: "elsewhere@example.com"},
			check: func(t *testing.T, rr *httptest.ResponseRecorder) {
				require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
				var body map[string]string
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			first := &record.User{ID: 7, Subject: verificationSubject, Email: "anyone@example.com"}
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(first, nil).Once()
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(tc.reread, nil).Once()
			database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "anyone@example.com",
				mock.Anything, mock.Anything, mock.Anything).Return(false, nil).Once()

			// The renderer, the sender and the logger expect nothing, so a mail or an audit entry
			// fails the case.
			rr := sendVerification(t, database, handlersmocks.NewPageRenderer(t), accounthandlersmocks.NewEmailSender(t),
				handlersmocks.NewAuditLogger(t))

			tc.check(t, rr)
		})
	}
}

// verifyDirect submits a code to the verification handler with no limiter in front, so the
// recorder counts what the handler itself charges.
func verifyDirect(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger,
	credentials CredentialFailureRecorder, submitted string) *httptest.ResponseRecorder {
	t.Helper()
	return verifyDirectUnder(t, testDataCipher, database, auditLogger, credentials, submitted)
}

// pendingCodeUser is an account holding someone@example.com, unverified, with verificationCode
// pending and issued a moment ago.
func pendingCodeUser(t *testing.T) *record.User {
	t.Helper()
	encrypted, err := testDataCipher.Encrypt(verificationCode)
	require.NoError(t, err)
	return &record.User{ID: 7, Subject: verificationSubject, Enabled: true, Email: "someone@example.com",
		EmailVerificationCodeEncrypted: encrypted,
		EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true}}
}

// TestHandleAccountEmailVerificationPost_VerifiesThroughTheConditionalWrite is the verify's
// write (#404): conditional on the address read and on the exact ciphertext the handler
// decrypted and compared, so the code that was checked is the code spent, and narrow, so
// nothing else of the row the request loaded is written back.
func TestHandleAccountEmailVerificationPost_VerifiesThroughTheConditionalWrite(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := pendingCodeUser(t)
	compared := user.EmailVerificationCodeEncrypted
	persistedUpdatedAt := time.Date(2026, 12, 3, 15, 10, 0, 222333000, time.UTC)
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", compared).
		Return(true, persistedUpdatedAt, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything).Return().Once()
	credentials := &countingCredentials{}

	rr := verifyDirect(t, database, auditLogger, credentials, verificationCode)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.UpdateUserResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.True(t, resp.User.EmailVerified)
	require.NotNil(t, resp.User.UpdatedAt)
	assert.True(t, persistedUpdatedAt.Equal(*resp.User.UpdatedAt), "response updatedAt must match the persisted timestamp")
	assert.Equal(t, 0, credentials.failures)
	database.AssertNotCalled(t, "UpdateUser", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleAccountEmailVerificationPost_ALostWriteIsNotAGuess covers the verify whose
// conditional write matched no row after the code compared right (#404). A twin submission that
// verified first is answered as that one was; a code a new send or an email change replaced is
// invalid. Neither was a guess, so neither spends the failure budget, and neither writes an
// audit entry: the twin already wrote the verification's.
func TestHandleAccountEmailVerificationPost_ALostWriteIsNotAGuess(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reread     func(user *record.User) *record.User
		wantStatus int
	}{
		{
			name: "a twin submission verified the address first",
			reread: func(user *record.User) *record.User {
				return &record.User{ID: 7, Subject: verificationSubject, Email: user.Email, EmailVerified: true}
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "a new send replaced the code",
			reread: func(user *record.User) *record.User {
				replaced := *user
				replaced.EmailVerificationCodeEncrypted = []byte("another code's ciphertext")
				return &replaced
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "an email change moved the address, verified meanwhile",
			reread: func(user *record.User) *record.User {
				return &record.User{ID: 7, Subject: verificationSubject, Email: "elsewhere@example.com", EmailVerified: true}
			},
			wantStatus: http.StatusBadRequest,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			user := pendingCodeUser(t)
			reread := tc.reread(user)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(reread, nil).Once()
			database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", mock.Anything).
				Return(false, time.Time{}, nil).Once()
			credentials := &countingCredentials{}

			// The logger expects nothing, so an audit entry of either kind fails the case.
			rr := verifyDirect(t, database, handlersmocks.NewAuditLogger(t), credentials, verificationCode)

			require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			if tc.wantStatus == http.StatusOK {
				var resp api.UpdateUserResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.True(t, resp.User.EmailVerified)
			} else {
				var body map[string]string
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", body["error_code"])
			}
			assert.Equal(t, 0, credentials.failures, "a right code that lost the row is not a guess")
		})
	}
}

// verifyDirectUnder is verifyDirect by a server holding dataCipher.
func verifyDirectUnder(t *testing.T, dataCipher *encryption.DataCipher, database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger, credentials CredentialFailureRecorder, submitted string) *httptest.ResponseRecorder {
	t.Helper()
	return verifyDirectWithNotifier(t, dataCipher, database, auditLogger, credentials, heldNotifier(t, &heldJobs{}), submitted)
}

// verifyDirectWithNotifier submits a code to HandleAccountEmailVerificationPost with an explicit
// AccountNotifier so tests can observe whether the email-changed notice was sent.
func verifyDirectWithNotifier(t *testing.T, dataCipher *encryption.DataCipher, database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger, credentials CredentialFailureRecorder, notifier AccountNotifier,
	submitted string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(api.VerifyAccountEmailRequest{VerificationCode: submitted})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification", bytes.NewReader(body))
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{
		SMTPEnabled:   true,
		SMTPHost:      "smtp.example.com",
		SMTPPort:      587,
		SMTPFromEmail: "noreply@example.com",
	})
	req = setTokenContextWithClaims(req.WithContext(ctx), map[string]interface{}{"sub": verificationSubject})
	rr := httptest.NewRecorder()
	HandleAccountEmailVerificationPost(database, auditLogger, credentials, dataCipher, notifier).ServeHTTP(rr, req)
	return rr
}

// recordingAccountNotifier captures every AccountNotifier.Send call so unit tests can assert
// exact notice delivery (or its absence).
type recordedNotice struct {
	notice accountnotice.Notice
	to     accountnotice.Recipient
}

type recordingAccountNotifier struct {
	sent []recordedNotice
}

func (n *recordingAccountNotifier) Send(_ *http.Request, notice accountnotice.Notice, to accountnotice.Recipient) {
	n.sent = append(n.sent, recordedNotice{notice: notice, to: to})
}

// A verification whose pending code a re-encryption sealed again between the handler's comparison
// and its write still verifies: the write that missed on the bytes compared is made once more with
// the bytes the row now holds, since the row still has the address and a pending code that opens
// to the code just compared. Nothing about it was a guess, so it spends no failure budget, and it
// records the verification once (#492 decision 11).
func TestHandleAccountEmailVerificationPost_ACodeSealedAgainBeforeTheWriteStillVerifies(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	user := pendingCodeUser(t) // sealed under the previous key
	compared := user.EmailVerificationCodeEncrypted
	resealedRow := *user
	resealed, err := currentKeyOnlyCipher.Encrypt(verificationCode)
	require.NoError(t, err)
	resealedRow.EmailVerificationCodeEncrypted = resealed

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", compared).
		Return(false, time.Time{}, nil).Once()
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(&resealedRow, nil).Once()
	database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", resealed).
		Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything).Return().Once()
	credentials := &countingCredentials{}

	rr := verifyDirectUnder(t, rotatingDataCipher, database, auditLogger, credentials, verificationCode)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.UpdateUserResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.True(t, resp.User.EmailVerified)
	assert.Equal(t, "someone@example.com", resp.User.Email)
	assert.Equal(t, 0, credentials.failures)
}

// The once-more write is made only for the code just compared, at the address it was sent to: a
// code a new send replaced, an address an email change moved, or a row verified meanwhile at another
// address is refused as before, with no second write, no failure budget spent and no audit entry.
// The write is made once more only: when it misses too and the row is not verified at the address,
// the code is refused (#492 decision 11).
func TestHandleAccountEmailVerificationPost_OnlyTheComparedCodeIsWrittenOnceMore(t *testing.T) {
	sealedUnderCurrent := func(t *testing.T, code string) []byte {
		t.Helper()
		sealed, err := currentKeyOnlyCipher.Encrypt(code)
		require.NoError(t, err)
		return sealed
	}
	for _, tc := range []struct {
		name string
		// reread is the row the handler reads after its first write missed.
		reread func(t *testing.T, user *record.User) *record.User
		// retryMisses, when set, has the once-more write miss as well, and lastRead is the row read
		// after it.
		retryMisses bool
		lastRead    func(user *record.User) *record.User
		wantStatus  int
	}{
		{
			name: "a new send replaced the code",
			reread: func(t *testing.T, user *record.User) *record.User {
				replaced := *user
				replaced.EmailVerificationCodeEncrypted = sealedUnderCurrent(t, "WXYZ5678")
				replaced.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}
				return &replaced
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "an email change moved the address, the code sealed again",
			reread: func(t *testing.T, user *record.User) *record.User {
				moved := *user
				moved.Email = "elsewhere@example.com"
				moved.EmailVerificationCodeEncrypted = sealedUnderCurrent(t, verificationCode)
				return &moved
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "the code was cleared",
			reread: func(t *testing.T, user *record.User) *record.User {
				cleared := *user
				cleared.EmailVerificationCodeEncrypted = nil
				return &cleared
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "the once-more write misses too",
			reread: func(t *testing.T, user *record.User) *record.User {
				resealed := *user
				resealed.EmailVerificationCodeEncrypted = sealedUnderCurrent(t, verificationCode)
				return &resealed
			},
			retryMisses: true,
			lastRead: func(user *record.User) *record.User {
				replaced := *user
				replaced.EmailVerificationCodeEncrypted = []byte("another code's ciphertext")
				return &replaced
			},
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "the once-more write misses to a twin that verified the address",
			reread: func(t *testing.T, user *record.User) *record.User {
				resealed := *user
				resealed.EmailVerificationCodeEncrypted = sealedUnderCurrent(t, verificationCode)
				return &resealed
			},
			retryMisses: true,
			lastRead: func(user *record.User) *record.User {
				return &record.User{ID: 7, Subject: verificationSubject, Email: user.Email, EmailVerified: true}
			},
			wantStatus: http.StatusOK,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			user := pendingCodeUser(t)
			compared := user.EmailVerificationCodeEncrypted
			reread := tc.reread(t, user)
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
			database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com", compared).
				Return(false, time.Time{}, nil).Once()
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(reread, nil).Once()
			if tc.retryMisses {
				database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "someone@example.com",
					reread.EmailVerificationCodeEncrypted).Return(false, time.Time{}, nil).Once()
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).
					Return(tc.lastRead(user), nil).Once()
			}
			credentials := &countingCredentials{}

			// The logger expects nothing, so an audit entry of either kind fails the case; the
			// database mock fails a write it was not told to expect.
			rr := verifyDirectUnder(t, rotatingDataCipher, database, handlersmocks.NewAuditLogger(t), credentials, verificationCode)

			require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
			if tc.wantStatus == http.StatusOK {
				var resp api.UpdateUserResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.True(t, resp.User.EmailVerified)
			} else {
				var body map[string]string
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", body["error_code"])
			}
			assert.Equal(t, 0, credentials.failures, "a right code that lost the row is not a guess")
		})
	}
}

// A verification email the relay refuses is logged naming the account by its id, never by its
// address (#779).
func TestHandleAccountEmailVerificationSendPost_SendFailureNamesUserIDOnly(t *testing.T) {
	const address = "someone@example.com"
	pageRenderer := handlersmocks.NewPageRenderer(t)
	database := datamocks.NewDatabase(t)
	emailSender := accounthandlersmocks.NewEmailSender(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleAccountEmailVerificationSendPost(pageRenderer, database, emailSender, auditLogger,
		testDataCipher, testAdminConsoleBaseURL)

	user := &record.User{ID: 7, Subject: verificationSubject, Email: address}
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil)
	database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), address,
		mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
	pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
		Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil)
	emailSender.On("SendEmail", mock.Anything, emaildelivery.SMTPConfig{Host: "smtp.example.com"}, mock.Anything).
		Return(emaildelivery.SendResult{}, errs.New("the relay is unreachable"))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
	req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SMTPHost: "smtp.example.com"}))
	logs := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	var failures []logtest.CapturedRecord
	for _, logRecord := range logs.Records() {
		if logRecord.Message == "internal server error" {
			failures = append(failures, logRecord)
		}
	}
	require.Len(t, failures, 1)
	assert.Equal(t, int64(7), failures[0].Attrs["user_id"])
	assert.NotContains(t, failures[0].Attrs, "email")
	for _, logRecord := range logs.Records() {
		assert.NotContains(t, strings.ToLower(logRecord.Message), address)
		for key, value := range logRecord.Attrs {
			assert.NotContains(t, strings.ToLower(fmt.Sprint(value)), address,
				"%s carries the address under %s", logRecord.Message, key)
		}
	}
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything)
}

// TestHandleAccountEmailVerificationPost_SealedCodeBinding pins decision 13 at the verification
// handler: a pending change's sealed code never verifies the current address, and a bare code
// never confirms a pending change.
func TestHandleAccountEmailVerificationPost_SealedCodeBinding(t *testing.T) {
	t.Run("a pending change's sealed code never verifies the current address", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		sealedPayload := sealPendingEmailVerificationCode(verificationCode, "pending@example.com")
		encrypted, err := testDataCipher.Encrypt(sealedPayload)
		require.NoError(t, err)

		// No active pending change (pending_email is NULL), current address is unverified,
		// but the encrypted column holds a sealed pending-change payload.
		user := &record.User{
			ID:                             7,
			Subject:                        verificationSubject,
			Enabled:                        true,
			Email:                          "someone@example.com",
			EmailVerified:                  false,
			EmailVerificationCodeEncrypted: encrypted,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Twice()
		auditLogger.On("Log", mock.Anything, audit.EventFailedEmailVerificationCode, mock.Anything).Return().Twice()
		credentials := &countingCredentials{}

		// Submitting either the bare code or the literal sealed payload must be refused.
		for _, submitted := range []string{verificationCode, sealedPayload} {
			rr := verifyDirect(t, database, auditLogger, credentials, submitted)
			require.Equal(t, http.StatusBadRequest, rr.Code, "submitted=%q body=%s", submitted, rr.Body.String())
			var body map[string]string
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", body["error_code"])
		}
		assert.Equal(t, 2, credentials.failures)
		database.AssertNotCalled(t, "TryVerifyUserEmail", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a bare code never confirms an active pending change", func(t *testing.T) {
		for _, verified := range []bool{false, true} {
			t.Run(fmt.Sprintf("current_verified=%v", verified), func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				bareEncrypted, err := testDataCipher.Encrypt(verificationCode)
				require.NoError(t, err)

				user := &record.User{
					ID:                             7,
					Subject:                        verificationSubject,
					Enabled:                        true,
					Email:                          "current@example.com",
					EmailVerified:                  verified,
					PendingEmail:                   sql.NullString{String: "pending@example.com", Valid: true},
					EmailVerificationCodeEncrypted: bareEncrypted,
					EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
				}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventFailedEmailVerificationCode, mock.Anything).Return().Once()
				credentials := &countingCredentials{}

				rr := verifyDirect(t, database, auditLogger, credentials, verificationCode)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var body map[string]string
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", body["error_code"])
				assert.Equal(t, 1, credentials.failures)
				database.AssertNotCalled(t, "TryVerifyUserEmail", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

// TestHandleAccountEmailVerificationSendPost_LapsedPendingChangeIsTreatedAsAbsent pins decision 4:
// a pending change older than 24 hours is treated as absent, so a verified account gets
// EmailVerified=true and an unverified account gets a code mailed to its current address (greeting
// by name) through TryStoreEmailVerificationCode.
func TestHandleAccountEmailVerificationSendPost_LapsedPendingChangeIsTreatedAsAbsent(t *testing.T) {
	lapsedAt := time.Now().UTC().Add(-record.PendingEmailChangeLifetime - time.Minute)

	t.Run("verified current address with lapsed pending change sends nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		user := &record.User{
			ID:                            7,
			Subject:                       verificationSubject,
			Email:                         "current@example.com",
			EmailVerified:                 true,
			PendingEmail:                  sql.NullString{String: "lapsed@example.com", Valid: true},
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: lapsedAt, Valid: true},
		}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()

		rr := sendVerification(t, database, handlersmocks.NewPageRenderer(t),
			accounthandlersmocks.NewEmailSender(t), handlersmocks.NewAuditLogger(t))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.AccountEmailVerificationSendResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.True(t, resp.EmailVerified)
		assert.False(t, resp.EmailVerificationSent)
	})

	t.Run("unverified current address with lapsed pending change mails current address", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		emailSender := accounthandlersmocks.NewEmailSender(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		user := &record.User{
			ID:                            7,
			Subject:                       verificationSubject,
			GivenName:                     "Ana",
			FamilyName:                    "Silva",
			Email:                         "current@example.com",
			EmailVerified:                 false,
			PendingEmail:                  sql.NullString{String: "lapsed@example.com", Valid: true},
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: lapsedAt, Valid: true},
		}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryStoreEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7), "current@example.com",
			mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Once()
		var renderedValues emailtemplate.Values
		pageRenderer.On("RenderEmail", mock.Anything, emailtemplate.VerificationCode, mock.Anything).
			Run(func(args mock.Arguments) {
				renderedValues = args.Get(2).(emailtemplate.Values)
			}).Return(emailtemplate.Message{Subject: "Email verification", HTML: "<p>x</p>"}, nil).Once()
		var sentInput *emaildelivery.SendEmailInput
		emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				sentInput = args.Get(2).(*emaildelivery.SendEmailInput)
			}).Return(emaildelivery.SendResult{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return().Once()

		rr := sendVerification(t, database, pageRenderer, emailSender, auditLogger)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.AccountEmailVerificationSendResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.True(t, resp.EmailVerificationSent)
		assert.Equal(t, "current@example.com", resp.EmailDestination)
		require.NotNil(t, sentInput)
		assert.Equal(t, "current@example.com", sentInput.To)
		assert.Equal(t, "Ana Silva", renderedValues.Name)
	})
}

// pendingChangeUser builds a user with an active pending email change and a sealed verification
// code issued a moment ago.
func pendingChangeUser(t *testing.T, currentVerified bool, cipher *encryption.DataCipher) *record.User {
	t.Helper()
	sealed, err := cipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "pending@example.com"))
	require.NoError(t, err)
	return &record.User{
		ID:                             7,
		Subject:                        verificationSubject,
		Enabled:                        true,
		GivenName:                      "Ana",
		FamilyName:                     "Silva",
		Email:                          "current@example.com",
		EmailVerified:                  currentVerified,
		PendingEmail:                   sql.NullString{String: "pending@example.com", Valid: true},
		EmailVerificationCodeEncrypted: sealed,
		EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		PageLanguage:                   "pt-BR",
		Locale:                         "en",
	}
}

// TestHandleAccountEmailVerificationSendPost_PendingEmailChange covers resending a verification
// code while a self-service email change is pending (#947 decisions 3, 4, 5, 13 and 15):
//   - inside the 5-minute cooldown, answers TooManyRequests even when the current address is verified;
//   - past the cooldown, stores a code sealed with the pending address through
//     TryStorePendingEmailVerificationCode, mails the pending address greeting it by that address
//     (never the user's name or current address), and names it in emailDestination;
//   - on a lost claim, rereads and answers cooldown, EmailVerified, or 409 CONCURRENT_UPDATE and
//     sends nothing.
func TestHandleAccountEmailVerificationSendPost_PendingEmailChange(t *testing.T) {
	t.Run("inside cooldown on a verified account answers TooManyRequests, not EmailVerified", func(t *testing.T) {
		before := time.Now().UTC()
		database := datamocks.NewDatabase(t)
		user := pendingChangeUser(t, true, testDataCipher)
		user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: before.Add(-2 * time.Minute), Valid: true}
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()

		rr := sendVerification(t, database, handlersmocks.NewPageRenderer(t),
			accounthandlersmocks.NewEmailSender(t), handlersmocks.NewAuditLogger(t))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.AccountEmailVerificationSendResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.True(t, resp.TooManyRequests)
		assert.False(t, resp.EmailVerified)
		assert.False(t, resp.EmailVerificationSent)
		assertWaitLeft(t, resp.WaitInSeconds, 180, before, "the wait is what is left of the five minutes")
		database.AssertNotCalled(t, "TryStorePendingEmailVerificationCode", mock.Anything, mock.Anything,
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	for _, tc := range []struct {
		name      string
		givenName string
		family    string
	}{
		{"a named user", "Ana", "Silva"},
		{"an unnamed user", "", ""},
	} {
		t.Run("past cooldown seals code with pending address and greets pending address ("+tc.name+")", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			emailSender := accounthandlersmocks.NewEmailSender(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			user := &record.User{
				ID:                            7,
				Subject:                       verificationSubject,
				GivenName:                     tc.givenName,
				FamilyName:                    tc.family,
				Email:                         "current@example.com",
				EmailVerified:                 true,
				PendingEmail:                  sql.NullString{String: "pending@example.com", Valid: true},
				EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC().Add(-6 * time.Minute), Valid: true},
			}
			database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
			var stored []byte
			var issuedAt, issuedNotAfter time.Time
			database.On("TryStorePendingEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7),
				"current@example.com", "pending@example.com", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					stored = args.Get(5).([]byte)
					issuedAt = args.Get(6).(time.Time)
					issuedNotAfter = args.Get(7).(time.Time)
				}).Return(true, nil).Once()
			var sent *emaildelivery.SendEmailInput
			emailSender.On("SendEmail", mock.Anything, mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					sent = args.Get(2).(*emaildelivery.SendEmailInput)
				}).Return(emaildelivery.SendResult{}, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventSentEmailVerificationMessage, mock.Anything).Return().Once()

			req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
			req = setTokenContextWithClaims(req, map[string]interface{}{"sub": verificationSubject})
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				AppName: "Acme Portal", SMTPEnabled: true, SMTPHost: "smtp.example.com",
			}))
			rr := httptest.NewRecorder()
			HandleAccountEmailVerificationSendPost(testEmailRenderer(), database, emailSender, auditLogger,
				testDataCipher, testAdminConsoleBaseURL).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			var resp api.AccountEmailVerificationSendResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.True(t, resp.EmailVerificationSent)
			assert.Equal(t, "pending@example.com", resp.EmailDestination)
			assert.Equal(t, issuedAt.Add(-5*time.Minute), issuedNotAfter)

			decrypted, err := testDataCipher.Decrypt(stored)
			require.NoError(t, err)
			code, sealedAddr, forPending, opened := openEmailVerificationCode(decrypted)
			require.True(t, opened)
			assert.True(t, forPending, "code must be sealed for the pending address, never bare")
			assert.Equal(t, "pending@example.com", sealedAddr)
			assert.NotEqual(t, code, decrypted)

			require.NotNil(t, sent)
			assert.Equal(t, "pending@example.com", sent.To)
			assert.Contains(t, sent.Subject, code)
			assert.Contains(t, sent.HTMLBody, "Hello pending@example.com,")
			assert.NotContains(t, sent.HTMLBody+sent.Subject, "current@example.com")
			if tc.givenName != "" {
				assert.NotContains(t, sent.HTMLBody+sent.Subject, tc.givenName)
				assert.NotContains(t, sent.HTMLBody+sent.Subject, tc.family)
			}
		})
	}

	t.Run("a lost claim rereads and sends nothing", func(t *testing.T) {
		claimedAt := time.Now().UTC()
		for _, tc := range []struct {
			name   string
			reread *record.User
			check  func(t *testing.T, rr *httptest.ResponseRecorder)
		}{
			{
				name: "a concurrent resend claimed the code",
				reread: &record.User{
					ID: 7, Subject: verificationSubject, Email: "current@example.com", EmailVerified: true,
					PendingEmail:                  sql.NullString{String: "pending@example.com", Valid: true},
					EmailVerificationCodeIssuedAt: sql.NullTime{Time: claimedAt, Valid: true},
				},
				check: func(t *testing.T, rr *httptest.ResponseRecorder) {
					require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
					var resp api.AccountEmailVerificationSendResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
					assert.True(t, resp.TooManyRequests)
					assert.False(t, resp.EmailVerificationSent)
				},
			},
			{
				name: "a concurrent confirmation completed the change",
				reread: &record.User{
					ID: 7, Subject: verificationSubject, Email: "pending@example.com", EmailVerified: true,
				},
				check: func(t *testing.T, rr *httptest.ResponseRecorder) {
					require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
					var resp api.AccountEmailVerificationSendResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
					assert.True(t, resp.EmailVerified)
					assert.False(t, resp.EmailVerificationSent)
				},
			},
			{
				name: "a concurrent change replaced the pending address past cooldown",
				reread: &record.User{
					ID: 7, Subject: verificationSubject, Email: "current@example.com", EmailVerified: false,
					PendingEmail:                  sql.NullString{String: "other@example.com", Valid: true},
					EmailVerificationCodeIssuedAt: sql.NullTime{Time: claimedAt.Add(-6 * time.Minute), Valid: true},
				},
				check: func(t *testing.T, rr *httptest.ResponseRecorder) {
					require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
					var body map[string]string
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
					assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				first := &record.User{
					ID: 7, Subject: verificationSubject, Email: "current@example.com", EmailVerified: true,
					PendingEmail:                  sql.NullString{String: "pending@example.com", Valid: true},
					EmailVerificationCodeIssuedAt: sql.NullTime{Time: claimedAt.Add(-6 * time.Minute), Valid: true},
				}
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(first, nil).Once()
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(tc.reread, nil).Once()
				database.On("TryStorePendingEmailVerificationCode", mock.Anything, (*sql.Tx)(nil), int64(7),
					"current@example.com", "pending@example.com", mock.Anything, mock.Anything, mock.Anything).
					Return(false, nil).Once()

				rr := sendVerification(t, database, handlersmocks.NewPageRenderer(t),
					accounthandlersmocks.NewEmailSender(t), handlersmocks.NewAuditLogger(t))
				tc.check(t, rr)
			})
		}
	})
}

// TestHandleAccountEmailVerificationPost_ConfirmPendingEmailChange pins confirming a pending
// self-service email change (#947 decisions 1, 3, 5, 6, 8, 9 and 13):
//   - right code moves to the new address verified, clears pendingEmail, audits updated_own_email
//     and verified_email, and notifies the previous address (only when verified);
//   - an expired or mismatched-address code spends the failure budget and writes nothing;
//   - unique violation drops exactly that change via TryDropPendingEmailChange and answers 409
//     EMAIL_ALREADY_EXISTS (or 500 when the drop fails), spending no budget and sending no notice;
//   - lost write rereads to judge the move to pendingEmail: a verified current address whose change
//     was cancelled is refused (not falsely 200), a twin that moved to pendingEmail answers 200
//     with no second notice or audit entry, and a resealed code retries once.
func TestHandleAccountEmailVerificationPost_ConfirmPendingEmailChange(t *testing.T) {
	t.Run("right code confirms change, writes both audit entries and notifies previous verified address", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		pageRenderer := handlersmocks.NewPageRenderer(t)
		emailSender := accounthandlersmocks.NewEmailSender(t)
		jobs := &heldJobs{}
		notifier := accountnotice.New(pageRenderer, emailSender, jobs)

		user := pendingChangeUser(t, true, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted
		issuedAt := user.EmailVerificationCodeIssuedAt

		persistedUpdatedAt := time.Date(2026, 12, 3, 15, 15, 0, 333444000, time.UTC)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).Return(true, persistedUpdatedAt, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedOwnEmail, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything).Return().Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, credentials, notifier, "ａｂｃｄ１２３４")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.UpdateUserResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "pending@example.com", resp.User.Email)
		assert.True(t, resp.User.EmailVerified)
		assert.Empty(t, resp.User.PendingEmail)
		require.NotNil(t, resp.User.UpdatedAt)
		assert.True(t, persistedUpdatedAt.Equal(*resp.User.UpdatedAt), "response updatedAt must match the persisted timestamp")
		assert.Equal(t, issuedAt, user.EmailVerificationCodeIssuedAt, "issued-at stays for resend cooldown")
		assert.Equal(t, 0, credentials.failures)

		require.Len(t, jobs.jobs, 1, "one notice job must be queued for the previous verified address")
		captured := expectNotice(pageRenderer, emailSender, emailtemplate.EmailAddressChanged)
		jobs.runAll(t, afterresponse.ClassAccountNotice)
		require.NotNil(t, captured.sent)
		assert.Equal(t, "current@example.com", captured.sent.To)
	})

	t.Run("unverified previous address receives no notice on confirmation", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		jobs := &heldJobs{}
		notifier := heldNotifier(t, jobs)

		user := pendingChangeUser(t, false, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", false, "pending@example.com", compared).Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedOwnEmail, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything).Return().Once()

		rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, &countingCredentials{}, notifier, verificationCode)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Empty(t, jobs.jobs, "an unverified previous address must not be emailed")
	})

	t.Run("an expired sealed code is refused and spends failure budget", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		notifier := &recordingAccountNotifier{}

		user := pendingChangeUser(t, true, testDataCipher)
		user.EmailVerificationCodeIssuedAt = sql.NullTime{Time: time.Now().UTC().Add(-6 * time.Minute), Valid: true}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventFailedEmailVerificationCode, mock.Anything).Return().Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, credentials, notifier, verificationCode)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var body map[string]string
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", body["error_code"])
		assert.Equal(t, 1, credentials.failures)
		assert.Empty(t, notifier.sent)
		database.AssertNotCalled(t, "TryConfirmPendingEmailChange", mock.Anything, mock.Anything,
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("code sealed for a different pending address is refused and spends failure budget", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		notifier := &recordingAccountNotifier{}

		sealedForOther, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "other@example.com"))
		require.NoError(t, err)
		user := pendingChangeUser(t, true, testDataCipher)
		user.EmailVerificationCodeEncrypted = sealedForOther

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventFailedEmailVerificationCode, mock.Anything).Return().Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, credentials, notifier, verificationCode)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, 1, credentials.failures)
		assert.Empty(t, notifier.sent)
		database.AssertNotCalled(t, "TryConfirmPendingEmailChange", mock.Anything, mock.Anything,
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("unique violation drops that exact change and answers 409 EMAIL_ALREADY_EXISTS", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		notifier := &recordingAccountNotifier{}
		user := pendingChangeUser(t, true, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).
			Return(false, time.Time{}, errs.Wrap(data.ErrUniqueViolation, "duplicate email")).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", compared).Return(true, nil).Once()
		credentials := &countingCredentials{}

		// Audit logger expects nothing: decision 9 says a 409 refusal writes nothing new.
		rr := verifyDirectWithNotifier(t, testDataCipher, database, handlersmocks.NewAuditLogger(t),
			credentials, notifier, verificationCode)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var body api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "EMAIL_ALREADY_EXISTS", body.ErrorCode)
		assert.Equal(t, 0, credentials.failures)
		assert.Empty(t, notifier.sent)
	})

	t.Run("if dropping the lost pending change fails, answers 500 instead of 409", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		notifier := &recordingAccountNotifier{}
		user := pendingChangeUser(t, true, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).
			Return(false, time.Time{}, data.ErrUniqueViolation).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", compared).Return(false, errs.New("db unavailable")).Once()

		rr := verifyDirectWithNotifier(t, testDataCipher, database, handlersmocks.NewAuditLogger(t),
			&countingCredentials{}, notifier, verificationCode)

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		assert.Empty(t, notifier.sent)
	})

	t.Run("unique violation retires the same issuance when key rotation resealed it before the drop", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		notifier := &recordingAccountNotifier{}
		user := pendingChangeUser(t, true, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted
		resealed, err := currentKeyOnlyCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "pending@example.com"))
		require.NoError(t, err)
		resealedRow := *user
		resealedRow.EmailVerificationCodeEncrypted = resealed

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).
			Return(false, time.Time{}, data.ErrUniqueViolation).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", compared).Return(false, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(&resealedRow, nil).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", resealed).Return(true, nil).Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, rotatingDataCipher, database, handlersmocks.NewAuditLogger(t),
			credentials, notifier, verificationCode)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var body api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "EMAIL_ALREADY_EXISTS", body.ErrorCode)
		assert.Equal(t, 0, credentials.failures)
		assert.Empty(t, notifier.sent)
	})

	t.Run("unique violation preserves a replacement for the same address issued before the drop", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		notifier := &recordingAccountNotifier{}
		user := pendingChangeUser(t, true, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted
		replacementCipher, err := currentKeyOnlyCipher.Encrypt(sealPendingEmailVerificationCode("WXYZ6789", "pending@example.com"))
		require.NoError(t, err)
		replacementRow := *user
		replacementRow.EmailVerificationCodeEncrypted = replacementCipher
		replacementRow.EmailVerificationCodeIssuedAt = sql.NullTime{Time: user.EmailVerificationCodeIssuedAt.Time.Add(time.Second), Valid: true}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).
			Return(false, time.Time{}, data.ErrUniqueViolation).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", compared).Return(false, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(&replacementRow, nil).Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, rotatingDataCipher, database, handlersmocks.NewAuditLogger(t),
			credentials, notifier, verificationCode)

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		var body api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, "EMAIL_ALREADY_EXISTS", body.ErrorCode)
		database.AssertNumberOfCalls(t, "TryDropPendingEmailChange", 1)
		assert.Equal(t, 0, credentials.failures)
		assert.Empty(t, notifier.sent)
	})

	t.Run("reread after missed write judges the move to pendingEmail", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			reread     func(user *record.User) *record.User
			wantStatus int
		}{
			{
				name: "a twin submission already moved the account to pendingEmail",
				reread: func(*record.User) *record.User {
					return &record.User{ID: 7, Subject: verificationSubject, Email: "pending@example.com", EmailVerified: true}
				},
				wantStatus: http.StatusOK,
			},
			{
				name: "current address is verified and the pending change was cancelled",
				reread: func(*record.User) *record.User {
					return &record.User{ID: 7, Subject: verificationSubject, Email: "current@example.com", EmailVerified: true}
				},
				wantStatus: http.StatusBadRequest,
			},
			{
				name: "pending change was replaced by another pending address",
				reread: func(user *record.User) *record.User {
					replaced := *user
					replaced.PendingEmail = sql.NullString{String: "other@example.com", Valid: true}
					replaced.EmailVerificationCodeEncrypted = []byte("another-cipher")
					return &replaced
				},
				wantStatus: http.StatusBadRequest,
			},
			{
				name: "account moved to a different verified address",
				reread: func(*record.User) *record.User {
					return &record.User{ID: 7, Subject: verificationSubject, Email: "elsewhere@example.com", EmailVerified: true}
				},
				wantStatus: http.StatusBadRequest,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				notifier := &recordingAccountNotifier{}
				user := pendingChangeUser(t, true, testDataCipher)
				compared := user.EmailVerificationCodeEncrypted
				reread := tc.reread(user)

				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
				database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
					"current@example.com", true, "pending@example.com", compared).Return(false, time.Time{}, nil).Once()
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(reread, nil).Once()
				credentials := &countingCredentials{}

				// Logger expects nothing and notifier must not be called.
				rr := verifyDirectWithNotifier(t, testDataCipher, database, handlersmocks.NewAuditLogger(t),
					credentials, notifier, verificationCode)

				require.Equal(t, tc.wantStatus, rr.Code, rr.Body.String())
				if tc.wantStatus == http.StatusOK {
					var resp api.UpdateUserResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
					assert.Equal(t, "pending@example.com", resp.User.Email)
					assert.True(t, resp.User.EmailVerified)
					assert.Empty(t, resp.User.PendingEmail)
				} else {
					var body map[string]string
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
					assert.Equal(t, "INVALID_OR_EXPIRED_VERIFICATION_CODE", body["error_code"])
				}
				assert.Equal(t, 0, credentials.failures)
				assert.Empty(t, notifier.sent, "a twin or lost write must never send a notice")
			})
		}
	})

	t.Run("a pending change code resealed by key rotation mid-request still confirms once", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		notifier := &recordingAccountNotifier{}

		user := pendingChangeUser(t, true, testDataCipher) // sealed under previous key
		compared := user.EmailVerificationCodeEncrypted
		resealed, err := currentKeyOnlyCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "pending@example.com"))
		require.NoError(t, err)
		resealedRow := *user
		resealedRow.EmailVerificationCodeEncrypted = resealed

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).Return(false, time.Time{}, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(&resealedRow, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", resealed).Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedOwnEmail, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything).Return().Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, rotatingDataCipher, database, auditLogger, credentials, notifier, verificationCode)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.UpdateUserResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "pending@example.com", resp.User.Email)
		assert.True(t, resp.User.EmailVerified)
		assert.Empty(t, resp.User.PendingEmail)
		assert.Equal(t, 0, credentials.failures)
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.EmailAddressChanged, notifier.sent[0].notice)
		assert.Equal(t, "current@example.com", notifier.sent[0].to.Email)
	})

	t.Run("unique violation answers 500 if the same resealed issuance still remains after retry", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		notifier := &recordingAccountNotifier{}
		user := pendingChangeUser(t, true, testDataCipher)
		compared := user.EmailVerificationCodeEncrypted
		resealed1, err := currentKeyOnlyCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "pending@example.com"))
		require.NoError(t, err)
		resealed2, err := currentKeyOnlyCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "pending@example.com"))
		require.NoError(t, err)
		row1 := *user
		row1.EmailVerificationCodeEncrypted = resealed1
		row2 := *user
		row2.EmailVerificationCodeEncrypted = resealed2

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryConfirmPendingEmailChange", mock.Anything, expectIdentifierWrite(database, &record.User{ID: int64(7)}), int64(7),
			"current@example.com", true, "pending@example.com", compared).
			Return(false, time.Time{}, data.ErrUniqueViolation).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", compared).Return(false, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(&row1, nil).Once()
		database.On("TryDropPendingEmailChange", mock.Anything, (*sql.Tx)(nil), int64(7),
			"pending@example.com", resealed1).Return(false, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(&row2, nil).Once()

		rr := verifyDirectWithNotifier(t, rotatingDataCipher, database, handlersmocks.NewAuditLogger(t),
			&countingCredentials{}, notifier, verificationCode)

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		assert.Empty(t, notifier.sent)
	})

	t.Run("rolling-upgrade equal current and pending address verifies as current address without notice", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		notifier := &recordingAccountNotifier{}
		bareCipher, err := testDataCipher.Encrypt(verificationCode)
		require.NoError(t, err)
		user := &record.User{
			ID:                             7,
			Subject:                        verificationSubject,
			Enabled:                        true,
			Email:                          "moved@example.com",
			EmailVerified:                  false,
			PendingEmail:                   sql.NullString{String: "moved@example.com", Valid: true},
			EmailVerificationCodeEncrypted: bareCipher,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}

		persistedUpdatedAt := time.Date(2026, 12, 3, 15, 20, 0, 444555000, time.UTC)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		database.On("TryVerifyUserEmail", mock.Anything, (*sql.Tx)(nil), int64(7), "moved@example.com", bareCipher).
			Return(true, persistedUpdatedAt, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventVerifiedEmail, mock.Anything).Return().Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, credentials, notifier, verificationCode)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.UpdateUserResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "moved@example.com", resp.User.Email)
		assert.True(t, resp.User.EmailVerified)
		assert.Empty(t, resp.User.PendingEmail)
		assert.Empty(t, notifier.sent, "verifying the current address must not send an address-change notice")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventUpdatedOwnEmail, mock.Anything)
		database.AssertNotCalled(t, "TryConfirmPendingEmailChange", mock.Anything, mock.Anything,
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("rolling-upgrade equal current and pending address still rejects a sealed pending code", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		notifier := &recordingAccountNotifier{}
		sealedCipher, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "moved@example.com"))
		require.NoError(t, err)
		user := &record.User{
			ID:                             7,
			Subject:                        verificationSubject,
			Enabled:                        true,
			Email:                          "moved@example.com",
			EmailVerified:                  false,
			PendingEmail:                   sql.NullString{String: "moved@example.com", Valid: true},
			EmailVerificationCodeEncrypted: sealedCipher,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}

		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventFailedEmailVerificationCode, mock.Anything).Return().Once()
		credentials := &countingCredentials{}

		rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, credentials, notifier, verificationCode)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, 1, credentials.failures)
		assert.Empty(t, notifier.sent)
	})
}

func TestHandleAccountEmailVerification_NoEmailAddressReturnsEmailNotSet(t *testing.T) {
	noEmailUser := func() *record.User {
		return &record.User{
			ID:       7,
			Subject:  verificationSubject,
			Enabled:  true,
			Username: "NoMailUser",
		}
	}

	t.Run("send", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(noEmailUser(), nil).Once()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification/send", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SignInIdentifier: "username", EmailCollection: "optional"}))
		req = setTokenContextWithClaims(req, map[string]any{"sub": verificationSubject})

		rr := httptest.NewRecorder()
		HandleAccountEmailVerificationSendPost(handlersmocks.NewPageRenderer(t), database, accounthandlersmocks.NewEmailSender(t), handlersmocks.NewAuditLogger(t), testDataCipher, "https://console.example").ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var resp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, i18n.ErrCodeEmailNotSet, resp.ErrorCode)
		assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
	})

	t.Run("verify", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(noEmailUser(), nil).Once()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/account/email/verification", bytes.NewBufferString(`{"verificationCode":"ABCD1234"}`))
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SMTPEnabled: true, SignInIdentifier: "username", EmailCollection: "optional"}))
		req = setTokenContextWithClaims(req, map[string]any{"sub": verificationSubject})

		rr := httptest.NewRecorder()
		HandleAccountEmailVerificationPost(database, handlersmocks.NewAuditLogger(t), &countingCredentials{}, testDataCipher, &recordingAccountNotifier{}).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var resp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, i18n.ErrCodeEmailNotSet, resp.ErrorCode)
		assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
	})
}

func TestHandleAccountEmailVerificationPost_RechecksEmailCollectionUnderTxLock(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	credentials := &countingCredentials{}
	notifier := &recordingAccountNotifier{}

	sealed, err := testDataCipher.Encrypt(sealPendingEmailVerificationCode(verificationCode, "new@example.com"))
	require.NoError(t, err)
	user := &record.User{
		ID:                             7,
		Subject:                        verificationSubject,
		Enabled:                        true,
		Email:                          "old@example.com",
		EmailVerified:                  true,
		PendingEmail:                   sql.NullString{String: "new@example.com", Valid: true},
		EmailVerificationCodeEncrypted: sealed,
		EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
	}

	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), verificationSubject).Return(user, nil).Once()
	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(database, tx)
	database.On("GetUserByIDForUpdate", mock.Anything, tx, user.ID).Return(user, nil).Once()
	database.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{
		SMTPEnabled:      true,
		SignInIdentifier: "username",
		EmailCollection:  "none",
	}, nil).Once()

	rr := verifyDirectWithNotifier(t, testDataCipher, database, auditLogger, credentials, notifier, verificationCode)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, "VALIDATION_ERROR", errorCodeOf(t, rr))
	assert.Equal(t, "This site does not collect account email addresses.", descriptionOf(t, rr))
	assert.Equal(t, 0, credentials.failures)
	assert.Empty(t, notifier.sent)
	database.AssertNotCalled(t, "TryConfirmPendingEmailChange", mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}
