package apihandlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	accounthandlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every Tier-2b Account API mutation refuses JSON bodies carrying password or currentPassword
// (even when null or in mixed case, matching Go's case-insensitive JSON decoder) loudly with
// 400 PASSWORD_FIELD_NOT_ACCEPTED before touching the database (#1278).
func TestAccountMutations_RefusePasswordAndCurrentPasswordFields(t *testing.T) {
	settings := &record.Settings{
		AppName:        "Goiabada",
		PasswordPolicy: record.PasswordPolicyLow,
		SMTPEnabled:    true,
		SMTPHost:       "smtp.example.com",
	}

	endpoints := []struct {
		name    string
		method  string
		path    string
		handler func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler
		extra   string
	}{
		{
			name:   "PUT /email",
			method: http.MethodPut,
			path:   "/api/v1/account/email",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountEmailPut(handlersmocks.NewPageRenderer(t), db, accountvalidation.NewEmailValidator(db),
					accounthandlersmocks.NewEmailSender(t), auditLogger, testDataCipher)
			},
			extra: `"email":"new@example.com"`,
		},
		{
			name:   "DELETE /email",
			method: http.MethodDelete,
			path:   "/api/v1/account/email",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountIdentifierChange(db, auditLogger, &recordingAccountNotifier{})
			},
		},
		{
			name:   "PUT /username",
			method: http.MethodPut,
			path:   "/api/v1/account/username",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountIdentifierChange(db, auditLogger, &recordingAccountNotifier{})
			},
			extra: `"username":"alice"`,
		},
		{
			name:   "PUT /password",
			method: http.MethodPut,
			path:   "/api/v1/account/password",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountPasswordPut(db, accountvalidation.NewPasswordValidator(), auditLogger,
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{})
			},
			extra: `"newPassword":"N3wP4ss!word123"`,
		},
		{
			name:   "PUT /otp",
			method: http.MethodPut,
			path:   "/api/v1/account/otp",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountOTPPut(db, auditLogger, testDataCipher, heldNotifier(t, &heldJobs{}))
			},
			extra: `"enabled":false`,
		},
		{
			name:   "POST /recovery-codes",
			method: http.MethodPost,
			path:   "/api/v1/account/recovery-codes",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountRecoveryCodesPost(db, auditLogger, heldNotifier(t, &heldJobs{}))
			},
		},
		{
			name:   "DELETE /recovery-codes",
			method: http.MethodDelete,
			path:   "/api/v1/account/recovery-codes",
			handler: func(t *testing.T, db *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleAccountRecoveryCodesDelete(db, auditLogger, heldNotifier(t, &heldJobs{}))
			},
		},
	}

	payloads := []struct {
		name  string
		field string
	}{
		{"password string", `"password":"secret"`},
		{"currentPassword string", `"currentPassword":"secret"`},
		{"password null", `"password":null`},
		{"currentPassword null", `"currentPassword":null`},
		{"mixed-case Password", `"Password":"secret"`},
		{"mixed-case CurrentPassword", `"CurrentPassword":"secret"`},
	}

	for _, ep := range endpoints {
		for _, p := range payloads {
			t.Run(ep.name+"/"+p.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				body := "{" + p.field + "}"
				if ep.extra != "" {
					body = "{" + ep.extra + "," + p.field + "}"
				}

				req := httptest.NewRequest(ep.method, ep.path, bytes.NewBufferString(body))
				req.Header.Set("Content-Type", "application/json")
				req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
				req = setTokenContextWithClaims(req, map[string]interface{}{"sub": "the-subject"})

				rr := httptest.NewRecorder()
				ep.handler(t, db, auditLogger).ServeHTTP(rr, req)

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "PASSWORD_FIELD_NOT_ACCEPTED", errorCodeOf(t, rr))
				assert.Contains(t, descriptionOf(t, rr), "password or currentPassword")
			})
		}
	}
}
