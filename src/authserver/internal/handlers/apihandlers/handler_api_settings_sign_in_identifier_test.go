package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestSignInIdentifierSwitch(t *testing.T) {
	counts := record.IdentifierCounts{MissingEmail: 3, MissingUsername: 4, MissingBoth: 1}
	require.EqualValues(t, 6, counts.Missing(identity.Resolve(identity.Username, identity.Required)))
	emailPolicy := identity.Resolve(identity.Email, identity.Required)
	require.EqualValues(t, 3, counts.Missing(emailPolicy))
	require.Error(t, validateIdentifierSwitch(emailPolicy, &counts))
	countsWithEmails := counts
	countsWithEmails.MissingEmail = 0
	require.NoError(t, validateIdentifierSwitch(emailPolicy, &countsWithEmails))
	mixed := identity.Resolve(identity.Mixed, identity.Optional)
	require.Error(t, validateIdentifierSwitch(mixed, &counts))
	counts.MissingBoth = 0
	require.NoError(t, validateIdentifierSwitch(mixed, &counts))
	for _, c := range []record.IdentifierCounts{{Emails: 1}, {Pending: 1}, {Registrations: 1}} {
		require.Error(t, validateIdentifierSwitch(identity.Resolve(identity.Username, identity.None), &c))
	}
	s := record.Settings{SelfRegistrationRequiresEmailVerification: true}
	require.True(t, s.SignupCompatible(mixed))
	s.SelfRegistrationEnabled = true
	require.False(t, s.SignupCompatible(mixed))
	require.True(t, s.SignupCompatible(identity.Resolve(identity.Username, identity.Required)))
}

func TestHandleSettingsSignInIdentifierGet(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/sign-in-identifier", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
		ID:               1,
		SignInIdentifier: identity.Mixed,
		EmailCollection:  identity.Optional,
	}))
	rr := httptest.NewRecorder()

	HandleSettingsSignInIdentifierGet().ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.SettingsSignInIdentifierResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, identity.Mixed, resp.SignInIdentifier)
	assert.Equal(t, identity.Optional, resp.EmailCollection)
}

func TestHandleSettingsSignInIdentifierPut_IncompatiblePolicyKeepsIdentifierInvalid(t *testing.T) {
	db := datamocks.NewDatabase(t)
	logger := handlersmocks.NewAuditLogger(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sign-in-identifier",
		bytes.NewBufferString(`{"signInIdentifier":"email","emailCollection":"none"}`))
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
	req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})

	rr := httptest.NewRecorder()
	HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	var resp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, i18n.ErrCodeIdentifierInvalid, resp.ErrorCode)
	assert.Equal(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
}

func TestHandleSettingsSignInIdentifierPut_RefusesIncompatibleSignup(t *testing.T) {
	db := datamocks.NewDatabase(t)
	logger := handlersmocks.NewAuditLogger(t)

	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(db, tx)
	db.On("AcquireSettingsRow", mock.Anything, tx, int64(1)).Return(nil).Once()
	db.On("GetSettingsByID", mock.Anything, tx, int64(1)).Return(&record.Settings{
		ID:                      1,
		SignInIdentifier:        identity.Email,
		EmailCollection:         identity.Required,
		SelfRegistrationEnabled: true,
		SelfRegistrationRequiresEmailVerification: true,
	}, nil).Once()

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sign-in-identifier",
		bytes.NewBufferString(`{"signInIdentifier":"email_or_username","emailCollection":"optional"}`))
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
	req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})

	rr := httptest.NewRecorder()
	HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	assert.Equal(t, i18n.ErrCodeSignupNeedsEmail, errorCodeOf(t, rr))
	db.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
	logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleSettingsSignInIdentifierPut_HumanActorLockoutAndAudit(t *testing.T) {
	const actorID int64 = 42
	consoleClient := &record.Client{
		ID:                       10,
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel1,
	}

	makeHumanReq := func(body string, settings *record.Settings) *http.Request {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sign-in-identifier", bytes.NewBufferString(body))
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithActingUserID(ctx, actorID)
		req = req.WithContext(ctx)
		return setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})
	}

	t.Run("disabled actor is refused before saving settings", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)

		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, actorID).Return(&record.User{
			ID: actorID, Subject: adminSubject, Enabled: false, PasswordHash: "hash",
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr,
			makeHumanReq(`{"signInIdentifier":"email_or_username","emailCollection":"optional"}`, &record.Settings{ID: 1}))

		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		db.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("stale actor subject mismatch is refused before saving settings", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)

		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, actorID).Return(&record.User{
			ID: actorID, Subject: "different-subject", Enabled: true, PasswordHash: "hash",
		}, nil).Once()

		rr := httptest.NewRecorder()
		HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr,
			makeHumanReq(`{"signInIdentifier":"email_or_username","emailCollection":"optional"}`, &record.Settings{ID: 1}))

		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		db.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("admin lockout refuses with validation error on signInIdentifier", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)

		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, actorID).Return(&record.User{
			ID: actorID, Subject: adminSubject, Enabled: true, PasswordHash: "",
		}, nil).Once()
		db.On("AcquireSettingsRow", mock.Anything, tx, int64(1)).Return(nil).Once()
		db.On("GetSettingsByID", mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID: 1, SignInIdentifier: identity.Email, EmailCollection: identity.Required,
			SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`,
		}, nil).Once()
		db.On("CountIdentifiers", mock.Anything, tx).Return(&record.IdentifierCounts{}, nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, consoleClient.ID).Return(consoleClient, nil).Once()

		rr := httptest.NewRecorder()
		HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr,
			makeHumanReq(`{"signInIdentifier":"email_or_username","emailCollection":"optional"}`, &record.Settings{ID: 1}))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var resp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, i18n.ErrCodeSettingsSignInMethodsAdminLevel1Unusable, resp.ErrorCode)
		assert.Equal(t, "/signInIdentifier", resp.ErrorField)
		db.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("switching to none cleans up expired rows and audits policy change", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)

		db.On("DeleteDeadPreRegistrations", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
		db.On("ClearLapsedPendingEmailChanges", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, actorID).Return(&record.User{
			ID: actorID, Subject: adminSubject, Enabled: true, Username: "admin", PasswordHash: "hash",
		}, nil).Once()
		db.On("AcquireSettingsRow", mock.Anything, tx, int64(1)).Return(nil).Once()
		db.On("GetSettingsByID", mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID: 1, SignInIdentifier: identity.Username, EmailCollection: identity.Optional,
			SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`,
		}, nil).Once()
		db.On("CountIdentifiers", mock.Anything, tx).Return(&record.IdentifierCounts{}, nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, consoleClient.ID).Return(consoleClient, nil).Once()
		db.On("UpdateSettings", mock.Anything, tx, mock.MatchedBy(func(s *record.Settings) bool {
			return s.SignInIdentifier == identity.Username && s.EmailCollection == identity.None
		})).Return(nil).Once()
		logger.On("Log", mock.Anything, audit.EventUpdatedSignInIdentifier, map[string]any{
			"logged_in_user":              adminSubject,
			"sign_in_identifier":          identity.Username,
			"email_collection":            identity.None,
			"previous_sign_in_identifier": identity.Username,
			"previous_email_collection":   identity.Optional,
		}).Return().Once()

		rr := httptest.NewRecorder()
		HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr,
			makeHumanReq(`{"signInIdentifier":"username","emailCollection":"none"}`, &record.Settings{ID: 1}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.SettingsSignInIdentifierResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, identity.Username, resp.SignInIdentifier)
		assert.Equal(t, identity.None, resp.EmailCollection)
	})

	t.Run("unchanged policy saves without writing an audit entry", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		logger := handlersmocks.NewAuditLogger(t)

		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(consoleClient, nil).Once()
		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("GetUserByIDForUpdate", mock.Anything, tx, actorID).Return(&record.User{
			ID: actorID, Subject: adminSubject, Enabled: true, Username: "admin", PasswordHash: "hash",
		}, nil).Once()
		db.On("AcquireSettingsRow", mock.Anything, tx, int64(1)).Return(nil).Once()
		db.On("GetSettingsByID", mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID: 1, SignInIdentifier: identity.Mixed, EmailCollection: identity.Optional,
			SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`,
		}, nil).Once()
		db.On("CountIdentifiers", mock.Anything, tx).Return(&record.IdentifierCounts{}, nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, consoleClient.ID).Return(consoleClient, nil).Once()
		db.On("UpdateSettings", mock.Anything, tx, mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr,
			makeHumanReq(`{"signInIdentifier":"email_or_username","emailCollection":"optional"}`, &record.Settings{ID: 1}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		logger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
