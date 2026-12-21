package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The gender a profile PUT accepts and the value it stores (#443 decision 13). GET returns the
// word, so a PUT takes the word as well as the digit the admin console's forms post, and stores
// the word either way; anything else is refused as it always was. The stored words are literals,
// the strings the OIDC gender claim carries.

// genderAccepted is each spelling a profile PUT takes, and the value it stores for it.
var genderAccepted = []struct {
	sent   string
	stored string
}{
	{"0", "female"},
	{"1", "male"},
	{"2", "other"},
	{"female", "female"},
	{"male", "male"},
	{"other", "other"},
	{"", ""},
}

// genderRefused is a spelling no gender has: a capital, a digit past the range, a stray letter.
var genderRefused = []string{"Male", "3", "x"}

const profileTestUserID = int64(42)

func adminProfilePutRequest(t *testing.T, gender string) *http.Request {
	t.Helper()
	body, err := json.Marshal(api.UpdateUserProfileRequest{GivenName: "Ada", FamilyName: "Lovelace", Gender: gender})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/profile", bytes.NewReader(body))
	req.SetPathValue("id", "42")
	return setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSubject})
}

// requireGenderRefused asserts the 400 and the error code a gender no profile can carry has
// always been answered with.
func requireGenderRefused(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rr.Code)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, i18n.ErrCodeProfileGenderInvalid, body["error_code"])
	assert.Equal(t, "Gender is invalid.", body["error_description"])
}

func expectUserWriteTx(database *datamocks.Database, tx *sql.Tx, locked *record.User) {
	datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("GetUserByIDForUpdate", mock.Anything, tx, locked.ID).Return(locked, nil).Once()
}

func TestHandleUserProfilePut_StoresTheGenderWordForEitherSpelling(t *testing.T) {
	for _, tc := range genderAccepted {
		t.Run("sent "+tc.sent, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx := &sql.Tx{}

			// The row starts with a gender, so the empty row shows the PUT clearing it.
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), profileTestUserID).
				Return(&record.User{ID: profileTestUserID, Subject: "sub-42", Gender: "other"}, nil).Once()
			expectUserWriteTx(database, tx, &record.User{ID: profileTestUserID, Subject: "sub-42", Gender: "other"})
			var stored *record.User
			database.On("SetUserProfile", mock.Anything, tx, mock.Anything, false).
				Run(func(args mock.Arguments) { stored = args.Get(2).(*record.User) }).
				Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserProfile, mock.Anything).Return().Once()

			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, &recordingAccountNotifier{}).
				ServeHTTP(rr, adminProfilePutRequest(t, tc.sent))

			require.Equal(t, http.StatusOK, rr.Code)
			require.NotNil(t, stored)
			assert.Equal(t, tc.stored, stored.Gender)

			var body api.UpdateUserResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, tc.stored, body.User.Gender)
			database.AssertExpectations(t)
		})
	}
}

func TestHandleUserProfilePut_RefusesAnyOtherGender(t *testing.T) {
	for _, sent := range genderRefused {
		t.Run("sent "+sent, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			// No write and no audit record are stubbed: the mocks fail the test on either.
			database.On("GetUserByID", mock.Anything, mock.Anything, profileTestUserID).
				Return(&record.User{ID: profileTestUserID, Subject: "sub-42", Gender: "other"}, nil).Once()

			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, &recordingAccountNotifier{}).
				ServeHTTP(rr, adminProfilePutRequest(t, sent))

			requireGenderRefused(t, rr)
		})
	}
}

// The name may have been added since the first read. Clearing it through a
// profile save is then a credential change, even though the form sent no name.
func TestHandleUserProfilePut_ProtectsSignInNameUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name   string
		actor  int64
		status int
		code   string
	}{
		{"own account", profileTestUserID, http.StatusForbidden, "SELF_CHANGE_REQUIRES_ACCOUNT"},
		{"another administrator", 7, http.StatusUnauthorized, "INSUFFICIENT_USER_AUTHENTICATION"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			original := record.User{ID: profileTestUserID, Subject: "sub-42", Email: "ana@example.com"}
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), original.ID).Return(&original, nil).Once()
			locked := original
			locked.Username = "Ana23"
			expectUserWriteTx(database, tx, &locked)
			settings := &record.Settings{ID: 1, SignInIdentifier: "email_or_username", EmailCollection: "optional", AdminVerification: record.AdminSelective}
			database.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(settings, nil).Once()
			if tc.actor != original.ID {
				expectUserAdminDirectlyOn(database, tx, original.ID)
			}
			r := adminProfilePutRequest(t, "")
			token, ok := reqctx.ValidatedTokenFrom(r.Context())
			require.True(t, ok)
			ctx := reqctx.WithBearerToken(r.Context(), token)
			ctx = reqctx.WithSettings(ctx, settings)
			ctx = reqctx.WithActingUserID(ctx, tc.actor)
			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), handlersmocks.NewAuditLogger(t), &recordingAccountNotifier{}).ServeHTTP(rr, r.WithContext(ctx))
			require.Equal(t, tc.status, rr.Code, rr.Body.String())
			assert.Contains(t, rr.Body.String(), tc.code)
			if tc.code == "SELF_CHANGE_REQUIRES_ACCOUNT" {
				assert.Contains(t, rr.Body.String(), "Use the auth server's account pages")
			}
		})
	}
}

func TestHandleUserProfilePut_ClearingUsernamePolicyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		email    string
		wantCode string
	}{
		{"username mode requires username", "username", "ana@example.com", i18n.ErrCodeUsernameRequired},
		{"mixed mode without email refuses removing only identifier", "email_or_username", "", i18n.ErrCodeUsernameRequiredWithoutEmail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			original := record.User{ID: profileTestUserID, Subject: "sub-42", Email: tc.email, Username: "NoMailUser"}
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), original.ID).Return(&original, nil).Once()
			expectUserWriteTx(database, tx, &original)
			settings := &record.Settings{ID: 1, SignInIdentifier: tc.mode, EmailCollection: "optional"}
			database.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(settings, nil).Once()

			r := adminProfilePutRequest(t, "")
			r = r.WithContext(reqctx.WithSettings(r.Context(), settings))
			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), handlersmocks.NewAuditLogger(t), &recordingAccountNotifier{}).ServeHTTP(rr, r)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var resp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, tc.wantCode, resp.ErrorCode)
			assert.NotEqual(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
			database.AssertNotCalled(t, "SetUserProfile", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleUserProfilePut_UniqueViolationReturnsUsernameAlreadyExists(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	notifier := &recordingAccountNotifier{}
	tx := &sql.Tx{}

	original := record.User{ID: profileTestUserID, Subject: "sub-42", Email: "ana@example.com", Username: "OldName"}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), original.ID).Return(&original, nil).Once()
	database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), original.Subject).Return(&original, nil).Once()
	database.On("GetUserByUsername", mock.Anything, (*sql.Tx)(nil), "TakenName").Return(nil, nil).Once()
	expectUserWriteTx(database, tx, &original)
	settings := &record.Settings{ID: 1, SignInIdentifier: "email_or_username", EmailCollection: "optional"}
	database.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(settings, nil).Once()
	database.On("SetUserProfile", mock.Anything, tx, mock.MatchedBy(func(u *record.User) bool {
		return u.Username == "TakenName"
	}), false).Return(data.ErrUniqueViolation).Once()

	body, err := json.Marshal(api.UpdateUserProfileRequest{
		Username:   "TakenName",
		GivenName:  "Ada",
		FamilyName: "Lovelace",
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/42/profile", bytes.NewReader(body))
	req.SetPathValue("id", "42")
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
	req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})

	rr := httptest.NewRecorder()
	HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, notifier).ServeHTTP(rr, req)

	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	assert.Equal(t, "USERNAME_ALREADY_EXISTS", errorCodeOf(t, rr))
	assert.Empty(t, notifier.sent)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}
