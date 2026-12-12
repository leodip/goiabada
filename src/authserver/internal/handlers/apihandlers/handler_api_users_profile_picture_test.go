package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// withPathValue sets a route's path value on the request and returns it.
func withPathValue(req *http.Request, key, value string) *http.Request {
	req.SetPathValue(key, value)
	return req
}

// setTokenContextWithClaims sets a JWT token with custom claims in the request context
func setTokenContextWithClaims(req *http.Request, claims map[string]interface{}) *http.Request {
	jwtToken := oauth.JWTToken{
		Claims: claims,
	}
	ctx := reqctx.WithValidatedToken(req.Context(), jwtToken)
	return req.WithContext(ctx)
}

func TestHandleUserProfilePictureGet_NoUserID(t *testing.T) {
	database := datamocks.NewDatabase(t)

	handler := HandleUserProfilePictureGet(database, testBaseURL)

	req, _ := http.NewRequest("GET", "/api/v1/admin/users//profile-picture", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "VALIDATION_ERROR", response["error_code"])
}

func TestHandleUserProfilePictureGet_InvalidUserID(t *testing.T) {
	database := datamocks.NewDatabase(t)

	handler := HandleUserProfilePictureGet(database, testBaseURL)

	req, _ := http.NewRequest("GET", "/api/v1/admin/users/invalid/profile-picture", nil)
	req.SetPathValue("id", "invalid")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "VALIDATION_ERROR", response["error_code"])
}

func TestHandleUserProfilePictureGet_UserNotFound(t *testing.T) {
	database := datamocks.NewDatabase(t)

	handler := HandleUserProfilePictureGet(database, testBaseURL)

	req, _ := http.NewRequest("GET", "/api/v1/admin/users/123/profile-picture", nil)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(nil, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusNotFound, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "NOT_FOUND", response["error_code"])

	database.AssertExpectations(t)
}

func TestHandleUserProfilePictureGet_HasPicture(t *testing.T) {
	database := datamocks.NewDatabase(t)

	handler := HandleUserProfilePictureGet(database, testBaseURL)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}

	req, _ := http.NewRequest("GET", "/api/v1/admin/users/123/profile-picture", nil)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil)
	database.On("UserHasProfilePicture", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(true, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	assert.JSONEq(t, `{"hasPicture":true,"pictureUrl":"`+testBaseURL+`/userinfo/picture/`+sub+`"}`, rr.Body.String())

	database.AssertExpectations(t)
}

func TestHandleUserProfilePictureGet_NoPicture(t *testing.T) {
	database := datamocks.NewDatabase(t)

	handler := HandleUserProfilePictureGet(database, testBaseURL)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}

	req, _ := http.NewRequest("GET", "/api/v1/admin/users/123/profile-picture", nil)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil)
	database.On("UserHasProfilePicture", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(false, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	assert.JSONEq(t, `{"hasPicture":false}`, rr.Body.String())

	database.AssertExpectations(t)
}

func TestHandleUserProfilePicturePost_NoUserID(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes)

	req, _ := http.NewRequest("POST", "/api/v1/admin/users//profile-picture", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "VALIDATION_ERROR", response["error_code"])
}

func TestHandleUserProfilePicturePost_InvalidUserID(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes)

	req, _ := http.NewRequest("POST", "/api/v1/admin/users/invalid/profile-picture", nil)
	req.SetPathValue("id", "invalid")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "VALIDATION_ERROR", response["error_code"])
}

func TestHandleUserProfilePicturePost_UserNotFound(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes)

	pictureData := createTestPNG(100, 100)
	req, err := createMultipartRequest("POST", "/api/v1/admin/users/123/profile-picture", "picture", pictureData)
	require.NoError(t, err)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(nil, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusNotFound, rr.Code)

	var response map[string]interface{}
	err = json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "NOT_FOUND", response["error_code"])

	database.AssertExpectations(t)
}

func TestHandleUserProfilePicturePost_InvalidImage(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}

	invalidImageData := []byte("not a valid image")
	req, err := createMultipartRequest("POST", "/api/v1/admin/users/123/profile-picture", "picture", invalidImageData)
	require.NoError(t, err)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err = json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	// The catalog key and its English sentence, through writeValidationError, as every other
	// validator on this API answers (#435).
	assert.Equal(t, "validator.image.unsupported_type", response["error_code"])
	assert.Equal(t, "The image type is not supported. Allowed types are JPEG, PNG, GIF and WebP.", response["error_description"])
}

// The size cap is the one the handler was handed, not the configured default: an image the
// default accepts is refused under a smaller injected cap, and the refusal names that cap (#434).
func TestHandleUserProfilePicturePost_RefusesAnImageOverTheCapItWasHanded(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, 64)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}

	pictureData := createTestPNG(100, 100)
	require.Greater(t, len(pictureData), 64)
	req, err := createMultipartRequest("POST", "/api/v1/admin/users/123/profile-picture", "picture", pictureData)
	require.NoError(t, err)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	assert.Equal(t, "validator.image.too_large", response["error_code"])
	assert.Equal(t, "The image can be at most 64 bytes.", response["error_description"])
}

func TestHandleUserProfilePicturePost_CreateNew(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}
	adminSub := fake.UUID()

	pictureData := createTestPNG(100, 100)
	req, err := createMultipartRequest("POST", "/api/v1/admin/users/123/profile-picture", "picture", pictureData)
	require.NoError(t, err)
	req.SetPathValue("id", "123")
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSub})
	rr := httptest.NewRecorder()

	tx := &sql.Tx{}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil).Once()
	datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("GetUserProfilePictureByUserID", mock.Anything, tx, int64(123)).Return(nil, nil).Once()
	database.On("CreateUserProfilePicture", mock.Anything, tx, mock.MatchedBy(func(pp *record.UserProfilePicture) bool {
		return pp.UserID == int64(123) && pp.ContentType == "image/png"
	})).Return(nil).Once()

	auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserProfilePicture, mock.MatchedBy(func(details map[string]interface{}) bool {
		return details["user_id"] == user.ID && details["logged_in_user"] == adminSub
	})).Return().Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	assert.JSONEq(t, `{"success":true,"pictureUrl":"`+testBaseURL+`/userinfo/picture/`+sub+`"}`, rr.Body.String())
	assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserProfilePictureByUserID", "CreateUserProfilePicture"}, callsOn(database, tx))

	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

func TestHandleUserProfilePicturePost_UpdateExisting(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}
	existingPicture := &record.UserProfilePicture{
		ID:          1,
		UserID:      123,
		Picture:     []byte("old picture data"),
		ContentType: "image/jpeg",
	}
	adminSub := fake.UUID()

	pictureData := createTestPNG(100, 100)
	req, err := createMultipartRequest("POST", "/api/v1/admin/users/123/profile-picture", "picture", pictureData)
	require.NoError(t, err)
	req.SetPathValue("id", "123")
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSub})
	rr := httptest.NewRecorder()

	tx := &sql.Tx{}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil).Once()
	datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("GetUserProfilePictureByUserID", mock.Anything, tx, int64(123)).Return(existingPicture, nil).Once()
	database.On("UpdateUserProfilePicture", mock.Anything, tx, mock.MatchedBy(func(pp *record.UserProfilePicture) bool {
		return pp.ID == existingPicture.ID && pp.ContentType == "image/png"
	})).Return(nil).Once()

	auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserProfilePicture, mock.MatchedBy(func(details map[string]interface{}) bool {
		return details["user_id"] == user.ID && details["logged_in_user"] == adminSub
	})).Return().Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	assert.JSONEq(t, `{"success":true,"pictureUrl":"`+testBaseURL+`/userinfo/picture/`+sub+`"}`, rr.Body.String())
	assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserProfilePictureByUserID", "UpdateUserProfilePicture"}, callsOn(database, tx))

	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

func TestHandleUserProfilePictureDelete_NoUserID(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePictureDelete(database, auditLogger)

	req, _ := http.NewRequest("DELETE", "/api/v1/admin/users//profile-picture", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "VALIDATION_ERROR", response["error_code"])
}

func TestHandleUserProfilePictureDelete_InvalidUserID(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePictureDelete(database, auditLogger)

	req, _ := http.NewRequest("DELETE", "/api/v1/admin/users/invalid/profile-picture", nil)
	req.SetPathValue("id", "invalid")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "VALIDATION_ERROR", response["error_code"])
}

func TestHandleUserProfilePictureDelete_UserNotFound(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePictureDelete(database, auditLogger)

	req, _ := http.NewRequest("DELETE", "/api/v1/admin/users/123/profile-picture", nil)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(nil, nil)

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusNotFound, rr.Code)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "NOT_FOUND", response["error_code"])

	database.AssertExpectations(t)
}

func TestHandleUserProfilePictureDelete_Success(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePictureDelete(database, auditLogger)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}
	adminSub := fake.UUID()

	req, _ := http.NewRequest("DELETE", "/api/v1/admin/users/123/profile-picture", nil)
	req.SetPathValue("id", "123")
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage", "sub": adminSub})
	rr := httptest.NewRecorder()

	tx := &sql.Tx{}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil).Once()
	datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("DeleteUserProfilePicture", mock.Anything, tx, int64(123)).Return(nil).Once()

	auditLogger.On("Log", mock.Anything, audit.EventDeletedUserProfilePicture, mock.MatchedBy(func(details map[string]interface{}) bool {
		return details["user_id"] == user.ID && details["logged_in_user"] == adminSub
	})).Return().Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	assert.JSONEq(t, `{"success":true}`, rr.Body.String())
	assert.Equal(t, []string{"AcquireManagePermissionRow", "DeleteUserProfilePicture"}, callsOn(database, tx))

	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

func TestHandleUserProfilePictureDelete_DatabaseError(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleUserProfilePictureDelete(database, auditLogger)

	sub := fake.UUID()
	user := &record.User{ID: 123, Subject: sub, Enabled: true}

	req, _ := http.NewRequest("DELETE", "/api/v1/admin/users/123/profile-picture", nil)
	req.SetPathValue("id", "123")
	rr := httptest.NewRecorder()

	tx := &sql.Tx{}
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(user, nil).Once()
	// No token: the target ceiling reads what the user holds, and an ordinary user's write goes on.
	expectHoldsNothing(database, 123)
	stub := datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	expectHoldsNothingOn(database, tx, 123)
	database.On("DeleteUserProfilePicture", mock.Anything, tx, int64(123)).Return(assert.AnError).Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	require.ErrorIs(t, stub.BodyErr, assert.AnError)

	var response map[string]interface{}
	err := json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", response["error_code"])

	database.AssertExpectations(t)
}
