package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func testRememberedBrowserEligibleUser(id int64, subject string) *record.User {
	return &record.User{
		ID:                  id,
		Subject:             subject,
		Enabled:             true,
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("encrypted-otp-secret"),
		AuthStateGeneration: 3,
		OTPConfigGeneration: 2,
	}
}

func TestHandleAccountRememberedBrowsersGet(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.June, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }
	reqSettings := &record.Settings{ID: 1}

	t.Run("missing token fails with 500", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		rr := httptest.NewRecorder()

		handleAccountRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("missing settings fails with 500", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req = setTokenContextWithClaims(req, map[string]interface{}{"sub": "sub-1"})
		rr := httptest.NewRecorder()

		handleAccountRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("subject lookup error fails with 500", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		db.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), "sub-err").Return(nil, errors.New("db down")).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		req = setTokenContextWithClaims(req, map[string]interface{}{"sub": "sub-err"})
		rr := httptest.NewRecorder()

		handleAccountRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("absent user at subject lookup or inside locked transaction returns 404", func(t *testing.T) {
		t.Parallel()

		// Absent on initial lookup
		db1 := datamocks.NewDatabase(t)
		db1.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), "sub-missing").Return(nil, nil).Once()
		req1 := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req1 = req1.WithContext(reqctx.WithSettings(req1.Context(), reqSettings))
		req1 = setTokenContextWithClaims(req1, map[string]interface{}{"sub": "sub-missing"})
		rr1 := httptest.NewRecorder()
		handleAccountRememberedBrowsersGetWithClock(db1, fixedClock).ServeHTTP(rr1, req1)
		require.Equal(t, http.StatusNotFound, rr1.Code)
		var errResp1 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr1.Body.Bytes(), &errResp1))
		assert.Equal(t, "NOT_FOUND", errResp1.ErrorCode)

		// Deleted concurrently before lock acquisition
		db2 := datamocks.NewDatabase(t)
		tx2 := new(sql.Tx)
		user := testRememberedBrowserEligibleUser(42, "sub-gone")
		db2.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), "sub-gone").Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(db2, tx2)
		db2.EXPECT().GetUserByIDForUpdate(mock.Anything, tx2, int64(42)).Return(nil, nil).Once()
		req2 := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req2 = req2.WithContext(reqctx.WithSettings(req2.Context(), reqSettings))
		req2 = setTokenContextWithClaims(req2, map[string]interface{}{"sub": "sub-gone"})
		rr2 := httptest.NewRecorder()
		handleAccountRememberedBrowsersGetWithClock(db2, fixedClock).ServeHTTP(rr2, req2)
		require.Equal(t, http.StatusNotFound, rr2.Code)
		var errResp2 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr2.Body.Bytes(), &errResp2))
		assert.Equal(t, "NOT_FOUND", errResp2.ErrorCode)
	})

	t.Run("service error inside transaction fails with 500", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		user := testRememberedBrowserEligibleUser(42, "sub-fail")
		db.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), "sub-fail").Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, int64(42)).Return(nil, errors.New("lock timeout")).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		req = setTokenContextWithClaims(req, map[string]interface{}{"sub": "sub-fail"})
		rr := httptest.NewRecorder()

		handleAccountRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("maps active entries with exact wire shape and explicit null lastUsedAt", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		user := testRememberedBrowserEligibleUser(42, "sub-ok")
		createdAt := now.Add(-2 * time.Hour).Add(123 * time.Microsecond)
		lastUsedAt := now.Add(-10 * time.Minute)
		rows := []record.RememberedBrowser{
			{
				ID:                  20,
				UserID:              42,
				ManagementID:        "0123456789abcdef0123456789abcdef",
				BrowserName:         "Firefox 132",
				BrowserOS:           "Linux",
				CreatedAt:           createdAt,
				LastUsedAt:          sql.NullTime{},
				ExpiresAt:           createdAt.Add(30 * 24 * time.Hour), // capped to 7d by locked settings
				AuthStateGeneration: user.AuthStateGeneration,
				OTPConfigGeneration: user.OTPConfigGeneration,
			},
			{
				ID:                  19,
				UserID:              42,
				ManagementID:        "fedcba9876543210fedcba9876543210",
				BrowserName:         "Chrome 131",
				BrowserOS:           "macOS",
				CreatedAt:           createdAt.Add(-time.Hour),
				LastUsedAt:          sql.NullTime{Time: lastUsedAt, Valid: true},
				ExpiresAt:           createdAt.Add(3 * 24 * time.Hour),
				AuthStateGeneration: user.AuthStateGeneration,
				OTPConfigGeneration: user.OTPConfigGeneration,
			},
			{
				ID:                  18,
				UserID:              42,
				ManagementID:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				BrowserName:         "Stale Browser",
				BrowserOS:           "Windows",
				CreatedAt:           createdAt.Add(-2 * time.Hour),
				ExpiresAt:           now, // equality is expired
				AuthStateGeneration: user.AuthStateGeneration,
				OTPConfigGeneration: user.OTPConfigGeneration,
			},
		}

		db.EXPECT().GetUserBySubject(mock.Anything, (*sql.Tx)(nil), "sub-ok").Return(user, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, int64(42)).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID:                          1,
			RememberBrowserEnabled:      true,
			RememberBrowserLifetimeDays: 7,
		}, nil).Once()
		db.EXPECT().GetRememberedBrowsersByUserIDForUpdate(mock.Anything, tx, int64(42)).Return(rows, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		req = setTokenContextWithClaims(req, map[string]interface{}{"sub": "sub-ok"})
		rr := httptest.NewRecorder()

		handleAccountRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))

		expectedExpires0 := createdAt.Add(7 * 24 * time.Hour).Format(time.RFC3339Nano)
		expectedExpires1 := createdAt.Add(3 * 24 * time.Hour).Format(time.RFC3339Nano)
		assert.JSONEq(t, `{
			"rememberedBrowsers": [
				{
					"managementId": "0123456789abcdef0123456789abcdef",
					"browserName": "Firefox 132",
					"browserOS": "Linux",
					"createdAt": "`+createdAt.Format(time.RFC3339Nano)+`",
					"lastUsedAt": null,
					"expiresAt": "`+expectedExpires0+`"
				},
				{
					"managementId": "fedcba9876543210fedcba9876543210",
					"browserName": "Chrome 131",
					"browserOS": "macOS",
					"createdAt": "`+createdAt.Add(-time.Hour).Format(time.RFC3339Nano)+`",
					"lastUsedAt": "`+lastUsedAt.Format(time.RFC3339Nano)+`",
					"expiresAt": "`+expectedExpires1+`"
				}
			]
		}`, rr.Body.String())
	})
}

func TestHandleUserRememberedBrowsersGet(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.June, 10, 12, 0, 0, 0, time.UTC)
	fixedClock := func() time.Time { return now }
	reqSettings := &record.Settings{ID: 1}

	for _, tc := range []struct {
		name     string
		id       string
		wantDesc string
	}{
		{"empty id", "", "User ID is required"},
		{"non-numeric id", "abc", "Invalid user ID format"},
		{"zero id", "0", "Invalid user ID format"},
		{"negative id", "-9", "Invalid user ID format"},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/"+tc.id+"/remembered-browsers", nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
			req.SetPathValue("id", tc.id)
			rr := httptest.NewRecorder()

			handleUserRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
			require.Equal(t, http.StatusBadRequest, rr.Code)
			var errResp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			assert.Equal(t, tc.wantDesc, errResp.ErrorDescription)
		})
	}

	t.Run("missing settings fails with 500", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/7/remembered-browsers", nil)
		req.SetPathValue("id", "7")
		rr := httptest.NewRecorder()

		handleUserRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("absent user returns 404", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, int64(999)).Return(nil, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/999/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		req.SetPathValue("id", "999")
		rr := httptest.NewRecorder()

		handleUserRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		require.Equal(t, http.StatusNotFound, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "NOT_FOUND", errResp.ErrorCode)
	})

	t.Run("service failure returns 500", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, int64(7)).Return(testRememberedBrowserEligibleUser(7, "sub-7"), nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(nil, errors.New("settings read failed")).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/7/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		req.SetPathValue("id", "7")
		rr := httptest.NewRecorder()

		handleUserRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})

	t.Run("disabled locked settings returns empty array for existing user", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, int64(7)).Return(testRememberedBrowserEligibleUser(7, "sub-7"), nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(&record.Settings{
			ID:                          1,
			RememberBrowserEnabled:      false,
			RememberBrowserLifetimeDays: 30,
		}, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/7/remembered-browsers", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), reqSettings))
		req.SetPathValue("id", "7")
		rr := httptest.NewRecorder()

		handleUserRememberedBrowsersGetWithClock(db, fixedClock).ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, `{"rememberedBrowsers":[]}`+"\n", rr.Body.String())
	})
}
