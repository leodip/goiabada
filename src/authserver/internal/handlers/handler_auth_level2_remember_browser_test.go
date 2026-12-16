package handlers

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func newLevel2ParticipatingAuthContext(now time.Time, user *record.User, maxDays int) *ceremony.AuthContext {
	req := ceremony.Request{
		CeremonyID:             "cer-rb-l2-1",
		ClientID:               "app-1",
		ResponseType:           "code",
		RedirectURI:            "https://app.example.com/cb",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: maxDays,
		RequestedScope:         "openid",
	}
	ac := ceremony.NewAuthContext(req)
	ac.Scope = "openid"
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-2*time.Minute))
	ac.AuthState = ceremony.AuthStateRequiresLevel2
	return ac
}

func makeActiveRememberedRow(user *record.User, now time.Time, mgmtID string) *record.RememberedBrowser {
	return &record.RememberedBrowser{
		ID:                  77,
		UserID:              user.ID,
		ManagementID:        mgmtID,
		BrowserName:         "Firefox",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-2 * time.Hour),
		ExpiresAt:           now.Add(20 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		OTPConfigGeneration: user.OTPConfigGeneration,
	}
}

func TestHandleAuthLevel2Get_RememberBrowserSkipSelection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)
	const mgmtID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	t.Run("eligible fresh password with active remembered entry selects provisional skip and redirects to /auth/completed", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newLevel2ParticipatingAuthContext(now, user, 30)
		expected, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		// checkStepProof + SelectSkipCandidate each read the user once.
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Twice()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(makeActiveRememberedRow(user, now, mgmtID), nil).Once()

		var savedSkip *ceremony.RememberBrowserSkip
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expected, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			if got.AuthState != ceremony.AuthStateAuthenticationCompleted ||
				got.AuthMethods != "pwd" ||
				got.RememberBrowserSkip == nil ||
				!got.RememberBrowserSkip.Valid() ||
				got.RememberBrowserSpent ||
				got.RememberBrowserSkipAttempted {
				return false
			}
			var decoded rememberedbrowser.SkipReference
			if err := got.RememberBrowserSkip.Reference.Decode(&decoded); err != nil || !decoded.IsSelected() {
				return false
			}
			savedSkip = got.RememberBrowserSkip
			return true
		})).Return(nil).Once()

		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/completed")
		require.NotNil(t, savedSkip)
		assert.NotEmpty(t, savedSkip.AttemptID)
		assert.Nil(t, findRememberBrowserSetCookie(rr), "selection must never emit or clear cookies")
	})

	t.Run("proof runs before cookie lookup: expired password restarts at /auth/level1 without querying remembered_browsers", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newLevel2ParticipatingAuthContext(now, user, 30)
		expired := now.Add(-31 * time.Minute)
		ac.Level1VerifiedAt = &expired
		expected, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expected, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresLevel1 && got.RememberBrowserSkip == nil
		})).Return(nil).Once()

		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/level1")
	})

	t.Run("plain HTTP ignores valid cookie and routes to /auth/otp without querying remembered_browsers", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newLevel2ParticipatingAuthContext(now, user, 30)
		expected, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expected, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateLevel2OTP && got.RememberBrowserSkip == nil
		})).Return(nil).Once()

		httpPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    &httpPolicy,
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/otp")
	})

	t.Run("prior failed skip attempt prevents selecting another skip in this attempt", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newLevel2ParticipatingAuthContext(now, user, 30)
		ac.RememberBrowserSkipAttempted = true
		expected, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expected, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateLevel2OTP &&
				got.RememberBrowserSkip == nil &&
				got.RememberBrowserSkipAttempted
		})).Return(nil).Once()

		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/otp")
	})

	t.Run("SSO session-only step-up never calls SelectSkipCandidate and routes to /auth/otp", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		sess := &record.UserSession{
			ID:                  11,
			SessionIdentifier:   "sess-sso-11",
			UserID:              user.ID,
			AuthTime:            now.Add(-5 * time.Minute),
			AuthMethods:         "pwd",
			ACRLevel:            record.ACRLevel1,
			AuthStateGeneration: user.AuthStateGeneration,
		}
		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:             "cer-rb-l2-sso",
			ClientID:               "app-1",
			ResponseType:           "code",
			RedirectURI:            "https://app.example.com/cb",
			TargetACRLevel:         record.ACRLevel2Optional.String(),
			RememberBrowserMaxDays: 30,
			RequestedScope:         "openid",
		})
		ac.AdoptSession(sess)
		ac.AuthState = ceremony.AuthStateRequiresLevel2

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sess.SessionIdentifier).Return(sess, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateLevel2OTP && got.RememberBrowserSkip == nil
		})).Return(nil).Once()

		handler := buildAuthLevel2Get(authLevel2GetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sess.SessionIdentifier))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/otp")
	})

	t.Run("foreign, expired, or duplicate-cookie evidence falls back to /auth/otp", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			cookies []string
			setupDB func(db *datamocks.Database, user *record.User)
		}{
			{
				name:    "duplicate cookie ignored without DB lookup",
				cookies: []string{rememberedBrowserCookieName + "=" + validRawSecret, rememberedBrowserCookieName + "=" + validRawSecret},
				setupDB: func(*datamocks.Database, *record.User) {},
			},
			{
				name:    "foreign entry ignored",
				cookies: []string{rememberedBrowserCookieName + "=" + validRawSecret},
				setupDB: func(db *datamocks.Database, user *record.User) {
					row := makeActiveRememberedRow(user, now, mgmtID)
					row.UserID = user.ID + 999
					db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(row, nil).Once()
				},
			},
			{
				name:    "expired entry ignored",
				cookies: []string{rememberedBrowserCookieName + "=" + validRawSecret},
				setupDB: func(db *datamocks.Database, user *record.User) {
					row := makeActiveRememberedRow(user, now, mgmtID)
					row.ExpiresAt = now // equality is expired
					db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(row, nil).Once()
					db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, _ := newEnrolledOTPUserForRememberBrowser(t)
				ac := newLevel2ParticipatingAuthContext(now, user, 30)
				expected, expOK := ac.RememberBrowserExpectation()
				require.True(t, expOK)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
				tc.setupDB(db, user)
				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expected, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					return got.AuthState == ceremony.AuthStateLevel2OTP && got.RememberBrowserSkip == nil
				})).Return(nil).Once()

				handler := buildAuthLevel2Get(authLevel2GetDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
					now:                func() time.Time { return now },
				})

				req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
				for _, c := range tc.cookies {
					req.Header.Add("Cookie", c)
				}
				req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Contains(t, rr.Header().Get("Location"), "/auth/otp")
			})
		}
	})
}

func TestHandleAuthLevel2Get_RememberBrowserSkipSelection_LookupErrorLogsRedactedWarning(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)

	logs := logtest.CaptureSlog(t)
	user, _ := newEnrolledOTPUserForRememberBrowser(t)
	ac := newLevel2ParticipatingAuthContext(now, user, 30)
	expected, expOK := ac.RememberBrowserExpectation()
	require.True(t, expOK)

	db := datamocks.NewDatabase(t)
	store := handlersmocks.NewCeremonyStore(t)
	renderer := handlersmocks.NewPageRenderer(t)
	auditLog := handlersmocks.NewAuditLogger(t)
	sessions := handlersmocks.NewUserSessionManager(t)

	store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
	db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(nil, errors.New("db temporarily unavailable")).Once()
	store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expected, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
		return got.AuthState == ceremony.AuthStateLevel2OTP && got.RememberBrowserSkip == nil
	})).Return(nil).Once()

	handler := buildAuthLevel2Get(authLevel2GetDeps{
		pageRenderer:       renderer,
		ceremonyStore:      store,
		userSessionManager: sessions,
		database:           db,
		auditLogger:        auditLog,
		rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
		now:                func() time.Time { return now },
	})

	req := httptest.NewRequest(http.MethodGet, "/auth/level2?ceremony="+ac.Request().CeremonyID, nil)
	req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
	req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Contains(t, rr.Header().Get("Location"), "/auth/otp")
	assertRedactedRememberBrowserLog(t, logs, slog.LevelWarn, user.ID, validRawSecret, independentSHA256Hex(validRawSecret))
}
