package handlers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func independentSHA256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func assertRedactedRememberBrowserLog(t *testing.T, logs *logtest.SlogCapture, wantLevel slog.Level,
	wantUserID int64, forbidden ...string) {
	t.Helper()
	found := false
	for _, rec := range logs.Records() {
		if rec.Level != wantLevel {
			continue
		}
		if uid, ok := rec.Attrs["user_id"]; ok && uid == wantUserID {
			if _, hasErr := rec.Attrs["error"]; hasErr {
				found = true
				break
			}
		}
	}
	assert.True(t, found, "expected %s log record with user_id=%d and error attribute; got: %s", wantLevel, wantUserID, logs.Text())
	text := logs.Text()
	for _, secret := range forbidden {
		if secret == "" {
			continue
		}
		assert.NotContains(t, text, secret)
	}
}

func newCompletedOptInAuthContext(now time.Time, user *record.User, keepSignedIn *bool) *ceremony.AuthContext {
	req := ceremony.Request{
		CeremonyID:             "cer-rb-comp-1",
		ClientID:               "app-1",
		ResponseType:           "code",
		RedirectURI:            "https://app.example.com/cb",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: 30,
		RequestedScope:         "openid",
	}
	ac := ceremony.NewAuthContext(req)
	ac.Scope = "openid"
	ac.RecordPasswordVerified(user, now.Add(-2*time.Minute), nil)
	ac.RecordOTPVerified(now.Add(-30*time.Second), user.OTPConfigGeneration, false)
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.KeepSignedIn = keepSignedIn
	authGen := user.AuthStateGeneration
	otpGen := user.OTPConfigGeneration
	ac.RememberBrowserOptIn = &ceremony.RememberBrowserOptIn{
		OfferID:             "offer-comp-1",
		DisplayedDays:       30,
		AcceptedDays:        30,
		ProofKind:           ceremony.RememberBrowserProofKindPasswordAndExistingTOTP,
		PasswordVerifiedAt:  now.Add(-2 * time.Minute),
		OTPVerifiedAt:       now.Add(-30 * time.Second),
		AuthStateGeneration: &authGen,
		OTPConfigGeneration: &otpGen,
	}
	return ac
}

func newCommittedOptInResult(now time.Time, mgmtID string, removals ...rememberedbrowser.Removal) rememberedbrowser.OptInResult {
	exp := now.Add(30 * 24 * time.Hour)
	return rememberedbrowser.OptInResult{
		Created: true,
		Entry: &rememberedbrowser.ActiveEntry{
			ManagementID: mgmtID,
			BrowserName:  "Firefox",
			BrowserOS:    "Linux",
			CreatedAt:    now,
			ExpiresAt:    exp,
		},
		Issued:        rememberedbrowser.MintIssuedCookie(exp),
		AuditRemovals: removals,
	}
}

func expectCompletionNoSession(db *datamocks.Database, sessions *handlersmocks.UserSessionManager) {
	db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Maybe()
	db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Maybe()
	sessions.EXPECT().HasValidUserSession((*record.UserSession)(nil), mock.Anything, mock.Anything, mock.Anything).Return(false).Maybe()
}

func expectCompletionExistingSession(db *datamocks.Database, sess *record.UserSession, user *record.User) {
	sess.User = *user
	db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sess.SessionIdentifier).Return(sess, nil).Once()
	db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()
}

func findRememberBrowserSetCookie(rr *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rr.Result().Cookies() {
		if c.Name == rememberedBrowserCookieName {
			return c
		}
	}
	return nil
}

type fakeLegalDocuments struct {
	owed []legaldocuments.InEffect
}

func (f fakeLegalDocuments) Owed(_ context.Context, _ *record.Client, _ int64) ([]legaldocuments.InEffect, error) {
	return f.owed, nil
}

func TestHandleAuthCompletedGet_RememberBrowserOptIn(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	t.Run("Stay signed in pause leaves pending opt-in untouched and binds nothing", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newCompletedOptInAuthContext(now, user, nil)
		expectedBefore, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresKeepSignedIn &&
				got.RememberBrowserOptIn != nil &&
				got.RememberBrowserOptIn.OfferID == "offer-comp-1" &&
				!got.RememberBrowserSpent
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		settings := newEligibleRememberBrowserSettings(true, 30)
		settings.KeepSignedIn = record.KeepSignedInAsk
		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/keep-signed-in")
		assert.Nil(t, findRememberBrowserSetCookie(rr))
	})

	t.Run("Stay signed in yes and no both bind with opt-in and publish cookie only after final save", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name         string
			keepSignedIn bool
		}{
			{"Stay signed in yes", true},
			{"Stay signed in no", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, _ := newEnrolledOTPUserForRememberBrowser(t)
				keep := tc.keepSignedIn
				ac := newCompletedOptInAuthContext(now, user, &keep)
				expectedConsume, ok := ac.RememberBrowserExpectation()
				require.True(t, ok)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)
				perms := handlersmocks.NewPermissionChecker(t)

				var events []string
				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				expectCompletionNoSession(db, sessions)
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
				client := newEligibleRememberBrowserClient(true)
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

				consumedNext := ceremony.RememberBrowserExpectation{
					CeremonyID: ac.Request().CeremonyID,
					Stage:      ceremony.AuthStateAuthenticationCompleted,
					Kind:       ceremony.RememberBrowserWorkSpent,
					Revision:   "rev-after-consume",
				}
				store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).RunAndReturn(
					func(_ http.ResponseWriter, _ *http.Request, _ ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
						events = append(events, "consume")
						return ceremony.ConsumedRememberedBrowserWork{
							Kind:         ceremony.RememberBrowserWorkOptIn,
							OptIn:        ac.RememberBrowserOptIn,
							NextRevision: consumedNext.Revision,
						}, nil
					}).Once()

				mgmtID := "0123456789abcdef0123456789abcdef"
				oldMgmtID := "fedcba9876543210fedcba9876543210"
				optInRes := newCommittedOptInResult(now, mgmtID, rememberedbrowser.Removal{
					UserID:       user.ID,
					ManagementID: oldMgmtID,
					Reason:       rememberedbrowser.ChangeReasonReplaced,
				})
				newSess := &record.UserSession{
					ID:                501,
					SessionIdentifier: "new-sess-501",
					UserID:            user.ID,
					AuthTime:          now.Add(-2 * time.Minute),
					AuthMethods:       oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
					ACRLevel:          record.ACRLevel2Optional,
					KeepSignedIn:      tc.keepSignedIn,
				}
				store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
				sessions.EXPECT().StartNewUserSessionWithOptIn(
					mock.Anything,
					client.ID,
					mock.MatchedBy(func(auth usersession.Authentication) bool {
						return auth.UserID == user.ID &&
							auth.KeepSignedIn == tc.keepSignedIn &&
							auth.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String()
					}),
					user.AuthStateGeneration,
					mock.Anything,
					mock.Anything,
					mock.Anything,
					(*record.UserSession)(nil),
					mock.Anything,
					mock.MatchedBy(func(opt *usersession.RememberedBrowserOptIn) bool {
						return opt != nil &&
							opt.OptIn != nil &&
							opt.OptIn.AcceptedDays == 30 &&
							opt.OptIn.ProofKind == ceremony.RememberBrowserProofKindPasswordAndExistingTOTP
					}),
				).RunAndReturn(func(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserOptIn) (*record.UserSession, []usersession.Removal, rememberedbrowser.OptInResult, error) {
					events = append(events, "bind")
					return newSess, nil, optInRes, nil
				}).Once()

				auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
				auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserForgotten, mock.MatchedBy(func(d map[string]interface{}) bool {
					return d["user_id"] == user.ID &&
						d["reason"] == string(rememberedbrowser.ChangeReasonReplaced) &&
						d["actor_source"] == audit.RememberedBrowserActorSourceSignIn &&
						d["client_id"] == client.ID &&
						d["affected_count"] == int64(1) &&
						d["management_id"] == nil
				})).Run(func(context.Context, string, map[string]interface{}) {
					events = append(events, "audit_forgotten")
				}).Once()

				store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.MatchedBy(func(k ceremony.KeepSignedIn) bool {
					return k.SessionKept() == tc.keepSignedIn && !k.NeverOutlives
				})).RunAndReturn(func(http.ResponseWriter, *http.Request, string, int64, string, ceremony.KeepSignedIn) error {
					events = append(events, "rotate")
					return nil
				}).Once()

				perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()

				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					return got.AuthState == ceremony.AuthStateReadyToIssueCode &&
						got.RememberBrowserOptIn == nil &&
						got.RememberBrowserSpent
				})).RunAndReturn(func(http.ResponseWriter, *http.Request, ceremony.RememberBrowserExpectation, *ceremony.AuthContext) error {
					events = append(events, "final_save")
					return nil
				}).Once()

				auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserCreated, mock.MatchedBy(func(d map[string]interface{}) bool {
					return d["user_id"] == user.ID &&
						d["client_id"] == client.ID &&
						d["actor_source"] == audit.RememberedBrowserActorSourceSignIn &&
						d["reason"] == audit.RememberedBrowserReasonOptIn &&
						d["affected_count"] == int64(1) &&
						d["management_id"] == nil
				})).Run(func(context.Context, string, map[string]interface{}) {
					events = append(events, "audit_created")
				}).Once()

				handler := buildAuthCompletedGet(authCompletedGetDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					permissionChecker:  perms,
					rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
					now:                func() time.Time { return now },
				})

				settings := newEligibleRememberBrowserSettings(true, 30)
				settings.KeepSignedIn = record.KeepSignedInAsk
				req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
				req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
				c := findRememberBrowserSetCookie(rr)
				require.NotNil(t, c)
				assert.True(t, c.Secure)
				assert.True(t, c.HttpOnly)
				assert.Equal(t, "/", c.Path)
				assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
				assert.Equal(t, []string{"consume", "bind", "audit_forgotten", "rotate", "final_save", "audit_created"}, events)
			})
		}
	})

	t.Run("administrator skips Stay signed in pause and remembers browser with NeverOutlives", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newCompletedOptInAuthContext(now, user, nil)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(
			[]string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier}, nil).Once()
		client := newEligibleRememberBrowserClient(true)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-admin-1",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		mgmtID := "11112222333344445555666677778888"
		optInRes := newCommittedOptInResult(now, mgmtID)
		newSess := &record.UserSession{
			ID:                502,
			SessionIdentifier: "admin-sess-502",
			UserID:            user.ID,
			AuthTime:          now.Add(-2 * time.Minute),
			AuthMethods:       oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
			ACRLevel:          record.ACRLevel2Optional,
		}
		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSessionWithOptIn(
			mock.Anything, client.ID,
			mock.MatchedBy(func(auth usersession.Authentication) bool {
				return auth.UserID == user.ID && !auth.KeepSignedIn
			}),
			user.AuthStateGeneration, mock.Anything, mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything, mock.Anything,
		).Return(newSess, []usersession.Removal(nil), optInRes, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()

		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.MatchedBy(func(k ceremony.KeepSignedIn) bool {
			return !k.SessionKept() && k.NeverOutlives
		})).Return(nil).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.Anything).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		settings := newEligibleRememberBrowserSettings(true, 30)
		settings.KeepSignedIn = record.KeepSignedInAsk
		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
		assert.NotNil(t, findRememberBrowserSetCookie(rr))
	})

	t.Run("reused existing session binds via BindUserSessionWithOptIn and publishes after consent save", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(now, user, &keep)
		ac.Scope = "openid profile"
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		existingSess := &record.UserSession{
			ID:                600,
			SessionIdentifier: "existing-sess-600",
			UserID:            user.ID,
			AuthTime:          now.Add(-10 * time.Minute),
			AuthMethods:       oidc.AuthMethodPassword.String(),
			ACRLevel:          record.ACRLevel1,
		}
		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, existingSess, user)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		sessions.EXPECT().HasValidUserSession(existingSess, mock.Anything, mock.Anything, mock.Anything).Return(true).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		client := newEligibleRememberBrowserClient(true)
		client.ConsentRequired = true
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-reuse-1",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		mgmtID := "aaaa1111bbbb2222cccc3333dddd4444"
		optInRes := newCommittedOptInResult(now, mgmtID)
		updatedSess := *existingSess
		updatedSess.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String()
		updatedSess.ACRLevel = record.ACRLevel2Optional
		sessions.EXPECT().AuthenticationIsStale(mock.Anything, existingSess.SessionIdentifier, mock.Anything).Return(false, nil).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		sessions.EXPECT().BindUserSessionWithOptIn(
			mock.Anything, existingSess.SessionIdentifier, client.ID, mock.Anything, true,
			mock.Anything, mock.Anything,
			mock.MatchedBy(func(opt *usersession.RememberedBrowserOptIn) bool {
				return opt != nil && opt.OptIn != nil && opt.OptIn.AcceptedDays == 30
			}),
		).Return(&updatedSess, optInRes, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Once()
		store.EXPECT().RecordKeepSignedIn(mock.Anything, mock.Anything, ac.Request().CeremonyID, mock.Anything).Return(nil).Once()

		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid profile", user).Return("openid profile", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresConsent
		})).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), existingSess.SessionIdentifier))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/consent")
		assert.NotNil(t, findRememberBrowserSetCookie(rr))
	})

	t.Run("legal acceptance destination publishes cookie only after final save", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(now, user, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		client := newEligibleRememberBrowserClient(true)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-legal-1",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		mgmtID := "99998888777766665555444433332222"
		optInRes := newCommittedOptInResult(now, mgmtID)
		newSess := &record.UserSession{
			ID:                503,
			SessionIdentifier: "legal-sess-503",
			UserID:            user.ID,
			AuthTime:          now.Add(-2 * time.Minute),
			AuthMethods:       oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
			ACRLevel:          record.ACRLevel2Optional,
		}
		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSessionWithOptIn(
			mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
			mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything, mock.Anything,
		).Return(newSess, []usersession.Removal(nil), optInRes, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).Return(nil).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresLegalAcceptance
		})).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			legalDocuments:     fakeLegalDocuments{owed: []legaldocuments.InEffect{{Document: record.LegalDocument{ID: 1}}}},
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/legal-acceptance")
		assert.NotNil(t, findRememberBrowserSetCookie(rr))
	})

	t.Run("closed gate on saved ceremony with pending opt-in finishes ordinary OTP without binding opt-in", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(now, user, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		client := newEligibleRememberBrowserClient(true)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-closed-1",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		newSess := &record.UserSession{
			ID:                504,
			SessionIdentifier: "closed-sess-504",
			UserID:            user.ID,
			AuthTime:          now.Add(-2 * time.Minute),
			AuthMethods:       oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
			ACRLevel:          record.ACRLevel2Optional,
		}
		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSession(
			mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
			mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything,
		).Return(newSess, []usersession.Removal(nil), nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).Return(nil).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.Anything).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    closedRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Nil(t, findRememberBrowserSetCookie(rr))
	})

	t.Run("completion reading an already-spent ceremony returns 400 without binding", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(now, user, &keep)
		ac.RememberBrowserOptIn = nil
		ac.RememberBrowserSpent = true

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(b map[string]interface{}) bool {
			return b["_httpStatus"] == http.StatusBadRequest
		})).RunAndReturn(func(w http.ResponseWriter, _ *http.Request, _, _ string, _ map[string]interface{}) error {
			w.WriteHeader(http.StatusBadRequest)
			return nil
		}).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Nil(t, findRememberBrowserSetCookie(rr))
	})
}

func TestHandleAuthCompletedGet_RememberBrowserOptIn_PredecessorLookupErrorLogsRedactedWarning(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	newSettingsWithLifetimes := func(idleSecs, maxSecs int) *record.Settings {
		s := newEligibleRememberBrowserSettings(true, 30)
		s.ID = 1
		s.UserSessionIdleTimeoutInSeconds = idleSecs
		s.UserSessionMaxLifetimeInSeconds = maxSecs
		s.KeepSignedInIdleTimeoutInSeconds = idleSecs
		s.KeepSignedInMaxLifetimeInSeconds = maxSecs
		return s
	}

	t.Run("no session at exact 30m0s boundary finishes genuine OTP without remembering and logs redacted warning", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		currentNow := baseNow
		clock := func() time.Time { return currentNow }

		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		pwdAt := baseNow.Add(-ceremony.PasswordProofMaxAge)
		otpAt := baseNow.Add(-30 * time.Second)
		ac := newCompletedOptInAuthContext(baseNow, user, &keep)
		ac.PasswordVerifiedAt = &pwdAt
		ac.AuthenticatedAt = &otpAt
		ac.RememberBrowserOptIn.PasswordVerifiedAt = pwdAt
		ac.RememberBrowserOptIn.OTPVerifiedAt = otpAt
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		realSessions := usersession.NewManager(db).WithNow(clock)

		presentedRaw, _, ok := rememberedbrowser.MintIssuedCookie(baseNow.Add(24 * time.Hour)).TakeForHeader()
		require.True(t, ok)
		presentedSecret, ok := rememberedbrowser.ParseSecret(presentedRaw)
		require.True(t, ok)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Maybe()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Maybe()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Times(2)
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		client := newEligibleRememberBrowserClient(true)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-pred-err-valid",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), presentedSecret.Digest()).Return(nil, errors.New("db timeout")).Once()

		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		var createdSessionID string
		db.EXPECT().CreateUserSession(mock.Anything, tx, mock.MatchedBy(func(us *record.UserSession) bool {
			return us.UserID == user.ID &&
				us.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String() &&
				us.ACRLevel == record.ACRLevel2Optional &&
				!us.RememberedBrowserManagementID.Valid
		})).RunAndReturn(func(_ context.Context, _ *sql.Tx, us *record.UserSession) error {
			us.ID = 505
			createdSessionID = us.SessionIdentifier
			return nil
		}).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, tx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, tx, user.ID).Return(nil, nil).Once()

		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, mock.MatchedBy(func(id string) bool {
			return id != "" && id == createdSessionID
		}), mock.Anything).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: realSessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                clock,
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.AddCookie(&http.Cookie{Name: rememberedBrowserCookieName, Value: presentedRaw})
		req = req.WithContext(reqctx.WithSettings(req.Context(), newSettingsWithLifetimes(900, 86400)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/issue?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		assert.Nil(t, findRememberBrowserSetCookie(rr))
		db.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything)
		assertRedactedRememberBrowserLog(t, logs, slog.LevelWarn, user.ID, presentedRaw, independentSHA256Hex(presentedRaw))
	})

	t.Run("no session crossing 30m password cap during predecessor lookup restarts conditionally at /auth/level1 with zero session writes", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		currentNow := baseNow
		clock := func() time.Time { return currentNow }

		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		pwdAt := baseNow.Add(-ceremony.PasswordProofMaxAge)
		otpAt := baseNow.Add(-30 * time.Second)
		ac := newCompletedOptInAuthContext(baseNow, user, &keep)
		ac.PasswordVerifiedAt = &pwdAt
		ac.AuthenticatedAt = &otpAt
		ac.RememberBrowserOptIn.PasswordVerifiedAt = pwdAt
		ac.RememberBrowserOptIn.OTPVerifiedAt = otpAt
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		realSessions := usersession.NewManager(db).WithNow(clock)

		presentedRaw, _, ok := rememberedbrowser.MintIssuedCookie(baseNow.Add(24 * time.Hour)).TakeForHeader()
		require.True(t, ok)
		presentedSecret, ok := rememberedbrowser.ParseSecret(presentedRaw)
		require.True(t, ok)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil).Maybe()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil).Maybe()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Times(2)
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		client := newEligibleRememberBrowserClient(true)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-pred-err-pwd-exp",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), presentedSecret.Digest()).
			RunAndReturn(func(_ context.Context, _ *sql.Tx, _ record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error) {
				currentNow = baseNow.Add(time.Second)
				return nil, errors.New("db timeout")
			}).Once()

		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresLevel1 &&
				!got.Level1AuthCompleted &&
				!got.RememberBrowserSpent &&
				got.RememberBrowserOptIn == nil &&
				got.RememberBrowserRevision == ""
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: realSessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                clock,
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.AddCookie(&http.Cookie{Name: rememberedBrowserCookieName, Value: presentedRaw})
		req = req.WithContext(reqctx.WithSettings(req.Context(), newSettingsWithLifetimes(900, 86400)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/level1?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		assert.Nil(t, findRememberBrowserSetCookie(rr))
		db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		store.AssertNotCalled(t, "RegenerateSessionAndBind", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		assertRedactedRememberBrowserLog(t, logs, slog.LevelWarn, user.ID, presentedRaw, independentSHA256Hex(presentedRaw))
	})

	t.Run("owned session crossing idle limit during predecessor lookup replaces expired session without remembering or consuming work twice", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		currentNow := baseNow
		clock := func() time.Time { return currentNow }

		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(baseNow, user, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		settings := newSettingsWithLifetimes(900, 86400)
		existing := &record.UserSession{
			ID:                  510,
			SessionIdentifier:   "pred-err-owned-510",
			UserID:              user.ID,
			Started:             baseNow.Add(-30 * time.Minute),
			LastAccessed:        baseNow.Add(-900 * time.Second),
			AuthTime:            baseNow.Add(-30 * time.Minute),
			PasswordAuthTime:    baseNow.Add(-30 * time.Minute),
			ACRLevel:            record.ACRLevel1,
			AuthMethods:         oidc.AuthMethodPassword.String(),
			AuthStateGeneration: user.AuthStateGeneration,
		}
		require.True(t, existing.IsValid(baseNow, 900, 86400, nil))
		require.False(t, existing.IsValid(baseNow.Add(time.Second), 900, 86400, nil))

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		realSessions := usersession.NewManager(db).WithNow(clock)

		presentedRaw, _, ok := rememberedbrowser.MintIssuedCookie(baseNow.Add(24 * time.Hour)).TakeForHeader()
		require.True(t, ok)
		presentedSecret, ok := rememberedbrowser.ParseSecret(presentedRaw)
		require.True(t, ok)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, existing, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Times(2)
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-pred-err-sess-exp",
		}
		// Pending opt-in work is consumed ONCE even though the expired owned session routes to replacement.
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), presentedSecret.Digest()).
			RunAndReturn(func(_ context.Context, _ *sql.Tx, _ record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error) {
				currentNow = baseNow.Add(time.Second)
				return nil, errors.New("db timeout")
			}).Once()

		// Reuse arm checks staleness, rotates, locks user+settings+session, sees 901s idle > 900s, and rolls back.
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), existing.SessionIdentifier).Return(existing, nil).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		reuseTx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, reuseTx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, reuseTx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, reuseTx, settings.ID).Return(settings, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, reuseTx, existing.SessionIdentifier).Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, reuseTx, existing.SessionIdentifier).Return(existing, nil).Once()

		// Replacement create arm starts a fresh genuine OTP session and deletes the expired owned session without remembering.
		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		createTx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, createTx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, createTx, user.ID).Return(user, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, createTx, existing.SessionIdentifier).Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, createTx, existing.SessionIdentifier).Return(existing, nil).Once()
		var createdSessionID string
		db.EXPECT().CreateUserSession(mock.Anything, createTx, mock.MatchedBy(func(us *record.UserSession) bool {
			return us.UserID == user.ID &&
				us.SessionIdentifier != existing.SessionIdentifier &&
				us.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String() &&
				us.ACRLevel == record.ACRLevel2Optional &&
				!us.RememberedBrowserManagementID.Valid
		})).RunAndReturn(func(_ context.Context, _ *sql.Tx, us *record.UserSession) error {
			us.ID = 511
			createdSessionID = us.SessionIdentifier
			return nil
		}).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, createTx, mock.Anything).Return(nil).Once()
		db.EXPECT().GetUserSessionsByUserID(mock.Anything, createTx, user.ID).Return([]record.UserSession{*existing}, nil).Once()
		db.EXPECT().DeleteUserSession(mock.Anything, createTx, existing.ID).Return(nil).Once()

		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, mock.MatchedBy(func(id string) bool {
			return id != "" && id == createdSessionID
		}), mock.Anything).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventDeletedUserSession, mock.Anything).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: realSessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                clock,
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.AddCookie(&http.Cookie{Name: rememberedBrowserCookieName, Value: presentedRaw})
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, existing.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/issue?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		assert.Nil(t, findRememberBrowserSetCookie(rr))
		db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything)
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything)
		assertRedactedRememberBrowserLog(t, logs, slog.LevelWarn, user.ID, presentedRaw, independentSHA256Hex(presentedRaw))
	})

	t.Run("owned session still within idle limit during predecessor lookup updates in place without remembering", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		currentNow := baseNow
		clock := func() time.Time { return currentNow }

		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(baseNow, user, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		settings := newSettingsWithLifetimes(900, 86400)
		existing := &record.UserSession{
			ID:                  520,
			SessionIdentifier:   "pred-err-owned-520",
			UserID:              user.ID,
			Started:             baseNow.Add(-30 * time.Minute),
			LastAccessed:        baseNow.Add(-900 * time.Second),
			AuthTime:            baseNow.Add(-30 * time.Minute),
			PasswordAuthTime:    baseNow.Add(-30 * time.Minute),
			ACRLevel:            record.ACRLevel1,
			AuthMethods:         oidc.AuthMethodPassword.String(),
			AuthStateGeneration: user.AuthStateGeneration,
		}

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		realSessions := usersession.NewManager(db).WithNow(clock)

		presentedRaw, _, ok := rememberedbrowser.MintIssuedCookie(baseNow.Add(24 * time.Hour)).TakeForHeader()
		require.True(t, ok)
		presentedSecret, ok := rememberedbrowser.ParseSecret(presentedRaw)
		require.True(t, ok)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, existing, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-pred-err-sess-ok",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), presentedSecret.Digest()).Return(nil, errors.New("db timeout")).Once()

		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), existing.SessionIdentifier).Return(existing, nil).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		reuseTx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, reuseTx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, reuseTx, user.ID).Return(user, nil).Once()
		db.EXPECT().GetSettingsByIDForShare(mock.Anything, reuseTx, settings.ID).Return(settings, nil).Once()
		db.EXPECT().AcquireUserSessionRow(mock.Anything, reuseTx, existing.SessionIdentifier).Return(true, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, reuseTx, existing.SessionIdentifier).Return(existing, nil).Once()
		db.EXPECT().UserSessionLoadClients(mock.Anything, reuseTx, existing).Return(nil).Once()
		db.EXPECT().UpdateUserSession(mock.Anything, reuseTx, mock.MatchedBy(func(us *record.UserSession) bool {
			return us.ID == existing.ID &&
				us.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AuthMethodOTP.String() &&
				us.ACRLevel == record.ACRLevel2Optional
		})).Return(nil).Once()
		db.EXPECT().PromoteUserSessionOTPConfigGeneration(mock.Anything, reuseTx, existing.ID, user.OTPConfigGeneration).Return(nil).Once()
		db.EXPECT().CreateUserSessionClient(mock.Anything, reuseTx, mock.Anything).Return(nil).Once()

		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Once()
		store.EXPECT().RecordKeepSignedIn(mock.Anything, mock.Anything, ac.Request().CeremonyID, mock.Anything).Return(nil).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: realSessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                clock,
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.AddCookie(&http.Cookie{Name: rememberedBrowserCookieName, Value: presentedRaw})
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, existing.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/issue?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		assert.Nil(t, findRememberBrowserSetCookie(rr))
		db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "CreateRememberedBrowser", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything)
		assertRedactedRememberBrowserLog(t, logs, slog.LevelWarn, user.ID, presentedRaw, independentSHA256Hex(presentedRaw))
	})
}

func TestHandleAuthCompletedGet_RememberBrowserCompensation(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name           string
		failStep       string
		cleanupErr     error
		wantHTTPStatus int
	}{
		{name: "rotation failure abandons session and cleans up unissued entry", failStep: "rotate", wantHTTPStatus: http.StatusInternalServerError},
		{name: "RecordKeepSignedIn failure on reuse cleans up unissued entry", failStep: "record_keep", wantHTTPStatus: http.StatusInternalServerError},
		{name: "final save ErrCeremonyReplaced cleans up unissued entry and returns 400", failStep: "final_save_replaced", wantHTTPStatus: http.StatusBadRequest},
		{name: "final save error with cleanup DB failure logs safe warning without leaking secret or management ID", failStep: "final_save_err", cleanupErr: errors.New("cleanup db dead"), wantHTTPStatus: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs *logtest.SlogCapture
			if tc.cleanupErr != nil {
				logs = logtest.CaptureSlog(t)
			}

			user, _ := newEnrolledOTPUserForRememberBrowser(t)
			keep := false
			ac := newCompletedOptInAuthContext(now, user, &keep)
			expectedConsume, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)
			perms := handlersmocks.NewPermissionChecker(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
			client := newEligibleRememberBrowserClient(true)
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()

			consumedNext := ceremony.RememberBrowserExpectation{
				CeremonyID: ac.Request().CeremonyID,
				Stage:      ceremony.AuthStateAuthenticationCompleted,
				Kind:       ceremony.RememberBrowserWorkSpent,
				Revision:   "rev-comp-fail",
			}
			store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
				ceremony.ConsumedRememberedBrowserWork{
					Kind:         ceremony.RememberBrowserWorkOptIn,
					OptIn:        ac.RememberBrowserOptIn,
					NextRevision: consumedNext.Revision,
				}, nil).Once()

			mgmtID := "deadbeef00112233445566778899aabb"
			oldMgmtID := "1234567890abcdef1234567890abcdef"
			optInRes := newCommittedOptInResult(now, mgmtID, rememberedbrowser.Removal{
				UserID:       user.ID,
				ManagementID: oldMgmtID,
				Reason:       rememberedbrowser.ChangeReasonReplaced,
			})

			// Committed predecessor removal MUST still be audited even when publication fails.
			auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserForgotten, mock.MatchedBy(func(d map[string]interface{}) bool {
				return d["user_id"] == user.ID &&
					d["reason"] == string(rememberedbrowser.ChangeReasonReplaced) &&
					d["client_id"] == client.ID &&
					d["affected_count"] == int64(1)
			})).Once()

			// Cleanup locks the user and deletes ONLY the unissued entry by (user.ID, mgmtID).
			cleanupTx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(db, cleanupTx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, cleanupTx, user.ID).Return(user, nil).Once()
			db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(mock.Anything, cleanupTx, user.ID, mgmtID).Return(tc.cleanupErr == nil, tc.cleanupErr).Once()

			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
			reqCtx := reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30))

			if tc.failStep == "record_keep" {
				existingSess := &record.UserSession{
					ID:                611,
					SessionIdentifier: "reuse-sess-611",
					UserID:            user.ID,
					AuthTime:          now.Add(-10 * time.Minute),
					AuthMethods:       oidc.AuthMethodPassword.String(),
				}
				reqCtx = reqctx.WithSessionIdentifier(reqCtx, existingSess.SessionIdentifier)
				expectCompletionExistingSession(db, existingSess, user)
				sessions.EXPECT().HasValidUserSession(existingSess, mock.Anything, mock.Anything, mock.Anything).Return(true).Once()
				sessions.EXPECT().AuthenticationIsStale(mock.Anything, existingSess.SessionIdentifier, mock.Anything).Return(false, nil).Once()
				store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
				updatedSess := *existingSess
				updatedSess.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String()
				updatedSess.ACRLevel = record.ACRLevel2Optional
				sessions.EXPECT().BindUserSessionWithOptIn(
					mock.Anything, existingSess.SessionIdentifier, client.ID, mock.Anything, true,
					mock.Anything, mock.Anything, mock.Anything,
				).Return(&updatedSess, optInRes, nil).Once()
				auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Once()
				store.EXPECT().RecordKeepSignedIn(mock.Anything, mock.Anything, ac.Request().CeremonyID, mock.Anything).Return(errors.New("keep write failed")).Once()
				renderer.EXPECT().InternalServerError(mock.Anything, mock.Anything, mock.Anything).Run(func(w http.ResponseWriter, _ *http.Request, _ error) {
					w.WriteHeader(http.StatusInternalServerError)
				}).Once()
			} else {
				expectCompletionNoSession(db, sessions)
				newSess := &record.UserSession{
					ID:                610,
					SessionIdentifier: "comp-sess-610",
					UserID:            user.ID,
					AuthTime:          now.Add(-2 * time.Minute),
					AuthMethods:       oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
					ACRLevel:          record.ACRLevel2Optional,
				}
				store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
				sessions.EXPECT().StartNewUserSessionWithOptIn(
					mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
					mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything, mock.Anything,
				).Return(newSess, []usersession.Removal(nil), optInRes, nil).Once()
				if tc.failStep != "rotate" {
					auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
				}

				switch tc.failStep {
				case "rotate":
					rotateErr := errors.New("session store write failed")
					store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).Return(rotateErr).Once()
					sessions.EXPECT().AbandonUserSession(mock.Anything, newSess, mock.Anything).Return(rotateErr).Once()
					renderer.EXPECT().InternalServerError(mock.Anything, mock.Anything, mock.Anything).Run(func(w http.ResponseWriter, _ *http.Request, _ error) {
						w.WriteHeader(http.StatusInternalServerError)
					}).Once()
				case "final_save_replaced":
					store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).Return(nil).Once()
					perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
					store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.Anything).Return(ceremony.ErrCeremonyReplaced).Once()
					renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(b map[string]interface{}) bool {
						return b["_httpStatus"] == http.StatusBadRequest
					})).RunAndReturn(func(w http.ResponseWriter, _ *http.Request, _, _ string, _ map[string]interface{}) error {
						w.WriteHeader(http.StatusBadRequest)
						return nil
					}).Once()
				case "final_save_err":
					store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).Return(nil).Once()
					perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
					store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.Anything).Return(errors.New("save boom")).Once()
					renderer.EXPECT().InternalServerError(mock.Anything, mock.Anything, mock.Anything).Run(func(w http.ResponseWriter, _ *http.Request, _ error) {
						w.WriteHeader(http.StatusInternalServerError)
					}).Once()
				}
			}

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				permissionChecker:  perms,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			req = req.WithContext(reqCtx)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, tc.wantHTTPStatus, rr.Code)
			assert.Nil(t, findRememberBrowserSetCookie(rr))
			// EventRememberedBrowserCreated must NOT be audited (no mock expectation registered).
			if tc.cleanupErr != nil {
				assertRedactedRememberBrowserLog(t, logs, slog.LevelError, user.ID, mgmtID)
			}
		})
	}
}

type raceCeremonyStore struct {
	mu      sync.Mutex
	current *ceremony.AuthContext
}

func (s *raceCeremonyStore) GetAuthContext(_ *http.Request) (*ceremony.AuthContext, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return nil, ceremony.ErrNoAuthContext
	}
	cp := *s.current
	if s.current.RememberBrowserOptIn != nil {
		opt := *s.current.RememberBrowserOptIn
		cp.RememberBrowserOptIn = &opt
	}
	return &cp, nil
}

func (s *raceCeremonyStore) LatestAuthContext(r *http.Request) (*ceremony.AuthContext, error) {
	return s.GetAuthContext(r)
}

func (s *raceCeremonyStore) SaveAuthContext(_ http.ResponseWriter, _ *http.Request, ac *ceremony.AuthContext) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *ac
	s.current = &cp
	return nil
}

func (s *raceCeremonyStore) AddAuthContext(w http.ResponseWriter, r *http.Request, ac *ceremony.AuthContext) error {
	return s.SaveAuthContext(w, r, ac)
}

func (s *raceCeremonyStore) SaveAuthContextIfExpected(_ http.ResponseWriter, _ *http.Request, expected ceremony.RememberBrowserExpectation, ac *ceremony.AuthContext) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return ceremony.ErrCeremonyReplaced
	}
	got, ok := s.current.RememberBrowserExpectation()
	if !ok || got != expected {
		return ceremony.ErrCeremonyReplaced
	}
	cp := *ac
	cp.RememberBrowserRevision = "rev-saved-final"
	s.current = &cp
	return nil
}

func (s *raceCeremonyStore) ConsumeRememberedBrowserWork(_ http.ResponseWriter, _ *http.Request, expected ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return ceremony.ConsumedRememberedBrowserWork{}, ceremony.ErrCeremonyReplaced
	}
	got, ok := s.current.RememberBrowserExpectation()
	if !ok || got != expected {
		return ceremony.ConsumedRememberedBrowserWork{}, ceremony.ErrCeremonyReplaced
	}
	optIn := s.current.RememberBrowserOptIn
	s.current.RememberBrowserOptIn = nil
	s.current.RememberBrowserSpent = true
	s.current.RememberBrowserRevision = "rev-consumed-once"
	return ceremony.ConsumedRememberedBrowserWork{
		Kind:         ceremony.RememberBrowserWorkOptIn,
		OptIn:        optIn,
		NextRevision: s.current.RememberBrowserRevision,
	}, nil
}

func (s *raceCeremonyStore) ClearAuthContext(_ http.ResponseWriter, _ *http.Request, _ string) error {
	return nil
}
func (s *raceCeremonyStore) ConfirmCeremony(_ http.ResponseWriter, _ *http.Request, _ string) error {
	return nil
}
func (s *raceCeremonyStore) TakeRecoveryCodes(_ http.ResponseWriter, _ *http.Request, _ string) ([]string, error) {
	return nil, nil
}
func (s *raceCeremonyStore) RegenerateSession(_ http.ResponseWriter, _ *http.Request, _ string, _ int64) error {
	return nil
}
func (s *raceCeremonyStore) RegenerateSessionAndBind(_ http.ResponseWriter, _ *http.Request, _ string, _ int64, _ string, _ ceremony.KeepSignedIn) error {
	return nil
}
func (s *raceCeremonyStore) RecordKeepSignedIn(_ http.ResponseWriter, _ *http.Request, _ string, _ ceremony.KeepSignedIn) error {
	return nil
}

func TestHandleAuthCompletedGet_RememberBrowserRaceOnlyOneWinnerBinds(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	user, _ := newEnrolledOTPUserForRememberBrowser(t)
	keep := false
	ac := newCompletedOptInAuthContext(now, user, &keep)

	store := &raceCeremonyStore{current: ac}
	db := datamocks.NewDatabase(t)
	renderer := handlersmocks.NewPageRenderer(t)
	auditLog := handlersmocks.NewAuditLogger(t)
	sessions := handlersmocks.NewUserSessionManager(t)
	perms := handlersmocks.NewPermissionChecker(t)

	client := newEligibleRememberBrowserClient(true)
	expectCompletionNoSession(db, sessions)
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Maybe()
	db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Maybe()
	db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Maybe()

	var bindCount atomic.Int32
	mgmtID := "abcdef0123456789abcdef0123456789"
	optInRes := newCommittedOptInResult(now, mgmtID)
	newSess := &record.UserSession{
		ID:                700,
		SessionIdentifier: "race-sess-700",
		UserID:            user.ID,
		AuthTime:          now.Add(-2 * time.Minute),
		AuthMethods:       oidc.AuthMethodPassword.String() + " " + oidc.AuthMethodOTP.String(),
		ACRLevel:          record.ACRLevel2Optional,
	}
	sessions.EXPECT().StartNewUserSessionWithOptIn(
		mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
		mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything, mock.Anything,
	).RunAndReturn(func(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserOptIn) (*record.UserSession, []usersession.Removal, rememberedbrowser.OptInResult, error) {
		bindCount.Add(1)
		return newSess, nil, optInRes, nil
	}).Once()

	perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
	auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Once()
	auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything).Once()
	renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(b map[string]interface{}) bool {
		return b["_httpStatus"] == http.StatusBadRequest
	})).RunAndReturn(func(w http.ResponseWriter, _ *http.Request, _, _ string, _ map[string]interface{}) error {
		w.WriteHeader(http.StatusBadRequest)
		return nil
	}).Once()

	handler := buildAuthCompletedGet(authCompletedGetDeps{
		pageRenderer:       renderer,
		ceremonyStore:      store,
		userSessionManager: sessions,
		database:           db,
		auditLogger:        auditLog,
		permissionChecker:  perms,
		rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
		now:                func() time.Time { return now },
	})

	start := make(chan struct{})
	results := make([]*httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			results[idx] = rr
		}(i)
	}
	close(start)
	wg.Wait()

	assert.Equal(t, int32(1), bindCount.Load(), "only one racing completion may bind and mint")
	var redirects, badRequests, cookies int
	for _, rr := range results {
		switch rr.Code {
		case http.StatusFound:
			redirects++
			assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
		case http.StatusBadRequest:
			badRequests++
		}
		if findRememberBrowserSetCookie(rr) != nil {
			cookies++
		}
	}
	assert.Equal(t, 1, redirects)
	assert.Equal(t, 1, badRequests)
	assert.Equal(t, 1, cookies)
}

// Marked-session completion tests (#1172 decision 7):
//   - equal-ACR OTP step-up over a marked optional session rotates the browser session identifier
//     (WillRaisePrivilege == true), binds non-replacing with factor AuthTime and AdoptedAuthTime,
//     and promotes OTPConfigGeneration;
//   - recovery-code step-up over a marked session passes OTPClaim.Claimed=true, rotates, and binds;
//   - fresh password replacement downward to level 1 passes replace=true, clears obsolete link on
//     bind, records KeepSignedIn, and leaves the ceremony at level 1 / "pwd";
//   - stale step-up over a marked session is refused BEFORE rotating the browser session identifier.
func TestHandleAuthCompletedGet_MarkedSessionStepUpAndReplacement(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-15 * time.Minute)
	factorAt := now.Add(-1 * time.Minute)
	newPwdAt := now.Add(-30 * time.Second)
	const sessionID = "marked-completed-sess"
	const mgmtID = "11223344556677889900aabbccddeeff"

	markedSession := func(user *record.User) *record.UserSession {
		return &record.UserSession{
			ID:                            81,
			SessionIdentifier:             sessionID,
			UserID:                        user.ID,
			User:                          *user,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   "pwd remembered_browser",
			AuthTime:                      pwdAt,
			PasswordAuthTime:              pwdAt,
			KeepSignedIn:                  true,
			AuthStateGeneration:           user.AuthStateGeneration,
			OTPConfigGeneration:           user.OTPConfigGeneration,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}
	}

	t.Run("equal-ACR OTP step-up over marked session rotates before binding and promotes generation", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		sess := markedSession(user)
		gen := user.OTPConfigGeneration

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:     "cer-marked-equal-otp",
			ClientID:       "app-1",
			ResponseType:   "code",
			RequestedScope: "openid",
			TargetACRLevel: record.ACRLevel2Optional.String(),
		})
		ac.AdoptSession(sess)
		ac.SetScope("openid")
		ac.OTPConfigGeneration = &gen
		ac.RecordOTPVerified(factorAt, gen, false)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		client := newEligibleRememberBrowserClient(false)
		settings := newEligibleRememberBrowserSettings(true, 30)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sessionID).Return(sess, nil).Once()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

		var order []string
		sessions.EXPECT().AuthenticationIsStale(mock.Anything, sessionID, mock.MatchedBy(func(a usersession.Authentication) bool {
			return a.UserID == user.ID &&
				a.AuthMethods == "pwd otp" &&
				a.ACRLevel == record.ACRLevel2Optional &&
				a.AuthTime != nil && a.AuthTime.Equal(factorAt) &&
				a.AdoptedAuthTime != nil && a.AdoptedAuthTime.Equal(pwdAt)
		})).RunAndReturn(func(context.Context, string, usersession.Authentication) (bool, error) {
			order = append(order, "stale_check")
			return false, nil
		}).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).
			RunAndReturn(func(http.ResponseWriter, *http.Request, string, int64) error {
				order = append(order, "rotate")
				return nil
			}).Once()

		boundSess := *sess
		boundSess.AuthMethods = "pwd otp"
		boundSess.AuthTime = factorAt
		boundSess.RememberedBrowserManagementID = sql.NullString{}
		sessions.EXPECT().BindUserSession(
			mock.Anything, sessionID, client.ID,
			mock.MatchedBy(func(a usersession.Authentication) bool {
				return a.UserID == user.ID &&
					a.AuthMethods == "pwd otp" &&
					a.ACRLevel == record.ACRLevel2Optional &&
					a.AuthTime != nil && a.AuthTime.Equal(factorAt) &&
					a.PasswordAuthTime == nil &&
					a.AdoptedAuthTime != nil && a.AdoptedAuthTime.Equal(pwdAt) &&
					a.OTPClaim.Claimed && a.OTPClaim.Generation != nil && *a.OTPClaim.Generation == gen
			}),
			false,
			mock.MatchedBy(func(g *int64) bool { return g != nil && *g == gen }),
			mock.Anything,
		).RunAndReturn(func(context.Context, string, int64, usersession.Authentication, bool, *int64, string) (*record.UserSession, error) {
			order = append(order, "bind")
			return &boundSess, nil
		}).Once()

		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode &&
				got.ACRLevel == record.ACRLevel2Optional &&
				got.AuthMethods == "pwd otp" &&
				got.AuthenticatedAt != nil && got.AuthenticatedAt.Equal(factorAt)
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), sessionID))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
		assert.Equal(t, []string{"stale_check", "rotate", "bind"}, order)
	})

	t.Run("fresh password replacement downward to level 1 over marked session replaces proof and records KeepSignedIn", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		sess := markedSession(user)

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:     "cer-marked-replace-down",
			ClientID:       "app-1",
			ResponseType:   "code",
			Prompt:         "login",
			RequestedScope: "openid",
			TargetACRLevel: record.ACRLevel1.String(),
		})
		keepNo := false
		ac.RecordPasswordVerified(user, newPwdAt, &keepNo)
		ac.SetScope("openid")
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		client := newEligibleRememberBrowserClient(true)
		client.DefaultACRLevel = record.ACRLevel1
		settings := newEligibleRememberBrowserSettings(true, 30)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sessionID).Return(sess, nil).Once()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		boundSess := *sess
		boundSess.ACRLevel = record.ACRLevel1
		boundSess.AuthMethods = "pwd"
		boundSess.AuthTime = newPwdAt
		boundSess.PasswordAuthTime = newPwdAt
		boundSess.KeepSignedIn = false
		boundSess.RememberedBrowserManagementID = sql.NullString{}

		sessions.EXPECT().BindUserSession(
			mock.Anything, sessionID, client.ID,
			mock.MatchedBy(func(a usersession.Authentication) bool {
				return a.UserID == user.ID &&
					a.AuthMethods == "pwd" &&
					a.ACRLevel == record.ACRLevel1 &&
					a.AuthTime != nil && a.AuthTime.Equal(newPwdAt) &&
					a.PasswordAuthTime != nil && a.PasswordAuthTime.Equal(newPwdAt) &&
					!a.KeepSignedIn
			}),
			true, (*int64)(nil), mock.Anything,
		).Return(&boundSess, nil).Once()

		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Once()
		store.EXPECT().RecordKeepSignedIn(mock.Anything, mock.Anything, ac.Request().CeremonyID, mock.Anything).Return(nil).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode &&
				got.ACRLevel == record.ACRLevel1 &&
				got.AuthMethods == "pwd" &&
				got.AuthenticatedAt != nil && got.AuthenticatedAt.Equal(newPwdAt)
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), sessionID))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
	})

	t.Run("stale step-up over marked session is refused before rotation", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		sess := markedSession(user)
		gen := user.OTPConfigGeneration

		ac := ceremony.NewAuthContext(ceremony.Request{
			CeremonyID:     "cer-marked-stale",
			ClientID:       "app-1",
			ResponseType:   "code",
			RequestedScope: "openid",
			TargetACRLevel: record.ACRLevel2Optional.String(),
		})
		ac.AdoptSession(sess)
		ac.SetScope("openid")
		ac.OTPConfigGeneration = &gen
		ac.RecordOTPVerified(factorAt, gen, false)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		client := newEligibleRememberBrowserClient(false)
		settings := newEligibleRememberBrowserSettings(true, 30)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sessionID).Return(sess, nil).Once()
		db.EXPECT().UserSessionLoadUser(mock.Anything, (*sql.Tx)(nil), sess).Return(nil).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		sessions.EXPECT().AuthenticationIsStale(mock.Anything, sessionID, mock.Anything).Return(true, nil).Once()
		renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html",
			mock.MatchedBy(func(b map[string]interface{}) bool {
				return b["_httpStatus"] == http.StatusBadRequest
			})).RunAndReturn(func(w http.ResponseWriter, _ *http.Request, _, _ string, _ map[string]interface{}) error {
			w.WriteHeader(http.StatusBadRequest)
			return nil
		}).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), sessionID))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		store.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		sessions.AssertNotCalled(t, "BindUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func newCompletedSkipAuthContext(t *testing.T, now time.Time, user *record.User, mgmtID string, keepSignedIn *bool) *ceremony.AuthContext {
	t.Helper()
	req := ceremony.Request{
		CeremonyID:             "cer-rb-skip-comp-1",
		ClientID:               "app-1",
		ResponseType:           "code",
		RedirectURI:            "https://app.example.com/cb",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: 30,
		RequestedScope:         "openid",
	}
	ac := ceremony.NewAuthContext(req)
	ac.Scope = "openid"
	ac.RecordPasswordVerified(user, now.Add(-2*time.Minute), nil)
	ac.AuthState = ceremony.AuthStateAuthenticationCompleted
	ac.KeepSignedIn = keepSignedIn
	opaqueRef, err := ceremony.NewOpaqueSkipReference(map[string]any{
		"user_id":               user.ID,
		"management_id":         mgmtID,
		"auth_state_generation": user.AuthStateGeneration,
		"otp_config_generation": user.OTPConfigGeneration,
	})
	require.NoError(t, err)
	skip, ok := ceremony.NewRememberBrowserSkip(opaqueRef)
	require.True(t, ok)
	ac.RememberBrowserSkip = skip
	return ac
}

func newConfirmedNewSkipResult(t *testing.T, user *record.User, client *record.Client, settings *record.Settings,
	secret rememberedbrowser.Secret, now time.Time, mgmtID string) rememberedbrowser.NewSkipResult {
	t.Helper()
	tx := &sql.Tx{}
	db := datamocks.NewDatabase(t)
	row := makeActiveRememberedRow(user, now, mgmtID)
	db.EXPECT().GetRememberedBrowserBySecretHash(mock.Anything, (*sql.Tx)(nil), secret.Digest()).Return(row, nil).Once()
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	authGen := user.AuthStateGeneration
	otpGen := user.OTPConfigGeneration
	ref, err := rememberedbrowser.SelectSkipCandidate(context.Background(), db, rememberedbrowser.SkipSelectionRequest{
		UserID:          user.ID,
		PresentedSecret: secret,
		Policy:          rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
		ClientAllowed:   true,
		Proof: rememberedbrowser.SkipProof{
			Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
			Ceremony:            rememberedbrowser.CeremonyActive,
			PasswordVerifiedAt:  now.Add(-2 * time.Minute),
			AuthStateGeneration: &authGen,
			OTPConfigGeneration: &otpGen,
		},
		Now: now,
	})
	require.NoError(t, err)
	require.True(t, ref.IsSelected())

	db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
	db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, settings.ID).Return(settings, nil).Once()
	db.EXPECT().GetClientByIDForPolicyShare(mock.Anything, tx, client.ID).Return(client, nil).Once()
	locks, err := rememberedbrowser.AcquireLocksTx(context.Background(), db, tx, rememberedbrowser.LockRequest{
		UserIDs:    []int64{user.ID},
		SettingsID: settings.ID,
		ClientID:   client.ID,
	})
	require.NoError(t, err)
	db.EXPECT().GetRememberedBrowserBySecretHashForUpdate(mock.Anything, tx, secret.Digest()).Return(row, nil).Once()
	lockedEntry, err := rememberedbrowser.AcquireEntryLockTx(context.Background(), db, tx, locks, user.ID, secret)
	require.NoError(t, err)

	res, err := rememberedbrowser.ConfirmNewSkipTx(tx, locks, lockedEntry, rememberedbrowser.NewSkipRequest{
		UserID:        user.ID,
		Policy:        rememberedbrowser.Policy{Enabled: true, LifetimeDays: 30},
		ClientAllowed: true,
		Proof: rememberedbrowser.SkipProof{
			Purpose:             rememberedbrowser.SkipPurposeOptionalTOTPSignIn,
			Ceremony:            rememberedbrowser.CeremonyActive,
			PasswordVerifiedAt:  now.Add(-2 * time.Minute),
			AuthStateGeneration: &authGen,
			OTPConfigGeneration: &otpGen,
		},
		Reference:       ref,
		PresentedSecret: secret,
		Now:             now,
	})
	require.NoError(t, err)
	require.True(t, res.Confirmed)
	return res
}

func TestHandleAuthCompletedGet_RememberBrowserSkip(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)
	const mgmtID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	t.Run("Stay signed in pause preserves provisional skip without binding, last_used_at, or audit", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		ac := newCompletedSkipAuthContext(t, now, user, mgmtID, nil)
		expectedBefore, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresKeepSignedIn &&
				got.RememberBrowserSkip != nil &&
				got.RememberBrowserSkip.AttemptID == ac.RememberBrowserSkip.AttemptID &&
				!got.RememberBrowserSpent &&
				!got.RememberBrowserSkipAttempted
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		settings := newEligibleRememberBrowserSettings(true, 30)
		settings.KeepSignedIn = record.KeepSignedInAsk
		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/keep-signed-in")
	})

	t.Run("confirmed skip creates session, saves RememberBrowserBoundSkip, then publishes last_used_at and remembered_browser_used", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name         string
			admin        bool
			keepSignedIn *bool
			wantNeverOut bool
			wantSessKept bool
		}{
			{name: "Stay yes", keepSignedIn: boolPtr(true), wantSessKept: true},
			{name: "Stay no", keepSignedIn: boolPtr(false), wantSessKept: false},
			{name: "administrator skips Stay pause", admin: true, keepSignedIn: nil, wantNeverOut: true, wantSessKept: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, _ := newEnrolledOTPUserForRememberBrowser(t)
				ac := newCompletedSkipAuthContext(t, now, user, mgmtID, tc.keepSignedIn)
				expectedConsume, expOK := ac.RememberBrowserExpectation()
				require.True(t, expOK)

				client := newEligibleRememberBrowserClient(true)
				settings := newEligibleRememberBrowserSettings(true, 30)
				settings.KeepSignedIn = record.KeepSignedInAsk
				skipRes := newConfirmedNewSkipResult(t, user, client, settings, validSecret, now, mgmtID)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)
				perms := handlersmocks.NewPermissionChecker(t)

				var events []string
				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				expectCompletionNoSession(db, sessions)
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				if tc.admin {
					db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier}, nil).Once()
				} else {
					db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
				}

				consumedNext := ceremony.RememberBrowserExpectation{
					CeremonyID: ac.Request().CeremonyID,
					Stage:      ceremony.AuthStateAuthenticationCompleted,
					Kind:       ceremony.RememberBrowserWorkSpent,
					Revision:   "rev-after-skip-consume",
				}
				store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).RunAndReturn(
					func(_ http.ResponseWriter, _ *http.Request, _ ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
						events = append(events, "consume")
						return ceremony.ConsumedRememberedBrowserWork{
							Kind:         ceremony.RememberBrowserWorkSkip,
							Skip:         ac.RememberBrowserSkip,
							NextRevision: consumedNext.Revision,
						}, nil
					}).Once()

				newSess := &record.UserSession{
					ID:                            701,
					SessionIdentifier:             "new-skip-sess-701",
					UserID:                        user.ID,
					AuthTime:                      pwdAt,
					PasswordAuthTime:              pwdAt,
					AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
					ACRLevel:                      record.ACRLevel2Optional,
					KeepSignedIn:                  tc.wantSessKept,
					AuthStateGeneration:           user.AuthStateGeneration,
					OTPConfigGeneration:           user.OTPConfigGeneration,
					RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
				}
				store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
				sessions.EXPECT().StartNewUserSessionWithSkip(
					mock.Anything, client.ID,
					mock.MatchedBy(func(auth usersession.Authentication) bool {
						return auth.UserID == user.ID && auth.KeepSignedIn == tc.wantSessKept && !auth.OTPClaim.Claimed
					}),
					user.AuthStateGeneration, mock.Anything, mock.Anything, mock.Anything,
					(*record.UserSession)(nil), settings,
					mock.MatchedBy(func(s *usersession.RememberedBrowserSkip) bool {
						return s != nil && s.Reference.IsSelected() && s.PresentedSecret.Equal(validSecret)
					}),
				).RunAndReturn(func(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserSkip) (*record.UserSession, []usersession.Removal, rememberedbrowser.NewSkipResult, error) {
					events = append(events, "bind")
					return newSess, nil, skipRes, nil
				}).Once()

				store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier,
					mock.MatchedBy(func(k ceremony.KeepSignedIn) bool {
						return k.NeverOutlives == tc.wantNeverOut && k.SessionKept() == tc.wantSessKept
					})).RunAndReturn(func(http.ResponseWriter, *http.Request, string, int64, string, ceremony.KeepSignedIn) error {
					events = append(events, "rotate")
					return nil
				}).Once()
				auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
				perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()

				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					return got.AuthState == ceremony.AuthStateReadyToIssueCode &&
						got.ACRLevel == record.ACRLevel2Optional &&
						got.AuthMethods == oidc.AuthMethodPassword.String()+" "+oidc.AMRRememberedBrowser &&
						got.RememberBrowserSpent &&
						got.RememberBrowserBoundSkip != nil &&
						got.RememberBrowserBoundSkip.ManagementID == mgmtID &&
						got.RememberBrowserBoundSkip.SessionIdentifier == newSess.SessionIdentifier
				})).RunAndReturn(func(http.ResponseWriter, *http.Request, ceremony.RememberBrowserExpectation, *ceremony.AuthContext) error {
					events = append(events, "final_save")
					return nil
				}).Once()

				lastUseTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(db, lastUseTx)
				db.EXPECT().RecordRememberedBrowserLastUsedAt(mock.Anything, lastUseTx, user.ID, mgmtID, skipRes.LastUse.UsedAt()).RunAndReturn(
					func(context.Context, *sql.Tx, int64, string, time.Time) (bool, error) {
						events = append(events, "publish_last_use")
						return true, nil
					}).Once()

				auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserUsed, mock.MatchedBy(func(details map[string]interface{}) bool {
					_, hasLoggedInUser := details["logged_in_user"]
					return !hasLoggedInUser &&
						details["actor_source"] == audit.RememberedBrowserActorSourceSignIn &&
						details["user_id"] == user.ID &&
						details["reason"] == audit.RememberedBrowserReasonCodeSkipped &&
						details["affected_count"] == int64(1) &&
						details["client_id"] == client.ID
				})).Run(func(context.Context, string, map[string]interface{}) {
					events = append(events, "audit_used")
				}).Return().Once()

				handler := buildAuthCompletedGet(authCompletedGetDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					permissionChecker:  perms,
					rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
					now:                func() time.Time { return now },
				})

				req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
				req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
				req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
				assert.Equal(t, []string{"consume", "bind", "rotate", "final_save", "publish_last_use", "audit_used"}, events)
			})
		}
	})

	t.Run("reused existing session binds via BindUserSessionWithSkip and publishes only after final save", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := true
		ac := newCompletedSkipAuthContext(t, now, user, mgmtID, &keep)
		expectedConsume, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		client := newEligibleRememberBrowserClient(true)
		client.ConsentRequired = true
		settings := newEligibleRememberBrowserSettings(true, 30)
		skipRes := newConfirmedNewSkipResult(t, user, client, settings, validSecret, now, mgmtID)

		existing := &record.UserSession{
			ID:                  801,
			SessionIdentifier:   "existing-sess-801",
			UserID:              user.ID,
			AuthTime:            now.Add(-15 * time.Minute),
			PasswordAuthTime:    now.Add(-15 * time.Minute),
			ACRLevel:            record.ACRLevel1,
			AuthMethods:         "pwd",
			AuthStateGeneration: user.AuthStateGeneration,
		}
		bound := *existing
		bound.ACRLevel = record.ACRLevel2Optional
		bound.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
		bound.AuthTime = pwdAt
		bound.PasswordAuthTime = pwdAt
		bound.KeepSignedIn = true
		bound.OTPConfigGeneration = user.OTPConfigGeneration
		bound.RememberedBrowserManagementID = sql.NullString{String: mgmtID, Valid: true}

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, existing, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(existing, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-reuse-skip",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(ceremony.ConsumedRememberedBrowserWork{
			Kind:         ceremony.RememberBrowserWorkSkip,
			Skip:         ac.RememberBrowserSkip,
			NextRevision: consumedNext.Revision,
		}, nil).Once()

		sessions.EXPECT().AuthenticationIsStale(mock.Anything, existing.SessionIdentifier, mock.Anything).Return(false, nil).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		sessions.EXPECT().BindUserSessionWithSkip(mock.Anything, existing.SessionIdentifier, client.ID, mock.Anything, true, mock.Anything, mock.Anything, mock.Anything).Return(&bound, skipRes, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return().Once()
		store.EXPECT().RecordKeepSignedIn(mock.Anything, mock.Anything, ac.Request().CeremonyID, mock.Anything).Return(nil).Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresConsent &&
				got.RememberBrowserBoundSkip != nil &&
				got.RememberBrowserBoundSkip.ManagementID == mgmtID &&
				got.RememberBrowserBoundSkip.SessionIdentifier == existing.SessionIdentifier
		})).Return(nil).Once()

		lastUseTx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, lastUseTx)
		db.EXPECT().RecordRememberedBrowserLastUsedAt(mock.Anything, lastUseTx, user.ID, mgmtID, skipRes.LastUse.UsedAt()).Return(true, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserUsed, mock.Anything).Return().Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), existing.SessionIdentifier))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/consent")
	})

	t.Run("failed final save or rotation suppresses PublishSkipLastUse and remembered_browser_used", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedSkipAuthContext(t, now, user, mgmtID, &keep)
		expectedConsume, expOK := ac.RememberBrowserExpectation()
		require.True(t, expOK)

		client := newEligibleRememberBrowserClient(true)
		settings := newEligibleRememberBrowserSettings(true, 30)
		skipRes := newConfirmedNewSkipResult(t, user, client, settings, validSecret, now, mgmtID)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-save-fail",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(ceremony.ConsumedRememberedBrowserWork{
			Kind:         ceremony.RememberBrowserWorkSkip,
			Skip:         ac.RememberBrowserSkip,
			NextRevision: consumedNext.Revision,
		}, nil).Once()

		newSess := &record.UserSession{
			ID:                            702,
			SessionIdentifier:             "new-skip-sess-702",
			UserID:                        user.ID,
			AuthTime:                      pwdAt,
			PasswordAuthTime:              pwdAt,
			AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthStateGeneration:           user.AuthStateGeneration,
			OTPConfigGeneration:           user.OTPConfigGeneration,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}
		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSessionWithSkip(mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything, mock.Anything, mock.Anything, (*record.UserSession)(nil), settings, mock.Anything).Return(newSess, nil, skipRes, nil).Once()
		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.Anything).Return(ceremony.ErrCeremonyReplaced).Once()
		renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html", mock.Anything).RunAndReturn(func(w http.ResponseWriter, _ *http.Request, _, _ string, _ map[string]interface{}) error {
			w.WriteHeader(http.StatusBadRequest)
			return nil
		}).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		db.AssertNotCalled(t, "RecordRememberedBrowserLastUsedAt", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserUsed, mock.Anything)
	})

	t.Run("declined skip falls back to /auth/level2 with RememberBrowserSkipAttempted preserving password and Stay answer", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			policy      *rememberbrowser.SignInPolicy
			sendCookie  bool
			bindDecline bool
		}{
			{name: "locked bind decline", policy: enabledRememberBrowserHTTPSPolicy(), sendCookie: true, bindDecline: true},
			{name: "missing cookie before bind", policy: enabledRememberBrowserHTTPSPolicy(), sendCookie: false, bindDecline: false},
			{name: "closed gate before bind", policy: func() *rememberbrowser.SignInPolicy { p := rememberbrowser.ClosedSignInPolicy(true); return &p }(), sendCookie: true, bindDecline: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, _ := newEnrolledOTPUserForRememberBrowser(t)
				keep := true
				ac := newCompletedSkipAuthContext(t, now, user, mgmtID, &keep)
				expectedConsume, expOK := ac.RememberBrowserExpectation()
				require.True(t, expOK)

				client := newEligibleRememberBrowserClient(true)
				settings := newEligibleRememberBrowserSettings(true, 30)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)
				perms := handlersmocks.NewPermissionChecker(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				expectCompletionNoSession(db, sessions)
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()

				consumedNext := ceremony.RememberBrowserExpectation{
					CeremonyID: ac.Request().CeremonyID,
					Stage:      ceremony.AuthStateAuthenticationCompleted,
					Kind:       ceremony.RememberBrowserWorkSpent,
					Revision:   "rev-fallback",
				}
				store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(ceremony.ConsumedRememberedBrowserWork{
					Kind:         ceremony.RememberBrowserWorkSkip,
					Skip:         ac.RememberBrowserSkip,
					NextRevision: consumedNext.Revision,
				}, nil).Once()

				if tc.bindDecline {
					store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
					db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()
					sessions.EXPECT().StartNewUserSessionWithSkip(mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything, mock.Anything, mock.Anything, (*record.UserSession)(nil), settings, mock.Anything).Return(nil, nil, rememberedbrowser.NewSkipResult{}, usersession.ErrRememberedBrowserSkipDeclined).Once()
				}

				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					return got.AuthState == ceremony.AuthStateRequiresLevel2 &&
						got.AuthMethods == "pwd" &&
						got.Level1AuthCompleted &&
						got.KeepSignedIn != nil && *got.KeepSignedIn &&
						got.RememberBrowserSkip == nil &&
						got.RememberBrowserBoundSkip == nil &&
						!got.RememberBrowserSpent &&
						got.RememberBrowserSkipAttempted
				})).Return(nil).Once()

				handler := buildAuthCompletedGet(authCompletedGetDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					permissionChecker:  perms,
					rememberBrowser:    tc.policy,
					now:                func() time.Time { return now },
				})

				req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
				if tc.sendCookie {
					req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
				}
				req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Contains(t, rr.Header().Get("Location"), "/auth/level2")
				db.AssertNotCalled(t, "RecordRememberedBrowserLastUsedAt", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserUsed, mock.Anything)
			})
		}
	})
}

func TestHandleAuthCompletedGet_RememberBrowserSkip_BookkeepingFailureLogsSafely(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-2 * time.Minute)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)
	const mgmtID = "0123456789abcdef0123456789abcdef"

	logs := logtest.CaptureSlog(t)
	user, _ := newEnrolledOTPUserForRememberBrowser(t)
	ac := newCompletedSkipAuthContext(t, now, user, mgmtID, boolPtr(false))
	expectedConsume, expOK := ac.RememberBrowserExpectation()
	require.True(t, expOK)

	client := newEligibleRememberBrowserClient(true)
	settings := newEligibleRememberBrowserSettings(true, 30)
	settings.KeepSignedIn = record.KeepSignedInAsk
	skipRes := newConfirmedNewSkipResult(t, user, client, settings, validSecret, now, mgmtID)

	db := datamocks.NewDatabase(t)
	store := handlersmocks.NewCeremonyStore(t)
	renderer := handlersmocks.NewPageRenderer(t)
	auditLog := handlersmocks.NewAuditLogger(t)
	sessions := handlersmocks.NewUserSessionManager(t)
	perms := handlersmocks.NewPermissionChecker(t)

	var events []string
	store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
	expectCompletionNoSession(db, sessions)
	db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
	db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
	db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

	consumedNext := ceremony.RememberBrowserExpectation{
		CeremonyID: ac.Request().CeremonyID,
		Stage:      ceremony.AuthStateAuthenticationCompleted,
		Kind:       ceremony.RememberBrowserWorkSpent,
		Revision:   "rev-after-skip-consume-bk-err",
	}
	store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).RunAndReturn(
		func(_ http.ResponseWriter, _ *http.Request, _ ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
			events = append(events, "consume")
			return ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkSkip,
				Skip:         ac.RememberBrowserSkip,
				NextRevision: consumedNext.Revision,
			}, nil
		}).Once()

	newSess := &record.UserSession{
		ID:                            702,
		SessionIdentifier:             "new-skip-sess-702",
		UserID:                        user.ID,
		AuthTime:                      pwdAt,
		PasswordAuthTime:              pwdAt,
		AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		ACRLevel:                      record.ACRLevel2Optional,
		KeepSignedIn:                  false,
		AuthStateGeneration:           user.AuthStateGeneration,
		OTPConfigGeneration:           user.OTPConfigGeneration,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
	}
	store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
	sessions.EXPECT().StartNewUserSessionWithSkip(
		mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
		mock.Anything, mock.Anything, (*record.UserSession)(nil), settings, mock.Anything,
	).RunAndReturn(func(context.Context, int64, usersession.Authentication, int64, *int64, usersession.Device, string, *record.UserSession, *record.Settings, *usersession.RememberedBrowserSkip) (*record.UserSession, []usersession.Removal, rememberedbrowser.NewSkipResult, error) {
		events = append(events, "bind")
		return newSess, nil, skipRes, nil
	}).Once()
	store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, newSess.SessionIdentifier, mock.Anything).RunAndReturn(
		func(http.ResponseWriter, *http.Request, string, int64, string, ceremony.KeepSignedIn) error {
			events = append(events, "rotate")
			return nil
		}).Once()
	auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
	perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
	store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.Anything).RunAndReturn(
		func(http.ResponseWriter, *http.Request, ceremony.RememberBrowserExpectation, *ceremony.AuthContext) error {
			events = append(events, "final_save")
			return nil
		}).Once()

	lastUseTx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(db, lastUseTx)
	db.EXPECT().RecordRememberedBrowserLastUsedAt(mock.Anything, lastUseTx, user.ID, mgmtID, skipRes.LastUse.UsedAt()).RunAndReturn(
		func(context.Context, *sql.Tx, int64, string, time.Time) (bool, error) {
			events = append(events, "publish_last_use")
			return false, errors.New("last_used write failed")
		}).Once()
	auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserUsed, mock.MatchedBy(func(details map[string]interface{}) bool {
		_, hasLoggedInUser := details["logged_in_user"]
		return !hasLoggedInUser &&
			details["actor_source"] == audit.RememberedBrowserActorSourceSignIn &&
			details["user_id"] == user.ID &&
			details["reason"] == audit.RememberedBrowserReasonCodeSkipped &&
			details["affected_count"] == int64(1) &&
			details["client_id"] == client.ID
	})).Run(func(context.Context, string, map[string]interface{}) {
		events = append(events, "audit_used")
	}).Return().Once()

	handler := buildAuthCompletedGet(authCompletedGetDeps{
		pageRenderer:       renderer,
		ceremonyStore:      store,
		userSessionManager: sessions,
		database:           db,
		auditLogger:        auditLog,
		permissionChecker:  perms,
		rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
		now:                func() time.Time { return now },
	})

	req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
	req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusFound, rr.Code)
	assert.Contains(t, rr.Header().Get("Location"), "/auth/issue")
	assert.Equal(t, []string{"consume", "bind", "rotate", "final_save", "publish_last_use", "audit_used"}, events)
	assertRedactedRememberBrowserLog(t, logs, slog.LevelError, user.ID, validRawSecret, independentSHA256Hex(validRawSecret), mgmtID)
}

func TestHandleAuthCompletedGet_RememberBrowserReuse(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)
	const mgmtID = "0123456789abcdef0123456789abcdef"

	enabledPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.EnabledGate(), rememberbrowser.DefaultTrustedInputs(true))

	makeMarkedSSO := func(t *testing.T, target record.ACRLevel) (*record.User, *record.UserSession, *ceremony.AuthContext, *record.Client, *record.Settings) {
		t.Helper()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		pwdAt := now.Add(-10 * time.Minute)
		sess := &record.UserSession{
			ID:                            77,
			SessionIdentifier:             "sess-sso-reuse",
			Started:                       pwdAt,
			LastAccessed:                  now.Add(-time.Minute),
			AuthMethods:                   "pwd " + oidc.AMRRememberedBrowser,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthTime:                      pwdAt,
			PasswordAuthTime:              pwdAt,
			AuthStateGeneration:           user.AuthStateGeneration,
			OTPConfigGeneration:           user.OTPConfigGeneration,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
			UserID:                        user.ID,
			User:                          *user,
		}
		client := &record.Client{
			ID:                       12,
			ClientIdentifier:         "app-sso",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          target,
			AllowRememberedBrowser:   target == record.ACRLevel2Optional,
		}
		settings := &record.Settings{
			ID:                              1,
			Issuer:                          "https://auth.example.com",
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
		}
		maxDays := 0
		if target == record.ACRLevel2Optional {
			maxDays = 30
		}
		reqSpec := ceremony.Request{
			CeremonyID:             testCeremonyID,
			ClientID:               client.ClientIdentifier,
			RedirectURI:            "https://app-sso.example/cb",
			ResponseType:           "code",
			RequestedScope:         "openid",
			TargetACRLevel:         target.String(),
			RememberBrowserMaxDays: maxDays,
		}
		ac := ceremony.NewAuthContext(reqSpec)
		ac.Scope = "openid"
		ac.AdoptSession(sess)
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		return user, sess, ac, client, settings
	}

	t.Run("permitted marked optional SSO uses BindUserSessionWithReuse without last-use or used audit", func(t *testing.T) {
		t.Parallel()
		user, sess, ac, client, settings := makeMarkedSSO(t, record.ACRLevel2Optional)
		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		renderer := handlersmocks.NewPageRenderer(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, sess, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		sessions.EXPECT().BindUserSessionWithReuse(mock.Anything, sess.SessionIdentifier, client.ID,
			mock.MatchedBy(func(auth usersession.Authentication) bool {
				return auth.UserID == user.ID && auth.AdoptedAuthTime != nil && auth.AdoptedAuthTime.Equal(sess.AuthTime)
			}),
			mock.AnythingOfType("string"),
			mock.MatchedBy(func(reuse *usersession.RememberedBrowserReuse) bool {
				return reuse != nil && reuse.SettingsID == settings.ID && reuse.PresentedSecret.Equal(validSecret)
			}),
		).Return(sess, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, map[string]interface{}{
			"user_id":   user.ID,
			"client_id": client.ID,
		}).Return().Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		var saved *ceremony.AuthContext
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).Run(func(_ http.ResponseWriter, _ *http.Request, got *ceremony.AuthContext) {
			saved = got
		}).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    &enabledPolicy,
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, sess.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/issue"))
		require.NotNil(t, saved)
		assert.Equal(t, record.ACRLevel2Optional, saved.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, saved.AuthMethods)
		assert.Nil(t, saved.RememberBrowserBoundSkip, "SSO reuse must stay on PurposeReuse, not PurposeIssueBoundSkip")
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventRememberedBrowserUsed, mock.Anything)
		sessions.AssertNotCalled(t, "BindUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("locked reuse decline routes back to /auth/level2 keeping adopted session", func(t *testing.T) {
		t.Parallel()
		user, sess, ac, client, settings := makeMarkedSSO(t, record.ACRLevel2Optional)
		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		renderer := handlersmocks.NewPageRenderer(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, sess, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		sessions.EXPECT().BindUserSessionWithReuse(mock.Anything, sess.SessionIdentifier, client.ID, mock.Anything, mock.Anything, mock.Anything).
			Return(nil, usersession.ErrRememberedBrowserReuseDeclined).Once()
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresLevel2 && got.UserID == user.ID && !got.Level1AuthCompleted
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    &enabledPolicy,
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRawSecret)
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, sess.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level2"))
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything)
	})

	t.Run("locked reuse invalid session restarts at /auth/level1 and disabled user answers access_denied", func(t *testing.T) {
		t.Parallel()

		t.Run("invalid session under lock restarts", func(t *testing.T) {
			t.Parallel()
			user, sess, ac, client, settings := makeMarkedSSO(t, record.ACRLevel2Optional)
			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			sessions := handlersmocks.NewUserSessionManager(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			perms := handlersmocks.NewPermissionChecker(t)
			renderer := handlersmocks.NewPageRenderer(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			expectCompletionExistingSession(db, sess, user)
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
			sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			sessions.EXPECT().BindUserSessionWithReuse(mock.Anything, sess.SessionIdentifier, client.ID, mock.Anything, mock.Anything, mock.Anything).
				Return(nil, usersession.ErrRememberedBrowserSessionInvalid).Once()
			store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				return got.AuthState == ceremony.AuthStateRequiresLevel1 && got.UserID == 0
			})).Return(nil).Once()

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				permissionChecker:  perms,
				rememberBrowser:    &enabledPolicy,
				now:                func() time.Time { return now },
			})

			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
			ctx := reqctx.WithSettings(req.Context(), settings)
			ctx = reqctx.WithSessionIdentifier(ctx, sess.SessionIdentifier)
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1"))
		})

		t.Run("disabled user under lock audits and answers access_denied", func(t *testing.T) {
			t.Parallel()
			user, sess, ac, client, settings := makeMarkedSSO(t, record.ACRLevel2Optional)
			db := datamocks.NewDatabase(t)
			stubRegisteredRedirectURI(db, "https://app-sso.example/cb")
			store := handlersmocks.NewCeremonyStore(t)
			sessions := handlersmocks.NewUserSessionManager(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			perms := handlersmocks.NewPermissionChecker(t)
			renderer := handlersmocks.NewPageRenderer(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			expectCompletionExistingSession(db, sess, user)
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
			sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			sessions.EXPECT().BindUserSessionWithReuse(mock.Anything, sess.SessionIdentifier, client.ID, mock.Anything, mock.Anything, mock.Anything).
				Return(nil, usersession.ErrRememberedBrowserUserDisabled).Once()
			auditLog.EXPECT().Log(mock.Anything, audit.EventUserDisabled, map[string]interface{}{"user_id": user.ID}).Return().Once()
			store.EXPECT().ClearAuthContext(mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

			handler := buildAuthCompletedGet(authCompletedGetDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				permissionChecker:  perms,
				rememberBrowser:    &enabledPolicy,
				now:                func() time.Time { return now },
			})

			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
			ctx := reqctx.WithSettings(req.Context(), settings)
			ctx = reqctx.WithSessionIdentifier(ctx, sess.SessionIdentifier)
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Contains(t, rr.Header().Get("Location"), "error=access_denied")
		})
	})

	t.Run("level 1 target over marked session binds via ordinary BindUserSession and projects level 1", func(t *testing.T) {
		t.Parallel()
		user, sess, ac, client, settings := makeMarkedSSO(t, record.ACRLevel1)
		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		perms := handlersmocks.NewPermissionChecker(t)
		renderer := handlersmocks.NewPageRenderer(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, sess, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		sessions.EXPECT().BindUserSession(mock.Anything, sess.SessionIdentifier, client.ID, mock.Anything, false, (*int64)(nil), mock.Anything).Return(sess, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return().Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		var saved *ceremony.AuthContext
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.AnythingOfType("*ceremony.AuthContext")).Run(func(_ http.ResponseWriter, _ *http.Request, got *ceremony.AuthContext) {
			saved = got
		}).Return(nil).Once()

		closedPolicy := rememberbrowser.ClosedSignInPolicy(false)
		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    &closedPolicy,
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+testCeremonyID, nil)
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, sess.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		require.NotNil(t, saved)
		assert.Equal(t, record.ACRLevel1, saved.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, saved.AuthMethods)
		require.NotNil(t, saved.AuthenticatedAt)
		assert.Equal(t, sess.PasswordAuthTime, *saved.AuthenticatedAt)
		sessions.AssertNotCalled(t, "BindUserSessionWithReuse", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleAuthCompletedGet_RememberBrowser_PostWaitExpiryRouting(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const mgmtID = "0123456789abcdef0123456789abcdef"

	t.Run("ErrPasswordProofExpired from StartNewUserSessionWithOptIn restarts conditionally at /auth/level1 with no cookie or rotation", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(now, user, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionNoSession(db, sessions)
		client := newEligibleRememberBrowserClient(true)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-after-consume-pwd-exp",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSessionWithOptIn(
			mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
			mock.Anything, mock.Anything, (*record.UserSession)(nil), mock.Anything, mock.Anything,
		).Return(nil, nil, rememberedbrowser.OptInResult{}, usersession.ErrPasswordProofExpired).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateRequiresLevel1 &&
				!got.Level1AuthCompleted &&
				!got.RememberBrowserSpent &&
				got.RememberBrowserOptIn == nil &&
				got.RememberBrowserRevision == ""
		})).Return(nil).Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/level1?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		assert.Nil(t, findRememberBrowserSetCookie(rr))
		store.AssertNotCalled(t, "RegenerateSessionAndBind", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("ErrRememberedBrowserSessionInvalid on BindUserSessionWithSkip replaces expired session without consuming pending work twice", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedSkipAuthContext(t, now, user, mgmtID, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		validRaw, _, ok := rememberedbrowser.MintIssuedCookie(now.Add(24 * time.Hour)).TakeForHeader()
		require.True(t, ok)
		validSecret, ok := rememberedbrowser.ParseSecret(validRaw)
		require.True(t, ok)

		client := newEligibleRememberBrowserClient(true)
		settings := newEligibleRememberBrowserSettings(true, 30)
		skipRes := newConfirmedNewSkipResult(t, user, client, settings, validSecret, now, mgmtID)

		existing := &record.UserSession{
			ID:                  820,
			SessionIdentifier:   "expiring-sess-820",
			UserID:              user.ID,
			Started:             now.Add(-20 * time.Minute),
			LastAccessed:        now.Add(-14 * time.Minute),
			AuthTime:            now.Add(-20 * time.Minute),
			PasswordAuthTime:    now.Add(-20 * time.Minute),
			ACRLevel:            record.ACRLevel1,
			AuthMethods:         "pwd",
			AuthStateGeneration: user.AuthStateGeneration,
		}
		replacedNew := &record.UserSession{
			ID:                            821,
			SessionIdentifier:             "replacement-sess-821",
			UserID:                        user.ID,
			Started:                       now,
			LastAccessed:                  now,
			AuthTime:                      *ac.PasswordVerifiedAt,
			PasswordAuthTime:              *ac.PasswordVerifiedAt,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   "pwd " + oidc.AMRRememberedBrowser,
			AuthStateGeneration:           user.AuthStateGeneration,
			OTPConfigGeneration:           user.OTPConfigGeneration,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, existing, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(existing, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-after-consume-skip-exp",
		}
		// Pending work is consumed ONCE, never twice.
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkSkip,
				Skip:         ac.RememberBrowserSkip,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		// Reuse arm sees the session expired under lock and rolls back without writes.
		sessions.EXPECT().AuthenticationIsStale(mock.Anything, existing.SessionIdentifier, mock.Anything).Return(false, nil).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		sessions.EXPECT().BindUserSessionWithSkip(mock.Anything, existing.SessionIdentifier, client.ID, mock.Anything, true, mock.Anything, mock.Anything, mock.Anything).
			Return(nil, rememberedbrowser.NewSkipResult{}, usersession.ErrRememberedBrowserSessionInvalid).Once()

		// Completion falls back to replacing the expired owned session with the already-consumed skip.
		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSessionWithSkip(
			mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
			mock.Anything, mock.Anything, existing, settings, mock.Anything,
		).Return(replacedNew, nil, skipRes, nil).Once()
		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, replacedNew.SessionIdentifier, mock.Anything).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode &&
				got.RememberBrowserBoundSkip != nil &&
				got.RememberBrowserBoundSkip.SessionIdentifier == replacedNew.SessionIdentifier
		})).Return(nil).Once()
		lastUseTx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(db, lastUseTx)
		db.EXPECT().RecordRememberedBrowserLastUsedAt(mock.Anything, lastUseTx, user.ID, mgmtID, skipRes.LastUse.UsedAt()).Return(true, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserUsed, mock.Anything).Return().Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		req.Header.Add("Cookie", rememberedBrowserCookieName+"="+validRaw)
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, existing.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/issue?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything)
	})

	t.Run("ErrRememberedBrowserSessionInvalid on BindUserSessionWithOptIn replaces expired session without consuming pending work twice", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		keep := false
		ac := newCompletedOptInAuthContext(now, user, &keep)
		expectedConsume, ok := ac.RememberBrowserExpectation()
		require.True(t, ok)

		client := newEligibleRememberBrowserClient(true)
		settings := newEligibleRememberBrowserSettings(true, 30)
		optInRes := rememberedbrowser.OptInResult{
			Created: true,
			Entry: &rememberedbrowser.ActiveEntry{
				ManagementID: mgmtID,
				CreatedAt:    now,
				ExpiresAt:    now.Add(30 * 24 * time.Hour),
			},
			Issued: rememberedbrowser.MintIssuedCookie(now.Add(30 * 24 * time.Hour)),
		}
		defer optInRes.Discard()

		existing := &record.UserSession{
			ID:                  830,
			SessionIdentifier:   "expiring-optin-sess-830",
			UserID:              user.ID,
			Started:             now.Add(-20 * time.Minute),
			LastAccessed:        now.Add(-14 * time.Minute),
			AuthTime:            now.Add(-20 * time.Minute),
			PasswordAuthTime:    now.Add(-20 * time.Minute),
			ACRLevel:            record.ACRLevel1,
			AuthMethods:         "pwd",
			AuthStateGeneration: user.AuthStateGeneration,
		}
		replacedNew := &record.UserSession{
			ID:                  831,
			SessionIdentifier:   "replacement-optin-sess-831",
			UserID:              user.ID,
			Started:             now,
			LastAccessed:        now,
			AuthTime:            *ac.AuthenticatedAt,
			PasswordAuthTime:    *ac.PasswordVerifiedAt,
			ACRLevel:            record.ACRLevel2Optional,
			AuthMethods:         "pwd otp",
			AuthStateGeneration: user.AuthStateGeneration,
			OTPConfigGeneration: user.OTPConfigGeneration,
		}

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)
		perms := handlersmocks.NewPermissionChecker(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		expectCompletionExistingSession(db, existing, user)
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		sessions.EXPECT().HasValidUserSession(existing, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().GetUserPermissionScopes(mock.Anything, (*sql.Tx)(nil), user.ID).Return([]string(nil), nil).Once()

		consumedNext := ceremony.RememberBrowserExpectation{
			CeremonyID: ac.Request().CeremonyID,
			Stage:      ceremony.AuthStateAuthenticationCompleted,
			Kind:       ceremony.RememberBrowserWorkSpent,
			Revision:   "rev-after-consume-optin-exp",
		}
		store.EXPECT().ConsumeRememberedBrowserWork(mock.Anything, mock.Anything, expectedConsume).Return(
			ceremony.ConsumedRememberedBrowserWork{
				Kind:         ceremony.RememberBrowserWorkOptIn,
				OptIn:        ac.RememberBrowserOptIn,
				NextRevision: consumedNext.Revision,
			}, nil).Once()

		sessions.EXPECT().AuthenticationIsStale(mock.Anything, existing.SessionIdentifier, mock.Anything).Return(false, nil).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		sessions.EXPECT().BindUserSessionWithOptIn(mock.Anything, existing.SessionIdentifier, client.ID, mock.Anything, true, mock.Anything, mock.Anything, mock.Anything).
			Return(nil, rememberedbrowser.OptInResult{}, usersession.ErrRememberedBrowserSessionInvalid).Once()

		store.EXPECT().ConfirmCeremony(mock.Anything, mock.Anything, ac.Request().CeremonyID).Return(nil).Once()
		sessions.EXPECT().StartNewUserSessionWithOptIn(
			mock.Anything, client.ID, mock.Anything, user.AuthStateGeneration, mock.Anything,
			mock.Anything, mock.Anything, existing, settings, mock.Anything,
		).Return(replacedNew, nil, optInRes, nil).Once()
		store.EXPECT().RegenerateSessionAndBind(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID, replacedNew.SessionIdentifier, mock.Anything).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventStartedNewUserSession, mock.Anything).Return().Once()
		perms.EXPECT().FilterOutScopesWhereUserIsNotAuthorized(mock.Anything, "openid", user).Return("openid", nil).Once()
		store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, consumedNext, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateReadyToIssueCode
		})).Return(nil).Once()
		auditLog.EXPECT().Log(mock.Anything, audit.EventRememberedBrowserCreated, mock.Anything).Return().Once()

		handler := buildAuthCompletedGet(authCompletedGetDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			permissionChecker:  perms,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+ac.Request().CeremonyID, nil)
		ctx := reqctx.WithSettings(req.Context(), settings)
		ctx = reqctx.WithSessionIdentifier(ctx, existing.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://auth.test/auth/issue?ceremony="+ac.Request().CeremonyID, rr.Header().Get("Location"))
		assert.NotNil(t, findRememberBrowserSetCookie(rr))
		auditLog.AssertNotCalled(t, "Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything)
	})
}

func boolPtr(v bool) *bool { return &v }
