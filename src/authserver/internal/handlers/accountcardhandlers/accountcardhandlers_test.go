package accountcardhandlers

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/routing"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type memSessionStore struct {
	mu        sync.Mutex
	values    map[string]any
	changeErr error
}

func newMemSessionStore() *memSessionStore {
	return &memSessionStore{values: make(map[string]any)}
}

func (s *memSessionStore) Get(_ *http.Request, _ string) (*sessionstore.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]any, len(s.values))
	for k, v := range s.values {
		cp[k] = v
	}
	return &sessionstore.Session{Values: cp}, nil
}

func (s *memSessionStore) ChangeAndSave(_ *http.Request, _ http.ResponseWriter, _ *sessionstore.Session,
	change func(values map[string]any) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changeErr != nil {
		return s.changeErr
	}
	return change(s.values)
}

type stubCeremonyStore struct {
	added []*ceremony.AuthContext
}

func (s *stubCeremonyStore) AddAuthContext(_ http.ResponseWriter, _ *http.Request, ac *ceremony.AuthContext) error {
	s.added = append(s.added, ac)
	return nil
}

type stubSessionValidator struct {
	valid bool
}

func (v stubSessionValidator) HasValidUserSession(_ *record.UserSession, _ int, _ int, _ *int64) bool {
	return v.valid
}

type stubAuditLogger struct {
	events []string
}

func (l *stubAuditLogger) Log(_ context.Context, event string, _ map[string]interface{}) {
	l.events = append(l.events, event)
}

type recordedRender struct {
	template string
	data     map[string]interface{}
}

type stubRenderer struct {
	last recordedRender
}

func (r *stubRenderer) RenderTemplate(w http.ResponseWriter, _ *http.Request, _, templateName string, data map[string]interface{}) error {
	r.last = recordedRender{template: templateName, data: data}
	if status, ok := data["_httpStatus"].(int); ok && status != 0 {
		w.WriteHeader(status)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	return nil
}

func (r *stubRenderer) InternalServerError(w http.ResponseWriter, _ *http.Request, _ error) {
	r.last = recordedRender{}
	w.WriteHeader(http.StatusInternalServerError)
}

func (r *stubRenderer) NotFound(w http.ResponseWriter, _ *http.Request) {
	r.last = recordedRender{}
	w.WriteHeader(http.StatusNotFound)
}

type testHarness struct {
	db            *datamocks.Database
	renderer      *stubRenderer
	ceremonyStore *stubCeremonyStore
	launchStore   *accountlaunch.Store
	audit         *stubAuditLogger
	deps          *Deps
	router        *routing.Router
	now           time.Time
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	db := datamocks.NewDatabase(t)
	ss := newMemSessionStore()
	cs := &stubCeremonyStore{}
	rend := &stubRenderer{}
	audit := &stubAuditLogger{}
	ls := accountlaunch.NewStore(ss, sessionkeys.AuthServerSessionName)

	h := &testHarness{
		db:            db,
		renderer:      rend,
		ceremonyStore: cs,
		launchStore:   ls,
		audit:         audit,
		now:           now,
	}
	deps := &Deps{
		Database:         db,
		Renderer:         rend,
		SessionStore:     ss,
		CeremonyStore:    cs,
		LaunchStore:      ls,
		AccountCeremony:  authflow.NewAccountCeremony(db, stubSessionValidator{valid: true}),
		SessionValidator: stubSessionValidator{valid: true},
		AuditLogger:      audit,
		ProfileValidator: accountvalidation.NewProfileValidator(db),
		PhoneValidator:   accountvalidation.NewPhoneValidator(),
		AddressValidator: accountvalidation.NewAddressValidator(),
		BaseURL:          "https://auth.example.com",
		Now:              func() time.Time { return h.now },
	}
	h.deps = deps
	r := routing.New()
	Register(r, nil, deps)
	h.router = r
	return h
}

func defaultSettings() *record.Settings {
	return &record.Settings{
		ID:                              1,
		AppName:                         "Acme",
		Issuer:                          "https://auth.example.com",
		AccountHubEnabled:               true,
		AccountDeletionEnabled:          true,
		SMTPEnabled:                     true,
		SignInIdentifier:                identity.Email,
		EmailCollection:                 identity.Required,
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
		UserSessionIdleTimeoutInSeconds: 7200,
		UserSessionMaxLifetimeInSeconds: 86400,
	}
}

func freshSession(now time.Time, user *record.User) *record.UserSession {
	return &record.UserSession{
		ID:                10,
		SessionIdentifier: "sess-abc",
		UserID:            user.ID,
		User:              *user,
		Started:           now.Add(-2 * time.Minute),
		LastAccessed:      now.Add(-10 * time.Second),
		AuthTime:          now.Add(-1 * time.Minute),
		Level1AuthTime:    now.Add(-1 * time.Minute),
		AuthMethods:       "pwd",
		ACRLevel:          record.ACRLevel2Optional,
	}
}

func (h *testHarness) stubLiveSession(us *record.UserSession) {
	u := us.User
	h.db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(us, nil).Maybe()
	h.db.On("UserSessionLoadUser", mock.Anything, mock.Anything, us).Return(nil).Maybe()
	h.db.On("GetUserBySubject", mock.Anything, mock.Anything, u.Subject).Return(&u, nil).Maybe()
}

func withRequestContext(req *http.Request, settings *record.Settings, sessionID string) *http.Request {
	ctx := reqctx.WithSettings(req.Context(), settings)
	if sessionID != "" {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionID)
	}
	return req.WithContext(ctx)
}

func TestAccessControl_HubDisabledAndDeletedPublic(t *testing.T) {
	h := newTestHarness(t)
	settings := defaultSettings()
	settings.AccountHubEnabled = false

	user := &record.User{ID: 1, Subject: "sub-1", Enabled: true, Email: "ada@example.com"}
	us := freshSession(h.now, user)
	h.stubLiveSession(us)

	// Direct Hub and direct card visits return 404 when AccountHubEnabled is false.
	for _, path := range []string{"/account", "/account/profile", "/account/delete"} {
		req := withRequestContext(httptest.NewRequest(http.MethodGet, path, nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusNotFound, rr.Code, "expected 404 on %s with Hub off", path)
	}

	// Static /account/deleted stays public 200 even with Hub off and no session.
	reqDel := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/deleted", nil), settings, "")
	rrDel := httptest.NewRecorder()
	h.router.ServeHTTP(rrDel, reqDel)
	assert.Equal(t, http.StatusOK, rrDel.Code)
	assert.Equal(t, "/account_deleted.html", h.renderer.last.template)

	// Client-launched card still works when Hub is off!
	flowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)
	saveReq := httptest.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), saveReq, accountlaunch.StoredLaunch{
		FlowID:          flowID,
		ClientID:        "portal",
		ReturnTo:        "https://portal.example/cb",
		ExpectedSubject: user.Subject,
	}))
	h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(&record.Client{ID: 7, ClientIdentifier: "portal"}, nil).Maybe()
	h.db.On("ClientHasLogo", mock.Anything, mock.Anything, int64(7)).Return(false, nil).Maybe()

	reqCard := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/profile?flow="+flowID, nil), settings, us.SessionIdentifier)
	rrCard := httptest.NewRecorder()
	h.router.ServeHTTP(rrCard, reqCard)
	assert.Equal(t, http.StatusOK, rrCard.Code)
	assert.Equal(t, "/account_profile.html", h.renderer.last.template)
}

func TestAccessControl_ExpiredFlowNeverFallsBackToHub(t *testing.T) {
	h := newTestHarness(t)
	user := &record.User{ID: 1, Subject: "sub-1", Enabled: true, Email: "ada@example.com"}
	us := freshSession(h.now, user)
	h.stubLiveSession(us)

	t.Run("Hub enabled shows Hub-aware expired text and Hub link", func(t *testing.T) {
		settings := defaultSettings()
		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/profile?flow=unknown-expired-flow", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)
		assert.Equal(t, "/account", h.renderer.last.data["hubURL"])
		assert.Contains(t, h.renderer.last.data["error"], "open your account page")
	})

	t.Run("Hub disabled shows application-only expired text and no Hub link", func(t *testing.T) {
		settings := defaultSettings()
		settings.AccountHubEnabled = false
		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/profile?flow=unknown-expired-flow", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)
		assert.Nil(t, h.renderer.last.data["hubURL"])
		assert.NotContains(t, h.renderer.last.data["error"], "open your account page")
		assert.Contains(t, h.renderer.last.data["error"], "Start again from your application.")
	})
}

func TestAccessControl_FreshnessAndNoRememberedBrowser(t *testing.T) {
	h := newTestHarness(t)
	settings := defaultSettings()
	user := &record.User{ID: 1, Subject: "sub-1", Enabled: true, Email: "ada@example.com", EmailVerified: false}

	// Session authenticated 10 minutes ago (>5m), NOT remembered browser.
	staleNormal := freshSession(h.now, user)
	staleNormal.AuthTime = h.now.Add(-10 * time.Minute)
	staleNormal.Level1AuthTime = h.now.Add(-10 * time.Minute)
	staleNormal.AuthMethods = "pwd"
	h.stubLiveSession(staleNormal)

	// AccessNoRememberedBrowser (/account/email/verify) allows >5m non-remembered session!
	reqVerify := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email/verify", nil), settings, staleNormal.SessionIdentifier)
	rrVerify := httptest.NewRecorder()
	h.router.ServeHTTP(rrVerify, reqVerify)
	assert.Equal(t, http.StatusOK, rrVerify.Code)
	assert.Equal(t, "/account_email_verification.html", h.renderer.last.template)

	// AccessFresh (/account/password) triggers step-up on GET when >5m!
	reqPwd := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/password", nil), settings, staleNormal.SessionIdentifier)
	rrPwd := httptest.NewRecorder()
	h.router.ServeHTTP(rrPwd, reqPwd)
	assert.Equal(t, http.StatusFound, rrPwd.Code)
	assert.Contains(t, rrPwd.Header().Get("Location"), "?ceremony=")

	// AccessFresh triggers step-up on POST once >15m!
	pastPostLimit := freshSession(h.now, user)
	pastPostLimit.SessionIdentifier = "sess-past-post-limit"
	pastPostLimit.AuthTime = h.now.Add(-(15*time.Minute + time.Second))
	pastPostLimit.Level1AuthTime = pastPostLimit.AuthTime
	pastPostLimit.AuthMethods = "pwd"
	h.stubLiveSession(pastPostLimit)

	reqPwdPost := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=abc&confirmPassword=xyz")), settings, pastPostLimit.SessionIdentifier)
	reqPwdPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rrPwdPost := httptest.NewRecorder()
	h.router.ServeHTTP(rrPwdPost, reqPwdPost)
	assert.Equal(t, http.StatusFound, rrPwdPost.Code)
	assert.Contains(t, rrPwdPost.Header().Get("Location"), "?ceremony=")

	// RememberedBrowser session is rejected by AccessNoRememberedBrowser -> step-up!
	remSession := freshSession(h.now, user)
	remSession.SessionIdentifier = "sess-remembered"
	remSession.AuthMethods = "pwd remembered_browser"
	h.stubLiveSession(remSession)

	reqRem := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email/verify", nil), settings, remSession.SessionIdentifier)
	rrRem := httptest.NewRecorder()
	h.router.ServeHTTP(rrRem, reqRem)
	assert.Equal(t, http.StatusFound, rrRem.Code)
	assert.Contains(t, rrRem.Header().Get("Location"), "?ceremony=")

	t.Run("AccessFresh GET at 4m allowed, POST at 6m and 15m allowed, GET at 6m and POST at 15m1s step up", func(t *testing.T) {
		th := newTestHarness(t)
		st := defaultSettings()
		u := &record.User{ID: 21, Subject: "sub-21", Enabled: true, Email: "grace@example.com"}
		authAt := th.now.Add(-4 * time.Minute)
		us := freshSession(th.now, u)
		us.AuthTime = authAt
		us.Level1AuthTime = authAt
		th.stubLiveSession(us)

		// Minute 4: GET /account/password renders the card.
		reqGet4 := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/password", nil), st, us.SessionIdentifier)
		rrGet4 := httptest.NewRecorder()
		th.router.ServeHTTP(rrGet4, reqGet4)
		assert.Equal(t, http.StatusOK, rrGet4.Code)
		assert.Equal(t, "/account_password.html", th.renderer.last.template)

		// Advance 2 minutes -> minute 6 since sign-in.
		th.now = authAt.Add(6 * time.Minute)

		// Minute 6: GET /account/password steps up.
		reqGet6 := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/password", nil), st, us.SessionIdentifier)
		rrGet6 := httptest.NewRecorder()
		th.router.ServeHTTP(rrGet6, reqGet6)
		assert.Equal(t, http.StatusFound, rrGet6.Code)
		assert.Contains(t, rrGet6.Header().Get("Location"), "?ceremony=")

		// Minute 6: POST /account/password passes freshness guard (mismatched confirmPassword
		// returns 400 from handlePasswordPost before ChangePassword, proving no step-up).
		reqPost6 := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=abc&confirmPassword=xyz")), st, us.SessionIdentifier)
		reqPost6.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost6 := httptest.NewRecorder()
		th.router.ServeHTTP(rrPost6, reqPost6)
		assert.Equal(t, http.StatusBadRequest, rrPost6.Code)
		assert.Equal(t, "/account_password.html", th.renderer.last.template)
		assert.Empty(t, rrPost6.Header().Get("Location"))

		// Minute 15 (exact inclusive boundary): POST still passes guard.
		th.now = authAt.Add(15 * time.Minute)
		reqPost15 := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=abc&confirmPassword=xyz")), st, us.SessionIdentifier)
		reqPost15.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost15 := httptest.NewRecorder()
		th.router.ServeHTTP(rrPost15, reqPost15)
		assert.Equal(t, http.StatusBadRequest, rrPost15.Code)
		assert.Equal(t, "/account_password.html", th.renderer.last.template)
		assert.Empty(t, rrPost15.Header().Get("Location"))

		// Minute 15m1s: POST steps up.
		th.now = authAt.Add(15*time.Minute + time.Second)
		reqPostOver := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=abc&confirmPassword=xyz")), st, us.SessionIdentifier)
		reqPostOver.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPostOver := httptest.NewRecorder()
		th.router.ServeHTTP(rrPostOver, reqPostOver)
		assert.Equal(t, http.StatusFound, rrPostOver.Code)
		assert.Contains(t, rrPostOver.Header().Get("Location"), "?ceremony=")
	})

	t.Run("AccessFresh POST within 15m still enforces ACR floor and no remembered browser", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			authMethods string
			acr         record.ACRLevel
		}{
			{"remembered browser at 6m", "pwd remembered_browser", record.ACRLevel2Optional},
			{"ACR below level2_optional at 6m", "pwd", record.ACRLevel1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				th := newTestHarness(t)
				st := defaultSettings()
				u := &record.User{ID: 22, Subject: "sub-22", Enabled: true, Email: "ada@example.com"}
				us := freshSession(th.now, u)
				us.AuthTime = th.now.Add(-6 * time.Minute)
				us.Level1AuthTime = us.AuthTime
				us.AuthMethods = tc.authMethods
				us.ACRLevel = tc.acr
				th.stubLiveSession(us)

				req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=abc&confirmPassword=xyz")), st, us.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				th.router.ServeHTTP(rr, req)
				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Contains(t, rr.Header().Get("Location"), "?ceremony=")
			})
		}
	})

	t.Run("AccessFreshStrict POST /account/recovery-codes stays at 5m", func(t *testing.T) {
		th := newTestHarness(t)
		st := defaultSettings()
		u := &record.User{ID: 23, Subject: "sub-23", Enabled: true, Email: "ada@example.com"}
		us := freshSession(th.now, u)
		us.AuthTime = th.now.Add(-6 * time.Minute)
		us.Level1AuthTime = us.AuthTime
		us.AuthMethods = "pwd"
		us.ACRLevel = record.ACRLevel2Optional
		th.stubLiveSession(us)

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/recovery-codes", strings.NewReader("action=generate")), st, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		th.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "?ceremony=")
	})

	t.Run("AccessDeleteFlow POST stays at 5m even with valid unexpired deletion proof", func(t *testing.T) {
		th := newTestHarness(t)
		st := defaultSettings()
		u := &record.User{ID: 24, Subject: "sub-24", Enabled: true, Email: "ada@example.com"}
		us := freshSession(th.now, u)
		us.AuthTime = th.now.Add(-6 * time.Minute)
		us.Level1AuthTime = us.AuthTime
		us.AuthMethods = "pwd"
		us.ACRLevel = record.ACRLevel2Optional
		th.stubLiveSession(us)

		datamocks.ExpectRunInTransaction(th.db, new(sql.Tx))
		th.db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil)
		th.db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, u.ID, int64(100)).Return(nil, nil)
		th.db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, u.ID).Return([]record.UserRole{}, nil)
		th.db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, u.ID).Return([]record.UserGroup{}, nil)

		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, th.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
			FlowID: flowID,
			Card:   CardDelete,
		}))
		// Seed a valid, unexpired flow proof so only AccessDeleteFlow's 5m window decides.
		require.NoError(t, th.launchStore.RecordDeletionProof(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.DeletionProof{
			FlowID:              flowID,
			UserID:              u.ID,
			SessionIdentifier:   us.SessionIdentifier,
			AuthStateGeneration: u.AuthStateGeneration,
			VerifiedAt:          th.now.Add(-1 * time.Minute),
			ExpiresAt:           th.now.Add(4 * time.Minute),
		}))

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, nil), st, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		th.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "?ceremony=")
	})

	t.Run("Hub AccessFresh POST in minute 5-15 PRG GET renders flash once without step-up, then enforces 5m again", func(t *testing.T) {
		th := newTestHarness(t)
		st := defaultSettings()
		u := &record.User{ID: 25, Subject: "sub-25", Enabled: true, Email: "ada@example.com"}
		authAt := th.now.Add(-15 * time.Minute)
		us := freshSession(th.now, u)
		us.AuthTime = authAt
		us.Level1AuthTime = authAt
		th.stubLiveSession(us)

		// Minute 15: Hub POST /account/email (unchanged email) calls finishMutation and redirects 303 to /account/email.
		reqPost := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email", strings.NewReader("email=ada@example.com&confirmEmail=ada@example.com")), st, us.SessionIdentifier)
		reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost := httptest.NewRecorder()
		th.router.ServeHTTP(rrPost, reqPost)
		require.Equal(t, http.StatusSeeOther, rrPost.Code)
		assert.Equal(t, "/account/email", rrPost.Header().Get("Location"))

		// 2 seconds later (minute 15m2s): immediate PRG GET renders the card with flashSuccess instead of stepping up.
		th.now = th.now.Add(2 * time.Second)
		reqGet := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), st, us.SessionIdentifier)
		rrGet := httptest.NewRecorder()
		th.router.ServeHTTP(rrGet, reqGet)
		assert.Equal(t, http.StatusOK, rrGet.Code)
		assert.Equal(t, "/account_email.html", th.renderer.last.template)
		assert.NotEmpty(t, th.renderer.last.data["flashSuccess"])

		// Subsequent GET after flash is consumed enforces the 5m GET window again.
		reqGetAgain := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), st, us.SessionIdentifier)
		rrGetAgain := httptest.NewRecorder()
		th.router.ServeHTTP(rrGetAgain, reqGetAgain)
		assert.Equal(t, http.StatusFound, rrGetAgain.Code)
		assert.Contains(t, rrGetAgain.Header().Get("Location"), "?ceremony=")
	})

	t.Run("AccessFresh PRG GET rejects expired flash and non-AccessFresh flash", func(t *testing.T) {
		th := newTestHarness(t)
		st := defaultSettings()
		st.SMTPEnabled = false
		u := &record.User{
			ID:                            26,
			Subject:                       "sub-26",
			Enabled:                       true,
			Email:                         "ada@example.com",
			PendingEmail:                  sql.NullString{String: "new@example.com", Valid: true},
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: th.now.Add(-2 * time.Minute), Valid: true},
		}
		us := freshSession(th.now, u)
		us.AuthTime = th.now.Add(-7 * time.Minute)
		us.Level1AuthTime = us.AuthTime
		th.stubLiveSession(us)

		// Non-AccessFresh POST (/account/email/pending/cancel, AccessNoRememberedBrowser) flashes
		// CardEmail and redirects to /account/email when SMTP is off, but must NOT unlock GET /account/email.
		th.db.On("TryCancelPendingEmailChange", mock.Anything, mock.Anything, u.ID, u.Email, "new@example.com", mock.Anything, mock.Anything).Return(true, th.now, nil).Once()
		reqCancel := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/pending/cancel", nil), st, us.SessionIdentifier)
		rrCancel := httptest.NewRecorder()
		th.router.ServeHTTP(rrCancel, reqCancel)
		require.Equal(t, http.StatusSeeOther, rrCancel.Code)
		assert.Equal(t, "/account/email", rrCancel.Header().Get("Location"))

		reqGetFromNonFresh := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), st, us.SessionIdentifier)
		rrGetFromNonFresh := httptest.NewRecorder()
		th.router.ServeHTTP(rrGetFromNonFresh, reqGetFromNonFresh)
		assert.Equal(t, http.StatusFound, rrGetFromNonFresh.Code)
		assert.Contains(t, rrGetFromNonFresh.Header().Get("Location"), "?ceremony=")

		// An AccessFresh POST at minute 7 sets a fresh PRG flash bound to card, user/session, and ACR.
		reqPost := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email", strings.NewReader("email=ada@example.com&confirmEmail=ada@example.com")), st, us.SessionIdentifier)
		reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost := httptest.NewRecorder()
		th.router.ServeHTTP(rrPost, reqPost)
		require.Equal(t, http.StatusSeeOther, rrPost.Code)

		// (1) Different card (/account/password) must not be unlocked by the /account/email PRG flash.
		reqOtherCard := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/password", nil), st, us.SessionIdentifier)
		rrOtherCard := httptest.NewRecorder()
		th.router.ServeHTTP(rrOtherCard, reqOtherCard)
		assert.Equal(t, http.StatusFound, rrOtherCard.Code)
		assert.Contains(t, rrOtherCard.Header().Get("Location"), "?ceremony=")

		// (2) Different stale session/user on /account/email must not be unlocked by another session's PRG flash.
		otherUser := &record.User{ID: 27, Subject: "sub-27", Enabled: true, Email: "other@example.com"}
		otherUS := freshSession(th.now, otherUser)
		otherUS.SessionIdentifier = "sess-other-27"
		otherUS.AuthTime = th.now.Add(-7 * time.Minute)
		otherUS.Level1AuthTime = otherUS.AuthTime
		th.stubLiveSession(otherUS)

		reqOtherSession := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), st, otherUS.SessionIdentifier)
		rrOtherSession := httptest.NewRecorder()
		th.router.ServeHTTP(rrOtherSession, reqOtherSession)
		assert.Equal(t, http.StatusFound, rrOtherSession.Code)
		assert.Contains(t, rrOtherSession.Header().Get("Location"), "?ceremony=")

		// (3) Lowering the session to ACRLevel1 must still trigger step-up even with a live PRG flash.
		us.ACRLevel = record.ACRLevel1
		reqLowACR := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), st, us.SessionIdentifier)
		rrLowACR := httptest.NewRecorder()
		th.router.ServeHTTP(rrLowACR, reqLowACR)
		assert.Equal(t, http.StatusFound, rrLowACR.Code)
		assert.Contains(t, rrLowACR.Header().Get("Location"), "?ceremony=")
		us.ACRLevel = record.ACRLevel2Optional

		// An AccessFresh PRG flash whose 1-minute grace has elapsed must not unlock GET /account/email either.
		th.now = th.now.Add(time.Minute + time.Second)
		reqGetExpired := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), st, us.SessionIdentifier)
		rrGetExpired := httptest.NewRecorder()
		th.router.ServeHTTP(rrGetExpired, reqGetExpired)
		assert.Equal(t, http.StatusFound, rrGetExpired.Code)
		assert.Contains(t, rrGetExpired.Header().Get("Location"), "?ceremony=")
	})
}

func TestDeleteFlow_HubMarkerSoleAdminOrderProofAndLoopStopCancel(t *testing.T) {
	t.Run("direct Hub GET /account/delete mints Hub marker and redirects to ?flow=<id>", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 1, Subject: "sub-1", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		require.Equal(t, http.StatusFound, rr.Code)

		loc, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "/account/delete", loc.Path)
		flowID := loc.Query().Get("flow")
		require.NotEmpty(t, flowID)

		// Stored marker has empty ClientID and ReturnTo and is recognized by GetLaunch.
		stored, err := h.launchStore.GetLaunch(httptest.NewRequest(http.MethodGet, "/", nil), flowID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		assert.Empty(t, stored.ClientID)
		assert.Empty(t, stored.ReturnTo)

		// If this Hub delete marker hits loop-stopped (signed_in_again=1 without proof),
		// it renders Hub link and NO client Cancel action (#1276).
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil)
		h.db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, user.ID, int64(100)).Return(nil, nil)
		h.db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserRole{}, nil)
		h.db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserGroup{}, nil)
		reqLoop := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete?flow="+flowID+"&signed_in_again=1", nil), settings, us.SessionIdentifier)
		rrLoop := httptest.NewRecorder()
		h.router.ServeHTTP(rrLoop, reqLoop)
		assert.Equal(t, http.StatusForbidden, rrLoop.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)
		assert.Equal(t, "/account", h.renderer.last.data["hubURL"])
		assert.Nil(t, h.renderer.last.data["cancelAction"], "Hub delete marker must not offer client Cancel")
	})

	t.Run("P6 sole administrator checked BEFORE step-up on GET and BEFORE consuming proof on POST", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		admin := &record.User{ID: 9, Subject: "sub-admin", Enabled: true, Email: "admin@example.com"}
		// Stale session with NO deletion proof — step-up would normally fire if sole-admin were checked after.
		us := freshSession(h.now, admin)
		us.AuthTime = h.now.Add(-20 * time.Minute)
		h.stubLiveSession(us)

		// Make user the sole administrator holding authserver:manage.
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil)
		h.db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, admin.ID, int64(100)).Return(&record.UserPermission{UserID: admin.ID, PermissionID: 100}, nil)
		h.db.On("CountEnabledUsersHoldingPermission", mock.Anything, mock.Anything, int64(100)).Return(1, nil)

		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{FlowID: flowID}))
		// Also seed a valid deletion proof to verify POST refuses BEFORE consuming it!
		require.NoError(t, h.launchStore.RecordDeletionProof(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.DeletionProof{
			FlowID:              flowID,
			UserID:              admin.ID,
			SessionIdentifier:   us.SessionIdentifier,
			AuthStateGeneration: admin.AuthStateGeneration,
			VerifiedAt:          h.now,
			ExpiresAt:           h.now.Add(5 * time.Minute),
		}))

		// GET renders sole-admin refusal directly instead of redirecting to step-up.
		reqGet := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete?flow="+flowID, nil), settings, us.SessionIdentifier)
		rrGet := httptest.NewRecorder()
		h.router.ServeHTTP(rrGet, reqGet)
		assert.Equal(t, http.StatusOK, rrGet.Code)
		assert.Equal(t, "/account_delete.html", h.renderer.last.template)
		assert.Equal(t, true, h.renderer.last.data["soleAdmin"])

		// POST with the matching identifier (mixed case + spaces) still refuses sole-admin
		// BEFORE confirmation handling or consuming the deletion proof (P6).
		form := url.Values{"confirmIdentifier": {"  ADMIN@EXAMPLE.COM  "}}
		reqPost := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost := httptest.NewRecorder()
		h.router.ServeHTTP(rrPost, reqPost)
		assert.Equal(t, http.StatusBadRequest, rrPost.Code)
		assert.Equal(t, true, h.renderer.last.data["soleAdmin"])
		assert.Equal(t, i18n.T(context.Background(), "handler.account_deletion.last_administrator"), h.renderer.last.data["error"])
		assert.Empty(t, h.renderer.last.data["errorField"])
		stillValid, err := h.launchStore.HasValidDeletionProof(httptest.NewRequest(http.MethodGet, "/", nil), flowID, admin.ID, us.SessionIdentifier, admin.AuthStateGeneration, h.now)
		require.NoError(t, err)
		assert.True(t, stillValid, "sole-admin refusal on POST must not consume the deletion proof")
		h.db.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("fresh 10s-old session without flow-scoped proof still requires step-up", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 2, Subject: "sub-2", Enabled: true, Email: "bob@example.com"}
		us := freshSession(h.now, user)
		us.AuthTime = h.now.Add(-10 * time.Second)
		h.stubLiveSession(us)
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil)
		h.db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, user.ID, int64(100)).Return(nil, nil)
		h.db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserRole{}, nil)
		h.db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserGroup{}, nil)

		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{FlowID: flowID}))

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete?flow="+flowID, nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "?ceremony=")
		require.Len(t, h.ceremonyStore.added, 1)
		assert.Equal(t, flowID, h.ceremonyStore.added[0].Request().AccountFlowID)
	})

	t.Run("AccountDeletionEnabled=false returns 404 on direct, client-launched GET/POST and omits Hub delete link", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		settings.AccountDeletionEnabled = false
		user := &record.User{ID: 3, Subject: "sub-3", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)
		h.db.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Once()

		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
			FlowID:          flowID,
			Card:            CardDelete,
			ClientID:        "portal",
			ReturnTo:        "https://portal.example/cb",
			ExpectedSubject: user.Subject,
		}))

		// Direct GET /account/delete -> 404.
		reqDirect := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete", nil), settings, us.SessionIdentifier)
		rrDirect := httptest.NewRecorder()
		h.router.ServeHTTP(rrDirect, reqDirect)
		assert.Equal(t, http.StatusNotFound, rrDirect.Code)

		// Client-launched GET /account/delete?flow=... -> 404.
		reqClientGet := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete?flow="+flowID, nil), settings, us.SessionIdentifier)
		rrClientGet := httptest.NewRecorder()
		h.router.ServeHTTP(rrClientGet, reqClientGet)
		assert.Equal(t, http.StatusNotFound, rrClientGet.Code)

		// Client-launched POST /account/delete?flow=... -> 404.
		reqClientPost := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, strings.NewReader("confirmIdentifier=ada@example.com")), settings, us.SessionIdentifier)
		reqClientPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrClientPost := httptest.NewRecorder()
		h.router.ServeHTTP(rrClientPost, reqClientPost)
		assert.Equal(t, http.StatusNotFound, rrClientPost.Code)

		// Hub GET /account omits /account/delete from dataLinks.
		reqHub := withRequestContext(httptest.NewRequest(http.MethodGet, "/account", nil), settings, us.SessionIdentifier)
		rrHub := httptest.NewRecorder()
		h.router.ServeHTTP(rrHub, reqHub)
		require.Equal(t, http.StatusOK, rrHub.Code)
		dataLinks, ok := h.renderer.last.data["dataLinks"].([]hubCardLink)
		require.True(t, ok)
		for _, link := range dataLinks {
			assert.NotEqual(t, "/account/delete", link.Href, "Hub dataLinks must omit /account/delete when AccountDeletionEnabled is false")
		}
	})

	t.Run("AccountDeletionEnabled=true POST /account/delete without flow returns 400 without minting a launch", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 4, Subject: "sub-4", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete", strings.NewReader("confirmIdentifier=ada@example.com")), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)
		sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunches], "POST /account/delete without flow must not mint a launch")
	})
}

func TestDeleteConfirmTarget(t *testing.T) {
	tests := []struct {
		name           string
		mode           string
		collection     string
		user           *record.User
		wantIdentifier string
		wantIsEmail    bool
	}{
		{
			name:           "Email mode uses email",
			mode:           identity.Email,
			collection:     identity.Required,
			user:           &record.User{Email: "ada@example.com", Username: "ada", Subject: "sub-1"},
			wantIdentifier: "ada@example.com",
			wantIsEmail:    true,
		},
		{
			name:           "Email mode falls back to username when email absent",
			mode:           identity.Email,
			collection:     identity.Required,
			user:           &record.User{Username: "ada", Subject: "sub-2"},
			wantIdentifier: "ada",
			wantIsEmail:    false,
		},
		{
			name:           "Username mode uses username even when email is present",
			mode:           identity.Username,
			collection:     identity.Optional,
			user:           &record.User{Email: "ada@example.com", Username: "ada", Subject: "sub-3"},
			wantIdentifier: "ada",
			wantIsEmail:    false,
		},
		{
			name:           "Mixed mode prefers username when set",
			mode:           identity.Mixed,
			collection:     identity.Optional,
			user:           &record.User{Email: "ada@example.com", Username: "ada", Subject: "sub-4"},
			wantIdentifier: "ada",
			wantIsEmail:    false,
		},
		{
			name:           "Mixed mode falls back to email when username is empty",
			mode:           identity.Mixed,
			collection:     identity.Optional,
			user:           &record.User{Email: "ada@example.com", Subject: "sub-5"},
			wantIdentifier: "ada@example.com",
			wantIsEmail:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			settings := defaultSettings()
			settings.SignInIdentifier = tc.mode
			settings.EmailCollection = tc.collection
			gotID, gotIsEmail := deleteConfirmTarget(settings, tc.user)
			assert.Equal(t, tc.wantIdentifier, gotID)
			assert.Equal(t, tc.wantIsEmail, gotIsEmail)
		})
	}
}

func TestDeleteFlow_RequiresTypedIdentifierConfirmationWithoutConsumingProof(t *testing.T) {
	setupDeleteFlow := func(t *testing.T, settings *record.Settings, user *record.User) (*testHarness, *record.UserSession, string) {
		t.Helper()
		h := newTestHarness(t)
		us := freshSession(h.now, user)
		h.stubLiveSession(us)
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil)
		h.db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, user.ID, int64(100)).Return(nil, nil)
		h.db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserRole{}, nil)
		h.db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserGroup{}, nil)

		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
			FlowID: flowID,
			Card:   CardDelete,
		}))
		require.NoError(t, h.launchStore.RecordDeletionProof(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.DeletionProof{
			FlowID:              flowID,
			UserID:              user.ID,
			SessionIdentifier:   us.SessionIdentifier,
			AuthStateGeneration: user.AuthStateGeneration,
			VerifiedAt:          h.now,
			ExpiresAt:           h.now.Add(5 * time.Minute),
		}))
		return h, us, flowID
	}

	t.Run("empty POST body returns 400 with field error and preserves deletion proof", func(t *testing.T) {
		settings := defaultSettings()
		user := &record.User{ID: 11, Subject: "sub-11", Enabled: true, Email: "eve@example.com"}
		h, us, flowID := setupDeleteFlow(t, settings, user)

		capture := logtest.CaptureSlog(t)
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/account_delete.html", h.renderer.last.template)
		assert.Equal(t, "confirmIdentifier", h.renderer.last.data["errorField"])
		assert.Equal(t, "eve@example.com", h.renderer.last.data["confirmIdentifier"])
		assert.Equal(t, true, h.renderer.last.data["confirmIsEmail"])
		assert.Empty(t, h.renderer.last.data["confirmValue"])
		assert.Equal(t, i18n.T(context.Background(), "account.delete.error_confirm_email_required"), h.renderer.last.data["error"])

		stillValid, err := h.launchStore.HasValidDeletionProof(httptest.NewRequest(http.MethodGet, "/", nil), flowID, user.ID, us.SessionIdentifier, user.AuthStateGeneration, h.now)
		require.NoError(t, err)
		assert.True(t, stillValid, "empty confirmation must not consume the deletion proof")
		assert.Empty(t, h.audit.events)
		assert.Empty(t, capture.Text())
		h.db.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("mismatched POST returns 400, echoes trimmed input, preserves proof, logs no typed value", func(t *testing.T) {
		settings := defaultSettings()
		user := &record.User{ID: 12, Subject: "sub-12", Enabled: true, Email: "eve@example.com"}
		h, us, flowID := setupDeleteFlow(t, settings, user)

		capture := logtest.CaptureSlog(t)
		typedRaw := "  wrong-secret-typing@example.com  "
		form := url.Values{"confirmIdentifier": {typedRaw}}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "confirmIdentifier", h.renderer.last.data["errorField"])
		assert.Equal(t, "wrong-secret-typing@example.com", h.renderer.last.data["confirmValue"])
		assert.Equal(t, i18n.T(context.Background(), "account.delete.error_confirm_email_mismatch"), h.renderer.last.data["error"])

		stillValid, err := h.launchStore.HasValidDeletionProof(httptest.NewRequest(http.MethodGet, "/", nil), flowID, user.ID, us.SessionIdentifier, user.AuthStateGeneration, h.now)
		require.NoError(t, err)
		assert.True(t, stillValid, "mismatched confirmation must not consume the deletion proof")
		assert.Empty(t, h.audit.events)
		assert.NotContains(t, capture.Text(), "wrong-secret-typing@example.com")
		h.db.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("query-string-only confirmIdentifier is ignored and refused", func(t *testing.T) {
		settings := defaultSettings()
		user := &record.User{ID: 13, Subject: "sub-13", Enabled: true, Email: "eve@example.com"}
		h, us, flowID := setupDeleteFlow(t, settings, user)

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID+"&confirmIdentifier=eve@example.com", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "confirmIdentifier", h.renderer.last.data["errorField"])
		stillValid, err := h.launchStore.HasValidDeletionProof(httptest.NewRequest(http.MethodGet, "/", nil), flowID, user.ID, us.SessionIdentifier, user.AuthStateGeneration, h.now)
		require.NoError(t, err)
		assert.True(t, stillValid, "query-string confirmation must not consume the deletion proof")
		h.db.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Mixed mode with username expects username and refuses email", func(t *testing.T) {
		settings := defaultSettings()
		settings.SignInIdentifier = identity.Mixed
		settings.EmailCollection = identity.Optional
		user := &record.User{ID: 14, Subject: "sub-14", Enabled: true, Email: "eve@example.com", Username: "eve_user"}
		h, us, flowID := setupDeleteFlow(t, settings, user)

		// GET binds username as the expected identifier.
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		reqGet := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete?flow="+flowID, nil), settings, us.SessionIdentifier)
		rrGet := httptest.NewRecorder()
		h.router.ServeHTTP(rrGet, reqGet)
		require.Equal(t, http.StatusOK, rrGet.Code)
		assert.Equal(t, "eve_user", h.renderer.last.data["confirmIdentifier"])
		assert.Equal(t, false, h.renderer.last.data["confirmIsEmail"])

		// Empty POST is refused with username-required message and preserves deletion proof.
		reqEmpty := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, nil), settings, us.SessionIdentifier)
		rrEmpty := httptest.NewRecorder()
		h.router.ServeHTTP(rrEmpty, reqEmpty)
		assert.Equal(t, http.StatusBadRequest, rrEmpty.Code)
		assert.Equal(t, "confirmIdentifier", h.renderer.last.data["errorField"])
		assert.Equal(t, "Type your username to confirm.", h.renderer.last.data["error"])
		stillValidEmpty, err := h.launchStore.HasValidDeletionProof(httptest.NewRequest(http.MethodGet, "/", nil), flowID, user.ID, us.SessionIdentifier, user.AuthStateGeneration, h.now)
		require.NoError(t, err)
		assert.True(t, stillValidEmpty)

		// POST with email instead of username is refused with username mismatch error.
		form := url.Values{"confirmIdentifier": {"eve@example.com"}}
		reqPost := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost := httptest.NewRecorder()
		h.router.ServeHTTP(rrPost, reqPost)
		assert.Equal(t, http.StatusBadRequest, rrPost.Code)
		assert.Equal(t, "confirmIdentifier", h.renderer.last.data["errorField"])
		assert.Equal(t, i18n.T(context.Background(), "account.delete.error_confirm_username_mismatch"), h.renderer.last.data["error"])
		stillValid, err := h.launchStore.HasValidDeletionProof(httptest.NewRequest(http.MethodGet, "/", nil), flowID, user.ID, us.SessionIdentifier, user.AuthStateGeneration, h.now)
		require.NoError(t, err)
		assert.True(t, stillValid)
		h.db.AssertNotCalled(t, "DeleteUser", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestReturnHandlers_CancelAndDoneForClientAndHubMarker(t *testing.T) {
	t.Run("client-launched cancel and done redirect via BuildReturnURL and delete launch", func(t *testing.T) {
		for _, tc := range []struct {
			path       string
			wantStatus string
		}{
			{"/account/cancel", "cancelled"},
			{"/account/done", "done"},
		} {
			h := newTestHarness(t)
			settings := defaultSettings()
			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:       flowID,
				ClientID:     "portal",
				ReturnTo:     "https://portal.example/account",
				State:        "xyz123",
				StatePresent: true,
			}))

			req := withRequestContext(httptest.NewRequest(http.MethodPost, tc.path+"?flow="+flowID, nil), settings, "")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)
			require.Equal(t, http.StatusSeeOther, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "https", loc.Scheme)
			assert.Equal(t, "portal.example", loc.Host)
			assert.Equal(t, "/account", loc.Path)
			assert.Equal(t, tc.wantStatus, loc.Query().Get("status"))
			assert.Equal(t, "xyz123", loc.Query().Get("state"))

			// Launch was deleted.
			gone, err := h.launchStore.GetLaunch(httptest.NewRequest(http.MethodGet, "/", nil), flowID)
			require.NoError(t, err)
			assert.Nil(t, gone)
		}
	})

	t.Run("Hub marker cancel redirects to /account and deletes marker (never calls BuildReturnURL)", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
			FlowID: flowID,
		}))

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/cancel?flow="+flowID, nil), settings, "")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, "/account", rr.Header().Get("Location"))

		gone, err := h.launchStore.GetLaunch(httptest.NewRequest(http.MethodGet, "/", nil), flowID)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})

	t.Run("direct Hub POST /account/done clears Hub flash only, respects AccountHubEnabled, and rejects cancel without flow", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 6, Subject: "sub-6", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
		us := freshSession(h.now, user)

		// Direct Hub POST /account/done clears Hub flash (FlowID == "") and redirects 303 to /account.
		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"HUB-1111"}))
		reqDone := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done", nil), settings, us.SessionIdentifier)
		rrDone := httptest.NewRecorder()
		h.router.ServeHTTP(rrDone, reqDone)
		assert.Equal(t, http.StatusSeeOther, rrDone.Code)
		assert.Equal(t, "/account", rrDone.Header().Get("Location"))
		sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash])

		// Direct Hub POST /account/done does NOT wipe a client-launched flow's active flash.
		clientFlowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, clientFlowID, CardOTP, []string{"CLIENT-2222"}))
		reqDoneOther := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done", nil), settings, us.SessionIdentifier)
		rrDoneOther := httptest.NewRecorder()
		h.router.ServeHTTP(rrDoneOther, reqDoneOther)
		assert.Equal(t, http.StatusSeeOther, rrDoneOther.Code)
		sess, err = h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.NotNil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "Hub Done must not wipe a client-launched flow's flash")

		// Direct Hub POST /account/done returns 404 when AccountHubEnabled is false.
		hubOff := defaultSettings()
		hubOff.AccountHubEnabled = false
		reqHubOff := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done", nil), hubOff, us.SessionIdentifier)
		rrHubOff := httptest.NewRecorder()
		h.router.ServeHTTP(rrHubOff, reqHubOff)
		assert.Equal(t, http.StatusNotFound, rrHubOff.Code)

		// Expired flow parameter on POST /account/done still renders 400 Expired launch (never falls back to Hub).
		reqExpired := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done?flow=unknown-expired-flow", nil), settings, us.SessionIdentifier)
		rrExpired := httptest.NewRecorder()
		h.router.ServeHTTP(rrExpired, reqExpired)
		assert.Equal(t, http.StatusBadRequest, rrExpired.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)

		// Direct POST /account/cancel without flow still renders 400 Expired launch.
		reqCancel := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/cancel", nil), settings, us.SessionIdentifier)
		rrCancel := httptest.NewRecorder()
		h.router.ServeHTTP(rrCancel, reqCancel)
		assert.Equal(t, http.StatusBadRequest, rrCancel.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)
	})

	t.Run("client-launched loop-stop offers Cancel form", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 1, Subject: "sub-other", Enabled: true, Email: "other@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)
		h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(&record.Client{ID: 7, ClientIdentifier: "portal"}, nil).Maybe()
		h.db.On("ClientHasLogo", mock.Anything, mock.Anything, int64(7)).Return(false, nil).Maybe()

		flowID, err := accountlaunch.NewFlowID()
		require.NoError(t, err)
		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
			FlowID:          flowID,
			ClientID:        "portal",
			ReturnTo:        "https://portal.example/cb",
			ExpectedSubject: "sub-expected",
		}))

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/password?flow="+flowID+"&signed_in_again=1", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusForbidden, rr.Code)
		assert.Equal(t, "/auth_error.html", h.renderer.last.template)
		assert.Equal(t, "/account/cancel?flow="+flowID, h.renderer.last.data["cancelAction"])
	})
}

func TestPRGRecoveryCodesSurviveFiveMinuteFreshnessBoundary(t *testing.T) {
	t.Run("Hub /account/otp survives reload past 5m until Done clears flash", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 5, Subject: "sub-5", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		// Flash newly minted codes right after enabling OTP, then advance clock 7 minutes (>5m fresh window).
		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"CODE-1111", "CODE-2222"}))
		h.now = h.now.Add(7 * time.Minute)

		// GET /account/otp MUST display the flashed one-time codes on the live session instead of triggering step-up!
		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "/account_otp.html", h.renderer.last.template)
		assert.Equal(t, []string{"CODE-1111", "CODE-2222"}, h.renderer.last.data["newRecoveryCodes"])
		assert.Equal(t, "/account/done", h.renderer.last.data["doneAction"])

		// Reloading GET /account/otp before clicking Done MUST keep displaying the recovery codes and Done action (#1288).
		reqReload := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, us.SessionIdentifier)
		rrReload := httptest.NewRecorder()
		h.router.ServeHTTP(rrReload, reqReload)
		assert.Equal(t, http.StatusOK, rrReload.Code)
		assert.Equal(t, "/account_otp.html", h.renderer.last.template)
		assert.Equal(t, []string{"CODE-1111", "CODE-2222"}, h.renderer.last.data["newRecoveryCodes"])
		assert.Equal(t, "/account/done", h.renderer.last.data["doneAction"])

		// Clicking Done (POST /account/done) clears the flash and redirects 303 to /account.
		reqDone := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done", nil), settings, us.SessionIdentifier)
		rrDone := httptest.NewRecorder()
		h.router.ServeHTTP(rrDone, reqDone)
		assert.Equal(t, http.StatusSeeOther, rrDone.Code)
		assert.Equal(t, "/account", rrDone.Header().Get("Location"))

		// Subsequent GET after Done clears the flash enforces the 5m freshness window again.
		req2 := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, us.SessionIdentifier)
		rr2 := httptest.NewRecorder()
		h.router.ServeHTTP(rr2, req2)
		assert.Equal(t, http.StatusFound, rr2.Code)
		assert.Contains(t, rr2.Header().Get("Location"), "?ceremony=")
	})

	t.Run("Hub /account/recovery-codes survives reload until Done clears flash", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 51, Subject: "sub-51", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/recovery-codes", nil), user, us.SessionIdentifier, "", CardRecoveryCodes, []string{"RC-1111", "RC-2222"}))

		for i := 0; i < 2; i++ {
			req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/recovery-codes", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)
			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, "/account_recovery_codes.html", h.renderer.last.template)
			assert.Equal(t, []string{"RC-1111", "RC-2222"}, h.renderer.last.data["newRecoveryCodes"])
			assert.Equal(t, "/account/done", h.renderer.last.data["doneAction"])
		}

		// Clicking Done clears the flash and redirects to /account.
		reqDone := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done", nil), settings, us.SessionIdentifier)
		rrDone := httptest.NewRecorder()
		h.router.ServeHTTP(rrDone, reqDone)
		assert.Equal(t, http.StatusSeeOther, rrDone.Code)
		assert.Equal(t, "/account", rrDone.Header().Get("Location"))

		// Subsequent GET renders normal status view with no newRecoveryCodes.
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		h.db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(10, nil).Once()
		h.db.On("CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(10, nil).Once()
		reqAfter := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/recovery-codes", nil), settings, us.SessionIdentifier)
		rrAfter := httptest.NewRecorder()
		h.router.ServeHTTP(rrAfter, reqAfter)
		assert.Equal(t, http.StatusOK, rrAfter.Code)
		assert.Empty(t, h.renderer.last.data["newRecoveryCodes"])
		assert.Equal(t, 10, h.renderer.last.data["remaining"])
	})

	t.Run("client-launched OTP and recovery-codes survive reload with Done button and ignore other flow returns", func(t *testing.T) {
		for _, tc := range []struct {
			card     string
			path     string
			template string
		}{
			{CardOTP, "/account/otp", "/account_otp.html"},
			{CardRecoveryCodes, "/account/recovery-codes", "/account_recovery_codes.html"},
		} {
			t.Run(tc.card, func(t *testing.T) {
				h := newTestHarness(t)
				settings := defaultSettings()
				settings.AccountHubEnabled = false
				user := &record.User{ID: 52, Subject: "sub-52", Enabled: true, Email: "carol@example.com", OTPEnabled: true}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)
				h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(&record.Client{ID: 7, ClientIdentifier: "portal"}, nil).Maybe()
				h.db.On("ClientHasLogo", mock.Anything, mock.Anything, int64(7)).Return(false, nil).Maybe()

				flowID, err := accountlaunch.NewFlowID()
				require.NoError(t, err)
				require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
					FlowID:          flowID,
					Card:            tc.card,
					ClientID:        "portal",
					ReturnTo:        "https://portal.example/cb",
					State:           "st-done",
					StatePresent:    true,
					ExpectedSubject: user.Subject,
				}))
				otherFlowID, err := accountlaunch.NewFlowID()
				require.NoError(t, err)
				require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
					FlowID:          otherFlowID,
					Card:            CardProfile,
					ClientID:        "portal",
					ReturnTo:        "https://portal.example/cb",
					ExpectedSubject: user.Subject,
				}))

				require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, tc.path, nil), user, us.SessionIdentifier, flowID, tc.card, []string{"CL-1111", "CL-2222"}))

				// First GET renders codes + client Done action.
				req1 := withRequestContext(httptest.NewRequest(http.MethodGet, tc.path+"?flow="+flowID, nil), settings, us.SessionIdentifier)
				rr1 := httptest.NewRecorder()
				h.router.ServeHTTP(rr1, req1)
				require.Equal(t, http.StatusOK, rr1.Code)
				assert.Equal(t, tc.template, h.renderer.last.template)
				assert.Equal(t, []string{"CL-1111", "CL-2222"}, h.renderer.last.data["newRecoveryCodes"])
				assert.Equal(t, "/account/done?flow="+flowID, h.renderer.last.data["doneAction"])

				// Finishing another client flow in another tab must NOT wipe this flow's recovery codes flash.
				reqOtherCancel := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/cancel?flow="+otherFlowID, nil), settings, us.SessionIdentifier)
				rrOtherCancel := httptest.NewRecorder()
				h.router.ServeHTTP(rrOtherCancel, reqOtherCancel)
				require.Equal(t, http.StatusSeeOther, rrOtherCancel.Code)

				// Reload GET still renders codes + client Done action (even after >5m freshness boundary).
				h.now = h.now.Add(7 * time.Minute)
				reqReload := withRequestContext(httptest.NewRequest(http.MethodGet, tc.path+"?flow="+flowID, nil), settings, us.SessionIdentifier)
				rrReload := httptest.NewRecorder()
				h.router.ServeHTTP(rrReload, reqReload)
				require.Equal(t, http.StatusOK, rrReload.Code)
				assert.Equal(t, tc.template, h.renderer.last.template)
				assert.Equal(t, []string{"CL-1111", "CL-2222"}, h.renderer.last.data["newRecoveryCodes"])
				assert.Equal(t, "/account/done?flow="+flowID, h.renderer.last.data["doneAction"])

				// Clicking Done deletes launch, clears flash, and returns status=done&state=st-done.
				reqDone := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/done?flow="+flowID, nil), settings, us.SessionIdentifier)
				rrDone := httptest.NewRecorder()
				h.router.ServeHTTP(rrDone, reqDone)
				require.Equal(t, http.StatusSeeOther, rrDone.Code)
				loc, err := url.Parse(rrDone.Header().Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, "done", loc.Query().Get("status"))
				assert.Equal(t, "st-done", loc.Query().Get("state"))

				sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash])
			})
		}
	})
}

func TestUsernameOnlyMode_HubLabelAndEmailCardReachable(t *testing.T) {
	h := newTestHarness(t)
	settings := defaultSettings()
	settings.SignInIdentifier = identity.Username
	settings.EmailCollection = identity.None

	user := &record.User{ID: 3, Subject: "sub-3", Enabled: true, Username: "ada"}
	us := freshSession(h.now, user)
	h.stubLiveSession(us)
	h.db.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Maybe()

	// Hub renders "Sign-in username" for /account/email and hides email verification banner.
	reqHub := withRequestContext(httptest.NewRequest(http.MethodGet, "/account", nil), settings, us.SessionIdentifier)
	rrHub := httptest.NewRecorder()
	h.router.ServeHTTP(rrHub, reqHub)
	require.Equal(t, http.StatusOK, rrHub.Code)
	assert.Equal(t, "/account_hub.html", h.renderer.last.template)
	assert.Equal(t, false, h.renderer.last.data["emailNeedsVerification"])
	links, ok := h.renderer.last.data["securityLinks"].([]hubCardLink)
	require.True(t, ok)
	foundUsernameLink := false
	for _, l := range links {
		if l.Href == "/account/email" {
			foundUsernameLink = true
			assert.Equal(t, "Sign-in username", l.Title)
		}
	}
	assert.True(t, foundUsernameLink, "expected /account/email link in Hub when EmailCollection is none")

	// GET /account/email stays reachable and enables only the username form.
	reqEmail := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email", nil), settings, us.SessionIdentifier)
	rrEmail := httptest.NewRecorder()
	h.router.ServeHTTP(rrEmail, reqEmail)
	require.Equal(t, http.StatusOK, rrEmail.Code)
	assert.Equal(t, "/account_email.html", h.renderer.last.template)
	assert.Equal(t, false, h.renderer.last.data["showEmail"])
	assert.Equal(t, true, h.renderer.last.data["showUsername"])
}

func TestSessionsActions_IgnoreQueryStringIDsAndReadPostFormOnly(t *testing.T) {
	h := newTestHarness(t)
	settings := defaultSettings()
	user := &record.User{ID: 4, Subject: "sub-4", Enabled: true, Email: "ada@example.com"}
	us := freshSession(h.now, user)
	h.stubLiveSession(us)
	h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{*us}, nil).Maybe()
	h.db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

	// P8: sessionId in query string only MUST be ignored -> error_invalid_session (never calls EndSession).
	reqEnd := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/end?sessionId=99", nil), settings, us.SessionIdentifier)
	rrEnd := httptest.NewRecorder()
	h.router.ServeHTTP(rrEnd, reqEnd)
	assert.Equal(t, http.StatusBadRequest, rrEnd.Code)
	assert.Equal(t, "/account_sessions.html", h.renderer.last.template)
	assert.NotEmpty(t, h.renderer.last.data["error"])

	// P8: managementId in query string only MUST be ignored -> error_invalid_browser.
	reqForget := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/remembered-browsers/forget?managementId=0123456789abcdef0123456789abcdef", nil), settings, us.SessionIdentifier)
	rrForget := httptest.NewRecorder()
	h.router.ServeHTTP(rrForget, reqForget)
	assert.Equal(t, http.StatusBadRequest, rrForget.Code)
	assert.Equal(t, "/account_sessions.html", h.renderer.last.template)
	assert.NotEmpty(t, h.renderer.last.data["error"])
}

func TestAccessControl_HubAlways404WhenDisabledAndFlowBoundToCard(t *testing.T) {
	h := newTestHarness(t)
	settings := defaultSettings()
	settings.AccountHubEnabled = false

	user := &record.User{ID: 11, Subject: "sub-11", Enabled: true, Email: "ada@example.com"}
	us := freshSession(h.now, user)
	h.stubLiveSession(us)
	h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(&record.Client{ID: 7, ClientIdentifier: "portal"}, nil).Maybe()
	h.db.On("ClientHasLogo", mock.Anything, mock.Anything, int64(7)).Return(false, nil).Maybe()

	// Save a client launch explicitly bound to CardPassword.
	pwdFlowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)
	require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
		FlowID:          pwdFlowID,
		Card:            CardPassword,
		ClientID:        "portal",
		ReturnTo:        "https://portal.example/cb",
		ExpectedSubject: user.Subject,
	}))

	// C5: GET /account?flow=<client-flow> MUST still return 404 when AccountHubEnabled is false!
	reqHub := withRequestContext(httptest.NewRequest(http.MethodGet, "/account?flow="+pwdFlowID, nil), settings, us.SessionIdentifier)
	rrHub := httptest.NewRecorder()
	h.router.ServeHTTP(rrHub, reqHub)
	assert.Equal(t, http.StatusNotFound, rrHub.Code)

	// C5: Reusing a password flow on /account/profile MUST be refused (400 expired-launch)!
	reqCrossCard := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/profile?flow="+pwdFlowID, nil), settings, us.SessionIdentifier)
	rrCrossCard := httptest.NewRecorder()
	h.router.ServeHTTP(rrCrossCard, reqCrossCard)
	assert.Equal(t, http.StatusBadRequest, rrCrossCard.Code)
	assert.Equal(t, "/auth_error.html", h.renderer.last.template)

	// Sub-route of a launched card (/account/email/verify for CardEmail) IS allowed.
	emailFlowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)
	require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
		FlowID:          emailFlowID,
		Card:            CardEmail,
		ClientID:        "portal",
		ReturnTo:        "https://portal.example/cb",
		ExpectedSubject: user.Subject,
	}))
	reqSub := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email/verify?flow="+emailFlowID, nil), settings, us.SessionIdentifier)
	rrSub := httptest.NewRecorder()
	h.router.ServeHTTP(rrSub, reqSub)
	assert.Equal(t, http.StatusOK, rrSub.Code)
	assert.Equal(t, "/account_email_verification.html", h.renderer.last.template)
}

func TestEmailHandlers_StaleSessionNoStepUpAndConfirmRequiredAndUnchanged(t *testing.T) {
	t.Run("pending cancel on >5m session redirects to /account/email/verify without step-up", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{
			ID:                            12,
			Subject:                       "sub-12",
			Enabled:                       true,
			Email:                         "ada@example.com",
			PendingEmail:                  sql.NullString{String: "new@example.com", Valid: true},
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: h.now.Add(-2 * time.Minute), Valid: true},
		}
		stale := freshSession(h.now, user)
		stale.AuthTime = h.now.Add(-10 * time.Minute)
		stale.Level1AuthTime = h.now.Add(-10 * time.Minute)
		h.stubLiveSession(stale)
		h.db.On("TryCancelPendingEmailChange", mock.Anything, mock.Anything, user.ID, user.Email, "new@example.com", mock.Anything, mock.Anything).Return(true, h.now, nil)

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/pending/cancel", nil), settings, stale.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, "/account/email/verify", rr.Header().Get("Location"))
	})

	t.Run("pending cancel redirects to /account/email when SMTP is disabled", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		settings.SMTPEnabled = false
		user := &record.User{
			ID:                            121,
			Subject:                       "sub-121",
			Enabled:                       true,
			Email:                         "ada@example.com",
			PendingEmail:                  sql.NullString{String: "new@example.com", Valid: true},
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: h.now.Add(-2 * time.Minute), Valid: true},
		}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)
		h.db.On("TryCancelPendingEmailChange", mock.Anything, mock.Anything, user.ID, user.Email, "new@example.com", mock.Anything, mock.Anything).Return(true, h.now, nil)

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/pending/cancel", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, "/account/email", rr.Header().Get("Location"))
	})

	t.Run("missing confirmEmail refused and current email unchanged even with pending change", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{
			ID:                            13,
			Subject:                       "sub-13",
			Enabled:                       true,
			Email:                         "ada@example.com",
			PendingEmail:                  sql.NullString{String: "other@example.com", Valid: true},
			EmailVerificationCodeIssuedAt: sql.NullTime{Time: h.now.Add(-2 * time.Minute), Valid: true},
		}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		// Missing confirmEmail is refused.
		reqMissing := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email", strings.NewReader("email=new@example.com")), settings, us.SessionIdentifier)
		reqMissing.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrMissing := httptest.NewRecorder()
		h.router.ServeHTTP(rrMissing, reqMissing)
		assert.Equal(t, http.StatusBadRequest, rrMissing.Code)
		assert.Equal(t, "confirmEmail", h.renderer.last.data["errorField"])

		// Resubmitting current email while a change is pending redirects to /account/email (NOT /account/email/verify).
		reqSame := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email", strings.NewReader("email=ada@example.com&confirmEmail=ada@example.com")), settings, us.SessionIdentifier)
		reqSame.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrSame := httptest.NewRecorder()
		h.router.ServeHTTP(rrSame, reqSame)
		assert.Equal(t, http.StatusSeeOther, rrSame.Code)
		assert.Equal(t, "/account/email", rrSame.Header().Get("Location"))
	})
}

func TestProfilePost_GenderAndSharedTimezoneCountryPreserved(t *testing.T) {
	h := newTestHarness(t)
	settings := defaultSettings()
	user := &record.User{
		ID:                  14,
		Subject:             "sub-14",
		Enabled:             true,
		Email:               "ada@example.com",
		Gender:              "female",
		ZoneInfoCountryName: "Germany",
		ZoneInfo:            "Europe/Berlin",
	}
	us := freshSession(h.now, user)
	h.stubLiveSession(us)
	datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
	h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil)
	h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil)
	h.db.On("SetUserProfile", mock.Anything, mock.Anything, mock.MatchedBy(func(u *record.User) bool {
		return u.Gender == "female" && u.ZoneInfoCountryName == "Germany" && u.ZoneInfo == "Europe/Berlin"
	}), true).Return(nil)

	form := url.Values{
		"givenName": {"Ada"},
		"gender":    {"0"},
		"zoneInfo":  {"Germany___Europe/Berlin"},
	}
	req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/profile", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.router.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, "/account/profile", rr.Header().Get("Location"))
}

func TestRecoveryCodesFlash_ExpiredEntryPurgedFromSession(t *testing.T) {
	t.Run("expired entry purged on card revisit", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 15, Subject: "sub-15", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"EXPIRED-1"}))
		// Advance past 15-minute expiration.
		h.now = h.now.Add(16 * time.Minute)

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		// Session is now >5m stale so step-up fires, AND the expired flash entry was purged!
		assert.Equal(t, http.StatusFound, rr.Code)
		sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "expired recovery codes flash must be purged from session storage")
	})

	t.Run("slightly future CreatedAt from replica clock skew is not treated as expired", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 150, Subject: "sub-150", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		// Mint flash on a replica whose clock is 2s ahead of the replica handling the PRG GET.
		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"SKEW-1111"}))
		h.now = h.now.Add(-2 * time.Second)

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, []string{"SKEW-1111"}, h.renderer.last.data["newRecoveryCodes"])
	})

	t.Run("expired entry lazily purged on Hub GET /account", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 151, Subject: "sub-151", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)
		h.db.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Twice()

		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"EXPIRED-HUB"}))

		// Before expiration, Hub GET /account keeps the active flash intact.
		reqBefore := withRequestContext(httptest.NewRequest(http.MethodGet, "/account", nil), settings, us.SessionIdentifier)
		rrBefore := httptest.NewRecorder()
		h.router.ServeHTTP(rrBefore, reqBefore)
		require.Equal(t, http.StatusOK, rrBefore.Code)
		sessBefore, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.NotNil(t, sessBefore.Values[sessionkeys.AccountRecoveryCodesFlash], "unexpired recovery codes flash must remain on Hub GET")

		h.now = h.now.Add(16 * time.Minute)

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "expired recovery codes flash must be purged lazily on Hub GET")
	})

	t.Run("mismatched session, user, generation, or missing level-2 purges flash", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(u *record.User, us *record.UserSession)
		}{
			{"different session", func(_ *record.User, us *record.UserSession) { us.SessionIdentifier = "sess-other" }},
			{"different user", func(u *record.User, us *record.UserSession) {
				u.ID = 999
				u.Subject = "sub-999"
				us.UserID = 999
				us.User = *u
			}},
			{"auth state generation advanced", func(u *record.User, us *record.UserSession) { u.AuthStateGeneration++; us.User = *u }},
			{"level2 generation advanced", func(u *record.User, us *record.UserSession) { u.Level2Generation++; us.User = *u }},
			{"OTP disabled", func(u *record.User, us *record.UserSession) { u.OTPEnabled = false; us.User = *u }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h := newTestHarness(t)
				settings := defaultSettings()
				origUser := &record.User{ID: 152, Subject: "sub-152", Enabled: true, Email: "ada@example.com", OTPEnabled: true, AuthStateGeneration: 1, Level2Generation: 2}
				origSession := freshSession(h.now, origUser)
				require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), origUser, origSession.SessionIdentifier, "", CardOTP, []string{"STALE-1"}))

				curUser := *origUser
				curSession := freshSession(h.now, &curUser)
				curSession.AuthTime = h.now.Add(-7 * time.Minute)
				curSession.Level1AuthTime = curSession.AuthTime
				tc.mutate(&curUser, curSession)
				h.stubLiveSession(curSession)

				req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, curSession.SessionIdentifier)
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)
				assert.Equal(t, http.StatusFound, rr.Code, "stale flash must not bypass freshness check")
				sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "mismatched recovery codes flash must be purged")
			})
		}
	})

	t.Run("visiting another card does not purge flash, and deleting recovery codes clears OTP flash", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 153, Subject: "sub-153", Enabled: true, Email: "ada@example.com", PasswordHash: "hash-1", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		// Flash set by OTP enable (CardOTP).
		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"OTP-CODE-1"}))

		// Opening /account/recovery-codes shows normal status (with delete form) without purging the OTP flash.
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		h.db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(10, nil).Once()
		h.db.On("CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(10, nil).Once()
		reqRC := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/recovery-codes", nil), settings, us.SessionIdentifier)
		rrRC := httptest.NewRecorder()
		h.router.ServeHTTP(rrRC, reqRC)
		require.Equal(t, http.StatusOK, rrRC.Code)
		assert.Empty(t, h.renderer.last.data["newRecoveryCodes"])
		sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.NotNil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "visiting another card must not purge active OTP flash")

		// Deleting recovery codes (which does NOT advance Level2Generation) MUST clear the OTP flash.
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		h.db.On("DeleteUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(true, nil).Once()
		h.db.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, mock.Anything, user.ID).Return(nil).Once()
		reqDel := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/recovery-codes", strings.NewReader("action=delete")), settings, us.SessionIdentifier)
		reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrDel := httptest.NewRecorder()
		h.router.ServeHTTP(rrDel, reqDel)
		require.Equal(t, http.StatusSeeOther, rrDel.Code)

		sess, err = h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "deleting recovery codes must clear lingering OTP flash")

		// Revisiting /account/otp no longer displays the deleted codes.
		reqOTP := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/otp", nil), settings, us.SessionIdentifier)
		rrOTP := httptest.NewRecorder()
		h.router.ServeHTTP(rrOTP, reqOTP)
		require.Equal(t, http.StatusOK, rrOTP.Code)
		assert.Empty(t, h.renderer.last.data["newRecoveryCodes"])
	})

	t.Run("deleting recovery codes aborts before DB deletion if clearing flash fails", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 155, Subject: "sub-155", Enabled: true, Email: "ada@example.com", PasswordHash: "hash-1", OTPEnabled: true}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"OTP-CODE-1"}))
		h.deps.SessionStore.(*memSessionStore).changeErr = errors.New("session store write failed")

		reqDel := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/recovery-codes", strings.NewReader("action=delete")), settings, us.SessionIdentifier)
		reqDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrDel := httptest.NewRecorder()
		h.router.ServeHTTP(rrDel, reqDel)
		assert.Equal(t, http.StatusInternalServerError, rrDel.Code)
		h.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		h.db.AssertNotCalled(t, "DeleteUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("disabling OTP clears active recovery codes flash", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 154, Subject: "sub-154", Enabled: true, Email: "ada@example.com", OTPEnabled: true, Level2Generation: 1}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/recovery-codes", nil), user, us.SessionIdentifier, "", CardRecoveryCodes, []string{"RC-DEL-1"}))

		disabledUser := *user
		disabledUser.OTPEnabled = false
		disabledUser.Level2Generation = 2
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("TryRemoveUserOTP", mock.Anything, mock.Anything, user.ID, user.Level2Generation).Return(true, nil).Once()
		h.db.On("ResetUserOTPStep", mock.Anything, mock.Anything, user.ID).Return(nil).Once()
		h.db.On("DeleteUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(true, nil).Once()
		h.db.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, mock.Anything, user.ID).Return(nil).Once()
		h.db.On("IncrementUserLevel2Generation", mock.Anything, mock.Anything, user.ID).Return(int64(2), nil).Once()
		h.db.On("DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, user.ID).Return(int64(0), nil).Once()
		h.db.On("LowerUserSessions", mock.Anything, mock.Anything, user.ID, mock.Anything, mock.Anything).Return(nil).Once()
		h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(&disabledUser, nil).Once()
		h.db.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(&disabledUser, nil).Once()

		reqDisable := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/otp", strings.NewReader("action=disable")), settings, us.SessionIdentifier)
		reqDisable.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrDisable := httptest.NewRecorder()
		h.router.ServeHTTP(rrDisable, reqDisable)
		require.Equal(t, http.StatusSeeOther, rrDisable.Code)

		sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash], "disabling OTP must clear active recovery codes flash")
	})
}

func TestDomainErrorField(t *testing.T) {
	loc := func(code string) error { return i18n.NewLocalizedError(code, nil) }

	cases := []struct {
		name   string
		err    error
		fields map[string]string
		want   string
	}{
		// Profile
		{"profile username taken code", loc(i18n.ErrCodeProfileUsernameTaken), profileErrorFields, "username"},
		{"profile username taken sentinel", accountops.ErrUsernameTaken, profileErrorFields, "username"},
		{"profile username invalid sentinel", accountops.ErrUsernameInvalid, profileErrorFields, "username"},
		{"profile wrapped localized error", errs.Wrap(loc(i18n.ErrCodeProfileWebsiteInvalid), "updating profile"), profileErrorFields, "website"},
		{"profile given name", loc(i18n.ErrCodeProfileGivenNameInvalid), profileErrorFields, "givenName"},
		{"profile middle name", loc(i18n.ErrCodeProfileMiddleNameInvalid), profileErrorFields, "middleName"},
		{"profile family name", loc(i18n.ErrCodeProfileFamilyNameInvalid), profileErrorFields, "familyName"},
		{"profile nickname angle brackets", loc(i18n.ErrCodeProfileNicknameAngleBrackets), profileErrorFields, "nickname"},
		{"profile gender", loc(i18n.ErrCodeProfileGenderInvalid), profileErrorFields, "gender"},
		{"profile dob in future", loc(i18n.ErrCodeProfileDobInFuture), profileErrorFields, "dateOfBirth"},
		{"profile zone info", loc(i18n.ErrCodeProfileZoneInfoInvalid), profileErrorFields, "zoneInfo"},
		{"profile locale", loc(i18n.ErrCodeProfileLocaleInvalid), profileErrorFields, "locale"},
		{"profile page language", loc(i18n.ErrCodeProfilePageLanguageInvalid), profileErrorFields, "pageLanguage"},
		{"profile username change requires password is non-field", loc(i18n.ErrCodeUsernameChangeRequiresPassword), profileErrorFields, ""},

		// Phone
		{"phone country invalid direct", loc(i18n.ErrCodePhoneCountryInvalid), phoneErrorFields, "phoneCountryUniqueId"},
		{"phone country invalid wrapped in CodedError", &accountops.CodedError{Code: "VALIDATION_ERROR", Message: i18n.NewLocalizedError(i18n.ErrCodePhoneCountryInvalid, nil)}, phoneErrorFields, "phoneCountryUniqueId"},
		{"phone country required", loc(i18n.ErrCodePhoneCountryRequired), phoneErrorFields, "phoneCountryUniqueId"},
		{"phone number required", loc(i18n.ErrCodePhoneNumberRequired), phoneErrorFields, "phoneNumber"},
		{"phone too many digits", loc(i18n.ErrCodePhoneTooManyDigits), phoneErrorFields, "phoneNumber"},
		{"phone invalid format", loc(i18n.ErrCodePhoneInvalidFormat), phoneErrorFields, "phoneNumber"},

		// Address
		{"address line1 too long", loc(i18n.ErrCodeAddressLine1TooLong), addressErrorFields, "addressLine1"},
		{"address line2 too long", loc(i18n.ErrCodeAddressLine2TooLong), addressErrorFields, "addressLine2"},
		{"address locality too long", loc(i18n.ErrCodeAddressLocalityTooLong), addressErrorFields, "addressLocality"},
		{"address region too long", loc(i18n.ErrCodeAddressRegionTooLong), addressErrorFields, "addressRegion"},
		{"address postal code too long", loc(i18n.ErrCodeAddressPostalCodeTooLong), addressErrorFields, "addressPostalCode"},
		{"address country invalid", loc(i18n.ErrCodeAddressCountryInvalid), addressErrorFields, "addressCountry"},
		{"address angle brackets is non-field", loc(i18n.ErrCodeAddressAngleBrackets), addressErrorFields, ""},

		// Picture
		{"image too large", loc(i18n.ErrCodeImageTooLarge), pictureErrorFields, "picture"},
		{"image empty", loc(i18n.ErrCodeImageEmpty), pictureErrorFields, "picture"},
		{"image unsupported type", loc(i18n.ErrCodeImageUnsupportedType), pictureErrorFields, "picture"},
		{"image undecodable", loc(i18n.ErrCodeImageUndecodable), pictureErrorFields, "picture"},
		{"image animated", loc(i18n.ErrCodeImageAnimated), pictureErrorFields, "picture"},
		{"image dimensions too small", loc(i18n.ErrCodeImageDimensionsTooSmall), pictureErrorFields, "picture"},
		{"image dimensions too large", loc(i18n.ErrCodeImageDimensionsTooLarge), pictureErrorFields, "picture"},

		// Fallbacks
		{"nil error", nil, profileErrorFields, ""},
		{"unmapped plain error", errors.New("boom"), profileErrorFields, ""},
		{"code from another form", loc(i18n.ErrCodePhoneTooManyDigits), addressErrorFields, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, domainErrorField(tc.err, tc.fields))
		})
	}
}

func TestCardHandlers_BindErrorFieldOnValidationRefusal(t *testing.T) {
	t.Run("profile invalid website binds website", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 201, Subject: "sub-201", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		form := url.Values{"website": {"not a url"}}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/profile", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/account_profile.html", h.renderer.last.template)
		assert.NotEmpty(t, h.renderer.last.data["error"])
		assert.Equal(t, "website", h.renderer.last.data["errorField"])
	})

	t.Run("profile username refusal clears errorField when username input is hidden", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		settings.SignInIdentifier = identity.Username
		settings.EmailCollection = identity.Optional
		user := &record.User{ID: 202, Subject: "sub-202", Enabled: true, Email: "ada@example.com", Username: "bad username!"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)
		h.db.On("GetUserByUsername", mock.Anything, mock.Anything, "bad username!").Return(nil, nil).Once()

		form := url.Values{"givenName": {"Ada"}}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/profile", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/account_profile.html", h.renderer.last.template)
		assert.NotEmpty(t, h.renderer.last.data["error"])
		assert.Empty(t, h.renderer.last.data["errorField"])
	})

	t.Run("phone missing country binds phoneCountryUniqueId", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 203, Subject: "sub-203", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		form := url.Values{"phoneNumber": {"555-0199"}}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/phone", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/account_phone.html", h.renderer.last.template)
		assert.NotEmpty(t, h.renderer.last.data["error"])
		assert.Equal(t, "phoneCountryUniqueId", h.renderer.last.data["errorField"])
	})

	t.Run("address line1 too long binds addressLine1", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 204, Subject: "sub-204", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		form := url.Values{"addressLine1": {strings.Repeat("a", 61)}}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/address", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Equal(t, "/account_address.html", h.renderer.last.template)
		assert.NotEmpty(t, h.renderer.last.data["error"])
		assert.Equal(t, "addressLine1", h.renderer.last.data["errorField"])
	})

	t.Run("picture upload branches bind picture or non-field errorField", func(t *testing.T) {
		newMultipartReq := func(t *testing.T, fieldName, filename string, content []byte) *http.Request {
			t.Helper()
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			if fieldName != "" {
				part, err := mw.CreateFormFile(fieldName, filename)
				require.NoError(t, err)
				_, err = part.Write(content)
				require.NoError(t, err)
			}
			require.NoError(t, mw.Close())
			req := httptest.NewRequest(http.MethodPost, "/account/picture", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			return req
		}

		subtests := []struct {
			name           string
			maxBytes       int64
			makeReq        func(t *testing.T) *http.Request
			wantError      string
			wantErrorField string
		}{
			{
				name: "missing file (ErrNoUpload) binds picture",
				makeReq: func(t *testing.T) *http.Request {
					return newMultipartReq(t, "", "", nil)
				},
				wantError:      "Choose an image file to upload.",
				wantErrorField: "picture",
			},
			{
				name:     "oversized upload (ErrUploadTooLarge) binds picture with formatted limit",
				maxBytes: 256,
				makeReq: func(t *testing.T) *http.Request {
					return newMultipartReq(t, "picture", "big.png", bytes.Repeat([]byte("x"), 2048))
				},
				wantError:      "This file is larger than 256 B. Choose a smaller one.",
				wantErrorField: "picture",
			},
			{
				name:     "oversized upload in validate overhead window (ErrCodeImageTooLarge) binds picture with formatted limit",
				maxBytes: 256,
				makeReq: func(t *testing.T) *http.Request {
					return newMultipartReq(t, "picture", "slightly-big.png", bytes.Repeat([]byte("x"), 257))
				},
				wantError:      "This file is larger than 256 B. Choose a smaller one.",
				wantErrorField: "picture",
			},
			{
				name: "non-multipart body (ErrNotMultipart) leaves errorField empty with invalid-upload error",
				makeReq: func(t *testing.T) *http.Request {
					req := httptest.NewRequest(http.MethodPost, "/account/picture", strings.NewReader("picture=raw"))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					return req
				},
				wantError:      "The uploaded file could not be read. Try again.",
				wantErrorField: "",
			},
			{
				name: "invalid image bytes (imageupload.Validate) binds picture",
				makeReq: func(t *testing.T) *http.Request {
					return newMultipartReq(t, "picture", "notes.txt", []byte("not an image"))
				},
				wantErrorField: "picture",
			},
		}

		for _, tc := range subtests {
			t.Run(tc.name, func(t *testing.T) {
				h := newTestHarness(t)
				if tc.maxBytes > 0 {
					h.deps.ProfilePictureMaxSizeBytes = tc.maxBytes
				}
				settings := defaultSettings()
				user := &record.User{ID: 205, Subject: "sub-205", Enabled: true, Email: "ada@example.com"}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)
				h.db.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Once()

				req := withRequestContext(tc.makeReq(t), settings, us.SessionIdentifier)
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusBadRequest, rr.Code)
				assert.Equal(t, "/account_picture.html", h.renderer.last.template)
				if tc.wantError != "" {
					assert.Equal(t, tc.wantError, h.renderer.last.data["error"])
				} else {
					assert.NotEmpty(t, h.renderer.last.data["error"])
				}
				assert.Equal(t, tc.wantErrorField, h.renderer.last.data["errorField"])
			})
		}
	})
}
