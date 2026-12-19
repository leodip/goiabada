package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func enabledRememberBrowserHTTPSPolicy() *rememberbrowser.SignInPolicy {
	p := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
	return &p
}

func insecureRememberBrowserHTTPPolicy() *rememberbrowser.SignInPolicy {
	p := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))
	return &p
}

func newEligibleOTPRememberBrowserContext(now time.Time, frozenDays int, user *record.User) *ceremony.AuthContext {
	req := ceremony.Request{
		CeremonyID:             "cer-rb-otp-1",
		ClientID:               "app-1",
		ResponseType:           "code",
		TargetACRLevel:         record.ACRLevel2Optional.String(),
		RememberBrowserMaxDays: frozenDays,
	}
	ac := ceremony.NewAuthContext(req)
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, now.Add(-2*time.Minute))
	ac.AuthState = ceremony.AuthStateLevel2OTP
	return ac
}

func newEnrolledOTPUserForRememberBrowser(t *testing.T) (*record.User, string) {
	t.Helper()
	seed := "JBSWY3DPEHPK3PXP"
	enc, err := testDataCipher.Encrypt(seed)
	require.NoError(t, err)
	return &record.User{
		ID:                  42,
		Subject:             "sub-42",
		Email:               "user@example.com",
		Enabled:             true,
		OTPEnabled:          true,
		OTPSecretEncrypted:  enc,
		AuthStateGeneration: 3,
		Level2Generation:    5,
	}, seed
}

func newEligibleRememberBrowserClient(allow bool) *record.Client {
	return &record.Client{
		ID:                       9,
		ClientIdentifier:         "app-1",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   allow,
	}
}

func newEligibleRememberBrowserSettings(enabled bool, days int) *record.Settings {
	return &record.Settings{
		SignInMethodsLevel1:         `["pwd"]`,
		SignInMethodsLevel2:         `["otp"]`,
		ID:                          1,
		AppName:                     "Acme",
		RememberBrowserEnabled:      enabled,
		RememberBrowserLifetimeDays: days,
	}
}

func TestHandleAuthOTPGet_RememberBrowserOffer(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	t.Run("eligible 1 day and 30 days save fresh offer and bind label", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			frozenDays  int
			currentDays int
			wantDays    int
			wantLabel   string
		}{
			{"1 day singular", 30, 1, 1, "Remember this browser for 1 day"},
			{"30 days plural", 30, 30, 30, "Remember this browser for 30 days"},
			{"shortened policy lowers displayed days", 30, 7, 7, "Remember this browser for 7 days"},
			{"increased policy stays capped at frozen ceiling", 7, 30, 7, "Remember this browser for 7 days"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, _ := newEnrolledOTPUserForRememberBrowser(t)
				ac := newEligibleOTPRememberBrowserContext(now, tc.frozenDays, user)
				expectedBefore, ok := ac.RememberBrowserExpectation()
				require.True(t, ok)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
				db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()

				var savedOffer *ceremony.RememberBrowserOffer
				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					if got.RememberBrowserOffer == nil {
						return false
					}
					savedOffer = got.RememberBrowserOffer
					return got.RememberBrowserOffer.DisplayedDays == tc.wantDays && got.RememberBrowserOffer.OfferID != ""
				})).Return(nil).Once()

				var renderedBind map[string]interface{}
				renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_otp.html", mock.MatchedBy(func(b map[string]interface{}) bool {
					renderedBind = b
					return true
				})).Return(nil).Once()

				handler := buildAuthOTPGet(authOTPGetDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
					now:                func() time.Time { return now },
				})

				req := httptest.NewRequest(http.MethodGet, "/auth/otp?ceremony="+ac.Request().CeremonyID, nil)
				req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, tc.currentDays)), true, "en"))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				require.NotNil(t, savedOffer)
				assert.Equal(t, savedOffer.OfferID, renderedBind["rememberBrowserOffer"])
				assert.Equal(t, tc.wantLabel, renderedBind["rememberBrowserLabel"])
			})
		}
	})

	t.Run("ineligible cases omit offer and invalidate obsolete saved offer", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			policy      *rememberbrowser.SignInPolicy
			settings    *record.Settings
			clientAllow bool

			mutateAC func(*ceremony.AuthContext, *record.User)
			wantTpl  string
		}{
			{
				name:        "plain HTTP transport",
				policy:      insecureRememberBrowserHTTPPolicy(),
				settings:    newEligibleRememberBrowserSettings(true, 30),
				clientAllow: true,
				wantTpl:     "/auth_otp.html",
			},
			{
				name:        "deployment setting disabled",
				policy:      enabledRememberBrowserHTTPSPolicy(),
				settings:    newEligibleRememberBrowserSettings(false, 30),
				clientAllow: true,
				wantTpl:     "/auth_otp.html",
			},
			{
				name:        "client disallowed",
				policy:      enabledRememberBrowserHTTPSPolicy(),
				settings:    newEligibleRememberBrowserSettings(true, 30),
				clientAllow: false,
				wantTpl:     "/auth_otp.html",
			},
			{
				name:        "locked-out authenticator",
				policy:      enabledRememberBrowserHTTPSPolicy(),
				settings:    newEligibleRememberBrowserSettings(true, 30),
				clientAllow: true,
				mutateAC: func(_ *ceremony.AuthContext, u *record.User) {
					u.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
				},
				wantTpl: "/auth_otp.html",
			},
			{
				name:        "previous skip marker in AMR",
				policy:      enabledRememberBrowserHTTPSPolicy(),
				settings:    newEligibleRememberBrowserSettings(true, 30),
				clientAllow: true,
				mutateAC: func(ac *ceremony.AuthContext, _ *record.User) {
					ac.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
				},
				wantTpl: "/auth_otp.html",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, _ := newEnrolledOTPUserForRememberBrowser(t)
				ac := newEligibleOTPRememberBrowserContext(now, 30, user)
				ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "obsolete-offer", DisplayedDays: 30}
				if tc.mutateAC != nil {
					tc.mutateAC(ac, user)
				}
				expectedBefore, ok := ac.RememberBrowserExpectation()
				require.True(t, ok)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(tc.clientAllow), nil).Once()
				db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()
				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					return got.RememberBrowserOffer == nil
				})).Return(nil).Once()

				var renderedBind map[string]interface{}
				renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", tc.wantTpl, mock.MatchedBy(func(b map[string]interface{}) bool {
					renderedBind = b
					return true
				})).Return(nil).Once()

				handler := buildAuthOTPGet(authOTPGetDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					rememberBrowser:    tc.policy,
					now:                func() time.Time { return now },
				})

				req := httptest.NewRequest(http.MethodGet, "/auth/otp?ceremony="+ac.Request().CeremonyID, nil)
				req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), tc.settings), true, "en"))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.NotContains(t, renderedBind, "rememberBrowserOffer")
				assert.NotContains(t, renderedBind, "rememberBrowserLabel")
			})
		}
	})
}

type recordingNoticeSender struct {
	notices []accountnotice.Notice
}

func (r *recordingNoticeSender) Send(_ *http.Request, notice accountnotice.Notice, _ accountnotice.Recipient) {
	r.notices = append(r.notices, notice)
}

func (r *recordingNoticeSender) SendRecoveryCodeUsed(*http.Request, accountnotice.Recipient, int) {}

func TestHandleAuthOTPPost_RememberBrowserOptInAndRefusals(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	t.Run("valid enrolled TOTP with exact body opt-in and matching offer records bounded pending opt-in", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name          string
			frozenDays    int
			displayedDays int
			currentDays   int
			wantAccepted  int
		}{
			{"unchanged 30 days", 30, 30, 30, 30},
			{"shortened before POST", 30, 30, 7, 7},
			{"increased after GET cannot outgrow displayed days", 30, 7, 30, 7},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, seed := newEnrolledOTPUserForRememberBrowser(t)
				ac := newEligibleOTPRememberBrowserContext(now, tc.frozenDays, user)
				ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: tc.displayedDays}
				expectedBefore, ok := ac.RememberBrowserExpectation()
				require.True(t, ok)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.EXPECT().TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything, user.Level2Generation).Return(true, nil).Once()
				auditLog.EXPECT().Log(mock.Anything, "auth_success_otp", mock.Anything).Once()
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
				store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()

				var savedOptIn *ceremony.RememberBrowserOptIn
				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					savedOptIn = got.RememberBrowserOptIn
					return got.AuthState == ceremony.AuthStateAuthenticationCompleted &&
						got.RememberBrowserOffer == nil &&
						got.RememberBrowserOptIn != nil
				})).Return(nil).Once()

				handler := buildAuthOTPPost(authOTPPostDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
					now:                func() time.Time { return now },
				})

				body := url.Values{
					"ceremonyId":           {ac.Request().CeremonyID},
					"otp":                  {otptest.Code(t, seed, now)},
					"rememberBrowser":      {"yes"},
					"rememberBrowserOffer": {"offer-current"},
				}.Encode()
				req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, tc.currentDays)), true, "en"))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusSeeOther, rr.Code)
				require.NotNil(t, savedOptIn)
				assert.Equal(t, "offer-current", savedOptIn.OfferID)
				assert.Equal(t, tc.displayedDays, savedOptIn.DisplayedDays)
				assert.Equal(t, tc.wantAccepted, savedOptIn.AcceptedDays)
				assert.Equal(t, ceremony.RememberBrowserProofKindPasswordAndExistingTOTP, savedOptIn.ProofKind)
				assert.Equal(t, now.Add(-2*time.Minute), savedOptIn.PasswordVerifiedAt)
				assert.Equal(t, now, savedOptIn.OTPVerifiedAt)
				require.NotNil(t, savedOptIn.AuthStateGeneration)
				assert.Equal(t, user.AuthStateGeneration, *savedOptIn.AuthStateGeneration)
				require.NotNil(t, savedOptIn.Level2Generation)
				assert.Equal(t, user.Level2Generation, *savedOptIn.Level2Generation)
			})
		}
	})

	t.Run("every invalid body or offer shape leaves valid OTP sign-in ordinary", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name       string
			query      string
			body       string
			savedOffer *ceremony.RememberBrowserOffer
			policy     *rememberbrowser.SignInPolicy
		}{
			{
				name:       "missing rememberBrowser",
				body:       "rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "query string only is ignored",
				query:      "?rememberBrowser=yes&rememberBrowserOffer=offer-current",
				body:       "",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "duplicate rememberBrowser=yes",
				body:       "rememberBrowser=yes&rememberBrowser=yes&rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "conflicting rememberBrowser=yes and no",
				body:       "rememberBrowser=yes&rememberBrowser=no&rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "unknown rememberBrowser value true",
				body:       "rememberBrowser=true&rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "case mismatch rememberBrowser=YES",
				body:       "rememberBrowser=YES&rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "missing rememberBrowserOffer",
				body:       "rememberBrowser=yes",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "duplicate rememberBrowserOffer",
				body:       "rememberBrowser=yes&rememberBrowserOffer=offer-current&rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "stale or forged offer ID",
				body:       "rememberBrowser=yes&rememberBrowserOffer=offer-stale",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "unoffered ceremony",
				body:       "rememberBrowser=yes&rememberBrowserOffer=offer-forged",
				savedOffer: nil,
				policy:     enabledRememberBrowserHTTPSPolicy(),
			},
			{
				name:       "plain HTTP transport ignores matching offer",
				body:       "rememberBrowser=yes&rememberBrowserOffer=offer-current",
				savedOffer: &ceremony.RememberBrowserOffer{OfferID: "offer-current", DisplayedDays: 30},
				policy:     insecureRememberBrowserHTTPPolicy(),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user, seed := newEnrolledOTPUserForRememberBrowser(t)
				ac := newEligibleOTPRememberBrowserContext(now, 30, user)
				ac.RememberBrowserOffer = tc.savedOffer
				expectedBefore, ok := ac.RememberBrowserExpectation()
				require.True(t, ok)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.EXPECT().TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything, user.Level2Generation).Return(true, nil).Once()
				if tc.policy != nil && !tc.policy.TrustedInputs().CookieSecure {
					db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
				}
				auditLog.EXPECT().Log(mock.Anything, "auth_success_otp", mock.Anything).Once()
				store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					return got.AuthState == ceremony.AuthStateAuthenticationCompleted &&
						got.RememberBrowserOffer == nil &&
						got.RememberBrowserOptIn == nil
				})).Return(nil).Once()

				handler := buildAuthOTPPost(authOTPPostDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					rememberBrowser:    tc.policy,
					now:                func() time.Time { return now },
				})

				rawBody := "ceremonyId=" + ac.Request().CeremonyID + "&otp=" + otptest.Code(t, seed, now)
				if tc.body != "" {
					rawBody += "&" + tc.body
				}
				req := httptest.NewRequest(http.MethodPost, "/auth/otp"+tc.query, strings.NewReader(rawBody))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusSeeOther, rr.Code)
			})
		}
	})

	t.Run("missing code and wrong code refusals mint fresh offer and lockout refusal clears obsolete offer while keeping notice", func(t *testing.T) {
		t.Parallel()

		t.Run("missing code mints fresh offer", func(t *testing.T) {
			t.Parallel()
			user, _ := newEnrolledOTPUserForRememberBrowser(t)
			ac := newEligibleOTPRememberBrowserContext(now, 30, user)
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-1", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
			db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()

			var nextOfferID string
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				if got.RememberBrowserOffer == nil || got.RememberBrowserOffer.OfferID == "offer-1" {
					return false
				}
				nextOfferID = got.RememberBrowserOffer.OfferID
				return got.RememberBrowserOffer.DisplayedDays == 30
			})).Return(nil).Once()

			var renderedBind map[string]interface{}
			renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_otp.html", mock.MatchedBy(func(b map[string]interface{}) bool {
				renderedBind = b
				return true
			})).Return(nil).Once()

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"otp":                  {""},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-1"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.NotEmpty(t, nextOfferID)
			assert.Equal(t, nextOfferID, renderedBind["rememberBrowserOffer"])
			assert.Equal(t, "Remember this browser for 30 days", renderedBind["rememberBrowserLabel"])
			assert.NotContains(t, renderedBind, "rememberBrowser")
		})

		for _, refusal := range []struct {
			name            string
			initialOfferID  string
			code            func(t *testing.T, seed string) string
			wantAuditDetail func(userID int64) map[string]interface{}
		}{
			{
				name:           "non-locking wrong code mints fresh offer and clears choice",
				initialOfferID: "offer-before-wrong",
				code: func(t *testing.T, seed string) string {
					t.Helper()
					for _, candidate := range []string{"000000", "111111", "222222", "333333"} {
						if candidate != otptest.Code(t, seed, now) &&
							candidate != otptest.Code(t, seed, now.Add(-30*time.Second)) &&
							candidate != otptest.Code(t, seed, now.Add(30*time.Second)) {
							return candidate
						}
					}
					t.Fatal("failed to pick distinct wrong OTP code")
					return ""
				},
				wantAuditDetail: func(userID int64) map[string]interface{} {
					return map[string]interface{}{"user_id": userID}
				},
			},
			{
				name:           "clock-ahead code mints fresh offer and clears choice",
				initialOfferID: "offer-before-clock-ahead",
				code: func(t *testing.T, seed string) string {
					t.Helper()
					return otptest.Code(t, seed, now.Add(30*time.Second))
				},
				wantAuditDetail: func(userID int64) map[string]interface{} {
					return map[string]interface{}{"user_id": userID, "reason": audit.AuthFailedOTPClockAhead}
				},
			},
		} {
			t.Run(refusal.name, func(t *testing.T) {
				t.Parallel()
				user, seed := newEnrolledOTPUserForRememberBrowser(t)
				ac := newEligibleOTPRememberBrowserContext(now, 30, user)
				ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: refusal.initialOfferID, DisplayedDays: 30}
				expectedBefore, ok := ac.RememberBrowserExpectation()
				require.True(t, ok)

				db := datamocks.NewDatabase(t)
				store := handlersmocks.NewCeremonyStore(t)
				renderer := handlersmocks.NewPageRenderer(t)
				auditLog := handlersmocks.NewAuditLogger(t)
				sessions := handlersmocks.NewUserSessionManager(t)

				store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
				db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				tx := new(sql.Tx)
				datamocks.ExpectRunInTransaction(db, tx)
				db.EXPECT().IncrementUserOTPConsecutiveFailures(mock.Anything, tx, user.ID, user.Level2Generation).Return(false, nil).Once()
				auditLog.EXPECT().Log(mock.Anything, audit.EventAuthFailedOTP, refusal.wantAuditDetail(user.ID)).Once()
				db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
				db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()

				var nextOfferID string
				store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
					if got.RememberBrowserOffer == nil || got.RememberBrowserOffer.OfferID == refusal.initialOfferID {
						return false
					}
					if got.RememberBrowserOptIn != nil {
						return false
					}
					nextOfferID = got.RememberBrowserOffer.OfferID
					return got.RememberBrowserOffer.DisplayedDays == 30
				})).Return(nil).Once()

				var renderedBind map[string]interface{}
				renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_otp.html", mock.MatchedBy(func(b map[string]interface{}) bool {
					renderedBind = b
					return true
				})).Return(nil).Once()

				handler := buildAuthOTPPost(authOTPPostDeps{
					pageRenderer:       renderer,
					ceremonyStore:      store,
					userSessionManager: sessions,
					database:           db,
					auditLogger:        auditLog,
					rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
					now:                func() time.Time { return now },
				})

				body := url.Values{
					"ceremonyId":           {ac.Request().CeremonyID},
					"otp":                  {refusal.code(t, seed)},
					"rememberBrowser":      {"yes"},
					"rememberBrowserOffer": {refusal.initialOfferID},
				}.Encode()
				req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
				rr := httptest.NewRecorder()
				handler.ServeHTTP(rr, req)

				assert.NotEmpty(t, nextOfferID)
				assert.Equal(t, nextOfferID, renderedBind["rememberBrowserOffer"])
				assert.Equal(t, "Remember this browser for 30 days", renderedBind["rememberBrowserLabel"])
				assert.NotContains(t, renderedBind, "rememberBrowser")
			})
		}

		t.Run("lockout refusal invalidates obsolete offer and still delivers lockout notice", func(t *testing.T) {
			t.Parallel()
			user, _ := newEnrolledOTPUserForRememberBrowser(t)
			user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit - 1
			lockedUser := *user
			lockedUser.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit

			ac := newEligibleOTPRememberBrowserContext(now, 30, user)
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-before-lockout", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)
			notifier := &recordingNoticeSender{}

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			tx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().IncrementUserOTPConsecutiveFailures(mock.Anything, tx, user.ID, user.Level2Generation).Return(true, nil).Once()
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(&lockedUser, nil).Once()
			auditLog.EXPECT().Log(mock.Anything, "auth_failed_otp", mock.Anything).Once()
			auditLog.EXPECT().Log(mock.Anything, "otp_authenticator_disabled", mock.Anything).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
			db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				return got.RememberBrowserOffer == nil
			})).Return(nil).Once()

			var renderedBind map[string]interface{}
			renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_otp.html", mock.MatchedBy(func(b map[string]interface{}) bool {
				renderedBind = b
				return true
			})).Return(nil).Once()

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				notifier:           notifier,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"otp":                  {"000000"},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-before-lockout"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.NotContains(t, renderedBind, "rememberBrowserOffer")
			assert.NotContains(t, renderedBind, "rememberBrowserLabel")
			assert.Equal(t, []accountnotice.Notice{accountnotice.OTPLockout}, notifier.notices)
		})

		t.Run("replay refusal mints fresh offer", func(t *testing.T) {
			t.Parallel()
			user, seed := newEnrolledOTPUserForRememberBrowser(t)
			ac := newEligibleOTPRememberBrowserContext(now, 30, user)
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-before-replay", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Times(2)
			db.EXPECT().TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything, user.Level2Generation).Return(false, nil).Once()
			tx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().IncrementUserOTPConsecutiveFailures(mock.Anything, tx, user.ID, user.Level2Generation).Return(false, nil).Once()
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Maybe()
			auditLog.EXPECT().Log(mock.Anything, "otp_code_replay_detected", mock.Anything).Once()
			auditLog.EXPECT().Log(mock.Anything, "auth_failed_otp", mock.Anything).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
			db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()

			var nextOfferID string
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				if got.RememberBrowserOffer == nil || got.RememberBrowserOffer.OfferID == "offer-before-replay" {
					return false
				}
				nextOfferID = got.RememberBrowserOffer.OfferID
				return got.RememberBrowserOffer.DisplayedDays == 30
			})).Return(nil).Once()

			var renderedBind map[string]interface{}
			renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_otp.html", mock.MatchedBy(func(b map[string]interface{}) bool {
				renderedBind = b
				return true
			})).Return(nil).Once()

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"otp":                  {otptest.Code(t, seed, now)},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-before-replay"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.NotEmpty(t, nextOfferID)
			assert.Equal(t, nextOfferID, renderedBind["rememberBrowserOffer"])
		})

		t.Run("lost conditional save on lockout refusal still delivers notice and returns 400", func(t *testing.T) {
			t.Parallel()
			user, _ := newEnrolledOTPUserForRememberBrowser(t)
			user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit - 1
			lockedUser := *user
			lockedUser.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit

			ac := newEligibleOTPRememberBrowserContext(now, 30, user)
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-race", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)
			notifier := &recordingNoticeSender{}

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			tx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().IncrementUserOTPConsecutiveFailures(mock.Anything, tx, user.ID, user.Level2Generation).Return(true, nil).Once()
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(&lockedUser, nil).Once()
			auditLog.EXPECT().Log(mock.Anything, "auth_failed_otp", mock.Anything).Once()
			auditLog.EXPECT().Log(mock.Anything, "otp_authenticator_disabled", mock.Anything).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
			db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.Anything).Return(ceremony.ErrCeremonyReplaced).Once()
			renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(b map[string]interface{}) bool {
				return b["_httpStatus"] == http.StatusBadRequest
			})).Return(nil).Once()

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				notifier:           notifier,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"otp":                  {"000000"},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-race"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, []accountnotice.Notice{accountnotice.OTPLockout}, notifier.notices)
		})
	})

	t.Run("excluded proofs ignore submitted opt-in fields", func(t *testing.T) {
		t.Parallel()

		t.Run("session-only step-up without password in ceremony leaves sign-in ordinary", func(t *testing.T) {
			t.Parallel()
			user, seed := newEnrolledOTPUserForRememberBrowser(t)
			reqInfo := ceremony.Request{
				CeremonyID:             "cer-stepup-1",
				ClientID:               "app-1",
				ResponseType:           "code",
				TargetACRLevel:         record.ACRLevel2Optional.String(),
				RememberBrowserMaxDays: 30,
			}
			ac := ceremony.NewAuthContext(reqInfo)
			ac.UserID = user.ID
			ac.AuthState = ceremony.AuthStateLevel2OTP
			ac.AuthStateGeneration = user.AuthStateGeneration
			ac.RememberBrowserRevision = "rev-stepup"
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-stepup", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			existingSession := &record.UserSession{
				ID:                77,
				SessionIdentifier: "sess-stepup-77",
				UserID:            user.ID,
				AuthTime:          now.Add(-5 * time.Minute),
				AuthMethods:       oidc.AuthMethodPassword.String(),
			}
			db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), existingSession.SessionIdentifier).Return(existingSession, nil).Once()
			sessions.EXPECT().HasValidUserSession(existingSession, mock.Anything, mock.Anything, mock.Anything).Return(true).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.EXPECT().TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything, user.Level2Generation).Return(true, nil).Once()
			auditLog.EXPECT().Log(mock.Anything, "auth_success_otp", mock.Anything).Once()
			db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
			store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				return got.AuthState == ceremony.AuthStateAuthenticationCompleted &&
					got.RememberBrowserOffer == nil &&
					got.RememberBrowserOptIn == nil
			})).Return(nil).Once()

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"otp":                  {otptest.Code(t, seed, now)},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-stepup"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSessionIdentifier(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"), existingSession.SessionIdentifier))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
		})

		t.Run("first-time enrolment POST with extra opt-in fields leaves sign-in ordinary", func(t *testing.T) {
			t.Parallel()
			user, seed := newEnrolledOTPUserForRememberBrowser(t)
			user.OTPEnabled = false
			user.OTPSecretEncrypted = nil
			user.Level2Generation = 0
			ac := newEligibleOTPRememberBrowserContext(now, 30, user)
			ac.OTPKeyURL = otpTestKeyURL(seed)
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-enrol", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.EXPECT().TryConsumeUserOTPStep(mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything).Return(true, nil).Once()
			tx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().TryEstablishUserOTP(mock.Anything, tx, user.ID, int64(0), mock.Anything).Return(true, nil).Once()
			db.EXPECT().IncrementUserLevel2Generation(mock.Anything, tx, user.ID).Return(int64(1), nil).Once()
			db.EXPECT().ClearPendingOTPEnrollment(mock.Anything, tx, user.ID).Return(nil).Once()
			db.EXPECT().ClearUserOTPConsecutiveFailures(mock.Anything, tx, user.ID).Return(nil).Once()
			db.EXPECT().GetPasswordGrantRefreshTokensByUserID(mock.Anything, tx, user.ID).Return([]*record.RefreshToken(nil), nil).Once()
			db.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, tx, user.ID).Return(nil).Once()
			db.EXPECT().ReplaceUserRecoveryCodes(mock.Anything, tx, user.ID, mock.Anything).Return(nil).Once()
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(&record.User{ID: user.ID, Email: user.Email, OTPEnabled: true}, nil).Once()
			auditLog.EXPECT().Log(mock.Anything, "enabled_otp", mock.Anything).Once()
			auditLog.EXPECT().Log(mock.Anything, "recovery_codes_created", mock.Anything).Once()
			auditLog.EXPECT().Log(mock.Anything, "auth_success_otp", mock.Anything).Once()
			store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				return got.AuthState == ceremony.AuthStateLevel2RecoveryCodes &&
					got.RememberBrowserOffer == nil &&
					got.RememberBrowserOptIn == nil
			})).Return(nil).Once()

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"otp":                  {otptest.Code(t, seed, now)},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-enrol"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
		})

		t.Run("recovery-code POST with extra opt-in fields leaves sign-in ordinary", func(t *testing.T) {
			t.Parallel()
			user, _ := newEnrolledOTPUserForRememberBrowser(t)
			ac := newEligibleOTPRememberBrowserContext(now, 30, user)
			ac.AuthState = ceremony.AuthStateLevel2RecoveryCode
			ac.RememberBrowserOffer = &ceremony.RememberBrowserOffer{OfferID: "offer-rec", DisplayedDays: 30}
			expectedBefore, ok := ac.RememberBrowserExpectation()
			require.True(t, ok)

			db := datamocks.NewDatabase(t)
			store := handlersmocks.NewCeremonyStore(t)
			renderer := handlersmocks.NewPageRenderer(t)
			auditLog := handlersmocks.NewAuditLogger(t)
			sessions := handlersmocks.NewUserSessionManager(t)

			store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
			db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			tx := new(sql.Tx)
			datamocks.ExpectRunInTransaction(db, tx)
			db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
			db.EXPECT().TryUseUserRecoveryCode(mock.Anything, tx, user.ID, mock.Anything).Return(true, nil).Once()
			db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, tx, user.ID).Return(7, nil).Once()
			auditLog.EXPECT().Log(mock.Anything, "auth_success_recovery_code", mock.Anything).Once()
			store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
			store.EXPECT().SaveAuthContextIfExpected(mock.Anything, mock.Anything, expectedBefore, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
				return got.AuthState == ceremony.AuthStateAuthenticationCompleted &&
					got.RememberBrowserOffer == nil &&
					got.RememberBrowserOptIn == nil
			})).Return(nil).Once()

			db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
			handler := buildAuthRecoveryCodePost(authOTPPostDeps{
				pageRenderer:       renderer,
				ceremonyStore:      store,
				userSessionManager: sessions,
				database:           db,
				auditLogger:        auditLog,
				rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
				now:                func() time.Time { return now },
			})

			body := url.Values{
				"ceremonyId":           {ac.Request().CeremonyID},
				"recoveryCode":         {"ABCD-EFGH"},
				"rememberBrowser":      {"yes"},
				"rememberBrowserOffer": {"offer-rec"},
			}.Encode()
			req := httptest.NewRequest(http.MethodPost, "/auth/recovery-code", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(reqctx.WithSettings(req.Context(), newEligibleRememberBrowserSettings(true, 30)), true, "en"))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
		})
	})
}

// Step-up from a marked remembered-browser session (adopted session with auth_methods =
// "pwd remembered_browser", Level1AuthCompleted = false) (#1172 decisions 2, 7 and 10):
//   - GET /auth/otp offers no remember-browser checkbox;
//   - valid OTP replaces the remembered_browser marker with "pwd otp" (never keeping
//     "remembered_browser" and never recording an opt-in even if forged);
//   - lockout on wrong codes leaves the ceremony marker and session untouched (abandonment
//     changes no session proof) while delivering the lockout notice;
//   - recovery code works even while the authenticator is locked out, replacing the marker with
//     "pwd recovery_code" without renewing trust.
func TestHandleAuthOTP_MarkedSessionStepUpRecoveryAndLockout(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 17, 0, 0, 0, time.UTC)
	pwdAt := now.Add(-15 * time.Minute)
	const sessionID = "marked-sess-id"
	const mgmtID = "0123456789abcdef0123456789abcdef"

	newMarkedAdoptedContext := func(user *record.User) (*ceremony.AuthContext, *record.UserSession) {
		req := ceremony.Request{
			CeremonyID:             "cer-marked-stepup",
			ClientID:               "app-1",
			ResponseType:           "code",
			TargetACRLevel:         record.ACRLevel2Mandatory.String(),
			RememberBrowserMaxDays: 30,
		}
		ac := ceremony.NewAuthContext(req)
		sess := &record.UserSession{
			ID:                            77,
			SessionIdentifier:             sessionID,
			UserID:                        user.ID,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   "pwd remembered_browser",
			AuthTime:                      pwdAt,
			Level1AuthTime:                pwdAt,
			AuthStateGeneration:           user.AuthStateGeneration,
			Level2Generation:              user.Level2Generation,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}
		ac.AdoptSession(sess)
		gen := user.Level2Generation
		ac.Level2Generation = &gen
		ac.AuthState = ceremony.AuthStateLevel2OTP
		return ac, sess
	}

	t.Run("valid OTP step-up removes remembered_browser and ignores forged opt-in", func(t *testing.T) {
		t.Parallel()
		user, seed := newEnrolledOTPUserForRememberBrowser(t)
		ac, sess := newMarkedAdoptedContext(user)
		settings := newEligibleRememberBrowserSettings(true, 30)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sessionID).Return(sess, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.EXPECT().TryConsumeEnrolledUserOTPStep(mock.Anything, (*sql.Tx)(nil), user.ID, mock.Anything, user.Level2Generation).Return(true, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, "auth_success_otp", mock.Anything).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateAuthenticationCompleted &&
				got.AuthMethods == "pwd otp" &&
				!got.Level1AuthCompleted &&
				got.RememberBrowserOptIn == nil &&
				got.RememberBrowserOffer == nil &&
				got.AuthenticatedAt != nil && got.AuthenticatedAt.Equal(now)
		})).Return(nil).Once()

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		body := url.Values{
			"ceremonyId":           {ac.Request().CeremonyID},
			"otp":                  {otptest.Code(t, seed, now)},
			"rememberBrowser":      {"yes"},
			"rememberBrowserOffer": {"forged"},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(i18n.WithLocale(
			reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), sessionID),
			true, "en",
		))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/completed")
		assert.Equal(t, "pwd otp", ac.AuthMethods)
	})

	t.Run("lockout refusal on marked session step-up leaves session and ceremony marker untouched", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit - 1
		lockedUser := *user
		lockedUser.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
		ac, sess := newMarkedAdoptedContext(user)
		settings := newEligibleRememberBrowserSettings(true, 30)
		client := newEligibleRememberBrowserClient(true)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sessionID).Return(sess, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().IncrementUserOTPConsecutiveFailures(mock.Anything, tx, user.ID, user.Level2Generation).Return(true, nil).Once()
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(&lockedUser, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, "auth_failed_otp", mock.Anything).Once()
		auditLog.EXPECT().Log(mock.Anything, "otp_authenticator_disabled", mock.Anything).Once()
		db.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), "app-1").Return(client, nil).Once()
		db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, (*sql.Tx)(nil), user.ID).Return(0, nil).Once()
		renderer.EXPECT().RenderTemplate(mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/auth_otp.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				_, hasOffer := bind["rememberBrowserOffer"]
				return !hasOffer
			})).Return(nil).Once()

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		body := url.Values{
			"ceremonyId": {ac.Request().CeremonyID},
			"otp":        {"000000"},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/auth/otp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(i18n.WithLocale(
			reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), sessionID),
			true, "en",
		))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "pwd remembered_browser", ac.AuthMethods, "refused/abandoned step-up leaves marker untouched")
		assert.Equal(t, "pwd remembered_browser", sess.AuthMethods)
		assert.True(t, sess.RememberedBrowserManagementID.Valid)
		db.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		db.AssertNotCalled(t, "ClearUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("recovery-code step-up on marked session succeeds while authenticator is locked out and removes remembered_browser", func(t *testing.T) {
		t.Parallel()
		user, _ := newEnrolledOTPUserForRememberBrowser(t)
		user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
		ac, sess := newMarkedAdoptedContext(user)
		settings := newEligibleRememberBrowserSettings(true, 30)

		db := datamocks.NewDatabase(t)
		store := handlersmocks.NewCeremonyStore(t)
		renderer := handlersmocks.NewPageRenderer(t)
		auditLog := handlersmocks.NewAuditLogger(t)
		sessions := handlersmocks.NewUserSessionManager(t)

		store.EXPECT().GetAuthContext(mock.Anything).Return(ac, nil).Once()
		db.EXPECT().GetUserSessionBySessionIdentifier(mock.Anything, (*sql.Tx)(nil), sessionID).Return(sess, nil).Once()
		sessions.EXPECT().HasValidUserSession(sess, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.EXPECT().GetUserByID(mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, user.ID).Return(user, nil).Once()
		db.EXPECT().TryUseUserRecoveryCode(mock.Anything, tx, user.ID, mock.Anything).Return(true, nil).Once()
		db.EXPECT().CountUnusedUserRecoveryCodes(mock.Anything, tx, user.ID).Return(6, nil).Once()
		auditLog.EXPECT().Log(mock.Anything, "auth_success_recovery_code", mock.Anything).Once()
		store.EXPECT().RegenerateSession(mock.Anything, mock.Anything, ac.Request().CeremonyID, user.ID).Return(nil).Once()
		store.EXPECT().SaveAuthContext(mock.Anything, mock.Anything, mock.MatchedBy(func(got *ceremony.AuthContext) bool {
			return got.AuthState == ceremony.AuthStateAuthenticationCompleted &&
				got.AuthMethods == "pwd recovery_code" &&
				!got.Level1AuthCompleted &&
				got.RememberBrowserOptIn == nil &&
				got.Level2EvidenceGeneration != nil && *got.Level2EvidenceGeneration == user.Level2Generation &&
				got.AuthenticatedAt != nil && got.AuthenticatedAt.Equal(now)
		})).Return(nil).Once()

		ac.AuthState = ceremony.AuthStateLevel2RecoveryCode
		db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "app-1").Return(newEligibleRememberBrowserClient(true), nil).Once()
		handler := buildAuthRecoveryCodePost(authOTPPostDeps{
			pageRenderer:       renderer,
			ceremonyStore:      store,
			userSessionManager: sessions,
			database:           db,
			auditLogger:        auditLog,
			rememberBrowser:    enabledRememberBrowserHTTPSPolicy(),
			now:                func() time.Time { return now },
		})

		body := url.Values{
			"ceremonyId":   {ac.Request().CeremonyID},
			"recoveryCode": {"ABCD-EFGH"},
		}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/auth/recovery-code", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(i18n.WithLocale(
			reqctx.WithSessionIdentifier(reqctx.WithSettings(req.Context(), settings), sessionID),
			true, "en",
		))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "/auth/completed")
		assert.Equal(t, "pwd recovery_code", ac.AuthMethods)
		assert.EqualValues(t, record.OTPConsecutiveFailureLimit, user.OTPConsecutiveFailures)
	})
}
