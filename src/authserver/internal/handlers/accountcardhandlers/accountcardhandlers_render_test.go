package accountcardhandlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var rawCatalogKeyPattern = regexp.MustCompile(`\b(account|handler|error|logout_consent)\.[a-z0-9_.]+\b`)

// TestAccountCardHandlers_RenderRealTemplatesThroughHandlers exercises every single account card,
// Hub, and /account/deleted GET handler through the REAL authserver Renderer and real templates in
// both English (LTR) and Arabic (RTL), asserting data-dependent HTML output (C1, C2, C4, C12).
func TestAccountCardHandlers_RenderRealTemplatesThroughHandlers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	user := &record.User{
		ID:                            42,
		Subject:                       "sub-render-42",
		Enabled:                       true,
		Email:                         "ada@example.com",
		EmailVerified:                 false,
		PendingEmail:                  sql.NullString{String: "ada.new@example.com", Valid: true},
		EmailVerificationCodeIssuedAt: sql.NullTime{Time: now.Add(-1 * time.Minute), Valid: true},
		Username:                      "ada",
		GivenName:                     "Ada",
		FamilyName:                    "Lovelace",
		Gender:                        "female",
		ZoneInfoCountryName:           "Germany",
		ZoneInfo:                      "Europe/Berlin",
		Locale:                        "en-US",
		PhoneNumberCountryUniqueID:    "USA_0",
		PhoneNumberCountryCallingCode: "+1",
		PhoneNumber:                   "555-0100",
		AddressLine1:                  "123 Analytical Engine Way",
		PasswordHash:                  "hashed",
		OTPEnabled:                    true,
		OTPSecretEncrypted:            []byte("enc"),
	}
	us := freshSession(now, user)
	us.DeviceName = "Chrome"
	us.DeviceType = "desktop"
	us.DeviceOS = "Linux"
	us.IPAddress = "198.51.100.10"

	settings := defaultSettings()
	settings.ID = 1
	settings.RememberBrowserEnabled = true
	settings.RememberBrowserLifetimeDays = 30

	newRealRouter := func(t *testing.T, flashCard string, withTx bool) (*routing.Router, *accountlaunch.Store, *Deps) {
		t.Helper()
		db := datamocks.NewDatabase(t)
		ss := newMemSessionStore()
		ls := accountlaunch.NewStore(ss, sessionkeys.AuthServerSessionName)
		audit := &stubAuditLogger{}
		rend := render.New(web.TemplateFS(), web.StaticFS(), nil)

		uCopy := *user
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(us, nil).Maybe()
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, us).Return(nil).Maybe()
		db.On("GetUserBySubject", mock.Anything, mock.Anything, uCopy.Subject).Return(&uCopy, nil).Maybe()
		db.On("UserHasProfilePicture", mock.Anything, mock.Anything, uCopy.ID).Return(true, nil).Maybe()
		db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, uCopy.ID).Return([]record.UserSession{*us}, nil).Maybe()
		db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Maybe()
		db.On("GetUserByIDForShare", mock.Anything, mock.Anything, uCopy.ID).Return(&uCopy, nil).Maybe()
		db.On("GetRememberedBrowsersByUserIDForUpdate", mock.Anything, mock.Anything, uCopy.ID).Return([]record.RememberedBrowser{{
			ID:                  1,
			UserID:              uCopy.ID,
			ManagementID:        "0123456789abcdef0123456789abcdef",
			BrowserName:         "Firefox",
			BrowserOS:           "Linux",
			CreatedAt:           now.Add(-24 * time.Hour),
			ExpiresAt:           now.Add(24 * time.Hour),
			AuthStateGeneration: uCopy.AuthStateGeneration,
		}}, nil).Maybe()
		db.On("GetConsentsByUserID", mock.Anything, mock.Anything, uCopy.ID).Return([]record.UserConsent{{
			ID:        1,
			UserID:    uCopy.ID,
			ClientID:  77,
			Scope:     "openid profile",
			GrantedAt: sql.NullTime{Time: now.Add(-1 * time.Hour), Valid: true},
		}}, nil).Maybe()
		db.On("UserConsentsLoadClients", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			consents := args.Get(2).([]record.UserConsent)
			for i := range consents {
				consents[i].Client = record.Client{
					ID:               77,
					ClientIdentifier: "dcr-demo-app",
					Description:      "Self-Registered Demo",
					CreatedViaDCR:    true,
				}
			}
		}).Return(nil).Maybe()
		db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{77}).Return([]record.Client{{
			ID:               77,
			ClientIdentifier: "dcr-demo-app",
			Description:      "Self-Registered Demo",
			CreatedViaDCR:    true,
		}}, nil).Maybe()
		db.On("GetLiveGrantsByUserID", mock.Anything, mock.Anything, uCopy.ID, mock.Anything).Return([]record.LiveGrant{}, nil).Maybe()
		db.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, mock.Anything, uCopy.ID).Return([]record.LegalDocumentAcceptance{{
			ID:                     1,
			UserID:                 uCopy.ID,
			LegalDocumentVersionID: 1,
			AcceptedAt:             now.Add(-2 * time.Hour),
		}}, nil).Maybe()
		db.On("GetLegalDocumentVersionsByIDs", mock.Anything, mock.Anything, []int64{1}).Return([]record.LegalDocumentVersion{{
			ID:              1,
			LegalDocumentID: 10,
			VersionNumber:   1,
			Title:           "Platform Terms of Service",
			PublishedAt:     now.Add(-48 * time.Hour),
		}}, nil).Maybe()
		db.On("GetAllLegalDocuments", mock.Anything, mock.Anything).Return([]record.LegalDocument{{
			ID:        10,
			ShortName: "platform-terms",
			Kind:      "must_accept",
		}}, nil).Maybe()
		db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, uCopy.ID).Return(&uCopy, nil).Maybe()
		db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, uCopy.ID).Return(10, nil).Maybe()
		db.On("CountUnusedUserRecoveryCodes", mock.Anything, mock.Anything, uCopy.ID).Return(8, nil).Maybe()
		if withTx {
			datamocks.ExpectRunInTransaction(db, new(sql.Tx))
		}
		db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil).Maybe()
		db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, uCopy.ID, int64(100)).Return(nil, nil).Maybe()
		db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, uCopy.ID).Return([]record.UserRole{}, nil).Maybe()
		db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, uCopy.ID).Return([]record.UserGroup{}, nil).Maybe()

		deps := &Deps{
			Database:                   db,
			Renderer:                   rend,
			SessionStore:               ss,
			CeremonyStore:              &stubCeremonyStore{},
			LaunchStore:                ls,
			AccountCeremony:            authflow.NewAccountCeremony(db, stubSessionValidator{valid: true}),
			SessionValidator:           stubSessionValidator{valid: true},
			AuditLogger:                audit,
			BaseURL:                    "https://auth.example.com",
			ProfilePictureMaxSizeBytes: 3 * 1024 * 1024,
			Now:                        func() time.Time { return now },
		}
		if flashCard != "" {
			require.NoError(t, deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), &uCopy, us.SessionIdentifier, "", flashCard, []string{"ABCD-1234", "EFGH-5678"}))
		}
		r := routing.New()
		Register(r, nil, deps)
		return r, ls, deps
	}

	routes := []struct {
		name              string
		path              string
		dataPage          string
		flashCard         string
		withDeleteFlow    bool
		allowPwdInputs    bool
		mustContain       []string
		mustContainEn     []string
		mustContainAr     []string
		mustContainOnceEn []string
		mustContainOnceAr []string
		mustNotContain    []string
	}{
		{
			name:        "hub",
			path:        "/account",
			dataPage:    "account-hub",
			mustContain: []string{`<h1 class="auth-title text-start">`, `<p class="auth-lead truncate text-start mb-0">`, "<bdi", "ada@example.com", `href="/auth/logout"`, `href="/account/password"`},
		},
		{
			name:     "deleted",
			path:     "/account/deleted",
			dataPage: "account-deleted",
		},
		{
			name:           "password",
			path:           "/account/password",
			dataPage:       "account-password",
			allowPwdInputs: true,
			mustContain:    []string{`id="newPassword"`, `id="confirmPassword"`, `aria-controls="newPassword"`},
		},
		{
			name:        "email",
			path:        "/account/email",
			dataPage:    "account-email",
			mustContain: []string{"ada@example.com", "ada.new@example.com", `name="confirmEmail"`},
		},
		{
			name:        "email-verify",
			path:        "/account/email/verify",
			dataPage:    "account-email-verification",
			mustContain: []string{"ada.new@example.com", `id="verificationCode"`},
		},
		{
			name:              "otp-with-recovery-codes-flash",
			path:              "/account/otp",
			dataPage:          "account-authenticator",
			flashCard:         CardOTP,
			mustContain:       []string{`id="new-recovery-codes"`, "ABCD-1234", "EFGH-5678", `data-copy-target="new-recovery-codes"`, `<form method="post" action="/account/done"`},
			mustContainOnceEn: []string{"Each code works once."},
			mustContainOnceAr: []string{"يعمل كل رمز مرة واحدة."},
			mustNotContain:    []string{`href="/account"`, "notice-caution"},
		},
		{
			name:          "recovery-codes",
			path:          "/account/recovery-codes",
			dataPage:      "account-recovery-codes",
			mustContainEn: []string{"8 of your 10"},
			mustContainAr: []string{"8 من رموز الاسترداد العشرة"},
		},
		{
			name:              "recovery-codes-with-flash",
			path:              "/account/recovery-codes",
			dataPage:          "account-recovery-codes",
			flashCard:         CardRecoveryCodes,
			mustContain:       []string{`id="new-recovery-codes"`, "ABCD-1234", "EFGH-5678", `data-copy-target="new-recovery-codes"`, `<form method="post" action="/account/done"`},
			mustContainOnceEn: []string{"Each code works once."},
			mustContainOnceAr: []string{"يعمل كل رمز مرة واحدة."},
			mustNotContain:    []string{`href="/account"`, "notice-caution"},
		},
		{
			name:     "data",
			path:     "/account/data",
			dataPage: "account-data",
		},
		{
			name:           "delete",
			path:           "/account/delete",
			dataPage:       "account-delete",
			withDeleteFlow: true,
			mustContain: []string{
				`<dl class="detail-list">`,
				`<bdi dir="ltr">ada@example.com</bdi>`,
				`<div class="field">`,
				`novalidate`,
				`id="confirmIdentifier"`,
				`name="confirmIdentifier"`,
				`type="email"`,
				`dir="ltr"`,
				`value=""`,
				`autocomplete="email"`,
				`autocapitalize="none"`,
				`spellcheck="false"`,
			},
			mustNotContain: []string{"/account/cancel", ` required`, `role="alert"`},
		},
		{
			name:        "sessions",
			path:        "/account/sessions",
			dataPage:    "account-sessions",
			mustContain: []string{"198.51.100.10", "Firefox", `name="sessionId"`, `name="managementId"`},
		},
		{
			name:        "applications-unverified",
			path:        "/account/applications",
			dataPage:    "account-applications",
			mustContain: []string{"Self-Registered Demo", "tag-caution"},
		},
		{
			name:     "profile-gender-and-shared-timezone",
			path:     "/account/profile",
			dataPage: "account-profile",
			mustContain: []string{
				`value="0" selected`,
				`value="Germany___Europe/Berlin" selected`,
				`value="Ada"`,
				`value="Lovelace"`,
			},
			mustNotContain: []string{
				`value="Sweden___Europe/Berlin" selected`,
				`value="Denmark___Europe/Berlin" selected`,
			},
		},
		{
			name:        "picture",
			path:        "/account/picture",
			dataPage:    "account-picture",
			mustContain: []string{`id="pictureInput"`, `id="cropDialog"`, `id="confirmCropBtn"`, `/userinfo/picture/`},
			mustContainEn: []string{
				`data-err-too-large="This file is larger than 3 MB. Choose a smaller one."`,
				`<p class="field-hint" id="pictureHint">A JPEG, PNG, GIF or WebP image of up to 3 MB`,
			},
			mustContainAr: []string{
				`data-err-too-large="حجم هذا الملف أكبر من ` + "\u20683 ميغابايت\u2069" + `. يرجى اختيار ملف أصغر."`,
				`<p class="field-hint" id="pictureHint">صورة JPEG أو PNG أو GIF أو WebP بحجم يصل إلى ` + "\u20683 ميغابايت\u2069",
			},
		},
		{
			name:        "phone",
			path:        "/account/phone",
			dataPage:    "account-phone",
			mustContain: []string{`value="USA_0" selected`, `value="555-0100"`},
		},
		{
			name:        "address",
			path:        "/account/address",
			dataPage:    "account-address",
			mustContain: []string{"123 Analytical Engine Way"},
		},
		{
			name:        "legal-documents",
			path:        "/account/legal-documents",
			dataPage:    "account-legal-documents",
			mustContain: []string{"Platform Terms of Service"},
		},
	}

	for _, tc := range routes {
		for _, lang := range []string{"en", "ar"} {
			t.Run(tc.name+"/"+lang, func(t *testing.T) {
				router, ls, _ := newRealRouter(t, tc.flashCard, tc.withDeleteFlow || (tc.path == "/account/recovery-codes" && tc.flashCard == "") || tc.path == "/account/sessions")

				targetPath := tc.path
				if tc.withDeleteFlow {
					flowID, err := accountlaunch.NewFlowID()
					require.NoError(t, err)
					require.NoError(t, ls.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
						FlowID: flowID,
						Card:   CardDelete,
					}))
					require.NoError(t, ls.RecordDeletionProof(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.DeletionProof{
						FlowID:              flowID,
						UserID:              user.ID,
						SessionIdentifier:   us.SessionIdentifier,
						AuthStateGeneration: user.AuthStateGeneration,
						VerifiedAt:          now,
						ExpiresAt:           now.Add(5 * time.Minute),
					}))
					targetPath = tc.path + "?flow=" + flowID
				}

				req := httptest.NewRequest(http.MethodGet, targetPath, nil)
				ctx := i18n.WithLocale(req.Context(), true, lang)
				ctx = reqctx.WithSettings(ctx, settings)
				if tc.path != "/account/deleted" {
					ctx = reqctx.WithSessionIdentifier(ctx, us.SessionIdentifier)
				}
				req = req.WithContext(ctx)

				rr := httptest.NewRecorder()
				router.ServeHTTP(rr, req)
				require.Equal(t, http.StatusOK, rr.Code, "expected 200 on %s (%s), body: %s", targetPath, lang, rr.Body.String())

				html := rr.Body.String()
				wantDir := "ltr"
				if lang == "ar" {
					wantDir = "rtl"
				}
				assert.Contains(t, html, `<html lang="`+lang+`" dir="`+wantDir+`"`)
				assert.Contains(t, html, `data-page="`+tc.dataPage+`"`)

				matches := rawCatalogKeyPattern.FindAllString(html, -1)
				assert.Empty(t, matches, "raw catalog keys leaked in %s (%s): %v", tc.name, lang, matches)

				for _, want := range tc.mustContain {
					assert.Contains(t, html, want, "%s (%s) missing expected content %q", tc.name, lang, want)
				}
				switch lang {
				case "en":
					for _, want := range tc.mustContainEn {
						assert.Contains(t, html, want, "%s (en) missing expected content %q", tc.name, want)
					}
					for _, want := range tc.mustContainOnceEn {
						assert.Equal(t, 1, strings.Count(html, want), "%s (en) expected %q once", tc.name, want)
					}
				case "ar":
					for _, want := range tc.mustContainAr {
						assert.Contains(t, html, want, "%s (ar) missing expected content %q", tc.name, want)
					}
					for _, want := range tc.mustContainOnceAr {
						assert.Equal(t, 1, strings.Count(html, want), "%s (ar) expected %q once", tc.name, want)
					}
				}
				for _, forbid := range tc.mustNotContain {
					assert.NotContains(t, html, forbid, "%s (%s) contained forbidden content %q", tc.name, lang, forbid)
				}

				// Zero password-confirmation inputs on any card.
				assert.NotContains(t, html, `name="currentPassword"`)
				assert.NotContains(t, html, `name="password"`)
				if !tc.allowPwdInputs {
					assert.NotContains(t, html, `type="password"`)
				}
				// Sanity check: confirm non-empty body and no missingkey artifacts.
				assert.NotContains(t, html, "<no value>")
			})
		}
	}
}

func TestEmailVerifyCard_VerifiedLeadAndAlertWithoutCodeField(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	settings := defaultSettings()
	rend := render.New(web.TemplateFS(), web.StaticFS(), nil)

	t.Run("verified user sees verified lead with address and never empty-email lead", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		ss := newMemSessionStore()
		ls := accountlaunch.NewStore(ss, sessionkeys.AuthServerSessionName)
		user := &record.User{
			ID:            70,
			Subject:       "sub-verified-70",
			Enabled:       true,
			Email:         "ada@example.com",
			EmailVerified: true,
		}
		us := freshSession(now, user)
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(us, nil)
		db.On("UserSessionLoadUser", mock.Anything, mock.Anything, us).Return(nil)

		deps := &Deps{
			Database:         db,
			Renderer:         rend,
			SessionStore:     ss,
			CeremonyStore:    &stubCeremonyStore{},
			LaunchStore:      ls,
			AccountCeremony:  authflow.NewAccountCeremony(db, stubSessionValidator{valid: true}),
			SessionValidator: stubSessionValidator{valid: true},
			AuditLogger:      &stubAuditLogger{},
			BaseURL:          "https://auth.example.com",
			Now:              func() time.Time { return now },
		}
		r := routing.New()
		Register(r, nil, deps)

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email/verify", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		html := rr.Body.String()
		assert.Contains(t, html, "ada@example.com is verified.")
		assert.NotContains(t, html, "Your account has no email address.")
	})

	t.Run("verificationCode field error still renders page alert when targetEmail is empty", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		ss := newMemSessionStore()
		ls := accountlaunch.NewStore(ss, sessionkeys.AuthServerSessionName)
		user := &record.User{
			ID:            71,
			Subject:       "sub-empty-71",
			Enabled:       true,
			Email:         "",
			EmailVerified: false,
		}
		us := freshSession(now, user)
		deps := &Deps{
			Database:         db,
			Renderer:         rend,
			SessionStore:     ss,
			CeremonyStore:    &stubCeremonyStore{},
			LaunchStore:      ls,
			SessionValidator: stubSessionValidator{valid: true},
			Now:              func() time.Time { return now },
		}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/verify", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		cc := &cardContext{settings: settings, session: us, user: user}
		deps.renderEmailVerifyCard(rr, req, cc, "Email is not set.", "verificationCode", "", 0)
		require.Equal(t, http.StatusBadRequest, rr.Code)
		html := rr.Body.String()
		assert.Contains(t, html, `role="alert"`)
		assert.Contains(t, html, "Email is not set.")
	})
}

func TestDeleteCard_RenderVariants(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rend := render.New(web.TemplateFS(), web.StaticFS(), nil)

	newDeps := func(t *testing.T) *Deps {
		t.Helper()
		db := datamocks.NewDatabase(t)
		ss := newMemSessionStore()
		return &Deps{
			Database:         db,
			Renderer:         rend,
			SessionStore:     ss,
			LaunchStore:      accountlaunch.NewStore(ss, sessionkeys.AuthServerSessionName),
			SessionValidator: stubSessionValidator{valid: true},
			Now:              func() time.Time { return now },
		}
	}

	t.Run("username mode renders selectable username and username autocomplete", func(t *testing.T) {
		deps := newDeps(t)
		settings := defaultSettings()
		settings.SignInIdentifier = identity.Username
		settings.EmailCollection = identity.Optional
		user := &record.User{ID: 80, Subject: "sub-80", Enabled: true, Email: "ada@example.com", Username: "ada_user"}
		us := freshSession(now, user)
		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/delete?flow=f1", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()

		deps.renderDeleteCard(rr, req, &cardContext{settings: settings, flowID: "f1", session: us, user: user}, "", "", "")
		require.Equal(t, http.StatusOK, rr.Code)
		html := rr.Body.String()
		assert.Contains(t, html, `<bdi dir="ltr">ada_user</bdi>`)
		assert.Contains(t, html, `type="text"`)
		assert.Contains(t, html, `autocomplete="username"`)
		assert.Contains(t, html, `dir="ltr"`)
		assert.NotContains(t, html, `role="alert"`)
	})

	t.Run("field error renders inline error with aria-invalid, aria-describedby, autofocus and no top alert", func(t *testing.T) {
		deps := newDeps(t)
		settings := defaultSettings()
		user := &record.User{ID: 81, Subject: "sub-81", Enabled: true, Email: "ada@example.com"}
		us := freshSession(now, user)
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow=f2", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()

		deps.renderDeleteCard(rr, req, &cardContext{settings: settings, flowID: "f2", session: us, user: user}, "wrong@example.com", "That isn't your email. Type it as shown above.", "confirmIdentifier")
		require.Equal(t, http.StatusBadRequest, rr.Code)
		html := rr.Body.String()
		assert.Contains(t, html, `value="wrong@example.com"`)
		assert.Contains(t, html, `aria-invalid="true"`)
		assert.Contains(t, html, `aria-describedby="confirmIdentifier-error"`)
		assert.Contains(t, html, `autofocus`)
		assert.Contains(t, html, `<p class="field-error" id="confirmIdentifier-error">That isn&#39;t your email. Type it as shown above.</p>`)
		assert.NotContains(t, html, `role="alert"`)
	})

	t.Run("non-field error renders top alert and leaves input valid", func(t *testing.T) {
		deps := newDeps(t)
		settings := defaultSettings()
		user := &record.User{ID: 82, Subject: "sub-82", Enabled: true, Email: "ada@example.com"}
		us := freshSession(now, user)
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow=f3", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()

		deps.renderDeleteCard(rr, req, &cardContext{settings: settings, flowID: "f3", session: us, user: user}, "", "Your confirmation expired.", "")
		require.Equal(t, http.StatusBadRequest, rr.Code)
		html := rr.Body.String()
		assert.Contains(t, html, `role="alert"`)
		assert.Contains(t, html, "Your confirmation expired.")
		assert.NotContains(t, html, `aria-invalid="true"`)
		assert.NotContains(t, html, `id="confirmIdentifier-error"`)
	})
}

func TestProfilePhoneAddressPictureCards_RenderFieldErrors(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rend := render.New(web.TemplateFS(), web.StaticFS(), nil)

	newDeps := func(t *testing.T) (*Deps, *datamocks.Database) {
		t.Helper()
		db := datamocks.NewDatabase(t)
		ss := newMemSessionStore()
		return &Deps{
			Database:         db,
			Renderer:         rend,
			SessionStore:     ss,
			LaunchStore:      accountlaunch.NewStore(ss, sessionkeys.AuthServerSessionName),
			SessionValidator: stubSessionValidator{valid: true},
			BaseURL:          "https://auth.example.com",
			Now:              func() time.Time { return now },
		}, db
	}

	distinctSortedValues := func(m map[string]string) []string {
		seen := make(map[string]struct{}, len(m))
		out := make([]string, 0, len(m))
		for _, v := range m {
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
		sort.Strings(out)
		return out
	}

	t.Run("profile inline field error on text input, select, and name orderings", func(t *testing.T) {
		for _, field := range distinctSortedValues(profileErrorFields) {
			t.Run(field, func(t *testing.T) {
				deps, _ := newDeps(t)
				settings := defaultSettings()
				settings.SignInIdentifier = identity.Email
				user := &record.User{ID: 90, Subject: "sub-90", Enabled: true, Email: "ada@example.com"}
				us := freshSession(now, user)
				req := httptest.NewRequest(http.MethodPost, "/account/profile", nil)
				ctx := i18n.WithLocale(req.Context(), true, "en")
				ctx = reqctx.WithSettings(ctx, settings)
				ctx = reqctx.WithSessionIdentifier(ctx, us.SessionIdentifier)
				req = req.WithContext(ctx)
				rr := httptest.NewRecorder()
				msg := "Invalid value for " + field + "."

				deps.renderProfileCard(rr, req, &cardContext{settings: settings, session: us, user: user}, profileFormValues{Website: "bad"}, msg, field, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				html := rr.Body.String()
				assert.Contains(t, html, `aria-invalid="true"`)
				assert.Contains(t, html, `aria-describedby="`+field+`-error"`)
				assert.Contains(t, html, `autofocus`)
				assert.Contains(t, html, `<p class="field-error" id="`+field+`-error">`+msg+`</p>`)
				assert.NotContains(t, html, `role="alert"`)
			})
		}

		t.Run("familyName family-first", func(t *testing.T) {
			deps, _ := newDeps(t)
			settings := defaultSettings()
			user := &record.User{ID: 90, Subject: "sub-90", Enabled: true, Email: "ada@example.com"}
			us := freshSession(now, user)
			req := httptest.NewRequest(http.MethodPost, "/account/profile", nil)
			ctx := i18n.WithLocale(req.Context(), true, "ja")
			ctx = reqctx.WithSettings(ctx, settings)
			ctx = reqctx.WithSessionIdentifier(ctx, us.SessionIdentifier)
			req = req.WithContext(ctx)
			rr := httptest.NewRecorder()
			const msg = "姓が無効です。"

			deps.renderProfileCard(rr, req, &cardContext{settings: settings, session: us, user: user}, profileFormValues{}, msg, "familyName", "")
			require.Equal(t, http.StatusBadRequest, rr.Code)
			html := rr.Body.String()
			assert.Contains(t, html, `aria-invalid="true"`)
			assert.Contains(t, html, `aria-describedby="familyName-error"`)
			assert.Contains(t, html, `autofocus`)
			assert.Contains(t, html, `<p class="field-error" id="familyName-error">`+msg+`</p>`)
			assert.NotContains(t, html, `role="alert"`)
		})
	})

	t.Run("profile non-field error and hidden username fallback render top alert", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			signInMode string
			errorField string
		}{
			{"non-field error", identity.Email, ""},
			{"hidden username fallback", identity.Username, "username"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				deps, _ := newDeps(t)
				settings := defaultSettings()
				settings.SignInIdentifier = tc.signInMode
				if tc.signInMode == identity.Username {
					settings.EmailCollection = identity.Optional
				}
				user := &record.User{ID: 91, Subject: "sub-91", Enabled: true, Email: "ada@example.com"}
				us := freshSession(now, user)
				req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/profile", nil), settings, us.SessionIdentifier)
				rr := httptest.NewRecorder()

				deps.renderProfileCard(rr, req, &cardContext{settings: settings, session: us, user: user}, profileFormValues{}, "Change your username from the sign-in screen.", tc.errorField, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				html := rr.Body.String()
				assert.Contains(t, html, `notice-danger`)
				assert.Contains(t, html, `role="alert"`)
				assert.Contains(t, html, "Change your username from the sign-in screen.")
				assert.NotContains(t, html, `aria-invalid="true"`)
				assert.NotContains(t, html, `class="field-error"`)
			})
		}
	})

	t.Run("phone inline field error, hint wiring, and non-field top alert", func(t *testing.T) {
		renderPhone := func(t *testing.T, errMsg, errorField string) (int, string) {
			t.Helper()
			deps, _ := newDeps(t)
			settings := defaultSettings()
			user := &record.User{ID: 92, Subject: "sub-92", Enabled: true, Email: "ada@example.com"}
			us := freshSession(now, user)
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/phone", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			deps.renderPhoneCard(rr, req, &cardContext{settings: settings, session: us, user: user}, "", "555", errMsg, errorField, "")
			return rr.Code, rr.Body.String()
		}

		const phoneHintText = "Enter the number as it&#39;s dialled from another country, after the country code."
		const phoneHintTag = `<p class="field-hint" id="phoneNumberHint">` + phoneHintText + `</p>`

		t.Run("clean page shows hint and describes phoneNumber by hint alone", func(t *testing.T) {
			code, html := renderPhone(t, "", "")
			require.Equal(t, http.StatusOK, code)
			assert.Contains(t, html, phoneHintTag)
			assert.Contains(t, html, `aria-describedby="phoneNumberHint"`)
			assert.NotContains(t, html, `aria-invalid="true"`)
			assert.NotContains(t, html, `class="field-error"`)
			assert.NotContains(t, html, `role="alert"`)
		})

		t.Run("phoneNumber refusal names error before hint", func(t *testing.T) {
			code, html := renderPhone(t, "Invalid phone input.", "phoneNumber")
			require.Equal(t, http.StatusBadRequest, code)
			assert.Contains(t, html, `aria-invalid="true"`)
			assert.Contains(t, html, `aria-describedby="phoneNumber-error phoneNumberHint"`)
			assert.Contains(t, html, `autofocus`)
			errTag := `<p class="field-error" id="phoneNumber-error">Invalid phone input.</p>`
			errIdx := strings.Index(html, errTag)
			hintIdx := strings.Index(html, phoneHintTag)
			require.Positive(t, errIdx)
			require.Greater(t, hintIdx, errIdx, "#phoneNumber-error must render before #phoneNumberHint")
			assert.NotContains(t, html, `role="alert"`)
		})

		t.Run("phoneCountryUniqueId refusal leaves phoneNumber described by hint alone", func(t *testing.T) {
			code, html := renderPhone(t, "Invalid phone input.", "phoneCountryUniqueId")
			require.Equal(t, http.StatusBadRequest, code)
			assert.Contains(t, html, `aria-invalid="true"`)
			assert.Contains(t, html, `aria-describedby="phoneCountryUniqueId-error"`)
			assert.Contains(t, html, `aria-describedby="phoneNumberHint"`)
			assert.Contains(t, html, `autofocus`)
			assert.Contains(t, html, `<p class="field-error" id="phoneCountryUniqueId-error">Invalid phone input.</p>`)
			assert.Contains(t, html, phoneHintTag)
			assert.NotContains(t, html, `role="alert"`)
		})

		t.Run("non-field error", func(t *testing.T) {
			code, html := renderPhone(t, "Phone update refused.", "")
			require.Equal(t, http.StatusBadRequest, code)
			assert.Contains(t, html, `role="alert"`)
			assert.Contains(t, html, "Phone update refused.")
			assert.Contains(t, html, `aria-describedby="phoneNumberHint"`)
			assert.Contains(t, html, phoneHintTag)
			assert.NotContains(t, html, `aria-invalid="true"`)
			assert.NotContains(t, html, `class="field-error"`)
		})
	})

	t.Run("address inline field error and non-field top alert", func(t *testing.T) {
		for _, field := range distinctSortedValues(addressErrorFields) {
			t.Run(field, func(t *testing.T) {
				deps, _ := newDeps(t)
				settings := defaultSettings()
				user := &record.User{ID: 93, Subject: "sub-93", Enabled: true, Email: "ada@example.com"}
				us := freshSession(now, user)
				req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/address", nil), settings, us.SessionIdentifier)
				rr := httptest.NewRecorder()

				deps.renderAddressCard(rr, req, &cardContext{settings: settings, session: us, user: user}, addressFormValues{}, "Invalid address field.", field, "")
				require.Equal(t, http.StatusBadRequest, rr.Code)
				html := rr.Body.String()
				assert.Contains(t, html, `aria-invalid="true"`)
				assert.Contains(t, html, `aria-describedby="`+field+`-error"`)
				assert.Contains(t, html, `autofocus`)
				assert.Contains(t, html, `<p class="field-error" id="`+field+`-error">Invalid address field.</p>`)
				assert.NotContains(t, html, `role="alert"`)
			})
		}

		t.Run("non-field error", func(t *testing.T) {
			deps, _ := newDeps(t)
			settings := defaultSettings()
			user := &record.User{ID: 93, Subject: "sub-93", Enabled: true, Email: "ada@example.com"}
			us := freshSession(now, user)
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/address", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()

			deps.renderAddressCard(rr, req, &cardContext{settings: settings, session: us, user: user}, addressFormValues{}, "Address fields cannot contain < or >.", "", "")
			require.Equal(t, http.StatusBadRequest, rr.Code)
			html := rr.Body.String()
			assert.Contains(t, html, `role="alert"`)
			assert.Contains(t, html, "Address fields cannot contain &lt; or &gt;.")
			assert.NotContains(t, html, `aria-invalid="true"`)
			assert.NotContains(t, html, `class="field-error"`)
		})
	})

	t.Run("picture inline field error, non-field alert, and clean state", func(t *testing.T) {
		renderPic := func(t *testing.T, errMsg, errorField string) (int, string) {
			t.Helper()
			deps, db := newDeps(t)
			settings := defaultSettings()
			user := &record.User{ID: 94, Subject: "sub-94", Enabled: true, Email: "ada@example.com"}
			us := freshSession(now, user)
			db.On("GetUserBySubject", mock.Anything, mock.Anything, user.Subject).Return(user, nil).Once()
			db.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/picture", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			deps.renderPictureCard(rr, req, &cardContext{settings: settings, session: us, user: user}, errMsg, errorField, "")
			return rr.Code, rr.Body.String()
		}

		t.Run("field error renders inline before hint with no top notice-danger", func(t *testing.T) {
			code, html := renderPic(t, "Choose an image file to upload.", "picture")
			require.Equal(t, http.StatusBadRequest, code)
			assert.NotContains(t, html, `notice-danger`)
			assert.Contains(t, html, `aria-describedby="picture-error pictureHint"`)
			assert.Contains(t, html, `aria-invalid="true"`)
			assert.Contains(t, html, `autofocus`)
			errTag := `<p class="field-error" id="picture-error">Choose an image file to upload.</p>`
			hintTag := `<p class="field-hint" id="pictureHint">`
			assert.Equal(t, 1, strings.Count(html, "Choose an image file to upload."), "error message must appear once (not repeated in alert region)")
			errIdx := strings.Index(html, errTag)
			hintIdx := strings.Index(html, hintTag)
			require.Positive(t, errIdx)
			require.Greater(t, hintIdx, errIdx, "#picture-error must render before #pictureHint")
			assert.Contains(t, html, `<span class="sr-only" id="pictureClientStatus" role="alert"></span>`)
		})

		t.Run("non-field error renders top notice-danger and keeps input valid", func(t *testing.T) {
			code, html := renderPic(t, "The uploaded file could not be read. Try again.", "")
			require.Equal(t, http.StatusBadRequest, code)
			assert.Contains(t, html, `<div class="notice notice-danger mt-4" role="alert"><p>The uploaded file could not be read. Try again.</p></div>`)
			assert.Contains(t, html, `aria-describedby="pictureHint"`)
			assert.NotContains(t, html, `aria-invalid="true"`)
			assert.NotContains(t, html, `autofocus`)
			assert.Contains(t, html, `<p class="field-error" id="picture-error" hidden></p>`)
		})

		t.Run("clean GET keeps #picture-error hidden and sr-only alert mounted", func(t *testing.T) {
			code, html := renderPic(t, "", "")
			require.Equal(t, http.StatusOK, code)
			assert.NotContains(t, html, `notice-danger`)
			assert.Contains(t, html, `aria-describedby="pictureHint"`)
			assert.NotContains(t, html, `aria-invalid="true"`)
			assert.Contains(t, html, `<p class="field-error" id="picture-error" hidden></p>`)
			assert.Contains(t, html, `<span class="sr-only" id="pictureClientStatus" role="alert"></span>`)
		})

		t.Run("custom ProfilePictureMaxSizeBytes formats hint and data-err-too-large", func(t *testing.T) {
			for _, tc := range []struct {
				name     string
				maxBytes int64
				wantSize string
			}{
				{"512 KiB", 512 * 1024, "512 KB"},
				{"5 MiB", 5 * 1024 * 1024, "5 MB"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					deps, db := newDeps(t)
					deps.ProfilePictureMaxSizeBytes = tc.maxBytes
					settings := defaultSettings()
					user := &record.User{ID: 94, Subject: "sub-94", Enabled: true, Email: "ada@example.com"}
					us := freshSession(now, user)
					db.On("GetUserBySubject", mock.Anything, mock.Anything, user.Subject).Return(user, nil).Once()
					db.On("UserHasProfilePicture", mock.Anything, mock.Anything, user.ID).Return(false, nil).Once()

					req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/picture", nil), settings, us.SessionIdentifier)
					rr := httptest.NewRecorder()
					deps.renderPictureCard(rr, req, &cardContext{settings: settings, session: us, user: user}, "", "", "")

					require.Equal(t, http.StatusOK, rr.Code)
					html := rr.Body.String()
					assert.Contains(t, html, `data-err-too-large="This file is larger than `+tc.wantSize+`. Choose a smaller one."`)
					assert.Contains(t, html, `<p class="field-hint" id="pictureHint">A JPEG, PNG, GIF or WebP image of up to `+tc.wantSize)
				})
			}
		})
	})
}
