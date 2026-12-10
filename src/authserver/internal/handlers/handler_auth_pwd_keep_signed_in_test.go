package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The password page asks Keep me signed in, with an unticked box, under Let each user choose alone,
// and the answer travels with the password on the ceremony to /auth/completed; under Always and
// Never there is no box and the password carries no answer (#743 decisions 2 and 4).

// boxField is the box's form field, and boxTicked the value a ticked box posts, as the template
// writes them.
const (
	boxField  = "keepSignedIn"
	boxTicked = "true"
)

func passwordPageCeremony() *ceremony.AuthContext {
	ac := ceremony.NewAuthContext(ceremony.Request{
		CeremonyID: testCeremonyID,
		ClientID:   "my-app",
	})
	ac.AuthState = ceremony.AuthStateLevel1Password
	return ac
}

// The form shows the box under Let each user choose alone, and unticked.
func TestHandleAuthPwdGet_AsksKeepMeSignedInUnderLetEachUserChooseAlone(t *testing.T) {
	for _, tc := range []struct {
		mode      record.KeepSignedIn
		wantAsked bool
	}{
		{record.KeepSignedInAsk, true},
		{record.KeepSignedInAlways, false},
		{record.KeepSignedInNever, false},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdGet(authPwdGetDeps{pageRenderer: pageRenderer, ceremonyStore: ceremonyStore,
				database: database, auditLogger: handlersmocks.NewAuditLogger(t)})

			req := httptest.NewRequest(http.MethodGet, "/auth/pwd?ceremony="+testCeremonyID, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				KeepSignedIn:                     tc.mode,
				KeepSignedInIdleTimeoutInSeconds: 604800,
				KeepSignedInMaxLifetimeInSeconds: 2592000,
			}))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)
			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool { rendered = data; return true })).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.Equal(t, tc.wantAsked, rendered["keepSignedInAsked"])
			assert.Equal(t, false, rendered["keepSignedIn"], "the box starts unticked: a pre-ticked box is not consent")
			if tc.wantAsked {
				assert.Equal(t,
					"Uses a cookie to keep you signed in after you close the browser, for up to 7 days without activity and 30 days in all.",
					rendered["keepSignedInNote"])
			} else {
				assert.Empty(t, rendered["keepSignedInNote"])
			}
		})
	}
}

// The password page's Keep me signed in hint names both kept lifetimes from the settings, or one
// when they are equal, each in the largest whole unit among days, hours, minutes and seconds, in
// the page's language (#1107 decision 6).
func TestHandleAuthPwdGet_KeepMeSignedInNoteReflectsSettingsAndLanguage(t *testing.T) {
	for _, tc := range []struct {
		name        string
		lang        string
		idleSeconds int
		maxSeconds  int
		want        string
	}{
		{
			"defaults: 7 days and 30 days", "en", 604800, 2592000,
			"Uses a cookie to keep you signed in after you close the browser, for up to 7 days without activity and 30 days in all.",
		},
		{
			"equal lifetimes name one: 2 hours", "en", 7200, 7200,
			"Uses a cookie to keep you signed in after you close the browser, for up to 2 hours.",
		},
		{
			"90 minutes and 86401 seconds (no rounding, no mixed units)", "en", 5400, 86401,
			"Uses a cookie to keep you signed in after you close the browser, for up to 90 minutes without activity and 86401 seconds in all.",
		},
		{
			"singular day and singular second", "en", 1, 86400,
			"Uses a cookie to keep you signed in after you close the browser, for up to 1 second without activity and 1 day in all.",
		},
		{
			"singular minute and singular hour", "en", 60, 3600,
			"Uses a cookie to keep you signed in after you close the browser, for up to 1 minute without activity and 1 hour in all.",
		},
		{
			"German page language", "de", 604800, 2592000,
			"Verwendet ein Cookie, damit Sie nach dem Schließen des Browsers angemeldet bleiben, für bis zu 7 Tage ohne Aktivität und insgesamt 30 Tage.",
		},
		{
			"Polish plural categories: 1 hour and 22 hours", "pl", 3600, 22 * 3600,
			"Używa pliku cookie, aby utrzymać zalogowanie po zamknięciu przeglądarki — przez maksymalnie 1 godzinę bez aktywności i łącznie 22 godziny.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdGet(authPwdGetDeps{pageRenderer: pageRenderer, ceremonyStore: ceremonyStore,
				database: database, auditLogger: handlersmocks.NewAuditLogger(t)})

			req := httptest.NewRequest(http.MethodGet, "/auth/pwd?ceremony="+testCeremonyID, nil)
			req = req.WithContext(i18n.WithLocale(req.Context(), true, tc.lang))
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				KeepSignedIn:                     record.KeepSignedInAsk,
				KeepSignedInIdleTimeoutInSeconds: tc.idleSeconds,
				KeepSignedInMaxLifetimeInSeconds: tc.maxSeconds,
			}))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)
			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool { rendered = data; return true })).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.Equal(t, tc.want, rendered["keepSignedInNote"])
		})
	}
}

// A refused submission draws the form again with the box as the user left it.
func TestHandleAuthPwdPost_ARefusalRedrawsTheBoxAsLeft(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        record.KeepSignedIn
		posted      string
		wantAsked   bool
		wantTicked  bool
		description string
	}{
		{"ticked", record.KeepSignedInAsk, boxTicked, true, true, "a ticked box stays ticked"},
		{"unticked", record.KeepSignedInAsk, "", true, false, "an unticked box stays unticked"},
		{"no box", record.KeepSignedInAlways, boxTicked, false, false, "a box the page does not show is not drawn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			handler := buildAuthPwdPost(authPwdPostDeps{pageRenderer: pageRenderer, ceremonyStore: ceremonyStore,
				database: database, auditLogger: handlersmocks.NewAuditLogger(t)})

			form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"alice@example.com"}}
			if tc.posted != "" {
				form.Set(boxField, tc.posted)
			}
			req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
				KeepSignedIn:                     tc.mode,
				KeepSignedInIdleTimeoutInSeconds: 7200,
				KeepSignedInMaxLifetimeInSeconds: 7200,
			}))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "my-app").
				Return(&record.Client{ClientIdentifier: "my-app"}, nil)
			var rendered map[string]interface{}
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_pwd.html",
				mock.MatchedBy(func(data map[string]interface{}) bool { rendered = data; return true })).Return(nil)

			handler.ServeHTTP(rr, req)

			require.NotNil(t, rendered)
			assert.Equal(t, "Password is required.", rendered["error"], "the refusal this case drives")
			assert.Equal(t, tc.wantAsked, rendered["keepSignedInAsked"])
			assert.Equal(t, tc.wantTicked, rendered["keepSignedIn"], tc.description)
			if tc.wantAsked {
				assert.Equal(t,
					"Uses a cookie to keep you signed in after you close the browser, for up to 2 hours.",
					rendered["keepSignedInNote"])
			} else {
				assert.Empty(t, rendered["keepSignedInNote"])
			}
		})
	}
}

// An accepted password saves the answer on the ceremony: ticked or unticked under Let each user
// choose, and none under Always or Never, whatever the request posts.
func TestHandleAuthPwdPost_SavesTheAnswerWithThePassword(t *testing.T) {
	ticked, unticked := true, false
	for _, tc := range []struct {
		name   string
		mode   record.KeepSignedIn
		posted string
		want   *bool
	}{
		{"Let each user choose, ticked", record.KeepSignedInAsk, boxTicked, &ticked},
		{"Let each user choose, unticked", record.KeepSignedInAsk, "", &unticked},
		{"Let each user choose, any other value", record.KeepSignedInAsk, "on-purpose", &unticked},
		{"Always, a box posted anyway", record.KeepSignedInAlways, boxTicked, nil},
		{"Always", record.KeepSignedInAlways, "", nil},
		{"Never, a box posted anyway", record.KeepSignedInNever, boxTicked, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			handler := buildAuthPwdPost(authPwdPostDeps{pageRenderer: handlersmocks.NewPageRenderer(t),
				ceremonyStore: ceremonyStore, database: database, auditLogger: auditLogger})

			passwordHash, err := passwordhash.Hash("the-right-password")
			require.NoError(t, err)
			form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"alice@example.com"},
				"password": {"the-right-password"}}
			if tc.posted != "" {
				form.Set(boxField, tc.posted)
			}
			req := httptest.NewRequest(http.MethodPost, "/auth/pwd", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{KeepSignedIn: tc.mode}))
			rr := httptest.NewRecorder()

			ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
			database.On("GetUserByEmail", mock.Anything, mock.Anything, "alice@example.com").
				Return(&record.User{ID: 1, Email: "alice@example.com", PasswordHash: passwordHash, Enabled: true}, nil)
			auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessPwd, mock.Anything).Return()
			ceremonyStore.On("RegenerateSession", rr, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
			var saved *ceremony.AuthContext
			ceremonyStore.On("SaveAuthContext", rr, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				saved = ac
				return true
			})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusSeeOther, rr.Code)
			require.NotNil(t, saved)
			assert.Equal(t, tc.want, saved.KeepSignedIn)
		})
	}
}

// The box is read from the body alone, as every field of the form is: a query parameter answers
// nothing, so a link cannot tick it.
func TestHandleAuthPwdPost_ReadsTheBoxFromTheBodyAlone(t *testing.T) {
	unticked := false
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	handler := buildAuthPwdPost(authPwdPostDeps{pageRenderer: handlersmocks.NewPageRenderer(t),
		ceremonyStore: ceremonyStore, database: database, auditLogger: auditLogger})

	passwordHash, err := passwordhash.Hash("the-right-password")
	require.NoError(t, err)
	form := url.Values{ceremony.IDField: {testCeremonyID}, "email": {"alice@example.com"},
		"password": {"the-right-password"}}
	req := httptest.NewRequest(http.MethodPost, "/auth/pwd?"+boxField+"="+boxTicked,
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{KeepSignedIn: record.KeepSignedInAsk}))
	rr := httptest.NewRecorder()

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(passwordPageCeremony(), nil)
	database.On("GetUserByEmail", mock.Anything, mock.Anything, "alice@example.com").
		Return(&record.User{ID: 1, Email: "alice@example.com", PasswordHash: passwordHash, Enabled: true}, nil)
	auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessPwd, mock.Anything).Return()
	ceremonyStore.On("RegenerateSession", rr, mock.Anything, testCeremonyID, int64(1)).Return(nil).Once()
	ceremonyStore.On("SaveAuthContext", rr, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
		return assert.Equal(t, &unticked, ac.KeepSignedIn)
	})).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusSeeOther, rr.Code)
}
