package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/sessionstore/mocks"

	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The fixtures below encrypt through idtokenhint.Encrypt, the reference encryptor for
// the documented scheme, rather than through a builder of their own. A second encryptor in this
// package could drift from the parser it is meant to feed, and a fixture that drifts turns a real
// refusal into a passing test (#277).

func TestHandleLogoutGet(t *testing.T) {
	t.Run("No id token hint given", func(t *testing.T) {

		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req, _ := http.NewRequest("GET", "/logout", nil)
		rr := httptest.NewRecorder()

		settings := &record.Settings{}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		// This subtest owns the status code and the template choice only. The bind's contents are
		// pinned key by key in the sibling below, which is where the interesting claim lives.
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		pageRenderer.AssertExpectations(t)
	})

	// The consent page must carry forward everything the confirming POST needs, and it must NOT
	// carry the id_token_hint. Dropping the hint is what stops a cross-site POST with a bogus hint
	// from being converted into a teardown once the POST binding is CSRF-exempt on hint presence:
	// confirming this page is always a hintless POST, and a hintless POST had to pass CSRF (#109).
	t.Run("Hintless GET carries the confirming POST's fields and never the hint", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req, _ := http.NewRequest("GET", "/auth/logout?"+url.Values{
			"post_logout_redirect_uri": {"https://example.com/out"},
			"client_id":                {"test_client"},
			"ui_locales":               {"pt-BR"},
			"state":                    {"abc"},
		}.Encode(), nil)
		rr := httptest.NewRecorder()
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))

		var bound map[string]interface{}
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				bound = data
				return true
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, "/auth/logout", bound["formAction"])
		assert.Equal(t, "https://example.com/out", bound["postLogoutRedirectUri"])
		assert.Equal(t, "test_client", bound["clientId"])
		assert.Equal(t, "abc", bound["state"])
		assert.Equal(t, true, bound["statePresent"])
		assert.Equal(t, "pt-BR", bound["uiLocales"])
		// The declining control leads to the declined page in the End-User's language, with the
		// client for its brand alone (#812), and carries nothing else of the request: a decline is not
		// a logout and hands the RP nothing (#152).
		assert.Equal(t, "/auth/logout/declined?client_id=test_client&ui_locales=pt-BR", bound["declineHref"])
		assert.NotContains(t, bound, "idTokenHint")
		// Exactly the seven above, asserted by count as well as by name. Naming seven keys says nothing
		// about an eighth, so without this the sibling subtest below can drop to mock.Anything only
		// on the claim that this one pins the whole render, and that claim would be false: a
		// reintroduced csrfField, or any other stray bind, would pass every assertion above (#155).
		assert.Len(t, bound, 7, "the consent render binds exactly these seven keys and nothing else")
		pageRenderer.AssertExpectations(t)
	})

	// state supplied empty and state absent are different requests, and the difference has to
	// survive the consent hop: the hidden field is emitted on presence, so an RP that sent nothing
	// does not get "state=" invented for it on the way back (#109 decision 16).
	t.Run("Hintless GET distinguishes an empty state from an absent one", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			target  string
			value   string
			present bool
		}{
			{"supplied empty", "/auth/logout?state=", "", true},
			{"absent", "/auth/logout", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

				req, _ := http.NewRequest("GET", tc.target, nil)
				rr := httptest.NewRecorder()
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))

				var bound map[string]interface{}
				pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
					mock.MatchedBy(func(data map[string]interface{}) bool {
						bound = data
						return true
					})).Return(nil)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, tc.present, bound["statePresent"])
				assert.Equal(t, tc.value, bound["state"])
			})
		}
	})

	// The global locale middleware reads the query only, so a GET's ui_locales already reaches it.
	// This case exists to pin that the handler's own refinement does not undo that, and it is the
	// half of decision 17 the POST case below completes.
	t.Run("Hintless GET honours ui_locales", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req, _ := http.NewRequest("GET", "/auth/logout?ui_locales=pt-BR", nil)
		rr := httptest.NewRecorder()
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))

		pageRenderer.On("RenderTemplate", rr, mock.MatchedBy(func(rendered *http.Request) bool {
			return i18n.T(rendered.Context(), "logout_consent.title") == "Sair"
		}), "/layouts/auth_layout.html", "/logout_consent.html", mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
	})

	// Item 1, the defect this issue is named for, at the seam where it is visible.
	// post_logout_redirect_uri is OPTIONAL, and the check that treated it as required returned before
	// both the database teardown and the cookie wipe, so the most ordinary conforming request in the
	// specification rendered an error page and left the End-User signed in.
	t.Run("A confirmed hint with no post_logout_redirect_uri still logs the user out", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{"id_token_hint": {hintedToken}}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		mockSession := expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["redirectDeclined"] == false
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"))
		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		httpSession.AssertExpectations(t)
	})

	// The ordinary success, and the two parameters it turns on: state reaches the RP byte-identical
	// through url.Values rather than concatenation, and sid does not reach it at all. RP-Initiated
	// Logout 1.0 defines exactly one parameter on the way back, and sid belongs to Front-Channel
	// Logout, a different endpoint travelling the other way (decisions 5 and 16).
	t.Run("A confirmed hint tears down per client and redirects", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {"aB+cd/efgh==#&x=1"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		mockSession := expectCookieWipedBeforeSave(t, httpSession)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, hintedRegisteredURI, location.Scheme+"://"+location.Host+location.Path)
		assert.Equal(t, []string{"aB+cd/efgh==#&x=1"}, location.Query()["state"],
			"exactly one state, byte-identical to what the RP sent")
		assert.Empty(t, location.Query().Get("sid"),
			"sid is not a parameter RP-initiated logout defines, decision 5")
		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		httpSession.AssertExpectations(t)
	})

	// A self-registered client loses the hintless redirect, and earns a hinted redirect only when
	// the browser is signed in to the live session the confirmed hint names (#682, #948 decision 4).
	t.Run("A confirmed hint redirects to a self-registered client", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {hintedRegisteredURI},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		client.CreatedViaDCR = true
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		mockSession := expectCookieWipedBeforeSave(t, httpSession)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, hintedRegisteredURI, location.Scheme+"://"+location.Host+location.Path)
		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		httpSession.AssertExpectations(t)
	})

	// The GET half of the self-registered refusal, whose POST half is a row of TestHandleLogoutPost's
	// declined table: a hintless GET asks, and the redirect can only follow the confirming POST.
	t.Run("A hintless GET naming a self-registered client asks rather than redirecting", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"client_id":                {"dcr_client"},
			"post_logout_redirect_uri": {"https://evil.example/landing"},
		}, "test-session")
		rr := httptest.NewRecorder()

		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		httpSession.AssertExpectations(t)
	})

	// The confirmed half of "whether a redirect can be honoured is a question about the response". The
	// hintless half of this property has its own table above; this row is what says the hinted path
	// answers it the same way rather than returning before the teardown as all seven of its error
	// paths used to.
	t.Run("A confirmed hint whose target is unregistered is declined, and the logout still happens", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {"https://example.com/somewhere-else"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		stubRedirectURIs(database, client, "https://example.com/callback")
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		mockSession := expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["redirectDeclined"] == true
			})).Return(nil)

		logs := logtest.CaptureSlog(t)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"), "a declined target must never become a redirect")
		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)

		// Today's record, which names the client and never the requested URI: that is unbounded
		// caller input (#122). Only a URI that is one of the client's redirect URIs is logged, in
		// the case below.
		var refusals []logtest.CapturedRecord
		for _, record := range logs.Records() {
			if record.Message == "post_logout_redirect_uri is not registered for this client, not redirecting" {
				refusals = append(refusals, record)
			}
			for key, value := range record.Attrs {
				assert.NotContains(t, fmt.Sprint(value), "somewhere-else", "attribute %q names the requested target", key)
			}
		}
		require.Len(t, refusals, 1, "one record says why the redirect was declined")
		assert.Equal(t, slog.LevelWarn, refusals[0].Level)
		assert.Equal(t, hintedClientID, refusals[0].Attrs["client_identifier"])
	})

	// #147 decisions 1 and 9. The redirect URIs no longer count for sign-out, so a target that is one
	// of them is refused like any other, with no redirect. It is the one refusal the old rule would
	// have honored, so its record says exactly that, naming the client and the URI: each such record
	// is one address an operator adds to that client's Sign-out redirect URIs tab. The URI is logged
	// because it equals a registered value, not because the caller sent it.
	t.Run("A confirmed hint whose target is a redirect URI but not a sign-out redirect URI is declined, and says so", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {"https://example.com/callback"},
			"state":                    {"abc"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		stubRedirectURIs(database, client, "https://example.com/other", "https://example.com/callback")
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		mockSession := expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["redirectDeclined"] == true
			})).Return(nil)

		logs := logtest.CaptureSlog(t)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"), "a redirect URI is not a sign-out redirect URI")
		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		database.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)

		var refusals []logtest.CapturedRecord
		for _, record := range logs.Records() {
			assert.NotEqual(t, "post_logout_redirect_uri is not registered for this client, not redirecting", record.Message,
				"the redirect URI case has its own record, not today's as well")
			if record.Message == "post_logout_redirect_uri is a redirect URI of the client but not one of its sign-out redirect URIs, not redirecting" {
				refusals = append(refusals, record)
			}
		}
		require.Len(t, refusals, 1, "one record names the address to add")
		assert.Equal(t, slog.LevelWarn, refusals[0].Level)
		assert.Equal(t, map[string]any{
			"client_identifier":        hintedClientID,
			"post_logout_redirect_uri": "https://example.com/callback",
		}, refusals[0].Attrs)
	})

	// A registered query carrying state is kept when the request sends none (#146), and the list
	// that registers it is now the sign-out list, where a query is allowed, state included (#147).
	t.Run("A confirmed hint keeps a registered state query when none is sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {"https://app.example/bye?state=fixed"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubSignOutRedirectURI(database, client, "https://app.example/bye?state=fixed")
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)
		expectCookieWipedBeforeSave(t, httpSession)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "https://app.example/bye?state=fixed", rr.Header().Get("Location"))
		database.AssertExpectations(t)
	})

	// Divergence C, which is by design rather than a defect: an RP may end a session with a hint alone
	// and no cookie in play, which is what makes RP-initiated logout work from a relying party that
	// cannot reach the End-User's browser session. The hint's own sid then names the session, the
	// teardown is still scoped to the client the hint is signed over, and the browser's own session
	// is left untouched (#948 decision 3).
	t.Run("A confirmed hint with no browser session tears down the session its sid names", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{"id_token_hint": {hintedToken}}, "")
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	// Decision 14, at the seam where the consequence is visible rather than the classification. The
	// admin console mints a 60-second hint, so an operator who pauses on the way through arrives here
	// with an expired one; the spec says to accept it while the session it names is still alive, and
	// what that has to buy is the same per-client teardown and the same redirect a fresh hint gets.
	t.Run("An expired hint whose session is still live is honoured in full", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {"abc"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		claims := hintedClaims()
		claims["exp"] = float64(time.Now().UTC().Add(-1 * time.Minute).Unix())

		client := stubConfirmedHint(database, tokenParser, claims)
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		// The tolerance lookup and the teardown read the same row through the same call, which is one
		// of the reasons a database fault there propagates rather than being read as "no such session".
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)

		expectCookieWipedBeforeSave(t, httpSession)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, "abc", mustParseURL(t, rr.Header().Get("Location")).Query().Get("state"))
		database.AssertExpectations(t)
	})

	// A classification failure rather than a rejection, which the classifier reserves for the lookups
	// that decide whether the hint's session may be trusted. A database fault there has a different
	// answer from a row that is not there: reading it as "no such session" would decide whether the
	// hint is honoured on the database's health, and silently widen the teardown at the same time.
	t.Run("A database fault while judging an expired hint is a 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{"id_token_hint": {hintedToken}}, hintedSessionID)
		rr := httptest.NewRecorder()

		claims := hintedClaims()
		claims["exp"] = float64(time.Now().UTC().Add(-1 * time.Minute).Unix())

		stubConfirmedHint(database, tokenParser, claims)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, hintedSessionID).
			Return(nil, errors.New("the database is on fire"))

		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything,
			mock.MatchedBy(func(err error) bool { return err.Error() == "the database is on fire" })).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})

	// Decision 15, and the case §5 warns can pass for the wrong reason. The client_id here names a
	// DIFFERENT client from the aud the hint is signed over, which rejects the hint, and a rejected
	// hint earns no redirect however good that client_id looks. The target supplied is one this
	// server would accept from a hintless request, so the case fails for the reason it names rather
	// than because the URI was unregistered.
	//
	// What makes the redirect impossible is that client_id does not survive the consent hop: the
	// confirming POST is hintless by design, so a client_id carried forward would authorize the
	// target and the detected error would become a redirect after all. The request carries
	// client_id=another_client, so a consent render that read it would bind that value, and the
	// empty clientId asserted below is what shows it was not read.
	t.Run("A rejected hint reaches the consent page without its client_id", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequest(t, http.MethodGet, url.Values{
			"id_token_hint":            {hintedToken},
			"client_id":                {"another_client"},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {"abc"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
			Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)

		var bound map[string]interface{}
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				bound = data
				return true
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Contains(t, bound, "clientId")
		assert.Empty(t, bound["clientId"],
			"a rejected hint's client_id must not survive the consent hop, or it authorizes the redirect decision 15 denies")
		assert.Equal(t, hintedRegisteredURI, bound["postLogoutRedirectUri"],
			"the target still travels, so the signed-out page can say a return was attempted and refused")
		assert.Equal(t, "abc", bound["state"])
		assert.Equal(t, "/auth/logout/declined", bound["declineHref"],
			"with no ui_locales, and the rejected hint's client_id dropped, the declining control leads to the bare declined page, carrying none of the request (#152, #812)")
		database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})
}

// The page a decline lands on when there is no history to go back to, or no script to go back
// with (#152). It reads no session and writes nothing, which the mocks with no expectations hold:
// the handler takes no store and no database at all, so the one thing to pin is which template it
// renders and in which language.
func TestHandleLogoutDeclinedGet(t *testing.T) {
	t.Run("Renders the declined page", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		handler := HandleLogoutDeclinedGet(pageRenderer)

		req := httptest.NewRequest(http.MethodGet, "/auth/logout/declined", nil)
		rr := httptest.NewRecorder()

		pageRenderer.On("RenderTemplate", rr, mock.MatchedBy(func(rendered *http.Request) bool {
			return i18n.T(rendered.Context(), "logout_declined.title") == "Still signed in"
		}), "/layouts/auth_layout.html", "/logout_declined.html", mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		pageRenderer.AssertExpectations(t)
	})

	t.Run("Renders it in the language ui_locales asks for", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		handler := HandleLogoutDeclinedGet(pageRenderer)

		req := httptest.NewRequest(http.MethodGet, "/auth/logout/declined?ui_locales=pt-BR", nil)
		rr := httptest.NewRecorder()

		pageRenderer.On("RenderTemplate", rr, mock.MatchedBy(func(rendered *http.Request) bool {
			return i18n.T(rendered.Context(), "logout_declined.title") == "Sessão mantida"
		}), "/layouts/auth_layout.html", "/logout_declined.html", mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		pageRenderer.AssertExpectations(t)
	})

	// client_id is read for the page's brand alone (#812 decision 5): the page is drawn for that
	// client, and with none for no client, so in the default brand.
	for _, tc := range []struct {
		name   string
		target string
		want   string
	}{
		{"Is drawn for the client client_id names", "/auth/logout/declined?client_id=brand_client", "brand_client"},
		{"Is drawn for no client without client_id", "/auth/logout/declined", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			handler := HandleLogoutDeclinedGet(pageRenderer)

			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req = req.WithContext(reqctx.WithPageClient(req.Context(), &reqctx.PageClient{}))
			rr := httptest.NewRecorder()

			drawnFor := "unset"
			pageRenderer.On("RenderTemplate", rr, mock.MatchedBy(func(rendered *http.Request) bool {
				drawnFor = reqctx.PageClientIdentifier(rendered.Context())
				return true
			}), "/layouts/auth_layout.html", "/logout_declined.html", mock.Anything).Return(nil)

			handler.ServeHTTP(rr, req)

			assert.Equal(t, tc.want, drawnFor)
			pageRenderer.AssertExpectations(t)
		})
	}

	t.Run("A render failure is the 500 page", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		handler := HandleLogoutDeclinedGet(pageRenderer)

		req := httptest.NewRequest(http.MethodGet, "/auth/logout/declined", nil)
		rr := httptest.NewRecorder()

		renderErr := errors.New("template failure")
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logout_declined.html",
			mock.Anything).Return(renderErr)
		pageRenderer.On("InternalServerError", rr, mock.Anything, renderErr).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
	})
}

func TestIsEncryptedIDTokenHint(t *testing.T) {
	tests := []struct {
		name string
		hint string
		want bool
	}{
		{"compact JWE (5 segments)", "a.b.c.d.e", true},
		{"compact JWS (3 segments)", "a.b.c", false},
		{"plain string", "not-a-token", false},
		{"empty", "", false},
		{"too many segments", "a.b.c.d.e.f", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isEncryptedIDTokenHint(tt.hint); got != tt.want {
				t.Errorf("isEncryptedIDTokenHint(%q) = %v, want %v", tt.hint, got, tt.want)
			}
		})
	}
}

func TestDecryptIDTokenHint(t *testing.T) {

	t.Run("Successful decryption", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		clientSecret := "test_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)
		client := &record.Client{ClientSecretEncrypted: clientSecretEncrypted}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)

		innerToken := "test_token"
		jwe, err := idtokenhint.Encrypt(innerToken, clientSecret)
		require.NoError(t, err)

		result, err := decryptIDTokenHint(context.Background(), jwe, "test_client", database, testDataCipher)

		require.NoError(t, err)
		assert.Equal(t, innerToken, result)
	})

	t.Run("Invalid client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		logs := logtest.CaptureSlog(t)

		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "invalid_client").Return(nil, nil)

		_, err := decryptIDTokenHint(context.Background(), "a.b.c.d.e", "invalid_client", database, testDataCipher)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "client_id names no client")

		// Warn, where this used to be Error. A client_id naming no client is a request refused
		// and handled: the caller falls back to a hintless logout and the End-User is still
		// signed out. Nothing here is the server failing at something it can do (#320 decision 5).
		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, slog.LevelWarn, records[0].Level)
		assert.Equal(t, "invalid_client", records[0].Attrs["client_identifier"],
			"the identifier that resolved to nothing, under the name decision 3 fixed for it")
	})

	t.Run("Not a valid JWE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		clientSecret := "test_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)
		client := &record.Client{ClientSecretEncrypted: clientSecretEncrypted}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)

		logs := logtest.CaptureSlog(t)

		_, err := decryptIDTokenHint(context.Background(), "not.a.valid.jwe.token", "test_client", database, testDataCipher)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to decrypt the id_token_hint")

		// Warn for the same reason as the no-client case above: the hint is a value the relying
		// party chose, and one this server cannot open is refused rather than failed on.
		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, slog.LevelWarn, records[0].Level)
		require.Implements(t, (*error)(nil), records[0].Attrs["error"],
			"the failure goes in as the error itself, so its stack reaches the log under both formats")
	})

	t.Run("Decryption failure (wrong key)", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		clientSecret := "test_secret"
		clientSecretEncrypted, _ := testDataCipher.Encrypt(clientSecret)
		client := &record.Client{ClientSecretEncrypted: clientSecretEncrypted}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)

		// Encrypted with a different secret than the client's.
		jwe, err := idtokenhint.Encrypt("test_token", "a-different-secret")
		require.NoError(t, err)

		_, err = decryptIDTokenHint(context.Background(), jwe, "test_client", database, testDataCipher)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to decrypt the id_token_hint")
	})
}

// TestHandleExistingSessionOnLogout covers the per-client teardown a confirmed id_token_hint earns.
//
// The sid guard this function used to open with is gone, and so is the subtest that pinned it:
// whether the hint names the browser's session is part of whether the hint can be confirmed at all,
// and classifyIDTokenHint owns that with an exhaustive table. Deciding it here meant returning an
// error the caller turned into a 500, which is what a user whose session had merely been reaped or
// replaced saw (#109 decision 11).
// logoutTestSettings is the settings a teardown judges a session's liveness by and takes the logout
// tokens' iss from.
var logoutTestSettings = &record.Settings{
	Issuer:                          "https://logout-issuer.example",
	UserSessionIdleTimeoutInSeconds: 7200,
	UserSessionMaxLifetimeInSeconds: 86400,
}

// clientPartTx is the transaction a hinted sign-out ends an app's part of the session in.
var clientPartTx = &sql.Tx{}

// expectClientPartEnd stubs what a hinted sign-out reads under the session's row, in its own
// transaction: the row, held, and the session's apps as committed, here committed. Those apps, not
// the session as read before the transaction, decide whether the session goes too.
func expectClientPartEnd(database *datamocks.Database, sessionIdentifier string, userSession *record.UserSession,
	committed []record.UserSessionClient) {
	datamocks.ExpectRunInTransaction(database, clientPartTx)
	database.On("AcquireUserSessionRow", mock.Anything, clientPartTx, sessionIdentifier).Return(true, nil)
	database.On("GetCommittedUserSessionClients", mock.Anything, clientPartTx, userSession.ID).Return(committed, nil)
}

// expectSignOutSweep stubs the revocation a hinted sign-out makes on the same transaction once the
// app's part ended (#135 decision 9): the app's codes from the session not yet redeemed, and its
// session-bound refresh tokens from it, each family recorded before its tokens are flipped.
func expectSignOutSweep(database *datamocks.Database, sessionIdentifier string, clientID int64, codes int64,
	tokens ...*record.RefreshToken) {
	database.On("RevokeUnusedCodesBySessionIdentifierAndClientID", mock.Anything, clientPartTx, sessionIdentifier, clientID).
		Return(codes, nil).Once()
	database.On("GetSessionBoundRefreshTokensBySessionIdentifierAndClientID", mock.Anything, clientPartTx,
		sessionIdentifier, clientID).Return(tokens, nil).Once()
	for _, rt := range tokens {
		database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, clientPartTx, rt.FirstRefreshTokenJTI,
			revocation.ReasonClientSignedOut).Return(true, nil).Once()
		database.On("MarkRefreshTokenAsRevoked", mock.Anything, clientPartTx, rt.ID).Return(true, nil).Once()
	}
}

func TestHandleExistingSessionOnLogout(t *testing.T) {

	// Item 4. A database error and a session that is simply not there used to be one branch returning
	// a variable that was sometimes nil to mean both, so a failing lookup completed the logout as
	// though there had been nothing to tear down. They have different answers and both are pinned.
	t.Run("The session lookup fails", func(t *testing.T) {
		r := &http.Request{}
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").
			Return(nil, errors.New("lookup exploded"))

		err := handleExistingSessionOnLogout(r, logoutTestSettings, hintClassification{sessionIdentifier: "test-session", client: &record.Client{}}, database, auditLogger, &recordingLogoutTokens{})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "lookup exploded")
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Session not found", func(t *testing.T) {
		r := &http.Request{}
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(nil, nil)

		err := handleExistingSessionOnLogout(r, logoutTestSettings, hintClassification{sessionIdentifier: "test-session", client: &record.Client{}}, database, auditLogger, &recordingLogoutTokens{})

		require.NoError(t, err, "a session that is not there is nothing to tear down, not a failure")
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// Another client on the session means the row survives, for the other client. The departing
	// client's session-bound grants from the session are revoked all the same, and recorded beside
	// its removal (#135 decision 9, which changed what #129 pinned).
	t.Run("Delete user session client", func(t *testing.T) {
		r := &http.Request{}
		sessionIdentifier := "test-session"
		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		userSession := &record.UserSession{
			ID:                1,
			UserID:            123,
			SessionIdentifier: sessionIdentifier,
			Clients: []record.UserSessionClient{
				{
					ID: 1,
					Client: record.Client{
						ID:               41,
						ClientIdentifier: "test-client",
					},
				},
				{
					ID: 2,
					Client: record.Client{
						ClientIdentifier: "other-client",
					},
				},
			},
		}

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		expectClientPartEnd(database, sessionIdentifier, userSession, userSession.Clients)
		database.On("DeleteUserSessionClient", mock.Anything, clientPartTx, int64(1)).Return(nil)
		// We don't expect DeleteUserSession to be called in this case
		expectSignOutSweep(database, sessionIdentifier, 41, 1,
			&record.RefreshToken{ID: 9, RefreshTokenJTI: "rt-session-bound", FirstRefreshTokenJTI: "fam-1"})

		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSessionClient, mock.Anything).Return()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedSignOutGrants, map[string]interface{}{
			"user_id":                    int64(123),
			"client_id":                  int64(41),
			"user_session_id":            int64(1),
			"session_identifier":         sessionIdentifier,
			"logged_in_user":             "",
			"revoked_code_count":         int64(1),
			"revoked_refresh_token_jtis": []string{"rt-session-bound"},
		}).Return().Once()

		err := handleExistingSessionOnLogout(r, logoutTestSettings, hintClassification{sessionIdentifier: sessionIdentifier, client: client}, database, auditLogger, &recordingLogoutTokens{})

		require.NoError(t, err)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		// The session row stays, so nothing records it as deleted.
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything)
	})

	// The last client gone, the session goes with it, and is recorded as every other deletion of
	// one is: deleted_user_session with the reason the sign-out without a hint gives (#564).
	t.Run("Delete entire user session", func(t *testing.T) {
		r := &http.Request{}
		sessionIdentifier := "test-session"
		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		userSession := &record.UserSession{
			ID:     1,
			UserID: 123,
			Clients: []record.UserSessionClient{
				{
					ID: 1,
					Client: record.Client{
						ClientIdentifier: "test-client",
					},
				},
			},
		}

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		expectClientPartEnd(database, sessionIdentifier, userSession, userSession.Clients)
		database.On("DeleteUserSessionClient", mock.Anything, clientPartTx, int64(1)).Return(nil)
		database.On("DeleteUserSession", mock.Anything, clientPartTx, int64(1)).Return(nil)
		expectSignOutSweep(database, sessionIdentifier, 0, 0)

		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSessionClient, mock.Anything).Return()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedSignOutGrants, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, map[string]interface{}{
			"user_session_id": int64(1),
			"user_id":         int64(123),
			"logged_in_user":  "",
			"reason":          audit.DeletedUserSessionSignedOut,
		}).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.Anything).Return()

		err := handleExistingSessionOnLogout(r, logoutTestSettings, hintClassification{sessionIdentifier: sessionIdentifier, client: client}, database, auditLogger, &recordingLogoutTokens{})

		require.NoError(t, err)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Client not found in user session", func(t *testing.T) {
		r := &http.Request{}
		sessionIdentifier := "test-session"
		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		userSession := &record.UserSession{
			ID:     1,
			UserID: 123,
			Clients: []record.UserSessionClient{
				{
					ID: 1,
					Client: record.Client{
						ClientIdentifier: "other-client",
					},
				},
			},
		}

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
		expectClientPartEnd(database, sessionIdentifier, userSession, userSession.Clients)

		err := handleExistingSessionOnLogout(r, logoutTestSettings, hintClassification{sessionIdentifier: sessionIdentifier, client: client}, database, auditLogger, &recordingLogoutTokens{})

		require.NoError(t, err) // The function should not return an error if the client is not found in the session
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// The session's last app, as read before the transaction, is not its last under the session's
	// row when a sign-in bound another app in between. The session stays, with that app's row: its
	// part did not end, and deleting the session would cascade its row away untold.
	t.Run("An app that joined before the session's row was taken keeps the session", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}

		hinted := record.UserSessionClient{ID: 1, Client: record.Client{ID: 41, ClientIdentifier: "test-client"}}
		joined := record.UserSessionClient{ID: 2, Client: record.Client{ID: 42, ClientIdentifier: "joined-client",
			BackchannelLogoutURI: "https://joined.example/bcl"}}
		readBefore := &record.UserSession{ID: 1, UserID: 123, Clients: []record.UserSessionClient{hinted}}

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(readBefore, nil)
		expectClientPartEnd(database, "test-session", readBefore, []record.UserSessionClient{hinted, joined})
		database.On("DeleteUserSessionClient", mock.Anything, clientPartTx, int64(1)).Return(nil)
		expectSignOutSweep(database, "test-session", 41, 0)
		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSessionClient, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedSignOutGrants, mock.Anything).Return().Once()

		err := handleExistingSessionOnLogout(&http.Request{}, logoutTestSettings, hintClassification{
			sessionIdentifier: "test-session",
			client:            &record.Client{ClientIdentifier: "test-client"},
			subject:           "hint-subject",
		}, database, auditLogger, logoutTokens)

		require.NoError(t, err)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventLogout, mock.Anything)
		assert.Empty(t, logoutTokens.sent, "the app that joined is told nothing: its part did not end")
	})

	// A session another request ended between the read and the transaction is held by nothing: that
	// end deleted it and told its apps, so this one deletes, records and tells nothing.
	t.Run("A session ended before its row was taken is nothing to end", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}

		readBefore := &record.UserSession{ID: 1, UserID: 123, Clients: []record.UserSessionClient{
			{ID: 1, Client: record.Client{ID: 41, ClientIdentifier: "test-client", BackchannelLogoutURI: "https://app.example/bcl"}},
		}}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(readBefore, nil)
		datamocks.ExpectRunInTransaction(database, clientPartTx)
		database.On("AcquireUserSessionRow", mock.Anything, clientPartTx, "test-session").Return(false, nil)

		err := handleExistingSessionOnLogout(&http.Request{}, logoutTestSettings, hintClassification{
			sessionIdentifier: "test-session",
			client:            &record.Client{ClientIdentifier: "test-client"},
			subject:           "hint-subject",
		}, database, auditLogger, logoutTokens)

		require.NoError(t, err)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		assert.Empty(t, logoutTokens.sent)
	})

	// #784 decision 2: the app whose part of a live session ended is told, with a token naming the
	// hint's user and the session; the other app on the session, URI and all, is not. An expired
	// session tells nobody (decision 1).
	hintedSession := func(started time.Time, lastAccessed time.Time) *record.UserSession {
		return &record.UserSession{
			ID:                1,
			UserID:            123,
			SessionIdentifier: "test-session",
			Started:           started,
			LastAccessed:      lastAccessed,
			Clients: []record.UserSessionClient{
				{ID: 1, Client: record.Client{ID: 41, ClientIdentifier: "test-client",
					BackchannelLogoutURI: "https://app.example/bcl?tenant=1"}},
				{ID: 2, Client: record.Client{ID: 42, ClientIdentifier: "other-client",
					BackchannelLogoutURI: "https://other.example/bcl"}},
			},
		}
	}
	now := time.Now().UTC()
	for _, tc := range []struct {
		name    string
		session *record.UserSession
		told    [][]backchannel.Delivery
	}{
		{
			name:    "A live session tells the app whose part ended, and only it",
			session: hintedSession(now.Add(-time.Hour), now.Add(-time.Minute)),
			told: [][]backchannel.Delivery{{{
				ClientID:          41,
				ClientIdentifier:  "test-client",
				URI:               "https://app.example/bcl?tenant=1",
				UserID:            123,
				Subject:           "hint-subject",
				SessionIdentifier: "test-session",
			}}},
		},
		{
			name:    "A session past its idle timeout tells nobody",
			session: hintedSession(now.Add(-3*time.Hour), now.Add(-7201*time.Second)),
		},
		{
			name:    "A session past its maximum lifetime tells nobody",
			session: hintedSession(now.Add(-86401*time.Second), now.Add(-time.Minute)),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(tc.session, nil)
			expectClientPartEnd(database, "test-session", tc.session, tc.session.Clients)
			database.On("DeleteUserSessionClient", mock.Anything, clientPartTx, int64(1)).Return(nil)
			expectSignOutSweep(database, "test-session", 41, 0)
			auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSessionClient, mock.Anything).Return()
			auditLogger.On("Log", mock.Anything, audit.EventRevokedSignOutGrants, mock.Anything).Return()

			err := handleExistingSessionOnLogout(&http.Request{}, logoutTestSettings, hintClassification{
				sessionIdentifier: "test-session",
				client:            &record.Client{ClientIdentifier: "test-client"},
				subject:           "hint-subject",
			}, database, auditLogger, logoutTokens)

			require.NoError(t, err)
			assert.Equal(t, tc.told, logoutTokens.sent)
		})
	}
}

// The fixtures the hinted pipeline's cases share. A confirmed hint is one classifyIDTokenHint
// accepts, and seam 2 owns the exhaustive table of what makes it accept or refuse one, so the cases
// here need exactly one confirmed hint and one rejected one and say which they are using.
const (
	hintedIssuer        = "https://hinted-issuer.example"
	hintedClientID      = "hinted_client"
	hintedSessionID     = "hinted-session"
	hintedSubject       = "the-user"
	hintedToken         = "a.signed.hint"
	hintedRegisteredURI = "https://example.com/out"
	// The user hintedSubject names, and the owner of the session hintedSessionID names. One constant
	// for both, because the classifier now compares them: a fixture that left the session's UserID
	// unrelated to the hint's sub would make the ownership gate refuse every case here, and one that
	// left it zero would satisfy the gate without either value meaning anything.
	hintedUserID int64 = 123
)

// hintedClaims is the claim set of a hint that validates. Every numeric claim is a float64 because
// claims arrive through encoding/json inside jwt.MapClaims, and IntClaim refuses anything else, so
// writing them as int would make the fixture unlike any real token.
func hintedClaims() map[string]interface{} {
	now := time.Now().UTC()
	return map[string]interface{}{
		"iss": hintedIssuer,
		"sub": hintedSubject,
		"iat": float64(now.Add(-2 * time.Minute).Unix()),
		"exp": float64(now.Add(2 * time.Minute).Unix()),
		"aud": hintedClientID,
		"sid": hintedSessionID,
	}
}

// hintedRequest builds a request for the hinted pipeline, carrying form in the query of a GET or the
// urlencoded body of a POST, which is where the handler reads every parameter from.
//
// sessionIdentifier empty means the session-identifier middleware attached nothing, which it does
// whenever the cookie names no live row.
func hintedRequest(t *testing.T, method string, form url.Values, sessionIdentifier string) *http.Request {
	t.Helper()

	var req *http.Request
	var err error
	if method == http.MethodPost {
		req, err = http.NewRequest(method, "/auth/logout", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req, err = http.NewRequest(method, "/auth/logout?"+form.Encode(), nil)
		require.NoError(t, err)
	}

	ctx := reqctx.WithSettings(req.Context(), &record.Settings{
		Issuer:                          hintedIssuer,
		UserSessionIdleTimeoutInSeconds: 7200,
		UserSessionMaxLifetimeInSeconds: 86400,
	})
	if len(sessionIdentifier) > 0 {
		ctx = reqctx.WithSessionIdentifier(ctx, sessionIdentifier)
	}
	return req.WithContext(ctx)
}

// stubConfirmedHint wires everything classifyIDTokenHint reads for a hint that validates, given a
// request carrying id_token_hint=hintedToken and no client_id, and returns the client its aud names. That client pointer is the one the teardown then compares against the
// session's clients, so the cases must not build a second one.
//
// The literal false on the parse is decision 14's whole mechanism: claims validation is off, and the
// classifier checks exp by hand so it can tolerate a past one while the session lives.
//
// The user behind the hint's sub is Maybe(), because the ownership gate is reached only when the
// session lookup produced a row and one case here makes that lookup fail. What the gate does is seam
// 7's to prove, in the classifier's own table; these cases exist for what a confirmed or a rejected
// hint causes downstream, and they need the gate to pass rather than to be observed (#133).
func stubConfirmedHint(
	database *datamocks.Database,
	tokenParser *handlersmocks.TokenParser,
	claims map[string]interface{},
) *record.Client {
	client := &record.Client{ID: 11, ClientIdentifier: hintedClientID}

	tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
		Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: claims}, nil)
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, hintedClientID).Return(client, nil)
	database.On("GetUserBySubject", mock.Anything, mock.Anything, hintedSubject).
		Return(&record.User{ID: hintedUserID}, nil).Maybe()

	return client
}

// stubSignOutRedirectURI gives the client one sign-out redirect URI, which is the set a post-logout
// target is matched against exactly (#147 decision 1).
func stubSignOutRedirectURI(database *datamocks.Database, client *record.Client, uri string) {
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
		args.Get(2).(*record.Client).PostLogoutRedirectURIs = []record.PostLogoutRedirectURI{{URI: uri}}
	}).Return(nil)
}

// stubRedirectURIs gives the client its redirect URIs, which a refused target is looked up in only
// to say whether it is one of them (#147 decision 9). Mandatory, so a case that stubs it proves the
// refusal read them, and a case that doesn't proves an honored sign-out never does.
func stubRedirectURIs(database *datamocks.Database, client *record.Client, uris ...string) {
	database.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
		loaded := []record.RedirectURI{}
		for _, uri := range uris {
			loaded = append(loaded, record.RedirectURI{URI: uri})
		}
		args.Get(2).(*record.Client).RedirectURIs = loaded
	}).Return(nil)
}

// stubPerClientTeardown wires the reads and writes the per-client teardown performs on a session whose
// only client is the one logging out, which is the shape that also deletes the session row.
//
// Per-client is what the assertions in the cases are really about: the hint's SIGNED aud scopes the
// teardown, and an unauthenticated client_id never does.
// loggedInUserIsPresentAndEmpty holds the shape of a logout audit payload's actor key: present,
// and empty. /auth/logout carries no bearer token -- authHeaderToContext is mounted on /userinfo
// and the /api/ groups and nowhere else -- so there is no caller identity for these four rows to
// record, and "" is what they carried before #385 deleted the session accessor that produced it.
//
// Present matters as much as empty. AuditLogResponse.Details is the marshalled map, returned
// verbatim by GET /api/v1/admin/audit-logs, so dropping the key would be a change a consumer of
// that endpoint can see. A bare == "" comparison would pass on an absent key too, which is why
// this reads the second return value.
func loggedInUserIsPresentAndEmpty(details map[string]interface{}) bool {
	v, ok := details["logged_in_user"]
	return ok && v == ""
}

func stubPerClientTeardown(
	database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger,
	client *record.Client,
	sessionIdentifier string,
) {
	now := time.Now().UTC()
	userSession := &record.UserSession{
		ID: 42,
		// The hint's own subject, corrected from a bare 123 that matched nothing. This one expectation
		// serves two calls now, the classifier's ownership lookup and the teardown's, so a session
		// owned by somebody else would refuse the hint before the teardown ran at all (#133).
		UserID:       hintedUserID,
		Started:      now.Add(-10 * time.Minute),
		LastAccessed: now.Add(-1 * time.Minute),
		Clients:      []record.UserSessionClient{{ID: 7, ClientID: client.ID, Client: *client}},
	}

	database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sessionIdentifier).Return(userSession, nil)
	expectClientPartEnd(database, sessionIdentifier, userSession, userSession.Clients)
	database.On("DeleteUserSessionClient", mock.Anything, clientPartTx, int64(7)).Return(nil)
	database.On("DeleteUserSession", mock.Anything, clientPartTx, int64(42)).Return(nil)
	expectSignOutSweep(database, sessionIdentifier, client.ID, 0)

	auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSessionClient, mock.Anything).Return()
	auditLogger.On("Log", mock.Anything, audit.EventRevokedSignOutGrants, mock.Anything).Return()
	auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, map[string]interface{}{
		"user_session_id": int64(42),
		"user_id":         hintedUserID,
		"logged_in_user":  "",
		"reason":          audit.DeletedUserSessionSignedOut,
	}).Return()
	auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.Anything).Return()
}

// mustParseURL fails the test rather than returning a zero URL, so an assertion on a malformed
// Location says so instead of silently comparing empty strings.
func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	assert.NoError(t, err)
	return parsed
}

// logoutPostRequest builds a hintless POST the way the consent form submits one: a real
// urlencoded body, which is where the handler reads every parameter from.
func logoutPostRequest(t *testing.T, form url.Values) *http.Request {
	t.Helper()
	req, err := http.NewRequest("POST", "/auth/logout", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
}

// withSessionIdentifier puts the identifier the session-identifier middleware would have attached,
// which it does only when the cookie's session still resolves to a live row.
func withSessionIdentifier(req *http.Request, sessionIdentifier string) *http.Request {
	return req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
}

// expectCookieWipedBeforeSave stubs the session store for a request that reaches the terminal
// response, and pins the ordering the wipe depends on: the session must already be empty at the
// moment it is serialized.
//
// Two things make this the only assertion that works, and both were demonstrated by mutation rather
// than reasoned about. The wipe replaces the map on the session in place, so reading the same pointer
// after the handler returns cannot tell a wipe that ran before the save from one that ran after it,
// and moving it after the save leaves such a check green. And seeding the session non-empty is what
// makes an omitted wipe fail at all, so a case that starts from an empty map proves nothing on this
// axis whatever it asserts afterwards.
//
// The invariant is unconditional and belongs on every branch: the cookie IS the OP session, so a
// response that writes it back still carrying the session identifier leaves the End-User signed in
// at the OP immediately after asking to be signed out. It matters most on the redirect branch, where
// the browser goes straight back to a relying party (#109).
func expectCookieWipedBeforeSave(t *testing.T, httpSession *sessionstoremocks.Store) *sessionstore.Session {
	t.Helper()
	// Options carries what every real store puts there when it builds a session, because
	// the save below is what turns it into a deletion and a session without them is a
	// shape no store produces.
	sess := &sessionstore.Session{
		Values:  map[string]any{"something": "here"},
		Options: &sessionstore.Options{Path: "/"},
	}
	httpSession.On("Get", mock.Anything, sessionkeys.AuthServerSessionName).Return(sess, nil)
	httpSession.On("Save", mock.Anything, mock.Anything, sess).
		Run(func(args mock.Arguments) {
			saved := args.Get(2).(*sessionstore.Session)
			assert.Empty(t, saved.Values,
				"the OP session cookie must be cleared before it is written back")
			// Emptying the values is not a logout against a server-side store: it would
			// write an empty blob into a row that stays alive and stays reachable by the
			// identifier the browser still holds. A negative MaxAge is what makes the save
			// delete the row and expire the cookie (#266).
			assert.Negative(t, saved.Options.MaxAge,
				"logging out must delete the session, not rewrite it empty")
		}).Return(nil)
	return sess
}

// TestHandleLogoutPost covers the hintless half of the endpoint. Reaching the POST binding
// without a hint means the confirming submission of the consent page, so these cases are what a
// user sees after answering "yes".
//
// Every one of them asserts the teardown, whatever the redirect target turned out to be. That is
// the property #109 is about: the parameters used to be validated first and every failure returned
// before both the database teardown and the cookie wipe, so a user who asked to be logged out and
// got an error page was still logged in.
func TestHandleLogoutPost(t *testing.T) {

	t.Run("Deletes the whole session and lands on the signed-out page", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		req := withSessionIdentifier(logoutPostRequest(t, url.Values{}), "test-session")
		rr := httptest.NewRecorder()

		userSession := &record.UserSession{ID: 42, UserID: 123}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(userSession, nil)
		database.On("DeleteUserSession", mock.Anything, mock.Anything, int64(42)).Return(nil)

		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.MatchedBy(func(details map[string]interface{}) bool {
			return len(details) == 4 && details["user_session_id"] == int64(42) && details["user_id"] == int64(123) &&
				loggedInUserIsPresentAndEmpty(details) && details["reason"] == "signed_out"
		})).Return()
		auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.MatchedBy(func(details map[string]interface{}) bool {
			return details["user_id"] == int64(123) &&
				details["session_identifier"] == "test-session" &&
				loggedInUserIsPresentAndEmpty(details)
		})).Return()

		mockSession := expectCookieWipedBeforeSave(t, httpSession)

		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["redirectDeclined"] == false
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
		httpSession.AssertExpectations(t)
	})

	// Decision 4: client_id is the "other means of confirming the legitimacy of the post-logout
	// redirection target" the spec requires when there is no id_token_hint to read a signed aud
	// from. The state here is the one the concatenation this replaced could not carry: "+" decoded
	// to a space, "/" and "=" were left raw, and "#" and "&" truncated it or injected parameters.
	t.Run("client_id plus a registered URI redirects, with exactly one state and no sid", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		req := withSessionIdentifier(logoutPostRequest(t, url.Values{
			"post_logout_redirect_uri": {"https://example.com/out?state=registered&lang=en"},
			"client_id":                {"test_client"},
			"state":                    {"aB+cd/efgh==#&x=1"},
		}), "test-session")
		rr := httptest.NewRecorder()

		// Registered by an administrator, which is what lets client_id vouch for the target. A
		// self-registered client is refused the same request, in the table below.
		client := &record.Client{
			ClientIdentifier: "test_client",
			CreatedViaDCR:    false,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)
		stubSignOutRedirectURI(database, client, "https://example.com/out?state=registered&lang=en")

		userSession := &record.UserSession{ID: 42, UserID: 123}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(userSession, nil)
		database.On("DeleteUserSession", mock.Anything, mock.Anything, int64(42)).Return(nil)

		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()

		// The redirect branch is the one where an omitted or late wipe hides: the browser leaves for
		// the relying party immediately, so nothing else in the response would show that the OP
		// session cookie went back out intact.
		mockSession := expectCookieWipedBeforeSave(t, httpSession)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "https://example.com/out", location.Scheme+"://"+location.Host+location.Path)
		assert.Equal(t, []string{"aB+cd/efgh==#&x=1"}, location.Query()["state"],
			"exactly one state, byte-identical to what the RP sent")
		assert.Equal(t, "en", location.Query().Get("lang"), "the registered query survives")
		assert.Empty(t, location.Query().Get("sid"), "sid is not a parameter RP-initiated logout defines")
		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		database.AssertExpectations(t)
		httpSession.AssertExpectations(t)
	})

	// The loopback exception of RFC 8252 section 7.3 holds at sign-out too: plain http to
	// 127.0.0.1, [::1] or localhost never leaves the machine, so a registered one still earns its
	// redirect while plain http to any other host is declined (#590 decision 2).
	t.Run("A registered plain-http loopback URI still redirects", func(t *testing.T) {
		for _, target := range []string{
			"http://127.0.0.1:8080/out",
			"http://[::1]/out",
			"http://LOCALHOST:3000/out",
		} {
			t.Run(target, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

				req := withSessionIdentifier(logoutPostRequest(t, url.Values{
					"post_logout_redirect_uri": {target},
					"client_id":                {"test_client"},
					"state":                    {"abc"},
				}), "test-session")
				rr := httptest.NewRecorder()

				client := &record.Client{ClientIdentifier: "test_client"}
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)
				stubSignOutRedirectURI(database, client, target)

				userSession := &record.UserSession{ID: 42, UserID: 123}
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(userSession, nil)
				database.On("DeleteUserSession", mock.Anything, mock.Anything, int64(42)).Return(nil)
				auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()
				expectCookieWipedBeforeSave(t, httpSession)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, target+"?state=abc", rr.Header().Get("Location"))
				database.AssertExpectations(t)
			})
		}
	})

	// Every way a target fails to authorize. Each one still tears the session down and lands on the
	// signed-out page with the note, because whether a redirect can be honoured is a question about
	// the response and never about whether the logout happens (#109).
	//
	// The table is four groups that fail for different reasons, and only the first is ordinary.
	// Rows 1 to 5 are plain refusals: the request did not earn a redirect, row 2 because a
	// self-registered client's URIs confirm nothing (#682), and row 5 because a redirect URI is not
	// a sign-out redirect URI (#147). Rows 6 to 14 are near
	// misses, where the requested URI differs from a registered one in a way exact string comparison
	// catches and a looser one does not; they exist because no plain refusal can tell those apart,
	// so every loose comparison listed below passed this table before its row was added. Rows 15 to
	// 20 are the opposite case, a requested URI that matches a registered one byte for byte and is
	// refused anyway; no comparison can catch those. Rows 15 to 17 cannot name the host they appear
	// to, and are the rows the absolute-URI gate owns (#122); rows 18 to 20 are plain http off the
	// loopback interface, and are the plain-http gate's (#590). Rows 21 to 23 are faults, a
	// database that will not answer and a registered URI that will not parse, and those are the
	// shapes where a plausible future edit turns "lose the redirect" into "return a 500", which
	// would put a user who is still signed in on a terminal page. Every row asserts the whole
	// teardown and the absence of an InternalServerError, not just the absent Location.
	//
	// The near misses come in two families, and each row differs from its registration in exactly
	// one respect so that it names the comparison it kills. Rows 6 to 8 kill comparisons that are
	// loose about the string: prefix in either direction, substring, and case folding. Rows 9 to 14
	// kill comparisons that parse the URI and then compare or normalize selected components, which
	// is the family that survives a table built only from the first: each of query omission, scheme
	// omission, trailing-slash normalization, percent-decoding the path, default-port
	// normalization, and the authorization endpoint's loopback port exception accepts a URI no
	// operator registered.
	t.Run("A target that cannot be authorized is declined, and the logout still happens", func(t *testing.T) {
		const unparseableURI = "https://example.com/out\x7f"

		// One sign-out redirect URI on test_client, so a row need only say how the requested URI
		// differs. Its one redirect URI is unrelated, so each refusal reads it and finds nothing.
		registers := func(uri string) func(*datamocks.Database) {
			return func(database *datamocks.Database) {
				client := &record.Client{ClientIdentifier: "test_client"}
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)
				stubSignOutRedirectURI(database, client, uri)
				stubRedirectURIs(database, client, "https://example.com/callback")
			}
		}

		// Same as registers, with the loads optional, for the rows the absolute-URI gate refuses
		// before the sign-out redirect URIs are ever fetched. Mandatory here would make the row pass
		// on the mock rather than on the property, and would then fail the moment the gate was
		// removed for a reason that says nothing about redirects (#122).
		registersLoadOptional := func(uri string) func(*datamocks.Database) {
			return func(database *datamocks.Database) {
				client := &record.Client{ClientIdentifier: "test_client"}
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
					args.Get(2).(*record.Client).PostLogoutRedirectURIs = []record.PostLogoutRedirectURI{{URI: uri}}
				}).Return(nil).Maybe()
				database.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Maybe()
			}
		}

		for _, tc := range []struct {
			name        string
			clientID    string
			redirectURI string
			stubDB      func(database *datamocks.Database)
			// checkLogs, when set, reads the records the request wrote.
			checkLogs func(t *testing.T, logs *logtest.SlogCapture)
		}{
			{
				name:     "no client_id, so nothing can confirm the target",
				clientID: "",
				stubDB:   func(database *datamocks.Database) {},
			},
			{
				// The client's URI is registered and the request is otherwise in order, but whoever
				// registered the client chose that URI, so the registration confirms nothing about
				// the target. Without a hint this would make the sign-out page a redirector to any
				// host an anonymous caller registers, RFC 9700 section 4.11.2 (#682).
				name:     "client_id names a self-registered client",
				clientID: "dcr_client",
				stubDB: func(database *datamocks.Database) {
					client := &record.Client{
						ClientIdentifier:       "dcr_client",
						CreatedViaDCR:          true,
						PostLogoutRedirectURIs: []record.PostLogoutRedirectURI{{URI: "https://example.com/out"}},
					}
					database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "dcr_client").Return(client, nil)
					database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, mock.Anything, client).Return(nil).Maybe()
				},
				// The refusal is the operator's only trace of it, so it is a Warn, as the branch's
				// other refusals are, naming the client and never the target or the state, which
				// are the caller's text (#122, #682).
				checkLogs: func(t *testing.T, logs *logtest.SlogCapture) {
					var refusals []logtest.CapturedRecord
					for _, record := range logs.Records() {
						if record.Message == "client_id names a self-registered client and there is no id_token_hint, not redirecting" {
							refusals = append(refusals, record)
						}
						assert.NotContains(t, record.Message, "example.com", "no record names the requested target")
						for key, value := range record.Attrs {
							text := fmt.Sprint(value)
							assert.NotContains(t, text, "example.com", "attribute %q names the requested target", key)
							assert.NotEqual(t, "abc", text, "attribute %q carries the state", key)
						}
					}
					require.Len(t, refusals, 1, "one record says why the redirect was declined")
					assert.Equal(t, slog.LevelWarn, refusals[0].Level)
					assert.Equal(t, "dcr_client", refusals[0].Attrs["client_identifier"])
				},
			},
			{
				name:     "client_id names no client",
				clientID: "ghost_client",
				stubDB: func(database *datamocks.Database) {
					database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ghost_client").Return(nil, nil)
				},
			},
			{
				name:     "the URI is not registered to the named client",
				clientID: "test_client",
				stubDB:   registers("https://example.com/somewhere-else"),
			},
			{
				// #147 decisions 1 and 9: the redirect URIs no longer count for sign-out. The refusal
				// is the one the old rule would have honored, so its record names the client and the
				// URI, which tells the operator what to add to the Sign-out redirect URIs tab.
				name:        "the URI is a redirect URI of the named client, not one of its sign-out redirect URIs",
				clientID:    "test_client",
				redirectURI: "https://example.com/callback",
				stubDB:      registers("https://example.com/out"),
				checkLogs: func(t *testing.T, logs *logtest.SlogCapture) {
					var refusals []logtest.CapturedRecord
					for _, record := range logs.Records() {
						if record.Message == "post_logout_redirect_uri is a redirect URI of the client but not one of its sign-out redirect URIs, not redirecting" {
							refusals = append(refusals, record)
						}
					}
					require.Len(t, refusals, 1, "one record names the address to add")
					assert.Equal(t, slog.LevelWarn, refusals[0].Level)
					assert.Equal(t, map[string]any{
						"client_identifier":        "test_client",
						"post_logout_redirect_uri": "https://example.com/callback",
					}, refusals[0].Attrs)
				},
			},
			{
				// The classic loose-match bypass. The requested URI begins with the whole registered
				// value, so HasPrefix or Contains accepts it, while url.Parse reads
				// "trusted.example" as userinfo and sends the browser to evil.example. Only exact
				// string comparison refuses it, which both governing texts require: RP-Initiated
				// Logout 1.0 section 3, "the OP also MUST NOT perform post-logout redirection if the
				// post_logout_redirect_uri value supplied does not exactly match one of the
				// previously registered post_logout_redirect_uris values", and RFC 9700 section 2.1,
				// "authorization servers MUST utilize exact string matching".
				name:        "the requested URI only starts with a registered one",
				clientID:    "test_client",
				redirectURI: "https://trusted.example@evil.example/callback",
				stubDB:      registers("https://trusted.example"),
			},
			{
				// The same defect with the operands reversed, which a comparison written as
				// HasPrefix(registered, requested) would accept.
				name:        "a registered URI merely extends the requested one",
				clientID:    "test_client",
				redirectURI: "https://example.com/out",
				stubDB:      registers("https://example.com/out/deeper"),
			},
			{
				// Exact means byte for byte, so a case-folded comparison is too loose as well. The
				// path differs in case here and not only the host, and paths are case-sensitive
				// under RFC 3986 section 6.2.2.1.
				name:        "the requested URI differs from a registered one only in case",
				clientID:    "test_client",
				redirectURI: "https://EXAMPLE.com/OUT",
				stubDB:      registers("https://example.com/out"),
			},
			{
				// Scheme, authority and path all match, and only the query differs, so a comparison
				// that parses both and omits RawQuery accepts this. That hands an initiator who
				// knows nothing but a public client_id the ability to choose the query the trusted
				// RP's logout endpoint is called with, on a URI its operator never registered.
				name:        "the requested URI differs from a registered one only in its query",
				clientID:    "test_client",
				redirectURI: "https://trusted.example/logout?fixed=2",
				stubDB:      registers("https://trusted.example/logout?fixed=1"),
			},
			{
				// Omitting the scheme is the same family and the worst member of it: it turns a
				// registered https target into a cleartext one, so the state the RP relies on for
				// its own CSRF check travels in the clear. The host is loopback so that the
				// plain-http gate, which refuses http to any other host before the match (#590),
				// lets the pair through and the comparison is what refuses it.
				name:        "the requested URI differs from a registered one only in its scheme",
				clientID:    "test_client",
				redirectURI: "http://localhost/out",
				stubDB:      registers("https://localhost/out"),
			},
			{
				// "Exact string matching" leaves no room for the tidying a canonicalizer does, and a
				// trailing slash is the tidying most likely to be reached for. Under RFC 3986
				// section 6.2.2.3 these are different paths, and on many RPs they are different
				// routes.
				name:        "the requested URI differs from a registered one only by a trailing slash",
				clientID:    "test_client",
				redirectURI: "https://example.com/out/",
				stubDB:      registers("https://example.com/out"),
			},
			{
				// The subtlest member, and the one a careful implementation walks into: url.URL.Path
				// is percent-decoded, so comparing it rather than EscapedPath() makes %6f and o the
				// same character. Byte-for-byte equality is what both texts ask for, not equality
				// after decoding.
				name:        "the requested URI differs from a registered one only in percent-encoding",
				clientID:    "test_client",
				redirectURI: "https://example.com/%6fut",
				stubDB:      registers("https://example.com/out"),
			},
			{
				// A URL canonicalizer drops the port when it is the scheme's default, which makes
				// this pair equal to it and unequal to string comparison. Same family, and it is the
				// one that reads most like a harmless normalization.
				name:        "the requested URI differs from a registered one only by an explicit default port",
				clientID:    "test_client",
				redirectURI: "https://example.com:443/out",
				stubDB:      registers("https://example.com/out"),
			},
			{
				// The authorization endpoint ignores a loopback redirect URI's port, RFC 8252
				// section 7.3, so a native client registers http://127.0.0.1/callback and signs in
				// from whatever port it listens on. Sign-out has no such exception: RP-Initiated
				// Logout 1.0 section 3 asks for an exact match, so a matcher reused from sign-in
				// would accept this pair and exact comparison refuses it. The DCR guide tells such a
				// client to leave the target out, or to register the port it will listen on and send
				// the URI exactly as registered, which this row pins.
				name:        "the requested URI adds a port to a registered loopback one",
				clientID:    "test_client",
				redirectURI: "http://127.0.0.1:53682/callback",
				stubDB:      registers("http://127.0.0.1/callback"),
			},
			{
				// Rows 15 to 17 are a family of their own, and the one thing that separates them
				// from every row above is that the requested URI IS registered, byte for byte. No
				// comparison, loose or exact, can refuse them; only a rule about the shape of the
				// value can. The admin API refuses such a sign-out redirect URI, but this endpoint
				// does not rely on every row having passed it, and none of them passes through the
				// authorization endpoint's gate on its way here.
				//
				// Each is a Location today if the gate is absent: url.Parse accepts all three, so
				// buildPostLogoutRedirect returns happily and the browser is forwarded.
				name:        "the registered URI is scheme-relative, so the browser resolves it against this server's scheme",
				clientID:    "test_client",
				redirectURI: "//evil.example/cb",
				stubDB:      registersLoadOptional("//evil.example/cb"),
			},
			{
				// Decision 8's family. A valid RFC 3986 absolute-URI, which is exactly why the
				// grammar rule alone does not catch it: Go parses no host and a user agent reading
				// the emitted Location resolves it to evil.example on any deployment.
				name:        "the registered URI is https with no authority",
				clientID:    "test_client",
				redirectURI: "https:///evil.example/cb",
				stubDB:      registersLoadOptional("https:///evil.example/cb"),
			},
			{
				// RFC 9110 sections 4.2.1-4.2.2 forbid an empty host identifier even when a port
				// is present. A stored port-only sign-out URI receives no redirect.
				name:        "the registered URI is https with a port and no hostname",
				clientID:    "test_client",
				redirectURI: "https://:443/return",
				stubDB:      registersLoadOptional("https://:443/return"),
			},
			{
				name:        "the registered URI is http with a port and no hostname",
				clientID:    "test_client",
				redirectURI: "http://:80/return",
				stubDB:      registersLoadOptional("http://:80/return"),
				checkLogs: func(t *testing.T, logs *logtest.SlogCapture) {
					var refusals []logtest.CapturedRecord
					for _, rec := range logs.Records() {
						if rec.Message == "post_logout_redirect_uri is not an absolute URI, not redirecting" {
							refusals = append(refusals, rec)
						}
					}
					require.Len(t, refusals, 1, "host requirement must answer before the plain-http loopback check")
					assert.Equal(t, slog.LevelWarn, refusals[0].Level)
					assert.Equal(t, "test_client", refusals[0].Attrs["client_identifier"])
				},
			},
			{
				// The host is the operator's own and the redirect still must not happen: url.Parse
				// splits the fragment off, so the state written into the query lands before it and
				// the RP is called at ".../out?state=abc#frag". A fragment is forbidden on a
				// redirect URI by RFC 6749 section 3.1.2 for this reason.
				name:        "the registered URI carries a fragment",
				clientID:    "test_client",
				redirectURI: "https://example.com/out#frag",
				stubDB:      registersLoadOptional("https://example.com/out#frag"),
			},
			{
				// Registered byte for byte as well, by a row intake refuses and migration 000072
				// can carry over from the redirect URIs, and refused for what it would carry: RFC
				// 9700 section 2.6 forbids sending a response over an unencrypted connection, and
				// the state the RP relies on for its own CSRF check would travel in the clear. The
				// Warn names the client and never the URI, as the absolute-URI refusal's does (#590
				// decision 13).
				name:        "the registered URI is plain http off the loopback interface",
				clientID:    "test_client",
				redirectURI: "http://example.com/out",
				stubDB:      registersLoadOptional("http://example.com/out"),
				checkLogs: func(t *testing.T, logs *logtest.SlogCapture) {
					var refusals []logtest.CapturedRecord
					for _, record := range logs.Records() {
						if record.Message == "post_logout_redirect_uri uses plain http off the loopback interface, not redirecting" {
							refusals = append(refusals, record)
						}
						assert.NotContains(t, record.Message, "example.com", "no record names the target")
						for key, value := range record.Attrs {
							assert.NotContains(t, fmt.Sprint(value), "example.com", "attribute %q names the target", key)
						}
					}
					require.Len(t, refusals, 1, "one record says why the redirect was declined")
					assert.Equal(t, slog.LevelWarn, refusals[0].Level)
					assert.Equal(t, "test_client", refusals[0].Attrs["client_identifier"])
				},
			},
			{
				// The scheme is case-insensitive (RFC 3986 section 3.1), so an uppercase one is the
				// same cleartext target and must not slip past a comparison against "http".
				name:        "the registered URI is plain HTTP in uppercase off the loopback interface",
				clientID:    "test_client",
				redirectURI: "HTTP://example.com/out",
				stubDB:      registersLoadOptional("HTTP://example.com/out"),
			},
			{
				// A prefix match on "localhost" is the mistake the shared loopback test exists to
				// avoid: this host is the attacker's, not the loopback interface.
				name:        "the registered URI is plain http on a host that only starts with localhost",
				clientID:    "test_client",
				redirectURI: "http://localhost.attacker.example/out",
				stubDB:      registersLoadOptional("http://localhost.attacker.example/out"),
			},
			{
				name:     "the client lookup fails",
				clientID: "test_client",
				stubDB: func(database *datamocks.Database) {
					database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").
						Return(nil, errors.New("client lookup exploded"))
				},
			},
			{
				name:     "the client's sign-out redirect URIs cannot be loaded",
				clientID: "test_client",
				stubDB: func(database *datamocks.Database) {
					client := &record.Client{ClientIdentifier: "test_client"}
					database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test_client").Return(client, nil)
					database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, mock.Anything, client).
						Return(errors.New("load sign-out redirect URIs exploded"))
				},
			},
			{
				// A registered URI that url.Parse refuses outright, a DEL byte being what it
				// refuses. This row used to be the only one reaching buildPostLogoutRedirect's
				// error return; the absolute-URI gate now takes it first, since that gate parses
				// with the same parser and refuses what it cannot parse (#122). Two consequences,
				// both deliberate.
				//
				// It is no longer a gate test, and the stubs say so by being optional: with the
				// gate removed the row runs on, reaches buildPostLogoutRedirect, and still
				// declines. What it states is a property of the handler that holds either way,
				// which is that an unparseable target loses its redirect rather than becoming a
				// 500 in front of a user who is still signed in.
				//
				// The pure function's error return is pinned by TestBuildPostLogoutRedirect's
				// "://bad" row, which is where it belongs now that no handler path can reach it.
				name:        "the redirect cannot be built from the registered URI",
				clientID:    "test_client",
				redirectURI: unparseableURI,
				stubDB:      registersLoadOptional(unparseableURI),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

				redirectURI := tc.redirectURI
				if redirectURI == "" {
					redirectURI = "https://example.com/out"
				}
				// state rides on every row: a near-miss row reaches it only if the comparison has
				// been loosened, and then the row fails on the assertions that state the property.
				form := url.Values{
					"post_logout_redirect_uri": {redirectURI},
					"state":                    {"abc"},
				}
				if tc.clientID != "" {
					form.Set("client_id", tc.clientID)
				}

				req := withSessionIdentifier(logoutPostRequest(t, form), "test-session")
				rr := httptest.NewRecorder()

				tc.stubDB(database)

				userSession := &record.UserSession{ID: 42, UserID: 123}
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(userSession, nil)
				database.On("DeleteUserSession", mock.Anything, mock.Anything, int64(42)).Return(nil)

				auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.MatchedBy(func(details map[string]interface{}) bool {
					return len(details) == 4 && details["user_session_id"] == int64(42) && details["user_id"] == int64(123) &&
						loggedInUserIsPresentAndEmpty(details) && details["reason"] == "signed_out"
				})).Return()
				auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.MatchedBy(func(details map[string]interface{}) bool {
					return details["user_id"] == int64(123) && details["session_identifier"] == "test-session"
				})).Return()

				mockSession := expectCookieWipedBeforeSave(t, httpSession)

				pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
					mock.MatchedBy(func(data map[string]interface{}) bool {
						return data["redirectDeclined"] == true
					})).Return(nil)

				logs := logtest.CaptureSlog(t)

				handler.ServeHTTP(rr, req)

				if tc.checkLogs != nil {
					tc.checkLogs(t, logs)
				}
				assert.Empty(t, rr.Header().Get("Location"), "a declined target must never become a redirect")
				assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
				pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
				pageRenderer.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
				httpSession.AssertExpectations(t)
			})
		}
	})

	// Decision 8: a database error and a session that is simply not there used to be one branch,
	// which returned a variable that was sometimes nil to mean both. They have different answers.
	t.Run("A failed teardown is a 500", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			stubDB func(database *datamocks.Database)
			errMsg string
		}{
			{
				name: "the session lookup fails",
				stubDB: func(database *datamocks.Database) {
					database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").
						Return(nil, errors.New("lookup exploded"))
				},
				errMsg: "lookup exploded",
			},
			{
				name: "the delete fails",
				stubDB: func(database *datamocks.Database) {
					userSession := &record.UserSession{ID: 42, UserID: 123}
					database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(userSession, nil)
					database.On("DeleteUserSession", mock.Anything, mock.Anything, int64(42)).Return(errors.New("delete exploded"))
				},
				errMsg: "delete exploded",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

				req := withSessionIdentifier(logoutPostRequest(t, url.Values{}), "test-session")
				rr := httptest.NewRecorder()

				tc.stubDB(database)

				pageRenderer.On("InternalServerError", mock.Anything, mock.Anything,
					mock.MatchedBy(func(err error) bool { return err.Error() == tc.errMsg })).
					Run(func(args mock.Arguments) {
						args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
					}).Return()

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusInternalServerError, rr.Code)
				// A failed teardown must not be reported as a completed logout.
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventLogout, mock.Anything)
				pageRenderer.AssertExpectations(t)
			})
		}
	})

	// Decision 10: a hintless logout has nothing to fall back on when the cookie names no live
	// session, because the session-identifier middleware attaches the identifier only when it
	// resolves and there is no id_token_hint to read a sid claim from. Having no session to end is
	// not a failure, so both shapes complete rather than erroring.
	t.Run("Nothing to tear down still completes", func(t *testing.T) {
		for _, tc := range []struct {
			name              string
			sessionIdentifier string
			stubDB            func(database *datamocks.Database)
		}{
			{
				name:              "no session identifier on the request",
				sessionIdentifier: "",
				stubDB:            func(database *datamocks.Database) {},
			},
			{
				name:              "the session row is gone",
				sessionIdentifier: "test-session",
				stubDB: func(database *datamocks.Database) {
					database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "test-session").Return(nil, nil)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

				req := logoutPostRequest(t, url.Values{})
				if tc.sessionIdentifier != "" {
					req = withSessionIdentifier(req, tc.sessionIdentifier)
				}
				rr := httptest.NewRecorder()

				tc.stubDB(database)

				auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.MatchedBy(func(details map[string]interface{}) bool {
					return details["user_id"] == int64(0) && details["session_identifier"] == tc.sessionIdentifier
				})).Return()

				mockSession := expectCookieWipedBeforeSave(t, httpSession)

				pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
					mock.Anything).Return(nil)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusOK, rr.Code)
				assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
				database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	// Decision 17: the confirming POST carries ui_locales in its body, where the global locale
	// middleware cannot see it, so without the handler's own refinement the signed-out page would
	// render in a different language from the consent page the user had just read.
	t.Run("ui_locales in the body only renders the signed-out page in that locale", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		req := logoutPostRequest(t, url.Values{"ui_locales": {"pt-BR"}})
		rr := httptest.NewRecorder()

		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()

		mockSession := expectCookieWipedBeforeSave(t, httpSession)

		pageRenderer.On("RenderTemplate", rr, mock.MatchedBy(func(rendered *http.Request) bool {
			return i18n.T(rendered.Context(), "logged_out.title") == "Sessão encerrada"
		}), "/layouts/auth_layout.html", "/logged_out.html", mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Empty(t, mockSession.Values, "the OP session cookie must be cleared")
		pageRenderer.AssertExpectations(t)
	})

	// The other half of decision 17 on a hinted POST (#948 decision 2): a hinted POST no longer
	// renders the signed-out page directly — it parks ui_locales with the rest of the request and
	// redirects to GET /auth/logout?request_handle=… (covered in handler_logout_parking_test.go).
	// Refining the locale ahead of classification and parking still matters on POST so a 500 error
	// page on a failed lookup renders in the locale the RP sent.
	t.Run("ui_locales in the body only reaches a hinted POST's 500 render", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		req := hintedRequest(t, http.MethodPost, url.Values{
			"id_token_hint": {hintedToken},
			"ui_locales":    {"pt-BR"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(nil, errors.New("session lookup failed")).Once()

		pageRenderer.On("InternalServerError", rr, mock.MatchedBy(func(rendered *http.Request) bool {
			return i18n.T(rendered.Context(), "logged_out.title") == "Sessão encerrada"
		}), mock.Anything).Return().Once()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// Decision 18, and the reason behind it has since changed. The CSRF exemption the POST binding
	// needs keys on the hint being PRESENT, because middleware cannot judge whether one is genuine.
	// Under gorilla/csrf the middleware returned on that skip flag before saving its cookie and
	// attaching its token, so a consent page rendered on this request carried no token while its own
	// hintless confirming POST was refused: an End-User stranded on a page they could not submit
	// while still signed in. There is no token now (#155), and a page rendered here would be a
	// document at our own origin whose confirming POST is same-origin, so that trap is gone. The 303
	// remains what decision 18 landed and what this case pins, because the shape a relying party
	// observes is part of the contract.
	//
	// The two parameters dropped are the point of the case. id_token_hint, because carrying it back
	// would put an ID token in the address bar of a top-level navigation, its history and its
	// referrers, which is the exposure the POST binding exists to avoid; client_id, because the
	// follow-up GET is the hint-absent shape, where client_id authorizes the redirect a rejected hint
	// is specifically denied (decision 15). Not to prevent a loop: the follow-up is a GET, and a
	// rejected hint on a GET renders the consent page rather than redirecting again.
	t.Run("A POST whose hint is rejected is sent to the GET binding", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		// Rejected at the client_id gate, which refuses before any lookup: the parameter names a
		// different client from the aud the hint is signed over.
		req := hintedRequest(t, http.MethodPost, url.Values{
			"id_token_hint":            {hintedToken},
			"client_id":                {"another_client"},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {"aB+cd/efgh==#&x=1"},
			"ui_locales":               {"pt-BR"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
			Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code,
			"303, so the End-User ends on a GET and a reload does not resubmit the failed POST")
		location := mustParseURL(t, rr.Header().Get("Location"))
		assert.Equal(t, "/auth/logout", location.Path)
		assert.Equal(t, hintedRegisteredURI, location.Query().Get("post_logout_redirect_uri"))
		assert.Equal(t, "aB+cd/efgh==#&x=1", location.Query().Get("state"),
			"state survives the hop byte-identical, escaped rather than concatenated")
		assert.Equal(t, "pt-BR", location.Query().Get("ui_locales"),
			"the locale survives, or the consent page comes back in a different language from the one asked for")
		_, hintCarried := location.Query()["id_token_hint"]
		assert.False(t, hintCarried,
			"carrying the hint back would put an ID token in the address bar, its history and its referrers")
		_, clientIDCarried := location.Query()["client_id"]
		assert.False(t, clientIDCarried,
			"a rejected hint's client_id must not survive, or it authorizes the redirect decision 15 denies")

		database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})

	// The 303 keeps decision 16's contract too, which an unconditional query would quietly break: an
	// RP that sent no state must not have one invented for it on the way to the consent page, and one
	// that sent "state=" must still get "state=" back at the end. Neither row catches the mutation
	// alone, since an unconditional parameter passes the empty row and no parameter at all passes the
	// absent row.
	t.Run("The 303 carries state only when the request did", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			value   string
			present bool
		}{
			{"supplied empty", "", true},
			{"absent", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

				form := url.Values{"id_token_hint": {hintedToken}, "client_id": {"another_client"}}
				if tc.present {
					form.Set("state", tc.value)
				}
				req := hintedRequest(t, http.MethodPost, form, hintedSessionID)
				rr := httptest.NewRecorder()

				tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
					Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)

				handler.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusSeeOther, rr.Code)
				location := mustParseURL(t, rr.Header().Get("Location"))
				values, present := location.Query()["state"]
				assert.Equal(t, tc.present, present, "raw query: %q", location.RawQuery)
				if tc.present {
					assert.Equal(t, []string{tc.value}, values)
				}
			})
		}
	})

	t.Run("Session store error", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		req := logoutPostRequest(t, url.Values{})
		rr := httptest.NewRecorder()

		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()

		httpSession.On("Get", mock.Anything, sessionkeys.AuthServerSessionName).
			Return(nil, errors.New("session store error"))

		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything,
			mock.MatchedBy(func(err error) bool { return err.Error() == "session store error" })).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		httpSession.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)
	})

	t.Run("Session save error", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		req := logoutPostRequest(t, url.Values{})
		rr := httptest.NewRecorder()

		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return()

		mockSession := &sessionstore.Session{
			Values:  make(map[string]any),
			Options: &sessionstore.Options{Path: "/"},
		}
		httpSession.On("Get", mock.Anything, sessionkeys.AuthServerSessionName).Return(mockSession, nil)
		httpSession.On("Save", mock.Anything, mock.Anything, mockSession).Return(errors.New("session save error"))

		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything,
			mock.MatchedBy(func(err error) bool { return err.Error() == "session save error" })).Return()

		handler.ServeHTTP(rr, req)

		httpSession.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)
	})
}

// Ending a live user session on a hintless POST runs endLiveUserSession: it reads the user before
// the transaction, acquires the user-session row lock inside RunInTransaction, collects committed
// back-channel deliveries under that lock, deletes the session, and sends the logout tokens only
// after commit (#784). If another request already deleted the session before the lock was acquired,
// nothing is deleted and no back-channel logout token is sent.
func TestHandleLogoutPost_LiveSessionRunsBackchannelDeliveryUnderRowLock(t *testing.T) {
	livePostRequest := func(t *testing.T) *http.Request {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(""))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ctx := reqctx.WithSettings(req.Context(), logoutTestSettings)
		ctx = reqctx.WithSessionIdentifier(ctx, "live-session-1")
		return req.WithContext(ctx)
	}

	now := time.Now().UTC()
	liveSess := func() *record.UserSession {
		return &record.UserSession{
			ID:                42,
			UserID:            123,
			SessionIdentifier: "live-session-1",
			Started:           now.Add(-10 * time.Minute),
			LastAccessed:      now.Add(-1 * time.Minute),
		}
	}

	t.Run("acquires row lock, deletes session in transaction, and sends back-channel deliveries after commit", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		var events []string
		note := func(ev string) { events = append(events, ev) }
		logoutTokens := &recordingLogoutTokens{onSend: func() { note("send") }}

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, logoutTokens, testBaseURL)

		sess := liveSess()
		tx := &sql.Tx{}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "live-session-1").Return(sess, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).
			Run(func(mock.Arguments) { note("user") }).
			Return(&record.User{ID: 123, Subject: "sub-123"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx, note)
		database.On("AcquireUserSessionRow", mock.Anything, tx, "live-session-1").
			Run(func(mock.Arguments) { note("lock") }).Return(true, nil).Once()
		database.On("GetCommittedUserSessionClients", mock.Anything, tx, int64(42)).
			Run(func(mock.Arguments) { note("clients") }).
			Return([]record.UserSessionClient{
				{ID: 1, Client: record.Client{ID: 41, ClientIdentifier: "app-a", BackchannelLogoutURI: "https://app-a.example/bcl"}},
				{ID: 2, Client: record.Client{ID: 42, ClientIdentifier: "app-b"}},
			}, nil).Once()
		database.On("DeleteUserSession", mock.Anything, tx, int64(42)).
			Run(func(mock.Arguments) { note("delete") }).Return(nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).
			Run(func(mock.Arguments) { note("audit-delete") }).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.Anything).Return().Once()
		expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html", mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, livePostRequest(t))

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, []string{"user", "begin", "lock", "clients", "delete", "commit", "audit-delete", "send"}, events)
		assert.Equal(t, [][]backchannel.Delivery{{{
			ClientID:          41,
			ClientIdentifier:  "app-a",
			URI:               "https://app-a.example/bcl",
			UserID:            123,
			Subject:           "sub-123",
			SessionIdentifier: "live-session-1",
		}}}, logoutTokens.sent)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("transaction failure after reading deliveries answers 500 and sends nothing", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, logoutTokens, testBaseURL)

		sess := liveSess()
		tx := &sql.Tx{}
		boom := errors.New("delete failed")
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "live-session-1").Return(sess, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).
			Return(&record.User{ID: 123, Subject: "sub-123"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireUserSessionRow", mock.Anything, tx, "live-session-1").Return(true, nil).Once()
		database.On("GetCommittedUserSessionClients", mock.Anything, tx, int64(42)).
			Return([]record.UserSessionClient{
				{ID: 1, Client: record.Client{ID: 41, ClientIdentifier: "app-a", BackchannelLogoutURI: "https://app-a.example/bcl"}},
			}, nil).Once()
		database.On("DeleteUserSession", mock.Anything, tx, int64(42)).Return(boom).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, boom).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, livePostRequest(t))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Empty(t, logoutTokens.sent)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("session already gone before row lock deletes nothing and sends no back-channel deliveries", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, logoutTokens, testBaseURL)

		sess := liveSess()
		tx := &sql.Tx{}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "live-session-1").Return(sess, nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).
			Return(&record.User{ID: 123, Subject: "sub-123"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("AcquireUserSessionRow", mock.Anything, tx, "live-session-1").Return(false, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.Anything).Return().Once()
		expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html", mock.Anything).Return(nil).Once()

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, livePostRequest(t))

		assert.Equal(t, http.StatusOK, rr.Code)
		require.Len(t, logoutTokens.sent, 1)
		assert.Empty(t, logoutTokens.sent[0])
		database.AssertNotCalled(t, "GetCommittedUserSessionClients", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user lookup failure before transaction answers 500 and sends nothing", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, logoutTokens, testBaseURL)

		boom := errors.New("user lookup failed")
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "live-session-1").Return(liveSess(), nil).Once()
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(123)).Return(nil, boom).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, boom).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, livePostRequest(t))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Empty(t, logoutTokens.sent)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestBuildPostLogoutRedirect(t *testing.T) {
	tests := []struct {
		name          string
		registeredURI string
		state         string
		statePresent  bool
		expected      string
		expectError   bool
	}{
		{
			name:          "Base64 state survives byte-identical",
			registeredURI: "https://app.example.com/out",
			state:         "aB+cd/efgh==",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=aB%2Bcd%2Fefgh%3D%3D",
		},
		{
			name:          "Fragment and parameter separators in state are escaped",
			registeredURI: "https://app.example.com/out",
			state:         "a#b&c=d",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=a%23b%26c%3Dd",
		},
		{
			name:          "Absent state writes no query",
			registeredURI: "https://app.example.com/out",
			state:         "",
			statePresent:  false,
			expected:      "https://app.example.com/out",
		},
		{
			name:          "Empty state supplied comes back empty",
			registeredURI: "https://app.example.com/out",
			state:         "",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=",
		},
		{
			name:          "Whitespace-only state is not trimmed",
			registeredURI: "https://app.example.com/out",
			state:         "   ",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=+++",
		},
		{
			name:          "A registered query is preserved",
			registeredURI: "https://app.example.com/out?lang=en",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?lang=en&state=abc",
		},
		{
			name:          "A registered state is replaced, not duplicated",
			registeredURI: "https://app.example.com/out?state=fixed",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=abc",
		},
		{
			// The counterpart to the row above, and it reads like a bug beside it: with
			// no state supplied the builder writes nothing at all, so whatever the
			// registered URI carried survives untouched, including its own state.
			name:          "A registered state survives when none is supplied",
			registeredURI: "https://app.example.com/out?state=fixed",
			state:         "",
			statePresent:  false,
			expected:      "https://app.example.com/out?state=fixed",
		},
		{
			// What forces url.Parse over the model's url.ParseRequestURI: the latter
			// keeps the "#" in the path and yields ".../out%23frag?state=abc".
			name:          "A fragment stays a fragment",
			registeredURI: "https://app.example.com/out#frag",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=abc#frag",
		},
		{
			// Registered parameters keep their order. Decoding the query into url.Values
			// and re-encoding it sorts by key, which would rewrite a query an RP signs
			// over as a raw string.
			name:          "Registered parameter order is preserved",
			registeredURI: "https://app.example.com/out?b=2&a=1",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?b=2&a=1&state=abc",
		},
		{
			// The shape that made round-tripping through url.Values lossy: url.ParseQuery
			// rejects a literal semicolon and url.Query throws the error away, so the whole
			// registered query used to vanish and the RP landed on a bare path.
			name:          "A semicolon-separated registered query survives",
			registeredURI: "https://app.example.com/out?lang=en;mode=dark",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?lang=en;mode=dark&state=abc",
		},
		{
			// The same URI with no state, which never went through url.Values at all. The
			// pair is what stops preservation depending on whether the RP sent a state.
			name:          "A semicolon-separated registered query survives with no state",
			registeredURI: "https://app.example.com/out?lang=en;mode=dark",
			state:         "",
			statePresent:  false,
			expected:      "https://app.example.com/out?lang=en;mode=dark",
		},
		{
			name:          "A valueless registered field does not gain an equals sign",
			registeredURI: "https://app.example.com/out?flag",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?flag&state=abc",
		},
		{
			name:          "Registered percent-escapes are not normalised",
			registeredURI: "https://app.example.com/out?p=%7Eok",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?p=%7Eok&state=abc",
		},
		{
			// Field names are decoded before they are compared, so a registered state
			// cannot survive alongside the RP's by hiding behind an escape.
			name:          "A percent-encoded registered state key is still replaced",
			registeredURI: "https://app.example.com/out?%73tate=fixed",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=abc",
		},
		{
			name:          "A repeated registered parameter survives intact",
			registeredURI: "https://app.example.com/out?a=1&a=2",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?a=1&a=2&state=abc",
		},
		{
			// An empty field is data the operator registered, not noise. Skipping empty
			// fields while copying is the tidy-looking change that quietly rewrites the
			// target: this row came back as ".../out?a=1&b=2&state=abc" until it did not.
			name:          "An interior empty registered field survives",
			registeredURI: "https://app.example.com/out?a=1&&b=2",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?a=1&&b=2&state=abc",
		},
		{
			// The pair for the row above, on the path that returns the parsed URI
			// untouched. Together they stop preservation depending on whether the RP
			// happened to send a state.
			name:          "An interior empty registered field survives with no state",
			registeredURI: "https://app.example.com/out?a=1&&b=2",
			state:         "",
			statePresent:  false,
			expected:      "https://app.example.com/out?a=1&&b=2",
		},
		{
			name:          "A leading empty registered field survives",
			registeredURI: "https://app.example.com/out?&a=1",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?&a=1&state=abc",
		},
		{
			name:          "A trailing empty registered field survives",
			registeredURI: "https://app.example.com/out?a=1&",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?a=1&&state=abc",
		},
		{
			// Dropping the registered state leaves the empty field behind, so the query
			// opens with a separator. That is the preservation rule applied literally
			// rather than a stray ampersand.
			name:          "A registered state is replaced beside a trailing empty field",
			registeredURI: "https://app.example.com/out?state=fixed&",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?&state=abc",
		},
		{
			// What the RawQuery != "" guard is for. url.Parse leaves RawQuery empty here
			// and sets ForceQuery, and strings.Split("", "&") yields one empty field, so
			// copying unconditionally would emit ".../out?&state=abc".
			name:          "A registered URI ending in a bare question mark gains only state",
			registeredURI: "https://app.example.com/out?",
			state:         "abc",
			statePresent:  true,
			expected:      "https://app.example.com/out?state=abc",
		},
		{
			name:          "An unparseable registered URI is an error, not a panic",
			registeredURI: "://bad",
			state:         "abc",
			statePresent:  true,
			expectError:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := buildPostLogoutRedirect(tc.registeredURI, tc.state, tc.statePresent)
			if tc.expectError {
				require.Error(t, err)
				assert.Empty(t, result)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expected, result)
		})
	}
}

// TestClassifyIDTokenHint is the exhaustive table for the hint classifier. Every negative row
// differs from the confirmed row in exactly one field and names the gate that refuses it, which is
// why the confirmed claims come from a constructor the rows mutate rather than from copy-paste: a
// row that varied two fields could pass because of the field it was not testing.
//
// Nothing calls the classifier yet, so this is the only thing standing behind it until stage 4 wires
// it into the pipeline (#109).
// assertRejectionRecord holds the one record every rejected row above writes, at the level and in
// the shape #320 gave it, against the gate the row already declares.
//
// Warn rather than Error: a rejected hint is a request refused and handled, since the caller falls
// back to a hintless logout and the End-User is still signed out. Left at Error, these twenty gates
// are the largest single source of expected entries in this server's error log, and an error log
// carrying expected events has stopped being one (#320 decision 5).
//
// The gate rides as an attribute rather than inside the message, so all twenty group under one
// greppable message and a collector can count them by gate. Asserting it against tc.gate is what
// makes the table pay for it: a gate renamed in the classifier and not in the row fails here
// rather than silently logging the wrong name.
// idTokenHeader is the JOSE header of an ID Token this server issues, which a parsed hint carries:
// a fixture standing for a real hint needs it, since the hint checks require it (#784 decision 12).
func idTokenHeader() map[string]interface{} {
	return map[string]interface{}{"alg": "RS256", "kid": "test-key", "typ": "JWT"}
}

func assertRejectionRecord(t *testing.T, logs *logtest.SlogCapture, want hintState, wantErr bool, gate string) {
	t.Helper()

	var rejections []logtest.CapturedRecord
	for _, logRecord := range logs.Records() {
		if logRecord.Message == "id_token_hint rejected" {
			rejections = append(rejections, logRecord)
		}
	}

	// A propagating failure is not a rejection: the classifier returns the error and its zero
	// hintClassification, which the table declares as hintRejected because that is the zero
	// value. Nothing called reject, so nothing is owed a record.
	if want != hintRejected || wantErr {
		assert.Empty(t, rejections, "a hint that was not rejected must not be logged as one")
		return
	}

	require.Len(t, rejections, 1, "one record per rejection, whichever gate refused")
	assert.Equal(t, slog.LevelWarn, rejections[0].Level,
		"a refused hint is handled, not a server failure")
	assert.Equal(t, gate, rejections[0].Attrs["gate"],
		"the gate is an attribute, so the message stays one greppable literal")
}

func TestClassifyIDTokenHint(t *testing.T) {
	const (
		theIssuer    = "https://issuer.example"
		theClientID  = "test_client"
		theSessionID = "test-session"
		theSubject   = "the-user"
		theHint      = "a.signed.hint"
		// The persisted row ID, distinct from the identifier, because the two are not
		// interchangeable downstream: ClientLoadRedirectURIs queries by Client.ID, so a classifier
		// that rebuilt the client from the identifier alone would carry ID 0 and every registered
		// redirect URI would come back empty (#109).
		theClientDBID int64 = 11
		// The user theSubject names. theOtherUserDBID is anybody else, and the pair is what the
		// ownership gate compares: a row owned by theUserDBID confirms and one owned by
		// theOtherUserDBID is refused. Neither is zero, so a gate that compared two unset fields
		// could not pass by accident (#133).
		theUserDBID      int64 = 5
		theOtherUserDBID int64 = 9
	)

	now := time.Now().UTC()

	// Claims arrive through encoding/json inside jwt.MapClaims, so every numeric claim is a float64.
	// Writing these as int would make IntClaim reject values a real token presents perfectly well,
	// and the table would then pass for the wrong reason on every numeric gate.
	confirmedClaims := func() map[string]interface{} {
		return map[string]interface{}{
			"iss": theIssuer,
			"sub": theSubject,
			"iat": float64(now.Add(-2 * time.Minute).Unix()),
			"nbf": float64(now.Add(-2 * time.Minute).Unix()),
			"exp": float64(now.Add(2 * time.Minute).Unix()),
			"aud": theClientID,
			"sid": theSessionID,
		}
	}

	newClient := func() *record.Client {
		return &record.Client{ID: theClientDBID, ClientIdentifier: theClientID}
	}

	// The confirmed row's database: the hint's aud resolves to a client and nothing else is asked.
	// Maybe(), because the rows refused at an earlier gate never get here, and the state assertion is
	// what catches a gate that stopped refusing.
	resolvesClient := func(database *datamocks.Database) {
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, theClientID).Return(newClient(), nil).Maybe()
	}

	// The default database for a row that reaches the sid gate: the session sid names, owned by the
	// user sub names. Both are Maybe() for the same reason the client lookup is, and both are now
	// reached by every confirming row rather than only by an expired one, because the session lookup
	// has moved out of the expiry branch (#133).
	// Split from the client lookup so a row that stubs its own client, which the JWE rows do to give it
	// a secret, can still reach the sid gate.
	resolvesOwnedSessionRows := func(database *datamocks.Database) {
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).
			Return(&record.UserSession{
				ID:           7,
				UserID:       theUserDBID,
				Started:      now.Add(-10 * time.Minute),
				LastAccessed: now.Add(-1 * time.Minute),
			}, nil).Maybe()
		database.On("GetUserBySubject", mock.Anything, mock.Anything, theSubject).
			Return(&record.User{ID: theUserDBID}, nil).Maybe()
	}
	resolvesOwnedSession := func(database *datamocks.Database) {
		resolvesClient(database)
		resolvesOwnedSessionRows(database)
	}

	// A session for decision 14's tolerance lookup, required rather than Maybe so the row proves the
	// lookup ran. Its owner is left as the hint's own subject, since these rows are about expiry and a
	// foreign owner would refuse them one gate later for a reason they are not testing.
	resolvesClientAndSession := func(userSession *record.UserSession, err error) func(*datamocks.Database) {
		return func(database *datamocks.Database) {
			resolvesClient(database)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).Return(userSession, err)
			database.On("GetUserBySubject", mock.Anything, mock.Anything, theSubject).
				Return(&record.User{ID: theUserDBID}, nil).Maybe()
		}
	}

	// The ownership gate's own fixture: who owns the row sid names, and what sub resolves to. Neither
	// lookup is Maybe, so a row using this fails outright if the gate stops making them rather than
	// quietly agreeing with whatever the classifier decided for another reason.
	resolvesOwnership := func(sessionUserID int64, user *record.User, userErr error) func(*datamocks.Database) {
		return func(database *datamocks.Database) {
			resolvesClient(database)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).
				Return(&record.UserSession{
					ID:           7,
					UserID:       sessionUserID,
					Started:      now.Add(-10 * time.Minute),
					LastAccessed: now.Add(-1 * time.Minute),
				}, nil)
			database.On("GetUserBySubject", mock.Anything, mock.Anything, theSubject).Return(user, userErr)
		}
	}

	strPtr := func(s string) *string { return &s }

	// The one row that decrypts, built outside the table so the encryptor's error is checked rather
	// than discarded into a fixture that silently becomes the empty string.
	confirmedEncryptedHint, err := idtokenhint.Encrypt("inner.signed.token", "some_client_secret")
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		// gate names the check that is expected to refuse the row, so a failure says which one stopped
		// working rather than only that the answer changed.
		gate   string
		mutate func(claims map[string]interface{})
		// headerTyp replaces the JOSE header's typ, which is JWT on every other row; deleteHeaderTyp
		// leaves it out.
		headerTyp       *string
		deleteHeaderTyp bool
		hintAbsent      bool
		hintValue       *string
		innerToken      *string
		// clientID is the value the parameter arrived with; clientIDAbsent says it did not arrive at
		// all. The two are separate fields because the classifier reads client_id for presence, so a
		// row that could only say "" would be unable to tell the gate's two sides apart, which is
		// exactly the hole this pair was added to close.
		clientID                 *string
		clientIDAbsent           bool
		noSession                bool
		parserErr                error
		stubDB                   func(*datamocks.Database)
		want                     hintState
		wantErr                  bool
		wantSid                  string
		wantBrowserSignedInFalse bool
	}{
		{
			name: "the confirmed case",
			want: hintConfirmed, wantSid: theSessionID,
		},
		{
			name: "no id_token_hint parameter at all", gate: "presence",
			hintAbsent: true,
			want:       hintAbsent,
		},
		{
			// Rejected rather than absent, and the distinction is load-bearing: the CSRF middleware
			// exempts a cross-site POST on hint PRESENCE and cannot judge validity, so reading
			// "id_token_hint=" as no hint would send an exempted POST down the branch that tears the
			// whole session down without consent.
			name: "id_token_hint supplied with an empty value", gate: "presence",
			hintValue: strPtr(""),
			want:      hintRejected,
		},
		{
			name: "an encrypted hint with no client_id", gate: "JWE key selection",
			hintValue:      strPtr("a.b.c.d.e"),
			clientIDAbsent: true,
			want:           hintRejected,
		},
		{
			// The other side of the key-selection gate, and the reason it reads the VALUE where the
			// gate further down reads the presence: a client_id supplied empty names no client secret
			// either, so it must stop here too rather than reaching the client_id gate.
			name: "an encrypted hint with an empty client_id", gate: "JWE key selection",
			hintValue: strPtr("a.b.c.d.e"),
			clientID:  strPtr(""),
			want:      hintRejected,
		},
		{
			name: "an encrypted hint that will not decrypt", gate: "JWE decryption",
			hintValue: strPtr("a.b.c.d.e"),
			stubDB: func(database *datamocks.Database) {
				secret, err := testDataCipher.Encrypt("some_client_secret")
				require.NoError(t, err)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, theClientID).
					Return(&record.Client{ClientIdentifier: theClientID, ClientSecretEncrypted: secret}, nil)
			},
			want: hintRejected,
		},
		{
			// The positive half of the two rows above, and the only thing that pins the decrypted
			// inner token being what gets parsed: the parser is stubbed on the inner value, so a
			// classifier that parsed the JWE itself would find no expectation and fail.
			name: "an encrypted hint that decrypts", gate: "JWE decryption",
			hintValue:  strPtr(confirmedEncryptedHint),
			innerToken: strPtr("inner.signed.token"),
			stubDB: func(database *datamocks.Database) {
				secret, err := testDataCipher.Encrypt("some_client_secret")
				require.NoError(t, err)
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, theClientID).
					Return(&record.Client{ID: theClientDBID, ClientIdentifier: theClientID, ClientSecretEncrypted: secret}, nil)
				resolvesOwnedSessionRows(database)
			},
			want: hintConfirmed, wantSid: theSessionID,
		},
		{
			name: "the hint cannot be parsed", gate: "parse and signature",
			parserErr: errors.New("token is malformed"),
			want:      hintRejected,
		},
		{
			name: "the hint is signed with the wrong key", gate: "parse and signature",
			parserErr: errors.New("token signature is invalid"),
			want:      hintRejected,
		},
		{
			// An access token satisfies every other gate under a client/resource identifier
			// collision, so this row is the one standing between a session-bound access token and a
			// consent-free logout. Every other claim is identical to the confirmed row.
			name: "typ says this is an access token", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { claims["typ"] = "Bearer" },
			want:   hintRejected,
		},
		{
			name: "typ says this is an offline refresh token", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { claims["typ"] = "Offline" },
			want:   hintRejected,
		},
		{
			name: "typ says this is a session refresh token", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { claims["typ"] = "Refresh" },
			want:   hintRejected,
		},
		{
			// The gate is a denylist, because no ID Token this server issues carries typ at all.
			// Turning it into a requirement that typ be "ID" would refuse every real hint, so this
			// row fails the moment somebody inverts it.
			name: "typ says this is an ID token", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { claims["typ"] = "ID" },
			want:   hintConfirmed, wantSid: theSessionID,
		},
		{
			// A logout token names sub, sid and aud, carries iss and iat and no typ claim, and is
			// signed with the same key, so every claim gate would take it for an ID Token: only its
			// header tells it apart. Every claim is identical to the confirmed row (#784 decision 12).
			name: "the header says this is a logout token", gate: "ID-Token shape",
			headerTyp: strPtr("logout+jwt"),
			want:      hintRejected,
		},
		{
			name: "the header says this is an access token", gate: "ID-Token shape",
			headerTyp: strPtr("at+jwt"),
			want:      hintRejected,
		},
		{
			// A requirement rather than a denylist: a header that names no type is no ID Token's.
			name: "the header has no typ", gate: "ID-Token shape",
			deleteHeaderTyp: true,
			want:            hintRejected,
		},
		{
			// A typ is a media type, compared without regard to case (RFC 7515 section 4.1.9).
			name: "the header typ is jwt in lower case", gate: "ID-Token shape",
			headerTyp: strPtr("jwt"),
			want:      hintConfirmed, wantSid: theSessionID,
		},
		{
			name: "sub is missing", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { delete(claims, "sub") },
			want:   hintRejected,
		},
		{
			name: "sub is empty", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { claims["sub"] = "" },
			want:   hintRejected,
		},
		{
			name: "iat is missing", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { delete(claims, "iat") },
			want:   hintRejected,
		},
		{
			name: "iat is not a number", gate: "ID-Token shape",
			mutate: func(claims map[string]interface{}) { claims["iat"] = "yesterday" },
			want:   hintRejected,
		},
		{
			name: "iss is missing", gate: "iss",
			mutate: func(claims map[string]interface{}) { delete(claims, "iss") },
			want:   hintRejected,
		},
		{
			name: "iss names another server", gate: "iss",
			mutate: func(claims map[string]interface{}) { claims["iss"] = "https://elsewhere.example" },
			want:   hintRejected,
		},
		{
			name: "aud is missing", gate: "aud",
			mutate: func(claims map[string]interface{}) { delete(claims, "aud") },
			want:   hintRejected,
		},
		{
			// An ID Token this server issues has exactly one audience, so an array is not a hint
			// shape and StringClaim reads it as absent. Pinned because the array form is what a
			// multi-audience access token carries.
			name: "aud arrived as an array", gate: "aud",
			mutate: func(claims map[string]interface{}) {
				claims["aud"] = []interface{}{theClientID}
			},
			want: hintRejected,
		},
		{
			// client_id moves with aud so that the row still reaches the gate it is about. Leaving
			// client_id at the confirmed value would be refused one gate earlier, as a mismatch, and
			// the row would pass without the lookup ever happening.
			name: "aud names no client", gate: "aud",
			mutate:   func(claims map[string]interface{}) { claims["aud"] = "ghost_client" },
			clientID: strPtr("ghost_client"),
			stubDB: func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "ghost_client").Return(nil, nil)
			},
			want: hintRejected,
		},
		{
			// Rejected rather than a 500, and the asymmetry with the expiry lookup below is
			// deliberate: this one runs before any teardown, so surfacing it would put the End-User
			// on a terminal page while still signed in.
			name: "the client lookup fails", gate: "aud",
			stubDB: func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, theClientID).
					Return(nil, errors.New("the database is on fire"))
			},
			want: hintRejected,
		},
		{
			name: "client_id does not match aud", gate: "client_id",
			clientID: strPtr("another_client"),
			want:     hintRejected,
		},
		{
			// The gate only fires when both are present. RP-Initiated Logout makes client_id
			// OPTIONAL, so its absence beside a valid hint is an ordinary conforming request. Absent
			// here means the parameter did not arrive, which is why the row says so rather than
			// passing an empty value: the row below is the empty one and they must not agree.
			name: "client_id is absent beside a valid aud", gate: "client_id",
			clientIDAbsent: true,
			want:           hintConfirmed, wantSid: theSessionID,
		},
		{
			// Supplied empty is supplied. RP-Initiated Logout 1.0 section 2 makes the OP verify the
			// Client Identifier "when both client_id and id_token_hint are present", and "" is not a
			// Client Identifier valid at this server, so the hint is refused exactly as it is for a
			// client_id naming somebody else. Reading this as absent would skip a MUST on a parameter
			// the request carried, and it is the row that stops the two reads of client_id, this gate
			// and the JWE key selection above, from being collapsed back into one.
			name: "client_id supplied with an empty value", gate: "client_id",
			clientID: strPtr(""),
			want:     hintRejected,
		},
		{
			name: "nbf is in the future", gate: "nbf",
			mutate: func(claims map[string]interface{}) {
				claims["nbf"] = float64(now.Add(10 * time.Minute).Unix())
			},
			want: hintRejected,
		},
		{
			// Raw map presence rather than a zero-value test, so a present-but-malformed nbf is
			// refused instead of read as absent and skipped.
			name: "nbf is present and is not a number", gate: "nbf",
			mutate: func(claims map[string]interface{}) { claims["nbf"] = "soon" },
			want:   hintRejected,
		},
		{
			name: "nbf is absent", gate: "nbf",
			mutate: func(claims map[string]interface{}) { delete(claims, "nbf") },
			want:   hintConfirmed, wantSid: theSessionID,
		},
		{
			// Decision 14 tolerates a past exp, never a missing one: a hint with no expiry is an
			// indefinitely replayable forced-logout token.
			name: "exp is missing", gate: "exp",
			mutate: func(claims map[string]interface{}) { delete(claims, "exp") },
			want:   hintRejected,
		},
		{
			// The present-but-malformed half, which the missing row cannot reach. Claims validation is
			// off at the parse, so this gate is the only thing standing between a garbage exp and the
			// expiry-tolerance comparison below, and a build that read an unreadable exp as "not
			// expired yet" would confirm a hint whose lifetime nothing had checked.
			name: "exp is present and is not a number", gate: "exp",
			mutate: func(claims map[string]interface{}) { claims["exp"] = "later" },
			want:   hintRejected,
		},
		{
			name: "sid is missing", gate: "sid",
			mutate: func(claims map[string]interface{}) { delete(claims, "sid") },
			want:   hintRejected,
		},
		{
			name: "sid names a different session than the browser's", gate: "sid",
			mutate: func(claims map[string]interface{}) { claims["sid"] = "another-session" },
			want:   hintRejected,
		},
		{
			// #948 decision 6: a browser whose session is past its idle timeout counts as not signed
			// in, so a hint naming another session is not refused on account of it.
			name: "browser session past idle timeout does not conflict with another session's sid", gate: "sid",
			mutate: func(claims map[string]interface{}) { claims["sid"] = "another-session" },
			stubDB: func(database *datamocks.Database) {
				resolvesClient(database)
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).
					Return(&record.UserSession{
						ID:           7,
						UserID:       theOtherUserDBID,
						Started:      now.Add(-3 * time.Hour),
						LastAccessed: now.Add(-3 * time.Hour),
					}, nil)
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "another-session").
					Return(&record.UserSession{
						ID:           8,
						UserID:       theUserDBID,
						Started:      now.Add(-10 * time.Minute),
						LastAccessed: now.Add(-1 * time.Minute),
					}, nil)
				database.On("GetUserBySubject", mock.Anything, mock.Anything, theSubject).
					Return(&record.User{ID: theUserDBID}, nil)
			},
			want: hintConfirmed, wantSid: "another-session", wantBrowserSignedInFalse: true,
		},
		{
			// #948 decision 6: a browser whose session is past its max lifetime counts as not signed
			// in, even when the hint names that same session.
			name: "browser session past max lifetime naming same sid confirms with browser not signed in", gate: "sid",
			stubDB: func(database *datamocks.Database) {
				resolvesClient(database)
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).
					Return(&record.UserSession{
						ID:           7,
						UserID:       theUserDBID,
						Started:      now.Add(-25 * time.Hour),
						LastAccessed: now.Add(-1 * time.Minute),
					}, nil)
				database.On("GetUserBySubject", mock.Anything, mock.Anything, theSubject).
					Return(&record.User{ID: theUserDBID}, nil)
			},
			want: hintConfirmed, wantSid: theSessionID, wantBrowserSignedInFalse: true,
		},
		{
			// With no cookie the hint's own sid names the session, which is what makes RP-initiated
			// logout work at all from an RP the browser is not currently at. The assertion that
			// proves seeding happened is wantSid: without it the identifier would come back empty.
			//
			// The ownership fixture is strict rather than the table's Maybe default, so this row also
			// proves the seeded identifier travels through both ownership lookups. Left optional, a
			// gate that only ran when the middleware had supplied an identifier would pass here.
			name: "no browser session, so sid seeds the identifier", gate: "sid",
			noSession: true,
			stubDB:    resolvesOwnership(theUserDBID, &record.User{ID: theUserDBID}, nil),
			want:      hintConfirmed, wantSid: theSessionID, wantBrowserSignedInFalse: true,
		},
		{
			// The reachable half of decision 14: the admin console mints a 60-second hint, so a user
			// who pauses on the way through arrives here.
			name: "expired, and sid still names a live session", gate: "expiry tolerance",
			mutate: func(claims map[string]interface{}) {
				claims["exp"] = float64(now.Add(-1 * time.Minute).Unix())
			},
			stubDB: resolvesClientAndSession(&record.UserSession{
				ID:           7,
				UserID:       theUserDBID,
				Started:      now.Add(-10 * time.Minute),
				LastAccessed: now.Add(-1 * time.Minute),
			}, nil),
			want: hintConfirmed, wantSid: theSessionID,
		},
		{
			name: "expired, and sid names no live session", gate: "expiry tolerance",
			mutate: func(claims map[string]interface{}) {
				claims["exp"] = float64(now.Add(-1 * time.Minute).Unix())
			},
			stubDB: resolvesClientAndSession(nil, nil),
			want:   hintRejected,
		},
		{
			// One of the failures that propagate rather than rejecting; the ownership rows below cover
			// the rest. A database error and a row that is not there have different answers, so
			// reading this as "no such session" would decide the tolerance on the database's health.
			name: "expired, and the session lookup fails", gate: "expiry tolerance",
			mutate: func(claims map[string]interface{}) {
				claims["exp"] = float64(now.Add(-1 * time.Minute).Unix())
			},
			stubDB:  resolvesClientAndSession(nil, errors.New("the database is on fire")),
			want:    hintRejected,
			wantErr: true,
		},
		{
			// The gate the whole stage is about. A hint signed for one user over another user's session
			// is what RP-Initiated Logout 1.0 section 2 calls an ID Token that "does not belong to the
			// ... currently logged in End-User", and the section makes asking the End-User a MUST in
			// that case. Rejecting is how this endpoint asks, so the refusal here IS the conformance.
			name: "sid names a session belonging to another user", gate: "session ownership",
			stubDB: resolvesOwnership(theOtherUserDBID, &record.User{ID: theUserDBID}, nil),
			want:   hintRejected,
		},
		{
			// The same refusal reached through the other identifier source. The classifier takes the
			// identifier from the middleware when a cookie exists and from the hint's own sid when one
			// does not, and this is the second: a caller with no browser session presenting a pre-fix
			// cross-bound hint directly. It is paired with the row above deliberately, because a gate
			// that ran only for a middleware-supplied identifier would refuse that one, confirm this
			// one, and leave the whole suite green.
			name: "no browser session, and sid names a session belonging to another user", gate: "session ownership",
			noSession: true,
			stubDB:    resolvesOwnership(theOtherUserDBID, &record.User{ID: theUserDBID}, nil),
			want:      hintRejected,
		},
		{
			// The positive half, and the only row that proves both lookups happen on a hint that has
			// not expired: the fixture is not Maybe, so a build that left the session lookup inside the
			// expiry branch would find no call for it and fail here.
			name: "sid names a session belonging to sub", gate: "session ownership",
			stubDB: resolvesOwnership(theUserDBID, &record.User{ID: theUserDBID}, nil),
			want:   hintConfirmed, wantSid: theSessionID,
		},
		{
			// A signature this server produced over a subject that is no longer a user. Ownership
			// cannot be established, so it is refused for the same reason a mismatch is, rather than
			// skipped as unknowable. It is separate from the row above because a comparison written as
			// user != nil && mismatch would pass this one while failing that one.
			name: "sub names no user at this server", gate: "session ownership",
			stubDB: resolvesOwnership(theUserDBID, nil, nil),
			want:   hintRejected,
		},
		{
			// Propagated, like the session lookup and unlike the client lookup. Both of these decide
			// whether the hint's session may be trusted, and reading a failure as "no such user" would
			// answer that on the database's health.
			name: "the user lookup fails", gate: "session ownership",
			stubDB:  resolvesOwnership(theUserDBID, nil, errors.New("the database is on fire")),
			want:    hintRejected,
			wantErr: true,
		},
		{
			// The deliberate limit, and the same one decision 8 set on the token endpoint: ownership
			// needs the session row, sessions are swept after hours, and the artifacts naming them last
			// far longer. A swept session is the ordinary state of a healthy older hint, so it confirms.
			name: "sid names no session at all", gate: "session ownership",
			stubDB: func(database *datamocks.Database) {
				resolvesClient(database)
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).Return(nil, nil)
			},
			want: hintConfirmed, wantSid: theSessionID, wantBrowserSignedInFalse: true,
		},
		{
			// Newly reachable, because the lookup no longer sits inside the expiry branch. Before the
			// move a database failure on an unexpired hint could not be observed here at all.
			name: "the session lookup fails on a hint that has not expired", gate: "session ownership",
			stubDB: func(database *datamocks.Database) {
				resolvesClient(database)
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, theSessionID).
					Return(nil, errors.New("the database is on fire"))
			},
			want:    hintRejected,
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			database := datamocks.NewDatabase(t)
			tokenParser := handlersmocks.NewTokenParser(t)

			hint := theHint
			if tc.hintValue != nil {
				hint = *tc.hintValue
			}
			clientID := theClientID
			if tc.clientID != nil {
				clientID = *tc.clientID
			}
			query := url.Values{}
			if !tc.hintAbsent {
				query.Set("id_token_hint", hint)
			}
			if !tc.clientIDAbsent {
				query.Set("client_id", clientID)
			}

			req, err := http.NewRequest("GET", "/auth/logout?"+query.Encode(), nil)
			require.NoError(t, err)
			ctx := req.Context()
			if !tc.noSession {
				ctx = reqctx.WithSessionIdentifier(ctx, theSessionID)
			}
			req = req.WithContext(ctx)

			claims := confirmedClaims()
			if tc.mutate != nil {
				tc.mutate(claims)
			}
			header := idTokenHeader()
			if tc.headerTyp != nil {
				header["typ"] = *tc.headerTyp
			}
			if tc.deleteHeaderTyp {
				delete(header, "typ")
			}

			// The literal false is decision 14's whole mechanism, so it is asserted rather than
			// matched loosely: a classifier that passed true would find no expectation here and the
			// row would fail outright.
			parsed := hint
			if tc.innerToken != nil {
				parsed = *tc.innerToken
			}
			parserCall := tokenParser.On("DecodeAndValidateTokenString", mock.Anything, parsed, false)
			if tc.parserErr != nil {
				parserCall.Return(nil, tc.parserErr).Maybe()
			} else {
				parserCall.Return(&oauth.JWTToken{TokenBase64: parsed, Header: header, Claims: claims}, nil).Maybe()
			}

			stubDB := tc.stubDB
			if stubDB == nil {
				stubDB = resolvesOwnedSession
			}
			stubDB(database)

			browserSessionID, _ := reqctx.SessionIdentifierFrom(req.Context())
			got, err := classifyIDTokenHintParams(req.Context(), readLogoutParameters(req), browserSessionID, &record.Settings{
				Issuer:                          theIssuer,
				UserSessionIdleTimeoutInSeconds: 7200,
				UserSessionMaxLifetimeInSeconds: 86400,
			}, database, tokenParser, testDataCipher)

			if tc.wantErr {
				require.Error(t, err, "a database failure in a session or user lookup that decides whether the hint's session may be trusted must propagate")
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.want, got.state, "gate: %s", tc.gate)

			if tc.want == hintConfirmed {
				assert.NotNil(t, got.client, "a confirmed hint must yield the client its aud named")
				assert.Equal(t, theClientID, got.client.ClientIdentifier)
				// The persisted row, not a model rebuilt from the identifier. Asserting the identifier
				// alone leaves ID 0 indistinguishable from the real client, and ID is what the
				// redirect path queries by.
				assert.Equal(t, theClientDBID, got.client.ID,
					"a confirmed hint must yield the persisted client, since its Id is what loads the registered redirect URIs")
				assert.Equal(t, tc.wantSid, got.sessionIdentifier)
				assert.Equal(t, !tc.wantBrowserSignedInFalse, got.browserSignedInToHintSession)
			} else {
				// RP-Initiated Logout 1.0 section 4: information that failed to validate MUST NOT be
				// used. From a caller's side that looks like having nothing to use.
				assert.Nil(t, got.client, "a hint that was not confirmed must yield no client")
				assert.Empty(t, got.sessionIdentifier, "a hint that was not confirmed must yield no session")
				assert.False(t, got.browserSignedInToHintSession)
			}

			assertRejectionRecord(t, logs, tc.want, tc.wantErr, tc.gate)

			database.AssertExpectations(t)
			tokenParser.AssertExpectations(t)
		})
	}
}
