package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// These cases cover #948 decisions 3 and 6 at the handler seam: a sign-out with a confirmed hint
// clears the browser's session only when the browser is signed in to a live session (within its
// idle timeout and maximum lifetime under settings) matching the session the hint names. A browser
// with no session, or whose session is past its idle timeout or maximum lifetime, counts as not
// signed in: its browser session is left untouched (neither deleted nor rewritten), and a timed-out
// browser session does not conflict with a hint for another session.

func logoutSettingsForHintedTests() *record.Settings {
	return &record.Settings{
		Issuer:                          hintedIssuer,
		UserSessionIdleTimeoutInSeconds: 7200,
		UserSessionMaxLifetimeInSeconds: 86400,
	}
}

func liveUserSession(id int64, sessionIdentifier string, userID int64, clients ...record.UserSessionClient) *record.UserSession {
	now := time.Now().UTC()
	return &record.UserSession{
		ID:                id,
		SessionIdentifier: sessionIdentifier,
		UserID:            userID,
		Started:           now.Add(-10 * time.Minute),
		LastAccessed:      now.Add(-1 * time.Minute),
		Clients:           clients,
	}
}

func idleTimedOutUserSession(id int64, sessionIdentifier string, userID int64, clients ...record.UserSessionClient) *record.UserSession {
	now := time.Now().UTC()
	return &record.UserSession{
		ID:                id,
		SessionIdentifier: sessionIdentifier,
		UserID:            userID,
		Started:           now.Add(-3 * time.Hour),
		LastAccessed:      now.Add(-3 * time.Hour),
		Clients:           clients,
	}
}

func maxLifetimeTimedOutUserSession(id int64, sessionIdentifier string, userID int64, clients ...record.UserSessionClient) *record.UserSession {
	now := time.Now().UTC()
	return &record.UserSession{
		ID:                id,
		SessionIdentifier: sessionIdentifier,
		UserID:            userID,
		Started:           now.Add(-25 * time.Hour),
		LastAccessed:      now.Add(-1 * time.Minute),
		Clients:           clients,
	}
}

func hintedRequestWithTimeouts(t *testing.T, form url.Values, browserSessionIdentifier string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "/auth/logout?"+form.Encode(), nil)
	require.NoError(t, err)
	ctx := reqctx.WithSettings(req.Context(), logoutSettingsForHintedTests())
	if len(browserSessionIdentifier) > 0 {
		ctx = reqctx.WithSessionIdentifier(ctx, browserSessionIdentifier)
	}
	return req.WithContext(ctx)
}

func stubPerClientTeardownForSession(
	database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger,
	client *record.Client,
	userSession *record.UserSession,
) {
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), userSession.SessionIdentifier).
		Return(userSession, nil)
	expectClientPartEnd(database, userSession.SessionIdentifier, userSession, userSession.Clients)
	database.On("DeleteUserSessionClient", mock.Anything, clientPartTx, userSession.Clients[0].ID).Return(nil)
	database.On("DeleteUserSession", mock.Anything, clientPartTx, userSession.ID).Return(nil)
	expectSignOutSweep(database, userSession.SessionIdentifier, client.ID, 0)

	auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSessionClient, mock.Anything).Return()
	auditLogger.On("Log", mock.Anything, audit.EventRevokedSignOutGrants, mock.Anything).Return()
	auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Return()
	auditLogger.On("Log", mock.Anything, audit.EventLogout, mock.Anything).Return()
}

func TestHandleLogoutGet_ConfirmedHint_LeavesBrowserSessionAloneWhenNotSignedIn(t *testing.T) {
	t.Run("no browser session ends the hinted client's part and does not touch httpSession", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {"keep-browser"},
		}, "")
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		userSession := liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
		stubPerClientTeardownForSession(database, auditLogger, client, userSession)

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		location := mustParseURL(t, rr.Header().Get("Location"))
		assert.Equal(t, hintedRegisteredURI, location.Scheme+"://"+location.Host+location.Path)
		assert.Equal(t, "keep-browser", location.Query().Get("state"))
		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	for _, tc := range []struct {
		name        string
		makeSession func(client *record.Client) *record.UserSession
		expiredHint bool
	}{
		{
			name: "browser session past idle timeout named by the hint",
			makeSession: func(client *record.Client) *record.UserSession {
				return idleTimedOutUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
			},
		},
		{
			name: "browser session past max lifetime named by the hint",
			makeSession: func(client *record.Client) *record.UserSession {
				return maxLifetimeTimedOutUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
			},
		},
		{
			name: "expired hint naming the browser's timed-out session whose row is still there",
			makeSession: func(client *record.Client) *record.UserSession {
				return idleTimedOutUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
			},
			expiredHint: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			httpSession := sessionstoremocks.NewStore(t)
			database := datamocks.NewDatabase(t)
			tokenParser := handlersmocks.NewTokenParser(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

			claims := hintedClaims()
			if tc.expiredHint {
				claims["exp"] = float64(time.Now().UTC().Add(-1 * time.Minute).Unix())
			}

			req := hintedRequestWithTimeouts(t, url.Values{"id_token_hint": {hintedToken}}, hintedSessionID)
			rr := httptest.NewRecorder()

			client := stubConfirmedHint(database, tokenParser, claims)
			userSession := tc.makeSession(client)
			stubPerClientTeardownForSession(database, auditLogger, client, userSession)

			pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					return data["redirectDeclined"] == false
				})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
			httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	}

	t.Run("browser session row vanished before handler ran leaves httpSession untouched", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{"id_token_hint": {hintedToken}}, hintedSessionID)
		rr := httptest.NewRecorder()

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).Return(nil, nil)

		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.Anything).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}

func TestHandleLogoutGet_ConfirmedHint_TimedOutBrowserSessionDoesNotConflictWithAnotherSessionsHint(t *testing.T) {
	const browserSessionID = "timed-out-browser-session"

	for _, tc := range []struct {
		name           string
		browserSession *record.UserSession
	}{
		{
			name:           "browser session past idle timeout",
			browserSession: idleTimedOutUserSession(99, browserSessionID, 999),
		},
		{
			name:           "browser session past max lifetime",
			browserSession: maxLifetimeTimedOutUserSession(99, browserSessionID, 999),
		},
		{
			name:           "browser session row already gone",
			browserSession: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			httpSession := sessionstoremocks.NewStore(t)
			database := datamocks.NewDatabase(t)
			tokenParser := handlersmocks.NewTokenParser(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

			req := hintedRequestWithTimeouts(t, url.Values{"id_token_hint": {hintedToken}}, browserSessionID)
			rr := httptest.NewRecorder()

			client := stubConfirmedHint(database, tokenParser, hintedClaims())
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), browserSessionID).
				Return(tc.browserSession, nil).Once()

			hintedSession := liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
			stubPerClientTeardownForSession(database, auditLogger, client, hintedSession)

			pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					return data["redirectDeclined"] == false
				})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
			httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	}

	t.Run("database error reading browser session answers 500 without ending anything", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{"id_token_hint": {hintedToken}}, browserSessionID)
		rr := httptest.NewRecorder()

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), browserSessionID).
			Return(nil, errors.New("browser session lookup failed")).Once()

		pageRenderer.On("InternalServerError", rr, mock.Anything,
			mock.MatchedBy(func(err error) bool { return err.Error() == "browser session lookup failed" })).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}

func TestHandleLogoutGet_ConfirmedHint_LiveBrowserSession(t *testing.T) {
	t.Run("live browser session matching the hint clears the browser session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{"id_token_hint": {hintedToken}}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		userSession := liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
		stubPerClientTeardownForSession(database, auditLogger, client, userSession)

		mockSession := expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.Anything).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, mockSession.Values)
		assert.Equal(t, -1, mockSession.Options.MaxAge)
		httpSession.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("live browser session naming another session asks the user and touches nothing", func(t *testing.T) {
		const liveOtherSessionID = "live-other-session"

		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{
			"id_token_hint":            {hintedToken},
			"client_id":                {hintedClientID},
			"post_logout_redirect_uri": {hintedRegisteredURI},
		}, liveOtherSessionID)
		rr := httptest.NewRecorder()

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), liveOtherSessionID).
			Return(liveUserSession(99, liveOtherSessionID, 999), nil).Once()

		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["clientId"] == "" && data["postLogoutRedirectUri"] == hintedRegisteredURI
			})).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})
}
