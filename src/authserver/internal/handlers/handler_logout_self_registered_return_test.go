package handlers

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// These cases cover #948 decision 4 at the handler seam: a self-registered client earns a
// post-logout redirect only when the browser is currently signed in to the live session the
// confirmed hint names. Otherwise the sign-out still ends the client's part on the server, leaves
// the browser's session alone, stays on the "Signed out" page (with the declined-redirect note only
// when a return was asked for), and writes a Warn record naming the client without the URI or state.
// An administrator's client is not subject to this condition.

const selfRegisteredHintRefusalMessage = "id_token_hint names a self-registered client and the browser is not signed in to the hinted session, not redirecting"

func TestHandleLogoutGet_ConfirmedHint_SelfRegisteredClientReturn(t *testing.T) {
	const returnState = "dcr-return-state"

	t.Run("refuses return and logs Warn when browser is not signed in to the hinted session", func(t *testing.T) {
		const otherTimedOutSessionID = "other-timed-out-session"

		for _, tc := range []struct {
			name             string
			browserSessionID string
			setupBrowserRow  func(database *datamocks.Database)
			makeHintSession  func(client *record.Client) *record.UserSession
		}{
			{
				name:             "no browser session",
				browserSessionID: "",
				makeHintSession: func(client *record.Client) *record.UserSession {
					return liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
				},
			},
			{
				name:             "browser holds the hinted session past idle timeout",
				browserSessionID: hintedSessionID,
				makeHintSession: func(client *record.Client) *record.UserSession {
					return idleTimedOutUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
				},
			},
			{
				name:             "browser holds the hinted session past max lifetime",
				browserSessionID: hintedSessionID,
				makeHintSession: func(client *record.Client) *record.UserSession {
					return maxLifetimeTimedOutUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
				},
			},
			{
				name:             "browser holds another session past idle timeout",
				browserSessionID: otherTimedOutSessionID,
				setupBrowserRow: func(database *datamocks.Database) {
					database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), otherTimedOutSessionID).
						Return(idleTimedOutUserSession(99, otherTimedOutSessionID, 999), nil).Once()
				},
				makeHintSession: func(client *record.Client) *record.UserSession {
					return liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
				},
			},
			{
				name:             "browser session row vanished before handler ran",
				browserSessionID: hintedSessionID,
				makeHintSession:  func(_ *record.Client) *record.UserSession { return nil },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)

				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

				req := hintedRequestWithTimeouts(t, url.Values{
					"id_token_hint":            {hintedToken},
					"post_logout_redirect_uri": {hintedRegisteredURI},
					"state":                    {returnState},
				}, tc.browserSessionID)
				rr := httptest.NewRecorder()

				client := stubConfirmedHint(database, tokenParser, hintedClaims())
				client.CreatedViaDCR = true
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
					args.Get(2).(*record.Client).PostLogoutRedirectURIs = []record.PostLogoutRedirectURI{{URI: hintedRegisteredURI}}
				}).Return(nil).Maybe()
				if tc.setupBrowserRow != nil {
					tc.setupBrowserRow(database)
				}
				if userSession := tc.makeHintSession(client); userSession != nil {
					stubPerClientTeardownForSession(database, auditLogger, client, userSession)
				} else {
					database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).Return(nil, nil)
				}

				pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
					mock.MatchedBy(func(data map[string]interface{}) bool {
						return data["redirectDeclined"] == true
					})).Return(nil).Once()

				handler.ServeHTTP(rr, req)

				require.Equal(t, http.StatusOK, rr.Code)
				assert.Empty(t, rr.Header().Get("Location"), "a self-registered client must not receive a redirect when the browser is not signed in to the hinted session")
				httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
				httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
				pageRenderer.AssertExpectations(t)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)

				var refusals []logtest.CapturedRecord
				for _, rec := range logs.Records() {
					if rec.Message == selfRegisteredHintRefusalMessage {
						refusals = append(refusals, rec)
					}
					assert.NotContains(t, rec.Message, hintedRegisteredURI, "no log record names the requested target")
					for key, value := range rec.Attrs {
						text := fmt.Sprint(value)
						assert.NotContains(t, text, hintedRegisteredURI, "attribute %q names the requested target", key)
						assert.NotEqual(t, returnState, text, "attribute %q carries the state", key)
					}
				}
				require.Len(t, refusals, 1, "one Warn record says why the return was declined")
				assert.Equal(t, slog.LevelWarn, refusals[0].Level)
				assert.Equal(t, client.ClientIdentifier, refusals[0].Attrs["client_identifier"])
			})
		}
	})

	t.Run("shows no declined-redirect note and writes no refusal log when no return was asked for", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)

		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{
			"id_token_hint": {hintedToken},
		}, "")
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		client.CreatedViaDCR = true
		userSession := liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
		stubPerClientTeardownForSession(database, auditLogger, client, userSession)

		pageRenderer.On("RenderTemplate", rr, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["redirectDeclined"] == false
			})).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		assert.Empty(t, rr.Header().Get("Location"))
		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)

		for _, rec := range logs.Records() {
			assert.NotEqual(t, selfRegisteredHintRefusalMessage, rec.Message,
				"no refusal record should be written when post_logout_redirect_uri was not supplied")
		}
	})

	t.Run("returns to a self-registered client when the browser is signed in to the live hinted session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		req := hintedRequestWithTimeouts(t, url.Values{
			"id_token_hint":            {hintedToken},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {returnState},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		client.CreatedViaDCR = true
		stubSignOutRedirectURI(database, client, hintedRegisteredURI)
		userSession := liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
		stubPerClientTeardownForSession(database, auditLogger, client, userSession)
		mockSession := expectCookieWipedBeforeSave(t, httpSession)

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		location := mustParseURL(t, rr.Header().Get("Location"))
		assert.Equal(t, hintedRegisteredURI, location.Scheme+"://"+location.Host+location.Path)
		assert.Equal(t, returnState, location.Query().Get("state"))
		assert.Empty(t, mockSession.Values)
		assert.Equal(t, -1, mockSession.Options.MaxAge)
		httpSession.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("administrator's client still returns when the browser is not signed in to the hinted session", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			browserSessionID string
			makeHintSession  func(client *record.Client) *record.UserSession
		}{
			{
				name:             "no browser session",
				browserSessionID: "",
				makeHintSession: func(client *record.Client) *record.UserSession {
					return liveUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
				},
			},
			{
				name:             "browser holds the hinted session past idle timeout",
				browserSessionID: hintedSessionID,
				makeHintSession: func(client *record.Client) *record.UserSession {
					return idleTimedOutUserSession(42, hintedSessionID, hintedUserID, record.UserSessionClient{ID: 7, ClientID: client.ID, Client: *client})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

				req := hintedRequestWithTimeouts(t, url.Values{
					"id_token_hint":            {hintedToken},
					"post_logout_redirect_uri": {hintedRegisteredURI},
					"state":                    {returnState},
				}, tc.browserSessionID)
				rr := httptest.NewRecorder()

				client := stubConfirmedHint(database, tokenParser, hintedClaims())
				client.CreatedViaDCR = false
				stubSignOutRedirectURI(database, client, hintedRegisteredURI)
				stubPerClientTeardownForSession(database, auditLogger, client, tc.makeHintSession(client))

				handler.ServeHTTP(rr, req)

				require.Equal(t, http.StatusFound, rr.Code)
				location := mustParseURL(t, rr.Header().Get("Location"))
				assert.Equal(t, hintedRegisteredURI, location.Scheme+"://"+location.Host+location.Path)
				assert.Equal(t, returnState, location.Query().Get("state"))
				httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
				httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
				pageRenderer.AssertExpectations(t)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})
}
