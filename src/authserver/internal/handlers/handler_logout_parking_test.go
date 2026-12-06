package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// These cases cover the handler seam of #948 decisions 1, 2 and 7 for POST /auth/logout and GET
// /auth/logout?request_handle=...: a hinted POST checks the hint without comparing it to the
// browser's session, parks only the five parameters the GET reads under EndpointLogout, and answers
// 303 See Other with Cache-Control: no-store without touching the browser's session; the GET
// consumes the handle, restores the stored parameters before choosing the page's language and
// checking the hint again in full, and answers an unusable handle with the "Do you want to sign
// out?" page and no return to the app.

// expectParkedLogoutConsume stubs parkedrequest.Consume for EndpointLogout returning parkedForm.
func expectParkedLogoutConsume(database *datamocks.Database, handle string, parkedForm url.Values) {
	tx := &sql.Tx{}
	datamocks.ExpectRunInTransaction(database, tx)
	database.On("GetParkedRequestByEndpointAndHandleHash",
		mock.Anything, tx, string(parkedrequest.EndpointLogout), hashutil.HashString(handle), mock.Anything).
		Return(&record.ParkedRequest{
			ID:          77,
			Endpoint:    string(parkedrequest.EndpointLogout),
			HandleHash:  hashutil.HashString(handle),
			RequestForm: parkedForm.Encode(),
			ExpiresAt:   time.Now().UTC().Add(parkedrequest.Lifetime),
		}, nil).Once()
	database.On("ClaimParkedRequest", mock.Anything, tx, int64(77)).Return(true, nil).Once()
}

// wellFormedTestHandle is a 43-character base64url string representing 32 bytes, matching the shape
// parkedrequest.Park issues.
const wellFormedTestHandle = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestHandleLogoutPost_ParksConfirmedHintAndRedirectsToGet(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	httpSession := sessionstoremocks.NewStore(t)
	database := datamocks.NewDatabase(t)
	tokenParser := handlersmocks.NewTokenParser(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	logoutTokens := &recordingLogoutTokens{}

	handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, logoutTokens, testBaseURL)

	// Even when the request carries a DIFFERENT browser session on its context, the POST checks the
	// hint without comparing it to the browser's session; that comparison runs on the redirected GET.
	req := hintedRequest(t, http.MethodPost, url.Values{
		"id_token_hint":               {hintedToken},
		"client_id":                   {hintedClientID},
		"post_logout_redirect_uri":    {hintedRegisteredURI},
		"state":                       {"aB+cd/efgh=="},
		"ui_locales":                  {"pt-BR"},
		"login_hint":                  {"someone@example.com"},
		"junk":                        {"drop-me"},
		parkedrequest.HandleParameter: {"another-handle"},
	}, "another-browser-session")
	rr := httptest.NewRecorder()

	stubConfirmedHint(database, tokenParser, hintedClaims())
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
		Return(&record.UserSession{ID: 42, UserID: hintedUserID, SessionIdentifier: hintedSessionID}, nil).Once()

	var stored *record.ParkedRequest
	database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			stored = args.Get(2).(*record.ParkedRequest)
		}).Return(nil).Once()

	before := time.Now().UTC()
	handler.ServeHTTP(rr, req)
	after := time.Now().UTC()

	require.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
	assert.Empty(t, rr.Header().Values("Set-Cookie"))

	location := mustParseURL(t, rr.Header().Get("Location"))
	assert.Equal(t, testBaseURL+"/auth/logout", location.Scheme+"://"+location.Host+location.Path)
	require.Len(t, location.Query(), 1, "the redirect carries only request_handle")
	handle := location.Query().Get(parkedrequest.HandleParameter)
	assert.True(t, parkedrequest.IsWellFormedHandle(handle))

	require.NotNil(t, stored)
	assert.Equal(t, string(parkedrequest.EndpointLogout), stored.Endpoint)
	assert.Equal(t, hashutil.HashString(handle), stored.HandleHash)
	// Decision 6 rule 3 (#872): parkedrequest.Park is a package-level function reading
	// time.Now().UTC(), so allow a 1-minute tolerance for wall-clock steps either side.
	assert.False(t, stored.ExpiresAt.Before(before.Add(parkedrequest.Lifetime-time.Minute)))
	assert.False(t, stored.ExpiresAt.After(after.Add(parkedrequest.Lifetime+time.Minute)))

	parked, err := url.ParseQuery(stored.RequestForm)
	require.NoError(t, err)
	assert.Equal(t, hintedToken, parked.Get("id_token_hint"))
	assert.Equal(t, hintedClientID, parked.Get("client_id"))
	assert.Equal(t, hintedRegisteredURI, parked.Get("post_logout_redirect_uri"))
	assert.Equal(t, "aB+cd/efgh==", parked.Get("state"))
	assert.Equal(t, "pt-BR", parked.Get("ui_locales"))
	assert.False(t, parked.Has("login_hint"))
	assert.False(t, parked.Has("junk"))
	assert.False(t, parked.Has(parkedrequest.HandleParameter))
	assert.Len(t, parked, 5)

	httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
	httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	assert.Empty(t, logoutTokens.sent)
	database.AssertExpectations(t)
	tokenParser.AssertExpectations(t)
}

func TestHandleLogoutPost_UnexpiredHintWithGoneSessionIsStillParked(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	httpSession := sessionstoremocks.NewStore(t)
	database := datamocks.NewDatabase(t)
	tokenParser := handlersmocks.NewTokenParser(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

	req := hintedRequest(t, http.MethodPost, url.Values{"id_token_hint": {hintedToken}}, "")
	rr := httptest.NewRecorder()

	stubConfirmedHint(database, tokenParser, hintedClaims())
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
		Return(nil, nil).Once()

	var stored *record.ParkedRequest
	database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) { stored = args.Get(2).(*record.ParkedRequest) }).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	require.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
	location := mustParseURL(t, rr.Header().Get("Location"))
	assert.True(t, parkedrequest.IsWellFormedHandle(location.Query().Get(parkedrequest.HandleParameter)))
	require.NotNil(t, stored)
	assert.Equal(t, string(parkedrequest.EndpointLogout), stored.Endpoint)
	database.AssertExpectations(t)
}

func TestHandleLogoutPost_JoinsBaseURLWithSingleSlash(t *testing.T) {
	testCases := []struct {
		name     string
		baseURL  string
		wantBase string
	}{
		{
			name:     "bare origin without trailing slash",
			baseURL:  "https://auth.example.com",
			wantBase: "https://auth.example.com/auth/logout",
		},
		{
			name:     "bare origin with trailing slash",
			baseURL:  "https://auth.example.com/",
			wantBase: "https://auth.example.com/auth/logout",
		},
		{
			name:     "prefixed base URL without trailing slash",
			baseURL:  "https://auth.example.com/goiabada",
			wantBase: "https://auth.example.com/goiabada/auth/logout",
		},
		{
			name:     "prefixed base URL with trailing slash",
			baseURL:  "https://auth.example.com/goiabada/",
			wantBase: "https://auth.example.com/goiabada/auth/logout",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			httpSession := sessionstoremocks.NewStore(t)
			database := datamocks.NewDatabase(t)
			tokenParser := handlersmocks.NewTokenParser(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, tc.baseURL)

			stubConfirmedHint(database, tokenParser, hintedClaims())
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
				Return(nil, nil).Once()
			database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()

			req := hintedRequest(t, http.MethodPost, url.Values{"id_token_hint": {hintedToken}}, "")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			location := mustParseURL(t, rr.Header().Get("Location"))
			assert.Equal(t, tc.wantBase, location.Scheme+"://"+location.Host+location.Path)
			require.Len(t, location.Query(), 1)
			assert.True(t, parkedrequest.IsWellFormedHandle(location.Query().Get(parkedrequest.HandleParameter)))
			database.AssertExpectations(t)
		})
	}
}

func TestHandleLogoutPost_ParkedParameterRules(t *testing.T) {
	t.Run("non-empty query value beats body value for all five parameters", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		query := url.Values{
			"id_token_hint":            {hintedToken},
			"client_id":                {hintedClientID},
			"post_logout_redirect_uri": {"https://query.example.com/out"},
			"state":                    {"from-query"},
			"ui_locales":               {"pt-BR"},
		}
		body := url.Values{
			"id_token_hint":            {"body.bad.token"},
			"client_id":                {"wrong_body_client"},
			"post_logout_redirect_uri": {"https://body.example.com/out"},
			"state":                    {"from-body"},
			"ui_locales":               {"es"},
		}

		req, err := http.NewRequest(http.MethodPost, "/auth/logout?"+query.Encode(), strings.NewReader(body.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{Issuer: hintedIssuer}))
		rr := httptest.NewRecorder()

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(&record.UserSession{ID: 42, UserID: hintedUserID, SessionIdentifier: hintedSessionID}, nil).Once()

		var stored *record.ParkedRequest
		database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) { stored = args.Get(2).(*record.ParkedRequest) }).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusSeeOther, rr.Code)
		require.NotNil(t, stored)
		parked, err := url.ParseQuery(stored.RequestForm)
		require.NoError(t, err)
		assert.Equal(t, []string{hintedToken}, parked["id_token_hint"])
		assert.Equal(t, []string{hintedClientID}, parked["client_id"])
		assert.Equal(t, []string{"https://query.example.com/out"}, parked["post_logout_redirect_uri"])
		assert.Equal(t, []string{"from-query"}, parked["state"])
		assert.Equal(t, []string{"pt-BR"}, parked["ui_locales"])
		database.AssertExpectations(t)
	})

	t.Run("empty state is stored apart from absent state", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			sendState   bool
			wantPresent bool
		}{
			{"empty state", true, true},
			{"absent state", false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

				form := url.Values{"id_token_hint": {hintedToken}}
				if tc.sendState {
					form.Set("state", "")
				}
				req := hintedRequest(t, http.MethodPost, form, "")
				rr := httptest.NewRecorder()

				stubConfirmedHint(database, tokenParser, hintedClaims())
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
					Return(nil, nil).Once()

				var stored *record.ParkedRequest
				database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
					Run(func(args mock.Arguments) { stored = args.Get(2).(*record.ParkedRequest) }).Return(nil).Once()

				handler.ServeHTTP(rr, req)

				require.Equal(t, http.StatusSeeOther, rr.Code)
				require.NotNil(t, stored)
				parked, err := url.ParseQuery(stored.RequestForm)
				require.NoError(t, err)
				assert.Equal(t, tc.wantPresent, parked.Has("state"), "raw stored form: %q", stored.RequestForm)
				if tc.wantPresent {
					assert.Empty(t, parked.Get("state"))
				}
			})
		}
	})

	t.Run("encrypted hint is stored still encrypted", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		secret := "super-secret-client-key-for-jwe-parking"
		encryptedSecret, err := testDataCipher.Encrypt(secret)
		require.NoError(t, err)
		jwe, err := idtokenhint.Encrypt(hintedToken, secret)
		require.NoError(t, err)
		require.Equal(t, 4, strings.Count(jwe, "."))

		client := &record.Client{ID: 11, ClientIdentifier: hintedClientID, ClientSecretEncrypted: encryptedSecret}
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), hintedClientID).Return(client, nil)
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
			Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(&record.UserSession{ID: 42, UserID: hintedUserID, SessionIdentifier: hintedSessionID}, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), hintedSubject).
			Return(&record.User{ID: hintedUserID}, nil).Once()

		var stored *record.ParkedRequest
		database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) { stored = args.Get(2).(*record.ParkedRequest) }).Return(nil).Once()

		req := hintedRequest(t, http.MethodPost, url.Values{
			"id_token_hint": {jwe},
			"client_id":     {hintedClientID},
		}, "")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusSeeOther, rr.Code)
		require.NotNil(t, stored)
		parked, err := url.ParseQuery(stored.RequestForm)
		require.NoError(t, err)
		assert.Equal(t, jwe, parked.Get("id_token_hint"), "an encrypted hint must stay encrypted in parked_requests")
		assert.NotContains(t, stored.RequestForm, hintedToken, "the decrypted JWT must not be stored")
		assert.Equal(t, hintedClientID, parked.Get("client_id"))
		database.AssertExpectations(t)
	})
}

func TestHandleLogoutPost_HintFailureAndDatabaseErrors(t *testing.T) {
	t.Run("expired hint with gone session redirects without parking", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		claims := hintedClaims()
		claims["exp"] = float64(time.Now().UTC().Add(-time.Hour).Unix())
		stubConfirmedHint(database, tokenParser, claims)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(nil, nil).Once()

		req := hintedRequest(t, http.MethodPost, url.Values{
			"id_token_hint":            {hintedToken},
			"client_id":                {hintedClientID},
			"post_logout_redirect_uri": {hintedRegisteredURI},
		}, "")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		location := mustParseURL(t, rr.Header().Get("Location"))
		assert.Equal(t, "/auth/logout", location.Path)
		assert.False(t, location.Query().Has(parkedrequest.HandleParameter))
		assert.False(t, location.Query().Has("id_token_hint"))
		assert.False(t, location.Query().Has("client_id"))
		assert.Equal(t, hintedRegisteredURI, location.Query().Get("post_logout_redirect_uri"))
		database.AssertNotCalled(t, "CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("session lookup failure answers 500 without parking", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(nil, errors.New("session db down")).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		req := hintedRequest(t, http.MethodPost, url.Values{"id_token_hint": {hintedToken}}, "")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertNotCalled(t, "CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})

	t.Run("user lookup failure answers 500 without parking", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		client := &record.Client{ID: 11, ClientIdentifier: hintedClientID}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
			Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), hintedClientID).Return(client, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(&record.UserSession{ID: 42, UserID: hintedUserID, SessionIdentifier: hintedSessionID}, nil).Once()
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), hintedSubject).
			Return(nil, errors.New("user db down")).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		req := hintedRequest(t, http.MethodPost, url.Values{"id_token_hint": {hintedToken}}, "")
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertNotCalled(t, "CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})

	t.Run("parking insert failure answers 500 in the client brand and ui_locales", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutPost(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{}, testBaseURL)

		stubConfirmedHint(database, tokenParser, hintedClaims())
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), hintedSessionID).
			Return(nil, nil).Once()
		database.On("CreateParkedRequest", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Return(errors.New("insert failed")).Once()

		var errReq *http.Request
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				errReq = args.Get(1).(*http.Request)
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		req := hintedRequest(t, http.MethodPost, url.Values{
			"id_token_hint": {hintedToken},
			"ui_locales":    {"pt-BR"},
		}, "")
		req = req.WithContext(reqctx.WithPageClient(req.Context(), &reqctx.PageClient{}))
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		require.NotNil(t, errReq)
		assert.Equal(t, hintedClientID, reqctx.PageClientIdentifier(errReq.Context()))
		assert.Equal(t, "Sair", i18n.T(errReq.Context(), "logout_consent.title"))
		pageRenderer.AssertExpectations(t)
	})
}

func TestHandleLogoutGet_ConsumesHandleAndRunsSignOut(t *testing.T) {
	t.Run("restores stored parameters, re-checks hint, and redirects with empty vs absent state", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			state        string
			sendState    bool
			wantRawQuery string
		}{
			{"non-empty state", "aB+cd/ef==", true, "state=aB%2Bcd%2Fef%3D%3D"},
			{"empty state", "", true, "state="},
			{"absent state", "", false, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				httpSession := sessionstoremocks.NewStore(t)
				database := datamocks.NewDatabase(t)
				tokenParser := handlersmocks.NewTokenParser(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

				parked := url.Values{
					"id_token_hint":            {hintedToken},
					"post_logout_redirect_uri": {hintedRegisteredURI},
				}
				if tc.sendState {
					parked.Set("state", tc.state)
				}
				expectParkedLogoutConsume(database, wellFormedTestHandle, parked)

				client := stubConfirmedHint(database, tokenParser, hintedClaims())
				stubSignOutRedirectURI(database, client, hintedRegisteredURI)
				stubPerClientTeardown(database, auditLogger, client, hintedSessionID)
				mockSession := expectCookieWipedBeforeSave(t, httpSession)

				req := hintedRequest(t, http.MethodGet, url.Values{parkedrequest.HandleParameter: {wellFormedTestHandle}}, hintedSessionID)
				rr := httptest.NewRecorder()

				handler.ServeHTTP(rr, req)

				require.Equal(t, http.StatusFound, rr.Code)
				location := mustParseURL(t, rr.Header().Get("Location"))
				assert.Equal(t, hintedRegisteredURI, location.Scheme+"://"+location.Host+location.Path)
				assert.Equal(t, tc.wantRawQuery, location.RawQuery)
				assert.Empty(t, mockSession.Values)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("restores stored ui_locales before choosing page language", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		expectParkedLogoutConsume(database, wellFormedTestHandle, url.Values{
			"id_token_hint": {hintedToken},
			"ui_locales":    {"pt-BR"},
		})

		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)
		expectCookieWipedBeforeSave(t, httpSession)

		pageRenderer.On("RenderTemplate", mock.Anything, mock.MatchedBy(func(rendered *http.Request) bool {
			return i18n.T(rendered.Context(), "logged_out.title") == "Sessão encerrada"
		}), "/layouts/auth_layout.html", "/logged_out.html", mock.Anything).Return(nil).Once()

		req := hintedRequest(t, http.MethodGet, url.Values{parkedrequest.HandleParameter: {wellFormedTestHandle}}, hintedSessionID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("mismatched browser session asks the user in stored ui_locales and touches no session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		expectParkedLogoutConsume(database, wellFormedTestHandle, url.Values{
			"id_token_hint":            {hintedToken},
			"client_id":                {hintedClientID},
			"post_logout_redirect_uri": {hintedRegisteredURI},
			"state":                    {"s1"},
			"ui_locales":               {"pt-BR"},
		})

		client := &record.Client{ID: 11, ClientIdentifier: hintedClientID}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
			Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), hintedClientID).Return(client, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "visitors-own-session").
			Return(liveUserSession(99, "visitors-own-session", 999), nil).Once()

		var bound map[string]interface{}
		var renderedReq *http.Request
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				bound = data
				return true
			})).Run(func(args mock.Arguments) {
			renderedReq = args.Get(1).(*http.Request)
		}).Return(nil).Once()

		// The GET arrives with the visitor's own browser session, different from the hint's sid.
		req := hintedRequest(t, http.MethodGet, url.Values{parkedrequest.HandleParameter: {wellFormedTestHandle}}, "visitors-own-session")
		req = req.WithContext(reqctx.WithPageClient(req.Context(), &reqctx.PageClient{}))
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		require.NotNil(t, renderedReq)
		assert.Equal(t, "Sair", i18n.T(renderedReq.Context(), "logout_consent.title"))
		assert.Empty(t, reqctx.PageClientIdentifier(renderedReq.Context()), "a rejected hint uses the default brand")
		assert.Equal(t, hintedRegisteredURI, bound["postLogoutRedirectUri"])
		assert.Empty(t, bound["clientId"], "client_id must be dropped when the hint is rejected")
		assert.Equal(t, "s1", bound["state"])
		assert.Equal(t, true, bound["statePresent"])
		assert.Equal(t, "pt-BR", bound["uiLocales"])
		assert.Equal(t, "/auth/logout/declined?ui_locales=pt-BR", bound["declineHref"])

		httpSession.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("client deleted between POST and GET fails the re-check and asks the user", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		expectParkedLogoutConsume(database, wellFormedTestHandle, url.Values{
			"id_token_hint": {hintedToken},
			"client_id":     {hintedClientID},
		})
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, hintedToken, false).
			Return(&oauth.JWTToken{TokenBase64: hintedToken, Header: idTokenHeader(), Claims: hintedClaims()}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), hintedClientID).Return(nil, nil)

		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["clientId"] == ""
			})).Return(nil).Once()

		req := hintedRequest(t, http.MethodGet, url.Values{parkedrequest.HandleParameter: {wellFormedTestHandle}}, hintedSessionID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
	})

	t.Run("handle beside an unrelated query parameter still consumes and signs out", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		expectParkedLogoutConsume(database, wellFormedTestHandle, url.Values{
			"id_token_hint": {hintedToken},
		})
		client := stubConfirmedHint(database, tokenParser, hintedClaims())
		stubPerClientTeardown(database, auditLogger, client, hintedSessionID)
		expectCookieWipedBeforeSave(t, httpSession)
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/logged_out.html", mock.Anything).Return(nil).Once()

		req := hintedRequest(t, http.MethodGet, url.Values{
			parkedrequest.HandleParameter: {wellFormedTestHandle},
			"utm_source":                  {"newsletter"},
		}, hintedSessionID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		database.AssertExpectations(t)
		pageRenderer.AssertExpectations(t)
	})

	t.Run("consume database error answers 500", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetParkedRequestByEndpointAndHandleHash",
			mock.Anything, tx, string(parkedrequest.EndpointLogout), hashutil.HashString(wellFormedTestHandle), mock.Anything).
			Return(nil, errors.New("db unavailable")).Once()
		pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).WriteHeader(http.StatusInternalServerError)
			}).Return().Once()

		req := hintedRequest(t, http.MethodGet, url.Values{parkedrequest.HandleParameter: {wellFormedTestHandle}}, hintedSessionID)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		pageRenderer.AssertExpectations(t)
	})
}

func TestHandleLogoutGet_UnusableHandleRendersConsentWithNoReturn(t *testing.T) {
	assertConsentWithNoReturn := func(t *testing.T, rawQuery string, stubDB func(*datamocks.Database)) {
		t.Helper()

		pageRenderer := handlersmocks.NewPageRenderer(t)
		httpSession := sessionstoremocks.NewStore(t)
		database := datamocks.NewDatabase(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleLogoutGet(pageRenderer, httpSession, database, tokenParser, auditLogger, testDataCipher, &recordingLogoutTokens{})

		if stubDB != nil {
			stubDB(database)
		}

		var bound map[string]interface{}
		var renderedReq *http.Request
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html", "/logout_consent.html",
			mock.MatchedBy(func(data map[string]interface{}) bool {
				bound = data
				return true
			})).Run(func(args mock.Arguments) {
			renderedReq = args.Get(1).(*http.Request)
		}).Return(nil).Once()

		req, err := http.NewRequest(http.MethodGet, "/auth/logout?"+rawQuery, nil)
		require.NoError(t, err)
		ctx := reqctx.WithSettings(req.Context(), &record.Settings{Issuer: hintedIssuer})
		ctx = reqctx.WithPageClient(ctx, &reqctx.PageClient{})
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		require.NotNil(t, renderedReq)
		assert.Empty(t, reqctx.PageClientIdentifier(renderedReq.Context()))
		assert.Equal(t, "/auth/logout", bound["formAction"])
		assert.Equal(t, "/auth/logout/declined", bound["declineHref"])
		assert.Empty(t, bound["postLogoutRedirectUri"])
		assert.Empty(t, bound["clientId"])
		assert.Empty(t, bound["state"])
		assert.Equal(t, false, bound["statePresent"])
		assert.Empty(t, bound["uiLocales"])
		httpSession.AssertNotCalled(t, "Save", mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertExpectations(t)
		database.AssertExpectations(t)
	}

	t.Run("empty handle", func(t *testing.T) {
		assertConsentWithNoReturn(t, parkedrequest.HandleParameter+"=", nil)
	})

	t.Run("malformed handle", func(t *testing.T) {
		assertConsentWithNoReturn(t, parkedrequest.HandleParameter+"=not-a-valid-handle", nil)
	})

	t.Run("unknown, expired, already used, or other-endpoint handle", func(t *testing.T) {
		assertConsentWithNoReturn(t, parkedrequest.HandleParameter+"="+wellFormedTestHandle, func(db *datamocks.Database) {
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(db, tx)
			db.On("GetParkedRequestByEndpointAndHandleHash",
				mock.Anything, tx, string(parkedrequest.EndpointLogout), hashutil.HashString(wellFormedTestHandle), mock.Anything).
				Return(nil, nil).Once()
		})
	})

	t.Run("repeated handle does not consume either", func(t *testing.T) {
		assertConsentWithNoReturn(t, parkedrequest.HandleParameter+"="+wellFormedTestHandle+"&"+parkedrequest.HandleParameter+"="+wellFormedTestHandle, nil)
	})

	for _, extra := range []struct {
		name  string
		param string
	}{
		{"beside id_token_hint", "id_token_hint=a.b.c"},
		{"beside client_id", "client_id=" + hintedClientID},
		{"beside post_logout_redirect_uri", "post_logout_redirect_uri=" + url.QueryEscape(hintedRegisteredURI)},
		{"beside state", "state=injected"},
		{"beside empty state", "state="},
		{"beside ui_locales", "ui_locales=pt-BR"},
	} {
		t.Run(extra.name+" does not consume handle", func(t *testing.T) {
			assertConsentWithNoReturn(t, parkedrequest.HandleParameter+"="+wellFormedTestHandle+"&"+extra.param, nil)
		})
	}
}
