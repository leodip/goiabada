package handlers

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/clientauth"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"

	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/tokenmetrics"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestHandleTokenPost(t *testing.T) {
	// A form that cannot be parsed is the client's malformed request, answered 400 invalid_request
	// per RFC 6749 section 5.2, and never the 500 it once was: whatever broke the parse, the
	// server is not at fault (#426). The body cut at the request-body limit is the case the
	// limit introduced; the other two answered 500 before it.
	t.Run("ParseForm gives error", func(t *testing.T) {
		const form = "grant_type=client_credentials&client_id=a-client&client_secret=a-secret"

		tests := []struct {
			name string
			body func(w http.ResponseWriter) io.Reader
		}{
			{"no body at all", func(http.ResponseWriter) io.Reader { return nil }},
			{"a broken percent-encoding", func(http.ResponseWriter) io.Reader { return strings.NewReader("grant_type=%zz") }},
			{"a body cut one byte short by the request-body limit", func(w http.ResponseWriter) io.Reader {
				return http.MaxBytesReader(w, io.NopCloser(strings.NewReader(form)), int64(len(form)-1))
			}},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				jsonWriter := handlersmocks.NewJSONWriter(t)
				database := datamocks.NewDatabase(t)
				handler := HandleTokenPost(jsonWriter, database, handlersmocks.NewTokenIssuer(t), handlersmocks.NewTokenValidator(t), handlersmocks.NewAuditLogger(t), noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

				rr := httptest.NewRecorder()
				req, _ := http.NewRequest("POST", "/token", test.body(rr))
				req = withSettings(req, &record.Settings{})
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

				jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
					var detail *oauth.ErrorDetail
					ok := errors.As(err, &detail)
					return ok && detail.Code() == "invalid_request" &&
						detail.HTTPStatus() == http.StatusBadRequest &&
						detail.Description() == "The request body could not be parsed."
				})).Return().Once()

				handler.ServeHTTP(rr, req)

				jsonWriter.AssertExpectations(t)
				database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
			})
		}

		// The accept side of the limit: the same form under a limit equal to its length is read
		// whole, and every field of it reaches the validator.
		t.Run("the same body at exactly the limit", func(t *testing.T) {
			refused := oauth.NewErrorDetailWithHTTPStatus("invalid_client", "Client authentication failed.", http.StatusUnauthorized)
			tokenValidator := handlersmocks.NewTokenValidator(t)
			tokenValidator.On("ValidateTokenRequest", mock.Anything, mock.Anything, mock.MatchedBy(func(input *protocolvalidation.ValidateTokenRequestInput) bool {
				return input.GrantType == "client_credentials" && input.ClientID == "a-client" && input.ClientSecret == "a-secret"
			})).Return(nil, refused).Once()
			jsonWriter := handlersmocks.NewJSONWriter(t)

			handler := HandleTokenPost(jsonWriter, datamocks.NewDatabase(t), handlersmocks.NewTokenIssuer(t), tokenValidator, handlersmocks.NewAuditLogger(t), noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

			rr := httptest.NewRecorder()
			req, _ := http.NewRequest("POST", "/token",
				http.MaxBytesReader(rr, io.NopCloser(strings.NewReader(form)), int64(len(form))))
			req = withSettings(req, &record.Settings{})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
				var detail *oauth.ErrorDetail
				ok := errors.As(err, &detail)
				return ok && detail.Code() == "invalid_client"
			})).Return().Once()

			handler.ServeHTTP(rr, req)

			jsonWriter.AssertExpectations(t)
			tokenValidator.AssertExpectations(t)
		})

		// With the ROPC limiter on, its own ParseForm meets the cut body first and passes the
		// request through, and net/http leaves an empty form behind for the handler's. The real
		// validator answers that empty form, which names no client.
		t.Run("a body cut before the handler, as the ROPC limiter leaves it", func(t *testing.T) {
			jsonWriter := handlersmocks.NewJSONWriter(t)
			database := datamocks.NewDatabase(t)
			handler := HandleTokenPost(jsonWriter, database, handlersmocks.NewTokenIssuer(t), protocolvalidation.NewTokenValidator(database, nil, nil, testDataCipher), handlersmocks.NewAuditLogger(t), noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

			rr := httptest.NewRecorder()
			req, _ := http.NewRequest("POST", "/token",
				http.MaxBytesReader(rr, io.NopCloser(strings.NewReader(form)), int64(len(form)-1)))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
			require.Error(t, req.ParseForm(), "the limiter's parse fails")

			jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
				var detail *oauth.ErrorDetail
				ok := errors.As(err, &detail)
				return ok && detail.Code() == "invalid_request" &&
					detail.HTTPStatus() == http.StatusBadRequest &&
					detail.Description() == "Missing required client_id parameter."
			})).Return().Once()

			handler.ServeHTTP(rr, req)

			jsonWriter.AssertExpectations(t)
		})
	})

	// RFC 6749 section 2.3: a client MUST NOT use more than one authentication method in a request.
	// Refused as parsed, before any client is looked up; which pairs count as two is
	// TestExtractClientCredentials'.
	t.Run("two client authentication methods are refused before the validator", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			var detail *oauth.ErrorDetail
			ok := errors.As(err, &detail)
			return ok && detail.Code() == "invalid_request" &&
				detail.HTTPStatus() == http.StatusBadRequest &&
				strings.Contains(detail.Description(), "multiple authentication methods provided")
		})).Return().Once()

		req, _ := http.NewRequest("POST", "/token",
			strings.NewReader("grant_type=client_credentials&client_id=test_client&client_secret=body-secret"))
		req = withSettings(req, endpoint.settings)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("test_client", "basic-secret")
		endpoint.handler.ServeHTTP(httptest.NewRecorder(), req)

		// The strict validator double registered nothing, so reaching it would have failed here.
		endpoint.assertExpectations(t)
	})

	t.Run("ValidateTokenRequest gives error", func(t *testing.T) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		tokenIssuer := handlersmocks.NewTokenIssuer(t)
		tokenValidator := handlersmocks.NewTokenValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

		formData := "grant_type=authorization_code&code=test_code&redirect_uri=http://example.com&client_id=test_client"
		req, _ := http.NewRequest("POST", "/token", strings.NewReader(formData))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		validationError := oauth.NewErrorDetailWithHTTPStatus("invalid_request", "Validation error", http.StatusBadRequest)

		tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
			Return(nil, validationError)

		jsonWriter.On("JSONError", rr, req, validationError).Return()

		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		tokenValidator.AssertExpectations(t)
	})

	t.Run("Authorization_code: an issuer failure is answered as it arrived", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		code := &record.Code{ID: 1}
		endpoint.validates(&protocolvalidation.AuthorizationCodeGrant{Code: code})

		failure := oauth.NewErrorDetailWithHTTPStatus("server_error", "Failed to generate token", http.StatusInternalServerError)
		endpoint.issuer.On("IssueAuthorizationCodeGrant", mock.Anything, mock.Anything, code, "").Return(nil, failure).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, failure).Return().Once()

		endpoint.post(t, "grant_type=authorization_code&code=test_code&redirect_uri=http://example.com&client_id=test_client")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Authorization_code successful flow", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		code := &record.Code{ID: 1, ClientID: 3, UserID: 7}
		requestSettings := &record.Settings{Issuer: "https://issuer.example"}
		endpoint.settings = requestSettings
		endpoint.validates(&protocolvalidation.AuthorizationCodeGrant{Code: code})

		tokenResponse := &oauth.TokenResponse{AccessToken: "access_token", TokenType: "Bearer", ExpiresIn: 3600}
		// The issuer is handed the request's own settings and the validated code itself.
		endpoint.issuer.On("IssueAuthorizationCodeGrant", mock.Anything, theseSettings(requestSettings), code, "").
			Return(tokenResponse, nil).Once()
		// The code's user and client, as the password grant's issuance names them (#780 decision 5).
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedAuthorizationCodeResponse, map[string]interface{}{
			"code_id":   int64(1),
			"user_id":   int64(7),
			"client_id": int64(3),
		}).Return().Once()
		endpoint.jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, tokenResponse).Return().Once()

		rr := endpoint.post(t, "grant_type=authorization_code&code=test_code&redirect_uri=http://example.com&client_id=test_client")

		endpoint.assertExpectations(t)
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		assert.Equal(t, "no-cache", rr.Header().Get("Pragma"))
	})

	t.Run("Client_credentials successful flow", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		requestSettings := &record.Settings{Issuer: "https://issuer.example"}
		endpoint.settings = requestSettings
		client := &record.Client{ID: 1, ClientIdentifier: "test_client"}
		endpoint.validates(&protocolvalidation.ClientCredentialsGrant{Client: client, Scope: "test_scope"})

		tokenResponse := &oauth.TokenResponse{AccessToken: "access_token", TokenType: "Bearer", ExpiresIn: 3600}
		endpoint.issuer.On("IssueClientCredentialsGrant", mock.Anything, theseSettings(requestSettings), client, "test_scope", "").
			Return(tokenResponse, nil).Once()
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedClientCredentialsResponse, map[string]interface{}{
			"client_id": client.ID,
			"scope":     "test_scope",
		}).Return().Once()
		endpoint.jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, tokenResponse).Return().Once()

		rr := endpoint.post(t, "grant_type=client_credentials&client_id=test_client&client_secret=test_secret&scope=test_scope")

		endpoint.assertExpectations(t)
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		assert.Equal(t, "no-cache", rr.Header().Get("Pragma"))
	})

	t.Run("Client_credentials: an issuer failure is answered, and nothing is audited", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		client := &record.Client{ID: 1, ClientIdentifier: "test_client"}
		endpoint.validates(&protocolvalidation.ClientCredentialsGrant{Client: client, Scope: "test_scope"})

		failure := errs.New("signing key unavailable")
		endpoint.issuer.On("IssueClientCredentialsGrant", mock.Anything, mock.Anything, client, "test_scope", "").
			Return(nil, failure).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, failure).Return().Once()

		endpoint.post(t, "grant_type=client_credentials&client_id=test_client&client_secret=test_secret&scope=test_scope")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Password: an issuer failure is answered, and nothing is audited", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := &protocolvalidation.PasswordGrant{
			Client: &record.Client{ID: 1, ClientIdentifier: "test_client"},
			User:   &record.User{ID: 42},
			Scope:  "openid",
		}
		endpoint.validates(grant)

		failure := errs.New("signing key unavailable")
		endpoint.issuer.On("IssuePasswordGrant", mock.Anything, mock.Anything, mock.Anything).Return(nil, failure).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, failure).Return().Once()

		endpoint.post(t, "grant_type=password&client_id=test_client&username=u&password=p&scope=openid")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// A rename that committed before the grant wrote its first refresh token leaves the request
	// naming an identifier the client no longer holds, which is answered as an identifier no client
	// holds is: invalid_client, "Client does not exist.", 401 with the Basic challenge (#710
	// decision 5).
	t.Run("Password: a client renamed before the grant is answered invalid_client", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := &protocolvalidation.PasswordGrant{
			Client: &record.Client{ID: 1, ClientIdentifier: "test_client"},
			User:   &record.User{ID: 42},
			Scope:  "openid",
		}
		endpoint.validates(grant)

		endpoint.issuer.On("IssuePasswordGrant", mock.Anything, mock.Anything, mock.Anything).
			Return(nil, errs.WithStack(issuance.ErrPasswordGrantClientRenamed)).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			var detail *oauth.ErrorDetail
			return errors.As(err, &detail) && detail.Code() == "invalid_client" &&
				detail.Description() == "Client does not exist." &&
				detail.HTTPStatus() == http.StatusUnauthorized &&
				detail.WWWAuthenticate() == `Basic realm="goiabada"`
		})).Return().Once()

		endpoint.post(t, "grant_type=password&client_id=test_client&username=u&password=p&scope=openid")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// The password matched before issuance refused the grant. Audit the refusal
	// without spending any wrong-password budget.
	checkPasswordRefusal := func(t *testing.T, cause error, description string) {
		t.Helper()
		jsonWriter := handlersmocks.NewJSONWriter(t)
		tokenValidator := handlersmocks.NewTokenValidator(t)
		tokenIssuer := handlersmocks.NewTokenIssuer(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		rateLimiter := newTestRateLimiter(nil)
		handler := rateLimiter.LimitROPC(HandleTokenPost(jsonWriter, datamocks.NewDatabase(t), tokenIssuer, tokenValidator, auditLogger, rateLimiter, testTokenMetrics(), testTokenProofs()))

		grant := &protocolvalidation.PasswordGrant{
			Client: &record.Client{ID: 1, ClientIdentifier: "test_client"},
			User:   &record.User{ID: 42, Email: "victim@example.com"},
			Scope:  "openid",
		}
		tokenValidator.On("ValidateTokenRequest", mock.Anything, mock.Anything, mock.Anything).Return(grant, nil)
		tokenIssuer.On("IssuePasswordGrant", mock.Anything, mock.Anything, mock.Anything).
			Return(nil, errs.WithStack(cause))
		jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			var detail *oauth.ErrorDetail
			return errors.As(err, &detail) && detail.Code() == "invalid_grant" &&
				detail.Description() == description &&
				detail.HTTPStatus() == http.StatusBadRequest
		})).Return()
		// SHA-256 of "victim@example.com", computed independently.
		auditLogger.On("Log", mock.Anything, audit.EventROPCAuthFailed, map[string]interface{}{
			"email_digest":      "ffbe8cff4f9f8d8b109460f975c343e942cd4c3ed191323eb83374ae2ea4de5f",
			"client_identifier": "test_client",
		}).Return()

		// Past the per-network-and-account wrong-password budget (10) and IP budget (30; the
		// account-wide tier allows 100): none is spent.
		for i := 0; i < 40; i++ {
			form := url.Values{
				"grant_type": {"password"},
				"client_id":  {"test_client"},
				"username":   {"  Victim@Example.COM "},
				"password":   {"right-password"},
				"scope":      {"openid"},
			}
			req, _ := http.NewRequest("POST", "/auth/token", strings.NewReader(form.Encode()))
			req = withSettings(req, &record.Settings{})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = "203.0.113.7:5000"
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code, "attempt %d must not be rate-limited", i+1)
		}

		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventTokenIssuedROPCResponse, mock.Anything)
		jsonWriter.AssertExpectations(t)
		tokenIssuer.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	}
	t.Run("Password: two-factor turned on before issuance", func(t *testing.T) {
		checkPasswordRefusal(t, issuance.ErrPasswordGrantTwoFactorEnabled, protocolvalidation.PasswordGrantTwoFactorRefusal().Description())
	})
	t.Run("Password: authentication revoked before issuance", func(t *testing.T) {
		checkPasswordRefusal(t, issuance.ErrPasswordGrantStale, "Invalid resource owner credentials.")
	})

	t.Run("Password successful flow", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := &protocolvalidation.PasswordGrant{
			Client: &record.Client{ID: 1, ClientIdentifier: "test_client"},
			User:   &record.User{ID: 42},
			Scope:  "openid",
		}
		endpoint.validates(grant)

		tokenResponse := &oauth.TokenResponse{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 3600}
		endpoint.issuer.On("IssuePasswordGrant", mock.Anything, mock.Anything, &issuance.ROPCGrantInput{
			Client: grant.Client, User: grant.User, Scope: grant.Scope,
		}).Return(tokenResponse, nil).Once()
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedROPCResponse, map[string]interface{}{
			"user_id":   int64(42),
			"client_id": int64(1),
		}).Return().Once()
		endpoint.jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, tokenResponse).Return().Once()

		rr := endpoint.post(t, "grant_type=password&client_id=test_client&username=u&password=p&scope=openid")

		endpoint.assertExpectations(t)
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		assert.Equal(t, "no-cache", rr.Header().Get("Pragma"))
	})

	t.Run("Refresh_token: an issuer fault is answered as it arrived", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := codeRefreshGrant(false)
		endpoint.validates(grant)

		failure := oauth.NewErrorDetailWithHTTPStatus("server_error", "Failed to generate token", http.StatusInternalServerError)
		endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil, failure).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, failure).Return().Once()

		endpoint.post(t, "grant_type=refresh_token&refresh_token=test_refresh_token")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("Refresh_token: the issuer is handed the whole validated grant", func(t *testing.T) {
		for _, isROPC := range []bool{false, true} {
			endpoint := newTokenEndpoint(t)
			requestSettings := &record.Settings{Issuer: "https://issuer.example"}
			endpoint.settings = requestSettings
			grant := codeRefreshGrant(false)
			if isROPC {
				grant = ropcRefreshGrant(false)
			}
			grant.ScopeRequested = "openid"
			endpoint.validates(grant)

			endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, theseSettings(requestSettings), &issuance.RefreshTokenGrantInput{
				Client:         grant.Client,
				RefreshToken:   grant.RefreshToken,
				ScopeRequested: "openid",
				IsROPC:         isROPC,
			}).Return(nil, nil, issuance.ErrRefreshTokenNotClaimed).Once()
			endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

			endpoint.post(t, "grant_type=refresh_token&refresh_token=test_refresh_token&scope=openid")

			endpoint.assertExpectations(t)
		}
	})

	t.Run("Refresh_token with a bumped session audits the bump before the issuance", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := codeRefreshGrant(false)
		endpoint.validates(grant)

		tokenResponse := &oauth.TokenResponse{AccessToken: "new_access_token", RefreshToken: "new_refresh_token", TokenType: "Bearer", ExpiresIn: 3600}
		endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
			Return(tokenResponse, &issuance.RefreshOutcome{BumpedSession: &record.UserSession{ID: 1, UserID: 456}}, nil).Once()

		var order []string
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, map[string]interface{}{
			"user_id":   int64(456),
			"client_id": grant.RefreshToken.Code.ClientID,
		}).Run(func(mock.Arguments) { order = append(order, audit.EventBumpedUserSession) }).Return().Once()
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedRefreshTokenResponse, map[string]interface{}{
			"code_id":           grant.RefreshToken.Code.ID,
			"user_id":           int64(456),
			"client_id":         int64(123),
			"refresh_token_jti": grant.RefreshToken.RefreshTokenJTI,
			"flow":              "auth_code",
		}).Run(func(mock.Arguments) { order = append(order, audit.EventTokenIssuedRefreshTokenResponse) }).Return().Once()
		endpoint.jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, tokenResponse).Return().Once()

		rr := endpoint.post(t, "grant_type=refresh_token&refresh_token=test_refresh_token")

		endpoint.assertExpectations(t)
		assert.Equal(t, []string{audit.EventBumpedUserSession, audit.EventTokenIssuedRefreshTokenResponse}, order)
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		assert.Equal(t, "no-cache", rr.Header().Get("Pragma"))
	})

	t.Run("Refresh_token success path without session", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := codeRefreshGrant(false)
		endpoint.validates(grant)

		tokenResponse := &oauth.TokenResponse{AccessToken: "new_access_token", RefreshToken: "new_refresh_token", TokenType: "Bearer", ExpiresIn: 3600}
		endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
			Return(tokenResponse, &issuance.RefreshOutcome{}, nil).Once()
		// The strict double refuses any other Log call, the bump's included.
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedRefreshTokenResponse, map[string]interface{}{
			"code_id":           grant.RefreshToken.Code.ID,
			"user_id":           int64(456),
			"client_id":         int64(123),
			"refresh_token_jti": grant.RefreshToken.RefreshTokenJTI,
			"flow":              "auth_code",
		}).Return().Once()
		endpoint.jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, tokenResponse).Return().Once()

		rr := endpoint.post(t, "grant_type=refresh_token&refresh_token=test_refresh_token")

		endpoint.assertExpectations(t)
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		assert.Equal(t, "no-cache", rr.Header().Get("Pragma"))
	})

	t.Run("Refresh_token, a password grant's token: audited with the user and client on its row", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		grant := ropcRefreshGrant(false)
		endpoint.validates(grant)

		tokenResponse := &oauth.TokenResponse{AccessToken: "new_access_token", RefreshToken: "new_refresh_token", TokenType: "Bearer", ExpiresIn: 3600}
		endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
			Return(tokenResponse, &issuance.RefreshOutcome{}, nil).Once()
		endpoint.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedRefreshTokenResponse, map[string]interface{}{
			"user_id":           grant.RefreshToken.UserID.Int64,
			"client_id":         grant.RefreshToken.ClientID.Int64,
			"refresh_token_jti": grant.RefreshToken.RefreshTokenJTI,
			"flow":              "ropc",
		}).Return().Once()
		endpoint.jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, tokenResponse).Return().Once()

		endpoint.post(t, "grant_type=refresh_token&refresh_token=test_refresh_token")

		endpoint.assertExpectations(t)
	})

	t.Run("Refresh_token replayed with nothing left to contain: refused, not audited", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		endpoint.validates(codeRefreshGrant(true))

		// Containment ran and found nothing live, the idempotent no-op an already-swept family
		// produces. A zero count means no audit event (#128).
		endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
			Return(nil, nil, &issuance.RefreshTokenReplayedError{FamilyRevokedCount: 0}).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			var detail *oauth.ErrorDetail
			ok := errors.As(err, &detail)
			return ok && detail.Code() == "invalid_grant" &&
				detail.Description() == "This refresh token has been revoked." &&
				detail.HTTPStatus() == http.StatusBadRequest
		})).Return().Once()

		endpoint.post(t, "grant_type=refresh_token&refresh_token=test_refresh_token")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// The validator refuses every grant_type the grant table does not accept, so no request
	// reaches this arm; it is what the endpoint answers if a validator ever returned a grant with
	// no responder. A server fault, never a token.
	t.Run("a grant the endpoint has no responder for is a server fault", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		endpoint.validates(unansweredGrant{})

		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			var detail *oauth.ErrorDetail
			return !errors.As(err, &detail) && strings.Contains(err.Error(), "does not answer")
		})).Return().Once()

		endpoint.post(t, "grant_type=device_code&client_id=test_client")

		endpoint.assertExpectations(t)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// unansweredGrant is a validated grant the token endpoint has no responder for.
type unansweredGrant struct{}

func (unansweredGrant) GrantType() oidc.GrantType { return "device_code" }

// tokenEndpoint is one HandleTokenPost wired to fresh strict doubles, for a case that drives one
// request through it. The validator answers whatever validates names.
type tokenEndpoint struct {
	jsonWriter  *handlersmocks.JSONWriter
	database    *datamocks.Database
	issuer      *handlersmocks.TokenIssuer
	validator   *handlersmocks.TokenValidator
	auditLogger *handlersmocks.AuditLogger
	settings    *record.Settings
	handler     http.HandlerFunc
	// registry is the one the handler's token metrics are registered on, read by tokenSamples.
	registry *metrics.Registry
}

func newTokenEndpoint(t *testing.T) *tokenEndpoint {
	t.Helper()
	endpoint := &tokenEndpoint{
		jsonWriter:  handlersmocks.NewJSONWriter(t),
		database:    datamocks.NewDatabase(t),
		issuer:      handlersmocks.NewTokenIssuer(t),
		validator:   handlersmocks.NewTokenValidator(t),
		auditLogger: handlersmocks.NewAuditLogger(t),
		settings:    &record.Settings{},
		registry:    metrics.NewRegistry(),
	}
	endpoint.handler = HandleTokenPost(endpoint.jsonWriter, endpoint.database, endpoint.issuer, endpoint.validator, endpoint.auditLogger, noCredentialFailures{}, tokenmetrics.Register(endpoint.registry), testTokenProofs())

	return endpoint
}

// validates makes the validator accept every request as grant.
func (e *tokenEndpoint) validates(grant protocolvalidation.TokenGrant) {
	e.validator.On("ValidateTokenRequest", mock.Anything, mock.Anything,
		mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).Return(grant, nil).Once()
}

// post submits form to the endpoint with the endpoint's settings on the request.
func (e *tokenEndpoint) post(t *testing.T, form string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := http.NewRequest("POST", "/token", strings.NewReader(form))
	require.NoError(t, err)
	req = withSettings(req, e.settings)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	e.handler.ServeHTTP(rr, req)
	return rr
}

func (e *tokenEndpoint) assertExpectations(t *testing.T) {
	t.Helper()
	e.jsonWriter.AssertExpectations(t)
	e.validator.AssertExpectations(t)
	e.issuer.AssertExpectations(t)
	e.auditLogger.AssertExpectations(t)
	e.database.AssertExpectations(t)
}

// codeRefreshGrant is a validated refresh of a token an authorization code minted; revoked is what
// the validator read.
func codeRefreshGrant(revoked bool) *protocolvalidation.RefreshTokenGrant {
	return &protocolvalidation.RefreshTokenGrant{
		Client: &record.Client{ID: 123, ClientIdentifier: "test_client", AuthorizationCodeEnabled: true},
		RefreshToken: &record.RefreshToken{
			ID:                   1,
			Revoked:              revoked,
			RefreshTokenJTI:      "jti-presented",
			FirstRefreshTokenJTI: "jti-family",
			SessionIdentifier:    "sid-1",
			CodeID:               sql.NullInt64{Int64: 789, Valid: true},
			Code:                 record.Code{ID: 789, ClientID: 123, UserID: 456},
		},
	}
}

// ropcRefreshGrant is a validated refresh of a token the password grant minted, whose user and
// client are on the token row.
func ropcRefreshGrant(revoked bool) *protocolvalidation.RefreshTokenGrant {
	return &protocolvalidation.RefreshTokenGrant{
		Client: &record.Client{ID: 123, ClientIdentifier: "test_client"},
		RefreshToken: &record.RefreshToken{
			ID:                   1,
			Revoked:              revoked,
			RefreshTokenJTI:      "jti-presented",
			FirstRefreshTokenJTI: "jti-family",
			UserID:               sql.NullInt64{Int64: 456, Valid: true},
			ClientID:             sql.NullInt64{Int64: 123, Valid: true},
		},
		IsROPC: true,
	}
}

// TestHandleTokenPost_AuthCodeReuse_RevokeFailureReturns500 verifies the
// failure path of the RFC 6749 §4.1.2 revocation flow: when the validator
// signals auth-code reuse but the transactional revoke fails, the handler
// MUST return 500 (not invalid_grant) so the client never sees a response
// that looks like a clean denial while linked tokens may still be live.
// It must also skip the audit log, which fires only after a successful commit.
func TestHandleTokenPost_AuthCodeReuse_RevokeFailureReturns500(t *testing.T) {
	jsonWriter := handlersmocks.NewJSONWriter(t)
	database := datamocks.NewDatabase(t)
	tokenIssuer := handlersmocks.NewTokenIssuer(t)
	tokenValidator := handlersmocks.NewTokenValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

	formData := "grant_type=authorization_code&code=replayed&redirect_uri=http://example.com&client_id=test_client"
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(formData))
	req = withSettings(req, &record.Settings{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	reusedCode := &record.Code{
		ID:                42,
		ClientID:          7,
		UserID:            13,
		SessionIdentifier: "sid-reused",
	}
	reuseErr := &protocolvalidation.AuthCodeReusedError{
		Detail: oauth.NewErrorDetailWithHTTPStatus("invalid_grant", "Code is invalid.", http.StatusBadRequest),
		Code:   reusedCode,
	}

	tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
		Return(nil, reuseErr)

	stub := datamocks.ExpectRunInTransaction(database, revokeTx)

	// The read names revokeTx rather than nil, which is what says it happened inside the
	// transaction: until #422 this case expected (*sql.Tx)(nil), which a call made outside one also
	// matches.
	dbErr := errors.New("connection refused")
	database.On("GetRefreshTokensByCodeID", mock.Anything, revokeTx, int64(42)).
		Return(nil, dbErr).Once()

	jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "connection refused")
	})).Return().Once()

	handler.ServeHTTP(rr, req)

	require.ErrorIs(t, stub.BodyErr, dbErr, "the body hands its error to the helper, which rolls back")

	jsonWriter.AssertExpectations(t)
	tokenValidator.AssertExpectations(t)
	database.AssertExpectations(t)

	// Audit log must NOT fire when revocation fails: it is reserved for the
	// post-commit success path where revokedJTIs are real.
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	// invalid_grant response must NOT be sent: the client gets 500 instead.
	// The one JSONError call is the 500 matched above; a second would be the invalid_grant.
	jsonWriter.AssertNumberOfCalls(t, "JSONError", 1)
}

// TestHandleTokenPost_AuthCodeReuse_BeginTransactionFailureReturns500 covers
// the earliest failure point: BeginTransaction itself errors. The handler
// must still surface a 500 and skip both the audit log and the invalid_grant.
func TestHandleTokenPost_AuthCodeReuse_BeginTransactionFailureReturns500(t *testing.T) {
	jsonWriter := handlersmocks.NewJSONWriter(t)
	database := datamocks.NewDatabase(t)
	tokenIssuer := handlersmocks.NewTokenIssuer(t)
	tokenValidator := handlersmocks.NewTokenValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

	formData := "grant_type=authorization_code&code=replayed&redirect_uri=http://example.com&client_id=test_client"
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(formData))
	req = withSettings(req, &record.Settings{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	reuseErr := &protocolvalidation.AuthCodeReusedError{
		Detail: oauth.NewErrorDetailWithHTTPStatus("invalid_grant", "Code is invalid.", http.StatusBadRequest),
		Code: &record.Code{
			ID:                7,
			SessionIdentifier: "sid-reused",
		},
	}

	tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
		Return(nil, reuseErr)

	beginErr := errors.New("tx begin failed")
	datamocks.ExpectRunInTransactionRefused(database, beginErr)

	jsonWriter.On("JSONError", rr, req, mock.MatchedBy(func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "tx begin failed")
	})).Return().Once()

	handler.ServeHTTP(rr, req)

	jsonWriter.AssertExpectations(t)
	tokenValidator.AssertExpectations(t)
	database.AssertExpectations(t)

	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	jsonWriter.AssertNumberOfCalls(t, "JSONError", 1)
}

// TestHandleTokenPost_AuthCodeReuse_AuditsAfterTheCommit pins where the reuse audit row falls: after
// revocation.RevokeOnAuthCodeReuseTx has committed, and before the invalid_grant answer. The order
// is not cosmetic. AuditLogger.Log writes on a nil transaction, and on SQLite the whole process
// shares the one connection the reuse transaction holds, so an audit written inside it would wait
// on itself; and a row written before a commit that then failed would list JTIs never revoked.
func TestHandleTokenPost_AuthCodeReuse_AuditsAfterTheCommit(t *testing.T) {
	jsonWriter := handlersmocks.NewJSONWriter(t)
	database := datamocks.NewDatabase(t)
	tokenValidator := handlersmocks.NewTokenValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleTokenPost(jsonWriter, database, handlersmocks.NewTokenIssuer(t), tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

	formData := "grant_type=authorization_code&code=replayed&redirect_uri=http://example.com&client_id=test_client"
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(formData))
	req = withSettings(req, &record.Settings{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	reuseErr := &protocolvalidation.AuthCodeReusedError{
		Detail: oauth.NewErrorDetailWithHTTPStatus("invalid_grant", "Code is invalid.", http.StatusBadRequest),
		Code:   &record.Code{ID: 42, ClientID: 7, UserID: 13, SessionIdentifier: "sid-reused"},
	}
	tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
		Return(nil, reuseErr)

	var order []string
	note := func(what string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, what) }
	}
	token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
	datamocks.ExpectRunInTransaction(database, revokeTx, func(edge string) { order = append(order, edge) })
	database.On("GetRefreshTokensByCodeID", mock.Anything, revokeTx, int64(42)).
		Return([]*record.RefreshToken{token}, nil).Once()
	database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", revocation.ReasonAuthCodeReuse).
		Return(true, nil).Once()
	database.On("UpdateRefreshToken", mock.Anything, revokeTx, token).Run(note("revoke")).Return(nil).Once()

	var audited map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventAuthCodeReuseDetected, mock.Anything).
		Run(func(args mock.Arguments) {
			order = append(order, "audit")
			audited, _ = args.Get(2).(map[string]interface{})
		}).Return().Once()
	jsonWriter.On("JSONError", rr, req, reuseErr.Detail).Run(note("answer")).Return().Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, []string{"begin", "revoke", "commit", "audit", "answer"}, order,
		"the audit row must wait for the commit, and the client's answer for the audit row")
	assert.Equal(t, []string{"rt-1"}, audited["revoked_refresh_token_jtis"],
		"the row lists what the committed transaction revoked")
	database.AssertExpectations(t)
}

// TestHandleTokenPost_AuthCodeReuse_AuditsEmptyListWhenNoTokenStoredYet pins decision 3's second
// outcome (#949): when a duplicate request finds the code already used before the first exchange
// stores its refresh token, the endpoint still logs auth_code_reuse_detected with an empty
// revoked_refresh_token_jtis list (never nil) and answers invalid_grant.
func TestHandleTokenPost_AuthCodeReuse_AuditsEmptyListWhenNoTokenStoredYet(t *testing.T) {
	jsonWriter := handlersmocks.NewJSONWriter(t)
	database := datamocks.NewDatabase(t)
	tokenValidator := handlersmocks.NewTokenValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleTokenPost(jsonWriter, database, handlersmocks.NewTokenIssuer(t), tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

	formData := "grant_type=authorization_code&code=replayed&redirect_uri=http://example.com&client_id=test_client"
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(formData))
	req = withSettings(req, &record.Settings{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	reuseErr := &protocolvalidation.AuthCodeReusedError{
		Detail: oauth.NewErrorDetailWithHTTPStatus("invalid_grant", "Code is invalid.", http.StatusBadRequest),
		Code:   &record.Code{ID: 42, ClientID: 7, UserID: 13, SessionIdentifier: "sid-reused"},
	}
	tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
		Return(nil, reuseErr)

	datamocks.ExpectRunInTransaction(database, revokeTx)
	database.On("GetRefreshTokensByCodeID", mock.Anything, revokeTx, int64(42)).
		Return([]*record.RefreshToken{}, nil).Once()

	var audited map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventAuthCodeReuseDetected, mock.Anything).
		Run(func(args mock.Arguments) {
			audited, _ = args.Get(2).(map[string]interface{})
		}).Return().Once()
	jsonWriter.On("JSONError", rr, req, reuseErr.Detail).Return().Once()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, map[string]interface{}{
		"client_id":                  int64(7),
		"user_id":                    int64(13),
		"code_id":                    int64(42),
		"session_identifier":         "sid-reused",
		"revoked_refresh_token_jtis": []string{},
	}, audited)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
	jsonWriter.AssertExpectations(t)
}

// TestHandleTokenPost_AuthCode_ConcurrentDoubleSpendLoses verifies the handler half of the #77 fix:
// a redemption whose claim was lost (issuance.ErrCodeNotClaimed) is refused as an invalid code, and
// does NOT run the reuse response (no transaction, no family record, no reuse audit; #949 decision 3).
// That the loser mints nothing is the issuer's, and is pinned in issuance's
// TestIssueAuthorizationCodeGrant_ALostClaimMintsNothing. A genuine LATER replay still revokes its
// grant, by the sequential-reuse path (covered by the integration CodeReuse_* tests).
func TestHandleTokenPost_AuthCode_ConcurrentDoubleSpendLoses(t *testing.T) {
	endpoint := newTokenEndpoint(t)
	racedCode := &record.Code{ID: 42, ClientID: 7, UserID: 13, SessionIdentifier: "sid-raced"}
	endpoint.validates(&protocolvalidation.AuthorizationCodeGrant{Code: racedCode})

	endpoint.issuer.On("IssueAuthorizationCodeGrant", mock.Anything, mock.Anything, racedCode, "").
		Return(nil, issuance.ErrCodeNotClaimed).Once()
	endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
		var detail *oauth.ErrorDetail
		ok := errors.As(err, &detail)
		return ok && detail.Code() == "invalid_grant" && detail.Description() == "Code is invalid." &&
			detail.HTTPStatus() == http.StatusBadRequest
	})).Return().Once()

	endpoint.post(t, "grant_type=authorization_code&code=raced&redirect_uri=http://example.com&client_id=test_client")

	endpoint.assertExpectations(t)
	endpoint.database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	endpoint.database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
	endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleTokenPost_AuthCode_RevokedBeforeIssuance verifies the handler half of #1220:
// an authorization code whose account was revoked between validation and the first refresh-token
// commit gets the same generic 400 invalid_grant ("Code is invalid.") as a validation-time
// refusal, writes no tokens and no issuance audit, and writes EventUserDisabled once only when
// the account is disabled — with the same user_id and client_identifier as validation-time
// refusals. Storage or signing faults keep ordinary failure reporting.
func TestHandleTokenPost_AuthCode_RevokedBeforeIssuance(t *testing.T) {
	t.Run("disabled account audits user_disabled once and answers generically", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"direct sentinel", issuance.ErrAuthorizationCodeUserDisabled},
			{"wrapped sentinel", errs.Wrap(issuance.ErrAuthorizationCodeUserDisabled, "wrapped")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				endpoint := newTokenEndpoint(t)
				code := &record.Code{
					ID:                42,
					ClientID:          7,
					UserID:            13,
					SessionIdentifier: "sid-disabled",
					Client:            record.Client{ID: 7, ClientIdentifier: "test_client"},
				}
				endpoint.validates(&protocolvalidation.AuthorizationCodeGrant{Code: code})

				endpoint.issuer.On("IssueAuthorizationCodeGrant", mock.Anything, mock.Anything, code, "").
					Return(nil, tc.err).Once()
				endpoint.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
					"client_identifier": "test_client",
					"user_id":           int64(13),
				}).Return().Once()
				endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
					var detail *oauth.ErrorDetail
					ok := errors.As(err, &detail)
					return ok && detail.Code() == "invalid_grant" && detail.Description() == "Code is invalid." &&
						detail.HTTPStatus() == http.StatusBadRequest
				})).Return().Once()

				endpoint.post(t, "grant_type=authorization_code&code=abc&redirect_uri=http://example.com&client_id=test_client")

				endpoint.assertExpectations(t)
				endpoint.jsonWriter.AssertNotCalled(t, "EncodeJSON", mock.Anything, mock.Anything, mock.Anything)
				endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventTokenIssuedAuthorizationCodeResponse, mock.Anything)
			})
		}
	})

	t.Run("stale authorization answers generically without user_disabled or issuance audit", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"direct sentinel", issuance.ErrAuthorizationCodeStale},
			{"wrapped sentinel", errs.Wrap(issuance.ErrAuthorizationCodeStale, "wrapped")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				endpoint := newTokenEndpoint(t)
				code := &record.Code{
					ID:                42,
					ClientID:          7,
					UserID:            13,
					SessionIdentifier: "sid-stale",
					Client:            record.Client{ID: 7, ClientIdentifier: "test_client"},
				}
				endpoint.validates(&protocolvalidation.AuthorizationCodeGrant{Code: code})

				endpoint.issuer.On("IssueAuthorizationCodeGrant", mock.Anything, mock.Anything, code, "").
					Return(nil, tc.err).Once()
				endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
					var detail *oauth.ErrorDetail
					ok := errors.As(err, &detail)
					return ok && detail.Code() == "invalid_grant" && detail.Description() == "Code is invalid." &&
						detail.HTTPStatus() == http.StatusBadRequest
				})).Return().Once()

				endpoint.post(t, "grant_type=authorization_code&code=abc&redirect_uri=http://example.com&client_id=test_client")

				endpoint.assertExpectations(t)
				endpoint.jsonWriter.AssertNotCalled(t, "EncodeJSON", mock.Anything, mock.Anything, mock.Anything)
				endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("storage or signing fault keeps ordinary failure reporting", func(t *testing.T) {
		endpoint := newTokenEndpoint(t)
		code := &record.Code{ID: 42, ClientID: 7, UserID: 13}
		endpoint.validates(&protocolvalidation.AuthorizationCodeGrant{Code: code})

		fault := errs.New("database commit failed")
		endpoint.issuer.On("IssueAuthorizationCodeGrant", mock.Anything, mock.Anything, code, "").
			Return(nil, fault).Once()
		endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
			var detail *oauth.ErrorDetail
			return errors.Is(err, fault) && !errors.As(err, &detail)
		})).Return().Once()

		endpoint.post(t, "grant_type=authorization_code&code=abc&redirect_uri=http://example.com&client_id=test_client")

		endpoint.assertExpectations(t)
		endpoint.jsonWriter.AssertNotCalled(t, "EncodeJSON", mock.Anything, mock.Anything, mock.Anything)
		endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// TestHandleTokenPost_Refresh_ConcurrentDoubleSpendLoses pins the answer to a refresh whose claim was
// lost (issuance.ErrRefreshTokenNotClaimed): refused, and nothing audited (#128). That the lost claim
// cascades over nothing and mints nothing is the issuer's, pinned in issuance's
// TestIssueRefreshTokenGrant_ALostClaimContainsAndMintsNothing.
//
// What it does NOT prove: the inter-request ordering that produced this state. A mocked unit test
// fixes the state and asserts the resulting branch; no mocked test can establish that one HTTP
// request really arrived before another. Its sibling for the other branch is the replayed subtest
// inside TestHandleTokenPost.
func TestHandleTokenPost_Refresh_ConcurrentDoubleSpendLoses(t *testing.T) {
	endpoint := newTokenEndpoint(t)
	endpoint.validates(codeRefreshGrant(false))

	endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
		Return(nil, nil, issuance.ErrRefreshTokenNotClaimed).Once()
	endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
		var detail *oauth.ErrorDetail
		ok := errors.As(err, &detail)
		return ok && detail.Code() == "invalid_grant" &&
			detail.Description() == "This refresh token has been revoked." &&
			detail.HTTPStatus() == http.StatusBadRequest
	})).Return().Once()

	endpoint.post(t, "grant_type=refresh_token&refresh_token=raced")

	endpoint.assertExpectations(t)
	endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleTokenPost_Refresh_Replay_AuditsContainment asserts the replay-containment
// audit payload EXACTLY. It lives at the unit tier deliberately: the mock logger makes
// the payload observable, and the integration tier cannot see it at all (#128).
//
// Both linkage shapes are run against the same expectations on purpose. A security-event
// consumer must not need flow-specific logic to identify the client and user, which is
// where this departs from EventTokenIssuedRefreshTokenResponse (codeID on one shape,
// userID/clientID on the other).
//
// The exact-key assertion is what pins the two negative requirements from decision 8: the
// payload carries neither the presented refresh token itself nor a list of revoked JTIs.
// A set-based update yields an exact COUNT but not an exact cross-engine row set, and an
// inaccurate security field is worse than an omitted one.
//
// Containment itself, and that a replay reaches neither the flow gate nor the claim nor the mint,
// is the issuer's: issuance's TestIssueRefreshTokenGrant_AReplayContainsItsFamilyAndGoesNoFurther.
func TestHandleTokenPost_Refresh_Replay_AuditsContainment(t *testing.T) {
	const (
		presentedJTI = "jti-presented"
		familyJTI    = "jti-family"
		clientID     = int64(123)
		userID       = int64(456)
	)

	testCases := []struct {
		name     string
		grant    *protocolvalidation.RefreshTokenGrant
		wantFlow string
	}{
		// The principal fields come from the loaded code on this shape.
		{name: "authorization code family", grant: codeRefreshGrant(true), wantFlow: "auth_code"},
		// No code at all: the client and user are on the refresh token row.
		{name: "ROPC family", grant: ropcRefreshGrant(true), wantFlow: "ropc"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := newTokenEndpoint(t)
			endpoint.validates(tc.grant)

			// Two live members transitioned, so this is a real containment.
			endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
				Return(nil, nil, &issuance.RefreshTokenReplayedError{FamilyRevokedCount: 2}).Once()

			var logged []map[string]interface{}
			endpoint.auditLogger.On("Log", mock.Anything, audit.EventRefreshTokenReplayDetected, mock.AnythingOfType("map[string]interface {}")).
				Run(func(args mock.Arguments) {
					logged = append(logged, args.Get(2).(map[string]interface{}))
				}).Return()

			endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
				var detail *oauth.ErrorDetail
				ok := errors.As(err, &detail)
				return ok && detail.Code() == "invalid_grant" &&
					detail.Description() == "This refresh token has been revoked."
			})).Return().Once()

			endpoint.post(t, "grant_type=refresh_token&refresh_token=replayed")

			endpoint.assertExpectations(t)

			require.Len(t, logged, 1, "exactly one replay event must be emitted")
			assert.Equal(t, map[string]interface{}{
				"presented_refresh_token_jti": presentedJTI,
				"first_refresh_token_jti":     familyJTI,
				"revoked_count":               int64(2),
				"client_id":                   clientID,
				"user_id":                     userID,
				"flow":                        tc.wantFlow,
			}, logged[0], "the replay payload must carry exactly these six fields")
		})
	}
}

// TestHandleTokenPost_Refresh_Replay_ContainmentErrorReturns500 pins that a failed
// containment is surfaced rather than swallowed, and that no event is emitted for it.
//
// Emitting on a failed containment would be worse than emitting nothing: the event's
// contract is that it records members actually revoked, and a failure revoked none. The issuer
// returns the failure itself rather than a RefreshTokenReplayedError, which issuance's
// TestIssueRefreshTokenGrant_AFailedContainmentIsAFault pins.
func TestHandleTokenPost_Refresh_Replay_ContainmentErrorReturns500(t *testing.T) {
	endpoint := newTokenEndpoint(t)
	endpoint.validates(codeRefreshGrant(true))

	failure := oauth.NewErrorDetailWithHTTPStatus("server_error", "Failed to contain family", http.StatusInternalServerError)
	endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
		Return(nil, nil, failure).Once()
	endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, failure).Return().Once()

	endpoint.post(t, "grant_type=refresh_token&refresh_token=replayed")

	endpoint.assertExpectations(t)
	// No event, and no invalid_grant either: the request did not get a clean refusal,
	// it got a server error.
	endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	endpoint.jsonWriter.AssertNumberOfCalls(t, "JSONError", 1)
}

// TestHandleTokenPost_ScopeReachesTheValidatorAsGiven proves the handler hands the scope to the
// validator as the request gave it, for every grant: the validator judges its syntax and normalizes
// it, once the client has authenticated (#905 decisions 2 and 4), and
// TestValidateTokenRequest_ScopeSyntax pins both. A malformed scope is no longer refused here, before
// the client is known.
//
// The validator is mocked with mock.MatchedBy so the scope it receives is captured rather than
// merely type-checked. Each row returns a validation error afterwards, because what is under test is
// the input handed over, not what happens next.
func TestHandleTokenPost_ScopeReachesTheValidatorAsGiven(t *testing.T) {
	// omittedScope distinguishes "no scope parameter in the form" from "scope=<something>".
	const omittedScope = "\x00omitted\x00"

	testCases := []struct {
		name      string
		grantType string
		rawScope  string
		wantScope string
	}{
		{"one space between two scopes", "client_credentials", "billing-api:read billing-api:write", "billing-api:read billing-api:write"},
		{"a duplicate scope is not dropped here", "client_credentials", "billing-api:read billing-api:read", "billing-api:read billing-api:read"},
		{"surrounding spaces, client credentials", "client_credentials", "  billing-api:read  ", "  billing-api:read  "},
		{"a run of spaces, refresh", "refresh_token", "billing-api:read  billing-api:write", "billing-api:read  billing-api:write"},
		{"spaces alone, password", "password", "   ", "   "},
		{"spaces alone, authorization code", "authorization_code", "   ", "   "},
		{"an omitted scope", "client_credentials", omittedScope, ""},
		// A different wire format from the row above, `scope=`, which PostForm.Get also reads as "":
		// it is treated as omitted, as plenty of HTTP clients serialize empty values (#244).
		{"an explicitly empty scope=", "client_credentials", "", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			jsonWriter := handlersmocks.NewJSONWriter(t)
			database := datamocks.NewDatabase(t)
			tokenIssuer := handlersmocks.NewTokenIssuer(t)
			tokenValidator := handlersmocks.NewTokenValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

			form := url.Values{"grant_type": {tc.grantType}, "client_id": {"test_client"}}
			if tc.rawScope != omittedScope {
				form.Set("scope", tc.rawScope)
			}

			req, _ := http.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
			req = withSettings(req, &record.Settings{})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()

			validationError := oauth.NewErrorDetailWithHTTPStatus("invalid_request", "stop here", http.StatusBadRequest)
			tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.MatchedBy(
				func(input *protocolvalidation.ValidateTokenRequestInput) bool {
					return input.Scope == tc.wantScope
				})).Return(nil, validationError).Once()
			jsonWriter.On("JSONError", rr, req, validationError).Return()

			handler.ServeHTTP(rr, req)

			// AssertExpectations is what proves the scope matched: an input whose Scope differed
			// would not satisfy MatchedBy, so the expectation would go unmet.
			tokenValidator.AssertExpectations(t)
			jsonWriter.AssertExpectations(t)
		})
	}
}

// TestHandleTokenPost_ScopeDenialAudit covers the audit half of the #104 work.
//
// Before this, a successful client credentials issuance logged only clientId, so there was no
// record of which scopes were granted to whom, and a denial logged nothing at all. Exploitation of
// the cross-resource escalation therefore cannot be reconstructed for any period before the fix.
//
// Deliberately thin on WHICH requests are denied, since stage 1's validator table owns that. What
// these four cases pin is that a denial reaches the audit logger, that the predicate is not gated on
// grant type, and that there is exactly one call site.
func TestHandleTokenPost_ScopeDenialAudit(t *testing.T) {
	newHandler := func(t *testing.T) (*handlersmocks.JSONWriter, *handlersmocks.TokenValidator,
		*handlersmocks.TokenIssuer, *handlersmocks.AuditLogger, http.HandlerFunc) {
		t.Helper()
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		tokenIssuer := handlersmocks.NewTokenIssuer(t)
		tokenValidator := handlersmocks.NewTokenValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		return jsonWriter, tokenValidator, tokenIssuer, auditLogger,
			HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())
	}

	// Rows 1 and 2 differ ONLY in grant type. Row 2 fails if a GrantType check is ever added to the
	// predicate, which would leave ROPC scope probing unlogged despite being the identical signal.
	// Row 3 is the refresh arm's request for a scope beyond its grant, which answered invalid_grant
	// and went unaudited until #425 gave it invalid_scope; the audited scope is the request's, not
	// the grant's.
	for _, tc := range []struct {
		name        string
		grantType   string
		form        string
		description string
		wantScope   string
	}{
		{
			name:        "client credentials scope denial is audited",
			grantType:   "client_credentials",
			form:        "grant_type=client_credentials&client_id=test_client&client_secret=s&scope=reports-api:read",
			description: "Permission to access scope 'reports-api:read' is not granted to the client.",
			wantScope:   "reports-api:read",
		},
		{
			name:        "ROPC scope denial is audited too",
			grantType:   "password",
			form:        "grant_type=password&client_id=test_client&username=u&password=p&scope=reports-api:read",
			description: "Permission to access scope 'reports-api:read' is not granted to the client.",
			wantScope:   "reports-api:read",
		},
		{
			name:        "a refresh asking beyond its grant is audited",
			grantType:   "refresh_token",
			form:        "grant_type=refresh_token&client_id=test_client&client_secret=s&refresh_token=rt&scope=openid+reports-api:read",
			description: "Scope 'reports-api:read' is not recognized. The original access token does not grant the 'reports-api:read' permission.",
			wantScope:   "openid reports-api:read",
		},
		{
			name:        "ROPC offline_access alone is audited",
			grantType:   "password",
			form:        "grant_type=password&client_id=test_client&username=u&password=p&scope=offline_access",
			description: "The 'scope' parameter holds only 'offline_access', which grants nothing by itself. Include at least one other scope, such as 'openid' or a resource:permission scope.",
			wantScope:   "offline_access",
		},
		{
			name:        "a refresh narrowed to offline_access alone is audited",
			grantType:   "refresh_token",
			form:        "grant_type=refresh_token&client_id=test_client&client_secret=s&refresh_token=rt&scope=offline_access",
			description: "The 'scope' parameter holds only 'offline_access', which grants nothing by itself. Include at least one other scope, such as 'openid' or a resource:permission scope.",
			wantScope:   "offline_access",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jsonWriter, tokenValidator, _, auditLogger, handler := newHandler(t)

			req, _ := http.NewRequest("POST", "/token", strings.NewReader(tc.form))
			req = withSettings(req, &record.Settings{})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()

			denial := oauth.NewErrorDetailWithHTTPStatus("invalid_scope", tc.description,
				http.StatusBadRequest)
			tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything,
				mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).Return(nil, denial)

			auditLogger.On("Log", mock.Anything, audit.EventTokenScopeDenied, mock.MatchedBy(
				func(details map[string]interface{}) bool {
					return details["client_identifier"] == "test_client" &&
						details["grant_type"] == tc.grantType &&
						details["scope"] == tc.wantScope
				})).Return()

			jsonWriter.On("JSONError", rr, req, denial).Return()

			handler.ServeHTTP(rr, req)

			auditLogger.AssertExpectations(t)
			jsonWriter.AssertExpectations(t)
		})
	}

	// Row 3 asserts the ABSENCE of an event, which looks like an oversight and is not. A malformed
	// scope is refused before the grant authenticates its principal: on the password grant before the
	// user's password, on the refresh grant before the token, so a public client's row would record
	// a caller-chosen client_id that nothing proved. It was refused before the client was known until
	// #905 moved it below client authentication, and went unaudited there too; the validator returns
	// ErrMalformedScope for it, and the audit tells it apart by value. A predicate that drops that
	// exclusion passes every other row and fails only this one.
	t.Run("a malformed scope emits no audit event", func(t *testing.T) {
		jsonWriter, tokenValidator, _, auditLogger, handler := newHandler(t)

		form := url.Values{
			"grant_type": {"client_credentials"},
			"client_id":  {"test_client"},
			"scope":      {"   "},
		}
		req, _ := http.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything,
			mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
			Return(nil, protocolvalidation.ErrMalformedScope).Once()
		jsonWriter.On("JSONError", rr, req, protocolvalidation.ErrMalformedScope).Return()

		// No auditLogger expectation is registered. handlersmocks.NewAuditLogger(t) fails the test
		// if Log is called without a matching expectation, so registering nothing IS the assertion.
		handler.ServeHTTP(rr, req)

		jsonWriter.AssertExpectations(t)
		tokenValidator.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	// Row 4: the forensic field on the success path. Nothing asserted this payload's shape before.
	t.Run("successful issuance records the scope", func(t *testing.T) {
		jsonWriter, tokenValidator, tokenIssuer, auditLogger, handler := newHandler(t)

		form := "grant_type=client_credentials&client_id=test_client&client_secret=s&scope=billing-api:read"
		req, _ := http.NewRequest("POST", "/token", strings.NewReader(form))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		mockClient := &record.Client{ID: 42, ClientIdentifier: "test_client"}
		tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything,
			mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
			Return(&protocolvalidation.ClientCredentialsGrant{Client: mockClient, Scope: "billing-api:read"}, nil)

		tokenResponse := &oauth.TokenResponse{AccessToken: "at", TokenType: "Bearer", ExpiresIn: 3600}
		tokenIssuer.On("IssueClientCredentialsGrant", req.Context(), mock.Anything, mockClient, "billing-api:read", "").
			Return(tokenResponse, nil)

		auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedClientCredentialsResponse, mock.MatchedBy(
			func(details map[string]interface{}) bool {
				clientID, ok := details["client_id"].(int64)
				return ok && clientID == mockClient.ID && details["scope"] == "billing-api:read"
			})).Return()

		jsonWriter.On("EncodeJSON", rr, req, tokenResponse).Return()

		handler.ServeHTTP(rr, req)

		auditLogger.AssertExpectations(t)
		tokenIssuer.AssertExpectations(t)
		jsonWriter.AssertExpectations(t)
	})
}

// TestHandleTokenPost_ROPC_IgnoresBrowserSession pins that the HANDLER never forwards a
// session identifier from the request into a password grant.
//
// Scope note: the token issuer is mocked here, so this proves the handoff and nothing about
// the tokens themselves. That neither generated token carries a sid is proven separately, in
// issuance's TestIssuePasswordGrant_* and TestMintROPCRefreshTokens cases.
// Neither half substitutes for the other.
//
// This closes a real leak rather than guarding a hypothetical. middleware.SessionIdentifier
// is mounted globally with router.Use, so a browser cookie's session lands in the request
// context even on /auth/token. The handler used to copy that into ROPCGrantInput, and the
// shared ROPC input builder forwarded it into ID-token generation. A password grant for
// user B, made while the browser happened to be logged in as user A, therefore received an
// ID token carrying A's session identifier.
//
// The fix was structural: ROPCGrantInput no longer has the field, so this test asserts the
// handler builds an input the type cannot even express a session on, with a session
// identifier deliberately present in the context to prove it is ignored rather than merely
// absent (#106).
func TestHandleTokenPost_ROPC_IgnoresBrowserSession(t *testing.T) {
	jsonWriter := handlersmocks.NewJSONWriter(t)
	database := datamocks.NewDatabase(t)
	tokenIssuer := handlersmocks.NewTokenIssuer(t)
	tokenValidator := handlersmocks.NewTokenValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

	form := "grant_type=password&client_id=test_client&username=u&password=p&scope=openid"
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(form))
	req = withSettings(req, &record.Settings{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// A DIFFERENT user's browser session, present exactly as the global middleware would
	// leave it. Nothing in a password grant may consume this.
	req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "some-other-users-browser-session"))
	rr := httptest.NewRecorder()

	client := &record.Client{ID: 1, ClientIdentifier: "test_client"}
	user := &record.User{ID: 42, Subject: fake.UUID(), AuthStateGeneration: 7}

	tokenValidator.On("ValidateTokenRequest", mock.Anything, mock.Anything,
		mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
		Return(&protocolvalidation.PasswordGrant{Client: client, User: user, Scope: "openid"}, nil)

	var captured *issuance.ROPCGrantInput
	tokenIssuer.On("IssuePasswordGrant", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) { captured = args.Get(2).(*issuance.ROPCGrantInput) }).
		Return(&oauth.TokenResponse{AccessToken: "at", TokenType: "Bearer"}, nil)

	auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedROPCResponse, mock.Anything).Return()
	jsonWriter.On("EncodeJSON", rr, mock.Anything, mock.Anything).Return()

	handler.ServeHTTP(rr, req)

	require.NotNil(t, captured, "IssuePasswordGrant was never called")
	assert.Equal(t, client, captured.Client)
	assert.Equal(t, user, captured.User)
	// The generation travels on the validated User snapshot, which is what the issuer stamps
	// initial ROPC tokens from (#106 decision 13).
	assert.EqualValues(t, 7, captured.User.AuthStateGeneration)
}

// TestHandleTokenPost_SupersededRefreshTokenIsSurfaced is the handler-layer smoke case for
// the generation boundary (#106 stage 3). Deliberately thin: the comparison logic is owned
// exhaustively by TestValidateTokenRequest_AuthStateGeneration in the validator package, and
// the validator is a mock here, so this can only show that the handler passes the rejection
// through to the client rather than swallowing it or turning it into a 500.
//
// It also pins that neither audit branch fires. The generation rejection is invalid_grant,
// which is not a UserDisabledError and not invalid_scope, so a superseded refresh token must not
// be recorded as either. Stage 5 adds the event that does cover this.
func TestHandleTokenPost_SupersededRefreshTokenIsSurfaced(t *testing.T) {
	jsonWriter := handlersmocks.NewJSONWriter(t)
	database := datamocks.NewDatabase(t)
	tokenIssuer := handlersmocks.NewTokenIssuer(t)
	tokenValidator := handlersmocks.NewTokenValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())

	formData := "grant_type=refresh_token&refresh_token=superseded&client_id=test_client"
	req, _ := http.NewRequest("POST", "/token", strings.NewReader(formData))
	req = withSettings(req, &record.Settings{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	// The exact error the validator's refresh grant returns on a generation mismatch.
	supersededErr := oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
		"The refresh token is invalid because it was superseded.", http.StatusBadRequest)

	tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).
		Return(nil, supersededErr)

	jsonWriter.On("JSONError", rr, req, supersededErr).Return().Once()

	handler.ServeHTTP(rr, req)

	jsonWriter.AssertExpectations(t)
	tokenValidator.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// TestHandleTokenPost_ROPC_SpendsTheLimiterBudgetOnAWrongGuessOnly is seam 2 for the
// password grant: the handler driven through a real middleware.RateLimiter, so what is
// asserted is the limiter's own observable behaviour rather than a spy reporting that a
// method was called.
//
// Through the middleware rather than directly, and this is the point of the case. The
// reservation the handler converts is placed by the limiter and lives in the request
// context, so a handler invoked on a bare request has nothing to convert and
// RecordCredentialFailure is a no-op. A case written that way passes while proving nothing.
//
// The budgets and keys are pinned at seam 1 in authserver/internal/middleware. What is new here is the
// predicate: which of the validator's failures is a guess against an account, and which is
// not. Only a protocolvalidation.WrongCredentialsError is (#908 decision 2). Charging one of the
// others would let a caller spend an account's budget, shared with the browser password form,
// without ever guessing a password (#219), or let an app retrying a right password lock its user
// out of the sign-in form (#908).
func TestHandleTokenPost_ROPC_SpendsTheLimiterBudgetOnAWrongGuessOnly(t *testing.T) {
	const tightBudget = 10 // failures per 15 minutes per (account, client block)
	const username = "victim@example.com"
	// SHA-256 of username, computed outside this code: the address a password grant names is
	// recorded only as its digest (#522 decision 10).
	const usernameDigest = "ffbe8cff4f9f8d8b109460f975c343e942cd4c3ed191323eb83374ae2ea4de5f"

	// newHandler wires one handler behind its own limiter, the way routes.go does. failure
	// is what ValidateTokenRequest answers every time; nil means the grant succeeds.
	newHandler := func(t *testing.T, failure error) (http.Handler, *handlersmocks.AuditLogger) {
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		tokenIssuer := handlersmocks.NewTokenIssuer(t)
		tokenValidator := handlersmocks.NewTokenValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		if failure != nil {
			tokenValidator.On("ValidateTokenRequest", mock.Anything, mock.Anything, mock.Anything).
				Return(nil, failure)
			jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Return()
		} else {
			client := &record.Client{ID: 1, ClientIdentifier: "app"}
			user := &record.User{ID: 42, Subject: fake.UUID()}
			tokenValidator.On("ValidateTokenRequest", mock.Anything, mock.Anything, mock.Anything).
				Return(&protocolvalidation.PasswordGrant{Client: client, User: user, Scope: "openid"}, nil)
			tokenIssuer.On("IssuePasswordGrant", mock.Anything, mock.Anything, mock.Anything).
				Return(&oauth.TokenResponse{AccessToken: "at", TokenType: "Bearer"}, nil)
			jsonWriter.On("EncodeJSON", mock.Anything, mock.Anything, mock.Anything).Return()
		}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()

		rateLimiter := newTestRateLimiter(nil)
		handler := HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, rateLimiter, testTokenMetrics(), testTokenProofs())

		return rateLimiter.LimitROPC(handler), auditLogger
	}

	// post submits one password grant from a fixed host and reports the status. A refusal
	// is the limiter's 429; anything the handler answers leaves the recorder's default 200,
	// since JSONError and EncodeJSON are mocks that write nothing.
	post := func(handler http.Handler) int {
		form := url.Values{
			"grant_type": {"password"},
			"client_id":  {"app"},
			"username":   {username},
			"password":   {"guess"},
		}
		req, _ := http.NewRequest("POST", "/auth/token", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.7:5000"
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	// spends drives the budget and reports whether the attempt past it was refused, which
	// is the only observable difference between a failure that was charged and one that
	// was not.
	spends := func(t *testing.T, failure error) bool {
		t.Helper()
		handler, _ := newHandler(t, failure)
		for i := 0; i < tightBudget; i++ {
			if code := post(handler); code != http.StatusOK {
				t.Fatalf("attempt %d: got code %d, want it to reach the handler", i+1, code)
			}
		}
		return post(handler) == http.StatusTooManyRequests
	}

	// The validator's refusal of a wrong password, an address with no account and an account
	// with no password yet.
	wrongGuess := &protocolvalidation.WrongCredentialsError{Detail: oauth.NewErrorDetailWithHTTPStatus(
		"invalid_grant", "Invalid resource owner credentials.", http.StatusBadRequest)}

	// passwordFormStillChecks drives attempts refusals of failure through one limiter, each
	// reaching the handler, then reports whether the sign-in form's password check for the same
	// account from the same address still runs: what the user the refusal sends to the browser
	// needs (#908).
	passwordFormStillChecks := func(t *testing.T, failure error, attempts int) bool {
		t.Helper()
		jsonWriter := handlersmocks.NewJSONWriter(t)
		tokenValidator := handlersmocks.NewTokenValidator(t)
		tokenValidator.On("ValidateTokenRequest", mock.Anything, mock.Anything, mock.Anything).Return(nil, failure)
		jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.Anything).Return()
		quietAudit := handlersmocks.NewAuditLogger(t)
		quietAudit.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
		rateLimiter := newTestRateLimiter(nil)
		token := rateLimiter.LimitROPC(HandleTokenPost(jsonWriter, datamocks.NewDatabase(t), handlersmocks.NewTokenIssuer(t), tokenValidator, quietAudit, rateLimiter, testTokenMetrics(), testTokenProofs()))
		for i := 0; i < attempts; i++ {
			require.Equal(t, http.StatusOK, post(token), "attempt %d should reach the handler", i+1)
		}
		reached := false
		passwordForm := rateLimiter.LimitPwd(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusNoContent)
		}))
		req := httptest.NewRequest(http.MethodPost, "/auth/pwd",
			strings.NewReader(url.Values{"email": {username}, "password": {"the-right-one"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.7:5000"
		rr := httptest.NewRecorder()
		passwordForm.ServeHTTP(rr, req)
		return rr.Code == http.StatusNoContent && reached
	}

	t.Run("a wrong guess fills the budget and the next attempt gets the oauth 429", func(t *testing.T) {
		handler, _ := newHandler(t, wrongGuess)
		for i := 0; i < tightBudget; i++ {
			assert.Equal(t, http.StatusOK, post(handler), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler),
			"attempt %d should be refused by the limiter", tightBudget+1)
	})

	t.Run("a wrong guess closes the sign-in form's password check for the account", func(t *testing.T) {
		assert.False(t, passwordFormStillChecks(t, wrongGuess, tightBudget), "shared means one budget")
	})

	t.Run("a wrong guess emits ropc_auth_failed, with the account and the client named", func(t *testing.T) {
		handler, auditLogger := newHandler(t, wrongGuess)
		assert.Equal(t, http.StatusOK, post(handler))
		// Declared since the grant was written and never fired until now (#126).
		auditLogger.AssertCalled(t, "Log", mock.Anything, audit.EventROPCAuthFailed, map[string]interface{}{
			"email_digest":      usernameDigest,
			"client_identifier": "app",
		})
	})

	t.Run("the recorded address is normalized, so it names the bucket the limiter keyed", func(t *testing.T) {
		handler, auditLogger := newHandler(t, wrongGuess)
		form := url.Values{
			"grant_type": {"password"},
			"client_id":  {"app"},
			"username":   {"  Victim@Example.COM "},
			"password":   {"guess"},
		}
		req, _ := http.NewRequest("POST", "/auth/token", strings.NewReader(form.Encode()))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.7:5000"
		handler.ServeHTTP(httptest.NewRecorder(), req)
		auditLogger.AssertCalled(t, "Log", mock.Anything, audit.EventROPCAuthFailed, map[string]interface{}{
			"email_digest":      usernameDigest,
			"client_identifier": "app",
		})
	})

	// The refusals that come after a right password: invalid_grant on the wire, as a wrong guess is,
	// and none of them a WrongCredentialsError. Each is recorded, as every invalid_grant on this
	// grant is, and none is charged: the budget is the one the sign-in form spends, and an app
	// retrying a right password must not lock the user out of the browser sign-in the refusal sends
	// them to, nor its other users behind the same address out of the grant (#908 decision 1).
	rightPasswordRefusals := []struct {
		name string
		err  error
	}{
		{"a user with two-factor authentication", oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			"Resource owner password credentials grant is not available for accounts with "+
				"two-factor authentication enabled. Please use the authorization code flow instead.",
			http.StatusBadRequest)},
		{"a disabled user", &protocolvalidation.UserDisabledError{Detail: oauth.NewErrorDetailWithHTTPStatus(
			"invalid_grant", "The user account is disabled.", http.StatusBadRequest), UserID: 42}},
		{"a legal document owed", oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			protocolvalidation.LegalDocumentsOwedErrorMsg, http.StatusBadRequest)},
		// Whatever its description: the code alone is no longer read as a guess (#908 decision 2).
		{"an invalid_grant that is not a WrongCredentialsError", oauth.NewErrorDetailWithHTTPStatus(
			"invalid_grant", "Invalid resource owner credentials.", http.StatusBadRequest)},
	}
	for _, tc := range rightPasswordRefusals {
		t.Run(tc.name+" spends nothing", func(t *testing.T) {
			assert.False(t, spends(t, tc.err), "the password was right, so the refusal is not a guess")
		})
		t.Run(tc.name+" leaves the sign-in form's password check open", func(t *testing.T) {
			// Past pwd_account_net's 10 and ropc_ip's 30.
			assert.True(t, passwordFormStillChecks(t, tc.err, 5*tightBudget),
				"the sign-in form still checks the password of the account the refusal sends there")
		})
		t.Run(tc.name+" emits ropc_auth_failed", func(t *testing.T) {
			handler, auditLogger := newHandler(t, tc.err)
			assert.Equal(t, http.StatusOK, post(handler))
			auditLogger.AssertCalled(t, "Log", mock.Anything, audit.EventROPCAuthFailed, map[string]interface{}{
				"email_digest":      usernameDigest,
				"client_identifier": "app",
			})
		})
	}

	t.Run("a disabled user also emits user_disabled", func(t *testing.T) {
		disabled := &protocolvalidation.UserDisabledError{Detail: oauth.NewErrorDetailWithHTTPStatus(
			"invalid_grant", "The user account is disabled.", http.StatusBadRequest), UserID: 42}
		handler, auditLogger := newHandler(t, disabled)
		assert.Equal(t, http.StatusOK, post(handler))
		// The user the validator refused, as the event's other sites name it (#522 decision 7).
		auditLogger.AssertCalled(t, "Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"client_identifier": "app",
			"user_id":           int64(42),
		})
	})

	// The three error codes that are not a guess against the account. Each names the gate that
	// must not charge it.
	notCharged := []struct {
		name string
		err  error
	}{
		{"unauthorized_client, the grant is switched off for this client",
			oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
				"The client is not authorized to use the resource owner password credentials grant type.",
				http.StatusBadRequest)},
		// Answered before the account is looked up, so a right password is not a failed guess (#533).
		{"unauthorized_client, the client's default ACR level is level 2 (mandatory)",
			oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
				"Resource owner password credentials grant is not available for a client whose "+
					"default ACR level is urn:goiabada:level2_mandatory. Please use the authorization code flow instead.",
				http.StatusBadRequest)},
		{"invalid_request, a parameter is missing",
			oauth.NewErrorDetailWithHTTPStatus("invalid_request",
				"Missing required password parameter.", http.StatusBadRequest)},
		{"invalid_client, the client failed to authenticate",
			oauth.NewErrorDetailWithHTTPStatus("invalid_client",
				"Client authentication failed.", http.StatusUnauthorized)},
		// Before #437 this was invalid_grant and needed an exclusion by value of its own (#219).
		{"invalid_client, the client is disabled and no credential was read",
			protocolvalidation.NewErrorDetailWithHTTPStatusAndWWWAuthenticate("invalid_client",
				"Client is disabled.", http.StatusUnauthorized, clientauth.BasicChallenge)},
	}
	for _, tc := range notCharged {
		t.Run(tc.name+" spends nothing", func(t *testing.T) {
			assert.False(t, spends(t, tc.err),
				"this failure compared no credential against %s, so it must not spend the account's budget", username)
		})
		t.Run(tc.name+" emits no ropc_auth_failed", func(t *testing.T) {
			handler, auditLogger := newHandler(t, tc.err)
			assert.Equal(t, http.StatusOK, post(handler))
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventROPCAuthFailed, mock.Anything)
		})
	}

	t.Run("a successful grant spends nothing", func(t *testing.T) {
		handler, auditLogger := newHandler(t, nil)
		// Well past the budget. A tier that counted every request would refuse the 11th,
		// which is a machine-driven integration throttled for authenticating successfully.
		for i := 0; i < 40; i++ { // past ropc_ip's 30 too, which counts failures only
			assert.Equal(t, http.StatusOK, post(handler), "grant %d should succeed", i+1)
		}
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventROPCAuthFailed, mock.Anything)
	})
}

// theseSettings matches the very settings value a test put on its request, by identity, so a
// handler that built its own or read another request's would match nothing.
func theseSettings(want *record.Settings) interface{} {
	return mock.MatchedBy(func(got *record.Settings) bool { return got == want })
}

// withSettings puts resolved settings on a request, as the settings middleware does.
func withSettings(req *http.Request, settings *record.Settings) *http.Request {
	return req.WithContext(reqctx.WithSettings(req.Context(), settings))
}

// TestHandleTokenPost_Refresh_FlowDisabledAnswer pins the answer to a refresh the issuer refused
// because the flow that minted its token is switched off for the client (#250): unauthorized_client,
// worded for that flow. The truth table of when the gate refuses, and that it sits below containment
// and above the claim, is the issuer's: issuance's TestIssueRefreshTokenGrant_FlowGate and
// TestIssueRefreshTokenGrant_ContainmentPrecedesTheFlowGate.
func TestHandleTokenPost_Refresh_FlowDisabledAnswer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		grant       *protocolvalidation.RefreshTokenGrant
		wantRefusal string
	}{
		// The refusal the password grant itself answers, so an operator reads one story about
		// turning ROPC off.
		{"a password grant's token", ropcRefreshGrant(false), protocolvalidation.ROPCNotAuthorizedErrorMsg},
		// The authorization code half keeps the refusal it had, word for word.
		{"an authorization code's token", codeRefreshGrant(false), authCodeNotAuthorizedErrorMsg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := newTokenEndpoint(t)
			endpoint.validates(tc.grant)

			endpoint.issuer.On("IssueRefreshTokenGrant", mock.Anything, mock.Anything, mock.Anything).
				Return(nil, nil, issuance.ErrRefreshFlowDisabled).Once()
			endpoint.jsonWriter.On("JSONError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
				var detail *oauth.ErrorDetail
				ok := errors.As(err, &detail)
				return ok && detail.Code() == "unauthorized_client" &&
					detail.Description() == tc.wantRefusal &&
					detail.HTTPStatus() == http.StatusBadRequest
			})).Return().Once()

			endpoint.post(t, "grant_type=refresh_token&refresh_token=live")

			endpoint.assertExpectations(t)
			// The gate is not containment: nothing is audited.
			endpoint.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestHandleTokenPost_RedemptionRegistrationRefusalAudit covers the handler half of #241 decision
// 10: a code refused because its own redirect URI was deregistered has to reach the audit logger,
// because the admin console and GET /api/v1/admin/audit-logs are the surfaces an operator can ask
// "did pulling that callback stop anything" on. A server log line is not one of them.
//
// Thin on WHICH redemptions are refused, since the validator's own table owns that. What these two
// cases pin is the discrimination, which is the whole of decision 8's name-not-payload rule: the
// event fires on the sentinel and on nothing else that carries invalid_grant.
func TestHandleTokenPost_RedemptionRegistrationRefusalAudit(t *testing.T) {
	newHandler := func(t *testing.T) (*handlersmocks.JSONWriter, *handlersmocks.TokenValidator,
		*handlersmocks.AuditLogger, http.HandlerFunc) {
		t.Helper()
		jsonWriter := handlersmocks.NewJSONWriter(t)
		database := datamocks.NewDatabase(t)
		tokenIssuer := handlersmocks.NewTokenIssuer(t)
		tokenValidator := handlersmocks.NewTokenValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		return jsonWriter, tokenValidator, auditLogger,
			HandleTokenPost(jsonWriter, database, tokenIssuer, tokenValidator, auditLogger, noCredentialFailures{}, testTokenMetrics(), testTokenProofs())
	}

	const form = "grant_type=authorization_code&client_id=test_client&client_secret=s&" +
		"code=the_code&redirect_uri=https%3A%2F%2Fexample.com%2Fcallback"

	t.Run("a deregistered redirect URI on the code is audited", func(t *testing.T) {
		jsonWriter, tokenValidator, auditLogger, handler := newHandler(t)

		req, _ := http.NewRequest("POST", "/token", strings.NewReader(form))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		refusal := protocolvalidation.ErrCodeRedirectURIDeregistered
		tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything,
			mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).Return(nil, refusal)

		auditLogger.On("Log", mock.Anything, audit.EventRedemptionRefusedRedirectURI, mock.MatchedBy(
			func(details map[string]interface{}) bool {
				// client_identifier, the request's string, matching the neighbouring events.
				// Unlike EventTokenScopeDenied's it has been PROVED rather than asserted: this
				// refusal is reachable only below client authentication and PKCE.
				return details["client_identifier"] == "test_client"
			})).Return()

		jsonWriter.On("JSONError", rr, req, mock.Anything).Return()

		handler.ServeHTTP(rr, req)

		auditLogger.AssertExpectations(t)
	})

	t.Run("an ordinary invalid_grant refusal emits no registration event", func(t *testing.T) {
		// The ABSENCE case, and it is the point of the whole test. The validator answers a
		// revoked code, a superseded generation, a cross-bound session and a submitted URI that
		// differs from the code's all with invalid_grant, so a predicate keyed on the error CODE
		// rather than matched by value against the sentinel would name every one of them a
		// deregistration. This row is what fails if somebody makes that simplification. Note the
		// strict mockery double: an unexpected Log call fails the test on its own.
		jsonWriter, tokenValidator, _, handler := newHandler(t)

		req, _ := http.NewRequest("POST", "/token", strings.NewReader(form))
		req = withSettings(req, &record.Settings{})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()

		refusal := oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			"Code is invalid.", http.StatusBadRequest)
		tokenValidator.On("ValidateTokenRequest", req.Context(), mock.Anything,
			mock.AnythingOfType("*protocolvalidation.ValidateTokenRequestInput")).Return(nil, refusal)

		jsonWriter.On("JSONError", rr, req, mock.Anything).Return()

		handler.ServeHTTP(rr, req)
	})
}
