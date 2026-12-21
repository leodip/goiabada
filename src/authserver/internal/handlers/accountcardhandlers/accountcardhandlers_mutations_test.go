package accountcardhandlers

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type recordedAccountNotice struct {
	notice accountnotice.Notice
	to     accountnotice.Recipient
}

type stubAccountNotifier struct {
	sent []recordedAccountNotice
}

func (n *stubAccountNotifier) Send(_ *http.Request, notice accountnotice.Notice, to accountnotice.Recipient) {
	n.sent = append(n.sent, recordedAccountNotice{notice: notice, to: to})
}

type stubEmailRenderer struct {
	err error
}

func (r *stubEmailRenderer) RenderEmail(_ *http.Request, _ *emailtemplate.Email, _ emailtemplate.Values) (emailtemplate.Message, error) {
	if r.err != nil {
		return emailtemplate.Message{}, r.err
	}
	return emailtemplate.Message{Subject: "Verify your email", HTML: "<p>code</p>"}, nil
}

type stubEmailSender struct {
	sent []*emaildelivery.SendEmailInput
	err  error
}

func (s *stubEmailSender) SendEmail(_ context.Context, _ emaildelivery.SMTPConfig, input *emaildelivery.SendEmailInput) (emaildelivery.SendResult, error) {
	if s.err != nil {
		return emaildelivery.SendResult{}, s.err
	}
	s.sent = append(s.sent, input)
	return emaildelivery.SendResult{}, nil
}

type stubLogoutTokenSender struct{}

func (*stubLogoutTokenSender) Send(context.Context, string, []backchannel.Delivery) {}

type stubTokenParser struct {
	tokens map[string]*oauth.JWTToken
	err    error
}

func (p *stubTokenParser) DecodeAndValidateTokenString(_ context.Context, token string, _ bool) (*oauth.JWTToken, error) {
	if p.err != nil {
		return nil, p.err
	}
	if tok, ok := p.tokens[token]; ok {
		return tok, nil
	}
	return nil, errors.New("invalid token")
}

func newTestDataCipher(t *testing.T) *encryption.DataCipher {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	cipher, err := encryption.NewDataCipher(key)
	require.NoError(t, err)
	return cipher
}

func validTestIDToken(iss, aud, sub string, exp int64) *oauth.JWTToken {
	return &oauth.JWTToken{
		Header: map[string]any{"typ": "JWT", "alg": "RS256"},
		Claims: map[string]any{
			"iss": iss,
			"aud": aud,
			"sub": sub,
			"iat": float64(exp - 300),
			"exp": float64(exp),
		},
	}
}

func wellFormedParkedHandle() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(0x41 + i)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestLaunchHandlers_RefusalsLocalizationAndFlowBinding(t *testing.T) {
	const (
		frInvalidTitle = "Impossible d’ouvrir cette page"
		frInvalidBody  = "La demande d’ouverture de cette page de compte est invalide ou a expiré. Revenez à l’application et réessayez."
	)

	t.Run("POST /account/launch/{card} refusals, French ui_locales localization, DB error, and valid 303", func(t *testing.T) {
		t.Run("malformed body returns 400 without touching session store or redirecting", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/launch/password", strings.NewReader("client_id=portal&bad=%ZZ")), settings, "")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/auth_error.html", h.renderer.last.template)
			assert.Empty(t, rr.Header().Get("Location"))
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)
			h.db.AssertNotCalled(t, "CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("client launch error returns 400 localized by POST ui_locales without touching session store", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			client := &record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true}
			h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(client, nil).Once()
			h.db.On("ClientLoadAccountReturnURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.AccountReturnURIs = []record.AccountReturnURI{{URI: "https://portal.example/cb"}}
			}).Return(nil).Once()

			form := url.Values{
				"client_id":     {"portal"},
				"id_token_hint": {"signed.jwt.hint"},
				"return_to":     {"https://unregistered.example/cb"},
				"ui_locales":    {"fr"},
			}
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/launch/password", strings.NewReader(form.Encode())), settings, "")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/auth_error.html", h.renderer.last.template)
			assert.Equal(t, frInvalidTitle, h.renderer.last.data["title"])
			assert.Equal(t, frInvalidBody, h.renderer.last.data["error"])
			assert.Empty(t, rr.Header().Get("Location"))
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)
			h.db.AssertNotCalled(t, "CreateParkedRequest", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("DB error returns 500 without redirecting", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(nil, errors.New("db unavailable")).Once()

			form := url.Values{
				"client_id":     {"portal"},
				"id_token_hint": {"signed.jwt.hint"},
				"return_to":     {"https://portal.example/cb"},
			}
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/launch/password", strings.NewReader(form.Encode())), settings, "")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Empty(t, rr.Header().Get("Location"))
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)
		})

		t.Run("valid POST parks allowlisted fields only and redirects 303 with request_handle only", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			client := &record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true}
			h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(client, nil).Once()
			h.db.On("ClientLoadAccountReturnURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.AccountReturnURIs = []record.AccountReturnURI{{URI: "https://portal.example/cb"}}
			}).Return(nil).Once()

			var parked *record.ParkedRequest
			h.db.On("CreateParkedRequest", mock.Anything, mock.Anything, mock.AnythingOfType("*record.ParkedRequest")).Run(func(args mock.Arguments) {
				cp := *args.Get(2).(*record.ParkedRequest)
				parked = &cp
			}).Return(nil).Once()

			form := url.Values{
				"client_id":     {"portal"},
				"id_token_hint": {"signed.jwt.hint"},
				"return_to":     {"https://portal.example/cb"},
				"state":         {"st-post"},
				"ui_locales":    {"fr"},
				"extra":         {"drop-me"},
			}
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/launch/password", strings.NewReader(form.Encode())), settings, "")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "https", loc.Scheme)
			assert.Equal(t, "auth.example.com", loc.Host)
			assert.Equal(t, "/account/launch/password", loc.Path)
			require.Len(t, loc.Query(), 1)
			handle := loc.Query().Get(parkedrequest.HandleParameter)
			assert.True(t, parkedrequest.IsWellFormedHandle(handle))
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)

			require.NotNil(t, parked)
			assert.Equal(t, string(parkedrequest.EndpointAccountLaunch), parked.Endpoint)
			assert.Equal(t, hashutil.HashString(handle), parked.HandleHash)
			parkedForm, err := url.ParseQuery(parked.RequestForm)
			require.NoError(t, err)
			assert.Equal(t, "portal", parkedForm.Get("client_id"))
			assert.Equal(t, "signed.jwt.hint", parkedForm.Get("id_token_hint"))
			assert.Equal(t, "https://portal.example/cb", parkedForm.Get("return_to"))
			assert.Equal(t, "st-post", parkedForm.Get("state"))
			assert.Equal(t, "fr", parkedForm.Get("ui_locales"))
			assert.False(t, parkedForm.Has("extra"))
		})
	})

	t.Run("GET /account/launch/{card} refusals, parked locale localization, DB/session errors, and valid 302", func(t *testing.T) {
		t.Run("invalid or expired request_handle returns 400 without saving a launch", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()

			// Malformed handle.
			reqBad := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/launch/password?request_handle=not-valid", nil), settings, "")
			rrBad := httptest.NewRecorder()
			h.router.ServeHTTP(rrBad, reqBad)
			assert.Equal(t, http.StatusBadRequest, rrBad.Code)
			assert.Equal(t, "/auth_error.html", h.renderer.last.template)
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)

			// Well-formed but expired/unknown handle.
			handle := wellFormedParkedHandle()
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, mock.Anything, string(parkedrequest.EndpointAccountLaunch), hashutil.HashString(handle), mock.Anything).Return(nil, nil).Once()

			reqExp := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/launch/password?request_handle="+handle, nil), settings, "")
			rrExp := httptest.NewRecorder()
			h.router.ServeHTTP(rrExp, reqExp)
			assert.Equal(t, http.StatusBadRequest, rrExp.Code)
			assert.Equal(t, "/auth_error.html", h.renderer.last.template)
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)
		})

		t.Run("failed parked id_token_hint returns 400 localized by parked locales without saving a launch", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.TokenParser = &stubTokenParser{err: errors.New("bad signature")}
			settings := defaultSettings()
			handle := wellFormedParkedHandle()

			parkedForm := url.Values{
				"client_id":     {"portal"},
				"id_token_hint": {"bad.jwt.hint"},
				"return_to":     {"https://portal.example/cb"},
				"ui_locales":    {"fr"},
			}
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, mock.Anything, string(parkedrequest.EndpointAccountLaunch), hashutil.HashString(handle), mock.Anything).Return(&record.ParkedRequest{
				ID:          55,
				Endpoint:    string(parkedrequest.EndpointAccountLaunch),
				HandleHash:  hashutil.HashString(handle),
				RequestForm: parkedForm.Encode(),
				ExpiresAt:   h.now.Add(5 * time.Minute),
			}, nil).Once()
			h.db.On("ClaimParkedRequest", mock.Anything, mock.Anything, int64(55)).Return(true, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/launch/password?request_handle="+handle, nil), settings, "")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/auth_error.html", h.renderer.last.template)
			assert.Equal(t, frInvalidTitle, h.renderer.last.data["title"])
			assert.Equal(t, frInvalidBody, h.renderer.last.data["error"])
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)
		})

		t.Run("DB error on parked request lookup returns 500", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			handle := wellFormedParkedHandle()

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, mock.Anything, string(parkedrequest.EndpointAccountLaunch), hashutil.HashString(handle), mock.Anything).Return(nil, errors.New("db read error")).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/launch/password?request_handle="+handle, nil), settings, "")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Empty(t, h.deps.SessionStore.(*memSessionStore).values)
		})

		t.Run("session store error on SaveLaunch returns 500", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			handle := wellFormedParkedHandle()
			client := &record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true}

			h.deps.TokenParser = &stubTokenParser{
				tokens: map[string]*oauth.JWTToken{
					"good.jwt.hint": validTestIDToken(settings.Issuer, "portal", "sub-1", h.now.Add(5*time.Minute).Unix()),
				},
			}
			h.deps.SessionStore.(*memSessionStore).changeErr = errors.New("session store write failed")

			parkedForm := url.Values{
				"client_id":     {"portal"},
				"id_token_hint": {"good.jwt.hint"},
				"return_to":     {"https://portal.example/cb"},
			}
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, mock.Anything, string(parkedrequest.EndpointAccountLaunch), hashutil.HashString(handle), mock.Anything).Return(&record.ParkedRequest{
				ID:          56,
				Endpoint:    string(parkedrequest.EndpointAccountLaunch),
				HandleHash:  hashutil.HashString(handle),
				RequestForm: parkedForm.Encode(),
				ExpiresAt:   h.now.Add(5 * time.Minute),
			}, nil).Once()
			h.db.On("ClaimParkedRequest", mock.Anything, mock.Anything, int64(56)).Return(true, nil).Once()
			h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(client, nil).Once()
			h.db.On("ClientLoadAccountReturnURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.AccountReturnURIs = []record.AccountReturnURI{{URI: "https://portal.example/cb"}}
			}).Return(nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/launch/password?request_handle="+handle, nil), settings, "")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Empty(t, rr.Header().Get("Location"))
		})

		t.Run("valid GET saves StoredLaunch with Card, UILocales, BrandSafeMode and redirects 302 with flow only", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			handle := wellFormedParkedHandle()
			client := &record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true}

			h.deps.TokenParser = &stubTokenParser{
				tokens: map[string]*oauth.JWTToken{
					"good.jwt.hint": validTestIDToken(settings.Issuer, "portal", "sub-1", h.now.Add(5*time.Minute).Unix()),
				},
			}

			parkedForm := url.Values{
				"client_id":     {"portal"},
				"id_token_hint": {"good.jwt.hint"},
				"return_to":     {"https://portal.example/cb"},
				"state":         {"st-9"},
				"ui_locales":    {"fr"},
			}
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetParkedRequestByEndpointAndHandleHash", mock.Anything, mock.Anything, string(parkedrequest.EndpointAccountLaunch), hashutil.HashString(handle), mock.Anything).Return(&record.ParkedRequest{
				ID:          57,
				Endpoint:    string(parkedrequest.EndpointAccountLaunch),
				HandleHash:  hashutil.HashString(handle),
				RequestForm: parkedForm.Encode(),
				ExpiresAt:   h.now.Add(5 * time.Minute),
			}, nil).Once()
			h.db.On("ClaimParkedRequest", mock.Anything, mock.Anything, int64(57)).Return(true, nil).Once()
			h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(client, nil).Once()
			h.db.On("ClientLoadAccountReturnURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.AccountReturnURIs = []record.AccountReturnURI{{URI: "https://portal.example/cb"}}
			}).Return(nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/launch/password?request_handle="+handle, nil), settings, "")
			req = req.WithContext(reqctx.WithBrandSafeMode(req.Context()))
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "https", loc.Scheme)
			assert.Equal(t, "auth.example.com", loc.Host)
			assert.Equal(t, "/account/password", loc.Path)
			require.Len(t, loc.Query(), 1)
			assert.False(t, loc.Query().Has("id_token_hint"))
			flowID := loc.Query().Get(accountlaunch.FlowQueryParameter)
			require.True(t, accountlaunch.IsWellFormedFlowID(flowID))

			stored, err := h.launchStore.GetLaunch(httptest.NewRequest(http.MethodGet, "/", nil), flowID)
			require.NoError(t, err)
			require.NotNil(t, stored)
			assert.Equal(t, CardPassword, stored.Card)
			assert.Equal(t, "portal", stored.ClientID)
			assert.Equal(t, "sub-1", stored.ExpectedSubject)
			assert.Equal(t, "https://portal.example/cb", stored.ReturnTo)
			assert.Equal(t, "st-9", stored.State)
			assert.True(t, stored.StatePresent)
			assert.Equal(t, "fr", stored.UILocales)
			assert.True(t, stored.SafeMode)
		})
	})
}

func TestAccessControl_DisabledUserAndInvalidSessionRequireStepUp(t *testing.T) {
	cases := []struct {
		name  string
		setup func(h *testHarness) string
	}{
		{
			name: "missing session row",
			setup: func(h *testHarness) string {
				const sid = "sess-missing"
				h.db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sid).Return(nil, nil).Maybe()
				return sid
			},
		},
		{
			name: "SessionValidator returns false",
			setup: func(h *testHarness) string {
				user := &record.User{ID: 31, Subject: "sub-31", Enabled: true, Email: "ada@example.com"}
				us := freshSession(h.now, user)
				us.SessionIdentifier = "sess-expired"
				h.deps.SessionValidator = stubSessionValidator{valid: false}
				h.deps.AccountCeremony = authflow.NewAccountCeremony(h.db, stubSessionValidator{valid: false})
				h.db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(us, nil).Maybe()
				h.db.On("UserSessionLoadUser", mock.Anything, mock.Anything, us).Return(nil).Maybe()
				return us.SessionIdentifier
			},
		},
		{
			name: "disabled user",
			setup: func(h *testHarness) string {
				user := &record.User{ID: 32, Subject: "sub-32", Enabled: false, Email: "disabled@example.com"}
				us := freshSession(h.now, user)
				us.SessionIdentifier = "sess-disabled-user"
				h.db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(us, nil).Maybe()
				h.db.On("UserSessionLoadUser", mock.Anything, mock.Anything, us).Return(nil).Maybe()
				return us.SessionIdentifier
			},
		},
	}

	for _, tc := range cases {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				h := newTestHarness(t)
				settings := defaultSettings()
				sid := tc.setup(h)

				var req *http.Request
				if method == http.MethodPost {
					req = httptest.NewRequest(method, "/account/profile", strings.NewReader("givenName=Ada"))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				} else {
					req = httptest.NewRequest(method, "/account/profile", nil)
				}
				req = withRequestContext(req, settings, sid)
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusFound, rr.Code)
				assert.Contains(t, rr.Header().Get("Location"), "?ceremony=")
				assert.Empty(t, h.renderer.last.template)
				require.Len(t, h.ceremonyStore.added, 1)
				assert.True(t, h.ceremonyStore.added[0].Request().RequireFreshAuth)
				h.db.AssertNotCalled(t, "SetUserProfile", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				h.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			})
		}
	}
}

func TestCardReturnTarget_PostSubActionsMapToOwningGetCard(t *testing.T) {
	flowID, err := accountlaunch.NewFlowID()
	require.NoError(t, err)

	cases := []struct {
		pattern  string
		wantPath string
	}{
		{"/account/email/username", "/account/email"},
		{"/account/email/remove", "/account/email"},
		{"/account/email/pending/cancel", "/account/email"},
		{"/account/email/verify/send", "/account/email/verify"},
		{"/account/sessions/end", "/account/sessions"},
		{"/account/sessions/remembered-browsers/forget", "/account/sessions"},
		{"/account/sessions/remembered-browsers/forget-all", "/account/sessions"},
		{"/account/applications/disconnect", "/account/applications"},
		{"/account/picture/delete", "/account/picture"},
	}

	for _, tc := range cases {
		t.Run(tc.pattern, func(t *testing.T) {
			target := cardReturnTarget(RouteMeta{Method: http.MethodPost, Pattern: tc.pattern}, flowID)
			signed, appendErr := accountlaunch.AppendSignedInAgain(target)
			require.NoError(t, appendErr)

			parsed, parseErr := url.Parse(signed)
			require.NoError(t, parseErr)
			assert.Equal(t, tc.wantPath, parsed.Path)
			assert.Equal(t, flowID, parsed.Query().Get(accountlaunch.FlowQueryParameter))
			assert.Equal(t, "1", parsed.Query().Get(accountlaunch.SignedInAgainParam))
		})
	}

	t.Run("router stale-session POST sets AccountReturnPath to mapped owning GET card", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		user := &record.User{ID: 35, Subject: "sub-35", Enabled: true, Email: "ada@example.com"}
		stale := freshSession(h.now, user)
		stale.AuthTime = h.now.Add(-16 * time.Minute)
		stale.Level1AuthTime = stale.AuthTime
		h.stubLiveSession(stale)

		require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
			FlowID:          flowID,
			Card:            CardEmail,
			ClientID:        "portal",
			ReturnTo:        "https://portal.example/cb",
			ExpectedSubject: user.Subject,
		}))

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/username?flow="+flowID, strings.NewReader("username=ada_new")), settings, stale.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "?ceremony=")
		require.Len(t, h.ceremonyStore.added, 1)

		parsed, parseErr := url.Parse(h.ceremonyStore.added[0].Request().AccountReturnPath)
		require.NoError(t, parseErr)
		assert.Equal(t, "/account/email", parsed.Path)
		assert.Equal(t, flowID, parsed.Query().Get(accountlaunch.FlowQueryParameter))
		assert.Equal(t, "1", parsed.Query().Get(accountlaunch.SignedInAgainParam))
	})
}

func TestEmailCard_PostMutationsVerifyRateLimiterAndSMTPOff(t *testing.T) {
	t.Run("POST /account/email/verify rate limiter ignores blank/query-only and trips 429 HTML after 5 wrong POST codes", func(t *testing.T) {
		h := newTestHarness(t)
		cipher := newTestDataCipher(t)
		realRend := render.New(web.TemplateFS(), web.StaticFS(), nil)
		rl := middleware.NewRateLimiter(nil, realRend, realRend, h.audit, true, nil, metrics.NewRegistry())
		h.deps.DataCipher = cipher
		h.deps.RateLimiters = rl
		h.router = routing.New()
		Register(h.router, nil, h.deps)

		settings := defaultSettings()
		encCode, err := cipher.Encrypt(accountops.SealPendingEmailVerificationCode("ABCD1234", "new@example.com"))
		require.NoError(t, err)
		user := &record.User{
			ID:                             40,
			Subject:                        "sub-email-rl-40",
			Enabled:                        true,
			Email:                          "old@example.com",
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: "new@example.com", Valid: true},
			EmailVerificationCodeEncrypted: encCode,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC().Add(-1 * time.Minute), Valid: true},
		}
		us := freshSession(h.now, user)
		h.db.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(us, nil).Maybe()
		h.db.On("UserSessionLoadUser", mock.Anything, mock.Anything, us).Return(nil).Maybe()

		// Blank POST and query-string-only ?verificationCode=123456 must return 400 without calling VerifyEmail or spending budget.
		for _, tc := range []struct {
			name string
			url  string
			body string
		}{
			{"blank body", "/account/email/verify", ""},
			{"query-string only", "/account/email/verify?verificationCode=123456", ""},
		} {
			req := withRequestContext(httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body)), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code, tc.name)
			assert.Equal(t, "/account_email_verification.html", h.renderer.last.template, tc.name)
			assert.Equal(t, "verificationCode", h.renderer.last.data["errorField"], tc.name)
		}
		h.db.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)

		// Now wire GetUserBySubject for the 5 real VerifyEmail failures.
		h.db.On("GetUserBySubject", mock.Anything, mock.Anything, user.Subject).Return(user, nil).Times(5)

		for i := 0; i < 5; i++ {
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/verify", strings.NewReader("verificationCode=WXYZ9999")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, "attempt %d", i+1)
			assert.Equal(t, "/account_email_verification.html", h.renderer.last.template)
			assert.Equal(t, "verificationCode", h.renderer.last.data["errorField"])
		}

		// 6th attempt is blocked by LimitAccountCardEmailVerification with 429 HTML.
		req6 := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/verify", strings.NewReader("verificationCode=WXYZ9999")), settings, us.SessionIdentifier)
		req6.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr6 := httptest.NewRecorder()
		h.router.ServeHTTP(rr6, req6)

		assert.Equal(t, http.StatusTooManyRequests, rr6.Code)
		assert.Contains(t, rr6.Header().Get("Content-Type"), "text/html")
		assert.NotEmpty(t, rr6.Header().Get("Retry-After"))
	})

	t.Run("POST /account/email/verify valid code confirms pending email, flushes notifier to previous verified address, and redirects", func(t *testing.T) {
		for _, clientLaunched := range []bool{false, true} {
			name := "Hub >5m session"
			if clientLaunched {
				name = "client-launched flow"
			}
			t.Run(name, func(t *testing.T) {
				h := newTestHarness(t)
				cipher := newTestDataCipher(t)
				notifier := &stubAccountNotifier{}
				realRend := render.New(web.TemplateFS(), web.StaticFS(), nil)
				rl := middleware.NewRateLimiter(nil, realRend, realRend, h.audit, true, nil, metrics.NewRegistry())
				h.deps.DataCipher = cipher
				h.deps.AccountNotifier = notifier
				h.deps.RateLimiters = rl
				h.router = routing.New()
				Register(h.router, nil, h.deps)

				settings := defaultSettings()
				encCode, err := cipher.Encrypt(accountops.SealPendingEmailVerificationCode("ABCD1234", "new@example.com"))
				require.NoError(t, err)
				user := &record.User{
					ID:                             41,
					Subject:                        "sub-email-ok-41",
					Enabled:                        true,
					Email:                          "old@example.com",
					EmailVerified:                  true,
					PendingEmail:                   sql.NullString{String: "new@example.com", Valid: true},
					EmailVerificationCodeEncrypted: encCode,
					EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC().Add(-1 * time.Minute), Valid: true},
				}
				stale := freshSession(h.now, user)
				stale.AuthTime = h.now.Add(-10 * time.Minute)
				stale.Level1AuthTime = stale.AuthTime
				h.stubLiveSession(stale)

				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
				h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()
				h.db.On("TryConfirmPendingEmailChange", mock.Anything, mock.Anything, user.ID, "old@example.com", true, "new@example.com", encCode).Return(true, h.now, nil).Once()

				targetURL := "/account/email/verify"
				var flowID string
				if clientLaunched {
					flowID, err = accountlaunch.NewFlowID()
					require.NoError(t, err)
					require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
						FlowID:          flowID,
						Card:            CardEmail,
						ClientID:        "portal",
						ReturnTo:        "https://portal.example/cb",
						State:           "st-v",
						StatePresent:    true,
						ExpectedSubject: user.Subject,
					}))
					targetURL += "?flow=" + flowID
				}

				req := withRequestContext(httptest.NewRequest(http.MethodPost, targetURL, strings.NewReader("verificationCode=ABCD1234")), settings, stale.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusSeeOther, rr.Code)
				require.Len(t, notifier.sent, 1)
				assert.Equal(t, accountnotice.EmailAddressChanged, notifier.sent[0].notice)
				assert.Equal(t, "old@example.com", notifier.sent[0].to.Email)
				assert.True(t, notifier.sent[0].to.EmailVerified)

				if clientLaunched {
					loc, parseErr := url.Parse(rr.Header().Get("Location"))
					require.NoError(t, parseErr)
					assert.Equal(t, "done", loc.Query().Get("status"))
					assert.Equal(t, "st-v", loc.Query().Get("state"))
				} else {
					assert.Equal(t, "/account/email/verify", rr.Header().Get("Location"))
				}
			})
		}
	})

	t.Run("POST /account/email blank, ErrEmailAlreadyExists, and valid Hub/client change", func(t *testing.T) {
		t.Run("blank email returns 400 with errorField email", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			user := &record.User{ID: 42, Subject: "sub-42", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email", strings.NewReader("email=&confirmEmail=")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_email.html", h.renderer.last.template)
			assert.Equal(t, "email", h.renderer.last.data["errorField"])
			h.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		})

		t.Run("ErrEmailAlreadyExists returns 400 with errorField email", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.DataCipher = newTestDataCipher(t)
			h.deps.EmailValidator = accountvalidation.NewEmailValidator(h.db)
			h.deps.EmailRenderer = &stubEmailRenderer{}
			h.deps.EmailSender = &stubEmailSender{}
			settings := defaultSettings()
			user := &record.User{ID: 43, Subject: "sub-43", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()
			h.db.On("TryStorePendingEmailChange", mock.Anything, mock.Anything, user.ID, user.Email, user.EmailVerified, user.PasswordHash, user.PendingEmail, user.EmailVerificationCodeEncrypted, "taken@example.com", mock.Anything, mock.Anything).Return(false, time.Time{}, accountops.ErrEmailAlreadyExists).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email", strings.NewReader("email=taken@example.com&confirmEmail=taken@example.com")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_email.html", h.renderer.last.template)
			assert.Equal(t, "email", h.renderer.last.data["errorField"])
			assert.Equal(t, "Apologies, but this email address is already registered.", h.renderer.last.data["error"])
		})

		for _, clientLaunched := range []bool{false, true} {
			name := "valid Hub change redirects 303 to /account/email/verify"
			if clientLaunched {
				name = "valid client-launched change redirects 303 to /account/email/verify preserving flow (never status=done)"
			}
			t.Run(name, func(t *testing.T) {
				h := newTestHarness(t)
				sender := &stubEmailSender{}
				h.deps.DataCipher = newTestDataCipher(t)
				h.deps.EmailValidator = accountvalidation.NewEmailValidator(h.db)
				h.deps.EmailRenderer = &stubEmailRenderer{}
				h.deps.EmailSender = sender
				settings := defaultSettings()
				user := &record.User{ID: 44, Subject: "sub-44", Enabled: true, Email: "ada@example.com"}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)

				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
				h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()
				h.db.On("TryStorePendingEmailChange", mock.Anything, mock.Anything, user.ID, user.Email, user.EmailVerified, user.PasswordHash, user.PendingEmail, user.EmailVerificationCodeEncrypted, "next@example.com", mock.Anything, mock.Anything).Return(true, h.now, nil).Once()

				reqURL := "/account/email"
				wantLocation := "/account/email/verify"
				var flowID string
				if clientLaunched {
					var err error
					flowID, err = accountlaunch.NewFlowID()
					require.NoError(t, err)
					require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
						FlowID:          flowID,
						Card:            CardEmail,
						ClientID:        "portal",
						ReturnTo:        "https://portal.example/cb",
						ExpectedSubject: user.Subject,
					}))
					reqURL += "?flow=" + flowID
					wantLocation += "?flow=" + flowID
				}

				req := withRequestContext(httptest.NewRequest(http.MethodPost, reqURL, strings.NewReader("email=next@example.com&confirmEmail=next@example.com")), settings, us.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusSeeOther, rr.Code)
				assert.Equal(t, wantLocation, rr.Header().Get("Location"))
				require.Len(t, sender.sent, 1)
				assert.Equal(t, "next@example.com", sender.sent[0].To)
				if clientLaunched {
					stored, err := h.launchStore.GetLaunch(httptest.NewRequest(http.MethodGet, "/", nil), flowID)
					require.NoError(t, err)
					assert.NotNil(t, stored, "pending email change must keep launch active until verified")
				}
			})
		}
	})

	t.Run("POST /account/email/username ignores query string, echoes bad username on domain error, flushes notifier on success", func(t *testing.T) {
		t.Run("ignores query-string username", func(t *testing.T) {
			h := newTestHarness(t)
			notifier := &stubAccountNotifier{}
			h.deps.AccountNotifier = notifier
			settings := defaultSettings()
			settings.SignInIdentifier = identity.Username
			settings.EmailCollection = identity.Optional
			user := &record.User{ID: 45, Subject: "sub-45", Enabled: true, Email: "ada@example.com", EmailVerified: true, Username: "ada"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/username?username=from_query", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_email.html", h.renderer.last.template)
			assert.Equal(t, "username", h.renderer.last.data["errorField"])
			assert.Empty(t, h.renderer.last.data["usernameValue"])
			assert.Empty(t, notifier.sent)
		})

		t.Run("echoes bad username with errorField username on domain error", func(t *testing.T) {
			h := newTestHarness(t)
			notifier := &stubAccountNotifier{}
			h.deps.AccountNotifier = notifier
			settings := defaultSettings()
			settings.SignInIdentifier = identity.Mixed
			settings.EmailCollection = identity.Optional
			user := &record.User{ID: 46, Subject: "sub-46", Enabled: true, Email: "ada@example.com", Username: "ada"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			form := url.Values{"username": {"bad username!"}}
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/username", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_email.html", h.renderer.last.template)
			assert.Equal(t, "username", h.renderer.last.data["errorField"])
			assert.Equal(t, "bad username!", h.renderer.last.data["usernameValue"])
			assert.Empty(t, notifier.sent)
		})

		t.Run("success flushes AccountNotifier and finishes mutation", func(t *testing.T) {
			h := newTestHarness(t)
			notifier := &stubAccountNotifier{}
			h.deps.AccountNotifier = notifier
			settings := defaultSettings()
			settings.SignInIdentifier = identity.Mixed
			settings.EmailCollection = identity.Optional
			user := &record.User{ID: 47, Subject: "sub-47", Enabled: true, Email: "ada@example.com", EmailVerified: true, Username: "ada"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()
			h.db.On("SetUserProfile", mock.Anything, mock.Anything, mock.MatchedBy(func(u *record.User) bool {
				return u.ID == user.ID && u.Username == "ada_next"
			}), false).Return(nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/username", strings.NewReader("username=ada_next")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/email", rr.Header().Get("Location"))
			require.Len(t, notifier.sent, 1)
			assert.Equal(t, accountnotice.UsernameChanged, notifier.sent[0].notice)
			assert.Equal(t, "ada@example.com", notifier.sent[0].to.Email)
		})
	})

	t.Run("POST /account/email/remove renders top alert on domain error and flushes notifier on success", func(t *testing.T) {
		t.Run("domain error renders top alert with empty errorField", func(t *testing.T) {
			h := newTestHarness(t)
			notifier := &stubAccountNotifier{}
			h.deps.AccountNotifier = notifier
			settings := defaultSettings()
			settings.EmailCollection = identity.Required
			user := &record.User{ID: 48, Subject: "sub-48", Enabled: true, Email: "ada@example.com", EmailVerified: true, Username: "ada"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/remove", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_email.html", h.renderer.last.template)
			assert.NotEmpty(t, h.renderer.last.data["error"])
			assert.Empty(t, h.renderer.last.data["errorField"])
			assert.Empty(t, notifier.sent)
		})

		t.Run("success flushes AccountNotifier and finishes mutation", func(t *testing.T) {
			h := newTestHarness(t)
			notifier := &stubAccountNotifier{}
			h.deps.AccountNotifier = notifier
			settings := defaultSettings()
			settings.SignInIdentifier = identity.Mixed
			settings.EmailCollection = identity.Optional
			user := &record.User{ID: 49, Subject: "sub-49", Enabled: true, Email: "ada@example.com", EmailVerified: true, Username: "ada"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(settings, nil).Once()
			h.db.On("SetUserEmail", mock.Anything, mock.Anything, mock.MatchedBy(func(u *record.User) bool {
				return u.ID == user.ID && u.Email == "" && !u.EmailVerified
			})).Return(nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/remove", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/email", rr.Header().Get("Location"))
			require.Len(t, notifier.sent, 1)
			assert.Equal(t, accountnotice.EmailAddressChanged, notifier.sent[0].notice)
			assert.Equal(t, "ada@example.com", notifier.sent[0].to.Email)
		})
	})

	t.Run("GET /account/email/verify returns 404 when SMTPEnabled is false", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		settings.SMTPEnabled = false
		user := &record.User{ID: 50, Subject: "sub-50", Enabled: true, Email: "ada@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/email/verify", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("POST /account/email/verify/send cooldown, already verified, and normal send preserving flow", func(t *testing.T) {
		t.Run("cooldown returns 400 with wait text", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.DataCipher = newTestDataCipher(t)
			settings := defaultSettings()
			user := &record.User{
				ID:                            51,
				Subject:                       "sub-51",
				Enabled:                       true,
				Email:                         "ada@example.com",
				EmailVerified:                 false,
				EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC().Add(-1 * time.Minute), Valid: true},
			}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/verify/send", nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_email_verification.html", h.renderer.last.template)
			waitSec, ok := h.renderer.last.data["waitSeconds"].(int)
			require.True(t, ok)
			assert.Positive(t, waitSec)
			assert.Contains(t, h.renderer.last.data["error"], "Please wait")
		})

		t.Run("already verified calls finishMutation", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.DataCipher = newTestDataCipher(t)
			settings := defaultSettings()
			user := &record.User{ID: 52, Subject: "sub-52", Enabled: true, Email: "ada@example.com", EmailVerified: true}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardEmail,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/verify/send?flow="+flowID, nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			loc, parseErr := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, parseErr)
			assert.Equal(t, "done", loc.Query().Get("status"))
		})

		t.Run("normal send sets flash and redirects 303 preserving flow", func(t *testing.T) {
			h := newTestHarness(t)
			sender := &stubEmailSender{}
			h.deps.DataCipher = newTestDataCipher(t)
			h.deps.EmailRenderer = &stubEmailRenderer{}
			h.deps.EmailSender = sender
			settings := defaultSettings()
			user := &record.User{ID: 53, Subject: "sub-53", Enabled: true, Email: "ada@example.com", EmailVerified: false}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)
			h.db.On("TryStoreEmailVerificationCode", mock.Anything, mock.Anything, user.ID, user.Email, mock.Anything, mock.Anything, mock.Anything).Return(true, nil).Once()

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardEmail,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/email/verify/send?flow="+flowID, nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/email/verify?flow="+flowID, rr.Header().Get("Location"))
			require.Len(t, sender.sent, 1)
			assert.Equal(t, "ada@example.com", sender.sent[0].To)
			sess, sessErr := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
			require.NoError(t, sessErr)
			assert.NotEmpty(t, sess.Values[sessionkeys.AccountCardFlash])
		})
	})
}

func TestSessionsDataApplicationsAndDeleteFlashClear(t *testing.T) {
	t.Run("POST /account/sessions/end current vs other and not-found/forbidden parity", func(t *testing.T) {
		for _, clientLaunched := range []bool{false, true} {
			name := "ending current session clears SessionIdentifier and AccountRecoveryCodesFlash (Hub)"
			if clientLaunched {
				name = "ending current session clears SessionIdentifier and AccountRecoveryCodesFlash (client-launched)"
			}
			t.Run(name, func(t *testing.T) {
				h := newTestHarness(t)
				logoutSender := &stubLogoutTokenSender{}
				h.deps.LogoutTokens = logoutSender
				settings := defaultSettings()
				user := &record.User{ID: 60, Subject: "sub-60", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)

				h.deps.SessionStore.(*memSessionStore).values[sessionkeys.SessionIdentifier] = us.SessionIdentifier
				require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"CODE-1"}))

				var flowID string
				reqURL := "/account/sessions/end"
				if clientLaunched {
					var err error
					flowID, err = accountlaunch.NewFlowID()
					require.NoError(t, err)
					require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
						FlowID:          flowID,
						Card:            CardSessions,
						ClientID:        "portal",
						ReturnTo:        "https://portal.example/cb",
						State:           "st-end",
						StatePresent:    true,
						ExpectedSubject: user.Subject,
					}))
					reqURL += "?flow=" + flowID
				}

				h.db.On("GetUserSessionByID", mock.Anything, mock.Anything, us.ID).Return(us, nil).Once()
				h.db.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				h.db.On("AcquireUserSessionRow", mock.Anything, mock.Anything, us.SessionIdentifier).Return(true, nil).Once()
				h.db.On("GetCommittedUserSessionClients", mock.Anything, mock.Anything, us.ID).Return([]record.UserSessionClient{}, nil).Once()
				h.db.On("DeleteUserSession", mock.Anything, mock.Anything, us.ID).Return(nil).Once()
				h.db.On("RevokeCodesBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return(int64(0), nil).Once()
				h.db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return([]*record.RefreshToken{}, nil).Once()

				req := withRequestContext(httptest.NewRequest(http.MethodPost, reqURL, strings.NewReader("sessionId=10")), settings, us.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusSeeOther, rr.Code)
				sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				assert.Nil(t, sess.Values[sessionkeys.SessionIdentifier])
				assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash])

				if clientLaunched {
					loc, parseErr := url.Parse(rr.Header().Get("Location"))
					require.NoError(t, parseErr)
					assert.Equal(t, "done", loc.Query().Get("status"))
					assert.Equal(t, "st-end", loc.Query().Get("state"))
					gone, launchErr := h.launchStore.GetLaunch(httptest.NewRequest(http.MethodGet, "/", nil), flowID)
					require.NoError(t, launchErr)
					assert.Nil(t, gone)
				} else {
					assert.Equal(t, "/account/sessions", rr.Header().Get("Location"))
				}
			})
		}

		t.Run("ending another session preserves SessionIdentifier and AccountRecoveryCodesFlash and preserves flow", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.LogoutTokens = &stubLogoutTokenSender{}
			settings := defaultSettings()
			user := &record.User{ID: 61, Subject: "sub-61", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			other := freshSession(h.now, user)
			other.ID = 22
			other.SessionIdentifier = "sess-other-22"

			h.deps.SessionStore.(*memSessionStore).values[sessionkeys.SessionIdentifier] = us.SessionIdentifier
			require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"CODE-KEEP"}))

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardSessions,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			h.db.On("GetUserSessionByID", mock.Anything, mock.Anything, other.ID).Return(other, nil).Once()
			h.db.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("AcquireUserSessionRow", mock.Anything, mock.Anything, other.SessionIdentifier).Return(true, nil).Once()
			h.db.On("GetCommittedUserSessionClients", mock.Anything, mock.Anything, other.ID).Return([]record.UserSessionClient{}, nil).Once()
			h.db.On("DeleteUserSession", mock.Anything, mock.Anything, other.ID).Return(nil).Once()
			h.db.On("RevokeCodesBySessionIdentifier", mock.Anything, mock.Anything, other.SessionIdentifier).Return(int64(0), nil).Once()
			h.db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, mock.Anything, other.SessionIdentifier).Return([]*record.RefreshToken{}, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/end?flow="+flowID, strings.NewReader("sessionId=22")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/sessions?flow="+flowID, rr.Header().Get("Location"))
			sess, sessErr := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
			require.NoError(t, sessErr)
			assert.Equal(t, us.SessionIdentifier, sess.Values[sessionkeys.SessionIdentifier])
			assert.NotNil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash])
			assert.NotEmpty(t, sess.Values[sessionkeys.AccountCardFlash])
		})

		t.Run("ErrSessionNotFound and ErrForbidden return identical 400 error_session_not_found", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				loaded    *record.UserSession
				sessionID string
			}{
				{"not found", nil, "99"},
				{"forbidden other user", &record.UserSession{ID: 88, UserID: 999, SessionIdentifier: "sess-stranger"}, "88"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					h := newTestHarness(t)
					settings := defaultSettings()
					user := &record.User{ID: 62, Subject: "sub-62", Enabled: true, Email: "ada@example.com"}
					us := freshSession(h.now, user)
					h.stubLiveSession(us)
					h.db.On("GetUserSessionByID", mock.Anything, mock.Anything, mock.Anything).Return(tc.loaded, nil).Once()
					h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{*us}, nil).Once()
					h.db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

					req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/end", strings.NewReader("sessionId="+tc.sessionID)), settings, us.SessionIdentifier)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					rr := httptest.NewRecorder()
					h.router.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "/account_sessions.html", h.renderer.last.template)
					assert.Equal(t, "That session is no longer active.", h.renderer.last.data["error"])
				})
			}
		})
	})

	t.Run("POST /account/sessions/remembered-browsers/forget and forget-all", func(t *testing.T) {
		const validMgmtID = "0123456789abcdef0123456789abcdef"

		t.Run("forget valid managementId preserves flow on 303", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			user := &record.User{ID: 63, Subject: "sub-63", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardSessions,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("AcquireManagePermissionRowForShare", mock.Anything, mock.Anything).Return(int64(100), nil).Once()
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, settings.ID).Return(settings, nil).Once()
			h.db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, user.ID, validMgmtID).Return(true, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/remembered-browsers/forget?flow="+flowID, strings.NewReader("managementId="+validMgmtID)), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/sessions?flow="+flowID, rr.Header().Get("Location"))
		})

		t.Run("forget domain error renders 400 sessions card", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			user := &record.User{ID: 64, Subject: "sub-64", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("AcquireManagePermissionRowForShare", mock.Anything, mock.Anything).Return(int64(100), nil).Once()
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, settings.ID).Return(settings, nil).Once()
			h.db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, user.ID, validMgmtID).Return(false, accountops.ErrConcurrentUpdate).Once()
			h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{*us}, nil).Once()
			h.db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/remembered-browsers/forget", strings.NewReader("managementId="+validMgmtID)), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_sessions.html", h.renderer.last.template)
			assert.Equal(t, "Your account changed while this page was open. Reload and try again.", h.renderer.last.data["error"])
		})

		t.Run("forget-all success preserves flow on 303 and domain error renders 400", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			user := &record.User{ID: 65, Subject: "sub-65", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardSessions,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("AcquireManagePermissionRowForShare", mock.Anything, mock.Anything).Return(int64(100), nil).Once()
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, settings.ID).Return(settings, nil).Once()
			h.db.On("DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, user.ID).Return(int64(2), nil).Once()

			reqOK := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/remembered-browsers/forget-all?flow="+flowID, nil), settings, us.SessionIdentifier)
			rrOK := httptest.NewRecorder()
			h.router.ServeHTTP(rrOK, reqOK)
			require.Equal(t, http.StatusSeeOther, rrOK.Code)
			assert.Equal(t, "/account/sessions?flow="+flowID, rrOK.Header().Get("Location"))

			// Domain error on forget-all.
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("AcquireManagePermissionRowForShare", mock.Anything, mock.Anything).Return(int64(100), nil).Once()
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, settings.ID).Return(settings, nil).Once()
			h.db.On("DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, user.ID).Return(int64(0), accountops.ErrConcurrentUpdate).Once()
			h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{*us}, nil).Once()
			h.db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

			reqErr := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/sessions/remembered-browsers/forget-all", nil), settings, us.SessionIdentifier)
			rrErr := httptest.NewRecorder()
			h.router.ServeHTTP(rrErr, reqErr)
			assert.Equal(t, http.StatusBadRequest, rrErr.Code)
			assert.Equal(t, "/account_sessions.html", h.renderer.last.template)
			assert.Equal(t, "Your account changed while this page was open. Reload and try again.", h.renderer.last.data["error"])
		})
	})

	t.Run("POST /account/delete confirming deletion clears SessionIdentifier and AccountRecoveryCodesFlash", func(t *testing.T) {
		h := newTestHarness(t)
		notifier := &stubAccountNotifier{}
		h.deps.AccountNotifier = notifier
		h.deps.LogoutTokens = &stubLogoutTokenSender{}
		settings := defaultSettings()
		user := &record.User{ID: 66, Subject: "sub-66", Enabled: true, Email: "delete-me@example.com", EmailVerified: true, PasswordHash: "hash-1"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		h.deps.SessionStore.(*memSessionStore).values[sessionkeys.SessionIdentifier] = us.SessionIdentifier
		require.NoError(t, h.deps.setRecoveryCodesFlash(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/account/otp", nil), user, us.SessionIdentifier, "", CardOTP, []string{"DEL-CODE-1"}))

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

		// First tx: CheckSoleAdministrator; second tx: DeleteAccount.
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("AcquireManagePermissionRow", mock.Anything, mock.Anything).Return(int64(100), nil)
		h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		h.db.On("GetUserPermissionByUserIDAndPermissionID", mock.Anything, mock.Anything, user.ID, int64(100)).Return(nil, nil)
		h.db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserRole{}, nil)
		h.db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserGroup{}, nil)
		h.db.On("DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, user.ID).Return(int64(0), nil).Once()
		h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{}, nil).Once()
		h.db.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, mock.Anything, user.ID, mock.Anything).Return([]int64{}, nil).Once()
		h.db.On("DeleteUser", mock.Anything, mock.Anything, user.ID).Return(nil).Once()

		form := url.Values{"confirmIdentifier": {"delete-me@example.com"}}
		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/delete?flow="+flowID, strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, "/account/deleted", rr.Header().Get("Location"))
		sess, sessErr := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
		require.NoError(t, sessErr)
		assert.Nil(t, sess.Values[sessionkeys.SessionIdentifier])
		assert.Nil(t, sess.Values[sessionkeys.AccountRecoveryCodesFlash])
		require.Len(t, notifier.sent, 1)
		assert.Equal(t, accountnotice.AccountDeleted, notifier.sent[0].notice)
	})

	t.Run("POST /account/data returns JSON attachment with required headers and audit event", func(t *testing.T) {
		h := newTestHarness(t)
		settings := defaultSettings()
		settings.RememberBrowserLifetimeDays = 30
		user := &record.User{ID: 67, Subject: "sub-export-67", Enabled: true, Email: "export@example.com"}
		us := freshSession(h.now, user)
		h.stubLiveSession(us)

		h.db.On("GetUserAttributesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserAttribute{}, nil).Once()
		h.db.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		h.db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserRole{}, nil).Once()
		h.db.On("UserLoadPermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		h.db.On("GetConsentsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserConsent{}, nil).Once()
		h.db.On("UserConsentsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{}, nil).Once()
		h.db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
		datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
		h.db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, settings.ID).Return(settings, nil).Once()
		h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
		h.db.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.LegalDocumentAcceptance{}, nil).Once()
		h.db.On("GetUserProfilePictureByUserID", mock.Anything, mock.Anything, user.ID).Return(nil, nil).Once()
		h.db.On("GetRefreshTokensByUserID", mock.Anything, mock.Anything, user.ID).Return([]*record.RefreshToken{}, nil).Once()
		h.db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{}).Return([]record.Client{}, nil).Once()
		h.db.On("GetAuditLogsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.AuditLog{}, nil).Once()

		req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/data", nil), settings, us.SessionIdentifier)
		rr := httptest.NewRecorder()
		h.router.ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "application/json; charset=utf-8", rr.Header().Get("Content-Type"))
		assert.Equal(t, `attachment; filename="account-data.json"`, rr.Header().Get("Content-Disposition"))
		assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))

		var exported api.UserExportResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &exported))
		assert.Equal(t, user.Subject, exported.User.Subject)
		assert.Equal(t, user.Email, exported.User.Email)
		assert.Contains(t, h.audit.events, audit.EventExportedOwnUserData)
	})

	t.Run("POST /account/applications/disconnect and client-launched GET IsCurrent", func(t *testing.T) {
		t.Run("query-string-only, non-numeric, and non-positive clientId return 400 error_invalid_client", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				url  string
				body string
			}{
				{"query-string only", "/account/applications/disconnect?clientId=77", ""},
				{"non-numeric", "/account/applications/disconnect", "clientId=abc"},
				{"zero", "/account/applications/disconnect", "clientId=0"},
				{"negative", "/account/applications/disconnect", "clientId=-5"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					h := newTestHarness(t)
					settings := defaultSettings()
					user := &record.User{ID: 68, Subject: "sub-68", Enabled: true, Email: "ada@example.com"}
					us := freshSession(h.now, user)
					h.stubLiveSession(us)
					h.db.On("GetConsentsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserConsent{}, nil).Once()
					h.db.On("GetLiveGrantsByUserID", mock.Anything, mock.Anything, user.ID, mock.Anything).Return([]record.LiveGrant{}, nil).Once()
					h.db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{}).Return([]record.Client{}, nil).Once()

					req := withRequestContext(httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body)), settings, us.SessionIdentifier)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					rr := httptest.NewRecorder()
					h.router.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "/account_applications.html", h.renderer.last.template)
					assert.Equal(t, "Invalid application selection.", h.renderer.last.data["error"])
					h.db.AssertNotCalled(t, "GetClientByID", mock.Anything, mock.Anything, mock.Anything)
					h.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
				})
			}
		})

		t.Run("ErrClientNotFound and ErrNothingHeldWithClient return identical 400 error_not_connected", func(t *testing.T) {
			for _, nothingHeld := range []bool{false, true} {
				name := "ErrClientNotFound"
				if nothingHeld {
					name = "ErrNothingHeldWithClient"
				}
				t.Run(name, func(t *testing.T) {
					h := newTestHarness(t)
					settings := defaultSettings()
					user := &record.User{ID: 69, Subject: "sub-69", Enabled: true, Email: "ada@example.com"}
					us := freshSession(h.now, user)
					h.stubLiveSession(us)

					if nothingHeld {
						cl := &record.Client{ID: 77, ClientIdentifier: "app-77"}
						h.db.On("GetClientByID", mock.Anything, mock.Anything, int64(77)).Return(cl, nil).Once()
						datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
						h.db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{77}).Return([]record.Client{*cl}, nil).Once()
						h.db.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, mock.Anything, user.ID, int64(77)).Return(nil, nil).Once()
						h.db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, mock.Anything, user.ID, int64(77)).Return(int64(0), nil).Once()
						h.db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, mock.Anything, user.ID, int64(77)).Return([]*record.RefreshToken{}, nil).Once()
					} else {
						h.db.On("GetClientByID", mock.Anything, mock.Anything, int64(77)).Return(nil, nil).Once()
					}
					h.db.On("GetConsentsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserConsent{}, nil).Once()
					h.db.On("GetLiveGrantsByUserID", mock.Anything, mock.Anything, user.ID, mock.Anything).Return([]record.LiveGrant{}, nil).Once()
					h.db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{}).Return([]record.Client{}, nil).Once()

					req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/applications/disconnect", strings.NewReader("clientId=77")), settings, us.SessionIdentifier)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					rr := httptest.NewRecorder()
					h.router.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "/account_applications.html", h.renderer.last.template)
					assert.Equal(t, "That application is no longer connected to your account.", h.renderer.last.data["error"])
				})
			}
		})

		t.Run("valid POST disconnects, sets flash, and redirects 303 preserving flow", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.LogoutTokens = &stubLogoutTokenSender{}
			settings := defaultSettings()
			user := &record.User{ID: 70, Subject: "sub-70", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardApplications,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			cl := &record.Client{ID: 77, ClientIdentifier: "app-77"}
			h.db.On("GetClientByID", mock.Anything, mock.Anything, int64(77)).Return(cl, nil).Once()
			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{77}).Return([]record.Client{*cl}, nil).Once()
			h.db.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, mock.Anything, user.ID, int64(77)).Return(&record.UserConsent{ID: 501, UserID: user.ID, ClientID: 77}, nil).Once()
			h.db.On("DeleteUserConsent", mock.Anything, mock.Anything, int64(501)).Return(true, nil).Once()
			h.db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, mock.Anything, user.ID, int64(77)).Return(int64(0), nil).Once()
			h.db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, mock.Anything, user.ID, int64(77)).Return([]*record.RefreshToken{}, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/applications/disconnect?flow="+flowID, strings.NewReader("clientId=77")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/applications?flow="+flowID, rr.Header().Get("Location"))
			sess, sessErr := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
			require.NoError(t, sessErr)
			assert.Contains(t, sess.Values[sessionkeys.AccountCardFlash], "Application disconnected.")
		})

		t.Run("client-launched GET /account/applications marks calling client IsCurrent", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			user := &record.User{ID: 71, Subject: "sub-71", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			flowID, err := accountlaunch.NewFlowID()
			require.NoError(t, err)
			require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
				FlowID:          flowID,
				Card:            CardApplications,
				ClientID:        "portal",
				ReturnTo:        "https://portal.example/cb",
				ExpectedSubject: user.Subject,
			}))

			h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(&record.Client{ID: 7, ClientIdentifier: "portal"}, nil).Maybe()
			h.db.On("ClientHasLogo", mock.Anything, mock.Anything, int64(7)).Return(false, nil).Maybe()
			h.db.On("GetConsentsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserConsent{
				{ID: 1, UserID: user.ID, ClientID: 7, Scope: "openid"},
				{ID: 2, UserID: user.ID, ClientID: 8, Scope: "openid"},
			}, nil).Once()
			h.db.On("GetLiveGrantsByUserID", mock.Anything, mock.Anything, user.ID, mock.Anything).Return([]record.LiveGrant{}, nil).Once()
			h.db.On("GetClientsByIDs", mock.Anything, mock.Anything, []int64{7, 8}).Return([]record.Client{
				{ID: 7, ClientIdentifier: "portal"},
				{ID: 8, ClientIdentifier: "other-app"},
			}, nil).Once()

			req := withRequestContext(httptest.NewRequest(http.MethodGet, "/account/applications?flow="+flowID, nil), settings, us.SessionIdentifier)
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			rows, ok := h.renderer.last.data["clients"].([]accountops.ConnectedClientRow)
			require.True(t, ok)
			require.Len(t, rows, 2)
			assert.Equal(t, "portal", rows[0].ClientIdentifier)
			assert.True(t, rows[0].IsCurrent)
			assert.Equal(t, "other-app", rows[1].ClientIdentifier)
			assert.False(t, rows[1].IsCurrent)
		})
	})
}

func TestPasswordOTPRecoveryCodesCardMutations(t *testing.T) {
	t.Run("POST /account/password validation, policy violation, and Hub change preserving current session", func(t *testing.T) {
		t.Run("empty newPassword returns 400 errorField newPassword without DB calls", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.PasswordValidator = accountvalidation.NewPasswordValidator()
			settings := defaultSettings()
			user := &record.User{ID: 80, Subject: "sub-80", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=&confirmPassword=")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_password.html", h.renderer.last.template)
			assert.Equal(t, "newPassword", h.renderer.last.data["errorField"])
			h.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			h.db.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("policy violation returns 400 errorField newPassword without DB write", func(t *testing.T) {
			h := newTestHarness(t)
			h.deps.PasswordValidator = accountvalidation.NewPasswordValidator()
			settings := defaultSettings()
			settings.PasswordPolicy = record.PasswordPolicyMedium
			user := &record.User{ID: 81, Subject: "sub-81", Enabled: true, Email: "ada@example.com"}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader("newPassword=short&confirmPassword=short")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_password.html", h.renderer.last.template)
			assert.Equal(t, "newPassword", h.renderer.last.data["errorField"])
			assert.NotEmpty(t, h.renderer.last.data["error"])
			h.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			h.db.AssertNotCalled(t, "SetUserPasswordHash", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("valid POST passes ExceptSessionID == current session, flushes notifier, and redirects 303 to /account/password", func(t *testing.T) {
			h := newTestHarness(t)
			notifier := &stubAccountNotifier{}
			h.deps.PasswordValidator = accountvalidation.NewPasswordValidator()
			h.deps.AccountNotifier = notifier
			h.deps.LogoutTokens = &stubLogoutTokenSender{}
			settings := defaultSettings()
			settings.PasswordPolicy = record.PasswordPolicyMedium
			user := &record.User{ID: 82, Subject: "sub-82", Enabled: true, Email: "ada@example.com", EmailVerified: true}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
			h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
			h.db.On("SetUserPasswordHash", mock.Anything, mock.Anything, user.ID, mock.AnythingOfType("string")).Return(nil).Once()
			h.db.On("IncrementUserAuthStateGeneration", mock.Anything, mock.Anything, user.ID).Return(int64(2), nil).Once()
			h.db.On("DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, user.ID).Return(int64(0), nil).Once()
			h.db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, user.ID).Return([]record.UserSession{*us}, nil).Once()
			h.db.On("PromoteUserSessionGeneration", mock.Anything, mock.Anything, us.ID, int64(2)).Return(nil).Once()
			h.db.On("GetRefreshTokensByUserID", mock.Anything, mock.Anything, user.ID).Return([]*record.RefreshToken{}, nil).Once()
			h.db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, mock.Anything, us.SessionIdentifier).Return([]*record.RefreshToken{}, nil).Once()
			h.db.On("PromoteRefreshTokenGenerations", mock.Anything, mock.Anything, []int64{}, int64(2)).Return(nil).Once()

			form := url.Values{"newPassword": {"StrongPass123!"}, "confirmPassword": {"StrongPass123!"}}
			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/password", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "/account/password", rr.Header().Get("Location"))
			h.db.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)
			require.Len(t, notifier.sent, 1)
			assert.Equal(t, accountnotice.PasswordChanged, notifier.sent[0].notice)
			sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			assert.NotEmpty(t, sess.Values[sessionkeys.AccountCardFlash])
		})
	})

	t.Run("POST /account/recovery-codes generate, domain errors, and invalid action", func(t *testing.T) {
		for _, clientLaunched := range []bool{false, true} {
			name := "action=generate Hub creates codes, flushes notifier, stores flash, survives reload until Done"
			if clientLaunched {
				name = "action=generate client-launched replaces codes, flushes notifier, preserves flow, survives reload until Done"
			}
			t.Run(name, func(t *testing.T) {
				h := newTestHarness(t)
				notifier := &stubAccountNotifier{}
				h.deps.AccountNotifier = notifier
				settings := defaultSettings()
				user := &record.User{ID: 83, Subject: "sub-83", Enabled: true, Email: "ada@example.com", EmailVerified: true, PasswordHash: "hash-1", OTPEnabled: true}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)

				var flowID string
				reqURL := "/account/recovery-codes"
				doneURL := "/account/done"
				existingCount := 0
				wantNotice := accountnotice.RecoveryCodesCreated
				if clientLaunched {
					var err error
					flowID, err = accountlaunch.NewFlowID()
					require.NoError(t, err)
					require.NoError(t, h.launchStore.SaveLaunch(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), accountlaunch.StoredLaunch{
						FlowID:          flowID,
						Card:            CardRecoveryCodes,
						ClientID:        "portal",
						ReturnTo:        "https://portal.example/cb",
						ExpectedSubject: user.Subject,
					}))
					h.db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "portal").Return(&record.Client{ID: 7, ClientIdentifier: "portal"}, nil).Maybe()
					h.db.On("ClientHasLogo", mock.Anything, mock.Anything, int64(7)).Return(false, nil).Maybe()
					reqURL += "?flow=" + flowID
					doneURL += "?flow=" + flowID
					existingCount = 10
					wantNotice = accountnotice.RecoveryCodesReplaced
				}

				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
				h.db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(existingCount, nil).Once()
				h.db.On("ReplaceUserRecoveryCodes", mock.Anything, mock.Anything, user.ID, mock.Anything).Return(nil).Once()
				h.db.On("ClearUserRecoveryCodeConsecutiveFailures", mock.Anything, mock.Anything, user.ID).Return(nil).Once()

				req := withRequestContext(httptest.NewRequest(http.MethodPost, reqURL, strings.NewReader("action=generate")), settings, us.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				require.Equal(t, http.StatusSeeOther, rr.Code)
				assert.Equal(t, reqURL, rr.Header().Get("Location"))
				require.Len(t, notifier.sent, 1)
				assert.Equal(t, wantNotice, notifier.sent[0].notice)

				sess, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				rawFlash, ok := sess.Values[sessionkeys.AccountRecoveryCodesFlash].(string)
				require.True(t, ok)
				var payload recoveryCodesFlashPayload
				require.NoError(t, json.Unmarshal([]byte(rawFlash), &payload))
				assert.Equal(t, user.ID, payload.UserID)
				assert.Equal(t, us.SessionIdentifier, payload.SessionIdentifier)
				assert.Equal(t, flowID, payload.FlowID)
				assert.Equal(t, CardRecoveryCodes, payload.Card)
				require.Len(t, payload.Codes, 10)

				// Survives reload GETs until Done.
				for i := 0; i < 2; i++ {
					reqGet := withRequestContext(httptest.NewRequest(http.MethodGet, reqURL, nil), settings, us.SessionIdentifier)
					rrGet := httptest.NewRecorder()
					h.router.ServeHTTP(rrGet, reqGet)
					require.Equal(t, http.StatusOK, rrGet.Code)
					assert.Equal(t, payload.Codes, h.renderer.last.data["newRecoveryCodes"])
				}

				reqDone := withRequestContext(httptest.NewRequest(http.MethodPost, doneURL, nil), settings, us.SessionIdentifier)
				rrDone := httptest.NewRecorder()
				h.router.ServeHTTP(rrDone, reqDone)
				require.Equal(t, http.StatusSeeOther, rrDone.Code)
				sessAfter, err := h.deps.SessionStore.Get(httptest.NewRequest(http.MethodGet, "/", nil), sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				assert.Nil(t, sessAfter.Values[sessionkeys.AccountRecoveryCodesFlash])
			})
		}

		t.Run("domain errors reload status and render 400", func(t *testing.T) {
			t.Run("ErrTwoFactorNotEnabled on generate", func(t *testing.T) {
				h := newTestHarness(t)
				settings := defaultSettings()
				user := &record.User{ID: 84, Subject: "sub-84", Enabled: true, Email: "ada@example.com", OTPEnabled: false}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)

				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
				h.db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(0, nil).Once()

				req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/recovery-codes", strings.NewReader("action=generate")), settings, us.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusBadRequest, rr.Code)
				assert.Equal(t, "/account_recovery_codes.html", h.renderer.last.template)
				assert.Equal(t, "Two-factor authentication is not turned on.", h.renderer.last.data["error"])
				assert.Equal(t, false, h.renderer.last.data["eligible"])
			})

			t.Run("ErrRecoveryCodesNotFound on delete", func(t *testing.T) {
				h := newTestHarness(t)
				settings := defaultSettings()
				user := &record.User{ID: 85, Subject: "sub-85", Enabled: true, Email: "ada@example.com", PasswordHash: "hash-1", OTPEnabled: true}
				us := freshSession(h.now, user)
				h.stubLiveSession(us)

				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
				h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Twice()
				h.db.On("DeleteUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(false, nil).Once()
				h.db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(0, nil).Once()

				req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/recovery-codes", strings.NewReader("action=delete")), settings, us.SessionIdentifier)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rr := httptest.NewRecorder()
				h.router.ServeHTTP(rr, req)

				assert.Equal(t, http.StatusBadRequest, rr.Code)
				assert.Equal(t, "/account_recovery_codes.html", h.renderer.last.template)
				assert.Equal(t, "You do not have any recovery codes to delete.", h.renderer.last.data["error"])
				assert.Equal(t, true, h.renderer.last.data["eligible"])
			})
		})

		t.Run("missing or unknown action returns 400 invalid_action with no DB write", func(t *testing.T) {
			for _, action := range []string{"", "bogus"} {
				t.Run("action="+action, func(t *testing.T) {
					h := newTestHarness(t)
					settings := defaultSettings()
					user := &record.User{ID: 86, Subject: "sub-86", Enabled: true, Email: "ada@example.com", OTPEnabled: true}
					us := freshSession(h.now, user)
					h.stubLiveSession(us)

					datamocks.ExpectRunInTransaction(h.db, new(sql.Tx))
					h.db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, user.ID).Return(user, nil).Once()
					h.db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, user.ID).Return(0, nil).Once()

					req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/recovery-codes", strings.NewReader("action="+action)), settings, us.SessionIdentifier)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					rr := httptest.NewRecorder()
					h.router.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "/account_recovery_codes.html", h.renderer.last.template)
					assert.Equal(t, "That action is not supported.", h.renderer.last.data["error"])
					h.db.AssertNotCalled(t, "ReplaceUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
					h.db.AssertNotCalled(t, "DeleteUserRecoveryCodes", mock.Anything, mock.Anything, mock.Anything)
				})
			}
		})
	})

	t.Run("POST /account/otp enable errors reload enrollment, disable domain error, and invalid action", func(t *testing.T) {
		t.Run("action=enable with blank, invalid, and wrong code reloads enrollment with errorField otpCode", func(t *testing.T) {
			keyGen := otp.NewKeyGenerator()
			keyURL, err := keyGen.GenerateKeyURL("ada@example.com", "Acme")
			require.NoError(t, err)
			secret, err := otp.SecretFromKeyURL(keyURL)
			require.NoError(t, err)

			// Pick a 6-digit code guaranteed not to match previous, current, or next TOTP step.
			nowUTC := time.Now().UTC()
			usedCodes := map[string]bool{
				otptest.Code(t, secret, nowUTC.Add(-30*time.Second)): true,
				otptest.Code(t, secret, nowUTC):                      true,
				otptest.Code(t, secret, nowUTC.Add(30*time.Second)):  true,
			}
			wrongCode := "000000"
			for _, candidate := range []string{"000000", "111111", "222222", "333333"} {
				if !usedCodes[candidate] {
					wrongCode = candidate
					break
				}
			}

			for _, tc := range []struct {
				name string
				code string
			}{
				{"blank", ""},
				{"invalid length", "123"},
				{"wrong code", wrongCode},
			} {
				t.Run(tc.name, func(t *testing.T) {
					h := newTestHarness(t)
					cipher := newTestDataCipher(t)
					h.deps.DataCipher = cipher
					h.deps.OTPSecretGenerator = keyGen
					settings := defaultSettings()

					encKeyURL, encErr := cipher.Encrypt(keyURL)
					require.NoError(t, encErr)
					user := &record.User{
						ID:                           87,
						Subject:                      "sub-87",
						Enabled:                      true,
						Email:                        "ada@example.com",
						OTPEnabled:                   false,
						OTPEnrollmentSecretEncrypted: encKeyURL,
						OTPEnrollmentIssuedAt:        sql.NullTime{Time: time.Now().UTC().Add(-1 * time.Minute), Valid: true},
					}
					us := freshSession(h.now, user)
					h.stubLiveSession(us)

					form := url.Values{"action": {"enable"}, "otpCode": {tc.code}}
					req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/otp", strings.NewReader(form.Encode())), settings, us.SessionIdentifier)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					rr := httptest.NewRecorder()
					h.router.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "/account_otp.html", h.renderer.last.template)
					assert.Equal(t, "otpCode", h.renderer.last.data["errorField"])
					assert.NotEmpty(t, h.renderer.last.data["error"])
					assert.NotEmpty(t, h.renderer.last.data["base64Image"])
					assert.Equal(t, secret, h.renderer.last.data["secretKey"])
					h.db.AssertNotCalled(t, "TryEstablishUserOTP", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				})
			}
		})

		t.Run("action=disable domain error renders 400", func(t *testing.T) {
			h := newTestHarness(t)
			settings := defaultSettings()
			user := &record.User{ID: 88, Subject: "sub-88", Enabled: true, Email: "ada@example.com", OTPEnabled: false}
			us := freshSession(h.now, user)
			h.stubLiveSession(us)

			req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/otp", strings.NewReader("action=disable")), settings, us.SessionIdentifier)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.router.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "/account_otp.html", h.renderer.last.template)
			assert.Equal(t, "Two-factor authentication is not turned on.", h.renderer.last.data["error"])
		})

		t.Run("missing or unknown action returns 400 invalid_action without mutating OTP", func(t *testing.T) {
			for _, action := range []string{"", "bogus"} {
				t.Run("action="+action, func(t *testing.T) {
					h := newTestHarness(t)
					settings := defaultSettings()
					user := &record.User{ID: 89, Subject: "sub-89", Enabled: true, Email: "ada@example.com", OTPEnabled: false}
					us := freshSession(h.now, user)
					h.stubLiveSession(us)

					req := withRequestContext(httptest.NewRequest(http.MethodPost, "/account/otp", strings.NewReader("action="+action)), settings, us.SessionIdentifier)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					rr := httptest.NewRecorder()
					h.router.ServeHTTP(rr, req)

					assert.Equal(t, http.StatusBadRequest, rr.Code)
					assert.Equal(t, "/account_otp.html", h.renderer.last.template)
					assert.Equal(t, "That action is not supported.", h.renderer.last.data["error"])
					h.db.AssertNotCalled(t, "TryEstablishUserOTP", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
					h.db.AssertNotCalled(t, "TryRemoveUserOTP", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				})
			}
		})
	})
}
