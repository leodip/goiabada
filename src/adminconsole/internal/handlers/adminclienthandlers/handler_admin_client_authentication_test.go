package adminclienthandlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

func withTestScope(scope string) handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       scope,
		},
	})
}

// stubAuthenticationAPIClient answers the Authentication tab's reads: the client from GET
// /clients/{id}, which carries no secret, and the secret from GET /clients/{id}/secret, the one
// route that does (#402 decision 8).
type stubAuthenticationAPIClient struct {
	client *api.ClientResponse
	secret string
	// getErr is returned by GetClient when non-nil.
	getErr error
	// secretErr is returned by GetClientSecret when non-nil.
	secretErr error
	// forbidReadOrReplaceSecret sets CallerCan.ReadOrReplaceSecret to false when true.
	forbidReadOrReplaceSecret bool
	// secretReadFor is every client id the secret was read for.
	secretReadFor []int64
	// updates is every authentication write the handler asked for.
	updates []*api.UpdateClientAuthenticationRequest
	// updateErr is returned by UpdateClientAuthentication when non-nil.
	updateErr error
}

func (s *stubAuthenticationAPIClient) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	if s.client == nil {
		return nil, nil
	}
	return &api.GetClientResponse{
		Client: *s.client,
		CallerCan: api.ClientCallerCanResponse{
			Change:              true,
			ReadOrReplaceSecret: !s.forbidReadOrReplaceSecret,
		},
	}, nil
}

func (s *stubAuthenticationAPIClient) GetClientSecret(_ context.Context, _ string, clientID int64) (string, error) {
	s.secretReadFor = append(s.secretReadFor, clientID)
	if s.secretErr != nil {
		return "", s.secretErr
	}
	return s.secret, nil
}

func (s *stubAuthenticationAPIClient) UpdateClientAuthentication(_ context.Context, _ string, _ int64,
	request *api.UpdateClientAuthenticationRequest) (*api.ClientResponse, error) {
	s.updates = append(s.updates, request)
	if s.updateErr != nil {
		return nil, s.updateErr
	}
	return nil, nil
}

func authenticationTabBind(t *testing.T, apiClient *stubAuthenticationAPIClient) reflect.Value {
	t.Helper()
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodGet, "/admin/clients/7/authentication",
		withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"))

	HandleAuthenticationGet(httpHelper, newTestSessionStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
	assert.Equal(t, true, httpHelper.bind["verifyCredentials"], "a client type change also needs advance warning")
	return reflect.ValueOf(httpHelper.bind["client"])
}

func TestHandleAuthenticationGet_NeverReadsStoredSecret(t *testing.T) {
	apiClient := &stubAuthenticationAPIClient{
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
		secret: "the-secret-from-its-route",
	}

	bound := authenticationTabBind(t, apiClient)

	assert.Empty(t, bound.FieldByName("ClientSecret").String())
	assert.Empty(t, apiClient.secretReadFor)
}

// A public client has no secret, so none is read and none is recorded as viewed.
func TestHandleAuthenticationGet_APublicClientReadsNoSecret(t *testing.T) {
	apiClient := &stubAuthenticationAPIClient{
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true},
		secret: "never-read",
	}

	bound := authenticationTabBind(t, apiClient)

	assert.Empty(t, bound.FieldByName("ClientSecret").String())
	assert.Empty(t, apiClient.secretReadFor)
}

// The tab is drawn with the method the auth server holds the client to, each of the two, and with
// none for a client not held to one (#708 decision 5).
func TestHandleAuthenticationGet_DrawsTheMethodTheClientIsHeldTo(t *testing.T) {
	for _, held := range []string{"client_secret_basic", "client_secret_post", ""} {
		t.Run("held to "+held, func(t *testing.T) {
			apiClient := &stubAuthenticationAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "dcr_a3f9", CreatedViaDCR: true,
					TokenEndpointAuthMethod: held},
				secret: "the-secret",
			}

			bound := authenticationTabBind(t, apiClient)

			assert.Equal(t, held, bound.FieldByName("TokenEndpointAuthMethod").String())
		})
	}
}

// A hand-made save with no valid client type is answered with the tab again and a page-level
// refusal, rather than the 500 page (#632 decision 6). The tab is drawn as stored, the secret typed
// beside the bad type included, since there is no type to draw a submission under; no field is
// marked, and nothing is saved.
func TestHandleAuthenticationPost_RefusesAClientTypeThatIsNeither(t *testing.T) {
	for _, form := range []url.Values{
		{"clientSecret": {"a-secret-typed-by-hand"}},
		{"publicConfidential": {""}, "clientSecret": {"a-secret-typed-by-hand"}},
		{"publicConfidential": {"PUBLIC"}, "clientSecret": {"a-secret-typed-by-hand"}},
		{"publicConfidential": {"both"}, "clientSecret": {"a-secret-typed-by-hand"}},
	} {
		t.Run("publicConfidential="+form.Get("publicConfidential"), func(t *testing.T) {
			apiClient := &stubAuthenticationAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
				secret: "the-stored-secret",
			}
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
				withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
				handlertest.WithForm(form))
			recorder := httptest.NewRecorder()

			HandleAuthenticationPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).
				ServeHTTP(recorder, req)

			require.NoError(t, httpHelper.err)
			require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, "Choose the client type: public or confidential.", httpHelper.bind["error"])
			assert.Empty(t, httpHelper.bind["errorField"], "the refusal is about the request, not a field")

			stored := ClientAuthentication{
				ClientID:         7,
				ClientIdentifier: "portal",
				IsPublic:         false,
				ClientSecret:     "",
			}
			assert.Equal(t, stored, httpHelper.bind["client"], "the inputs show the client as stored")
			assert.Equal(t, stored, httpHelper.bind["storedClient"])
			assert.Empty(t, apiClient.updates, "nothing is saved")
		})
	}
}

// A refused save draws the tab again with the method the stored client is held to, which the tab
// names from the client as stored (#708 decision 5).
func TestHandleAuthenticationPost_ARefusedSaveStillDrawsTheMethodTheClientIsHeldTo(t *testing.T) {
	apiClient := &stubAuthenticationAPIClient{
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "dcr_a3f9", CreatedViaDCR: true,
			TokenEndpointAuthMethod: "client_secret_post"},
		secret: "the-stored-secret",
	}
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
		withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithForm(url.Values{"publicConfidential": {"neither"}}))

	HandleAuthenticationPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).
		ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
	stored := reflect.ValueOf(httpHelper.bind["storedClient"])
	assert.Equal(t, "client_secret_post", stored.FieldByName("TokenEndpointAuthMethod").String())
}

// A public client holds no secret, so its refused tab reads none, as its first draw reads none.
func TestHandleAuthenticationPost_ARefusedPublicClientReadsNoSecret(t *testing.T) {
	apiClient := &stubAuthenticationAPIClient{
		client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true},
		secret: "never-read",
	}
	httpHelper := &stubHTTPHelper{}
	req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
		withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithForm(url.Values{"publicConfidential": {"neither"}}))

	HandleAuthenticationPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).
		ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, httpHelper.err)
	require.NotNil(t, httpHelper.bind, "the handler rendered nothing")
	assert.Equal(t, ClientAuthentication{ClientID: 7, ClientIdentifier: "spa", IsPublic: true}, httpHelper.bind["client"])
	assert.Empty(t, apiClient.secretReadFor)
	assert.Empty(t, apiClient.updates)
}

// A successful authentication save reads clientSecret only from the POST body (never falling back
// to the URL query, #202), skips GetClientSecret so no spurious viewed_client_secret audit event is
// recorded, sets the savedSuccessfully flash, and redirects to the tab under baseURL.
func TestHandleAuthenticationPost_SavesBodySecretOnlyWithoutReadingStoredSecret(t *testing.T) {
	cases := []struct {
		name           string
		target         string
		form           url.Values
		wantIsPublic   bool
		wantSentSecret string
	}{
		{
			name:           "confidential client saves secret from POST body and ignores query placeholder",
			target:         "/admin/clients/7/authentication?clientSecret=query-placeholder",
			form:           url.Values{"publicConfidential": {"confidential"}, "clientSecret": {"body-secret-value"}},
			wantIsPublic:   false,
			wantSentSecret: "body-secret-value",
		},
		{
			name:           "confidential client with query-only placeholder leaves secret unchanged",
			target:         "/admin/clients/7/authentication?clientSecret=query-placeholder",
			form:           url.Values{"publicConfidential": {"confidential"}},
			wantIsPublic:   false,
			wantSentSecret: "",
		},
		{
			name:           "public client ignores query placeholder",
			target:         "/admin/clients/7/authentication?clientSecret=query-placeholder",
			form:           url.Values{"publicConfidential": {"public"}},
			wantIsPublic:   true,
			wantSentSecret: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &stubAuthenticationAPIClient{
				client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
				secret: "the-stored-secret",
			}
			httpHelper := &stubHTTPHelper{}
			store := newTestSessionStore()
			req := handlertest.Request(http.MethodPost, tc.target,
				withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
				handlertest.WithForm(tc.form))
			recorder := httptest.NewRecorder()

			HandleAuthenticationPost(httpHelper, store, apiClient, nil, consoleBaseURL).
				ServeHTTP(recorder, req)

			require.NoError(t, httpHelper.err)
			assert.Nil(t, httpHelper.bind, "a successful save redirects rather than rendering")
			assert.Equal(t, http.StatusFound, recorder.Code)
			assert.Equal(t, consoleBaseURL+"/admin/clients/7/authentication", recorder.Header().Get("Location"))
			assert.Empty(t, apiClient.secretReadFor, "a successful save must not read the stored secret")
			if !tc.wantIsPublic && tc.wantSentSecret == "" {
				assert.Empty(t, apiClient.updates)
				return
			}
			require.Len(t, apiClient.updates, 1)
			assert.Equal(t, &api.UpdateClientAuthenticationRequest{
				IsPublic:     tc.wantIsPublic,
				ClientSecret: tc.wantSentSecret,
			}, apiClient.updates[0])

			reloadReq := httptest.NewRequest(http.MethodGet, "/admin/clients/7/authentication", nil)
			for _, c := range recorder.Result().Cookies() {
				reloadReq.AddCookie(c)
			}
			sess, err := store.Get(reloadReq, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			val, ok := sess.TakeFlash("/admin/clients/7/authentication", "savedSuccessfully")
			assert.True(t, ok, "savedSuccessfully flash is recorded for the reloaded tab")
			assert.Equal(t, "true", val)
		})
	}
}

// On the admin console's own client, Public is drawn disabled (#1033 decisions 5 and 11). A save
// of a healthy confidential console client sends IsPublic: false whatever the form posted; a save of
// a broken public console client that does not switch to Confidential sends IsPublic: true and
// shows the API's refusal; an explicit switch to Confidential with a new secret still goes through.
func TestHandleAuthenticationPost_KeepsStoredTypeOnAdminConsoleClient(t *testing.T) {
	t.Run("healthy confidential console client stays confidential whatever the form posts", func(t *testing.T) {
		for _, form := range []url.Values{
			{"publicConfidential": {"public"}, "clientSecret": {"rotated-secret-value"}},
			{"clientSecret": {"rotated-secret-value"}},
			{"publicConfidential": {"confidential"}, "clientSecret": {"rotated-secret-value"}},
		} {
			apiClient := &stubAuthenticationAPIClient{
				client: &api.ClientResponse{
					ID:                  7,
					ClientIdentifier:    "admin-console-client",
					IsPublic:            false,
					IsSystemLevelClient: true,
				},
				secret: "the-stored-secret",
			}
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
				withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
				handlertest.WithForm(form))
			rec := httptest.NewRecorder()

			HandleAuthenticationPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

			require.NoError(t, httpHelper.err)
			assert.Equal(t, http.StatusFound, rec.Code)
			require.Len(t, apiClient.updates, 1)
			assert.Equal(t, &api.UpdateClientAuthenticationRequest{
				IsPublic:     false,
				ClientSecret: "rotated-secret-value",
			}, apiClient.updates[0])
		}
	})

	t.Run("broken public console client sends stored IsPublic true when not switching and shows API refusal", func(t *testing.T) {
		const refusal = "The admin console's client cannot be a public client."
		for _, form := range []url.Values{
			{},
			{"publicConfidential": {"public"}},
		} {
			apiClient := &stubAuthenticationAPIClient{
				client: &api.ClientResponse{
					ID:                  7,
					ClientIdentifier:    "admin-console-client",
					IsPublic:            true,
					IsSystemLevelClient: true,
				},
				updateErr: &apiclient.APIError{
					Code:       "handler.client_authentication.admin_console_public_not_allowed",
					Message:    refusal,
					StatusCode: http.StatusBadRequest,
				},
			}
			httpHelper := &stubHTTPHelper{}
			req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
				withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
				handlertest.WithForm(form))
			rec := httptest.NewRecorder()

			HandleAuthenticationPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

			require.NoError(t, httpHelper.err)
			require.Len(t, apiClient.updates, 1)
			assert.Equal(t, &api.UpdateClientAuthenticationRequest{
				IsPublic:     true,
				ClientSecret: "",
			}, apiClient.updates[0])
			assert.Equal(t, http.StatusOK, rec.Code)
			require.NotNil(t, httpHelper.bind)
			assert.Equal(t, refusal, httpHelper.bind["error"])
			assert.Empty(t, httpHelper.bind["errorField"])
			shown := httpHelper.bind["client"].(ClientAuthentication)
			assert.True(t, shown.IsPublic)
		}
	})

	t.Run("broken public console client can still switch to confidential with a new secret", func(t *testing.T) {
		apiClient := &stubAuthenticationAPIClient{
			client: &api.ClientResponse{
				ID:                  7,
				ClientIdentifier:    "admin-console-client",
				IsPublic:            true,
				IsSystemLevelClient: true,
			},
		}
		httpHelper := &stubHTTPHelper{}
		req := handlertest.Request(http.MethodPost, "/admin/clients/7/authentication",
			withTestScope("openid authserver:manage"), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithForm(url.Values{
				"publicConfidential": {"confidential"},
				"clientSecret":       {"a-newly-generated-secret"},
			}))
		rec := httptest.NewRecorder()

		HandleAuthenticationPost(httpHelper, newTestSessionStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.NoError(t, httpHelper.err)
		assert.Equal(t, http.StatusFound, rec.Code)
		require.Len(t, apiClient.updates, 1)
		assert.Equal(t, &api.UpdateClientAuthenticationRequest{
			IsPublic:     false,
			ClientSecret: "a-newly-generated-secret",
		}, apiClient.updates[0])
	})
}

func TestHandleSecretPost(t *testing.T) {
	stepUpErr := &apiclient.APIError{
		StatusCode: http.StatusUnauthorized,
		Code:       "INSUFFICIENT_USER_AUTHENTICATION",
		Message:    "Fresh sign-in required",
	}

	secretRequest := func(clientID, scope string, claims jwt.MapClaims) *http.Request {
		jwtInfo := oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       scope,
			},
		}
		if claims != nil {
			jwtInfo.IDToken = &oauth.JWTToken{Claims: claims}
		}
		req := handlertest.Request(http.MethodPost, "/admin/clients/"+clientID+"/authentication/secret",
			handlertest.WithJWTInfo(jwtInfo),
			handlertest.WithPathValue("clientId", clientID))
		return req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
	}

	t.Run("authorized confidential client returns 200 JSON with clientSecret", func(t *testing.T) {
		apiClient := &stubAuthenticationAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
			secret: "revealed-secret-value",
		}
		rec := httptest.NewRecorder()

		HandleSecretPost(render.New(nil, nil), apiClient, &clientStepUpStub{}, consoleBaseURL).
			ServeHTTP(rec, secretRequest("7", "openid authserver:manage", jwt.MapClaims{"sub": "admin-sub"}))

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
		var got api.GetClientSecretResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		assert.Equal(t, "revealed-secret-value", got.ClientSecret)
		assert.Equal(t, []int64{7}, apiClient.secretReadFor)
	})

	t.Run("forbidden cases answer 403 JSON without calling GetClientSecret", func(t *testing.T) {
		cases := []struct {
			name      string
			scope     string
			apiClient *stubAuthenticationAPIClient
		}{
			{
				name:  "public client",
				scope: "openid authserver:manage",
				apiClient: &stubAuthenticationAPIClient{
					client: &api.ClientResponse{ID: 7, ClientIdentifier: "spa", IsPublic: true},
					secret: "never-read",
				},
			},
			{
				name:  "missing ClientsSecret ability",
				scope: "openid authserver:read-clients",
				apiClient: &stubAuthenticationAPIClient{
					client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
					secret: "never-read",
				},
			},
			{
				name:  "CallerCan.ReadOrReplaceSecret is false",
				scope: "openid authserver:manage",
				apiClient: &stubAuthenticationAPIClient{
					client:                    &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
					secret:                    "never-read",
					forbidReadOrReplaceSecret: true,
				},
			},
			{
				name:  "nil client",
				scope: "openid authserver:manage",
				apiClient: &stubAuthenticationAPIClient{
					client: nil,
					secret: "never-read",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := httptest.NewRecorder()
				HandleSecretPost(render.New(nil, nil), tc.apiClient, &clientStepUpStub{}, consoleBaseURL).
					ServeHTTP(rec, secretRequest("7", tc.scope, jwt.MapClaims{"sub": "admin-sub"}))

				require.Equal(t, http.StatusForbidden, rec.Code)
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
				assert.Empty(t, tc.apiClient.secretReadFor, "forbidden request must never call GetClientSecret")
				var body map[string]string
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				assert.Equal(t, "insufficient_scope", body["error"])
				assert.NotEmpty(t, body["error_description"])
			})
		}
	})

	t.Run("invalid clientId returns 404", func(t *testing.T) {
		apiClient := &stubAuthenticationAPIClient{
			client: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", IsPublic: false},
			secret: "never-read",
		}
		rec := httptest.NewRecorder()

		HandleSecretPost(&stubHTTPHelper{}, apiClient, &clientStepUpStub{}, consoleBaseURL).
			ServeHTTP(rec, secretRequest("not-an-id", "openid authserver:manage", jwt.MapClaims{"sub": "admin-sub"}))

		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.Empty(t, apiClient.secretReadFor)
	})

	t.Run("GetClient 401 step-up returns 403 step_up_required JSON", func(t *testing.T) {
		apiClient := &stubAuthenticationAPIClient{getErr: stepUpErr}
		signIn := &clientStepUpStub{}
		rec := httptest.NewRecorder()

		HandleSecretPost(render.New(nil, nil), apiClient, signIn, consoleBaseURL).
			ServeHTTP(rec, secretRequest("7", "openid authserver:manage", jwt.MapClaims{
				"sub": "admin-sub",
				"amr": []any{"pwd", "remembered_browser"},
			}))

		require.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
		assert.Empty(t, apiClient.secretReadFor)
		assert.Equal(t, consoleBaseURL+"/admin/clients/7/authentication?signed_in_again=1", signIn.returnTo)
		var body map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		assert.Equal(t, render.StepUpScriptErrorCode, body["error"])
		assert.Equal(t, "https://auth.example/authorize?prompt=login", body["redirectUrl"])
		assert.Equal(t, "You skipped the code on this browser. Verify your identity to continue.", body["error_description"])
	})

	t.Run("GetClientSecret 401 step-up uses secret reason for confidential client and skipped reason for system client", func(t *testing.T) {
		cases := []struct {
			name            string
			systemClient    bool
			wantDescription string
		}{
			{
				name:            "confidential client uses adminconsole.step_up.secret",
				systemClient:    false,
				wantDescription: "You skipped the code on this browser. Verify your identity to view or replace the client secret.",
			},
			{
				name:            "system client uses adminconsole.step_up.skipped",
				systemClient:    true,
				wantDescription: "You skipped the code on this browser. Verify your identity to continue.",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &stubAuthenticationAPIClient{
					client: &api.ClientResponse{
						ID:                  7,
						ClientIdentifier:    "portal",
						IsPublic:            false,
						IsSystemLevelClient: tc.systemClient,
					},
					secretErr: stepUpErr,
				}
				signIn := &clientStepUpStub{}
				rec := httptest.NewRecorder()

				HandleSecretPost(render.New(nil, nil), apiClient, signIn, consoleBaseURL).
					ServeHTTP(rec, secretRequest("7", "openid authserver:manage", jwt.MapClaims{
						"sub": "admin-sub",
						"amr": []any{"pwd", "remembered_browser"},
					}))

				require.Equal(t, http.StatusForbidden, rec.Code)
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
				assert.Equal(t, []int64{7}, apiClient.secretReadFor)
				assert.Equal(t, consoleBaseURL+"/admin/clients/7/authentication?signed_in_again=1", signIn.returnTo)
				var body map[string]string
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				assert.Equal(t, render.StepUpScriptErrorCode, body["error"])
				assert.Equal(t, tc.wantDescription, body["error_description"])
				assert.Equal(t, "https://auth.example/authorize?prompt=login", body["redirectUrl"])
			})
		}
	})
}
