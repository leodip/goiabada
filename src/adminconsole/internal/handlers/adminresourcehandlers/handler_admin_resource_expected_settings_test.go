package adminresourcehandlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func encodeRawExpectedResourceSettings(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(b)
}

func encodeExpectedResourcePayload(t *testing.T, r *api.ResourceResponse) string {
	t.Helper()
	encoded, err := render.EncodeExpectedSettings(api.ExpectedResourceSettings{
		ResourceIdentifier: r.ResourceIdentifier,
		Description:        r.Description,
	})
	require.NoError(t, err)
	return encoded
}

type resourceStepUpPreparerStub struct {
	returnTo string
}

func (s *resourceStepUpPreparerStub) PrepareSignIn(
	_ context.Context,
	_ string,
	_ string,
	redirectBack string,
	_ oauthclient.SignInOptions,
) (oauthclient.PreparedSignIn, error) {
	s.returnTo = redirectBack
	return oauthclient.PreparedSignIn{
		AuthorizeURL:    "https://auth.example/authorize?prompt=login",
		HandshakeCookie: &http.Cookie{Name: oauthclient.SignInHandshakeCookie, Value: "sealed", Path: "/auth/callback"},
	}, nil
}

type resourceSettingsRecoveryFakeAPI struct {
	getResponses []*api.ResourceResponse
	getErrors    []error
	getCalls     int
	updateErr    error
	updateCalls  int
	gotReq       *api.UpdateResourceRequest
}

func (f *resourceSettingsRecoveryFakeAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	idx := f.getCalls
	f.getCalls++
	if idx < len(f.getErrors) && f.getErrors[idx] != nil {
		return nil, f.getErrors[idx]
	}
	if idx < len(f.getResponses) {
		if f.getResponses[idx] == nil {
			return nil, nil
		}
		cp := *f.getResponses[idx]
		return &cp, nil
	}
	if len(f.getResponses) > 0 {
		cp := *f.getResponses[len(f.getResponses)-1]
		return &cp, nil
	}
	return nil, nil
}

func (f *resourceSettingsRecoveryFakeAPI) UpdateResource(_ context.Context, _ string, _ int64, req *api.UpdateResourceRequest) (*api.ResourceResponse, error) {
	f.updateCalls++
	f.gotReq = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return f.getResponses[0], nil
}

func TestHandleSettingsGet_BindsCanonicalExpectedSettings(t *testing.T) {
	stored := &api.ResourceResponse{
		ID:                    7,
		ResourceIdentifier:    "billing-api",
		Description:           "\nOrders\r\nBilling\rOps\n",
		IsSystemLevelResource: false,
	}
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

	apiClient := &resourceSettingsRecoveryFakeAPI{getResponses: []*api.ResourceResponse{stored}}
	req := handlertest.Request(http.MethodGet, "/admin/resources/7/settings",
		handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"))
	HandleSettingsGet(httpHelper, testStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	encoded, ok := bind["expectedSettings"].(string)
	require.True(t, ok, "expectedSettings must be bound as a string")
	require.NotEmpty(t, encoded)

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	require.NoError(t, err)
	assert.Equal(t, encoded, base64.RawURLEncoding.EncodeToString(decoded), "must be canonical unpadded base64url")

	var payload map[string]any
	require.NoError(t, json.Unmarshal(decoded, &payload))
	assert.Equal(t, map[string]any{
		"resourceIdentifier": "billing-api",
		"description":        "\nOrders\r\nBilling\rOps\n",
	}, payload)
}

func TestHandleSettingsPost_RejectsBadOrMissingExpectedSettingsLocallyWithoutWrite(t *testing.T) {
	stored := &api.ResourceResponse{
		ID:                 7,
		ResourceIdentifier: "billing-api",
		Description:        "Current\nDesc",
	}
	validExpected := encodeExpectedResourcePayload(t, stored)

	cases := []struct {
		name   string
		target string
		form   url.Values
	}{
		{
			name:   "missing expectedSettings (pre-upgrade form)",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}},
		},
		{
			name:   "query-only expectedSettings fallback is refused",
			target: "/admin/resources/7/settings?expectedSettings=" + validExpected,
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}},
		},
		{
			name:   "repeated expectedSettings",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {validExpected, validExpected}},
		},
		{
			name:   "malformed base64url encoding",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {"not!valid=base64"}},
		},
		{
			name:   "invalid UTF-8 inside base64url",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe})}},
		},
		{
			name:   "incomplete JSON shape",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {encodeRawExpectedResourceSettings(t, map[string]any{"resourceIdentifier": "billing-api"})}},
		},
		{
			name:   "extra field in JSON shape",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {encodeRawExpectedResourceSettings(t, map[string]any{"resourceIdentifier": "billing-api", "description": "Current\nDesc", "isSystemLevelResource": false})}},
		},
		{
			name:   "missing description in POST body",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "expectedSettings": {validExpected}},
		},
		{
			name:   "query-only description fallback is refused",
			target: "/admin/resources/7/settings?description=Edited",
			form:   url.Values{"resourceIdentifier": {"edited"}, "expectedSettings": {validExpected}},
		},
		{
			name:   "repeated description in POST body",
			target: "/admin/resources/7/settings",
			form:   url.Values{"resourceIdentifier": {"edited"}, "description": {"A", "B"}, "expectedSettings": {validExpected}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

			apiClient := &resourceSettingsRecoveryFakeAPI{
				getResponses: []*api.ResourceResponse{stored},
			}
			req := handlertest.Request(http.MethodPost, tc.target,
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("resourceId", "7"),
				handlertest.WithForm(tc.form),
			)
			HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			assert.Zero(t, apiClient.updateCalls, "bad form must not call UpdateResource")
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, stored.ResourceIdentifier, bind["resourceIdentifier"], "stale draft must be discarded")
			assert.Equal(t, stored.Description, bind["description"], "stale draft must be discarded")
			assert.Equal(t, validExpected, bind["expectedSettings"], "fresh expectedSettings must be bound")
			assert.NotEmpty(t, bind["error"])
			assert.Empty(t, bind["errorField"])
			_, hasSaved := bind["savedSuccessfully"]
			assert.False(t, hasSaved)
		})
	}
}

func TestHandleSettingsPost_ConcurrentUpdateReloadsFreshStateAndHonorsReloadOutcomes(t *testing.T) {
	initial := &api.ResourceResponse{
		ID:                 7,
		ResourceIdentifier: "billing-api",
		Description:        "Original",
	}
	fresh := &api.ResourceResponse{
		ID:                 7,
		ResourceIdentifier: "invoices-api",
		Description:        "Updated by other admin",
	}
	initialExpected := encodeExpectedResourcePayload(t, initial)
	freshExpected := encodeExpectedResourcePayload(t, fresh)
	conflictErr := &apiclient.APIError{
		Code:       "CONCURRENT_UPDATE",
		Message:    "This resource's settings changed after they were loaded. Nothing was saved: read the resource again, review it and try again.",
		StatusCode: http.StatusConflict,
	}

	t.Run("409 CONCURRENT_UPDATE refetches and redraws fresh settings and fresh expectedSettings", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{initial, fresh},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"my-draft"},
				"description":        {"My stale draft"},
				"expectedSettings":   {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getCalls, "must refetch after API conflict")
		assert.Equal(t, 1, apiClient.updateCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, fresh.ResourceIdentifier, bind["resourceIdentifier"])
		assert.Equal(t, fresh.Description, bind["description"])
		assert.Equal(t, freshExpected, bind["expectedSettings"])
		assert.Equal(t, conflictErr.Message, bind["error"])
		assert.Empty(t, bind["errorField"])
		assert.Equal(t, fresh, bind["storedResource"])
	})

	t.Run("409 reload returning 404 renders NotFound", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{initial},
			getErrors:    []error{nil, &apiclient.APIError{Code: "NOT_FOUND", Message: "Resource not found", StatusCode: http.StatusNotFound}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"my-draft"},
				"description":        {"My stale draft"},
				"expectedSettings":   {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
	})

	t.Run("409 reload returning 500 renders InternalServerError", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{initial},
			getErrors:    []error{nil, errs.New("backend down")},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"my-draft"},
				"description":        {"My stale draft"},
				"expectedSettings":   {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
	})

	t.Run("409 reload returning 403 INSUFFICIENT_SCOPE redirects to unauthorized", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{initial},
			getErrors:    []error{nil, &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Forbidden", StatusCode: http.StatusForbidden}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"my-draft"},
				"description":        {"My stale draft"},
				"expectedSettings":   {initialExpected},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "/unauthorized")
	})

	t.Run("409 reload returning 401 INVALID_TOKEN redirects to session-ended", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{initial},
			getErrors:    []error{nil, &apiclient.APIError{Code: "INVALID_TOKEN", Message: "Invalid token", StatusCode: http.StatusUnauthorized}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"my-draft"},
				"description":        {"My stale draft"},
				"expectedSettings":   {initialExpected},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "/session-ended")
	})

	t.Run("409 reload requiring step-up redirects to step-up sign-in", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		signIn := &resourceStepUpPreparerStub{}

		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{initial},
			getErrors:    []error{nil, &apiclient.APIError{Code: "INSUFFICIENT_USER_AUTHENTICATION", Message: "Step up", StatusCode: http.StatusUnauthorized}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: "tok"},
				IDToken:       &oauth.JWTToken{Claims: map[string]any{"sub": "admin-sub"}},
			}),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"my-draft"},
				"description":        {"My stale draft"},
				"expectedSettings":   {initialExpected},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(httpHelper, testStore(), apiClient, signIn, consoleBaseURL).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://auth.example/authorize?prompt=login", rec.Header().Get("Location"))
		assert.Equal(t, consoleBaseURL+"/admin/resources/7/settings?signed_in_again=1", signIn.returnTo)
	})

	t.Run("ordinary validation failure preserves page-load expectedSettings and resolves against it", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

		pageLoad := &api.ResourceResponse{
			ID:                 7,
			ResourceIdentifier: "billing-api",
			Description:        "Orders\r\nBilling\rOps",
		}
		pageLoadExpected := encodeExpectedResourcePayload(t, pageLoad)

		laterRead := &api.ResourceResponse{
			ID:                 7,
			ResourceIdentifier: "billing-api",
			Description:        "Different later read",
		}
		apiClient := &resourceSettingsRecoveryFakeAPI{
			getResponses: []*api.ResourceResponse{laterRead},
			updateErr: &apiclient.APIError{
				Code:       i18n.ErrCodeResourceIdentifierInUse,
				Message:    "The resource identifier is already in use.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"taken-name"},
				"description":        {"Orders\r\nBilling\r\nOps"},
				"expectedSettings":   {pageLoadExpected},
			}),
		)
		HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "Orders\r\nBilling\rOps", apiClient.gotReq.Description, "unchanged description resolved against page-load original")
		require.NotNil(t, apiClient.gotReq.ExpectedSettings)
		assert.Equal(t, api.ExpectedResourceSettings{
			ResourceIdentifier: "billing-api",
			Description:        "Orders\r\nBilling\rOps",
		}, *apiClient.gotReq.ExpectedSettings)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, pageLoadExpected, bind["expectedSettings"], "ordinary validation failure retains page-load expectedSettings")
		assert.Equal(t, "resourceIdentifier", bind["errorField"])
		assert.Equal(t, "taken-name", bind["resourceIdentifier"])
		assert.Equal(t, "Orders\nBilling\nOps", bind["description"])
	})
}
