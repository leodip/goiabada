package admingrouphandlers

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
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	sessionstoremocks "github.com/leodip/goiabada/core/sessionstore/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func encodeRawExpectedGroupSettings(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(b)
}

func encodeExpectedGroupStruct(t *testing.T, g *api.GroupResponse) string {
	t.Helper()
	encoded, err := render.EncodeExpectedSettings(api.ExpectedGroupSettings{
		GroupIdentifier:      g.GroupIdentifier,
		Description:          g.Description,
		IncludeInIDToken:     g.IncludeInIDToken,
		IncludeInAccessToken: g.IncludeInAccessToken,
	})
	require.NoError(t, err)
	return encoded
}

type stepUpPreparerStub struct {
	returnTo string
}

func (s *stepUpPreparerStub) PrepareSignIn(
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

type groupSettingsRecoveryFakeAPI struct {
	getResponses []*api.GetGroupResponse
	getErrors    []error
	getCalls     int
	updateErr    error
	updateCalls  int
	gotReq       *api.UpdateGroupRequest
}

func (f *groupSettingsRecoveryFakeAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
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

func (f *groupSettingsRecoveryFakeAPI) UpdateGroup(_ context.Context, _ string, _ int64, req *api.UpdateGroupRequest) (*api.GroupResponse, error) {
	f.updateCalls++
	f.gotReq = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return &f.getResponses[0].Group, nil
}

func TestHandleSettingsGet_BindsCanonicalExpectedSettings(t *testing.T) {
	stored := &api.GroupResponse{
		ID:                   4,
		GroupIdentifier:      "sales",
		Description:          "\nSales\r\nSupport\rOps\n",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
	}
	client := &groupBindAPIClient{group: stored}
	httpSession := sessionstoremocks.NewStore(t)
	httpSession.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
		Return(&sessionstore.Session{Values: map[string]any{}}, nil)

	bind := renderGroupPage(t, client, "/admin/groups/4/settings", "/admin_groups_settings.html",
		func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
			return HandleSettingsGet(h, httpSession, client)
		})

	encoded, ok := bind["expectedSettings"].(string)
	require.True(t, ok, "expectedSettings must be bound as a string")
	require.NotEmpty(t, encoded)

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	require.NoError(t, err)
	assert.Equal(t, encoded, base64.RawURLEncoding.EncodeToString(decoded), "must be canonical unpadded base64url")

	var payload map[string]any
	require.NoError(t, json.Unmarshal(decoded, &payload))
	assert.Equal(t, map[string]any{
		"groupIdentifier":      "sales",
		"description":          "\nSales\r\nSupport\rOps\n",
		"includeInIdToken":     false,
		"includeInAccessToken": true,
	}, payload)
}

func TestHandleSettingsPost_RejectsBadOrMissingExpectedSettingsLocallyWithoutWrite(t *testing.T) {
	stored := &api.GroupResponse{
		ID:                   4,
		GroupIdentifier:      "sales",
		Description:          "Current\nDesc",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	validExpected := encodeExpectedGroupStruct(t, stored)

	cases := []struct {
		name   string
		target string
		form   url.Values
	}{
		{
			name:   "missing expectedSettings (pre-upgrade form)",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"Edited"}},
		},
		{
			name:   "query-only expectedSettings fallback is refused",
			target: "/admin/groups/4/settings?expectedSettings=" + validExpected,
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"Edited"}},
		},
		{
			name:   "repeated expectedSettings",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {validExpected, validExpected}},
		},
		{
			name:   "malformed base64url encoding",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {"not!valid=base64"}},
		},
		{
			name:   "invalid UTF-8 inside base64url",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe})}},
		},
		{
			name:   "incomplete JSON shape",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"Edited"}, "expectedSettings": {encodeRawExpectedGroupSettings(t, map[string]any{"groupIdentifier": "sales"})}},
		},
		{
			name:   "missing description in POST body",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "expectedSettings": {validExpected}},
		},
		{
			name:   "query-only description fallback is refused",
			target: "/admin/groups/4/settings?description=Edited",
			form:   url.Values{"groupIdentifier": {"edited"}, "expectedSettings": {validExpected}},
		},
		{
			name:   "repeated description in POST body",
			target: "/admin/groups/4/settings",
			form:   url.Values{"groupIdentifier": {"edited"}, "description": {"A", "B"}, "expectedSettings": {validExpected}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_settings.html").Once()

			apiClient := &groupSettingsRecoveryFakeAPI{
				getResponses: []*api.GetGroupResponse{{Group: *stored, CallerCan: api.GroupCallerCanResponse{Change: true}}},
			}
			req := handlertest.Request(http.MethodPost, tc.target,
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "4"),
				handlertest.WithForm(tc.form),
			)
			HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			assert.Zero(t, apiClient.updateCalls, "bad form must not call UpdateGroup")
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, stored.GroupIdentifier, bind["groupIdentifier"], "stale draft must be discarded")
			assert.Equal(t, stored.Description, bind["description"], "stale draft must be discarded")
			assert.Equal(t, stored.IncludeInIDToken, bind["includeInIdToken"])
			assert.Equal(t, stored.IncludeInAccessToken, bind["includeInAccessToken"])
			assert.Equal(t, validExpected, bind["expectedSettings"], "fresh expectedSettings must be bound")
			assert.NotEmpty(t, bind["error"])
			assert.Empty(t, bind["errorField"])
			_, hasSaved := bind["savedSuccessfully"]
			assert.False(t, hasSaved)
		})
	}
}

func TestHandleSettingsPost_ConcurrentUpdateReloadsFreshStateAndHonorsReloadOutcomes(t *testing.T) {
	initial := &api.GroupResponse{
		ID:                   4,
		GroupIdentifier:      "sales",
		Description:          "Original",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	fresh := &api.GroupResponse{
		ID:                   4,
		GroupIdentifier:      "revenue",
		Description:          "Updated by other admin",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
	}
	initialExpected := encodeExpectedGroupStruct(t, initial)
	freshExpected := encodeExpectedGroupStruct(t, fresh)
	conflictErr := &apiclient.APIError{
		Code:       "CONCURRENT_UPDATE",
		Message:    "This group's settings changed after they were loaded. Nothing was saved: read the group again, review it and try again.",
		StatusCode: http.StatusConflict,
	}

	t.Run("409 CONCURRENT_UPDATE refetches and redraws fresh settings and fresh expectedSettings", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_settings.html").Once()

		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{
				{Group: *initial, CallerCan: api.GroupCallerCanResponse{Change: true}},
				{Group: *fresh, CallerCan: api.GroupCallerCanResponse{Change: true}},
			},
			updateErr: conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"my-draft"},
				"description":      {"My stale draft"},
				"expectedSettings": {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Equal(t, 2, apiClient.getCalls, "must refetch after API conflict")
		assert.Equal(t, 1, apiClient.updateCalls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, fresh.GroupIdentifier, bind["groupIdentifier"])
		assert.Equal(t, fresh.Description, bind["description"])
		assert.Equal(t, fresh.IncludeInIDToken, bind["includeInIdToken"])
		assert.Equal(t, fresh.IncludeInAccessToken, bind["includeInAccessToken"])
		assert.Equal(t, freshExpected, bind["expectedSettings"])
		assert.Equal(t, conflictErr.Message, bind["error"])
		assert.Empty(t, bind["errorField"])
		assert.Equal(t, fresh, bind["storedGroup"])
	})

	t.Run("409 reload with lost callerCan.Change binds read-only callerCan", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_settings.html").Once()

		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{
				{Group: *initial, CallerCan: api.GroupCallerCanResponse{Change: true}},
				{Group: *fresh, CallerCan: api.GroupCallerCanResponse{Change: false}},
			},
			updateErr: conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"my-draft"},
				"description":      {"My stale draft"},
				"expectedSettings": {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, api.GroupCallerCanResponse{Change: false}, bind["callerCan"])
		assert.Equal(t, conflictErr.Message, bind["error"])
	})

	t.Run("409 reload returning 404 renders NotFound", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{{Group: *initial, CallerCan: api.GroupCallerCanResponse{Change: true}}},
			getErrors:    []error{nil, &apiclient.APIError{Code: "NOT_FOUND", Message: "Group not found", StatusCode: http.StatusNotFound}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"my-draft"},
				"description":      {"My stale draft"},
				"expectedSettings": {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
	})

	t.Run("409 reload returning 500 renders InternalServerError", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{{Group: *initial, CallerCan: api.GroupCallerCanResponse{Change: true}}},
			getErrors:    []error{nil, errs.New("backend down")},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"my-draft"},
				"description":      {"My stale draft"},
				"expectedSettings": {initialExpected},
			}),
		)
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertExpectations(t)
	})

	t.Run("409 reload returning 403 INSUFFICIENT_SCOPE redirects to unauthorized", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{{Group: *initial, CallerCan: api.GroupCallerCanResponse{Change: true}}},
			getErrors:    []error{nil, &apiclient.APIError{Code: "INSUFFICIENT_SCOPE", Message: "Forbidden", StatusCode: http.StatusForbidden}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"my-draft"},
				"description":      {"My stale draft"},
				"expectedSettings": {initialExpected},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "/unauthorized")
	})

	t.Run("409 reload requiring step-up redirects to step-up sign-in", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		signIn := &stepUpPreparerStub{}

		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{{Group: *initial, CallerCan: api.GroupCallerCanResponse{Change: true}}},
			getErrors:    []error{nil, &apiclient.APIError{Code: "INSUFFICIENT_USER_AUTHENTICATION", Message: "Step up", StatusCode: http.StatusUnauthorized}},
			updateErr:    conflictErr,
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: "tok"},
				IDToken:       &oauth.JWTToken{Claims: map[string]any{"sub": "admin-sub"}},
			}),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"my-draft"},
				"description":      {"My stale draft"},
				"expectedSettings": {initialExpected},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, signIn, consoleBaseURL).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://auth.example/authorize?prompt=login", rec.Header().Get("Location"))
		assert.Equal(t, consoleBaseURL+"/admin/groups/4/settings?signed_in_again=1", signIn.returnTo)
	})

	t.Run("ordinary validation failure preserves page-load expectedSettings and resolves against it", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_settings.html").Once()

		pageLoad := &api.GroupResponse{
			ID:                   4,
			GroupIdentifier:      "sales",
			Description:          "Sales\r\nSupport\rOps",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
		}
		pageLoadExpected := encodeExpectedGroupStruct(t, pageLoad)

		// Even if GetGroup on POST sees a different description, ResolveSubmittedDescription must
		// compare against the page-load original from expectedSettings and ordinary refusal must
		// keep that original expectedSettings for the retry.
		laterRead := &api.GroupResponse{
			ID:                   4,
			GroupIdentifier:      "sales",
			Description:          "Different later read",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
		}
		apiClient := &groupSettingsRecoveryFakeAPI{
			getResponses: []*api.GetGroupResponse{{Group: *laterRead, CallerCan: api.GroupCallerCanResponse{Change: true}}},
			updateErr: &apiclient.APIError{
				Code:       i18n.ErrCodeGroupIdentifierInUse,
				Message:    "The group identifier is already in use.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("groupId", "4"),
			handlertest.WithForm(url.Values{
				"groupIdentifier":  {"taken-name"},
				"description":      {"Sales\r\nSupport\r\nOps"},
				"includeInIdToken": {"on"},
				"expectedSettings": {pageLoadExpected},
			}),
		)
		HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "Sales\r\nSupport\rOps", apiClient.gotReq.Description, "unchanged description resolved against page-load original")
		require.NotNil(t, apiClient.gotReq.ExpectedSettings)
		assert.Equal(t, api.ExpectedGroupSettings{
			GroupIdentifier:      "sales",
			Description:          "Sales\r\nSupport\rOps",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
		}, *apiClient.gotReq.ExpectedSettings)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, pageLoadExpected, bind["expectedSettings"], "ordinary validation failure retains page-load expectedSettings")
		assert.Equal(t, "groupIdentifier", bind["errorField"])
		assert.Equal(t, "taken-name", bind["groupIdentifier"])
		assert.Equal(t, "Sales\nSupport\nOps", bind["description"])
	})
}
