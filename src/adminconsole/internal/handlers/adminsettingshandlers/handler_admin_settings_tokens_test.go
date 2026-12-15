package adminsettingshandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// tokensAPI records the token settings save the page sends.
type tokensAPI struct {
	sent      *api.UpdateSettingsTokensRequest
	updateErr error
}

func (a *tokensAPI) UpdateSettingsTokens(_ context.Context, _ string, request *api.UpdateSettingsTokensRequest) (*api.SettingsTokensResponse, error) {
	a.sent = request
	if a.updateErr != nil {
		return nil, a.updateErr
	}
	return &api.SettingsTokensResponse{}, nil
}

func validGlobalTokensForm(extra url.Values) url.Values {
	form := url.Values{
		"tokenExpirationInSeconds":                {"300"},
		"refreshTokenOfflineIdleTimeoutInSeconds": {"2592000"},
		"refreshTokenOfflineMaxLifetimeInSeconds": {"31536000"},
	}
	for k, v := range extra {
		form[k] = v
	}
	return form
}

// Unchecked checkboxes are omitted by browsers and mean off; only the checkbox's own "on" value in
// the body turns each OIDC claims setting on.
func TestHandleTokensPost_PreservesClaimsCheckboxBodyStates(t *testing.T) {
	testCases := []struct {
		name       string
		extra      url.Values
		wantAccess bool
		wantID     bool
	}{
		{
			name:       "both omitted (unchecked)",
			extra:      url.Values{},
			wantAccess: false,
			wantID:     false,
		},
		{
			name:       "both checked",
			extra:      url.Values{"includeOpenIDConnectClaimsInAccessToken": {"on"}, "includeOpenIDConnectClaimsInIdToken": {"on"}},
			wantAccess: true,
			wantID:     true,
		},
		{
			name:       "only access token checked",
			extra:      url.Values{"includeOpenIDConnectClaimsInAccessToken": {"on"}},
			wantAccess: true,
			wantID:     false,
		},
		{
			name:       "only ID token checked",
			extra:      url.Values{"includeOpenIDConnectClaimsInIdToken": {"on"}},
			wantAccess: false,
			wantID:     true,
		},
		{
			name:       "non-on values stay off",
			extra:      url.Values{"includeOpenIDConnectClaimsInAccessToken": {"true"}, "includeOpenIDConnectClaimsInIdToken": {"1"}},
			wantAccess: false,
			wantID:     false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			apiClient := &tokensAPI{}

			req := handlertest.Request(http.MethodPost, "/admin/settings/tokens",
				handlertest.WithAccessToken(), handlertest.WithForm(validGlobalTokensForm(tc.extra)))
			w := httptest.NewRecorder()
			HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code)
			require.NotNil(t, apiClient.sent)
			assert.Equal(t, tc.wantAccess, apiClient.sent.IncludeOpenIDConnectClaimsInAccessToken)
			assert.Equal(t, tc.wantID, apiClient.sent.IncludeOpenIDConnectClaimsInIDToken)
		})
	}
}

// Claims checkboxes are read from the request body alone: query parameters cannot turn on an
// unchecked box or override the body (#1204 decision 6).
func TestHandleTokensPost_ReadsClaimsCheckboxesFromBodyOnly(t *testing.T) {
	testCases := []struct {
		name       string
		query      string
		extra      url.Values
		wantAccess bool
		wantID     bool
	}{
		{
			name:       "query-only access claims ignored when unchecked in body",
			query:      "includeOpenIDConnectClaimsInAccessToken=on",
			extra:      url.Values{},
			wantAccess: false,
			wantID:     false,
		},
		{
			name:       "query-only ID claims ignored when unchecked in body",
			query:      "includeOpenIDConnectClaimsInIdToken=on",
			extra:      url.Values{},
			wantAccess: false,
			wantID:     false,
		},
		{
			name:       "query-only both claims ignored when unchecked in body",
			query:      "includeOpenIDConnectClaimsInAccessToken=on&includeOpenIDConnectClaimsInIdToken=on",
			extra:      url.Values{},
			wantAccess: false,
			wantID:     false,
		},
		{
			name:       "conflicting query cannot flip access on or ID off",
			query:      "includeOpenIDConnectClaimsInAccessToken=off&includeOpenIDConnectClaimsInIdToken=on",
			extra:      url.Values{"includeOpenIDConnectClaimsInAccessToken": {"on"}},
			wantAccess: true,
			wantID:     false,
		},
		{
			name:       "conflicting query cannot flip ID on or access off",
			query:      "includeOpenIDConnectClaimsInAccessToken=on&includeOpenIDConnectClaimsInIdToken=off",
			extra:      url.Values{"includeOpenIDConnectClaimsInIdToken": {"on"}},
			wantAccess: false,
			wantID:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			apiClient := &tokensAPI{}

			req := handlertest.Request(http.MethodPost, "/admin/settings/tokens?"+tc.query,
				handlertest.WithAccessToken(), handlertest.WithForm(validGlobalTokensForm(tc.extra)))
			w := httptest.NewRecorder()
			HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code)
			require.NotNil(t, apiClient.sent)
			assert.Equal(t, tc.wantAccess, apiClient.sent.IncludeOpenIDConnectClaimsInAccessToken)
			assert.Equal(t, tc.wantID, apiClient.sent.IncludeOpenIDConnectClaimsInIDToken)
		})
	}

	t.Run("refused save redraws unchecked boxes without query fallback", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_tokens.html").Once()
		apiClient := &tokensAPI{}

		req := handlertest.Request(http.MethodPost,
			"/admin/settings/tokens?includeOpenIDConnectClaimsInAccessToken=on&includeOpenIDConnectClaimsInIdToken=on",
			handlertest.WithAccessToken(),
			handlertest.WithForm(validGlobalTokensForm(url.Values{"tokenExpirationInSeconds": {"abc"}})))
		HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Nil(t, apiClient.sent)
		settings := handlertest.Bind(t, httpHelper)["settings"].(SettingsTokenPost)
		assert.False(t, settings.IncludeOpenIDConnectClaimsInAccessToken)
		assert.False(t, settings.IncludeOpenIDConnectClaimsInIDToken)
	})
}
