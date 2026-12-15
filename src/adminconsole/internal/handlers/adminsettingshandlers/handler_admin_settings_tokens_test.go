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

// All three global token duration fields follow decision 7's whole-number rules: optional leading
// '+' and leading zeros succeed, while zero (0, +0, -0), negative values, non-ASCII digits,
// decimals, malformed signs, above-max and overflowing values are refused at their field without
// calling the Admin API (#1204 decision 7).
func TestHandleTokensPost_EnforcesWholeNumberAndZeroRulesOnAllDurationFields(t *testing.T) {
	t.Run("accepts leading plus, leading zeros and surrounding whitespace on all three durations", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &tokensAPI{}

		req := handlertest.Request(http.MethodPost, "/admin/settings/tokens",
			handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
				"tokenExpirationInSeconds":                {" +90 "},
				"refreshTokenOfflineIdleTimeoutInSeconds": {"007"},
				"refreshTokenOfflineMaxLifetimeInSeconds": {"+00160000000"},
			}))
		w := httptest.NewRecorder()
		HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		require.NotNil(t, apiClient.sent)
		assert.Equal(t, 90, apiClient.sent.TokenExpirationInSeconds)
		assert.Equal(t, 7, apiClient.sent.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 160000000, apiClient.sent.RefreshTokenOfflineMaxLifetimeInSeconds)
	})

	fields := []struct {
		field       string
		malformed   string
		notPositive string
		tooLarge    string
	}{
		{
			field:       "tokenExpirationInSeconds",
			malformed:   "Enter the token lifetime as a whole number of seconds using digits 0 to 9.",
			notPositive: "The token lifetime must be greater than zero.",
			tooLarge:    "The token lifetime can't be more than 160000000 seconds.",
		},
		{
			field:       "refreshTokenOfflineIdleTimeoutInSeconds",
			malformed:   "Enter the offline idle timeout as a whole number of seconds using digits 0 to 9.",
			notPositive: "The offline idle timeout must be greater than zero.",
			tooLarge:    "The offline idle timeout can't be more than 160000000 seconds.",
		},
		{
			field:       "refreshTokenOfflineMaxLifetimeInSeconds",
			malformed:   "Enter the offline maximum lifetime as a whole number of seconds using digits 0 to 9.",
			notPositive: "The offline maximum lifetime must be greater than zero.",
			tooLarge:    "The offline maximum lifetime can't be more than 160000000 seconds.",
		},
	}

	for _, f := range fields {
		for _, tc := range []struct {
			name    string
			entered string
			want    string
		}{
			{"blank", "", f.malformed},
			{"zero", "0", f.notPositive},
			{"plus zero", "+0", f.notPositive},
			{"minus zero", "-0", f.notPositive},
			{"negative", "-1", f.notPositive},
			{"negative overflow", "-999999999999999999999", f.notPositive},
			{"decimal", "1.5", f.malformed},
			{"comma decimal", "1,5", f.malformed},
			{"non-ASCII digits", "٣٠", f.malformed},
			{"malformed sign", "+-1", f.malformed},
			{"above max", "160000001", f.tooLarge},
			{"overflow", "999999999999999999999", f.tooLarge},
		} {
			t.Run(f.field+"/"+tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_tokens.html").Once()
				apiClient := &tokensAPI{}
				form := validGlobalTokensForm(url.Values{f.field: {tc.entered}})

				req := handlertest.Request(http.MethodPost, "/admin/settings/tokens",
					handlertest.WithAccessToken(), handlertest.WithForm(form))
				HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				assert.Nil(t, apiClient.sent, "nothing is sent to the API")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, tc.want, bind["error"])
				assert.Equal(t, f.field, bind["errorField"])
			})
		}
	}
}
