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

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// tokensAPI records the token settings reads and saves the page sends.
type tokensAPI struct {
	stored    *api.SettingsTokensResponse
	getErr    error
	getCalls  int
	sent      *api.UpdateSettingsTokensRequest
	updateErr error
}

func (a *tokensAPI) GetSettingsTokens(_ context.Context, _ string) (*api.SettingsTokensResponse, error) {
	a.getCalls++
	if a.getErr != nil {
		return nil, a.getErr
	}
	if a.stored != nil {
		return a.stored, nil
	}
	return &api.SettingsTokensResponse{
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
		IncludeOpenIDConnectClaimsInAccessToken: false,
		IncludeOpenIDConnectClaimsInIDToken:     true,
	}, nil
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
		"tokenExpirationAmount":                {"5"},
		"tokenExpirationUnit":                  {"minutes"},
		"refreshTokenOfflineIdleTimeoutAmount": {"30"},
		"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
		"refreshTokenOfflineMaxLifetimeAmount": {"365"},
		"refreshTokenOfflineMaxLifetimeUnit":   {"days"},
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
			handlertest.WithForm(validGlobalTokensForm(url.Values{"tokenExpirationAmount": {"abc"}})))
		HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Nil(t, apiClient.sent)
		settings := handlertest.Bind(t, httpHelper)["settings"].(SettingsTokenPost)
		assert.False(t, settings.IncludeOpenIDConnectClaimsInAccessToken)
		assert.False(t, settings.IncludeOpenIDConnectClaimsInIDToken)
	})
}

// All three global token duration fields follow decision 4, 6 and 7's exact unit conversion,
// whole-number, zero, overflow-before-multiplication, and chosen-unit refusal rules (#1204).
func TestHandleTokensPost_ExactUnitsAndChosenUnitRefusals(t *testing.T) {
	t.Run("converts all six units exactly and accepts leading plus, leading zeros and surrounding whitespace", func(t *testing.T) {
		testCases := []struct {
			name        string
			form        url.Values
			wantToken   int
			wantIdle    int
			wantMaxLife int
		}{
			{
				name: "90 seconds, 5400 seconds as 90 minutes, 1 week",
				form: url.Values{
					"tokenExpirationAmount":                {" +90 "},
					"tokenExpirationUnit":                  {"seconds"},
					"refreshTokenOfflineIdleTimeoutAmount": {"0090"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"minutes"},
					"refreshTokenOfflineMaxLifetimeAmount": {"1"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"weeks"},
				},
				wantToken:   90,
				wantIdle:    5400,
				wantMaxLife: 604800,
			},
			{
				name: "2 hours, 30 days, 1 month each saving exact seconds",
				form: url.Values{
					"tokenExpirationAmount":                {"2"},
					"tokenExpirationUnit":                  {"hours"},
					"refreshTokenOfflineIdleTimeoutAmount": {"30"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
					"refreshTokenOfflineMaxLifetimeAmount": {"1"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"months"},
				},
				wantToken:   7200,
				wantIdle:    2592000,
				wantMaxLife: 2592000,
			},
			{
				name: "upper boundaries across units: 160000000 seconds, 264 weeks, 61 months",
				form: url.Values{
					"tokenExpirationAmount":                {"+00160000000"},
					"tokenExpirationUnit":                  {"seconds"},
					"refreshTokenOfflineIdleTimeoutAmount": {"264"},
					"refreshTokenOfflineIdleTimeoutUnit":   {"weeks"},
					"refreshTokenOfflineMaxLifetimeAmount": {"61"},
					"refreshTokenOfflineMaxLifetimeUnit":   {"months"},
				},
				wantToken:   160000000,
				wantIdle:    264 * 604800,
				wantMaxLife: 61 * 2592000,
			},
		}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				apiClient := &tokensAPI{}

				req := handlertest.Request(http.MethodPost, "/admin/settings/tokens",
					handlertest.WithAccessToken(), handlertest.WithForm(tc.form))
				w := httptest.NewRecorder()
				HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

				assert.Equal(t, http.StatusFound, w.Code)
				require.NotNil(t, apiClient.sent)
				assert.Equal(t, tc.wantToken, apiClient.sent.TokenExpirationInSeconds)
				assert.Equal(t, tc.wantIdle, apiClient.sent.RefreshTokenOfflineIdleTimeoutInSeconds)
				assert.Equal(t, tc.wantMaxLife, apiClient.sent.RefreshTokenOfflineMaxLifetimeInSeconds)
			})
		}
	})

	fields := []struct {
		amountField string
		unitField   string
	}{
		{"tokenExpirationAmount", "tokenExpirationUnit"},
		{"refreshTokenOfflineIdleTimeoutAmount", "refreshTokenOfflineIdleTimeoutUnit"},
		{"refreshTokenOfflineMaxLifetimeAmount", "refreshTokenOfflineMaxLifetimeUnit"},
	}

	for _, f := range fields {
		for _, tc := range []struct {
			name    string
			unit    string
			entered string
			want    string
		}{
			{"blank", "seconds", "", "Enter a whole number using digits 0 to 9."},
			{"decimal", "minutes", "1.5", "Enter a whole number using digits 0 to 9."},
			{"comma decimal", "hours", "1,5", "Enter a whole number using digits 0 to 9."},
			{"non-ASCII digits", "days", "٣٠", "Enter a whole number using digits 0 to 9."},
			{"malformed sign", "weeks", "+-1", "Enter a whole number using digits 0 to 9."},
			{"zero in seconds", "seconds", "0", "Enter at least 1 second."},
			{"plus zero in minutes", "minutes", "+0", "Enter at least 1 minute (minimum: 1 second)."},
			{"minus zero in months", "months", "-0", "Enter at least 1 month (minimum: 1 second)."},
			{"negative in hours", "hours", "-1", "Enter at least 1 hour (minimum: 1 second)."},
			{"negative overflow in days", "days", "-999999999999999999999", "Enter at least 1 day (minimum: 1 second)."},
			{"above max in seconds", "seconds", "160000001", "Enter at most 160000000 seconds."},
			{"above max in months (62)", "months", "62", "Enter at most 61 months (maximum: 160000000 seconds)."},
			{"above max in weeks (265)", "weeks", "265", "Enter at most 264 weeks (maximum: 160000000 seconds)."},
			{"multiplication overflow in months", "months", "9223372036854775", "Enter at most 61 months (maximum: 160000000 seconds)."},
			{"huge overflow in days", "days", "999999999999999999999", "Enter at most 1851 days (maximum: 160000000 seconds)."},
		} {
			t.Run(f.amountField+"/"+tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_tokens.html").Once()
				apiClient := &tokensAPI{}
				form := validGlobalTokensForm(url.Values{
					f.amountField: {tc.entered},
					f.unitField:   {tc.unit},
				})

				req := handlertest.Request(http.MethodPost, "/admin/settings/tokens",
					handlertest.WithAccessToken(), handlertest.WithForm(form))
				HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				assert.Nil(t, apiClient.sent, "nothing is sent to the API")
				assert.Equal(t, 0, apiClient.getCalls, "ordinary bad amount redraws submitted form without re-reading")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, tc.want, bind["error"])
				assert.Equal(t, f.amountField, bind["errorField"])
			})
		}
	}
}

// Structurally unusable POST bodies (legacy seconds names, mixed names, missing or duplicate parts,
// unknown keys, query-only duration parts, invalid units) send no writes to the Admin API, read
// current authorized settings, and redraw them with the localized review notice (#1204 decision 6).
func TestHandleTokensPost_RefusesStructurallyUnusableSubmissionsForReview(t *testing.T) {
	testCases := []struct {
		name  string
		query string
		form  url.Values
	}{
		{
			name: "legacy seconds names only",
			form: url.Values{
				"tokenExpirationInSeconds":                {"300"},
				"refreshTokenOfflineIdleTimeoutInSeconds": {"2592000"},
				"refreshTokenOfflineMaxLifetimeInSeconds": {"31536000"},
			},
		},
		{
			name: "mixed legacy and new names",
			form: validGlobalTokensForm(url.Values{"tokenExpirationInSeconds": {"300"}}),
		},
		{
			name: "missing amount",
			form: url.Values{
				"tokenExpirationUnit":                  {"minutes"},
				"refreshTokenOfflineIdleTimeoutAmount": {"30"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"365"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"days"},
			},
		},
		{
			name: "missing unit",
			form: url.Values{
				"tokenExpirationAmount":                {"5"},
				"refreshTokenOfflineIdleTimeoutAmount": {"30"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"365"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"days"},
			},
		},
		{
			name: "duplicate amount",
			form: validGlobalTokensForm(url.Values{"tokenExpirationAmount": {"5", "10"}}),
		},
		{
			name: "duplicate unit",
			form: validGlobalTokensForm(url.Values{"tokenExpirationUnit": {"minutes", "hours"}}),
		},
		{
			name: "unknown duration part",
			form: validGlobalTokensForm(url.Values{"extraDurationUnit": {"days"}}),
		},
		{
			name:  "query-only duration part cannot supply missing body part",
			query: "tokenExpirationUnit=minutes",
			form: url.Values{
				"tokenExpirationAmount":                {"5"},
				"refreshTokenOfflineIdleTimeoutAmount": {"30"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"365"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"days"},
			},
		},
		{
			name: "unit outside the six (years)",
			form: validGlobalTokensForm(url.Values{"tokenExpirationUnit": {"years"}}),
		},
		{
			name: "blank unit",
			form: validGlobalTokensForm(url.Values{"tokenExpirationUnit": {""}}),
		},
		{
			name: "padded or cased unit",
			form: validGlobalTokensForm(url.Values{"tokenExpirationUnit": {"Minutes"}}),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_tokens.html").Once()
			apiClient := &tokensAPI{
				stored: &api.SettingsTokensResponse{
					TokenExpirationInSeconds:                5400,
					RefreshTokenOfflineIdleTimeoutInSeconds: 604800,
					RefreshTokenOfflineMaxLifetimeInSeconds: 2592000,
					IncludeOpenIDConnectClaimsInAccessToken: true,
					IncludeOpenIDConnectClaimsInIDToken:     false,
				},
			}

			path := "/admin/settings/tokens"
			if tc.query != "" {
				path += "?" + tc.query
			}
			req := handlertest.Request(http.MethodPost, path,
				handlertest.WithAccessToken(), handlertest.WithForm(tc.form))
			HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			assert.Nil(t, apiClient.sent, "must never write to the Admin API on unusable submission")
			assert.Equal(t, 1, apiClient.getCalls, "must read current authorized settings for review")
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, i18n.T(context.Background(), "adminconsole.refusal.stale_settings_form"), bind["error"])
			assert.Empty(t, bind["errorField"])
			settings := bind["settings"].(SettingsTokenGet)
			assert.Equal(t, 5400, settings.TokenExpirationInSeconds)
			assert.True(t, settings.IncludeOpenIDConnectClaimsInAccessToken)
			assert.False(t, settings.IncludeOpenIDConnectClaimsInIDToken)
		})
	}
}

// Recognized Admin API duration refusal codes map to the right amount field with actionable
// chosen-unit guidance without parsing the API's translated prose (#1204 decision 7).
func TestHandleTokensPost_MapsAPIRefusalCodesToChosenUnitGuidance(t *testing.T) {
	testCases := []struct {
		name      string
		form      url.Values
		apiErr    error
		wantField string
		wantMsg   string
	}{
		{
			name: "idle > max divisible in chosen unit (hours)",
			form: validGlobalTokensForm(url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"2"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"hours"},
				"refreshTokenOfflineMaxLifetimeAmount": {"1"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"hours"},
			}),
			apiErr: &apiclient.APIError{
				StatusCode: http.StatusBadRequest,
				Code:       i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime,
				Message:    "unparsed api prose",
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the offline maximum lifetime. Enter at most 1 hour.",
		},
		{
			name: "idle > max indivisible in chosen unit (hours vs 90 minutes)",
			form: validGlobalTokensForm(url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"2"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"hours"},
				"refreshTokenOfflineMaxLifetimeAmount": {"90"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"minutes"},
			}),
			apiErr: &apiclient.APIError{
				StatusCode: http.StatusBadRequest,
				Code:       i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime,
				Message:    "unparsed api prose",
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the offline maximum lifetime. Enter at most 1 hour (maximum: 90 minutes).",
		},
		{
			name: "idle > max where no positive value fits in chosen unit (hours vs 30 minutes)",
			form: validGlobalTokensForm(url.Values{
				"refreshTokenOfflineIdleTimeoutAmount": {"1"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"hours"},
				"refreshTokenOfflineMaxLifetimeAmount": {"30"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"minutes"},
			}),
			apiErr: &apiclient.APIError{
				StatusCode: http.StatusBadRequest,
				Code:       i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime,
				Message:    "unparsed api prose",
			},
			wantField: "refreshTokenOfflineIdleTimeoutAmount",
			wantMsg:   "The offline idle timeout can't be longer than the offline maximum lifetime. No whole number fits in this unit (maximum: 30 minutes). Choose a smaller unit.",
		},
		{
			name: "non-field 400 error preserves message at top notice",
			form: validGlobalTokensForm(nil),
			apiErr: &apiclient.APIError{
				StatusCode: http.StatusBadRequest,
				Code:       "UNKNOWN_ERROR",
				Message:    "Unexpected refusal.",
			},
			wantField: "",
			wantMsg:   "Unexpected refusal.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_tokens.html").Once()
			apiClient := &tokensAPI{updateErr: tc.apiErr}

			req := handlertest.Request(http.MethodPost, "/admin/settings/tokens",
				handlertest.WithAccessToken(), handlertest.WithForm(tc.form))
			HandleTokensPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, tc.wantField, bind["errorField"])
			assert.Equal(t, tc.wantMsg, bind["error"])
		})
	}
}
