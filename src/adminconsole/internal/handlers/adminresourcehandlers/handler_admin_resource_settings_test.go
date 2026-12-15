package adminresourcehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

type resourceSettingsSaveFakeAPI struct {
	stored    *api.ResourceResponse
	updateErr error
	gotID     int64
	gotReq    *api.UpdateResourceRequest
}

func (f *resourceSettingsSaveFakeAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	copied := *f.stored
	return &copied, nil
}

func (f *resourceSettingsSaveFakeAPI) UpdateResource(_ context.Context, _ string, resourceID int64, req *api.UpdateResourceRequest) (*api.ResourceResponse, error) {
	f.gotID = resourceID
	f.gotReq = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return f.stored, nil
}

func TestHandleSettingsGetAndPost_PreservesAndUpdatesStoredDescription(t *testing.T) {
	t.Run("GET binds stored setup description verbatim", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

		apiClient := &resourceSettingsSaveFakeAPI{
			stored: &api.ResourceResponse{
				ID:                    1,
				ResourceIdentifier:    "authserver",
				Description:           "Authorization server (system-level)",
				IsSystemLevelResource: true,
			},
		}
		req := handlertest.Request(http.MethodGet, "/admin/resources/1/settings",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "1"))
		HandleSettingsGet(httpHelper, testStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "Authorization server (system-level)", bind["description"])
	})

	t.Run("unrelated identifier rename preserves stored description and edit sends updated description", func(t *testing.T) {
		stored := &api.ResourceResponse{
			ID:                 7,
			ResourceIdentifier: "billing-api",
			Description:        "Authorization server (system-level)",
		}

		unrelatedAPI := &resourceSettingsSaveFakeAPI{stored: stored}
		req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"billing-v2"},
				"description":        {"Authorization server (system-level)"},
				"expectedSettings":   {encodeExpectedResourcePayload(t, stored)},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(handlersmocks.NewHTTPHelper(t), testStore(), unrelatedAPI, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, int64(7), unrelatedAPI.gotID)
		require.NotNil(t, unrelatedAPI.gotReq)
		assert.Equal(t, "billing-v2", unrelatedAPI.gotReq.ResourceIdentifier)
		assert.Equal(t, "Authorization server (system-level)", unrelatedAPI.gotReq.Description)
		require.NotNil(t, unrelatedAPI.gotReq.ExpectedSettings)
		assert.Equal(t, api.ExpectedResourceSettings{
			ResourceIdentifier: "billing-api",
			Description:        "Authorization server (system-level)",
		}, *unrelatedAPI.gotReq.ExpectedSettings)

		editAPI := &resourceSettingsSaveFakeAPI{stored: stored}
		req = handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"billing-api"},
				"description":        {"  Updated billing description  "},
				"expectedSettings":   {encodeExpectedResourcePayload(t, stored)},
			}),
		)
		rec = httptest.NewRecorder()
		HandleSettingsPost(handlersmocks.NewHTTPHelper(t), testStore(), editAPI, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, editAPI.gotReq)
		assert.Equal(t, "Updated billing description", editAPI.gotReq.Description)
	})
}

func TestHandleSettingsGetAndPost_MultilineDescription(t *testing.T) {
	t.Run("GET binds stored description verbatim without conditional multiline flag", func(t *testing.T) {
		cases := []struct {
			name       string
			storedDesc string
		}{
			{"empty", ""},
			{"single line", "Billing API"},
			{"internal LF", "Line 1\nLine 2"},
			{"internal CRLF", "Line 1\r\nLine 2"},
			{"internal lone CR", "Line 1\rLine 2"},
			{"mixed endings and outer blank lines", "\nLine 1\r\nLine 2\rLine 3\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

				apiClient := &resourceSettingsSaveFakeAPI{
					stored: &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing-api", Description: tc.storedDesc},
				}
				req := handlertest.Request(http.MethodGet, "/admin/resources/7/settings",
					handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "7"))
				HandleSettingsGet(httpHelper, testStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

				bind := handlertest.Bind(t, httpHelper)
				_, hasMultilineKey := bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
				assert.Equal(t, tc.storedDesc, bind["description"])
			})
		}
	})

	t.Run("unrelated save preserves exact LF, CRLF, lone CR, mixed endings and outer blank lines", func(t *testing.T) {
		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
		}{
			{"internal LF submitted as browser CRLF", "Line 1\nLine 2", "Line 1\r\nLine 2"},
			{"internal CRLF submitted as browser CRLF", "Line 1\r\nLine 2", "Line 1\r\nLine 2"},
			{"internal lone CR submitted as browser CRLF", "Line 1\rLine 2", "Line 1\r\nLine 2"},
			{"mixed endings submitted as browser CRLF", "Line 1\nLine 2\r\nLine 3\rLine 4", "Line 1\r\nLine 2\r\nLine 3\r\nLine 4"},
			{"outer blank lines submitted as browser CRLF", "\n  Line 1\r\nLine 2  \n", "\r\n  Line 1\r\nLine 2  \r\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing-api", Description: tc.storedDesc}
				apiClient := &resourceSettingsSaveFakeAPI{stored: stored}
				req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("resourceId", "7"),
					handlertest.WithForm(url.Values{
						"resourceIdentifier": {"billing-v2"},
						"description":        {tc.postedDesc},
						"expectedSettings":   {encodeExpectedResourcePayload(t, stored)},
					}),
				)
				rec := httptest.NewRecorder()
				HandleSettingsPost(handlersmocks.NewHTTPHelper(t), testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, "billing-v2", apiClient.gotReq.ResourceIdentifier)
				assert.Equal(t, tc.storedDesc, apiClient.gotReq.Description)
			})
		}
	})

	t.Run("genuine edit normalizes line breaks to LF with outer trimming and respects 100 UTF-16 unit boundary", func(t *testing.T) {
		hundredLF := strings.Repeat("a", 98) + "\nb"
		hundredCRLF := strings.Repeat("a", 98) + "\r\nb"
		require.Equal(t, 100, inputvalidation.TextLength(hundredLF))
		require.Equal(t, 101, inputvalidation.TextLength(hundredCRLF))

		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
			wantDesc   string
		}{
			{"multiline edit trims outer whitespace and stores LF", "Line 1\r\nLine 2", "  First\r\nSecond\rThird  ", "First\nSecond\nThird"},
			{"removing line break is a real edit", "a\nb", "ab", "ab"},
			{"100 UTF-16 unit edit with internal LF submitted as 101-unit CRLF sends 100 units", "a\nb", hundredCRLF, hundredLF},
			{"unchanged 100 UTF-16 unit LF original submitted as 101-unit CRLF stays 100 units", hundredLF, hundredCRLF, hundredLF},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing-api", Description: tc.storedDesc}
				apiClient := &resourceSettingsSaveFakeAPI{stored: stored}
				req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("resourceId", "7"),
					handlertest.WithForm(url.Values{
						"resourceIdentifier": {"billing-api"},
						"description":        {tc.postedDesc},
						"expectedSettings":   {encodeExpectedResourcePayload(t, stored)},
					}),
				)
				rec := httptest.NewRecorder()
				HandleSettingsPost(handlersmocks.NewHTTPHelper(t), testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, tc.wantDesc, apiClient.gotReq.Description)
				assert.LessOrEqual(t, inputvalidation.TextLength(apiClient.gotReq.Description), 100)
			})
		}
	})

	t.Run("refused edit keeps normalized untrimmed draft without conditional multiline flag", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"
		require.Equal(t, 101, inputvalidation.TextLength(overLimitLF))

		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
			wantSent   string
			wantDraft  string
			errCode    string
			errMsg     string
		}{
			{
				name:       "over-limit multiline edit",
				storedDesc: "Line 1\nLine 2",
				postedDesc: overLimitCRLF,
				wantSent:   overLimitLF,
				wantDraft:  overLimitLF,
				errCode:    i18n.ErrCodeResourceDescriptionTooLong,
				errMsg:     "The description cannot exceed a maximum length of 100 characters.",
			},
			{
				name:       "angle brackets reduced to one line keeps untrimmed draft",
				storedDesc: "Line 1\nLine 2",
				postedDesc: "\r\n  <b>Single line draft</b>  \r\n",
				wantSent:   "<b>Single line draft</b>",
				wantDraft:  "\n  <b>Single line draft</b>  \n",
				errCode:    i18n.ErrCodeDescriptionAngleBrackets,
				errMsg:     "The description cannot contain the characters < or >.",
			},
			{
				name:       "ordinary single-line refusal keeps typed draft",
				storedDesc: "Single line",
				postedDesc: "<b>bad</b>",
				wantSent:   "<b>bad</b>",
				wantDraft:  "<b>bad</b>",
				errCode:    i18n.ErrCodeDescriptionAngleBrackets,
				errMsg:     "The description cannot contain the characters < or >.",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_settings.html").Once()

				stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing-api", Description: tc.storedDesc}
				apiClient := &resourceSettingsSaveFakeAPI{
					stored:    stored,
					updateErr: &apiclient.APIError{Code: tc.errCode, Message: tc.errMsg, StatusCode: http.StatusBadRequest},
				}
				req := handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("resourceId", "7"),
					handlertest.WithForm(url.Values{
						"resourceIdentifier": {"billing-api"},
						"description":        {tc.postedDesc},
						"expectedSettings":   {encodeExpectedResourcePayload(t, stored)},
					}),
				)
				HandleSettingsPost(httpHelper, testStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, tc.wantSent, apiClient.gotReq.Description)
				bind := handlertest.Bind(t, httpHelper)
				_, hasMultilineKey := bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
				assert.Equal(t, tc.wantDraft, bind["description"])
				assert.Equal(t, "description", bind["errorField"])
				assert.Equal(t, tc.errMsg, bind["error"])
			})
		}
	})
}

type resourceNewFakeAPI struct {
	createErr error
	gotReq    *api.CreateResourceRequest
}

func (f *resourceNewFakeAPI) CreateResource(_ context.Context, _ string, req *api.CreateResourceRequest) (*api.ResourceResponse, error) {
	f.gotReq = req
	if f.createErr != nil {
		return nil, f.createErr
	}
	return &api.ResourceResponse{ID: 11, ResourceIdentifier: req.ResourceIdentifier, Description: req.Description}, nil
}

func TestHandleNewPost_MultilineDescription(t *testing.T) {
	hundredLF := strings.Repeat("a", 98) + "\nb"
	hundredCRLF := strings.Repeat("a", 98) + "\r\nb"

	t.Run("normalizes CRLF and lone CR to LF with outer trimming and respects 100-unit boundary", func(t *testing.T) {
		apiClient := &resourceNewFakeAPI{}
		req := handlertest.Request(http.MethodPost, "/admin/resources/new",
			handlertest.WithAccessToken(),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"billing-api"},
				"description":        {hundredCRLF},
			}),
		)
		rec := httptest.NewRecorder()
		HandleNewPost(handlersmocks.NewHTTPHelper(t), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, hundredLF, apiClient.gotReq.Description)
	})

	t.Run("refusal normalizes browser CRLF to LF while keeping outer spaces and leading blank lines", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_new.html").Once()

		apiClient := &resourceNewFakeAPI{
			createErr: &apiclient.APIError{
				Code:       i18n.ErrCodeResourceIdentifierInUse,
				Message:    "The resource identifier is already in use.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/resources/new",
			handlertest.WithAccessToken(),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"billing-api"},
				"description":        {"\r\n  Line 1\r\nLine 2  \r\n"},
			}),
		)
		HandleNewPost(httpHelper, apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "Line 1\nLine 2", apiClient.gotReq.Description)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "\n  Line 1\nLine 2  \n", bind["description"])
	})
}
