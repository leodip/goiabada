package adminresourcehandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

type resourceSettingsSaveFakeAPI struct {
	stored *api.ResourceResponse
	gotID  int64
	gotReq *api.UpdateResourceRequest
}

func (f *resourceSettingsSaveFakeAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	copied := *f.stored
	return &copied, nil
}

func (f *resourceSettingsSaveFakeAPI) UpdateResource(_ context.Context, _ string, resourceID int64, req *api.UpdateResourceRequest) (*api.ResourceResponse, error) {
	f.gotID = resourceID
	f.gotReq = req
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
			}),
		)
		rec := httptest.NewRecorder()
		HandleSettingsPost(handlersmocks.NewHTTPHelper(t), testStore(), unrelatedAPI, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, int64(7), unrelatedAPI.gotID)
		require.NotNil(t, unrelatedAPI.gotReq)
		assert.Equal(t, "billing-v2", unrelatedAPI.gotReq.ResourceIdentifier)
		assert.Equal(t, "Authorization server (system-level)", unrelatedAPI.gotReq.Description)

		editAPI := &resourceSettingsSaveFakeAPI{stored: stored}
		req = handlertest.Request(http.MethodPost, "/admin/resources/7/settings",
			handlertest.WithAccessToken(),
			handlertest.WithPathValue("resourceId", "7"),
			handlertest.WithForm(url.Values{
				"resourceIdentifier": {"billing-api"},
				"description":        {"  Updated billing description  "},
			}),
		)
		rec = httptest.NewRecorder()
		HandleSettingsPost(handlersmocks.NewHTTPHelper(t), testStore(), editAPI, nil, consoleBaseURL).ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		require.NotNil(t, editAPI.gotReq)
		assert.Equal(t, "Updated billing description", editAPI.gotReq.Description)
	})
}
