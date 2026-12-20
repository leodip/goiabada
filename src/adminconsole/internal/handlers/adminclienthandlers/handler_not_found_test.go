package adminclienthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/mock"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// Decision 11 at this handler group's seam. Every one of these rows answered the 500 page before
// #279: a mistyped id, a link whose id the router never bound, a bookmark to something an
// administrator deleted last week. Each spent a stack and a request id telling the reader the
// server had broken, and RFC 9110 section 15.5.5 has the answer -- 404 "indicates that the origin
// server did not find a current representation for the target resource".
//
// The last two rows are what keeps the change narrow. A missing JWT context is an invariant the
// JWT middleware holds, and a 500 from the API is a server fault: both stay 500, and a sweep that
// turned every InternalServerError in this file into a NotFound would fail here.
//
// notFoundClientAPIClient answers the one call the handler makes before it decides. The rest of the
// ports it is passed to panic, rather than return a helpful zero value.
type notFoundClientAPIClient struct {
	entity *api.ClientResponse
	err    error
}

func (c *notFoundClientAPIClient) GetClient(_ context.Context, accessToken string, id int64) (*api.GetClientResponse, error) {
	if c.err != nil {
		return nil, c.err
	}
	if c.entity == nil {
		return nil, nil
	}
	return &api.GetClientResponse{Client: *c.entity, CallerCan: api.ClientCallerCanResponse{Change: true}}, nil
}

// The rest of the ports notFoundClientAPIClient is passed to, which no test here reaches.

func (*notFoundClientAPIClient) UpdateClient(context.Context, string, int64, *api.UpdateClientSettingsRequest) (*api.ClientResponse, error) {
	panic("unexpected call to UpdateClient")
}

func (*notFoundClientAPIClient) GetLookupBrands(context.Context, string) ([]api.LookupBrandResponse, error) {
	panic("GetLookupBrands is not part of this test")
}

func (*notFoundClientAPIClient) UpdateClientBrand(context.Context, string, int64, *api.UpdateClientBrandRequest) (*api.ClientResponse, error) {
	panic("UpdateClientBrand is not part of this test")
}

func (*notFoundClientAPIClient) UpdateClientAdministrativeScopes(context.Context, string, int64, *api.UpdateClientAdministrativeScopesRequest) (*api.ClientResponse, error) {
	panic("UpdateClientAdministrativeScopes is not part of this test")
}

func (*notFoundClientAPIClient) UpdateClientTrustedFirstParty(context.Context, string, int64, *api.UpdateClientTrustedFirstPartyRequest) (*api.ClientResponse, error) {
	panic("UpdateClientTrustedFirstParty is not part of this test")
}

func TestClient_StaleOrMalformedURLAnswers404(t *testing.T) {
	const pathValueName = "clientId"

	// present, gone and broken stand for the three answers the API can give this handler.
	present := &api.ClientResponse{ID: 42}
	gone := &apiclient.APIError{Code: "NOT_FOUND", Message: "Client not found", StatusCode: http.StatusNotFound}
	broken := &apiclient.APIError{Code: "INTERNAL_SERVER_ERROR", Message: "the database is on fire", StatusCode: http.StatusInternalServerError}

	testCases := []struct {
		name string
		// target is the URL. id is the path value the route binds from it, and empty for a request
		// the router never bound, which is how an unbound parameter reads from r.PathValue.
		target       string
		id           string
		withJWT      bool
		entity       *api.ClientResponse
		apiErr       error
		wantNotFound bool
	}{
		{
			name:         "an id that does not parse",
			target:       "/admin/clients/not-a-number/settings",
			id:           "not-a-number",
			withJWT:      true,
			entity:       present,
			wantNotFound: true,
		},
		{
			name:         "an id the router never bound",
			target:       "/admin/clients/42/settings",
			withJWT:      true,
			entity:       present,
			wantNotFound: true,
		},
		{
			name:         "an entity the API says is gone",
			target:       "/admin/clients/42/settings",
			id:           "42",
			withJWT:      true,
			apiErr:       gone,
			wantNotFound: true,
		},
		{
			name:         "an entity the API returns as nil without an error",
			target:       "/admin/clients/42/settings",
			id:           "42",
			withJWT:      true,
			wantNotFound: true,
		},
		{
			name:    "no JWT info in context, which is a middleware invariant and stays a 500",
			target:  "/admin/clients/42/settings",
			id:      "42",
			withJWT: false,
			entity:  present,
		},
		{
			name:    "a 500 from the API, which is a server fault and stays a 500",
			target:  "/admin/clients/42/settings",
			id:      "42",
			withJWT: true,
			apiErr:  broken,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			if testCase.wantNotFound {
				httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()
			} else {
				httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
					Return().Once()
			}

			var opts []handlertest.Option
			if testCase.withJWT {
				opts = append(opts, handlertest.WithAccessToken())
			}
			if testCase.id != "" {
				opts = append(opts, handlertest.WithPathValue(pathValueName, testCase.id))
			}
			req := handlertest.Request(http.MethodGet, testCase.target, opts...)

			apiClient := &notFoundClientAPIClient{entity: testCase.entity, err: testCase.apiErr}
			handler := HandleSettingsGet(httpHelper, nil, apiClient)
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			httpHelper.AssertExpectations(t)
		})
	}
}
