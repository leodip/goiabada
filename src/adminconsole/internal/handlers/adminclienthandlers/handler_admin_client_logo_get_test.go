package adminclienthandlers

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
)

// The logo is the one read on this page the page can do without, and a 401 that ends the session is
// the one failure of it the page does not carry on past: the client read just before it succeeded,
// so the administrator's session ended between the two calls, and every later call with the same
// token meets the same refusal. It goes to the session-ended route, which signs the administrator
// out with the notice, as such a 401 from the client read would (#427 decision 17, final review
// round 2). Every other failure keeps the page, drawn without a logo, with the one Warn record.
func TestHandleLogoGet_OnlyASessionEndedLogoReadStopsThePage(t *testing.T) {
	testCases := []struct {
		name    string
		logoErr error
		ended   bool
	}{
		{
			name:    "the admin API's invalid_token 401 signs the administrator out",
			logoErr: &apiclient.APIError{Code: "invalid_token", Message: "Session has been terminated", StatusCode: http.StatusUnauthorized},
			ended:   true,
		},
		{
			name:    "the same 401 wrapped on its way up still does",
			logoErr: errs.Wrap(&apiclient.APIError{Code: "invalid_token", Message: "Session has expired", StatusCode: http.StatusUnauthorized}, "reading the logo"),
			ended:   true,
		},
		{
			name:    "a 404 is a missing logo, not a missing page",
			logoErr: &apiclient.APIError{Code: "NOT_FOUND", Message: "Not found", StatusCode: http.StatusNotFound},
		},
		{
			name:    "a 403 is not a sign-in that has ended",
			logoErr: &apiclient.APIError{Code: "FORBIDDEN", Message: "Forbidden", StatusCode: http.StatusForbidden},
		},
		{
			name:    "a 500 leaves the page without a logo",
			logoErr: &apiclient.APIError{Code: "INTERNAL_ERROR", Message: "Internal error", StatusCode: http.StatusInternalServerError},
		},
		{
			name:    "an error that is not the API's leaves it too",
			logoErr: errs.New("the auth server is unreachable"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)

			httpHelper := &stubHTTPHelper{}
			recorder := httptest.NewRecorder()
			HandleLogoGet(httpHelper, &logoAPIClient{logoErr: tc.logoErr}).ServeHTTP(recorder,
				handlertest.Request(http.MethodGet, "/admin/clients/42/logo",
					handlertest.WithAccessToken(), handlertest.WithPathValue("clientId", "42")))

			if tc.ended {
				assert.Equal(t, http.StatusFound, recorder.Code)
				assert.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fclients%2F42%2Flogo", recorder.Header().Get("Location"))
				assert.Nil(t, httpHelper.bind, "no page is drawn for a session that has ended")
				assert.Empty(t, logs.Records(), "the session-ended route logs the sign-out, not this page")
				return
			}

			assert.Equal(t, http.StatusOK, recorder.Code)
			require.NotNil(t, httpHelper.bind, "the page is drawn without the logo")
			assert.Empty(t, httpHelper.bind["logoUrl"])
			require.NoError(t, httpHelper.err, "nothing reached the 500 writer")
			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "unable to fetch the client logo info", records[0].Message)
		})
	}
}
