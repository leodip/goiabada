package adminsettingshandlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
)

// stubAPIClient implements the keys page's port. The method no test here reaches panics, which is
// the right outcome for a call the test did not expect. There is no generated mock: a console
// handler fake implements its page's port directly, and adminconsole/.mockery.yaml does not list
// it. Same shape as adminclienthandlers' stub, for the same reason.
type stubAPIClient struct {
	rotateErr error
	keys      []api.SettingsSigningKeyResponse
}

func (s *stubAPIClient) RotateSettingsKeys(_ context.Context, accessToken string) error {
	return s.rotateErr
}

func (s *stubAPIClient) GetSettingsKeys(_ context.Context, accessToken string) ([]api.SettingsSigningKeyResponse, error) {
	return s.keys, nil
}

// The rest of the ports stubAPIClient is passed to, which no test here reaches.

func (*stubAPIClient) DeleteSettingsKey(context.Context, string, int64) error {
	panic("unexpected call to DeleteSettingsKey")
}

// A refused rotation answers with the keys page again, beside the API's sentence. The auth server
// answers 409 ROTATION_IN_PROGRESS when another rotation won the race, which is a fact about the
// administrator's own request and something they can act on, so its sentence is what the page says
// (#251). It answers 409 ROTATION_OUTCOME_UNKNOWN when the commit failed and the rotation may have
// happened, and that sentence goes on the page too, beside the keys it asks the administrator to
// check, with the request id of the auth server's record of the failure (#371). Any other server
// fault stays the error page, its detail in the log rather than on the screen.
func TestHandleKeysRotatePost_ARefusalRedrawsThePageWithItsSentence(t *testing.T) {
	const inProgress = "Another key rotation is in progress"
	const outcomeUnknown = "The key rotation may or may not have happened. Check the signing keys before you rotate again. Request ID: req-1"
	for _, refused := range []struct {
		apiErr  error
		refusal string
	}{
		{&apiclient.APIError{Code: "ROTATION_IN_PROGRESS", Message: inProgress, StatusCode: http.StatusConflict}, inProgress},
		{&apiclient.APIError{Code: "handler.settings_keys.rotation_in_progress", Message: inProgress, StatusCode: http.StatusBadRequest}, inProgress},
		{&apiclient.APIError{Code: "ROTATION_OUTCOME_UNKNOWN", Message: outcomeUnknown, StatusCode: http.StatusConflict}, outcomeUnknown},
	} {
		apiErr, refusal := refused.apiErr, refused.refusal
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_keys.html").Once()
		keys := []api.SettingsSigningKeyResponse{{ID: 1, State: "current", KeyIdentifier: "key-1"}}

		req := handlertest.Request(http.MethodPost, "/admin/settings/keys/rotate", handlertest.WithAccessToken())
		rec := httptest.NewRecorder()
		HandleKeysRotatePost(httpHelper, newSettingsTestStore(), &stubAPIClient{rotateErr: apiErr, keys: keys}, nil, consoleBaseURL).ServeHTTP(rec, req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, refusal, bind["error"])
		require.Len(t, bind["keys"], 1, "the keys are drawn beside the refusal")
	}
}

func TestHandleKeysRotatePost_AServerFaultIsTheErrorPage(t *testing.T) {
	for _, apiErr := range []error{
		&apiclient.APIError{Code: "KEY_SET_INCOMPLETE", Message: "Expected current and next keys to exist", StatusCode: http.StatusInternalServerError},
		errors.New("connection refused"),
	} {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

		req := handlertest.Request(http.MethodPost, "/admin/settings/keys/rotate", handlertest.WithAccessToken())
		HandleKeysRotatePost(httpHelper, newSettingsTestStore(), &stubAPIClient{rotateErr: apiErr}, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		httpHelper.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	}
}

// A rotation answers with a redirect to the keys page, which says once that the keys rotated.
func TestHandleKeysRotatePost_ARotationRedirectsToThePageThatSaysSo(t *testing.T) {
	store := newSettingsTestStore()
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)

	req := handlertest.Request(http.MethodPost, "/admin/settings/keys/rotate", handlertest.WithAccessToken())
	rec := httptest.NewRecorder()
	HandleKeysRotatePost(httpHelper, store, &stubAPIClient{}, nil, consoleBaseURL).ServeHTTP(rec, req)

	require.Equal(t, http.StatusFound, rec.Code)
	assert.Equal(t, consoleBaseURL+"/admin/settings/keys", rec.Header().Get("Location"))

	for _, want := range []bool{true, false} {
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_keys.html").Once()
		get := handlertest.Request(http.MethodGet, "/admin/settings/keys", handlertest.WithAccessToken())
		for _, cookie := range rec.Result().Cookies() {
			get.AddCookie(cookie)
		}
		HandleKeysGet(httpHelper, store, &stubAPIClient{}).ServeHTTP(httptest.NewRecorder(), get)
		assert.Equal(t, want, handlertest.Bind(t, httpHelper)["keysRotated"], "said once, then no more")
		httpHelper.Calls = nil
	}
}

// TestHandleKeysGet_RendersTheAPIOrder owns the console half of the claim that freed
// KeyState from core (#385 decision 7). The page used to re-sort the list with a structurally
// identical copy of the loop GET /api/v1/admin/settings/keys already applies, which is the only
// reason the console named a signing-key state at all.
//
// The first row is the property a reader cares about: the page still shows next, then current, then
// every previous. The remaining rows are what makes the deletion observable rather than merely
// harmless -- they hand the handler an order the API would not produce, and pass only if the page
// renders it through untouched. Restoring the loop turns each of them red.
//
// The producer's own guarantee is pinned where it is produced, in the auth server's
// handler_api_settings_keys_test.go. Without that half this file would only prove its own stub
// returned what it was told to.
func TestHandleKeysGet_RendersTheAPIOrder(t *testing.T) {

	testCases := []struct {
		name  string
		given []string
		why   string
	}{
		{
			name:  "the order the API returns",
			given: []string{"next", "current", "previous", "previous"},
			why:   "next, then current, then every previous, which is what the page has always shown",
		},
		{
			name:  "an order the API would not produce is not repaired here",
			given: []string{"previous", "current", "next"},
			why:   "the page reports what the API ordered; it no longer has an opinion of its own",
		},
		{
			name:  "two previous keys keep their relative order",
			given: []string{"current", "previous", "next", "previous"},
			why:   "the deleted loop would have hoisted next and current out of this",
		},
		{
			name:  "an incomplete key set renders what there is",
			given: []string{"current"},
			why:   "no next key is a deployment state the page has to survive",
		},
		{
			name:  "an empty list renders an empty table",
			given: nil,
			why:   "the page binds a slice either way",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {

			apiKeys := make([]api.SettingsSigningKeyResponse, 0, len(tc.given))
			for i, state := range tc.given {
				apiKeys = append(apiKeys, api.SettingsSigningKeyResponse{
					ID:            int64(i + 1),
					State:         state,
					KeyIdentifier: "key-" + strconv.Itoa(i+1),
					Type:          "RSA",
					Algorithm:     "RS256",
				})
			}

			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper,
				"/layouts/menu_layout.html", "/admin_settings_keys.html").Once()

			req := handlertest.Request(http.MethodGet, "/admin/settings/keys",
				handlertest.WithAccessToken())

			handler := HandleKeysGet(httpHelper, newSettingsTestStore(), &stubAPIClient{keys: apiKeys})
			handler.ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper, "for %v", tc.given)

			keys, ok := bind["keys"].([]SettingsKey)
			require.True(t, ok, "the page binds keys as []SettingsKey, got %T", bind["keys"])

			states := make([]string, 0, len(keys))
			identifiers := make([]string, 0, len(keys))
			for _, k := range keys {
				states = append(states, k.State)
				identifiers = append(identifiers, k.KeyIdentifier)
			}

			assert.Equal(t, tc.given, statesOrNil(states), "rendered order: %s", tc.why)

			// The identifiers pin that the rows are the API's own rather than rebuilt from the
			// states: two previous keys are indistinguishable by state alone, so a loop that
			// reordered them would pass the assertion above.
			wantIdentifiers := make([]string, 0, len(tc.given))
			for i := range tc.given {
				wantIdentifiers = append(wantIdentifiers, "key-"+strconv.Itoa(i+1))
			}
			assert.Equal(t, statesOrNil(wantIdentifiers), statesOrNil(identifiers),
				"each row carries the API row it was built from")
		})
	}
}

// statesOrNil collapses an empty slice to nil so the empty-list row compares against the nil the
// table declares, rather than against a zero-length slice assert.Equal treats as different.
func statesOrNil(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return values
}

// TestSettingsKey_EveryFieldDeclaresItsKey holds each field of the key list the signing-keys page
// writes into its data block to an explicit json tag with the key the page's script reads, so the
// key no longer rests on the Go name (#482 decision 7). The render test of that block pins the
// bytes.
func TestSettingsKey_EveryFieldDeclaresItsKey(t *testing.T) {
	keyType := reflect.TypeOf(SettingsKey{})
	tags := make([]string, 0, keyType.NumField())
	for i := range keyType.NumField() {
		field := keyType.Field(i)
		tag, ok := field.Tag.Lookup("json")
		assert.True(t, ok, "SettingsKey.%s declares no json tag, so its Go name is the key sent", field.Name)
		tags = append(tags, tag)
	}
	assert.Equal(t, []string{"Id", "CreatedAt", "State", "KeyIdentifier", "Type", "Algorithm",
		"PublicKeyASN1DER", "PublicKeyPEM", "PublicKeyJWK"}, tags)
}

type revokeKeyAPIClient struct {
	deleted []int64
	err     error
}

func (*revokeKeyAPIClient) GetSettingsKeys(context.Context, string) ([]api.SettingsSigningKeyResponse, error) {
	panic("unexpected call to GetSettingsKeys")
}

func (*revokeKeyAPIClient) RotateSettingsKeys(context.Context, string) error {
	panic("unexpected call to RotateSettingsKeys")
}

func (c *revokeKeyAPIClient) DeleteSettingsKey(_ context.Context, _ string, id int64) error {
	c.deleted = append(c.deleted, id)
	return c.err
}

// HandleKeysRevokePost refuses malformed JSON or a missing/non-numeric id with 400
// invalid_request_body without calling the API, revokes the requested key id on success, and
// forwards API refusals (such as attempting to revoke a non-previous key) as JSON.
func TestHandleKeysRevokePost_ValidatesIDAndForwardsRefusals(t *testing.T) {
	t.Run("malformed body or invalid id answers 400 without calling the API", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{name: "invalid JSON", body: "{not json"},
			{name: "missing id", body: `{"other":7}`},
			{name: "string id", body: `{"id":"7"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &revokeKeyAPIClient{}
				rec := httptest.NewRecorder()
				req := handlertest.Request(http.MethodPost, "/admin/settings/keys/revoke",
					handlertest.WithAccessToken(), handlertest.WithBody(strings.NewReader(tc.body)))

				HandleKeysRevokePost(render.New(nil, nil), apiClient, nil, "").ServeHTTP(rec, req)

				assert.Equal(t, http.StatusBadRequest, rec.Code)
				assert.Empty(t, apiClient.deleted)
				var resp map[string]string
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
				assert.Equal(t, "invalid_request_body", resp["error"])
			})
		}
	})

	t.Run("valid id deletes the key and answers Success true", func(t *testing.T) {
		apiClient := &revokeKeyAPIClient{}
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodPost, "/admin/settings/keys/revoke",
			handlertest.WithAccessToken(), handlertest.WithBody(strings.NewReader(`{"id":7}`)))

		HandleKeysRevokePost(render.New(nil, nil), apiClient, nil, "").ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, []int64{7}, apiClient.deleted)
		assert.JSONEq(t, `{"Success":true}`, rec.Body.String())
	})

	t.Run("API refusal is forwarded as JSON with its status and description", func(t *testing.T) {
		apiClient := &revokeKeyAPIClient{err: &apiclient.APIError{
			Code:       "KEY_NOT_PREVIOUS",
			Message:    "Only a previous signing key can be revoked.",
			StatusCode: http.StatusBadRequest,
		}}
		rec := httptest.NewRecorder()
		req := handlertest.Request(http.MethodPost, "/admin/settings/keys/revoke",
			handlertest.WithAccessToken(), handlertest.WithBody(strings.NewReader(`{"id":7}`)))

		HandleKeysRevokePost(render.New(nil, nil), apiClient, nil, "").ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, []int64{7}, apiClient.deleted)
		var resp map[string]string
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, "KEY_NOT_PREVIOUS", resp["error"])
		assert.Equal(t, "Only a previous signing key can be revoked.", resp["error_description"])
	})
}
