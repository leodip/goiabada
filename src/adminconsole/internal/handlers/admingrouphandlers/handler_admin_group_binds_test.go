package admingrouphandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/mocks"
)

// Seam 3 for the group family (#350).
//
// These handlers used to bind a record.Group the apiclient rebuilt from the response field by
// field. They bind the response itself now, and the fields they read off it are the pages' own
// columns, so a field that stopped arriving renders an empty cell rather than failing. Each case
// below reads one bind the template cannot do without.
//
// groupBindAPIClient answers the reads each page performs. The rest of the ports it is passed to
// panic, rather than answer a helpful zero value.
type groupBindAPIClient struct {
	group      *api.GroupResponse
	attributes []api.GroupAttributeResponse
}

func (c *groupBindAPIClient) GetGroup(_ context.Context, accessToken string, groupID int64) (*api.GetGroupResponse, error) {
	if c.group == nil {
		return nil, nil
	}
	return &api.GetGroupResponse{Group: *c.group, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (c *groupBindAPIClient) GetGroupAttributesByGroupID(_ context.Context, accessToken string,
	groupID int64) ([]api.GroupAttributeResponse, error) {

	return c.attributes, nil
}

// The rest of the ports groupBindAPIClient is passed to, which no test here reaches.

func (*groupBindAPIClient) DeleteGroup(context.Context, string, int64) error {
	panic("unexpected call to DeleteGroup")
}

func (*groupBindAPIClient) DeleteGroupAttribute(context.Context, string, int64) error {
	panic("unexpected call to DeleteGroupAttribute")
}

func (*groupBindAPIClient) UpdateGroup(context.Context, string, int64, *api.UpdateGroupRequest) (*api.GroupResponse, error) {
	panic("unexpected call to UpdateGroup")
}

func renderGroupPage(t *testing.T, client *groupBindAPIClient, target, page string,
	handler func(*handlersmocks.HTTPHelper) http.HandlerFunc) map[string]interface{} {

	t.Helper()

	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", page).Maybe()

	req := handlertest.Request(http.MethodGet, target,
		handlertest.WithAccessToken(),
		handlertest.WithPathValue("groupId", "4"),
	)

	handler(httpHelper).ServeHTTP(httptest.NewRecorder(), req)

	return handlertest.Bind(t, httpHelper)
}

// The attributes page names the group in its heading and lists the attributes below it. Both come
// off responses now, and the group's three scalars are three separate keys on the bind rather than
// one object, so a field lost between the two is lost silently.
func TestHandleAttributesGet_BindsTheGroupAndItsAttributes(t *testing.T) {
	client := &groupBindAPIClient{
		group: &api.GroupResponse{ID: 4, GroupIdentifier: "admins", Description: "Administrators"},
		attributes: []api.GroupAttributeResponse{
			{ID: 7, Key: "tier", Value: "gold", GroupID: 4, IncludeInIDToken: true},
			{ID: 8, Key: "region", Value: "br", GroupID: 4},
		},
	}

	bind := renderGroupPage(t, client, "/admin/groups/4/attributes", "/admin_groups_attributes.html",
		func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
			return HandleAttributesGet(h, client)
		})

	assert.Equal(t, int64(4), bind["groupId"])
	assert.Equal(t, "admins", bind["groupIdentifier"])
	assert.Equal(t, "Administrators", bind["description"])

	attributes, ok := bind["attributes"].([]api.GroupAttributeResponse)
	require.True(t, ok, "the bind carries no attributes at all")
	require.Len(t, attributes, 2)
	assert.Equal(t, "tier", attributes[0].Key)
	assert.Equal(t, "gold", attributes[0].Value)
	assert.Equal(t, "region", attributes[1].Key)
}

// The member count reaches this page off the response's own field, where it used to arrive as a
// second return value beside the group. The page is a confirmation screen for a destructive
// action, so a count that silently became zero tells the administrator the group is empty.
func TestHandleDeleteGet_BindsTheMemberCountOffTheResponse(t *testing.T) {
	client := &groupBindAPIClient{
		group: &api.GroupResponse{ID: 4, GroupIdentifier: "admins", Description: "Administrators",
			MemberCount: 17},
	}

	bind := renderGroupPage(t, client, "/admin/groups/4/delete", "/admin_groups_delete.html",
		func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
			return HandleDeleteGet(h, client)
		})

	assert.Equal(t, 17, bind["countOfUsers"],
		"the count comes off the group the API answered, not from a second return that no longer exists")

	group, ok := bind["group"].(*api.GroupResponse)
	require.True(t, ok, "the bind carries no group at all")
	assert.Equal(t, "admins", group.GroupIdentifier)
	assert.Equal(t, "Administrators", group.Description)
}

// The settings page's two checkboxes and stored description. They are booleans, so a bind that lost
// one renders it unchecked, which is a valid-looking page asserting the opposite of the truth.
func TestHandleSettingsGet_BindsBothTokenFlags(t *testing.T) {
	for _, tc := range []struct {
		name       string
		storedDesc string
	}{
		{"single line", "Administrators"},
		{"empty", ""},
		{"mixed endings and outer blank lines", "\nSales\r\nSupport\rOps\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &groupBindAPIClient{
				group: &api.GroupResponse{ID: 4, GroupIdentifier: "admins", Description: tc.storedDesc,
					IncludeInIDToken: true, IncludeInAccessToken: false},
			}

			httpSession := sessionstoremocks.NewStore(t)
			httpSession.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
				Return(&sessionstore.Session{Values: map[string]any{}}, nil)

			bind := renderGroupPage(t, client, "/admin/groups/4/settings", "/admin_groups_settings.html",
				func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
					return HandleSettingsGet(h, httpSession, client)
				})

			assert.Equal(t, int64(4), bind["groupId"])
			assert.Equal(t, "admins", bind["groupIdentifier"])
			assert.Equal(t, tc.storedDesc, bind["description"])
			assert.Equal(t, true, bind["includeInIdToken"])
			assert.Equal(t, false, bind["includeInAccessToken"])
			assert.Equal(t, encodeExpectedGroupStruct(t, client.group), bind["expectedSettings"])
			_, hasMultilineKey := bind["multilineDescription"]
			assert.False(t, hasMultilineKey)
		})
	}
}

type groupSettingsSaveFakeAPI struct {
	stored    *api.GroupResponse
	updateErr error
	gotID     int64
	gotReq    *api.UpdateGroupRequest
}

func (f *groupSettingsSaveFakeAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	copied := *f.stored
	return &api.GetGroupResponse{Group: copied, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (f *groupSettingsSaveFakeAPI) UpdateGroup(_ context.Context, _ string, groupID int64, req *api.UpdateGroupRequest) (*api.GroupResponse, error) {
	f.gotID = groupID
	f.gotReq = req
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return f.stored, nil
}

type groupNewFakeAPI struct {
	createErr error
	gotReq    *api.CreateGroupRequest
}

func (f *groupNewFakeAPI) CreateGroup(_ context.Context, _ string, req *api.CreateGroupRequest) (*api.GroupResponse, error) {
	f.gotReq = req
	if f.createErr != nil {
		return nil, f.createErr
	}
	return &api.GroupResponse{ID: 9, GroupIdentifier: req.GroupIdentifier, Description: req.Description}, nil
}

func groupSettingsTestStore(t *testing.T) *sessionstoremocks.Store {
	t.Helper()
	store := sessionstoremocks.NewStore(t)
	store.On("Get", mock.Anything, builtin.AdminConsoleSessionName).
		Return(&sessionstore.Session{Values: map[string]any{}}, nil).Maybe()
	store.On("Save", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
	return store
}

func TestHandleSettingsGetAndPost_MultilineDescription(t *testing.T) {
	t.Run("unrelated save preserves exact LF, CRLF, lone CR, mixed endings and outer blank lines", func(t *testing.T) {
		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
		}{
			{"internal LF submitted as browser CRLF", "Sales\nSupport", "Sales\r\nSupport"},
			{"internal CRLF submitted as browser CRLF", "Sales\r\nSupport", "Sales\r\nSupport"},
			{"internal lone CR submitted as browser CRLF", "Sales\rSupport", "Sales\r\nSupport"},
			{"mixed endings submitted as browser CRLF", "Sales\nSupport\r\nOps\rBilling", "Sales\r\nSupport\r\nOps\r\nBilling"},
			{"outer blank lines and spaces submitted as browser CRLF", "\n  Sales\r\nSupport  \n", "\r\n  Sales\r\nSupport  \r\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &groupSettingsSaveFakeAPI{
					stored: &api.GroupResponse{
						ID:                   4,
						GroupIdentifier:      "sales",
						Description:          tc.storedDesc,
						IncludeInIDToken:     true,
						IncludeInAccessToken: true,
					},
				}
				req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("groupId", "4"),
					handlertest.WithForm(url.Values{
						"groupIdentifier":      {"sales"},
						"description":          {tc.postedDesc},
						"includeInAccessToken": {"on"},
						"expectedSettings":     {encodeExpectedGroupStruct(t, apiClient.stored)},
					}),
				)
				rec := httptest.NewRecorder()
				HandleSettingsPost(handlersmocks.NewHTTPHelper(t), groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, int64(4), apiClient.gotID)
				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, tc.storedDesc, apiClient.gotReq.Description)
				assert.False(t, apiClient.gotReq.IncludeInIDToken)
				assert.True(t, apiClient.gotReq.IncludeInAccessToken)
				require.NotNil(t, apiClient.gotReq.ExpectedSettings)
				assert.Equal(t, api.ExpectedGroupSettings{
					GroupIdentifier:      "sales",
					Description:          tc.storedDesc,
					IncludeInIDToken:     true,
					IncludeInAccessToken: true,
				}, *apiClient.gotReq.ExpectedSettings)
			})
		}
	})

	t.Run("genuine edit normalizes to LF with outer trimming, handles join/clear and respects 100 UTF-16 unit boundary", func(t *testing.T) {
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
			{"multiline edit trims outer whitespace and keeps internal blank lines", "Sales\r\nSupport", "  Line 1\r\n\r\n  Line 2\rLine 3  ", "Line 1\n\n  Line 2\nLine 3"},
			{"joining lines is a real edit", "Sales\nSupport", "SalesSupport", "SalesSupport"},
			{"clearing multiline description", "Sales\nSupport", "", ""},
			{"100 UTF-16 unit edit submitted as 101-unit CRLF sends 100 units", "Sales\nSupport", hundredCRLF, hundredLF},
			{"unchanged 100 UTF-16 unit LF original submitted as 101-unit CRLF stays 100 units", hundredLF, hundredCRLF, hundredLF},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &groupSettingsSaveFakeAPI{
					stored: &api.GroupResponse{ID: 4, GroupIdentifier: "sales", Description: tc.storedDesc},
				}
				req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("groupId", "4"),
					handlertest.WithForm(url.Values{
						"groupIdentifier":  {"sales"},
						"description":      {tc.postedDesc},
						"expectedSettings": {encodeExpectedGroupStruct(t, apiClient.stored)},
					}),
				)
				rec := httptest.NewRecorder()
				HandleSettingsPost(handlersmocks.NewHTTPHelper(t), groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, int64(4), apiClient.gotID)
				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, tc.wantDesc, apiClient.gotReq.Description)
				assert.LessOrEqual(t, inputvalidation.TextLength(apiClient.gotReq.Description), 100)
			})
		}
	})

	t.Run("refused edit keeps untrimmed LF draft including leading blank lines, reduced to one line, or cleared", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"

		cases := []struct {
			name       string
			storedDesc string
			postedDesc string
			wantSent   string
			wantDraft  string
			errCode    string
			errField   string
			errMsg     string
		}{
			{
				name:       "over-limit multiline edit",
				storedDesc: "Sales\nSupport",
				postedDesc: overLimitCRLF,
				wantSent:   overLimitLF,
				wantDraft:  overLimitLF,
				errCode:    i18n.ErrCodeGroupDescriptionTooLong,
				errField:   "description",
				errMsg:     "The description cannot exceed a maximum length of 100 characters.",
			},
			{
				name:       "untrimmed draft with leading blank line and angle brackets",
				storedDesc: "Sales\nSupport",
				postedDesc: "\r\n  <b>Sales</b>  \r\n",
				wantSent:   "<b>Sales</b>",
				wantDraft:  "\n  <b>Sales</b>  \n",
				errCode:    i18n.ErrCodeDescriptionAngleBrackets,
				errField:   "description",
				errMsg:     "The description cannot contain the characters < or >.",
			},
			{
				name:       "unrelated identifier refusal keeps cleared draft",
				storedDesc: "Sales\nSupport",
				postedDesc: "",
				wantSent:   "",
				wantDraft:  "",
				errCode:    i18n.ErrCodeGroupIdentifierInUse,
				errField:   "groupIdentifier",
				errMsg:     "The group identifier is already in use.",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_settings.html").Once()

				apiClient := &groupSettingsSaveFakeAPI{
					stored:    &api.GroupResponse{ID: 4, GroupIdentifier: "sales", Description: tc.storedDesc},
					updateErr: &apiclient.APIError{Code: tc.errCode, Message: tc.errMsg, StatusCode: http.StatusBadRequest},
				}
				expectedForm := encodeExpectedGroupStruct(t, apiClient.stored)
				req := handlertest.Request(http.MethodPost, "/admin/groups/4/settings",
					handlertest.WithAccessToken(),
					handlertest.WithPathValue("groupId", "4"),
					handlertest.WithForm(url.Values{
						"groupIdentifier":  {"sales"},
						"description":      {tc.postedDesc},
						"expectedSettings": {expectedForm},
					}),
				)
				HandleSettingsPost(httpHelper, groupSettingsTestStore(t), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, tc.wantSent, apiClient.gotReq.Description)
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, tc.wantDraft, bind["description"])
				assert.Equal(t, expectedForm, bind["expectedSettings"])
				assert.Equal(t, tc.errField, bind["errorField"])
				assert.Equal(t, tc.errMsg, bind["error"])
				_, hasMultilineKey := bind["multilineDescription"]
				assert.False(t, hasMultilineKey)
			})
		}
	})
}

func TestHandleNewPost_MultilineDescription(t *testing.T) {
	t.Run("normalizes CRLF and lone CR to LF with outer trimming and accepts 100-unit LF boundary", func(t *testing.T) {
		hundredLF := strings.Repeat("a", 98) + "\nb"
		hundredCRLF := strings.Repeat("a", 98) + "\r\nb"

		for _, tc := range []struct {
			name       string
			postedDesc string
			wantDesc   string
		}{
			{"multiline with outer spaces", "  Sales\r\n\r\nSupport\rOps  ", "Sales\n\nSupport\nOps"},
			{"100 UTF-16 unit LF submitted as 101-unit CRLF", hundredCRLF, hundredLF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &groupNewFakeAPI{}
				req := handlertest.Request(http.MethodPost, "/admin/groups/new",
					handlertest.WithAccessToken(),
					handlertest.WithForm(url.Values{
						"groupIdentifier": {"sales"},
						"description":     {tc.postedDesc},
					}),
				)
				rec := httptest.NewRecorder()
				HandleNewPost(handlersmocks.NewHTTPHelper(t), apiClient, nil, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				require.NotNil(t, apiClient.gotReq)
				assert.Equal(t, tc.wantDesc, apiClient.gotReq.Description)
			})
		}
	})

	t.Run("refusal normalizes browser CRLF to LF while keeping outer spaces and leading blank lines", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_groups_new.html").Once()

		apiClient := &groupNewFakeAPI{
			createErr: &apiclient.APIError{
				Code:       i18n.ErrCodeGroupIdentifierInUse,
				Message:    "The group identifier is already in use.",
				StatusCode: http.StatusBadRequest,
			},
		}
		req := handlertest.Request(http.MethodPost, "/admin/groups/new",
			handlertest.WithAccessToken(),
			handlertest.WithForm(url.Values{
				"groupIdentifier": {"sales"},
				"description":     {"\r\n  Sales\r\nSupport  \r\n"},
			}),
		)
		HandleNewPost(httpHelper, apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, "Sales\nSupport", apiClient.gotReq.Description)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "\n  Sales\nSupport  \n", bind["description"])
	})
}

type groupAttributeEditAPIClient struct {
	group     *api.GroupResponse
	attribute *api.GroupAttributeResponse
	updates   int
}

func (c *groupAttributeEditAPIClient) GetGroup(context.Context, string, int64) (*api.GetGroupResponse, error) {
	if c.group == nil {
		return nil, nil
	}
	return &api.GetGroupResponse{Group: *c.group, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (c *groupAttributeEditAPIClient) GetGroupAttributeByID(context.Context, string, int64) (*api.GroupAttributeResponse, error) {
	return c.attribute, nil
}

func (c *groupAttributeEditAPIClient) UpdateGroupAttribute(context.Context, string, int64, *api.UpdateGroupAttributeRequest) (*api.GroupAttributeResponse, error) {
	c.updates++
	return nil, nil
}

// HandleAttributesEditGet and HandleAttributesEditPost fetch the attribute by its own ID, so both
// must verify it belongs to the URL's group and answer 404 without updating anything when it is
// nil or owned by another group.
func TestHandleAttributesEdit_RefusesAnAttributeOwnedByAnotherGroup(t *testing.T) {
	testCases := []struct {
		name      string
		attribute *api.GroupAttributeResponse
	}{
		{name: "attribute belongs to another group", attribute: &api.GroupAttributeResponse{ID: 99, GroupID: 999, Key: "tier", Value: "gold"}},
		{name: "attribute is nil", attribute: nil},
	}

	for _, tc := range testCases {
		t.Run("GET/"+tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			apiClient := &groupAttributeEditAPIClient{group: &api.GroupResponse{ID: 4}, attribute: tc.attribute}
			req := handlertest.Request(http.MethodGet, "/admin/groups/4/attributes/99/edit",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "4"),
				handlertest.WithPathValue("attributeId", "99"))

			HandleAttributesEditGet(httpHelper, apiClient).ServeHTTP(httptest.NewRecorder(), req)

			httpHelper.AssertExpectations(t)
		})

		t.Run("POST/"+tc.name, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			apiClient := &groupAttributeEditAPIClient{group: &api.GroupResponse{ID: 4}, attribute: tc.attribute}
			req := handlertest.Request(http.MethodPost, "/admin/groups/4/attributes/99/edit",
				handlertest.WithAccessToken(),
				handlertest.WithPathValue("groupId", "4"),
				handlertest.WithPathValue("attributeId", "99"),
				handlertest.WithForm(url.Values{"attributeKey": {"tier"}, "attributeValue": {"hijacked"}}))
			rec := httptest.NewRecorder()

			HandleAttributesEditPost(httpHelper, apiClient, nil, "").ServeHTTP(rec, req)

			httpHelper.AssertExpectations(t)
			assert.Zero(t, apiClient.updates, "must not update another group's attribute")
			assert.Empty(t, rec.Header().Get("Location"))
		})
	}
}
