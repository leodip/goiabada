package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func decodeClientFieldBool(t *testing.T, body []byte, key string) bool {
	t.Helper()
	var env struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.Unmarshal(body, &env))
	raw, exists := env.Client[key]
	require.Truef(t, exists, "client response must include %q", key)
	val, ok := raw.(bool)
	require.Truef(t, ok, "client response %q must be boolean, got %T", key, raw)
	return val
}

func TestHandleClientCreatePost_AllowRememberedBrowser(t *testing.T) {
	t.Parallel()

	t.Run("defaults and explicit overrides", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			body string
			want bool
		}{
			{
				name: "omitted defaults to true",
				body: `{"clientIdentifier":"web-app","authorizationCodeEnabled":true}`,
				want: true,
			},
			{
				name: "null defaults to true",
				body: `{"clientIdentifier":"web-app","authorizationCodeEnabled":true,"allowRememberedBrowser":null}`,
				want: true,
			},
			{
				name: "explicit true",
				body: `{"clientIdentifier":"web-app","authorizationCodeEnabled":true,"allowRememberedBrowser":true}`,
				want: true,
			},
			{
				name: "explicit false",
				body: `{"clientIdentifier":"web-app","authorizationCodeEnabled":true,"allowRememberedBrowser":false}`,
				want: false,
			},
			{
				name: "dormant client with auth code off accepts explicit false",
				body: `{"clientIdentifier":"svc-app","authorizationCodeEnabled":false,"clientCredentialsEnabled":true,"allowRememberedBrowser":false}`,
				want: false,
			},
			{
				name: "dormant client with auth code off defaults to true when omitted",
				body: `{"clientIdentifier":"svc-app","authorizationCodeEnabled":false,"clientCredentialsEnabled":true}`,
				want: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil, nil).Once()
				database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil, nil).Once()
				var created record.Client
				database.On("CreateClient", mock.Anything, (*sql.Tx)(nil), mock.Anything).
					Run(func(args mock.Arguments) {
						c := args.Get(2).(*record.Client)
						c.ID = 42
						created = *c
					}).Return(nil).Once()
				stubClientResponseLoads(database)
				records := recordLoggedEvents(auditLogger)

				r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/clients", strings.NewReader(tc.body))
				r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage-clients"})
				rr := httptest.NewRecorder()
				HandleClientCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger, testDataCipher).ServeHTTP(rr, r)

				require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
				assert.Equal(t, tc.want, created.AllowRememberedBrowser)
				assert.Equal(t, tc.want, decodeClientFieldBool(t, rr.Body.Bytes(), "allowRememberedBrowser"))

				require.Len(t, *records, 1)
				assert.Equal(t, audit.EventCreatedClient, (*records)[0].event)
				assert.Equal(t, map[string]interface{}{
					"client_id":                int64(42),
					"client_identifier":        created.ClientIdentifier,
					"allow_remembered_browser": tc.want,
					"logged_in_user":           grantCaller,
				}, (*records)[0].details)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("wrong types refused with INVALID_REQUEST_BODY", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name string
			raw  string
		}{
			{"string true", `"true"`},
			{"string false", `"false"`},
			{"number 1", `1`},
			{"number 0", `0`},
			{"object", `{}`},
			{"array", `[]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				body := `{"clientIdentifier":"web-app","allowRememberedBrowser":` + tc.raw + `}`
				r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/clients", strings.NewReader(body))
				r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage-clients"})
				rr := httptest.NewRecorder()
				HandleClientCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger, testDataCipher).ServeHTTP(rr, r)

				assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
				assertNotAttemptedOnClientDatabase(t, database, "CreateClient")
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("failed create emits no audit event", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "web-app").Return(nil, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "web-app").Return(nil, nil).Once()
		database.On("CreateClient", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(errors.New("insert failed")).Once()

		body := `{"clientIdentifier":"web-app","allowRememberedBrowser":false}`
		r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/clients", strings.NewReader(body))
		r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage-clients"})
		rr := httptest.NewRecorder()
		HandleClientCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger, testDataCipher).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

func TestHandleClientUpdatePut_AllowRememberedBrowser(t *testing.T) {
	t.Parallel()

	t.Run("explicit, omitted and null values against locked row", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name        string
			loadedAllow bool
			lockedAllow bool
			jsonField   string
			wantAllow   bool
		}{
			{
				name:        "omitted preserves locked true despite stale loaded false",
				loadedAllow: false,
				lockedAllow: true,
				jsonField:   "",
				wantAllow:   true,
			},
			{
				name:        "omitted preserves locked false despite stale loaded true",
				loadedAllow: true,
				lockedAllow: false,
				jsonField:   "",
				wantAllow:   false,
			},
			{
				name:        "null preserves locked true despite stale loaded false",
				loadedAllow: false,
				lockedAllow: true,
				jsonField:   `,"allowRememberedBrowser":null`,
				wantAllow:   true,
			},
			{
				name:        "null preserves locked false despite stale loaded true",
				loadedAllow: true,
				lockedAllow: false,
				jsonField:   `,"allowRememberedBrowser":null`,
				wantAllow:   false,
			},
			{
				name:        "explicit true enables from locked false",
				loadedAllow: false,
				lockedAllow: false,
				jsonField:   `,"allowRememberedBrowser":true`,
				wantAllow:   true,
			},
			{
				name:        "explicit false disables from locked true",
				loadedAllow: true,
				lockedAllow: true,
				jsonField:   `,"allowRememberedBrowser":false`,
				wantAllow:   false,
			},
			{
				name:        "unchanged explicit true still audits committed old and new",
				loadedAllow: false,
				lockedAllow: true,
				jsonField:   `,"allowRememberedBrowser":true`,
				wantAllow:   true,
			},
			{
				name:        "unchanged explicit false still audits committed old and new",
				loadedAllow: true,
				lockedAllow: false,
				jsonField:   `,"allowRememberedBrowser":false`,
				wantAllow:   false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				loaded := &record.Client{
					ID:                       7,
					ClientIdentifier:         "portal",
					Enabled:                  true,
					AuthorizationCodeEnabled: true,
					DefaultACRLevel:          record.ACRLevel2Optional,
					AllowRememberedBrowser:   tc.loadedAllow,
				}
				locked := &record.Client{
					ID:                       7,
					ClientIdentifier:         "portal",
					Enabled:                  true,
					AuthorizationCodeEnabled: true,
					DefaultACRLevel:          record.ACRLevel2Optional,
					AllowRememberedBrowser:   tc.lockedAllow,
				}

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
				datamocks.ExpectRunInTransaction(database, clientUpdateTx)
				expectAdministratorsLock(database, clientUpdateTx)
				database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
				database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "portal").Return(false, nil).Once()
				var written record.Client
				database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
					Run(func(args mock.Arguments) {
						written = *args.Get(2).(*record.Client)
					}).Return(nil).Once()
				stubClientResponseLoads(database)
				records := recordLoggedEvents(auditLogger)

				body := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal","enabled":true`+tc.jsonField+`}`, locked)
				r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
				r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage"})
				r = withPathValue(r, "id", "7")
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, tc.wantAllow, written.AllowRememberedBrowser)
				assert.Equal(t, tc.wantAllow, decodeClientFieldBool(t, rr.Body.Bytes(), "allowRememberedBrowser"))

				require.Len(t, *records, 1)
				assert.Equal(t, audit.EventUpdatedClientSettings, (*records)[0].event)
				assert.Equal(t, map[string]interface{}{
					"client_id":      int64(7),
					"logged_in_user": grantCaller,
					"old":            map[string]interface{}{"allow_remembered_browser": tc.lockedAllow},
					"new":            map[string]interface{}{"allow_remembered_browser": tc.wantAllow},
				}, (*records)[0].details)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("dormant preferences and public, confidential and DCR clients remain editable", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name   string
			client record.Client
		}{
			{
				name: "public client",
				client: record.Client{
					ID:                       7,
					ClientIdentifier:         "spa-client",
					IsPublic:                 true,
					Enabled:                  true,
					AuthorizationCodeEnabled: true,
					DefaultACRLevel:          record.ACRLevel2Optional,
				},
			},
			{
				name: "confidential client with auth code off",
				client: record.Client{
					ID:                       7,
					ClientIdentifier:         "m2m-client",
					IsPublic:                 false,
					Enabled:                  true,
					AuthorizationCodeEnabled: false,
					ClientCredentialsEnabled: true,
					DefaultACRLevel:          record.ACRLevel2Optional,
				},
			},
			{
				name: "client with mandatory ACR policy",
				client: record.Client{
					ID:                       7,
					ClientIdentifier:         "strict-app",
					IsPublic:                 false,
					Enabled:                  true,
					AuthorizationCodeEnabled: true,
					DefaultACRLevel:          record.ACRLevel2Mandatory,
				},
			},
			{
				name: "dynamically registered client with 40-char identifier",
				client: record.Client{
					ID:                       7,
					ClientIdentifier:         "dcr_01234567-89ab-cdef-0123-456789abcdef",
					CreatedViaDCR:            true,
					IsPublic:                 true,
					Enabled:                  true,
					ConsentRequired:          true,
					AuthorizationCodeEnabled: true,
					DefaultACRLevel:          record.ACRLevel2Optional,
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				loaded := tc.client
				locked := tc.client
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&loaded, nil).Once()
				datamocks.ExpectRunInTransaction(database, clientUpdateTx)
				expectAdministratorsLock(database, clientUpdateTx)
				database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(&locked, nil).Once()
				database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), tc.client.ClientIdentifier).Return(false, nil).Once()
				var written record.Client
				database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
					Run(func(args mock.Arguments) {
						written = *args.Get(2).(*record.Client)
					}).Return(nil).Once()
				stubClientResponseLoads(database)
				records := recordLoggedEvents(auditLogger)

				body := withExpectedClientSettingsJSON(`{"clientIdentifier":"`+tc.client.ClientIdentifier+`","enabled":true,"allowRememberedBrowser":true}`, &tc.client)
				r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
				r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage"})
				r = withPathValue(r, "id", "7")
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.True(t, written.AllowRememberedBrowser)
				assert.True(t, decodeClientFieldBool(t, rr.Body.Bytes(), "allowRememberedBrowser"))
				require.Len(t, *records, 1)
				assert.Equal(t, map[string]interface{}{
					"client_id":      int64(7),
					"logged_in_user": grantCaller,
					"old":            map[string]interface{}{"allow_remembered_browser": false},
					"new":            map[string]interface{}{"allow_remembered_browser": true},
				}, (*records)[0].details)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("wrong types refused with INVALID_REQUEST_BODY", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name string
			raw  string
		}{
			{"string true", `"true"`},
			{"number 1", `1`},
			{"object", `{}`},
			{"array", `[]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
					Return(&record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true}, nil).Once()

				body := `{"clientIdentifier":"portal","enabled":true,"allowRememberedBrowser":` + tc.raw + `}`
				r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
				r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage"})
				r = withPathValue(r, "id", "7")
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

				assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				assert.Equal(t, "INVALID_REQUEST_BODY", errorCodeOf(t, rr))
				assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "UpdateClient")
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("retry after rolled-back attempt resets audit old/new to committing attempt", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name      string
			jsonField string
			wantNew   bool
		}{
			{
				name:      "omitted field keeps attempt 2 locked false",
				jsonField: "",
				wantNew:   false,
			},
			{
				name:      "explicit true records attempt 2 old false to new true",
				jsonField: `,"allowRememberedBrowser":true`,
				wantNew:   true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				loaded := &record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: true}
				attempt1Tx := &sql.Tx{}
				attempt2Tx := &sql.Tx{}

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
				database.On("RunInTransaction", mock.Anything, mock.Anything).Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					// Simulate deadlock retry: first attempt succeeds in locking/reading true and
					// fails at UpdateClient; second attempt runs against a row now holding false.
					err1 := fn(attempt1Tx)
					require.Error(t, err1)
					return fn(attempt2Tx)
				}).Once()

				// Attempt 1: locked row has AllowRememberedBrowser = false (matching expected), UpdateClient fails.
				database.On("AcquireManagePermissionRow", mock.Anything, sameClientTx(attempt1Tx)).Return(permManage, nil).Once()
				database.On("AcquireClientRow", mock.Anything, sameClientTx(attempt1Tx), int64(7)).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, sameClientTx(attempt1Tx), int64(7)).
					Return(&record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: false}, nil).Once()
				database.On("SetClientIdentifier", mock.Anything, sameClientTx(attempt1Tx), int64(7), "portal").Return(false, nil).Once()
				database.On("UpdateClient", mock.Anything, sameClientTx(attempt1Tx), mock.Anything).Return(errors.New("deadlock")).Once()

				// Attempt 2: locked row has AllowRememberedBrowser = false, UpdateClient succeeds.
				database.On("AcquireManagePermissionRow", mock.Anything, sameClientTx(attempt2Tx)).Return(permManage, nil).Once()
				database.On("AcquireClientRow", mock.Anything, sameClientTx(attempt2Tx), int64(7)).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, sameClientTx(attempt2Tx), int64(7)).
					Return(&record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: false}, nil).Once()
				database.On("SetClientIdentifier", mock.Anything, sameClientTx(attempt2Tx), int64(7), "portal").Return(false, nil).Once()
				var written record.Client
				database.On("UpdateClient", mock.Anything, sameClientTx(attempt2Tx), mock.Anything).
					Run(func(args mock.Arguments) {
						written = *args.Get(2).(*record.Client)
					}).Return(nil).Once()

				stubClientResponseLoads(database)
				records := recordLoggedEvents(auditLogger)

				body := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal","enabled":true`+tc.jsonField+`}`,
					&record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AllowRememberedBrowser: false})
				r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
				r = setTokenContextWithClaims(r, map[string]interface{}{"sub": grantCaller, "scope": "authserver:manage"})
				r = withPathValue(r, "id", "7")
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, tc.wantNew, written.AllowRememberedBrowser)
				assert.Equal(t, tc.wantNew, decodeClientFieldBool(t, rr.Body.Bytes(), "allowRememberedBrowser"))

				require.Len(t, *records, 1, "must log exactly once after commit")
				assert.Equal(t, audit.EventUpdatedClientSettings, (*records)[0].event)
				assert.Equal(t, map[string]interface{}{
					"client_id":      int64(7),
					"logged_in_user": grantCaller,
					"old":            map[string]interface{}{"allow_remembered_browser": false},
					"new":            map[string]interface{}{"allow_remembered_browser": tc.wantNew},
				}, (*records)[0].details)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("console lockout and target ceiling remain enforced with allowRememberedBrowser", func(t *testing.T) {
		t.Parallel()

		t.Run("console disable refused even when allowRememberedBrowser is valid", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			console := healthyConsoleClient()
			console.AllowRememberedBrowser = true
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(console, nil).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
				withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","enabled":false,"allowRememberedBrowser":false}`, console),
				"authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Equal(t, "handler.client.admin_console_disable_not_allowed", errorCodeOf(t, rr))
			assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "UpdateClient")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("manage-clients caller refused on console client with refusal audit and no settings audit", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			console := healthyConsoleClient()
			console.AllowRememberedBrowser = true
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(console, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
				withExpectedClientSettingsJSON(`{"clientIdentifier":"`+builtin.AdminConsoleClientIdentifier+`","enabled":true,"allowRememberedBrowser":false}`, console),
				"authserver:manage-clients")
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
			assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errorCodeOf(t, rr))
			assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "UpdateClient")
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
		})
	})
}
