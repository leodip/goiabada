package apihandlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// What the integration tier cannot make a running server do on demand, for the save of a client's
// introspection resources (#676 decision 14): a client made public between the request's read and
// its transaction, a fault inside the transaction, and the record a committed save writes, field
// by field. The caller holds authserver:manage, so the administrative policy reads nothing here.

// introspectionTx is the transaction the stub hands the save's body. Not nil: a write expected on
// it cannot be matched by one made outside the transaction.
var introspectionTx = &sql.Tx{}

const introspectedResourceID = int64(3)

func serveIntrospectionResourcesPut(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources", body, "authserver:manage")
	rr := httptest.NewRecorder()
	HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

// expectIntrospectionSaveReads registers the reads before the transaction: the client, confidential,
// and the one resource the save names.
func expectIntrospectionSaveReads(database *datamocks.Database) {
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
	database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), introspectedResourceID).
		Return(&record.Resource{ID: introspectedResourceID, ResourceIdentifier: "product-api"}, nil).Once()
}

// A save takes the administrators' lock first and locks and reads the client via
// GetClientByIDForUpdate before reading the list (#1135 decisions 2, 3 and 13). Made public since
// the request read it, an addition is refused as a public client is, without touching updated_at
// via AcquireClientRow, and nothing is listed.
func TestHandleClientIntrospectionResourcesPut_AClientMadePublicMeanwhileIsRefusedUnderItsRow(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	expectIntrospectionSaveReads(database)
	stub := datamocks.ExpectRunInTransaction(database, introspectionTx)
	expectAdministratorsLock(database, introspectionTx)
	database.On("GetClientByIDForUpdate", mock.Anything, introspectionTx, targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend", IsPublic: true}, nil).Once()
	database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, introspectionTx, targetClientID).
		Return([]record.ClientIntrospectionResource{}, nil).Once()

	rr := serveIntrospectionResourcesPut(database, auditLogger, `{"resourceIds":[3],"expectedResourceIds":[]}`)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	code, description := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "handler.client_introspection_resources.public_client", code)
	assert.Equal(t, "A public client can't introspect tokens, so it can't list introspection resources.", description)
	require.Error(t, stub.BodyErr, "the transaction was rolled back")
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow", "CreateClientIntrospectionResource", "DeleteClientIntrospectionResource")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	// The administrators' lock and locking client read come before the list read, so MySQL's
	// snapshot is not fixed before waiting on the client row.
	var underTheRow []string
	for _, call := range database.Calls {
		if len(call.Arguments) > 1 && call.Arguments.Get(1) == introspectionTx {
			underTheRow = append(underTheRow, call.Method)
		}
	}
	assert.Equal(t, []string{"AcquireManagePermissionRow", "GetClientByIDForUpdate", "GetClientIntrospectionResourcesByClientID"}, underTheRow)
}

// A save that only removes still takes AcquireManagePermissionRow and GetClientByIDForUpdate early,
// but skips AcquireClientRow so clients.updated_at moves only on additions (#1135 decision 13).
func TestHandleClientIntrospectionResourcesPut_ASaveAddingNothingSkipsTheTimestampWrite(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
	datamocks.ExpectRunInTransaction(database, introspectionTx)
	expectAdministratorsLock(database, introspectionTx)
	database.On("GetClientByIDForUpdate", mock.Anything, introspectionTx, targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
	database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, introspectionTx, targetClientID).
		Return([]record.ClientIntrospectionResource{{ID: 90, ClientID: targetClientID, ResourceID: introspectedResourceID}}, nil).Once()
	database.On("DeleteClientIntrospectionResource", mock.Anything, introspectionTx, int64(90)).Return(nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientIntrospectionResources, mock.Anything).Return().Once()

	rr := serveIntrospectionResourcesPut(database, auditLogger, `{"resourceIds":[],"expectedResourceIds":[3]}`)

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow")
}

// The record names what the save committed, field by field, and is written after the commit.
func TestHandleClientIntrospectionResourcesPut_ACommittedSaveRecordsWhatItChanged(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	expectIntrospectionSaveReads(database)
	var order []string
	datamocks.ExpectRunInTransaction(database, introspectionTx, func(step string) { order = append(order, step) })
	expectAdministratorsLock(database, introspectionTx)
	database.On("GetClientByIDForUpdate", mock.Anything, introspectionTx, targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
	database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, introspectionTx, targetClientID).
		Return([]record.ClientIntrospectionResource{{ID: 91, ClientID: targetClientID, ResourceID: 8}}, nil).Once()
	database.On("AcquireClientRow", mock.Anything, introspectionTx, targetClientID).Return(nil).Once()
	database.On("DeleteClientIntrospectionResource", mock.Anything, introspectionTx, int64(91)).Return(nil).Once()
	var created *record.ClientIntrospectionResource
	database.On("CreateClientIntrospectionResource", mock.Anything, introspectionTx, mock.Anything).
		Run(func(args mock.Arguments) { created = args.Get(2).(*record.ClientIntrospectionResource) }).Return(nil).Once()
	var payload map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientIntrospectionResources, mock.Anything).
		Run(func(args mock.Arguments) {
			order = append(order, "audit")
			payload = args.Get(2).(map[string]interface{})
		}).Return().Once()

	rr := serveIntrospectionResourcesPut(database, auditLogger, `{"resourceIds":[3,3],"expectedResourceIds":[8]}`)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.JSONEq(t, `{"success":true}`, rr.Body.String())
	require.NotNil(t, created)
	assert.Equal(t, record.ClientIntrospectionResource{ClientID: targetClientID, ResourceID: introspectedResourceID}, *created)
	assert.Equal(t, map[string]interface{}{
		"client_id":            targetClientID,
		"added_resource_ids":   []int64{3},
		"removed_resource_ids": []int64{8},
		"logged_in_user":       grantCaller,
	}, payload)
	assert.Equal(t, []string{"begin", "commit", "audit"}, order, "recorded once the save has committed")
}

// A fault inside the transaction answers 500, records nothing and claims nothing was saved.
func TestHandleClientIntrospectionResourcesPut_AFaultInTheTransactionIs500AndRecordsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	expectIntrospectionSaveReads(database)
	datamocks.ExpectRunInTransaction(database, introspectionTx)
	expectAdministratorsLock(database, introspectionTx)
	database.On("GetClientByIDForUpdate", mock.Anything, introspectionTx, targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
	database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, introspectionTx, targetClientID).
		Return([]record.ClientIntrospectionResource{}, nil).Once()
	database.On("AcquireClientRow", mock.Anything, introspectionTx, targetClientID).Return(nil).Once()
	database.On("CreateClientIntrospectionResource", mock.Anything, introspectionTx, mock.Anything).
		Return(errors.New("connection reset")).Once()

	rr := serveIntrospectionResourcesPut(database, auditLogger, `{"resourceIds":[3],"expectedResourceIds":[]}`)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A list for a client the request read as public is refused before the transaction opens, so the
// refusal reads no resource and writes nothing.
func TestHandleClientIntrospectionResourcesPut_APublicClientIsRefusedBeforeTheTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "a-spa", IsPublic: true}, nil).Once()

	rr := serveIntrospectionResourcesPut(database, auditLogger, `{"resourceIds":[3],"expectedResourceIds":[]}`)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "handler.client_introspection_resources.public_client", code)
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "GetResourceByID", "RunInTransaction")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A public client's empty list is its own: saved with no refusal, locking via GetClientByIDForUpdate
// without calling AcquireClientRow.
func TestHandleClientIntrospectionResourcesPut_APublicClientSavesItsEmptyList(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "a-spa", IsPublic: true}, nil).Once()
	datamocks.ExpectRunInTransaction(database, introspectionTx)
	expectAdministratorsLock(database, introspectionTx)
	database.On("GetClientByIDForUpdate", mock.Anything, introspectionTx, targetClientID).
		Return(&record.Client{ID: targetClientID, ClientIdentifier: "a-spa", IsPublic: true}, nil).Once()
	database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, introspectionTx, targetClientID).
		Return([]record.ClientIntrospectionResource{}, nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientIntrospectionResources, mock.Anything).Return().Once()

	rr := serveIntrospectionResourcesPut(database, auditLogger, `{"resourceIds":[],"expectedResourceIds":[]}`)

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow")
}

// Making a client public clears its introspection resources inside the transaction that revokes
// its grants: a failure clearing them undoes the whole save, which revokes nothing and records
// nothing.
func TestHandleClientAuthenticationPut_AFailedClearingOfTheIntrospectionResourcesSavesNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: false, ClientSecretEncrypted: []byte("secret")}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(true, nil).Once()
	database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).
		Return(errors.New("connection reset")).Once()

	rr := httptest.NewRecorder()
	HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
		ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	require.EqualError(t, stub.BodyErr, "connection reset")
	assertNotAttemptedOnClientDatabase(t, database, "UpdateClient", "RevokeCodesByClientID", "GetRefreshTokensByClientID")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// Only authserver:manage may add the authserver resource to a client's introspection list: a
// granular caller adding it is refused 403 MANAGE_SCOPE_REQUIRED under the grant ceiling with
// resource_ids naming it, writes nothing, and does not reach the client target ceiling (#676
// decision 14). Keeping an authserver resource that expectedResourceIds already lists passes the
// grant ceiling.
func TestHandleClientIntrospectionResourcesPut_GranularCallerAddingAuthServerIsRefused(t *testing.T) {
	const authServerResID = int64(1)

	t.Run("adding authserver is refused under the grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), authServerResID).
			Return(&record.Resource{ID: authServerResID, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
			`{"resourceIds":[1],"expectedResourceIds":[]}`, "authserver:manage-clients")
		HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		database.AssertExpectations(t)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "CreateClientIntrospectionResource",
			"GetClientPermissionsByClientID", "GetClientIntrospectionResourcesByClientID")

		require.Len(t, *records, 1, "one refusal record for the refused request")
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, "grant", refusal.details["ceiling"])
		assert.Equal(t, targetKindClient, refusal.details["target_kind"])
		assert.Equal(t, targetClientID, refusal.details["target_id"])
		assert.Equal(t, []int64{authServerResID}, refusal.details["resource_ids"])
		assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
	})

	t.Run("keeping authserver already in expectedResourceIds passes the grant ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "an-api-backend"}, nil).Once()
		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), authServerResID).
			Return(&record.Resource{ID: authServerResID, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
		// Passing the grant ceiling reaches the client target ceiling, which reads the client's
		// permissions first; return an error there to prove the grant ceiling did not refuse it.
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(nil, errors.New("reached target ceiling")).Once()

		rr := httptest.NewRecorder()
		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
			`{"resourceIds":[1],"expectedResourceIds":[1]}`, "authserver:manage-clients")
		HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
