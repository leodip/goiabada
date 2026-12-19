package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// This file checks how the four client save handlers talk to the database: lock acquisition, call
// order, retry isolation, and which fields each save builds from the locked row versus its own
// request inputs. Every endpoint loads the client at the top of the request and later acquires and
// re-reads the row under its lock before writing through UpdateClient. Strict mocks make exact
// call ordering and per-attempt retry decisions observable here, while
// tests/data/client_section_overlap_test.go verifies the committed values after overlapping
// real-storage saves (#245, #1157).

// clientUpdateTx is the transaction the mocked database hands back for single-attempt tests.
var clientUpdateTx = &sql.Tx{}

// sameClientTx matches a *sql.Tx mock argument by pointer identity rather than reflect.DeepEqual,
// since distinct zero-valued &sql.Tx{} pointers otherwise compare deeply equal in testify/mock.
func sameClientTx(want *sql.Tx) any {
	return mock.MatchedBy(func(got *sql.Tx) bool { return got == want })
}

// authenticationPutRequest builds the PUT with its path value and body.
func authenticationPutRequest(t *testing.T, id string, req api.UpdateClientAuthenticationRequest) *http.Request {
	t.Helper()
	body, err := json.Marshal(req)
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/"+id+"/authentication", bytes.NewReader(body))
	// A manage token: the target ceiling reads nothing for it, and this file is about the save (#402).
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	return withPathValue(r, "id", id)
}

// stubClientResponseLoads registers the three related-field loads every client handler performs
// before it encodes its response. They carry nothing this file asserts on.
func stubClientResponseLoads(database *datamocks.Database) {
	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
}

// =============================================================================
// updateClientNotOwningAuthenticationMode
// =============================================================================

// TestUpdateClientNotOwningAuthenticationMode_TakesTheModeFromTheRowNotTheCaller is the whole
// point of the helper. It is handed a client that says public with no secret, which is what a
// stale snapshot looks like, and the row says confidential with a secret. What must reach
// UpdateClient is the row's answer, because none of the three endpoints using this helper is
// allowed to change how the client authenticates.
//
// Getting this wrong is not a tidy-up: the write would restore public mode and delete a secret an
// administrator had just set, and no revocation runs on this path, so the client's outstanding
// grants would stay redeemable with nothing presented.
func TestUpdateClientNotOwningAuthenticationMode_TakesTheModeFromTheRowNotTheCaller(t *testing.T) {
	database := datamocks.NewDatabase(t)

	secret := []byte("the-secret-another-request-just-set")
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, ClientIdentifier: "client-7", IsPublic: false, ClientSecretEncrypted: secret}, nil).Once()
	database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "client-7").Return(false, nil).Once()
	var written *record.Client
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()

	stale := &record.Client{ID: 7, ClientIdentifier: "client-7", IsPublic: true, ClientSecretEncrypted: nil, Description: "stale"}
	settings := &clientSettingsSave{identifier: "client-7", description: "edited"}
	saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, stale, clientSectionSave{settings: settings}, false)
	require.NoError(t, err)
	require.NotNil(t, saved)

	require.NotNil(t, written)
	assert.False(t, written.IsPublic, "the write must carry the row's authentication mode")
	assert.Equal(t, secret, written.ClientSecretEncrypted, "the write must not delete a newer secret")
	// The field this endpoint does own still lands, or the helper would be protecting the row by
	// discarding the request.
	assert.Equal(t, "edited", written.Description)
	assert.False(t, saved.IsPublic)
	assert.Equal(t, secret, saved.ClientSecretEncrypted)
	assert.True(t, stale.IsPublic, "the loaded snapshot must not be mutated")
	assert.Nil(t, stale.ClientSecretEncrypted, "the loaded snapshot must not be mutated")

	// The read is inside the transaction that writes. Reading it before RunInTransaction, which
	// the mock records at entry before the body runs, would leave exactly the gap this helper
	// exists to close.
	assert.Less(t, callIndex(t, database, "RunInTransaction"), callIndex(t, database, "AcquireManagePermissionRow"))
	assert.Less(t, callIndex(t, database, "AcquireManagePermissionRow"), callIndex(t, database, "AcquireClientRow"))
	assert.Less(t, callIndex(t, database, "GetClientByID"), callIndex(t, database, "UpdateClient"))

	// And the row is taken BEFORE it is read, which is what makes the read atomic with the write
	// that follows it. A read that runs first can be invalidated by a writer committing behind
	// it, and on mysql and postgres it is not even made to wait for one, so the order of these
	// two calls is the whole of the remedy rather than a detail of it (#245 decision 18).
	assert.Less(t, callIndex(t, database, "AcquireClientRow"), callIndex(t, database, "GetClientByID"))
}

// TestUpdateClientNotOwningAuthenticationMode_ReappliesThePublicInvariantsAgainstTheRefreshedMode
// pins what every one of these endpoints depends on. The two public-client rules, client
// credentials off and PKCE required, must be applied to the mode the ROW carries, not the mode
// the caller loaded. This is the state #245 exists to make unreachable.
//
// It is the round 2 finding as well as the round 1 one. Only the OAuth2 flows endpoint used to
// carry these rules, so a general-settings or token-settings save that loaded the client while it
// was confidential preserved the refreshed public mode and restored client credentials on and
// PKCE off underneath it. The caller below submits confidential flow values against a row that
// became public since the load, and goes through the shared helper.
func TestUpdateClientNotOwningAuthenticationMode_ReappliesThePublicInvariantsAgainstTheRefreshedMode(t *testing.T) {
	database := datamocks.NewDatabase(t)

	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	// The row is public; the caller below thinks it is confidential.
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true}, nil).Once()
	var written *record.Client
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()

	// A confidential client's legitimate settings, carried by a request that loaded it before it
	// became public.
	pkceOff := false
	stale := &record.Client{
		ID:                       7,
		IsPublic:                 false,
		PKCERequired:             &pkceOff,
		ClientCredentialsEnabled: true,
	}
	flows := &clientOAuth2FlowsSave{
		clientCredentialsEnabled: true,
		pkceRequired:             &pkceOff,
	}
	saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, stale, clientSectionSave{flows: flows}, false)
	require.NoError(t, err)
	require.NotNil(t, saved)

	require.NotNil(t, written)
	assert.True(t, written.IsPublic, "the write must carry the row's authentication mode")
	assert.False(t, written.ClientCredentialsEnabled,
		"a public client must not be stored with client credentials enabled")
	require.NotNil(t, written.PKCERequired,
		"a public client must not be stored with a nil pkce_required: it renders as inherit")
	assert.True(t, *written.PKCERequired,
		"a public client must not be stored with pkce_required false")
	assert.True(t, stale.ClientCredentialsEnabled, "the loaded snapshot must not be mutated")
	require.NotNil(t, stale.PKCERequired)
	assert.False(t, *stale.PKCERequired, "the loaded snapshot must not be mutated")
}

// TestUpdateClientNotOwningAuthenticationMode_LeavesAConfidentialClientsFlowsAlone is the boundary
// on the test above, and it is the one that would catch the rules being applied unconditionally.
// The two invariants belong to public clients only: a confidential client is entitled to client
// credentials and to PKCE optional, and a helper that forced them on every write would silently
// take a working configuration away from the larger population.
func TestUpdateClientNotOwningAuthenticationMode_LeavesAConfidentialClientsFlowsAlone(t *testing.T) {
	database := datamocks.NewDatabase(t)

	pkceOff := false
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{
			ID:                       7,
			IsPublic:                 false,
			PKCERequired:             &pkceOff,
			ClientCredentialsEnabled: true,
		}, nil).Once()
	var written *record.Client
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { written = args.Get(2).(*record.Client) }).Return(nil).Once()

	client := &record.Client{
		ID:                       7,
		IsPublic:                 false,
		PKCERequired:             nil,
		ClientCredentialsEnabled: false,
	}
	saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, client, clientSectionSave{tokens: &clientTokensSave{}}, false)
	require.NoError(t, err)
	require.NotNil(t, saved)

	require.NotNil(t, written)
	assert.True(t, written.ClientCredentialsEnabled,
		"a confidential client keeps client credentials")
	require.NotNil(t, written.PKCERequired)
	assert.False(t, *written.PKCERequired, "a confidential client keeps PKCE optional")
}

// TestUpdateClientNotOwningAuthenticationMode_ADisappearedClientIsAnErrorNotAnInsert covers the
// row being deleted between the handler's load and this write. UpdateClient keys on the id and
// would quietly affect no rows, so the failure has to be raised here.
func TestUpdateClientNotOwningAuthenticationMode_ADisappearedClientIsAnErrorNotAnInsert(t *testing.T) {
	database := datamocks.NewDatabase(t)

	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(nil, nil).Once()

	saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, &record.Client{ID: 7}, clientSectionSave{tokens: &clientTokensSave{}}, false)
	require.ErrorIs(t, err, errClientNotFound)
	assert.Nil(t, saved)
	assert.Equal(t, err, stub.BodyErr, "the body hands its error to the helper, which rolls back")
	assertNotAttemptedOnClientDatabase(t, database, "UpdateClient")
}

// TestUpdateClientNotOwningAuthenticationMode_AFailedAcquisitionDoesNotWrite covers the
// acquisition erroring. It must abort the save rather than fall through to a read that nothing is
// holding, because that unprotected read is exactly what this helper was changed to stop making.
// Falling through would put the endpoint back where it was with every other test here still
// green.
func TestUpdateClientNotOwningAuthenticationMode_AFailedAcquisitionDoesNotWrite(t *testing.T) {
	database := datamocks.NewDatabase(t)

	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).
		Return(errors.New("deadlock found when trying to get lock")).Once()

	saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, &record.Client{ID: 7, IsPublic: true}, clientSectionSave{tokens: &clientTokensSave{}}, false)
	require.Error(t, err)
	assert.Nil(t, saved)
	assert.Equal(t, err, stub.BodyErr, "the body hands its error to the helper unchanged, which is what lets a real deadlock be rerun")
	assertNotAttemptedOnClientDatabase(t, database, "GetClientByID", "UpdateClient")
}

// TestUpdateClientNotOwningAuthenticationMode_RememberConsent is the settings save's Remember
// consent against the mode the client had when the request loaded it and the mode the row carries
// under the lock (#711 decisions 4 to 6). Present, it is applied to a client that is public in
// both; a confidential row is stored and answered on whatever was sent; and a save that loaded the
// client while it was confidential never applies it to a client made public since, because nobody
// vouched for that client when the value was chosen. Absent, the stored value stands.
func TestUpdateClientNotOwningAuthenticationMode_RememberConsent(t *testing.T) {
	on, off := true, false

	cases := []struct {
		name         string
		loadedPublic bool
		rowPublic    bool
		rowRemember  bool
		sent         *bool
		// wantWrite is the value SetClientRememberConsent must write, nil when it must not run.
		wantWrite  *bool
		wantAnswer bool
	}{
		{name: "public client turned on", loadedPublic: true, rowPublic: true, rowRemember: false,
			sent: &on, wantWrite: &on, wantAnswer: true},
		{name: "public client turned off", loadedPublic: true, rowPublic: true, rowRemember: true,
			sent: &off, wantWrite: &off, wantAnswer: false},
		{name: "public client, absent keeps on", loadedPublic: true, rowPublic: true, rowRemember: true,
			sent: nil, wantWrite: nil, wantAnswer: true},
		{name: "public client, absent keeps off", loadedPublic: true, rowPublic: true, rowRemember: false,
			sent: nil, wantWrite: nil, wantAnswer: false},
		{name: "confidential client sent false is stored on", loadedPublic: false, rowPublic: false, rowRemember: false,
			sent: &off, wantWrite: &on, wantAnswer: true},
		{name: "loaded public, made confidential since, sent false is stored on", loadedPublic: true, rowPublic: false,
			rowRemember: true, sent: &off, wantWrite: &on, wantAnswer: true},
		{name: "loaded confidential, made public since, sent true is not applied", loadedPublic: false, rowPublic: true,
			rowRemember: false, sent: &on, wantWrite: nil, wantAnswer: false},
		{name: "loaded confidential, made public since, sent false is not applied", loadedPublic: false, rowPublic: true,
			rowRemember: true, sent: &off, wantWrite: nil, wantAnswer: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)

			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectAdministratorsLock(database, clientUpdateTx)
			database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
				Return(&record.Client{ID: 7, ClientIdentifier: "a-client", IsPublic: tc.rowPublic, RememberConsent: tc.rowRemember}, nil).Once()
			database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
			database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "a-client").Return(false, nil).Once()
			if tc.wantWrite != nil {
				database.On("SetClientRememberConsent", mock.Anything, clientUpdateTx, int64(7), *tc.wantWrite).
					Return(nil).Once()
			}

			// The copy the request loaded: Remember consent as it read it, opposite to the row, so an
			// answer taken from the stale copy shows.
			client := &record.Client{ID: 7, ClientIdentifier: "a-client", IsPublic: tc.loadedPublic, RememberConsent: !tc.rowRemember}
			settings := &clientSettingsSave{identifier: "a-client", rememberConsent: tc.sent}
			saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, client, clientSectionSave{settings: settings}, false)
			require.NoError(t, err)
			require.NotNil(t, saved)

			assert.Equal(t, tc.wantAnswer, saved.RememberConsent, "the value the save answers with")
			assert.Equal(t, !tc.rowRemember, client.RememberConsent, "the loaded snapshot must not be mutated")
			if tc.wantWrite == nil {
				assertNotAttemptedOnClientDatabase(t, database, "SetClientRememberConsent")
			} else {
				// Under the row's lock, in the transaction that re-read the mode it decided against.
				assert.Less(t, callIndex(t, database, "GetClientByID"), callIndex(t, database, "SetClientRememberConsent"))
			}
		})
	}
}

// =============================================================================
// HandleClientAuthenticationPut
// =============================================================================

// TestHandleClientAuthenticationPut_ClassifiesTheFlipAgainstTheRow is the finding itself.
//
// The handler loads the client, and by the time it writes, the row says something else: here the
// snapshot says public while the write turns out to perform the transition, which is what a
// concurrent save that made the client confidential and issued it a grant leaves behind.
// Classifying from the snapshot reads "already public", skips the revocation, and commits a
// public client still holding grants that were issued while a secret was required. So the answer
// comes from SetClientPublic, the write itself, and this asserts that the handler acts on that
// answer rather than on the copy in its hand.
func TestHandleClientAuthenticationPut_ClassifiesTheFlipAgainstTheRow(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	// The snapshot the handler works from: already public.
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true}, nil).Once()
	// What the write reports when it runs: it really did make the client public, because another
	// request got there first with confidential mode and the grants it issued are the ones at
	// stake. The handler must believe this over its own snapshot.
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(true, nil).Once()
	database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true}, nil).Once()
	database.On("RevokeCodesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(int64(2), nil).Once()
	database.On("GetRefreshTokensByClientID", mock.Anything, clientUpdateTx, int64(7)).
		Return([]*record.RefreshToken{}, nil).Once()
	stubClientResponseLoads(database)

	var revokedPayload map[string]interface{}
	auditLogger.On("Log", mock.Anything, audit.EventRevokedClientGrants, mock.Anything).
		Run(func(args mock.Arguments) {
			revokedPayload = args.Get(2).(map[string]interface{})
		}).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	assert.Equal(t, http.StatusOK, rr.Code)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
	require.NotNil(t, revokedPayload)
	assert.Equal(t, int64(2), revokedPayload["revoked_code_count"])

	// The classification has to run BEFORE the client write, and the order is asserted rather
	// than left to reading. UpdateClient writes the public mode, so a SetClientPublic placed after
	// it would find the row already public and report false on every flip, skipping revocation.
	assert.Less(t, callIndex(t, database, "SetClientPublic"), callIndex(t, database, "UpdateClient"))
}

// TestHandleClientAuthenticationPut_AFailedClassificationRevokesNothingAndSavesNothing covers
// the direction the two tests above cannot: what happens when the write cannot establish which
// transition this is. There is no safe guess. Revoking anyway would sign out the users of a
// client nobody flipped, and saving anyway would produce the very state the classification
// exists to catch, so the whole transaction is abandoned and the caller is told it failed.
func TestHandleClientAuthenticationPut_AFailedClassificationRevokesNothingAndSavesNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: false, ClientSecretEncrypted: []byte("secret")}, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).
		Return(false, errors.New("no client with that id")).Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	// The client write is not registered on the strict mock, so reaching it fails on its own.
	// Naming it says which property broke; BodyErr says the helper was asked to roll back.
	require.EqualError(t, stub.BodyErr, "no client with that id")
	assertNotAttemptedOnClientDatabase(t, database, "UpdateClient",
		"RevokeCodesByClientID", "GetRefreshTokensByClientID")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRevokedClientGrants, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything)
}

// TestHandleClientAuthenticationPut_ASaveOfAnAlreadyPublicClientRevokesNothing is the other
// side of the same decision, and the one that stops the fix above becoming "revoke on every
// save". Both the snapshot and the row say public, so this write removes no requirement and must
// leave the client's grants alone: revoking here would sign every user of the application out
// because an administrator re-saved a form.
func TestHandleClientAuthenticationPut_ASaveOfAnAlreadyPublicClientRevokesNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(false, nil).Once()
	database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true}, nil).Once()
	stubClientResponseLoads(database)

	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	assert.Equal(t, http.StatusOK, rr.Code)
	// The strict mock carries most of this: neither revocation call is registered, so reaching
	// one fails. Naming them makes the failure say which property broke.
	assertNotAttemptedOnClientDatabase(t, database, "RevokeCodesByClientID", "GetRefreshTokensByClientID")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRevokedClientGrants, mock.Anything)
}

// TestHandleClientAuthenticationPut_AClientMadePublicIsWrittenWithThePublicInvariants pins the
// endpoint's own call to Client.ApplyPublicClientInvariants. The client arrives confidential with
// client credentials on and PKCE explicitly optional, and is made public: the row written must
// already carry client credentials off and PKCE an explicit true, since the endpoint answers with
// that row and the console renders it (#245, #428).
func TestHandleClientAuthenticationPut_AClientMadePublicIsWrittenWithThePublicInvariants(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	pkceOptional := false
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{
		ID: 7, IsPublic: false, ClientSecretEncrypted: []byte("secret"),
		ClientCredentialsEnabled: true, PKCERequired: &pkceOptional,
	}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(true, nil).Once()
	database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	var written record.Client
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { written = *args.Get(2).(*record.Client) }).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{
			ID:                       7,
			IsPublic:                 true,
			ClientSecretEncrypted:    []byte("secret"),
			ClientCredentialsEnabled: true,
			PKCERequired:             &pkceOptional,
		}, nil).Once()
	database.On("RevokeCodesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(int64(0), nil).Once()
	database.On("GetRefreshTokensByClientID", mock.Anything, clientUpdateTx, int64(7)).
		Return([]*record.RefreshToken{}, nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventRevokedClientGrants, mock.Anything).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.True(t, written.IsPublic)
	assert.Nil(t, written.ClientSecretEncrypted, "a public client keeps no secret")
	assert.False(t, written.ClientCredentialsEnabled, "a public client was written with client credentials enabled")
	require.NotNil(t, written.PKCERequired, "a public client was written with PKCE inherited rather than required")
	assert.True(t, *written.PKCERequired, "a public client was written with PKCE optional")
}

// answeredRememberConsent reads rememberConsent off a client endpoint's JSON answer, failing when
// the key is missing: every client response carries it (#711 decision 6).
func answeredRememberConsent(t *testing.T, rr *httptest.ResponseRecorder) bool {
	t.Helper()
	var decoded struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
	value, ok := decoded.Client["rememberConsent"]
	require.True(t, ok, "the client response must carry rememberConsent")
	remember, ok := value.(bool)
	require.True(t, ok, "rememberConsent must be a boolean")
	return remember
}

// TestUpdateClientNotOwningAuthenticationMode_AnswersRememberConsentFromTheRow is #711 decision 5's
// race on the saves that do not own Remember consent. The save loaded the client while it was
// confidential, so its copy says on; by the write the row is public with Remember consent off. The
// whole-row write leaves the column out, and the copy the endpoint answers with must say what the
// row holds, not the on it loaded.
func TestUpdateClientNotOwningAuthenticationMode_AnswersRememberConsentFromTheRow(t *testing.T) {
	database := datamocks.NewDatabase(t)

	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true, RememberConsent: false}, nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()

	stale := &record.Client{ID: 7, IsPublic: false, RememberConsent: true}
	saved, err := updateClientNotOwningAuthenticationMode(context.Background(), database, stale, clientSectionSave{tokens: &clientTokensSave{}}, false)
	require.NoError(t, err)
	require.NotNil(t, saved)

	assert.False(t, saved.RememberConsent,
		"a save loaded while the client was confidential must not answer Remember consent on for a public client")
	assert.True(t, stale.RememberConsent, "the loaded snapshot must not be mutated")
}

// TestHandleClientAuthenticationPut_SwitchToConfidentialTurnsRememberConsentOn: a confidential
// client always remembers consent, so the switch writes it on, in the transaction that writes the
// mode, and answers on (#711 decision 4). One transaction, so a switch to public cannot land
// between the two writes and leave a public client with Remember consent on.
func TestHandleClientAuthenticationPut_SwitchToConfidentialTurnsRememberConsentOn(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true, RememberConsent: false}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true, RememberConsent: false}, nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("SetClientRememberConsent", mock.Anything, clientUpdateTx, int64(7), true).Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{
		IsPublic: false, ClientSecret: strings.Repeat("Ab3", 20),
	}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.True(t, answeredRememberConsent(t, rr))
}

// TestHandleClientAuthenticationPut_SwitchToPublicAnswersRememberConsentFromTheRow: the switch's
// answer is the row's Remember consent as the write left it, never the copy loaded at the top of
// the request. Here the copy was confidential, so it says on, while another save made the client
// public first: this save performs no transition and the row holds off (#711 decision 5).
func TestHandleClientAuthenticationPut_SwitchToPublicAnswersRememberConsentFromTheRow(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: false, ClientSecretEncrypted: []byte("secret"), RememberConsent: true}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(false, nil).Once()
	database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true, RememberConsent: false}, nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.False(t, answeredRememberConsent(t, rr))
}

// TestHandleClientAuthenticationPut_SwitchToPublicAnswersTheMethodTheWriteLeft: the switch to
// public clears a self-registered client's token_endpoint_auth_method, and the switch's answer
// carries the empty method the write left in the row, never the method of the copy loaded at the
// top of the request (#708 decision 5).
func TestHandleClientAuthenticationPut_SwitchToPublicAnswersTheMethodTheWriteLeft(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: false, ClientSecretEncrypted: []byte("secret"), RememberConsent: true,
			CreatedViaDCR: true, TokenEndpointAuthMethod: "client_secret_post"}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(true, nil).Once()
	database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true, RememberConsent: false, CreatedViaDCR: true,
			TokenEndpointAuthMethod: ""}, nil).Once()
	database.On("RevokeCodesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(int64(0), nil).Once()
	database.On("GetRefreshTokensByClientID", mock.Anything, clientUpdateTx, int64(7)).
		Return([]*record.RefreshToken{}, nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventRevokedClientGrants, mock.Anything).Return().Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var decoded struct {
		Client map[string]any `json:"client"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
	method, present := decoded.Client["tokenEndpointAuthMethod"]
	require.True(t, present, "the client response must carry tokenEndpointAuthMethod")
	assert.Empty(t, method)
}

// TestHandleClientAuthenticationPut_ConfidentialSaveAnswersTheMethodTheRowHolds: a secret save
// that loaded a self-registered confidential client before another request made it public writes
// the client confidential again, and UpdateClient leaves the method the switch cleared alone. The
// answer carries the row's empty method, read under the row's lock inside the save's transaction,
// never the method of the copy loaded at the top of the request (#708 decision 5, #1033 decision 1).
func TestHandleClientAuthenticationPut_ConfidentialSaveAnswersTheMethodTheRowHolds(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, IsPublic: false, ClientSecretEncrypted: []byte("secret"), RememberConsent: true,
			CreatedViaDCR: true, TokenEndpointAuthMethod: "client_secret_post"}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, IsPublic: true, RememberConsent: false, CreatedViaDCR: true,
			TokenEndpointAuthMethod: ""}, nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("SetClientRememberConsent", mock.Anything, clientUpdateTx, int64(7), true).Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientAuthenticationPut(database, auditLogger, testDataCipher)
	handler.ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{
		IsPublic: false, ClientSecret: strings.Repeat("Ab3", 20),
	}))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var response api.UpdateClientResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	assert.Empty(t, response.Client.TokenEndpointAuthMethod)
	// Read under the row lock taken before the writes, so no switch can commit between the read
	// and the writes.
	assert.Less(t, callIndex(t, database, "AcquireClientRow"), lastCallIndex(t, database, "GetClientByID"))
	assert.Less(t, lastCallIndex(t, database, "GetClientByID"), callIndex(t, database, "UpdateClient"))
}

// TestHandleClientUpdatePut_AnswersTheMethodTheLockedRowHolds: a settings save that loaded a
// self-registered confidential client before another request made it public answers the public
// client with the row's empty method, as it answers the row's mode, never the method of the copy
// it loaded (#708 decision 5). The OAuth2-flow and token-settings saves share the helper.
func TestHandleClientUpdatePut_AnswersTheMethodTheLockedRowHolds(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, ClientIdentifier: "target-client", CreatedViaDCR: true,
			TokenEndpointAuthMethod: "client_secret_post"}, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	locked := &record.Client{ID: 7, ClientIdentifier: "target-client", IsPublic: true, CreatedViaDCR: true,
		TokenEndpointAuthMethod: ""}
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(locked, nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "target-client").Return(false, nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7",
		strings.NewReader(withExpectedClientSettingsJSON(`{"clientIdentifier":"target-client","description":"changed","enabled":true}`, locked)))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	r = withPathValue(r, "id", "7")
	rr := httptest.NewRecorder()
	HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var response api.UpdateClientResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	assert.True(t, response.Client.IsPublic)
	assert.Empty(t, response.Client.TokenEndpointAuthMethod)
}

// TestHandleClientOAuth2FlowsPut_RetryAfterPublicAttemptKeepsSubmittedOverrides verifies that a
// deadlock retry on PUT /clients/{id}/oauth2-flows starts each attempt from the original validated
// overrides rather than state mutated by an aborted attempt. Attempt 1 sees a public row and forces
// PKCE on and client credentials off, then aborts; attempt 2 sees a confidential row and must write
// and answer the original submitted overrides.
func TestHandleClientOAuth2FlowsPut_RetryAfterPublicAttemptKeepsSubmittedOverrides(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 11, 1, 10, 1, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 1, 10, 2, 0, 0, time.UTC)

	cases := []struct {
		name             string
		body             string
		wantPKCERequired *bool
	}{
		{
			name:             "explicit PKCE false override survives failed public attempt",
			body:             `{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"pkceRequired":false,"implicitGrantEnabled":true,"resourceOwnerPasswordCredentialsEnabled":false}`,
			wantPKCERequired: boolPtr(false),
		},
		{
			name:             "inherited PKCE nil override survives failed public attempt",
			body:             `{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":true,"resourceOwnerPasswordCredentialsEnabled":false}`,
			wantPKCERequired: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			loaded := &record.Client{
				ID:                       7,
				ClientIdentifier:         "flows-client",
				IsPublic:                 false,
				ClientSecretEncrypted:    []byte("loaded-secret"),
				AuthorizationCodeEnabled: false,
				ClientCredentialsEnabled: false,
				UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
			}
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()

			firstTx := &sql.Tx{}
			secondTx := &sql.Tx{}
			require.NotSame(t, firstTx, secondTx)
			deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
			database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(
				func(_ context.Context, fn func(tx *sql.Tx) error) error {
					require.ErrorIs(t, fn(firstTx), deadlock)
					return fn(secondTx)
				}).Once()

			// Attempt 1 sees a public row: public invariants force client credentials off and PKCE on, then deadlocks.
			database.On("AcquireClientRow", mock.Anything, sameClientTx(firstTx), int64(7)).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, sameClientTx(firstTx), int64(7)).
				Return(&record.Client{ID: 7, ClientIdentifier: "flows-client", IsPublic: true}, nil).Once()
			var firstWritten record.Client
			database.On("UpdateClient", mock.Anything, sameClientTx(firstTx), mock.Anything).
				Run(func(args mock.Arguments) {
					c := args.Get(2).(*record.Client)
					firstWritten = *c
					c.UpdatedAt = sql.NullTime{Time: t1, Valid: true}
				}).Return(deadlock).Once()

			// Attempt 2 sees a confidential row: must apply original submitted overrides, not attempt 1's forced public state.
			freshSecret := []byte("fresh-secret")
			database.On("AcquireClientRow", mock.Anything, sameClientTx(secondTx), int64(7)).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, sameClientTx(secondTx), int64(7)).
				Return(&record.Client{
					ID:                    7,
					ClientIdentifier:      "flows-client",
					IsPublic:              false,
					ClientSecretEncrypted: freshSecret,
					UpdatedAt:             sql.NullTime{Time: t0, Valid: true},
				}, nil).Once()
			var secondEntryUpdatedAt sql.NullTime
			var secondWritten record.Client
			database.On("UpdateClient", mock.Anything, sameClientTx(secondTx), mock.Anything).
				Run(func(args mock.Arguments) {
					c := args.Get(2).(*record.Client)
					secondEntryUpdatedAt = c.UpdatedAt
					c.UpdatedAt = sql.NullTime{Time: t2, Valid: true}
					secondWritten = *c
				}).Return(nil).Once()

			stubClientResponseLoads(database)
			records := recordLoggedEvents(auditLogger)

			r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7/oauth2-flows", strings.NewReader(tc.body))
			r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": "flows-admin"})
			r = withPathValue(r, "id", "7")
			rr := httptest.NewRecorder()
			HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			// Attempt 1 observed the public-client overrides before aborting.
			assert.True(t, firstWritten.IsPublic)
			assert.False(t, firstWritten.ClientCredentialsEnabled)
			require.NotNil(t, firstWritten.PKCERequired)
			assert.True(t, *firstWritten.PKCERequired)

			// Attempt 2 started clean and wrote the original submitted overrides.
			assert.True(t, secondEntryUpdatedAt.Valid && t0.Equal(secondEntryUpdatedAt.Time),
				"aborted attempt 1 timestamp must not leak into attempt 2")
			assert.False(t, secondWritten.IsPublic)
			assert.Equal(t, freshSecret, secondWritten.ClientSecretEncrypted)
			assert.True(t, secondWritten.AuthorizationCodeEnabled)
			assert.True(t, secondWritten.ClientCredentialsEnabled)
			if tc.wantPKCERequired == nil {
				assert.Nil(t, secondWritten.PKCERequired)
			} else {
				require.NotNil(t, secondWritten.PKCERequired)
				assert.Equal(t, *tc.wantPKCERequired, *secondWritten.PKCERequired)
			}
			require.NotNil(t, secondWritten.ImplicitGrantEnabled)
			assert.True(t, *secondWritten.ImplicitGrantEnabled)
			require.NotNil(t, secondWritten.ResourceOwnerPasswordCredentialsEnabled)
			assert.False(t, *secondWritten.ResourceOwnerPasswordCredentialsEnabled)

			var response api.UpdateClientResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
			assert.False(t, response.Client.IsPublic)
			assert.True(t, response.Client.AuthorizationCodeEnabled)
			assert.True(t, response.Client.ClientCredentialsEnabled)
			if tc.wantPKCERequired == nil {
				assert.Nil(t, response.Client.PKCERequired)
			} else {
				require.NotNil(t, response.Client.PKCERequired)
				assert.Equal(t, *tc.wantPKCERequired, *response.Client.PKCERequired)
			}
			require.NotNil(t, response.Client.UpdatedAt)
			assert.True(t, t2.Equal(*response.Client.UpdatedAt))

			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventUpdatedClientOAuth2Flows, (*records)[0].event)
			database.AssertExpectations(t)
		})
	}
}

// TestHandleClientAuthenticationPut_RolledBackAttemptDoesNotLeakTransitionOrState verifies that an
// aborted transaction attempt in PUT /clients/{id}/authentication supplies neither transition flags
// nor mutated fields or timestamps to a retry, and that the retry preserves the fields on its own
// freshly locked row.
func TestHandleClientAuthenticationPut_RolledBackAttemptDoesNotLeakTransitionOrState(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 11, 2, 10, 1, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 2, 10, 2, 0, 0, time.UTC)

	t.Run("rolled-back transition to public does not audit revocation when retry sees already public", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := &record.Client{
			ID:                       7,
			ClientIdentifier:         "loaded-name",
			Description:              "loaded-desc",
			IsPublic:                 false,
			ClientSecretEncrypted:    []byte("old-secret"),
			RememberConsent:          true,
			AuthorizationCodeEnabled: false,
			ClientCredentialsEnabled: true,
			PKCERequired:             boolPtr(false),
			ImplicitGrantEnabled:     boolPtr(false),
			TokenExpirationInSeconds: 100,
			UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
		}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()

		firstTx := &sql.Tx{}
		secondTx := &sql.Tx{}
		require.NotSame(t, firstTx, secondTx)
		// Attempt 1 hits a unique violation during grant revocation so RevokeClientGrantsTx retries on secondTx.
		datamocks.ExpectRunInTransaction(database, firstTx)
		database.On("SetClientPublic", mock.Anything, sameClientTx(firstTx), int64(7)).Return(true, nil).Once()
		database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, sameClientTx(firstTx), int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, sameClientTx(firstTx), int64(7)).
			Return(&record.Client{
				ID:                       7,
				ClientIdentifier:         "attempt-1-name",
				Description:              "attempt-1-desc",
				IsPublic:                 true,
				RememberConsent:          false,
				AuthorizationCodeEnabled: true,
				ClientCredentialsEnabled: true,
				PKCERequired:             boolPtr(false),
				ImplicitGrantEnabled:     boolPtr(false),
				TokenExpirationInSeconds: 500,
				UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
			}, nil).Once()
		database.On("UpdateClient", mock.Anything, sameClientTx(firstTx), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.Client).UpdatedAt = sql.NullTime{Time: t1, Valid: true}
			}).Return(nil).Once()
		database.On("RevokeCodesByClientID", mock.Anything, sameClientTx(firstTx), int64(7)).Return(int64(2), nil).Once()
		database.On("GetRefreshTokensByClientID", mock.Anything, sameClientTx(firstTx), int64(7)).
			Return([]*record.RefreshToken{{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}}, nil).Once()
		database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameClientTx(firstTx), "fam-1", "client_became_public").
			Return(false, data.ErrUniqueViolation).Once()

		// Attempt 2 finds the client already public with newer locked fields: no revocation runs
		// and no revocation event may be audited.
		datamocks.ExpectRunInTransaction(database, secondTx)
		database.On("SetClientPublic", mock.Anything, sameClientTx(secondTx), int64(7)).Return(false, nil).Once()
		database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, sameClientTx(secondTx), int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, sameClientTx(secondTx), int64(7)).
			Return(&record.Client{
				ID:                       7,
				ClientIdentifier:         "attempt-2-name",
				Description:              "attempt-2-desc",
				IsPublic:                 true,
				ClientSecretEncrypted:    []byte("stray-secret"),
				RememberConsent:          true,
				AuthorizationCodeEnabled: true,
				ClientCredentialsEnabled: true,
				PKCERequired:             nil,
				ImplicitGrantEnabled:     boolPtr(true),
				TokenExpirationInSeconds: 900,
				UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
			}, nil).Once()
		var secondEntryUpdatedAt sql.NullTime
		var secondWritten record.Client
		database.On("UpdateClient", mock.Anything, sameClientTx(secondTx), mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				secondEntryUpdatedAt = c.UpdatedAt
				c.UpdatedAt = sql.NullTime{Time: t2, Valid: true}
				secondWritten = *c
			}).Return(nil).Once()

		stubClientResponseLoads(database)
		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.True(t, secondEntryUpdatedAt.Valid && t0.Equal(secondEntryUpdatedAt.Time),
			"aborted attempt 1 timestamp must not leak into attempt 2")
		assert.Equal(t, "attempt-2-desc", secondWritten.Description)
		assert.True(t, secondWritten.IsPublic)
		assert.Nil(t, secondWritten.ClientSecretEncrypted)
		assert.True(t, secondWritten.AuthorizationCodeEnabled)
		assert.False(t, secondWritten.ClientCredentialsEnabled)
		require.NotNil(t, secondWritten.PKCERequired)
		assert.True(t, *secondWritten.PKCERequired)
		require.NotNil(t, secondWritten.ImplicitGrantEnabled)
		assert.True(t, *secondWritten.ImplicitGrantEnabled)
		assert.Equal(t, 900, secondWritten.TokenExpirationInSeconds)

		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.True(t, response.Client.IsPublic)
		assert.Equal(t, "attempt-2-name", response.Client.ClientIdentifier)
		assert.Equal(t, "attempt-2-desc", response.Client.Description)
		assert.True(t, response.Client.RememberConsent)
		assert.True(t, response.Client.AuthorizationCodeEnabled)
		assert.False(t, response.Client.ClientCredentialsEnabled)
		require.NotNil(t, response.Client.PKCERequired)
		assert.True(t, *response.Client.PKCERequired)
		require.NotNil(t, response.Client.ImplicitGrantEnabled)
		assert.True(t, *response.Client.ImplicitGrantEnabled)
		assert.Equal(t, 900, response.Client.TokenExpirationInSeconds)
		require.NotNil(t, response.Client.UpdatedAt)
		assert.True(t, t2.Equal(*response.Client.UpdatedAt))

		require.Len(t, *records, 1, "rolled-back transition must not audit revocation")
		assert.Equal(t, audit.EventUpdatedClientAuthentication, (*records)[0].event)
		database.AssertExpectations(t)
	})

	t.Run("rolled-back confidential attempt does not leak timestamp or fields into retry", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := &record.Client{
			ID:                       7,
			ClientIdentifier:         "loaded-name",
			Description:              "loaded-desc",
			IsPublic:                 true,
			RememberConsent:          false,
			AuthorizationCodeEnabled: true,
			ClientCredentialsEnabled: false,
			PKCERequired:             boolPtr(true),
			TokenExpirationInSeconds: 100,
			UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
		}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()

		firstTx := &sql.Tx{}
		secondTx := &sql.Tx{}
		require.NotSame(t, firstTx, secondTx)
		deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
		database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(
			func(_ context.Context, fn func(tx *sql.Tx) error) error {
				require.ErrorIs(t, fn(firstTx), deadlock)
				return fn(secondTx)
			}).Once()

		// Attempt 1 writes SetClientRememberConsent, then deadlocks on UpdateClient after mutating UpdatedAt to t1.
		database.On("AcquireClientRow", mock.Anything, sameClientTx(firstTx), int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, sameClientTx(firstTx), int64(7)).
			Return(&record.Client{
				ID:                       7,
				ClientIdentifier:         "attempt-1-name",
				Description:              "attempt-1-desc",
				IsPublic:                 true,
				TokenEndpointAuthMethod:  "client_secret_post",
				AuthorizationCodeEnabled: true,
				ClientCredentialsEnabled: false,
				PKCERequired:             boolPtr(true),
				TokenExpirationInSeconds: 500,
				UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
			}, nil).Once()
		database.On("SetClientRememberConsent", mock.Anything, sameClientTx(firstTx), int64(7), true).Return(nil).Once()
		database.On("UpdateClient", mock.Anything, sameClientTx(firstTx), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.Client).UpdatedAt = sql.NullTime{Time: t1, Valid: true}
			}).Return(deadlock).Once()

		// Attempt 2 starts clean from its own locked row and commits with t2.
		database.On("AcquireClientRow", mock.Anything, sameClientTx(secondTx), int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, sameClientTx(secondTx), int64(7)).
			Return(&record.Client{
				ID:                       7,
				ClientIdentifier:         "attempt-2-name",
				Description:              "attempt-2-desc",
				IsPublic:                 false,
				TokenEndpointAuthMethod:  "",
				AuthorizationCodeEnabled: false,
				ClientCredentialsEnabled: true,
				PKCERequired:             boolPtr(false),
				TokenExpirationInSeconds: 900,
				UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
			}, nil).Once()
		database.On("SetClientRememberConsent", mock.Anything, sameClientTx(secondTx), int64(7), true).Return(nil).Once()
		var secondEntryUpdatedAt sql.NullTime
		var secondWritten record.Client
		database.On("UpdateClient", mock.Anything, sameClientTx(secondTx), mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				secondEntryUpdatedAt = c.UpdatedAt
				c.UpdatedAt = sql.NullTime{Time: t2, Valid: true}
				secondWritten = *c
			}).Return(nil).Once()

		stubClientResponseLoads(database)
		records := recordLoggedEvents(auditLogger)

		newSecret := strings.Repeat("Ab3", 20)
		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{
				IsPublic:     false,
				ClientSecret: newSecret,
			}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.True(t, secondEntryUpdatedAt.Valid && t0.Equal(secondEntryUpdatedAt.Time),
			"aborted attempt 1 timestamp must not leak into attempt 2")
		assert.False(t, secondWritten.IsPublic)
		decrypted, err := testDataCipher.Decrypt(secondWritten.ClientSecretEncrypted)
		require.NoError(t, err)
		assert.Equal(t, newSecret, decrypted)
		assert.Equal(t, "attempt-2-desc", secondWritten.Description)
		assert.False(t, secondWritten.AuthorizationCodeEnabled)
		assert.True(t, secondWritten.ClientCredentialsEnabled)
		require.NotNil(t, secondWritten.PKCERequired)
		assert.False(t, *secondWritten.PKCERequired)
		assert.Equal(t, 900, secondWritten.TokenExpirationInSeconds)

		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.False(t, response.Client.IsPublic)
		assert.Equal(t, "attempt-2-name", response.Client.ClientIdentifier)
		assert.Equal(t, "attempt-2-desc", response.Client.Description)
		assert.Empty(t, response.Client.TokenEndpointAuthMethod)
		assert.True(t, response.Client.RememberConsent)
		assert.False(t, response.Client.AuthorizationCodeEnabled)
		assert.True(t, response.Client.ClientCredentialsEnabled)
		require.NotNil(t, response.Client.PKCERequired)
		assert.False(t, *response.Client.PKCERequired)
		assert.Equal(t, 900, response.Client.TokenExpirationInSeconds)
		require.NotNil(t, response.Client.UpdatedAt)
		assert.True(t, t2.Equal(*response.Client.UpdatedAt))

		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventUpdatedClientAuthentication, (*records)[0].event)
		database.AssertExpectations(t)
	})
}

// TestHandleClientAuthenticationPut_PreservesUnownedLockedFields verifies that both Authentication
// branches build each write from the client row locked inside the transaction, preserving newer
// settings, flows (except required public overrides), tokens and reply-only fields while keeping
// transition effects, secret handling, lock ordering and missing-row refusals intact (#1157).
func TestHandleClientAuthenticationPut_PreservesUnownedLockedFields(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	createdAt := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2026, 11, 6, 15, 45, 0, 0, time.UTC)

	staleLoaded := func(isPublic bool, rememberConsent bool) *record.Client {
		var secret []byte
		if !isPublic {
			secret = []byte("stale-secret")
		}
		return &record.Client{
			ID:                                      7,
			CreatedAt:                               sql.NullTime{Time: createdAt, Valid: true},
			ClientIdentifier:                        "stale-client",
			IsPublic:                                isPublic,
			ClientSecretEncrypted:                   secret,
			Description:                             "stale desc",
			WebsiteURL:                              "https://stale.example",
			PrivacyPolicyURL:                        "https://stale.example/privacy",
			TermsOfServiceURL:                       "https://stale.example/terms",
			DisplayName:                             "Stale App",
			Enabled:                                 true,
			ConsentRequired:                         false,
			RememberConsent:                         rememberConsent,
			ShowLogo:                                false,
			ShowDisplayName:                         false,
			ShowDescription:                         false,
			ShowWebsiteURL:                          false,
			DefaultACRLevel:                         record.ACRLevel1,
			AllowRememberedBrowser:                  false,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                false,
			PKCERequired:                            boolPtr(true),
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(false),
			TokenExpirationInSeconds:                100,
			RefreshTokenOfflineIdleTimeoutInSeconds: 200,
			RefreshTokenOfflineMaxLifetimeInSeconds: 300,
			IncludeOpenIDConnectClaimsInAccessToken: "off",
			IncludeOpenIDConnectClaimsInIDToken:     "off",
			BrandID:                                 sql.NullInt64{Int64: 10, Valid: true},
			DPoPBoundAccessTokens:                   false,
			BackchannelLogoutURI:                    "https://stale.example/logout",
			BackchannelLogoutSessionRequired:        false,
			AdministrativeScopesAllowed:             false,
			CreatedViaDCR:                           false,
			TokenEndpointAuthMethod:                 "client_secret_post",
		}
	}

	assertNoClientSecretInJSON := func(t *testing.T, body []byte) {
		t.Helper()
		var raw struct {
			Client map[string]any `json:"client"`
		}
		require.NoError(t, json.Unmarshal(body, &raw))
		_, hasSecret := raw.Client["clientSecret"]
		assert.False(t, hasSecret, "client response must never expose clientSecret")
	}

	t.Run("transition to public preserves locked settings, non-overridden flows, tokens and reply-only fields", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := staleLoaded(false, true)
		// Post-SetClientPublic row: SetClientPublic transitioned is_public to true, cleared
		// remember_consent and token_endpoint_auth_method, while newer settings/flows/tokens and
		// the prior secret remain until UpdateClient writes.
		locked := &record.Client{
			ID:                                      7,
			CreatedAt:                               sql.NullTime{Time: createdAt, Valid: true},
			ClientIdentifier:                        "renamed-client",
			IsPublic:                                true,
			ClientSecretEncrypted:                   []byte("locked-secret"),
			Description:                             "newer desc",
			WebsiteURL:                              "https://newer.example",
			PrivacyPolicyURL:                        "https://newer.example/privacy",
			TermsOfServiceURL:                       "https://newer.example/terms",
			DisplayName:                             "Newer App",
			Enabled:                                 false,
			ConsentRequired:                         true,
			RememberConsent:                         false,
			ShowLogo:                                true,
			ShowDisplayName:                         true,
			ShowDescription:                         true,
			ShowWebsiteURL:                          true,
			DefaultACRLevel:                         record.ACRLevel2Mandatory,
			AllowRememberedBrowser:                  true,
			AuthorizationCodeEnabled:                false,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(false),
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
			TokenExpirationInSeconds:                900,
			RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: "on",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
			BrandID:                                 sql.NullInt64{Int64: 42, Valid: true},
			DPoPBoundAccessTokens:                   true,
			BackchannelLogoutURI:                    "https://newer.example/logout",
			BackchannelLogoutSessionRequired:        true,
			AdministrativeScopesAllowed:             true,
			CreatedViaDCR:                           true,
			TokenEndpointAuthMethod:                 "",
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(true, nil).Once()
		database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		database.On("RevokeCodesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(int64(3), nil).Once()
		database.On("GetRefreshTokensByClientID", mock.Anything, clientUpdateTx, int64(7)).
			Return([]*record.RefreshToken{}, nil).Once()
		stubClientResponseLoads(database)
		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Ordering: SetClientPublic -> DeleteClientIntrospectionResourcesByClientID -> GetClientByID -> UpdateClient.
		assert.Less(t, callIndex(t, database, "SetClientPublic"), lastCallIndex(t, database, "GetClientByID"))
		assert.Less(t, callIndex(t, database, "DeleteClientIntrospectionResourcesByClientID"), lastCallIndex(t, database, "GetClientByID"))
		assert.Less(t, lastCallIndex(t, database, "GetClientByID"), callIndex(t, database, "UpdateClient"))

		// Public mode, secret cleared, public flow invariants applied.
		assert.True(t, written.IsPublic)
		assert.Nil(t, written.ClientSecretEncrypted)
		assert.False(t, written.ClientCredentialsEnabled)
		require.NotNil(t, written.PKCERequired)
		assert.True(t, *written.PKCERequired)

		// Newer locked settings, non-overridden flows and tokens preserved in write.
		assert.Equal(t, "newer desc", written.Description)
		assert.Equal(t, "https://newer.example", written.WebsiteURL)
		assert.Equal(t, "https://newer.example/privacy", written.PrivacyPolicyURL)
		assert.Equal(t, "https://newer.example/terms", written.TermsOfServiceURL)
		assert.Equal(t, "Newer App", written.DisplayName)
		assert.False(t, written.Enabled)
		assert.True(t, written.ConsentRequired)
		assert.True(t, written.ShowLogo)
		assert.True(t, written.ShowDisplayName)
		assert.True(t, written.ShowDescription)
		assert.True(t, written.ShowWebsiteURL)
		assert.Equal(t, record.ACRLevel2Mandatory, written.DefaultACRLevel)
		assert.True(t, written.AllowRememberedBrowser, "authentication save must preserve the locked row's allowRememberedBrowser")
		assert.False(t, written.AuthorizationCodeEnabled)
		require.NotNil(t, written.ImplicitGrantEnabled)
		assert.True(t, *written.ImplicitGrantEnabled)
		require.NotNil(t, written.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *written.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 900, written.TokenExpirationInSeconds)
		assert.Equal(t, 1800, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 7200, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "on", written.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "default", written.IncludeOpenIDConnectClaimsInIDToken)

		// Response reflects committed write and reply-only fields, with no secret.
		assertNoClientSecretInJSON(t, rr.Body.Bytes())
		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.True(t, response.Client.IsPublic)
		assert.Equal(t, "renamed-client", response.Client.ClientIdentifier)
		assert.Equal(t, "newer desc", response.Client.Description)
		assert.Equal(t, "Newer App", response.Client.DisplayName)
		assert.False(t, response.Client.Enabled)
		assert.True(t, response.Client.ConsentRequired)
		assert.False(t, response.Client.RememberConsent)
		assert.Empty(t, response.Client.TokenEndpointAuthMethod)
		assert.Equal(t, string(record.ACRLevel2Mandatory), response.Client.DefaultACRLevel)
		assert.False(t, response.Client.AuthorizationCodeEnabled)
		assert.False(t, response.Client.ClientCredentialsEnabled)
		require.NotNil(t, response.Client.PKCERequired)
		assert.True(t, *response.Client.PKCERequired)
		require.NotNil(t, response.Client.ImplicitGrantEnabled)
		assert.True(t, *response.Client.ImplicitGrantEnabled)
		require.NotNil(t, response.Client.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *response.Client.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 900, response.Client.TokenExpirationInSeconds)
		require.NotNil(t, response.Client.BrandID)
		assert.Equal(t, int64(42), *response.Client.BrandID)
		assert.True(t, response.Client.DPoPBoundAccessTokens)
		assert.Equal(t, "https://newer.example/logout", response.Client.BackchannelLogoutURI)
		assert.True(t, response.Client.BackchannelLogoutSessionRequired)
		assert.True(t, response.Client.AdministrativeScopesAllowed)
		assert.True(t, response.Client.CreatedViaDCR)
		require.NotNil(t, response.Client.UpdatedAt)
		assert.True(t, updatedAt.Equal(*response.Client.UpdatedAt))

		// Loaded snapshot was not mutated.
		assert.Equal(t, "stale desc", loaded.Description)
		assert.False(t, loaded.IsPublic)

		require.Len(t, *records, 2)
		assert.Equal(t, audit.EventRevokedClientGrants, (*records)[0].event)
		assert.Equal(t, int64(3), (*records)[0].details["revoked_code_count"])
		assert.Equal(t, audit.EventUpdatedClientAuthentication, (*records)[1].event)
		database.AssertExpectations(t)
	})

	t.Run("already-public save preserves locked settings, non-overridden flows, tokens and rememberConsent while enforcing public invariants", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := staleLoaded(true, false)
		locked := &record.Client{
			ID:                                      7,
			CreatedAt:                               sql.NullTime{Time: createdAt, Valid: true},
			ClientIdentifier:                        "public-renamed",
			IsPublic:                                true,
			ClientSecretEncrypted:                   []byte("stray-secret"),
			Description:                             "newer public desc",
			DisplayName:                             "Newer Public App",
			Enabled:                                 false,
			ConsentRequired:                         true,
			RememberConsent:                         true,
			DefaultACRLevel:                         record.ACRLevel2Optional,
			AuthorizationCodeEnabled:                false,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            nil,
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: nil,
			TokenExpirationInSeconds:                1200,
			RefreshTokenOfflineIdleTimeoutInSeconds: 2400,
			RefreshTokenOfflineMaxLifetimeInSeconds: 9600,
			IncludeOpenIDConnectClaimsInAccessToken: "on",
			IncludeOpenIDConnectClaimsInIDToken:     "on",
			BrandID:                                 sql.NullInt64{Int64: 99, Valid: true},
			DPoPBoundAccessTokens:                   true,
			TokenEndpointAuthMethod:                 "",
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(false, nil).Once()
		database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{IsPublic: true}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNotAttemptedOnClientDatabase(t, database, "RevokeCodesByClientID", "GetRefreshTokensByClientID")

		// Public mode, secret cleared and public invariants enforced even when already public.
		assert.True(t, written.IsPublic)
		assert.Nil(t, written.ClientSecretEncrypted)
		assert.False(t, written.ClientCredentialsEnabled)
		require.NotNil(t, written.PKCERequired)
		assert.True(t, *written.PKCERequired)

		// Locked edits and public client's RememberConsent survive.
		assert.Equal(t, "newer public desc", written.Description)
		assert.Equal(t, "Newer Public App", written.DisplayName)
		assert.False(t, written.Enabled)
		assert.True(t, written.ConsentRequired)
		assert.Equal(t, record.ACRLevel2Optional, written.DefaultACRLevel)
		assert.False(t, written.AuthorizationCodeEnabled)
		require.NotNil(t, written.ImplicitGrantEnabled)
		assert.True(t, *written.ImplicitGrantEnabled)
		assert.Nil(t, written.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 1200, written.TokenExpirationInSeconds)
		assert.Equal(t, 2400, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 9600, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "on", written.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "on", written.IncludeOpenIDConnectClaimsInIDToken)

		assertNoClientSecretInJSON(t, rr.Body.Bytes())
		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.Equal(t, "public-renamed", response.Client.ClientIdentifier)
		assert.Equal(t, "newer public desc", response.Client.Description)
		assert.True(t, response.Client.RememberConsent)
		assert.True(t, response.Client.IsPublic)
		assert.False(t, response.Client.ClientCredentialsEnabled)
		require.NotNil(t, response.Client.PKCERequired)
		assert.True(t, *response.Client.PKCERequired)
		require.NotNil(t, response.Client.BrandID)
		assert.Equal(t, int64(99), *response.Client.BrandID)
		assert.True(t, response.Client.DPoPBoundAccessTokens)

		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventUpdatedClientAuthentication, (*records)[0].event)
		database.AssertExpectations(t)
	})

	t.Run("confidential save sets new secret and remembers consent while preserving locked settings, flows, tokens and reply-only fields", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := staleLoaded(true, false)
		locked := &record.Client{
			ID:                                      7,
			CreatedAt:                               sql.NullTime{Time: createdAt, Valid: true},
			ClientIdentifier:                        "confidential-renamed",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("older-secret"),
			Description:                             "newer confidential desc",
			WebsiteURL:                              "https://conf.example",
			PrivacyPolicyURL:                        "https://conf.example/privacy",
			TermsOfServiceURL:                       "https://conf.example/terms",
			DisplayName:                             "Newer Conf App",
			Enabled:                                 false,
			ConsentRequired:                         true,
			RememberConsent:                         false,
			ShowLogo:                                true,
			ShowDisplayName:                         true,
			ShowDescription:                         true,
			ShowWebsiteURL:                          true,
			DefaultACRLevel:                         record.ACRLevel2Mandatory,
			AllowRememberedBrowser:                  true,
			AuthorizationCodeEnabled:                false,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(false),
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
			TokenExpirationInSeconds:                600,
			RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
			RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
			IncludeOpenIDConnectClaimsInAccessToken: "on",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
			BrandID:                                 sql.NullInt64{Int64: 55, Valid: true},
			DPoPBoundAccessTokens:                   true,
			BackchannelLogoutURI:                    "https://conf.example/logout",
			BackchannelLogoutSessionRequired:        true,
			AdministrativeScopesAllowed:             true,
			CreatedViaDCR:                           true,
			TokenEndpointAuthMethod:                 "client_secret_basic",
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
		database.On("SetClientRememberConsent", mock.Anything, clientUpdateTx, int64(7), true).Return(nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		records := recordLoggedEvents(auditLogger)

		newSecret := strings.Repeat("Xy9", 20)
		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{
				IsPublic:     false,
				ClientSecret: newSecret,
			}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Confidential mode, new encrypted secret, RememberConsent on, and locked flows preserved untouched.
		assert.False(t, written.IsPublic)
		decrypted, err := testDataCipher.Decrypt(written.ClientSecretEncrypted)
		require.NoError(t, err)
		assert.Equal(t, newSecret, decrypted)
		assert.True(t, written.RememberConsent)
		assert.Equal(t, "newer confidential desc", written.Description)
		assert.Equal(t, "https://conf.example", written.WebsiteURL)
		assert.Equal(t, "https://conf.example/privacy", written.PrivacyPolicyURL)
		assert.Equal(t, "https://conf.example/terms", written.TermsOfServiceURL)
		assert.Equal(t, "Newer Conf App", written.DisplayName)
		assert.False(t, written.Enabled)
		assert.True(t, written.ConsentRequired)
		assert.True(t, written.ShowLogo)
		assert.True(t, written.ShowDisplayName)
		assert.True(t, written.ShowDescription)
		assert.True(t, written.ShowWebsiteURL)
		assert.Equal(t, record.ACRLevel2Mandatory, written.DefaultACRLevel)
		assert.True(t, written.AllowRememberedBrowser, "authentication save must preserve the locked row's allowRememberedBrowser")
		assert.False(t, written.AuthorizationCodeEnabled)
		assert.True(t, written.ClientCredentialsEnabled)
		require.NotNil(t, written.PKCERequired)
		assert.False(t, *written.PKCERequired)
		require.NotNil(t, written.ImplicitGrantEnabled)
		assert.True(t, *written.ImplicitGrantEnabled)
		require.NotNil(t, written.ResourceOwnerPasswordCredentialsEnabled)
		assert.True(t, *written.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 600, written.TokenExpirationInSeconds)
		assert.Equal(t, 3600, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 86400, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "on", written.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "default", written.IncludeOpenIDConnectClaimsInIDToken)

		assertNoClientSecretInJSON(t, rr.Body.Bytes())
		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.False(t, response.Client.IsPublic)
		assert.True(t, response.Client.RememberConsent)
		assert.Equal(t, "confidential-renamed", response.Client.ClientIdentifier)
		assert.Equal(t, "newer confidential desc", response.Client.Description)
		assert.Equal(t, "client_secret_basic", response.Client.TokenEndpointAuthMethod)
		assert.False(t, response.Client.AuthorizationCodeEnabled)
		assert.True(t, response.Client.ClientCredentialsEnabled)
		require.NotNil(t, response.Client.PKCERequired)
		assert.False(t, *response.Client.PKCERequired)
		assert.Equal(t, 600, response.Client.TokenExpirationInSeconds)
		require.NotNil(t, response.Client.BrandID)
		assert.Equal(t, int64(55), *response.Client.BrandID)
		assert.True(t, response.Client.DPoPBoundAccessTokens)
		assert.Equal(t, "https://conf.example/logout", response.Client.BackchannelLogoutURI)
		assert.True(t, response.Client.BackchannelLogoutSessionRequired)
		assert.True(t, response.Client.AdministrativeScopesAllowed)
		assert.True(t, response.Client.CreatedViaDCR)
		require.NotNil(t, response.Client.UpdatedAt)
		assert.True(t, updatedAt.Equal(*response.Client.UpdatedAt))

		assert.Equal(t, "stale desc", loaded.Description)
		assert.True(t, loaded.IsPublic)

		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventUpdatedClientAuthentication, (*records)[0].event)
		database.AssertExpectations(t)
	})

	t.Run("granular caller public save rechecks ceiling under lock and builds from post-transition locked row", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := staleLoaded(false, true)
		preTransitionLocked := &record.Client{
			ID:                       7,
			ClientIdentifier:         "granular-client",
			IsPublic:                 false,
			ClientSecretEncrypted:    []byte("locked-secret"),
			Description:              "newer granular desc",
			RememberConsent:          true,
			TokenEndpointAuthMethod:  "client_secret_post",
			AuthorizationCodeEnabled: false,
			ClientCredentialsEnabled: true,
			PKCERequired:             boolPtr(false),
			TokenExpirationInSeconds: 750,
		}
		postTransitionLocked := &record.Client{
			ID:                       7,
			ClientIdentifier:         "granular-client",
			IsPublic:                 true,
			ClientSecretEncrypted:    []byte("locked-secret"),
			Description:              "newer granular desc",
			RememberConsent:          false,
			TokenEndpointAuthMethod:  "",
			AuthorizationCodeEnabled: false,
			ClientCredentialsEnabled: true,
			PKCERequired:             boolPtr(false),
			TokenExpirationInSeconds: 750,
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		expectClientOrdinaryBeforeTx(database, 7, false)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(preTransitionLocked, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, clientUpdateTx, int64(7)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, clientUpdateTx, int64(7)).Return([]record.ClientGroup{}, nil).Once()
		database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(true, nil).Once()
		database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(postTransitionLocked, nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		database.On("RevokeCodesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(int64(0), nil).Once()
		database.On("GetRefreshTokensByClientID", mock.Anything, clientUpdateTx, int64(7)).
			Return([]*record.RefreshToken{}, nil).Once()
		stubClientResponseLoads(database)
		records := recordLoggedEvents(auditLogger)

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/authentication", `{"isPublic":true}`, granularScopeOfClients)
		r = withPathValue(r, "id", "7")
		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Less(t, callIndex(t, database, "AcquireManagePermissionRow"), callIndex(t, database, "AcquireClientRow"))
		assert.Less(t, callIndex(t, database, "SetClientPublic"), lastCallIndex(t, database, "GetClientByID"))
		assert.Less(t, lastCallIndex(t, database, "GetClientByID"), callIndex(t, database, "UpdateClient"))
		assert.Equal(t, "newer granular desc", written.Description)
		assert.Equal(t, 750, written.TokenExpirationInSeconds)
		assert.False(t, written.AuthorizationCodeEnabled)
		assert.False(t, written.ClientCredentialsEnabled)
		require.NotNil(t, written.PKCERequired)
		assert.True(t, *written.PKCERequired)
		assert.Nil(t, written.ClientSecretEncrypted)

		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		assert.False(t, response.Client.RememberConsent)
		assert.Empty(t, response.Client.TokenEndpointAuthMethod)
		assert.Equal(t, "newer granular desc", response.Client.Description)
		require.Len(t, *records, 2)
		database.AssertExpectations(t)
	})

	t.Run("missing locked client row rolls back without updating or auditing", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name    string
			request api.UpdateClientAuthenticationRequest
			expect  func(database *datamocks.Database)
		}{
			{
				name:    "public save",
				request: api.UpdateClientAuthenticationRequest{IsPublic: true},
				expect: func(database *datamocks.Database) {
					database.On("SetClientPublic", mock.Anything, clientUpdateTx, int64(7)).Return(false, nil).Once()
					database.On("DeleteClientIntrospectionResourcesByClientID", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
					database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(nil, nil).Once()
				},
			},
			{
				name:    "confidential save",
				request: api.UpdateClientAuthenticationRequest{IsPublic: false, ClientSecret: strings.Repeat("Ab3", 20)},
				expect: func(database *datamocks.Database) {
					database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
					database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(nil, nil).Once()
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
					Return(staleLoaded(false, true), nil).Once()
				stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
				tc.expect(database)

				rr := httptest.NewRecorder()
				HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
					ServeHTTP(rr, authenticationPutRequest(t, "7", tc.request))

				assert.Equal(t, http.StatusInternalServerError, rr.Code)
				require.EqualError(t, stub.BodyErr, "client no longer exists")
				assertNotAttemptedOnClientDatabase(t, database, "UpdateClient", "SetClientRememberConsent",
					"RevokeCodesByClientID", "GetRefreshTokensByClientID")
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})
}

// TestHandleClientAuthenticationPut_AnswersTheTimestampOfItsLastWrite mirrors
// TestHandleClientUpdatePut_AnswersTheTimestampOfItsLastWrite: confidential Authentication writes
// SetClientRememberConsent before UpdateClient so UpdateClient is the last write setting
// updated_at and the reply carries the timestamp supplied to that final write (with storage
// subject to database precision, #1157 decision 6).
func TestHandleClientAuthenticationPut_AnswersTheTimestampOfItsLastWrite(t *testing.T) {
	t.Parallel()

	t.Run("consent precedes UpdateClient and response carries final timestamp", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		t0 := time.Date(2026, 11, 18, 11, 0, 0, 0, time.UTC)
		written := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
			Return(&record.Client{ID: 7, ClientIdentifier: "app", IsPublic: true, RememberConsent: false, UpdatedAt: sql.NullTime{Time: t0, Valid: true}}, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
			Return(&record.Client{ID: 7, ClientIdentifier: "app", IsPublic: true, RememberConsent: false, UpdatedAt: sql.NullTime{Time: t0, Valid: true}}, nil).Once()
		database.On("SetClientRememberConsent", mock.Anything, clientUpdateTx, int64(7), true).Return(nil).Once()
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.Client).UpdatedAt = sql.NullTime{Time: written, Valid: true}
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAuthentication, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{
				IsPublic:     false,
				ClientSecret: strings.Repeat("Ab3", 20),
			}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var response api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
		require.NotNil(t, response.Client.UpdatedAt)
		assert.True(t, written.Equal(*response.Client.UpdatedAt), "the answer carries the whole-row save's updated_at")
		assert.True(t, response.Client.RememberConsent)

		assert.Less(t, callIndex(t, database, "AcquireClientRow"), lastCallIndex(t, database, "GetClientByID"))
		assert.Less(t, lastCallIndex(t, database, "GetClientByID"), callIndex(t, database, "SetClientRememberConsent"))
		assert.Less(t, callIndex(t, database, "SetClientRememberConsent"), callIndex(t, database, "UpdateClient"))
		database.AssertExpectations(t)
	})

	t.Run("failed SetClientRememberConsent rolls back before UpdateClient", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
			Return(&record.Client{ID: 7, ClientIdentifier: "app", IsPublic: true}, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
			Return(&record.Client{ID: 7, ClientIdentifier: "app", IsPublic: true}, nil).Once()
		database.On("SetClientRememberConsent", mock.Anything, clientUpdateTx, int64(7), true).
			Return(errors.New("consent write failed")).Once()

		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(database, auditLogger, testDataCipher).
			ServeHTTP(rr, authenticationPutRequest(t, "7", api.UpdateClientAuthenticationRequest{
				IsPublic:     false,
				ClientSecret: strings.Repeat("Ab3", 20),
			}))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		require.EqualError(t, stub.BodyErr, "consent write failed")
		assertNotAttemptedOnClientDatabase(t, database, "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

// TestClientSectionSaves_PreserveUnownedLockedFields verifies that general settings, OAuth2 flows,
// and tokens each apply only their own validated inputs onto the client row locked inside their
// transaction, preserving newer edits in other sections and reply-only fields in both the write
// and JSON response (#1157).
func TestClientSectionSaves_PreserveUnownedLockedFields(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	createdAt := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2026, 11, 5, 14, 30, 0, 0, time.UTC)

	t.Run("general settings preserves locked flows, tokens, auth and reply-only fields and applies explicit clears", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := &record.Client{
			ID:                                      7,
			CreatedAt:                               sql.NullTime{Time: createdAt, Valid: true},
			ClientIdentifier:                        "app-client",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("stale-secret"),
			Description:                             "stale desc",
			WebsiteURL:                              "https://stale.example",
			PrivacyPolicyURL:                        "https://stale.example/privacy",
			TermsOfServiceURL:                       "https://stale.example/terms",
			DisplayName:                             "Stale App",
			Enabled:                                 true,
			ConsentRequired:                         true,
			RememberConsent:                         true,
			ShowLogo:                                true,
			ShowDisplayName:                         true,
			ShowDescription:                         true,
			ShowWebsiteURL:                          true,
			DefaultACRLevel:                         record.ACRLevel1,
			AllowRememberedBrowser:                  false,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(false),
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
			TokenExpirationInSeconds:                100,
			RefreshTokenOfflineIdleTimeoutInSeconds: 200,
			RefreshTokenOfflineMaxLifetimeInSeconds: 300,
			IncludeOpenIDConnectClaimsInAccessToken: "on",
			IncludeOpenIDConnectClaimsInIDToken:     "on",
			BrandID:                                 sql.NullInt64{Int64: 10, Valid: true},
			DPoPBoundAccessTokens:                   false,
			BackchannelLogoutURI:                    "https://stale.example/logout",
			BackchannelLogoutSessionRequired:        false,
			AdministrativeScopesAllowed:             false,
			TokenEndpointAuthMethod:                 "client_secret_post",
		}
		locked := &record.Client{
			ID:                                      7,
			CreatedAt:                               sql.NullTime{Time: createdAt, Valid: true},
			ClientIdentifier:                        "app-client",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("locked-secret"),
			Description:                             "other desc",
			WebsiteURL:                              "https://other.example",
			PrivacyPolicyURL:                        "https://other.example/privacy",
			TermsOfServiceURL:                       "https://other.example/terms",
			DisplayName:                             "Other App",
			Enabled:                                 true,
			ConsentRequired:                         true,
			RememberConsent:                         true,
			ShowLogo:                                true,
			ShowDisplayName:                         true,
			ShowDescription:                         true,
			ShowWebsiteURL:                          true,
			DefaultACRLevel:                         record.ACRLevel2Optional,
			AllowRememberedBrowser:                  true,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                false,
			PKCERequired:                            nil,
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: nil,
			TokenExpirationInSeconds:                900,
			RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: "off",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
			BrandID:                                 sql.NullInt64{Int64: 42, Valid: true},
			DPoPBoundAccessTokens:                   true,
			BackchannelLogoutURI:                    "https://locked.example/logout",
			BackchannelLogoutSessionRequired:        true,
			AdministrativeScopesAllowed:             true,
			TokenEndpointAuthMethod:                 "client_secret_basic",
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
		database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "app-client").Return(false, nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

		body := withExpectedClientSettingsJSON(`{
			"clientIdentifier":"app-client",
			"description":"",
			"websiteUrl":"",
			"privacyPolicyUrl":"",
			"termsOfServiceUrl":"",
			"displayName":"",
			"enabled":false,
			"consentRequired":false,
			"showLogo":false,
			"showDisplayName":false,
			"showDescription":false,
			"showWebsiteUrl":false,
			"defaultAcrLevel":"urn:goiabada:level2_mandatory"
		}`, locked)
		r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
		r = withPathValue(r, "id", "7")
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Owned fields updated (including explicit clears).
		assert.Empty(t, written.Description)
		assert.Empty(t, written.WebsiteURL)
		assert.Empty(t, written.PrivacyPolicyURL)
		assert.Empty(t, written.TermsOfServiceURL)
		assert.Empty(t, written.DisplayName)
		assert.False(t, written.Enabled)
		assert.False(t, written.ConsentRequired)
		assert.False(t, written.ShowLogo)
		assert.False(t, written.ShowDisplayName)
		assert.False(t, written.ShowDescription)
		assert.False(t, written.ShowWebsiteURL)
		assert.Equal(t, record.ACRLevel2Mandatory, written.DefaultACRLevel)
		assert.True(t, written.AllowRememberedBrowser, "omitted allowRememberedBrowser must preserve the locked row's value")

		// Unowned flows, tokens and authentication preserved from the locked row.
		assert.Equal(t, []byte("locked-secret"), written.ClientSecretEncrypted)
		assert.True(t, written.AuthorizationCodeEnabled)
		assert.False(t, written.ClientCredentialsEnabled)
		assert.Nil(t, written.PKCERequired)
		require.NotNil(t, written.ImplicitGrantEnabled)
		assert.False(t, *written.ImplicitGrantEnabled)
		assert.Nil(t, written.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 900, written.TokenExpirationInSeconds)
		assert.Equal(t, 1800, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 7200, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "off", written.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "default", written.IncludeOpenIDConnectClaimsInIDToken)

		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Empty(t, resp.Client.Description)
		assert.Empty(t, resp.Client.WebsiteURL)
		assert.False(t, resp.Client.Enabled)
		assert.Equal(t, "urn:goiabada:level2_mandatory", resp.Client.DefaultACRLevel)
		assert.True(t, resp.Client.AuthorizationCodeEnabled)
		assert.False(t, resp.Client.ClientCredentialsEnabled)
		assert.Nil(t, resp.Client.PKCERequired)
		require.NotNil(t, resp.Client.ImplicitGrantEnabled)
		assert.False(t, *resp.Client.ImplicitGrantEnabled)
		assert.Nil(t, resp.Client.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 900, resp.Client.TokenExpirationInSeconds)
		assert.Equal(t, 1800, resp.Client.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 7200, resp.Client.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "off", resp.Client.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "default", resp.Client.IncludeOpenIDConnectClaimsInIDToken)
		require.NotNil(t, resp.Client.BrandID)
		assert.Equal(t, int64(42), *resp.Client.BrandID)
		assert.True(t, resp.Client.DPoPBoundAccessTokens)
		assert.Equal(t, "https://locked.example/logout", resp.Client.BackchannelLogoutURI)
		assert.True(t, resp.Client.BackchannelLogoutSessionRequired)
		assert.True(t, resp.Client.AdministrativeScopesAllowed)
		assert.Equal(t, "client_secret_basic", resp.Client.TokenEndpointAuthMethod)
		var rawResp struct {
			Client map[string]any `json:"client"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &rawResp))
		assert.Equal(t, true, rawResp.Client["allowRememberedBrowser"])
		database.AssertExpectations(t)
	})

	t.Run("oauth2 flows preserves locked settings, tokens, auth and reply-only fields and applies false/inherited overrides", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := &record.Client{
			ID:                                      7,
			ClientIdentifier:                        "stale-id",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("stale-secret"),
			Description:                             "stale desc",
			DisplayName:                             "Stale App",
			WebsiteURL:                              "https://stale.example",
			Enabled:                                 true,
			ConsentRequired:                         false,
			DefaultACRLevel:                         record.ACRLevel1,
			AllowRememberedBrowser:                  false,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(true),
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
			TokenExpirationInSeconds:                100,
			RefreshTokenOfflineIdleTimeoutInSeconds: 200,
			RefreshTokenOfflineMaxLifetimeInSeconds: 300,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
			BrandID:                                 sql.NullInt64{Int64: 11, Valid: true},
			DPoPBoundAccessTokens:                   false,
		}
		locked := &record.Client{
			ID:                                      7,
			ClientIdentifier:                        "locked-id",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("locked-secret"),
			Description:                             "locked desc",
			DisplayName:                             "Locked App",
			WebsiteURL:                              "https://locked.example",
			PrivacyPolicyURL:                        "https://locked.example/privacy",
			TermsOfServiceURL:                       "https://locked.example/terms",
			Enabled:                                 false,
			ConsentRequired:                         true,
			RememberConsent:                         true,
			ShowLogo:                                true,
			ShowDisplayName:                         true,
			ShowDescription:                         true,
			ShowWebsiteURL:                          true,
			DefaultACRLevel:                         record.ACRLevel2Mandatory,
			AllowRememberedBrowser:                  true,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(true),
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
			TokenExpirationInSeconds:                600,
			RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
			RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
			IncludeOpenIDConnectClaimsInAccessToken: "on",
			IncludeOpenIDConnectClaimsInIDToken:     "off",
			BrandID:                                 sql.NullInt64{Int64: 55, Valid: true},
			DPoPBoundAccessTokens:                   true,
			BackchannelLogoutURI:                    "https://locked.example/bcl",
			BackchannelLogoutSessionRequired:        true,
			AdministrativeScopesAllowed:             true,
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientOAuth2Flows, mock.Anything).Return().Once()

		body := `{
			"authorizationCodeEnabled":false,
			"clientCredentialsEnabled":false,
			"pkceRequired":null,
			"implicitGrantEnabled":false,
			"resourceOwnerPasswordCredentialsEnabled":null
		}`
		r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7/oauth2-flows", strings.NewReader(body))
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
		r = withPathValue(r, "id", "7")
		rr := httptest.NewRecorder()
		HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Owned flow fields applied (including false and inherited nil overrides).
		assert.False(t, written.AuthorizationCodeEnabled)
		assert.False(t, written.ClientCredentialsEnabled)
		assert.Nil(t, written.PKCERequired)
		require.NotNil(t, written.ImplicitGrantEnabled)
		assert.False(t, *written.ImplicitGrantEnabled)
		assert.Nil(t, written.ResourceOwnerPasswordCredentialsEnabled)

		// Unowned settings (including default ACR preserved when auth code is turned off), tokens, and auth preserved.
		assert.Equal(t, "locked-id", written.ClientIdentifier)
		assert.Equal(t, []byte("locked-secret"), written.ClientSecretEncrypted)
		assert.Equal(t, "locked desc", written.Description)
		assert.Equal(t, "Locked App", written.DisplayName)
		assert.Equal(t, "https://locked.example", written.WebsiteURL)
		assert.Equal(t, "https://locked.example/privacy", written.PrivacyPolicyURL)
		assert.Equal(t, "https://locked.example/terms", written.TermsOfServiceURL)
		assert.False(t, written.Enabled)
		assert.True(t, written.ConsentRequired)
		assert.True(t, written.ShowLogo)
		assert.True(t, written.ShowDisplayName)
		assert.True(t, written.ShowDescription)
		assert.True(t, written.ShowWebsiteURL)
		assert.Equal(t, record.ACRLevel2Mandatory, written.DefaultACRLevel)
		assert.True(t, written.AllowRememberedBrowser, "oauth2 flows save must preserve the locked row's allowRememberedBrowser")
		assert.Equal(t, 600, written.TokenExpirationInSeconds)
		assert.Equal(t, 3600, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 86400, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "on", written.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "off", written.IncludeOpenIDConnectClaimsInIDToken)

		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "locked-id", resp.Client.ClientIdentifier)
		assert.Equal(t, "locked desc", resp.Client.Description)
		assert.Equal(t, "urn:goiabada:level2_mandatory", resp.Client.DefaultACRLevel)
		assert.False(t, resp.Client.AuthorizationCodeEnabled)
		assert.False(t, resp.Client.ClientCredentialsEnabled)
		assert.Nil(t, resp.Client.PKCERequired)
		require.NotNil(t, resp.Client.ImplicitGrantEnabled)
		assert.False(t, *resp.Client.ImplicitGrantEnabled)
		assert.Nil(t, resp.Client.ResourceOwnerPasswordCredentialsEnabled)
		assert.Equal(t, 600, resp.Client.TokenExpirationInSeconds)
		require.NotNil(t, resp.Client.BrandID)
		assert.Equal(t, int64(55), *resp.Client.BrandID)
		assert.True(t, resp.Client.DPoPBoundAccessTokens)
		assert.Equal(t, "https://locked.example/bcl", resp.Client.BackchannelLogoutURI)
		assert.True(t, resp.Client.BackchannelLogoutSessionRequired)
		assert.True(t, resp.Client.AdministrativeScopesAllowed)
		var rawResp struct {
			Client map[string]any `json:"client"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &rawResp))
		assert.Equal(t, true, rawResp.Client["allowRememberedBrowser"])
		database.AssertExpectations(t)
	})

	t.Run("tokens preserves locked settings, flows, auth and reply-only fields and applies zero inherited durations", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		loaded := &record.Client{
			ID:                                      7,
			ClientIdentifier:                        "stale-id",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("stale-secret"),
			Description:                             "stale desc",
			Enabled:                                 true,
			ConsentRequired:                         false,
			DefaultACRLevel:                         record.ACRLevel1,
			AuthorizationCodeEnabled:                false,
			ClientCredentialsEnabled:                true,
			PKCERequired:                            boolPtr(false),
			ImplicitGrantEnabled:                    boolPtr(false),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(true),
			TokenExpirationInSeconds:                900,
			RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
			BrandID:                                 sql.NullInt64{Int64: 12, Valid: true},
			DPoPBoundAccessTokens:                   false,
		}
		locked := &record.Client{
			ID:                                      7,
			ClientIdentifier:                        "locked-id",
			IsPublic:                                false,
			ClientSecretEncrypted:                   []byte("locked-secret"),
			Description:                             "locked desc",
			DisplayName:                             "Locked App",
			Enabled:                                 false,
			ConsentRequired:                         true,
			RememberConsent:                         true,
			ShowLogo:                                true,
			DefaultACRLevel:                         record.ACRLevel2Mandatory,
			AllowRememberedBrowser:                  true,
			AuthorizationCodeEnabled:                true,
			ClientCredentialsEnabled:                false,
			PKCERequired:                            nil,
			ImplicitGrantEnabled:                    boolPtr(true),
			ResourceOwnerPasswordCredentialsEnabled: boolPtr(false),
			TokenExpirationInSeconds:                900,
			RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
			RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
			BrandID:                                 sql.NullInt64{Int64: 77, Valid: true},
			DPoPBoundAccessTokens:                   true,
			BackchannelLogoutURI:                    "https://locked.example/bcl",
			BackchannelLogoutSessionRequired:        true,
		}

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(locked, nil).Once()
		var written record.Client
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				c := args.Get(2).(*record.Client)
				c.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				written = *c
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientTokens, mock.Anything).Return().Once()

		body := `{
			"tokenExpirationInSeconds":0,
			"refreshTokenOfflineIdleTimeoutInSeconds":0,
			"refreshTokenOfflineMaxLifetimeInSeconds":0,
			"includeOpenIDConnectClaimsInAccessToken":"off",
			"includeOpenIDConnectClaimsInIdToken":"on"
		}`
		r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7/tokens", strings.NewReader(body))
		r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
		r = withPathValue(r, "id", "7")
		rr := httptest.NewRecorder()
		HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		// Owned token fields updated (including zero inherited durations).
		assert.Equal(t, 0, written.TokenExpirationInSeconds)
		assert.Equal(t, 0, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 0, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "off", written.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "on", written.IncludeOpenIDConnectClaimsInIDToken)

		// Unowned settings, flows and auth preserved from the locked row.
		assert.Equal(t, "locked-id", written.ClientIdentifier)
		assert.Equal(t, []byte("locked-secret"), written.ClientSecretEncrypted)
		assert.Equal(t, "locked desc", written.Description)
		assert.Equal(t, "Locked App", written.DisplayName)
		assert.False(t, written.Enabled)
		assert.True(t, written.ConsentRequired)
		assert.True(t, written.ShowLogo)
		assert.Equal(t, record.ACRLevel2Mandatory, written.DefaultACRLevel)
		assert.True(t, written.AllowRememberedBrowser, "tokens save must preserve the locked row's allowRememberedBrowser")
		assert.True(t, written.AuthorizationCodeEnabled)
		assert.False(t, written.ClientCredentialsEnabled)
		assert.Nil(t, written.PKCERequired)
		require.NotNil(t, written.ImplicitGrantEnabled)
		assert.True(t, *written.ImplicitGrantEnabled)
		require.NotNil(t, written.ResourceOwnerPasswordCredentialsEnabled)
		assert.False(t, *written.ResourceOwnerPasswordCredentialsEnabled)

		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "locked-id", resp.Client.ClientIdentifier)
		assert.Equal(t, "locked desc", resp.Client.Description)
		assert.False(t, resp.Client.Enabled)
		assert.True(t, resp.Client.AuthorizationCodeEnabled)
		assert.False(t, resp.Client.ClientCredentialsEnabled)
		assert.Nil(t, resp.Client.PKCERequired)
		assert.Equal(t, 0, resp.Client.TokenExpirationInSeconds)
		assert.Equal(t, 0, resp.Client.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 0, resp.Client.RefreshTokenOfflineMaxLifetimeInSeconds)
		assert.Equal(t, "off", resp.Client.IncludeOpenIDConnectClaimsInAccessToken)
		assert.Equal(t, "on", resp.Client.IncludeOpenIDConnectClaimsInIDToken)
		require.NotNil(t, resp.Client.BrandID)
		assert.Equal(t, int64(77), *resp.Client.BrandID)
		assert.True(t, resp.Client.DPoPBoundAccessTokens)
		assert.Equal(t, "https://locked.example/bcl", resp.Client.BackchannelLogoutURI)
		assert.True(t, resp.Client.BackchannelLogoutSessionRequired)
		var rawResp struct {
			Client map[string]any `json:"client"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &rawResp))
		assert.Equal(t, true, rawResp.Client["allowRememberedBrowser"])
		database.AssertExpectations(t)
	})
}

// TestHandleClientTokensPut_RetryAfterPublicAttemptUsesSuccessfulLockedRow verifies that a
// deadlock retry on PUT /clients/{id}/tokens rebuilds from the successful attempt's locked row
// rather than keeping stale initial flows or attempt 1's forced public-client overrides (#1157).
func TestHandleClientTokensPut_RetryAfterPublicAttemptUsesSuccessfulLockedRow(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 11, 1, 10, 1, 0, 0, time.UTC)
	tLocked := time.Date(2026, 11, 1, 10, 1, 30, 0, time.UTC)
	t2 := time.Date(2026, 11, 1, 10, 2, 0, 0, time.UTC)

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	// Stale initial snapshot: confidential with client credentials on and PKCE explicitly optional.
	loaded := &record.Client{
		ID:                       7,
		ClientIdentifier:         "tokens-client",
		IsPublic:                 false,
		ClientSecretEncrypted:    []byte("loaded-secret"),
		Description:              "stale-desc",
		AuthorizationCodeEnabled: false,
		ClientCredentialsEnabled: true,
		PKCERequired:             boolPtr(false),
		UpdatedAt:                sql.NullTime{Time: t0, Valid: true},
	}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(loaded, nil).Once()

	firstTx := &sql.Tx{}
	secondTx := &sql.Tx{}
	require.NotSame(t, firstTx, secondTx)
	deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(
		func(_ context.Context, fn func(tx *sql.Tx) error) error {
			require.ErrorIs(t, fn(firstTx), deadlock)
			return fn(secondTx)
		}).Once()

	// Attempt 1 sees a public row (forcing PKCE on and client credentials off), then deadlocks.
	database.On("AcquireManagePermissionRow", mock.Anything, sameClientTx(firstTx)).Return(permManage, nil).Once()
	database.On("AcquireClientRow", mock.Anything, sameClientTx(firstTx), int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, sameClientTx(firstTx), int64(7)).
		Return(&record.Client{
			ID:                       7,
			ClientIdentifier:         "tokens-client",
			IsPublic:                 true,
			Description:              "attempt-1-desc",
			AuthorizationCodeEnabled: true,
			ClientCredentialsEnabled: false,
			PKCERequired:             boolPtr(true),
		}, nil).Once()
	var firstWritten record.Client
	database.On("UpdateClient", mock.Anything, sameClientTx(firstTx), mock.Anything).
		Run(func(args mock.Arguments) {
			c := args.Get(2).(*record.Client)
			c.UpdatedAt = sql.NullTime{Time: t1, Valid: true}
			firstWritten = *c
		}).Return(deadlock).Once()

	// Attempt 2 sees a confidential row with client credentials disabled and PKCE inherited (nil).
	attempt2Secret := []byte("attempt-2-secret")
	database.On("AcquireManagePermissionRow", mock.Anything, sameClientTx(secondTx)).Return(permManage, nil).Once()
	database.On("AcquireClientRow", mock.Anything, sameClientTx(secondTx), int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, sameClientTx(secondTx), int64(7)).
		Return(&record.Client{
			ID:                       7,
			ClientIdentifier:         "tokens-client",
			IsPublic:                 false,
			ClientSecretEncrypted:    attempt2Secret,
			Description:              "attempt-2-desc",
			AuthorizationCodeEnabled: true,
			ClientCredentialsEnabled: false,
			PKCERequired:             nil,
			BrandID:                  sql.NullInt64{Int64: 88, Valid: true},
			DPoPBoundAccessTokens:    true,
			UpdatedAt:                sql.NullTime{Time: tLocked, Valid: true},
		}, nil).Once()
	var secondEntryUpdatedAt sql.NullTime
	var secondWritten record.Client
	database.On("UpdateClient", mock.Anything, sameClientTx(secondTx), mock.Anything).
		Run(func(args mock.Arguments) {
			c := args.Get(2).(*record.Client)
			secondEntryUpdatedAt = c.UpdatedAt
			c.UpdatedAt = sql.NullTime{Time: t2, Valid: true}
			secondWritten = *c
		}).Return(nil).Once()

	stubClientResponseLoads(database)
	records := recordLoggedEvents(auditLogger)

	body := `{
		"tokenExpirationInSeconds":900,
		"refreshTokenOfflineIdleTimeoutInSeconds":1800,
		"refreshTokenOfflineMaxLifetimeInSeconds":7200,
		"includeOpenIDConnectClaimsInAccessToken":"on",
		"includeOpenIDConnectClaimsInIdToken":"off"
	}`
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7/tokens", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": "tokens-admin"})
	r = withPathValue(r, "id", "7")
	rr := httptest.NewRecorder()
	HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	// Attempt 1 observed the public row before aborting.
	assert.True(t, firstWritten.IsPublic)
	assert.False(t, firstWritten.ClientCredentialsEnabled)
	require.NotNil(t, firstWritten.PKCERequired)
	assert.True(t, *firstWritten.PKCERequired)

	// Attempt 2 wrote against its own locked confidential row (not loaded, not aborted attempt 1).
	assert.True(t, secondEntryUpdatedAt.Valid && tLocked.Equal(secondEntryUpdatedAt.Time),
		"attempt 2 must start from its own locked row timestamp, not attempt 1 or loaded")
	assert.False(t, secondWritten.IsPublic)
	assert.Equal(t, attempt2Secret, secondWritten.ClientSecretEncrypted)
	assert.Equal(t, "attempt-2-desc", secondWritten.Description)
	assert.True(t, secondWritten.AuthorizationCodeEnabled)
	assert.False(t, secondWritten.ClientCredentialsEnabled,
		"must keep locked row's disabled client credentials rather than stale loaded true")
	assert.Nil(t, secondWritten.PKCERequired,
		"must keep locked row's inherited PKCE rather than stale false or aborted public true")
	assert.Equal(t, 900, secondWritten.TokenExpirationInSeconds)
	assert.Equal(t, 1800, secondWritten.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, 7200, secondWritten.RefreshTokenOfflineMaxLifetimeInSeconds)
	assert.Equal(t, "on", secondWritten.IncludeOpenIDConnectClaimsInAccessToken)
	assert.Equal(t, "off", secondWritten.IncludeOpenIDConnectClaimsInIDToken)

	var resp api.UpdateClientResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.False(t, resp.Client.IsPublic)
	assert.Equal(t, "attempt-2-desc", resp.Client.Description)
	assert.True(t, resp.Client.AuthorizationCodeEnabled)
	assert.False(t, resp.Client.ClientCredentialsEnabled)
	assert.Nil(t, resp.Client.PKCERequired)
	assert.Equal(t, 900, resp.Client.TokenExpirationInSeconds)
	require.NotNil(t, resp.Client.BrandID)
	assert.Equal(t, int64(88), *resp.Client.BrandID)
	assert.True(t, resp.Client.DPoPBoundAccessTokens)
	require.NotNil(t, resp.Client.UpdatedAt)
	assert.True(t, t2.Equal(*resp.Client.UpdatedAt))

	require.Len(t, *records, 1, "committed tokens save audits once")
	assert.Equal(t, audit.EventUpdatedClientTokens, (*records)[0].event)
	database.AssertExpectations(t)
}

// TestHandleClientUpdatePut_DefaultACRRecheckedUnderLock verifies Decision 4: a nonblank
// defaultAcrLevel valid at load is rechecked against the locked row's AuthorizationCodeEnabled and
// refused with 400 handler.client.default_acr_not_applicable (rolling back without writing or
// renaming), while an omitted or whitespace-only defaultAcrLevel retains the locked row's level.
func TestHandleClientUpdatePut_DefaultACRRecheckedUnderLock(t *testing.T) {
	t.Parallel()

	t.Run("nonblank default ACR refused when authorization code switched off before lock, including proposed rename", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
			Return(&record.Client{
				ID:                       7,
				ClientIdentifier:         "old-name",
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel1,
			}, nil).Once()
		stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
			Return(&record.Client{
				ID:                       7,
				ClientIdentifier:         "old-name",
				AuthorizationCodeEnabled: false,
				DefaultACRLevel:          record.ACRLevel1,
			}, nil).Once()

		body := withExpectedClientSettingsJSON(`{"clientIdentifier":"new-name","description":"edited","enabled":true,"defaultAcrLevel":"urn:goiabada:level2_mandatory"}`,
			&record.Client{ID: 7, ClientIdentifier: "old-name", AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel1})
		r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
		r = withPathValue(r, "id", "7")
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		assert.Equal(t, "handler.client.default_acr_not_applicable", errorCodeOf(t, rr))
		require.Error(t, stub.BodyErr, "refusal must roll back the transaction")
		assertNotAttemptedOnClientDatabase(t, database,
			"GetClientByClientIdentifier", "GetResourceByResourceIdentifier",
			"SetClientIdentifier", "SetClientRememberConsent", "UpdateClient",
			"RevokeCodesByClientID", "GetRefreshTokensByClientID")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	retainCases := []struct {
		name               string
		lockedAuthCodeOn   bool
		defaultACRJSONPart string
	}{
		{
			name:               "omitted default ACR retains changed locked value when authorization code is off",
			lockedAuthCodeOn:   false,
			defaultACRJSONPart: "",
		},
		{
			name:               "whitespace-only default ACR retains changed locked value when authorization code is off",
			lockedAuthCodeOn:   false,
			defaultACRJSONPart: `,"defaultAcrLevel":"   "`,
		},
		{
			name:               "omitted default ACR retains changed locked value when authorization code is on",
			lockedAuthCodeOn:   true,
			defaultACRJSONPart: "",
		},
	}

	for _, tc := range retainCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
				Return(&record.Client{
					ID:                       7,
					ClientIdentifier:         "target-client",
					AuthorizationCodeEnabled: true,
					DefaultACRLevel:          record.ACRLevel1,
				}, nil).Once()
			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectAdministratorsLock(database, clientUpdateTx)
			database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
			locked := &record.Client{
				ID:                       7,
				ClientIdentifier:         "target-client",
				AuthorizationCodeEnabled: tc.lockedAuthCodeOn,
				DefaultACRLevel:          record.ACRLevel2Mandatory,
			}
			database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
				Return(locked, nil).Once()
			database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "target-client").Return(false, nil).Once()
			var written record.Client
			database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
				Run(func(args mock.Arguments) {
					written = *args.Get(2).(*record.Client)
				}).Return(nil).Once()
			stubClientResponseLoads(database)
			records := recordLoggedEvents(auditLogger)

			body := withExpectedClientSettingsJSON(`{"clientIdentifier":"target-client","description":"edited","enabled":true`+tc.defaultACRJSONPart+`}`, locked)
			r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7", strings.NewReader(body))
			r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
			r = withPathValue(r, "id", "7")
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, record.ACRLevel2Mandatory, written.DefaultACRLevel)
			assert.Equal(t, tc.lockedAuthCodeOn, written.AuthorizationCodeEnabled)

			var resp api.UpdateClientResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
			assert.Equal(t, "urn:goiabada:level2_mandatory", resp.Client.DefaultACRLevel)
			assert.Equal(t, tc.lockedAuthCodeOn, resp.Client.AuthorizationCodeEnabled)

			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventUpdatedClientSettings, (*records)[0].event)
			database.AssertExpectations(t)
		})
	}
}

// assertNotAttemptedOnClientDatabase fails naming the method, where the strict mock alone would
// fail naming an unexpected call.
//
// It reads the recorded calls rather than calling AssertNotCalled, because the method is named
// through a parameter here and AssertNotCalled matches on the name and the whole argument list at
// once: it was passing two matchers to methods that all take three, so it compared lists that
// could never be equal and passed at every call site whatever the handler did. Matching on the
// name alone is what this helper meant in the first place, and it is the one thing an argument
// list cannot express (#421).
func assertNotAttemptedOnClientDatabase(t *testing.T, database *datamocks.Database, methods ...string) {
	t.Helper()
	for _, method := range methods {
		for _, call := range database.Calls {
			if call.Method == method {
				t.Errorf("%s was called, and this path must not reach it", method)
			}
		}
	}
}

// callIndex reports the position of the first call to method in the mock's recorded order, so a
// test can assert that one call happened before another.
func callIndex(t *testing.T, database *datamocks.Database, method string) int {
	t.Helper()
	for i, call := range database.Calls {
		if call.Method == method {
			return i
		}
	}
	t.Fatalf("%s was never called", method)
	return -1
}

// lastCallIndex reports the position of the last call to method in the mock's recorded order.
func lastCallIndex(t *testing.T, database *datamocks.Database, method string) int {
	t.Helper()
	for i := len(database.Calls) - 1; i >= 0; i-- {
		if database.Calls[i].Method == method {
			return i
		}
	}
	t.Fatalf("%s was never called", method)
	return -1
}

// =============================================================================
// HandleClientWebOriginsPut
// =============================================================================

// webOriginsBody is the save's JSON body. A nil expected list is sent as null, which the save
// refuses; the absent-key case is written as a literal where it is tested.
func webOriginsBody(t *testing.T, wanted, expected []string) string {
	t.Helper()
	body, err := json.Marshal(api.UpdateClientWebOriginsRequest{WebOrigins: wanted, ExpectedWebOrigins: expected})
	require.NoError(t, err)
	return string(body)
}

// webOriginsPutRequest builds the PUT with its path value and body.
func webOriginsPutRequest(t *testing.T, id string, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/"+id+"/web-origins", strings.NewReader(body))
	// A manage token: the target ceiling reads nothing for it, and this file is about the save (#402).
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	return withPathValue(r, "id", id)
}

// expectWebOriginsClient registers the client read the save makes before it validates. The
// client's authorization code flow is off: the save has no flow gate, since a browser client of any
// flow needs a web origin, and a client with no redirect-based flow must still be saved (#250).
func expectWebOriginsClient(database *datamocks.Database) {
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, AuthorizationCodeEnabled: false}, nil).Once()
}

// expectStoredWebOrigins registers the administrators' lock, the client reload and the read of the
// stored list on the save's transaction, answering the rows given.
func expectStoredWebOrigins(database *datamocks.Database, rows ...record.WebOrigin) {
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, AuthorizationCodeEnabled: false}, nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).WebOrigins = append([]record.WebOrigin(nil), rows...)
		}).Return(nil).Once()
}

// The save is one transaction: it takes the administrators' lock first, reloads the client under
// it, reads the stored list on the transaction the writes use, compares it with the list the
// caller loaded, and replaces it by exactly replaceSet's plan, deletes then inserts, on that
// transaction, with no client row acquisition (#428, #1135). A wanted value is stored in its
// canonical form, the exact string a browser sends in an Origin header (#250). The audit event
// follows the commit.
func TestHandleClientWebOriginsPut_SavesTheExactPlanInOneTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)
	var order []string
	note := func(edge string) { order = append(order, edge) }
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
	expectStoredWebOrigins(database,
		record.WebOrigin{ID: 11, ClientID: 7, Origin: "https://old.example.com"},
		record.WebOrigin{ID: 12, ClientID: 7, Origin: "https://keep.example.com"},
	)
	var deleted []int64
	database.On("DeleteWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			deleted = append(deleted, args.Get(2).(int64))
			order = append(order, "delete")
		}).Return(nil).Once()
	var created []string
	database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			wo := args.Get(2).(*record.WebOrigin)
			assert.Equal(t, int64(7), wo.ClientID)
			created = append(created, wo.Origin)
			order = append(order, "insert")
		}).Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedWebOrigins, mock.Anything).
		Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()

	rr := httptest.NewRecorder()
	HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7",
		webOriginsBody(t,
			[]string{"https://keep.example.com", "  HTTPS://New.Example.com/  "},
			[]string{"https://old.example.com", "https://keep.example.com"})))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	assert.Equal(t, []int64{11}, deleted, "the removed origin, and nothing kept")
	assert.Equal(t, []string{"https://new.example.com"}, created, "the new origin, canonical, and nothing already stored")
	assert.Equal(t, []string{"begin", "delete", "insert", "commit", "audit"}, order)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow")
}

// A failure part way through commits nothing. Written autocommitted, as this save once was, a
// database error on the second of three writes left the first one committed, answered 500, and the
// administrator's list was neither what they sent nor what it was before; removing a compromised
// origin and adding its replacement in one save is exactly when that matters (#250). The body hands
// the driver's error to the helper, which is when the real one rolls back, and it stays reachable
// in the chain, so a real deadlock would be recognised and rerun rather than answered. The wrap
// names the origin being written, for the operator reading the one log record (#428).
func TestHandleClientWebOriginsPut_AFailedWriteCommitsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredWebOrigins(database, record.WebOrigin{ID: 11, ClientID: 7, Origin: "https://old.example.com"})
	database.On("DeleteWebOrigin", mock.Anything, clientUpdateTx, int64(11)).Return(nil).Once()
	diskFull := errors.New("the disk is full")
	database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).Return(diskFull).Once()

	rr := httptest.NewRecorder()
	HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7",
		webOriginsBody(t, []string{"https://a.example.com"}, []string{"https://old.example.com"})))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	require.ErrorIs(t, stub.BodyErr, diskFull, "the body hands the driver's error to the helper, which rolls back")
	assert.Contains(t, stub.BodyErr.Error(), "https://a.example.com")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// The stored list failing to read inside the transaction is one 500 under its own message, with no
// write and no audit, in both of the shapes where ignoring the error would pass for something else:
// a loaded list naming a stored row would then read as outdated and answer 409, and an empty loaded
// list with nothing wanted would answer 200 over a read that never happened (#428).
func TestHandleClientWebOriginsPut_AFailedLoadIsAnsweredAsALoadFailure(t *testing.T) {
	tests := []struct {
		name     string
		wanted   []string
		expected []string
	}{
		{name: "the loaded list names a stored row and nothing is wanted", wanted: []string{}, expected: []string{"https://a.example.com"}},
		{name: "the loaded list and the wanted list are both empty", wanted: []string{}, expected: []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectWebOriginsClient(database)
			stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectAdministratorsLock(database, clientUpdateTx)
			database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
				Return(&record.Client{ID: 7, AuthorizationCodeEnabled: false}, nil).Once()
			loadErr := errors.New("the read failed")
			database.On("ClientLoadWebOrigins", mock.Anything, clientUpdateTx, mock.Anything).Return(loadErr).Once()

			rr := httptest.NewRecorder()
			HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7",
				webOriginsBody(t, test.wanted, test.expected)))

			assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			// The step is named on the error rather than on the wire: it is carried out of the
			// transaction body so nothing is written from an attempt that might be rerun.
			require.ErrorIs(t, stub.BodyErr, loadErr)
			assert.Contains(t, stub.BodyErr.Error(), "database error loading client web origins before update")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "CreateWebOrigin", "DeleteWebOrigin")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A body aborted as a deadlock victim on its first attempt and rerun by the helper answers ONCE:
// one 200, one audit event, and no error response for the attempt that was thrown away. This is
// why every writeJSONError sits below RunInTransaction rather than inside the closure: an attempt
// that has already written a 500 cannot be rerun into a 200 (#301).
//
// The helper's loop is scripted here: the stub runs the body, checks the driver's error is still
// reachable through what the body returned, which is what the real classifier needs, and runs it
// again. The real loop, with a real deadlock, is the data tier's.
func TestHandleClientWebOriginsPut_ARerunAttemptAnswersOnce(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)

	deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
	attempts := 0
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
		for {
			attempts++
			err := fn(clientUpdateTx)
			if err == nil {
				return nil
			}
			require.ErrorIs(t, err, deadlock,
				"the body must hand the driver's error back in the chain, or the helper cannot tell a deadlock from a fault")
			require.Less(t, attempts, 3, "the second attempt was scripted to succeed")
		}
	}).Once()

	// Both attempts take the administrators' lock, reload the client, and read the list afresh.
	database.On("AcquireManagePermissionRow", mock.Anything, clientUpdateTx).Return(permManage, nil).Twice()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, AuthorizationCodeEnabled: false}, nil).Twice()
	database.On("ClientLoadWebOrigins", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Twice()
	// The first insert is the deadlock victim; the second lands.
	database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).Return(deadlock).Once()
	database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	stubClientResponseLoads(database)

	auditLogger.On("Log", mock.Anything, audit.EventUpdatedWebOrigins, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientWebOriginsPut(database, auditLogger)
	handler.ServeHTTP(rr, webOriginsPutRequest(t, "7", webOriginsBody(t, []string{"https://a.example.com"}, []string{})))

	assert.Equal(t, 2, attempts)
	assert.Equal(t, http.StatusOK, rr.Code)
	// One answer. A 500 written by the first attempt would sit in the body ahead of the 200's
	// JSON, and the recorder would show it.
	assert.NotContains(t, rr.Body.String(), "INTERNAL_SERVER_ERROR")
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

// The helper giving up, a deadlock on every attempt, is one 500 under the update message and no
// audit event: the exhausted error carries no step of its own and is reported as the helper's.
func TestHandleClientWebOriginsPut_AnExhaustedRetryIsOneFiveHundred(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)
	exhausted := errors.New("transaction aborted as a deadlock victim on all 3 attempts")
	datamocks.ExpectRunInTransactionRefused(database, exhausted)

	rr := httptest.NewRecorder()
	handler := HandleClientWebOriginsPut(database, auditLogger)
	handler.ServeHTTP(rr, webOriginsPutRequest(t, "7", webOriginsBody(t, []string{"https://a.example.com"}, []string{})))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// canonicalOriginOfLength is a canonical origin of exactly n bytes: "https://" plus a host of
// 63-character labels and one shorter label, plus ":65535". urlmatch.CanonicalOrigin bounds no
// host's length, so every n from 30 up canonicalizes, which is what lets the two boundary cases
// below sit either side of record.WebOriginMaxBytes on length alone.
func canonicalOriginOfLength(t *testing.T, n int) string {
	t.Helper()
	const prefix, port = "https://", ":65535"
	hostLen := n - len(prefix) - len(port)
	var labels []string
	for hostLen > 63 {
		labels = append(labels, strings.Repeat("a", 63))
		hostLen -= 64 // the label and the dot after it
	}
	labels = append(labels, strings.Repeat("b", hostLen))
	origin := prefix + strings.Join(labels, ".") + port
	require.Len(t, origin, n)
	canonical, ok := urlmatch.CanonicalOrigin(origin)
	require.True(t, ok, "the fixture must canonicalize, or the case is testing the wrong refusal")
	require.Equal(t, origin, canonical, "the fixture must already be canonical")
	return origin
}

// A canonical origin one byte longer than the column is refused rather than stored.
// web_origins.origin is 267 wide (record.WebOriginMaxBytes) on MySQL, PostgreSQL and SQL Server,
// so an unbounded save would be a 500 on three engines out of four and a silent success on sqlite,
// which is the only engine the local integration tier runs (#250, #428). The value canonicalizes
// cleanly and is refused purely on length, which is what separates this from the invalid-origin
// path.
//
// The strict mock carries GetClientByID and nothing else: reaching RunInTransaction fails the test,
// so the refusal is proved to happen before any write is attempted.
func TestHandleClientWebOriginsPut_AnOverlongOriginIsRefusedNotStored(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)

	// A literal rather than record.WebOriginMaxBytes+1, so the case pins the number itself: a bound
	// raised past the column moves with a derived value and is caught only by a literal one.
	origin := canonicalOriginOfLength(t, 268)

	rr := httptest.NewRecorder()
	handler := HandleClientWebOriginsPut(database, auditLogger)
	handler.ServeHTTP(rr, webOriginsPutRequest(t, "7", webOriginsBody(t, []string{origin}, []string{})))

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "too long")
	database.AssertExpectations(t)
	database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
}

// The other side of the bound: a canonical origin of exactly 267 bytes, record.WebOriginMaxBytes and
// the longest standards-valid origin, is written. It reaches CreateWebOrigin on the save's
// transaction, which is what separates an admitted value from one refused before the write (#428).
func TestHandleClientWebOriginsPut_AnOriginAtTheBoundIsStored(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	origin := canonicalOriginOfLength(t, 267)

	expectWebOriginsClient(database)
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredWebOrigins(database)
	var created string
	database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { created = args.Get(2).(*record.WebOrigin).Origin }).Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedWebOrigins, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	handler := HandleClientWebOriginsPut(database, auditLogger)
	handler.ServeHTTP(rr, webOriginsPutRequest(t, "7", webOriginsBody(t, []string{origin}, []string{})))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, origin, created)
	database.AssertExpectations(t)
}

// Concurrent Admin API saves of a client's web origins serialize under AcquireManagePermissionRow,
// so an otherwise permitted save whose expected set differs on reread hits errListChanged. This
// test injects data.ErrUniqueViolation (web_origins' unique key on (origin, client_id)) to verify
// that the save still rolls back and answers 409 CONCURRENT_UPDATE via writeListSaveFailure rather
// than a 500, and nothing is audited (#428, #1135).
func TestHandleClientWebOriginsPut_AUniqueKeyRaceIsAConflict(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredWebOrigins(database)
	refused := errs.Errorf("%w: %w", data.ErrUniqueViolation, errs.New("duplicate key value violates unique constraint \"idx_web_origins_origin_client\""))
	database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).Return(refused).Once()

	rr := httptest.NewRecorder()
	HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7",
		webOriginsBody(t, []string{"https://a.example.com"}, []string{})))

	assert.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	require.ErrorIs(t, stub.BodyErr, data.ErrUniqueViolation, "the body hands the refusal to the helper, which rolls back")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A loaded list that differs from the stored rows read on the transaction is a save from an
// outdated page: 409 CONCURRENT_UPDATE, nothing written and nothing audited, where applying the
// whole list would silently undo the change the caller never saw (#428).
func TestHandleClientWebOriginsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectWebOriginsClient(database)
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredWebOrigins(database,
		record.WebOrigin{ID: 11, ClientID: 7, Origin: "https://a.example.com"},
		record.WebOrigin{ID: 12, ClientID: 7, Origin: "https://added-meanwhile.example.com"},
	)

	rr := httptest.NewRecorder()
	HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7",
		webOriginsBody(t, []string{"https://a.example.com", "https://b.example.com"}, []string{"https://a.example.com"})))

	assert.Equal(t, http.StatusConflict, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	require.ErrorIs(t, stub.BodyErr, errListChanged, "the body refuses, so the helper rolls back")
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "CreateWebOrigin", "DeleteWebOrigin")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A loaded list equal to the stored one as a set proceeds: in another order, with a repeat, and in
// a form that canonicalizes to the stored value, since the comparison is on the canonical origin
// the rows are stored in; and [] against an empty stored list, which is a page that loaded no
// origins and not a missing field (#428).
func TestHandleClientWebOriginsPut_ALoadedListEqualAsASetProceeds(t *testing.T) {
	tests := []struct {
		name     string
		stored   []record.WebOrigin
		expected []string
	}{
		{
			name: "another order, a repeat and a non-canonical spelling",
			stored: []record.WebOrigin{
				{ID: 11, ClientID: 7, Origin: "https://a.example.com"},
				{ID: 12, ClientID: 7, Origin: "https://b.example.com"},
			},
			expected: []string{"https://b.example.com", " HTTPS://A.Example.com/ ", "https://b.example.com"},
		},
		{name: "an empty loaded list against an empty stored list", stored: nil, expected: []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectWebOriginsClient(database)
			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectStoredWebOrigins(database, test.stored...)
			for _, row := range test.stored {
				database.On("DeleteWebOrigin", mock.Anything, clientUpdateTx, row.ID).Return(nil).Once()
			}
			database.On("CreateWebOrigin", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
			stubClientResponseLoads(database)
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedWebOrigins, mock.Anything).Return().Once()

			rr := httptest.NewRecorder()
			HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7",
				webOriginsBody(t, []string{"https://c.example.com"}, test.expected)))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			database.AssertExpectations(t)
		})
	}
}

// Every refusal is decided before the transaction opens, so a refused save writes nothing: the
// strict mock carries the client read and nothing else, and reaching RunInTransaction fails the
// case. The loaded list is required, and each of its values must canonicalize, since one that does
// not can match no stored row (#428); the wanted list's rules are #250's.
func TestHandleClientWebOriginsPut_ARefusedSaveNeverOpensTheTransaction(t *testing.T) {
	// 268 bytes, one past record.WebOriginMaxBytes, already canonical.
	overlongOrigin := "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("a", 63) + "." + strings.Repeat("a", 63) + "." + strings.Repeat("b", 62) + ":65535"
	require.Len(t, overlongOrigin, record.WebOriginMaxBytes+1)

	tests := []struct {
		name                 string
		body                 string
		wantCode             string
		wantDescription      string
		wantExactDescription string
		forbidInDesc         []string
	}{
		{
			name:            "the loaded list is absent",
			body:            `{"webOrigins":["https://a.example.com"]}`,
			wantDescription: "expectedWebOrigins is required",
		},
		{
			name:            "the loaded list is null",
			body:            `{"webOrigins":["https://a.example.com"],"expectedWebOrigins":null}`,
			wantDescription: "expectedWebOrigins is required",
		},
		{
			name:            "the loaded list carries a value that is not an origin",
			body:            webOriginsBody(t, []string{"https://a.example.com"}, []string{"ftp://a.example.com"}),
			wantDescription: "Invalid web origin in expectedWebOrigins: ftp://a.example.com",
		},
		{
			// An expectedWebOrigins entry carrying "@" omits the value under its existing code (#1034).
			name:                 "the loaded list carries an origin with a user name and password",
			body:                 webOriginsBody(t, []string{"https://a.example.com"}, []string{"https://alice:s3cr3t@app.example.com"}),
			wantCode:             "handler.client_web_origins.expected_invalid",
			wantExactDescription: "Invalid web origin in expectedWebOrigins. Send the web origins exactly as you last read them.",
			forbidInDesc:         []string{"alice", "s3cr3t", "app.example.com", "@"},
		},
		{
			name:            "an empty origin",
			body:            webOriginsBody(t, []string{"https://a.example.com", "  "}, []string{}),
			wantDescription: "Web origin cannot be empty",
		},
		{
			name:            "a value that is not an origin",
			body:            webOriginsBody(t, []string{"ftp://a.example.com"}, []string{}),
			wantDescription: "Invalid web origin: ftp://a.example.com",
		},
		{
			// An origin carrying "@" omits the value under its existing invalid code (#1034).
			name:                 "an origin with a user name and password",
			body:                 webOriginsBody(t, []string{"https://alice:s3cr3t@app.example.com"}, []string{}),
			wantCode:             "handler.client_web_origins.invalid",
			wantExactDescription: "Invalid web origin. A web origin is a scheme, a host and an optional port, with nothing after the host: for example https://www.example.com or https://myapp:8080. The scheme must be http or https; the host must be ASCII, must carry no user information, and must not be an IPv6 literal or an abbreviated IPv4 address; and a port, if present, must be plain decimal below 65536 with no leading zero.",
			forbidInDesc:         []string{"alice", "s3cr3t", "app.example.com", "@"},
		},
		{
			// CanonicalOrigin drops everything after the host, so too_long judges "@" on the
			// submitted (trimmed) text rather than the canonical origin (#1034 decision 5).
			name:                 "an overlong origin with @ after its host",
			body:                 webOriginsBody(t, []string{overlongOrigin + "/cb?user=alice:s3cr3t@app.example.com"}, []string{}),
			wantCode:             "handler.client_web_origins.too_long",
			wantExactDescription: "Web origin is too long (268 characters, the maximum is 267).",
			forbidInDesc:         []string{"aaaaa", "bbbbb", "65535", "alice", "s3cr3t", "app.example.com", "@"},
		},
		{
			name:            "an origin repeated in another spelling",
			body:            webOriginsBody(t, []string{"https://a.example.com", "HTTPS://A.EXAMPLE.COM/"}, []string{}),
			wantDescription: "Duplicate web origins are not allowed",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			expectWebOriginsClient(database)

			rr := httptest.NewRecorder()
			HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, webOriginsPutRequest(t, "7", test.body))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			// A refusal of a value answers its catalog key; the loaded list missing is an
			// integrator's mistake, answered in English with VALIDATION_ERROR.
			switch {
			case test.wantCode != "":
				assert.Equal(t, test.wantCode, code)
			case strings.HasPrefix(test.wantDescription, "expected"):
				assert.Equal(t, "VALIDATION_ERROR", code)
			default:
				assert.Regexp(t, `^handler\.client_web_origins\.[a-z_]+$`, code, "the refusal answers its catalog key")
			}
			if test.wantExactDescription != "" {
				assert.Equal(t, test.wantExactDescription, description)
			} else {
				assert.Contains(t, description, test.wantDescription)
			}
			for _, forbidden := range test.forbidInDesc {
				assert.NotContains(t, description, forbidden)
			}
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
		})
	}
}

// =============================================================================
// HandleClientRedirectURIsPut
// =============================================================================

// redirectURIsBody is the save's JSON body. A nil expected list is sent as null, which the save
// refuses; the absent-key case is written as a literal where it is tested.
func redirectURIsBody(t *testing.T, wanted, expected []string) string {
	t.Helper()
	body, err := json.Marshal(api.UpdateClientRedirectURIsRequest{RedirectURIs: wanted, ExpectedRedirectURIs: expected})
	require.NoError(t, err)
	return string(body)
}

// redirectURIsPutRequest builds the PUT with its path value, its body, and the settings the
// flow gate reads from the context.
func redirectURIsPutRequest(t *testing.T, id string, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/"+id+"/redirect-uris", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
	// A manage token: the target ceiling reads nothing for it, and this file is about the save (#402).
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	return withPathValue(r, "id", id)
}

// expectRedirectURIsClient registers the client read the save makes before it validates, for a
// client whose authorization code flow is on, so the flow gate lets the request through.
func expectRedirectURIsClient(database *datamocks.Database) {
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
		Return(&record.Client{ID: 7, AuthorizationCodeEnabled: true}, nil).Once()
}

// expectStoredRedirectURIs registers the administrators' lock, the client reload and the read of
// the stored list on the save's transaction, answering the rows given.
func expectStoredRedirectURIs(database *datamocks.Database, rows ...record.RedirectURI) {
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, AuthorizationCodeEnabled: true}, nil).Once()
	database.On("ClientLoadRedirectURIs", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).RedirectURIs = append([]record.RedirectURI(nil), rows...)
		}).Return(nil).Once()
}

// uriOfBytes is an absolute https redirect URI of exactly n bytes whose path is made of unit, so a
// multi-byte unit lands a URI on the same byte count in fewer characters.
func uriOfBytes(t *testing.T, n int, unit string) string {
	t.Helper()
	const prefix = "https://example.com/"
	body := n - len(prefix)
	uri := prefix + strings.Repeat("x", body%len(unit)) + strings.Repeat(unit, body/len(unit))
	require.Len(t, uri, n)
	return uri
}

// The save is one transaction: the stored list is read on the transaction the writes use, compared
// with the list the caller loaded, and replaced by exactly replaceSet's plan, deletes then inserts,
// on that transaction. Autocommitted, as it was, a failure part way through left the earlier writes
// committed under a 500 (#264). The stored list carries a URI twice, which dynamic registration
// used to store: keeping it deletes the extra copy, where the save keyed by value left it alone and a
// later removal of the URI deleted one copy and left the other live at sign-in (#428). The audit
// event follows the commit.
func TestHandleClientRedirectURIsPut_SavesTheExactPlanInOneTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectRedirectURIsClient(database)
	var order []string
	note := func(edge string) { order = append(order, edge) }
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx, note)
	expectStoredRedirectURIs(database,
		record.RedirectURI{ID: 11, ClientID: 7, URI: "https://old.example.com/cb"},
		record.RedirectURI{ID: 12, ClientID: 7, URI: "https://keep.example.com/cb"},
		record.RedirectURI{ID: 13, ClientID: 7, URI: "https://keep.example.com/cb"},
	)
	var deleted []int64
	database.On("DeleteRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			deleted = append(deleted, args.Get(2).(int64))
			order = append(order, "delete")
		}).Return(nil).Twice()
	var created []string
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			ru := args.Get(2).(*record.RedirectURI)
			assert.Equal(t, int64(7), ru.ClientID)
			created = append(created, ru.URI)
			order = append(order, "insert")
		}).Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).
		Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t,
			[]string{"https://keep.example.com/cb", "  https://new.example.com/cb  "},
			[]string{"https://old.example.com/cb", "https://keep.example.com/cb"})))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	assert.Equal(t, []int64{11, 13}, deleted, "every copy of a removed URI and every extra copy of a kept one")
	assert.Equal(t, []string{"https://new.example.com/cb"}, created, "the new URI, trimmed, and nothing already stored")
	assert.Equal(t, []string{"begin", "delete", "delete", "insert", "commit", "audit"}, order)
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

// A failed write hands its error to the helper, which is when the real one rolls back, so nothing
// the save wrote before it commits; the answer is one 500 and nothing is audited, since an audit row
// for a save that did not happen is a false record of an administrator's action (#264, #428).
func TestHandleClientRedirectURIsPut_AFailedWriteCommitsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectRedirectURIsClient(database)
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredRedirectURIs(database, record.RedirectURI{ID: 11, ClientID: 7, URI: "https://old.example.com/cb"})
	database.On("DeleteRedirectURI", mock.Anything, clientUpdateTx, int64(11)).Return(nil).Once()
	diskFull := errors.New("the disk is full")
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).Return(diskFull).Once()

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t, []string{"https://new.example.com/cb"}, []string{"https://old.example.com/cb"})))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	require.ErrorIs(t, stub.BodyErr, diskFull, "the body hands the driver's error to the helper, which rolls back")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// The stored list failing to read inside the transaction is one 500 with no write and no audit, in
// both of the shapes where ignoring the error would pass for something else: a loaded list naming a
// stored row would then read as outdated and answer 409, and an empty loaded list with nothing wanted
// would answer 200 over a read that never happened. Every list save carries this case (#428).
func TestHandleClientRedirectURIsPut_AFailedStoredReadIsOneFiveHundred(t *testing.T) {
	tests := []struct {
		name     string
		wanted   []string
		expected []string
	}{
		{name: "the loaded list names a stored row and nothing is wanted", wanted: []string{}, expected: []string{"https://a.example.com/cb"}},
		{name: "the loaded list and the wanted list are both empty", wanted: []string{}, expected: []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectRedirectURIsClient(database)
			stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectAdministratorsLock(database, clientUpdateTx)
			database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
				Return(&record.Client{ID: 7, AuthorizationCodeEnabled: true}, nil).Once()
			readErr := errors.New("the read failed")
			database.On("ClientLoadRedirectURIs", mock.Anything, clientUpdateTx, mock.Anything).Return(readErr).Once()

			rr := httptest.NewRecorder()
			HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
				redirectURIsBody(t, test.wanted, test.expected)))

			assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			require.ErrorIs(t, stub.BodyErr, readErr)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "CreateRedirectURI", "DeleteRedirectURI")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A body aborted as a deadlock victim and rerun by the helper answers once and audits once: each
// attempt reads the stored list afresh and plans from it, and nothing is written to the response
// from inside an attempt that might be thrown away (#301, #428).
func TestHandleClientRedirectURIsPut_ARerunAttemptAnswersOnce(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectRedirectURIsClient(database)
	deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
	attempts := 0
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
		for {
			attempts++
			err := fn(clientUpdateTx)
			if err == nil {
				return nil
			}
			require.ErrorIs(t, err, deadlock,
				"the body must hand the driver's error back in the chain, or the helper cannot tell a deadlock from a fault")
			require.Less(t, attempts, 3, "the second attempt was scripted to succeed")
		}
	}).Once()
	database.On("AcquireManagePermissionRow", mock.Anything, clientUpdateTx).Return(permManage, nil).Twice()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).
		Return(&record.Client{ID: 7, AuthorizationCodeEnabled: true}, nil).Twice()
	database.On("ClientLoadRedirectURIs", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Twice()
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).Return(deadlock).Once()
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t, []string{"https://a.example.com/cb"}, []string{})))

	assert.Equal(t, 2, attempts)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), "INTERNAL_SERVER_ERROR")
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

// A loaded list that differs from the stored rows read on the transaction is a save from an
// outdated page: 409 CONCURRENT_UPDATE, nothing written and nothing audited, where applying the
// whole list would silently undo the change the caller never saw (#428).
func TestHandleClientRedirectURIsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectRedirectURIsClient(database)
	stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredRedirectURIs(database,
		record.RedirectURI{ID: 11, ClientID: 7, URI: "https://a.example.com/cb"},
		record.RedirectURI{ID: 12, ClientID: 7, URI: "https://added-meanwhile.example.com/cb"},
	)

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t, []string{"https://a.example.com/cb", "https://b.example.com/cb"}, []string{"https://a.example.com/cb"})))

	assert.Equal(t, http.StatusConflict, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	require.ErrorIs(t, stub.BodyErr, errListChanged, "the body refuses, so the helper rolls back")
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "CreateRedirectURI", "DeleteRedirectURI")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A loaded list equal to the stored one as a set proceeds: in another order, with a repeat, with
// surrounding spaces, and [] against an empty stored list, which is a page that loaded no URIs and
// not a missing field (#428).
func TestHandleClientRedirectURIsPut_ALoadedListEqualAsASetProceeds(t *testing.T) {
	tests := []struct {
		name     string
		stored   []record.RedirectURI
		expected []string
	}{
		{
			name: "another order, a repeat and surrounding spaces",
			stored: []record.RedirectURI{
				{ID: 11, ClientID: 7, URI: "https://a.example.com/cb"},
				{ID: 12, ClientID: 7, URI: "https://b.example.com/cb"},
			},
			expected: []string{"https://b.example.com/cb", " https://a.example.com/cb ", "https://b.example.com/cb"},
		},
		{name: "an empty loaded list against an empty stored list", stored: nil, expected: []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectRedirectURIsClient(database)
			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectStoredRedirectURIs(database, test.stored...)
			for _, row := range test.stored {
				database.On("DeleteRedirectURI", mock.Anything, clientUpdateTx, row.ID).Return(nil).Once()
			}
			database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).Return(nil).Once()
			stubClientResponseLoads(database)
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

			rr := httptest.NewRecorder()
			HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
				redirectURIsBody(t, []string{"https://c.example.com/cb"}, test.expected)))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			database.AssertExpectations(t)
		})
	}
}

// Every refusal is decided before the transaction opens, so a refused save writes nothing: the
// strict mock carries the client read and nothing else, and reaching RunInTransaction fails the
// case. The bounds are the model's, the same at dynamic client registration (#428): at most 60
// URIs, each at most 2048 bytes by Go len, which every engine's column holds, checked before the
// parse. A stored value over a bound, one a client could hold from before the bound existed, is
// refused like any other when the save carries it, which is #122's precedent for legacy rows.
func TestHandleClientRedirectURIsPut_ARefusedSaveNeverOpensTheTransaction(t *testing.T) {
	sixtyOne := make([]string, 61)
	for i := range sixtyOne {
		sixtyOne[i] = fmt.Sprintf("https://app%d.example.com/cb", i)
	}

	tests := []struct {
		name                 string
		body                 string
		wantCode             string
		wantDescription      string
		wantExactDescription string
		forbidInDesc         []string
	}{
		{
			name:            "the loaded list is absent",
			body:            `{"redirectURIs":["https://a.example.com/cb"]}`,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedRedirectURIs is required",
		},
		{
			name:            "the loaded list is null",
			body:            `{"redirectURIs":["https://a.example.com/cb"],"expectedRedirectURIs":null}`,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedRedirectURIs is required",
		},
		{
			name:            "61 redirect URIs",
			body:            redirectURIsBody(t, sixtyOne, []string{}),
			wantCode:        "handler.client_redirect_uris.too_many",
			wantDescription: "at most 60 redirect URIs",
		},
		{
			name:            "an ASCII URI of 2049 bytes",
			body:            redirectURIsBody(t, []string{uriOfBytes(t, 2049, "a")}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "too long (2049 bytes, the maximum is 2048)",
		},
		{
			name:            "a multi-byte URI of 2049 bytes",
			body:            redirectURIsBody(t, []string{uriOfBytes(t, 2049, "é")}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "too long (2049 bytes, the maximum is 2048)",
		},
		{
			name:            "a four-byte URI of 2049 bytes",
			body:            redirectURIsBody(t, []string{uriOfBytes(t, 2049, "😀")}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "too long (2049 bytes, the maximum is 2048)",
		},
		{
			// Length is checked before the parse, so an overlong value is never parsed.
			name:            "an overlong URI that is also malformed",
			body:            redirectURIsBody(t, []string{"not a url " + strings.Repeat("x", 2048)}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "too long",
		},
		{
			name: "a stored URI over the bound, carried by the save",
			body: redirectURIsBody(t,
				[]string{uriOfBytes(t, 3000, "a"), "https://b.example.com/cb"},
				[]string{uriOfBytes(t, 3000, "a")}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "too long (3000 bytes, the maximum is 2048)",
		},
		{
			name:            "an overlong HTTPS URI carrying credentials omits the prefix",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t@app.example.com/cb/" + strings.Repeat("a", 2009)}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "Redirect URI is too long (2049 bytes, the maximum is 2048).",
			forbidInDesc:    []string{"alice", "s3cr3t", "app.example.com"},
		},
		{
			name:            "an overlong HTTPS URI with a password longer than the preview omits the prefix",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t" + strings.Repeat("p", 100) + "@app.example.com/cb/" + strings.Repeat("a", 2000)}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "Redirect URI is too long (2140 bytes, the maximum is 2048).",
			forbidInDesc:    []string{"alice", "s3cr3t", "pppp", "app.example.com"},
		},
		{
			name:            "an overlong HTTPS URI whose at-sign sits past the scan bound omits the prefix",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t" + strings.Repeat("p", 2100) + "@app.example.com/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.too_long",
			wantDescription: "Redirect URI is too long (2139 bytes, the maximum is 2048).",
			forbidInDesc:    []string{"alice", "s3cr3t", "pppp", "app.example.com"},
		},
		{
			// Any "@" anywhere in the raw address omits the 80-byte beginning, even in a custom
			// scheme whose "@" sits past the 2048-byte bound (#1034).
			name:                 "an overlong custom-scheme URI whose @ sits past byte 2048 omits the prefix",
			body:                 redirectURIsBody(t, []string{"myapp://user:" + strings.Repeat("p", 2100) + "@host/cb"}, []string{}),
			wantCode:             "handler.client_redirect_uris.too_long",
			wantExactDescription: "Redirect URI is too long (2121 bytes, the maximum is 2048).",
			forbidInDesc:         []string{"myapp://", "user", "pppp", "host", "@"},
		},
		{
			// IPvFuture is valid RFC 3986 grammar, but the earlier parse step refuses it.
			name:            "an IPvFuture literal is still refused by the parse step",
			body:            redirectURIsBody(t, []string{"https://[v1.x]/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid",
			wantDescription: "Invalid redirect URI: https://[v1.x]/cb",
		},
		{
			// A space in the password fails the parse; the refusal keeps its code and names the
			// credentials instead of repeating them (#712 decision 19).
			name:                 "an https URI whose password fails the parse omits the URI",
			body:                 redirectURIsBody(t, []string{"https://alice:s3 cr3t@app.example.com/cb"}, []string{}),
			wantCode:             "handler.client_redirect_uris.invalid",
			wantExactDescription: "An http or https redirect URI must not carry a user name or password.",
			forbidInDesc:         []string{"alice", "s3 cr3t", "app.example.com"},
		},
		{
			// A password holding "/" hides "@" from the http/https authority scan; any "@" in raw
			// text still leaves the URI out under the invalid code (#1034).
			name:                 "an https URI whose password holds a slash omits the URI",
			body:                 redirectURIsBody(t, []string{"https://user:pa/ss@app.example.com/cb"}, []string{}),
			wantCode:             "handler.client_redirect_uris.invalid",
			wantExactDescription: "Invalid redirect URI.",
			forbidInDesc:         []string{"user", "pa/ss", "app.example.com", "@"},
		},
		{
			name:                 "a custom-scheme URI carrying @ that fails the parse omits the URI",
			body:                 redirectURIsBody(t, []string{"myapp://user:sec ret@host/cb"}, []string{}),
			wantCode:             "handler.client_redirect_uris.invalid",
			wantExactDescription: "Invalid redirect URI.",
			forbidInDesc:         []string{"user", "sec ret", "myapp://", "host", "@"},
		},
		{
			// RFC 9110 sections 4.2.1 and 4.2.2 require a non-empty host identifier on http and
			// https URIs; port-only authorities fail the host requirement before the loopback check.
			name:            "an https URI with a port and no hostname",
			body:            redirectURIsBody(t, []string{"https://:443/return"}, []string{}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://:443/return",
		},
		{
			name:            "an https URI with a bare port colon and no hostname",
			body:            redirectURIsBody(t, []string{"https://:/return"}, []string{}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://:/return",
		},
		{
			name:            "an http URI with a port and no hostname fails the host check before loopback",
			body:            redirectURIsBody(t, []string{"http://:80/return"}, []string{}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): http://:80/return",
		},
		{
			// A stored port-only URI receives no sign-in redirect and gets no save-back exception:
			// carrying it back fails with the existing host refusal before any transaction opens.
			name: "a stored https URI with a port and no hostname, carried back by the save",
			body: redirectURIsBody(t,
				[]string{"https://replacement.example.com/cb", "https://:443/return"},
				[]string{"https://:443/return", "https://retired.example.com/cb"}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://:443/return",
		},
		{
			// A credential-bearing port-only authority still fails the host check with the
			// existing not_absolute code, while omitting the URI so the password is not echoed.
			name:            "an https URI with userinfo and a port-only authority omits the URI",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t@:443/return"}, []string{}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			forbidInDesc:    []string{"alice", "s3cr3t", ":443", "/return"},
		},
		{
			name:            "an https URI with userinfo and a bare port colon omits the URI",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t@:/return"}, []string{}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			forbidInDesc:    []string{"alice", "s3cr3t", "@/", "/return"},
		},
		{
			name:            "an http URI with userinfo and a port-only authority omits the URI",
			body:            redirectURIsBody(t, []string{"http://alice:s3cr3t@:80/return"}, []string{}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			forbidInDesc:    []string{"alice", "s3cr3t", ":80", "/return"},
		},
		{
			name: "a stored https URI with userinfo and a port-only authority, carried back by the save, omits the URI",
			body: redirectURIsBody(t,
				[]string{"https://replacement.example.com/cb", "https://alice:s3cr3t@:443/return"},
				[]string{"https://alice:s3cr3t@:443/return", "https://retired.example.com/cb"}),
			wantCode:        "handler.client_redirect_uris.not_absolute",
			wantDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			forbidInDesc:    []string{"alice", "s3cr3t", ":443", "/return"},
		},
		{
			// A single-slash https address is parsed as missing its host, outside the http/https
			// authority scan; any "@" still leaves the URI out (#1034).
			name:                 "a single-slash https URI carrying @ omits the URI",
			body:                 redirectURIsBody(t, []string{"https:/user:secret@app.example.com/cb"}, []string{}),
			wantCode:             "handler.client_redirect_uris.not_absolute",
			wantExactDescription: "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			forbidInDesc:         []string{"user", "secret", "app.example.com", "@"},
		},
		{
			name:            "an https URI carrying a user name and password",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t@app.example.com/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.userinfo",
			wantDescription: "An http or https redirect URI must not carry a user name or password.",
			forbidInDesc:    []string{"s3cr3t", "alice", "app.example.com"},
		},
		{
			name:            "an https URI with an empty user name before @",
			body:            redirectURIsBody(t, []string{"https://@app.example.com/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.userinfo",
			wantDescription: "An http or https redirect URI must not carry a user name or password.",
			forbidInDesc:    []string{"@app.example.com"},
		},
		{
			// Check order (decision 8): userinfo answers before insecure_http so a password is
			// never repeated in the plain-http message.
			name:            "a plain-http URI off loopback carrying a user name and password",
			body:            redirectURIsBody(t, []string{"http://alice:s3cr3t@app.example.com/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.userinfo",
			wantDescription: "An http or https redirect URI must not carry a user name or password.",
			forbidInDesc:    []string{"s3cr3t", "alice", "app.example.com"},
		},
		{
			// Check order (decision 8): userinfo answers before invalid_syntax and reserved_query_parameter.
			name:            "a URI breaking userinfo, syntax and reserved query parameter",
			body:            redirectURIsBody(t, []string{"https://alice:s3cr3t@app.example.com/cb[bad]?state=1"}, []string{}),
			wantCode:        "handler.client_redirect_uris.userinfo",
			wantDescription: "An http or https redirect URI must not carry a user name or password.",
			forbidInDesc:    []string{"s3cr3t", "alice", "app.example.com"},
		},
		{
			name:            "a plain-http URI on a host other than loopback",
			body:            redirectURIsBody(t, []string{"http://app.example.com/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.insecure_http",
			wantDescription: "must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://app.example.com/cb",
		},
		{
			// Check order (decision 8): plain http off loopback answers before invalid_syntax and reserved_query_parameter.
			name:            "a plain-http URI off loopback that also breaks syntax and reserved query parameter",
			body:            redirectURIsBody(t, []string{"http://app.example.com/cb[bad]?state=1"}, []string{}),
			wantCode:        "handler.client_redirect_uris.insecure_http",
			wantDescription: "must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://app.example.com/cb[bad]?state=1",
		},
		{
			// A stored plain-http row receives nothing at sign-in or sign-out, so a save that
			// carries it back is refused as an addition is, naming it, until the administrator
			// removes it in the same save (#590 decision 11). Here the compromised callback is
			// swapped for its replacement with the http row kept: nothing is written.
			name: "a stored plain-http URI, carried back by the save",
			body: redirectURIsBody(t,
				[]string{"https://replacement.example.com/cb", "http://intranet.example.com/cb"},
				[]string{"http://intranet.example.com/cb", "https://compromised.example.com/cb"}),
			wantCode:        "handler.client_redirect_uris.insecure_http",
			wantDescription: "must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://intranet.example.com/cb",
		},
		{
			// A stored plain-http row that also carries userinfo skips the new userinfo rule
			// when carried back and hits insecure_http, keeping that code while omitting the URI
			// so the password is never repeated (#712 decision 19).
			name: "a stored plain-http URI with userinfo, carried back by the save",
			body: redirectURIsBody(t,
				[]string{"https://replacement.example.com/cb", "http://alice:s3cr3t@intranet.example.com/cb"},
				[]string{"http://alice:s3cr3t@intranet.example.com/cb", "https://compromised.example.com/cb"}),
			wantCode:        "handler.client_redirect_uris.insecure_http",
			wantDescription: "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).",
			forbidInDesc:    []string{"s3cr3t", "alice", "intranet.example.com"},
		},
		{
			// Its uppercase spelling is the same cleartext http, stored or not.
			name: "a stored plain-HTTP URI in upper case, carried back by the save",
			body: redirectURIsBody(t,
				[]string{"HTTP://intranet.example.com/cb"},
				[]string{"HTTP://intranet.example.com/cb"}),
			wantCode:        "handler.client_redirect_uris.insecure_http",
			wantDescription: "loopback interface (127.0.0.1, [::1] or localhost): HTTP://intranet.example.com/cb",
		},
		{
			name:                 "a plain-http URI with @ in its query omits the URI",
			body:                 redirectURIsBody(t, []string{"http://app.example.com/cb?x=a@b"}, []string{}),
			wantCode:             "handler.client_redirect_uris.insecure_http",
			wantExactDescription: "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).",
			forbidInDesc:         []string{"app.example.com", "a@b", "@"},
		},
		{
			name:            "a URI with unencoded brackets in its path",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb[bad]"}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid_syntax",
			wantDescription: "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example.com/cb[bad]",
		},
		{
			name:            "a URI with unencoded brackets in its query",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb?a[]=1"}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid_syntax",
			wantDescription: "https://app.example.com/cb?a[]=1",
		},
		{
			name:            "an IPv6 literal with a zone",
			body:            redirectURIsBody(t, []string{"https://[fe80::1%25eth0]/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid_syntax",
			wantDescription: "https://[fe80::1%25eth0]/cb",
		},
		{
			name:            "a multi-byte URI of exactly 2048 bytes with unencoded non-ASCII",
			body:            redirectURIsBody(t, []string{uriOfBytes(t, 2048, "é")}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid_syntax",
			wantDescription: "Redirect URI must be valid RFC 3986 syntax",
		},
		{
			name:            "a four-byte emoji URI of exactly 2048 bytes with unencoded non-ASCII",
			body:            redirectURIsBody(t, []string{uriOfBytes(t, 2048, "😀")}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid_syntax",
			wantDescription: "Redirect URI must be valid RFC 3986 syntax",
		},
		{
			// Check order (decision 8): invalid_syntax answers before reserved_query_parameter.
			name:            "a URI breaking both syntax and reserved query parameter",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb[bad]?state=1"}, []string{}),
			wantCode:        "handler.client_redirect_uris.invalid_syntax",
			wantDescription: "https://app.example.com/cb[bad]?state=1",
		},
		{
			name:                 "a URI breaking RFC 3986 syntax with @ in its query omits the URI",
			body:                 redirectURIsBody(t, []string{"https://app.example.com/cb[bad]?x=a@b"}, []string{}),
			wantCode:             "handler.client_redirect_uris.invalid_syntax",
			wantExactDescription: "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address).",
			forbidInDesc:         []string{"app.example.com", "[bad]", "a@b", "@"},
		},
		{
			name:            "a URI with reserved query parameter state",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb?state=fixed"}, []string{}),
			wantCode:        "handler.client_redirect_uris.reserved_query_parameter",
			wantDescription: "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses): https://app.example.com/cb?state=fixed",
		},
		{
			name:            "a URI with percent-encoded reserved query parameter state",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb?%73tate=x"}, []string{}),
			wantCode:        "handler.client_redirect_uris.reserved_query_parameter",
			wantDescription: "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses): https://app.example.com/cb?%73tate=x",
		},
		{
			name:            "a URI with reserved query parameter error",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb?lang=en&error=route&iss=x"}, []string{}),
			wantCode:        "handler.client_redirect_uris.reserved_query_parameter",
			wantDescription: "Redirect URI must not use the reserved query parameter error (code, state, error, error_description and iss are reserved for authorization responses): https://app.example.com/cb?lang=en&error=route&iss=x",
		},
		{
			// Check order (decision 8): reserved_query_parameter answers before duplicate.
			name:            "a repeated URI with a reserved query parameter",
			body:            redirectURIsBody(t, []string{"https://app.example.com/cb?code=1", "https://app.example.com/cb?code=1"}, []string{}),
			wantCode:        "handler.client_redirect_uris.reserved_query_parameter",
			wantDescription: "reserved query parameter code",
		},
		{
			name:                 "a URI with a reserved query parameter and @ in its query omits the URI",
			body:                 redirectURIsBody(t, []string{"https://app.example.com/cb?state=fixed&x=a@b"}, []string{}),
			wantCode:             "handler.client_redirect_uris.reserved_query_parameter",
			wantExactDescription: "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses).",
			forbidInDesc:         []string{"app.example.com", "fixed", "a@b", "@"},
		},
		{
			name:            "a repeated URI",
			body:            redirectURIsBody(t, []string{"https://a.example.com/cb", " https://a.example.com/cb"}, []string{}),
			wantCode:        "handler.client_redirect_uris.duplicate",
			wantDescription: "Duplicate redirect URIs are not allowed",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			expectRedirectURIsClient(database)

			rr := httptest.NewRecorder()
			HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7", test.body))

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, test.wantCode, code)
			if test.wantExactDescription != "" {
				assert.Equal(t, test.wantExactDescription, description)
			} else {
				assert.Contains(t, description, test.wantDescription)
			}
			for _, forbidden := range test.forbidInDesc {
				assert.NotContains(t, description, forbidden)
			}
			if test.wantCode == "handler.client_redirect_uris.too_long" {
				assert.Less(t, len(description), 400, "the refusal names an overlong value by its beginning, not whole")
			}
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
		})
	}
}

// The other side of every bound: 60 URIs of exactly 2048 bytes are stored, ASCII and percent-encoded
// UTF-8 alike, each reaching CreateRedirectURI on the save's transaction. Literals rather than the
// model's constants, so a bound moved past its column is caught (#428, #712).
func TestHandleClientRedirectURIsPut_TheBoundsAreAdmitted(t *testing.T) {
	sixty := make([]string, 60)
	for i := range sixty {
		sixty[i] = uriOfBytes(t, 2048, fmt.Sprintf("%02d", i%100))
	}
	sixty[0] = uriOfBytes(t, 2048, "%C3%A9")
	sixty[1] = uriOfBytes(t, 2048, "%F0%9F%98%80")
	sixty[2] = uriOfBytes(t, 2048, "a")

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	expectRedirectURIsClient(database)
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredRedirectURIs(database)
	var created []string
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { created = append(created, args.Get(2).(*record.RedirectURI).URI) }).
		Return(nil).Times(60)
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t, sixty, []string{})))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, sixty, created)
	database.AssertExpectations(t)
}

// Every spelling of ::1 without a zone counts as loopback, so plain http on the expanded spelling
// is accepted and stored verbatim (#712 decisions 3 and 17).
func TestHandleClientRedirectURIsPut_ExpandedIPv6LoopbackIsAdmitted(t *testing.T) {
	const expanded = "http://[0:0:0:0:0:0:0:1]/cb"

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	expectRedirectURIsClient(database)
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredRedirectURIs(database)
	var created []string
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { created = append(created, args.Get(2).(*record.RedirectURI).URI) }).
		Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t, []string{expanded}, []string{})))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, []string{expanded}, created)
	database.AssertExpectations(t)
}

// A query parameter whose name is not one of the five reserved ones, such as mystate, is admitted.
func TestHandleClientRedirectURIsPut_NonReservedQueryParameterIsAdmitted(t *testing.T) {
	const uri = "https://app.example.com/cb?mystate=x&lang=en"

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	expectRedirectURIsClient(database)
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectStoredRedirectURIs(database)
	var created []string
	database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) { created = append(created, args.Get(2).(*record.RedirectURI).URI) }).
		Return(nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

	rr := httptest.NewRecorder()
	HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
		redirectURIsBody(t, []string{uri}, []string{})))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, []string{uri}, created)
	database.AssertExpectations(t)
}

// Stored rows breaking the new rules (userinfo, invalid_syntax, reserved_query_parameter) can be
// carried back unchanged when named in expectedRedirectURIs, alongside newly added valid URIs,
// while naming a rule-breaking URI in expectedRedirectURIs that is not stored answers 409 and
// writes nothing (#712 decision 16). A stored row ending in a Unicode space (U+00A0) is recognized
// by its exact text first: sent back verbatim it stays untouched; sent back trimmed it is replaced
// in one save; fabricated against a clean stored row it answers 409 (#712 decision 20).
func TestHandleClientRedirectURIsPut_SaveBackAndExactText(t *testing.T) {
	t.Run("stored rows breaking each new rule are carried back while adding a valid URI", func(t *testing.T) {
		stored := []record.RedirectURI{
			{ID: 11, ClientID: 7, URI: "https://user:pw@app.example.com/cb"},
			{ID: 12, ClientID: 7, URI: "https://app.example.com/cb[bad]"},
			{ID: 13, ClientID: 7, URI: "https://app.example.com/cb?state=fixed"},
			{ID: 14, ClientID: 7, URI: "https://app.example.com/cb\u00a0"},
		}
		expected := []string{
			"https://user:pw@app.example.com/cb",
			"https://app.example.com/cb[bad]",
			"https://app.example.com/cb?state=fixed",
			"https://app.example.com/cb\u00a0",
		}
		wanted := append(append([]string{}, expected...), "https://added.example.com/cb")

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database, stored...)
		var created []string
		database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { created = append(created, args.Get(2).(*record.RedirectURI).URI) }).
			Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t, wanted, expected)))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"https://added.example.com/cb"}, created)
		assertNotAttemptedOnClientDatabase(t, database, "DeleteRedirectURI")
		database.AssertExpectations(t)
	})

	t.Run("expected naming a rule-breaking URI not in the stored rows answers 409 and writes nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database, record.RedirectURI{ID: 11, ClientID: 7, URI: "https://clean.example.com/cb"})

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"https://clean.example.com/cb", "https://app.example.com/cb[bad]"},
				[]string{"https://clean.example.com/cb", "https://app.example.com/cb[bad]"})))

		assert.Equal(t, http.StatusConflict, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		require.ErrorIs(t, stub.BodyErr, errListChanged)
		assertNotAttemptedOnClientDatabase(t, database, "CreateRedirectURI", "DeleteRedirectURI")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("expected lacking a stored row while carrying another back answers 409 and writes nothing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database,
			record.RedirectURI{ID: 11, ClientID: 7, URI: "https://app.example.com/cb[bad]"},
			record.RedirectURI{ID: 12, ClientID: 7, URI: "https://added-meanwhile.example.com/cb"},
		)

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"https://app.example.com/cb[bad]"},
				[]string{"https://app.example.com/cb[bad]"})))

		assert.Equal(t, http.StatusConflict, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		require.ErrorIs(t, stub.BodyErr, errListChanged)
		assertNotAttemptedOnClientDatabase(t, database, "CreateRedirectURI", "DeleteRedirectURI")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a stored row ending in U+00A0 sent corrected without the stray space is replaced in one save", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database, record.RedirectURI{ID: 14, ClientID: 7, URI: "https://app.example.com/cb\u00a0"})
		database.On("DeleteRedirectURI", mock.Anything, clientUpdateTx, int64(14)).Return(nil).Once()
		var created []string
		database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { created = append(created, args.Get(2).(*record.RedirectURI).URI) }).
			Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"https://app.example.com/cb"},
				[]string{"https://app.example.com/cb\u00a0"})))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"https://app.example.com/cb"}, created)
		database.AssertExpectations(t)
	})

	t.Run("a trailing U+00A0 in expected against a clean stored row cannot smuggle the broken row in", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		stub := datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database, record.RedirectURI{ID: 14, ClientID: 7, URI: "https://app.example.com/cb"})

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"https://app.example.com/cb\u00a0"},
				[]string{"https://app.example.com/cb\u00a0"})))

		assert.Equal(t, http.StatusConflict, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		require.ErrorIs(t, stub.BodyErr, errListChanged)
		assertNotAttemptedOnClientDatabase(t, database, "CreateRedirectURI", "DeleteRedirectURI")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("a padded copy of a stored marked row does not receive the save-back exception", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"  https://app.example.com/cb[bad]  "},
				[]string{"https://app.example.com/cb[bad]"})))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client_redirect_uris.invalid_syntax", code)
		assert.Equal(t, "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example.com/cb[bad]", description)
		assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// Removing or replacing a stored port-only HTTP(S) redirect URI permits the save, while carrying
// it back is refused above.
func TestHandleClientRedirectURIsPut_StoredPortOnlyURIResolvedByRemovalOrReplacement(t *testing.T) {
	t.Run("removing the stored port-only entry permits the save", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database,
			record.RedirectURI{ID: 11, ClientID: 7, URI: "https://:443/return"},
			record.RedirectURI{ID: 12, ClientID: 7, URI: "https://keep.example.com/cb"},
		)
		database.On("DeleteRedirectURI", mock.Anything, clientUpdateTx, int64(11)).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"https://keep.example.com/cb"},
				[]string{"https://:443/return", "https://keep.example.com/cb"})))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNotAttemptedOnClientDatabase(t, database, "CreateRedirectURI")
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("replacing the stored port-only entry permits the save", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectRedirectURIsClient(database)
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectStoredRedirectURIs(database,
			record.RedirectURI{ID: 11, ClientID: 7, URI: "https://:443/return"},
		)
		database.On("DeleteRedirectURI", mock.Anything, clientUpdateTx, int64(11)).Return(nil).Once()
		var created []string
		database.On("CreateRedirectURI", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) { created = append(created, args.Get(2).(*record.RedirectURI).URI) }).
			Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRedirectURIs, mock.Anything).Return().Once()

		rr := httptest.NewRecorder()
		HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, redirectURIsPutRequest(t, "7",
			redirectURIsBody(t,
				[]string{"https://app.example.com:443/return"},
				[]string{"https://:443/return"})))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"https://app.example.com:443/return"}, created)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// TestHandleClientGet_IncludesGlobalSettings pins GET /api/v1/admin/clients/{id}'s globalSettings
// object beside client (#1131 decision 7, assumption 6; #1168 decision 4). Distinct positive
// integers tell the three durations apart, and the three cases give each of the six flags a unique
// boolean pattern taking both values, so any swapped or hardcoded field fails.
func TestHandleClientGet_IncludesGlobalSettings(t *testing.T) {
	t.Parallel()

	type wireGlobalSettings struct {
		PKCERequired                            bool `json:"pkceRequired"`
		ImplicitFlowEnabled                     bool `json:"implicitFlowEnabled"`
		ResourceOwnerPasswordCredentialsEnabled bool `json:"resourceOwnerPasswordCredentialsEnabled"`
		TokenExpirationInSeconds                int  `json:"tokenExpirationInSeconds"`
		RefreshTokenOfflineIdleTimeoutInSeconds int  `json:"refreshTokenOfflineIdleTimeoutInSeconds"`
		RefreshTokenOfflineMaxLifetimeInSeconds int  `json:"refreshTokenOfflineMaxLifetimeInSeconds"`
		IncludeOpenIDConnectClaimsInAccessToken bool `json:"includeOpenIDConnectClaimsInAccessToken"`
		IncludeOpenIDConnectClaimsInIDToken     bool `json:"includeOpenIDConnectClaimsInIdToken"`
		RememberBrowserEnabled                  bool `json:"rememberBrowserEnabled"`
		RememberBrowserBlockedByPolicy          bool `json:"rememberBrowserBlockedByPolicy"`
	}

	wantKeys := []string{
		"implicitFlowEnabled",
		"includeOpenIDConnectClaimsInAccessToken",
		"includeOpenIDConnectClaimsInIdToken",
		"pkceRequired",
		"refreshTokenOfflineIdleTimeoutInSeconds",
		"refreshTokenOfflineMaxLifetimeInSeconds",
		"rememberBrowserBlockedByPolicy", "signInMethods",
		"rememberBrowserEnabled",
		"resourceOwnerPasswordCredentialsEnabled",
		"tokenExpirationInSeconds",
	}

	cases := []struct {
		name     string
		client   *record.Client
		settings *record.Settings
		want     wireGlobalSettings
	}{
		{
			name:   "pkce, access-token claims and remember browser on",
			client: &record.Client{ID: 7, ClientIdentifier: "portal"},
			settings: &record.Settings{
				PKCERequired:                            true,
				ImplicitFlowEnabled:                     false,
				ResourceOwnerPasswordCredentialsEnabled: false,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				IncludeOpenIDConnectClaimsInAccessToken: true,
				IncludeOpenIDConnectClaimsInIDToken:     false,
				RememberBrowserEnabled:                  true,
				SignInMethodsLevel1:                     `["pwd"]`,
				SignInMethodsLevel2:                     `["otp"]`,
			},
			want: wireGlobalSettings{
				PKCERequired:                            true,
				ImplicitFlowEnabled:                     false,
				ResourceOwnerPasswordCredentialsEnabled: false,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				IncludeOpenIDConnectClaimsInAccessToken: true,
				IncludeOpenIDConnectClaimsInIDToken:     false,
				RememberBrowserEnabled:                  true,
				RememberBrowserBlockedByPolicy:          false,
			},
		},
		{
			name:   "implicit and both OIDC claims on, remember browser off",
			client: &record.Client{ID: 7, ClientIdentifier: "portal"},
			settings: &record.Settings{
				PKCERequired:                            false,
				ImplicitFlowEnabled:                     true,
				ResourceOwnerPasswordCredentialsEnabled: false,
				TokenExpirationInSeconds:                420,
				RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
				RefreshTokenOfflineMaxLifetimeInSeconds: 172800,
				IncludeOpenIDConnectClaimsInAccessToken: true,
				IncludeOpenIDConnectClaimsInIDToken:     true,
				RememberBrowserEnabled:                  false,
				SignInMethodsLevel1:                     `["pwd"]`,
				SignInMethodsLevel2:                     `["otp"]`,
			},
			want: wireGlobalSettings{
				PKCERequired:                            false,
				ImplicitFlowEnabled:                     true,
				ResourceOwnerPasswordCredentialsEnabled: false,
				TokenExpirationInSeconds:                420,
				RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
				RefreshTokenOfflineMaxLifetimeInSeconds: 172800,
				IncludeOpenIDConnectClaimsInAccessToken: true,
				IncludeOpenIDConnectClaimsInIDToken:     true,
				RememberBrowserEnabled:                  false,
				RememberBrowserBlockedByPolicy:          false,
			},
		},
		{
			name:   "ROPC, ID-token claims, remember browser on, blocked by deployment sign-in methods",
			client: &record.Client{ID: 7, ClientIdentifier: "portal"},
			settings: &record.Settings{
				PKCERequired:                            false,
				ImplicitFlowEnabled:                     false,
				ResourceOwnerPasswordCredentialsEnabled: true,
				TokenExpirationInSeconds:                900,
				RefreshTokenOfflineIdleTimeoutInSeconds: 7200,
				RefreshTokenOfflineMaxLifetimeInSeconds: 604800,
				IncludeOpenIDConnectClaimsInAccessToken: false,
				IncludeOpenIDConnectClaimsInIDToken:     true,
				RememberBrowserEnabled:                  true,
				SignInMethodsLevel1:                     `["pwd"]`,
				SignInMethodsLevel2:                     `[]`,
			},
			want: wireGlobalSettings{
				PKCERequired:                            false,
				ImplicitFlowEnabled:                     false,
				ResourceOwnerPasswordCredentialsEnabled: true,
				TokenExpirationInSeconds:                900,
				RefreshTokenOfflineIdleTimeoutInSeconds: 7200,
				RefreshTokenOfflineMaxLifetimeInSeconds: 604800,
				IncludeOpenIDConnectClaimsInAccessToken: false,
				IncludeOpenIDConnectClaimsInIDToken:     true,
				RememberBrowserEnabled:                  true,
				RememberBrowserBlockedByPolicy:          true,
			},
		},
		{
			name:   "built-in admin console blocked under verify-at-entry",
			client: &record.Client{ID: 7, ClientIdentifier: "admin-console-client"},
			settings: &record.Settings{
				PKCERequired:                            true,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				RememberBrowserEnabled:                  true,
				AdminVerification:                       record.AdminVerifyAtEntry,
				SignInMethodsLevel1:                     `["pwd"]`,
				SignInMethodsLevel2:                     `["otp"]`,
			},
			want: wireGlobalSettings{
				PKCERequired:                            true,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				RememberBrowserEnabled:                  true,
				RememberBrowserBlockedByPolicy:          true,
			},
		},
		{
			name:   "built-in admin console not blocked under selective verification",
			client: &record.Client{ID: 7, ClientIdentifier: "admin-console-client"},
			settings: &record.Settings{
				PKCERequired:                            true,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				RememberBrowserEnabled:                  true,
				AdminVerification:                       record.AdminSelective,
				SignInMethodsLevel1:                     `["pwd"]`,
				SignInMethodsLevel2:                     `["otp"]`,
			},
			want: wireGlobalSettings{
				PKCERequired:                            true,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				RememberBrowserEnabled:                  true,
				RememberBrowserBlockedByPolicy:          false,
			},
		},
		{
			name:   "non-console client not blocked under verify-at-entry",
			client: &record.Client{ID: 7, ClientIdentifier: "portal", AdministrativeScopesAllowed: true},
			settings: &record.Settings{
				PKCERequired:                            true,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				RememberBrowserEnabled:                  true,
				AdminVerification:                       record.AdminVerifyAtEntry,
				SignInMethodsLevel1:                     `["pwd"]`,
				SignInMethodsLevel2:                     `["otp"]`,
			},
			want: wireGlobalSettings{
				PKCERequired:                            true,
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
				RememberBrowserEnabled:                  true,
				RememberBrowserBlockedByPolicy:          false,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			database := datamocks.NewDatabase(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
				Return(tc.client, nil).Once()
			stubClientResponseLoads(database)
			if tc.client.IsSystemLevelClient() {
				database.On("GetAdminConsoleSecretRotationByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).
					Return(nil, nil).Once()
			}

			r := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/7", nil), "id", "7")
			r = r.WithContext(reqctx.WithSettings(r.Context(), tc.settings))
			r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
			rr := httptest.NewRecorder()
			HandleClientGet(database).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			var top map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &top))
			rawGlobal, hasGlobal := top["globalSettings"]
			require.True(t, hasGlobal, "GET /clients/{id} must answer globalSettings beside client")

			var rawFields map[string]any
			require.NoError(t, json.Unmarshal(rawGlobal, &rawFields))
			var gotKeys []string
			for k := range rawFields {
				gotKeys = append(gotKeys, k)
			}
			assert.ElementsMatch(t, wantKeys, gotKeys, "globalSettings must carry the exact declared fields")

			var body struct {
				Client         api.ClientResponse `json:"client"`
				GlobalSettings wireGlobalSettings `json:"globalSettings"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, tc.client.ClientIdentifier, body.Client.ClientIdentifier)
			assert.Equal(t, tc.want, body.GlobalSettings)
			database.AssertExpectations(t)
		})
	}
}

func TestClientSettingsSave_ChangesPolicy(t *testing.T) {
	t.Parallel()

	boolPtr := func(v bool) *bool { return &v }
	acrPtr := func(v record.ACRLevel) *record.ACRLevel { return &v }

	baseExpected := func(isPublic, rememberConsent bool) *api.ExpectedClientSettings {
		return &api.ExpectedClientSettings{
			ClientIdentifier:         "portal",
			Description:              "Initial description",
			WebsiteURL:               "https://portal.example",
			PrivacyPolicyURL:         "https://portal.example/privacy",
			TermsOfServiceURL:        "https://portal.example/terms",
			DisplayName:              "Portal",
			Enabled:                  true,
			ConsentRequired:          true,
			RememberConsent:          rememberConsent,
			ShowLogo:                 true,
			ShowDisplayName:          true,
			ShowDescription:          false,
			ShowWebsiteURL:           false,
			DefaultACRLevel:          record.ACRLevel1.String(),
			AllowRememberedBrowser:   true,
			IsPublic:                 isPublic,
			AuthorizationCodeEnabled: true,
		}
	}

	baseSave := func(isPublic, rememberConsent bool) clientSettingsSave {
		return clientSettingsSave{
			identifier:        "portal",
			description:       "Initial description",
			websiteURL:        "https://portal.example",
			privacyPolicyURL:  "https://portal.example/privacy",
			termsOfServiceURL: "https://portal.example/terms",
			displayName:       "Portal",
			enabled:           true,
			consentRequired:   true,
			showLogo:          true,
			showDisplayName:   true,
			showDescription:   false,
			showWebsiteURL:    false,
			expected:          baseExpected(isPublic, rememberConsent),
		}
	}

	cases := []struct {
		name string
		save func() clientSettingsSave
		want bool
	}{
		{
			name: "no changes returns false",
			save: func() clientSettingsSave { return baseSave(true, false) },
			want: false,
		},
		{
			name: "presentation-only changes return false",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.description = "Updated description"
				s.displayName = "Updated Portal"
				s.websiteURL = "https://updated.example"
				s.privacyPolicyURL = "https://updated.example/privacy"
				s.termsOfServiceURL = "https://updated.example/terms"
				s.showLogo = false
				s.showDisplayName = false
				s.showDescription = true
				s.showWebsiteURL = true
				s.rememberConsent = boolPtr(false)
				s.defaultACRLevel = acrPtr(record.ACRLevel1)
				s.allowRememberedBrowser = boolPtr(true)
				return s
			},
			want: false,
		},
		{
			name: "identifier change returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.identifier = "portal-renamed"
				return s
			},
			want: true,
		},
		{
			name: "enabled change returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.enabled = false
				return s
			},
			want: true,
		},
		{
			name: "consentRequired change returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.consentRequired = false
				return s
			},
			want: true,
		},
		{
			name: "public baseline rememberConsent false to true returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.rememberConsent = boolPtr(true)
				return s
			},
			want: true,
		},
		{
			name: "public baseline rememberConsent true to false returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, true)
				s.rememberConsent = boolPtr(false)
				return s
			},
			want: true,
		},
		{
			name: "confidential baseline rememberConsent true with false submitted stays true and returns false",
			save: func() clientSettingsSave {
				s := baseSave(false, true)
				s.rememberConsent = boolPtr(false)
				return s
			},
			want: false,
		},
		{
			name: "confidential baseline rememberConsent false repaired to true returns true",
			save: func() clientSettingsSave {
				s := baseSave(false, false)
				s.rememberConsent = boolPtr(false)
				return s
			},
			want: true,
		},
		{
			name: "defaultACRLevel change returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.defaultACRLevel = acrPtr(record.ACRLevel2Optional)
				return s
			},
			want: true,
		},
		{
			name: "allowRememberedBrowser change returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.allowRememberedBrowser = boolPtr(false)
				return s
			},
			want: true,
		},
		{
			name: "checkMethods true returns true",
			save: func() clientSettingsSave {
				s := baseSave(true, false)
				s.checkMethods = true
				return s
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := tc.save()
			assert.Equal(t, tc.want, s.changesPolicy())
		})
	}
}
