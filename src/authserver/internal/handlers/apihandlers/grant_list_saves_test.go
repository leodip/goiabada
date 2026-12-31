package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 6 for the three saves that replace a set of permission grants: PUT /users/{id}/permissions,
// PUT /groups/{id}/permissions and PUT /clients/{id}/permissions. They are the same three steps
// over three tables, so each case below runs once per save. The user and group saves audit each
// grant and revocation; the client save audits one consolidated event, which is the one way the
// three differ to these cases (#406, #428).

// grantsTx is the transaction the stub hands the save's body. Not nil: a write expected on it
// cannot be matched by one made outside the transaction.
var grantsTx = &sql.Tx{}

// grantRow is a stored grant row, whichever table it is read from.
type grantRow struct {
	id           int64
	permissionID int64
}

// grantSave describes one of the three saves to the shared cases.
type grantSave struct {
	name string
	// kind is the target kind a refusal of this save names: user, group or client.
	kind         string
	path         string
	ownerRead    string
	owner        any
	readMethod   string
	storedRows   func(rows []grantRow) any
	createMethod string
	deleteMethod string
	// created is the owner id and permission id of the row the save handed its create method.
	created      func(arg any) (ownerID int64, permissionID int64)
	addedEvent   string
	deletedEvent string
	// consolidatedEvent, when set, is the one event the save emits for the whole save in place of
	// addedEvent and deletedEvent.
	consolidatedEvent string
	// locksAdministrators says the save takes the administrators' lock as its transaction's first
	// statement (#402 decision 11, #1116 decision 15, #1135 decision 2).
	locksAdministrators bool
	ownerKey            string
	handler             func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.HandlerFunc
	body                func(t *testing.T, wanted, expected []int64) string
}

const grantOwnerID = int64(5)

var grantSaves = []grantSave{
	{
		name:       "user permissions",
		kind:       "user",
		path:       "/api/v1/admin/users/5/permissions",
		ownerRead:  "GetUserByID",
		owner:      &record.User{ID: grantOwnerID},
		readMethod: "GetUserPermissionsByUserID",
		storedRows: func(rows []grantRow) any {
			out := make([]record.UserPermission, 0, len(rows))
			for _, r := range rows {
				out = append(out, record.UserPermission{ID: r.id, UserID: grantOwnerID, PermissionID: r.permissionID})
			}
			return out
		},
		createMethod: "CreateUserPermission",
		deleteMethod: "DeleteUserPermission",
		created: func(arg any) (int64, int64) {
			up := arg.(*record.UserPermission)
			return up.UserID, up.PermissionID
		},
		addedEvent:          audit.EventAddedUserPermission,
		deletedEvent:        audit.EventDeletedUserPermission,
		locksAdministrators: true,
		ownerKey:            "user_id",
		handler: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.HandlerFunc {
			return HandleUserPermissionsPut(database, auditLogger)
		},
		body: func(t *testing.T, wanted, expected []int64) string {
			t.Helper()
			if wanted == nil {
				wanted = []int64{}
			}
			body, err := json.Marshal(map[string]any{"permissionIds": wanted, "expectedPermissionIds": expected})
			require.NoError(t, err)
			return string(body)
		},
	},
	{
		name:       "group permissions",
		kind:       "group",
		path:       "/api/v1/admin/groups/5/permissions",
		ownerRead:  "GetGroupByID",
		owner:      &record.Group{ID: grantOwnerID, GroupIdentifier: "admins"},
		readMethod: "GetGroupPermissionsByGroupID",
		storedRows: func(rows []grantRow) any {
			out := make([]record.GroupPermission, 0, len(rows))
			for _, r := range rows {
				out = append(out, record.GroupPermission{ID: r.id, GroupID: grantOwnerID, PermissionID: r.permissionID})
			}
			return out
		},
		createMethod: "CreateGroupPermission",
		deleteMethod: "DeleteGroupPermission",
		created: func(arg any) (int64, int64) {
			gp := arg.(*record.GroupPermission)
			return gp.GroupID, gp.PermissionID
		},
		addedEvent:          audit.EventAddedGroupPermission,
		deletedEvent:        audit.EventDeletedGroupPermission,
		locksAdministrators: true,
		ownerKey:            "group_id",
		handler: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.HandlerFunc {
			return HandleGroupPermissionsPut(database, auditLogger)
		},
		body: func(t *testing.T, wanted, expected []int64) string {
			t.Helper()
			if wanted == nil {
				wanted = []int64{}
			}
			body, err := json.Marshal(map[string]any{"permissionIds": wanted, "expectedPermissionIds": expected})
			require.NoError(t, err)
			return string(body)
		},
	},
	{
		name:       "client permissions",
		kind:       "client",
		path:       "/api/v1/admin/clients/5/permissions",
		ownerRead:  "GetClientByID",
		owner:      &record.Client{ID: grantOwnerID, ClientIdentifier: "a-service", ClientCredentialsEnabled: true},
		readMethod: "GetClientPermissionsByClientID",
		storedRows: func(rows []grantRow) any {
			out := make([]record.ClientPermission, 0, len(rows))
			for _, r := range rows {
				out = append(out, record.ClientPermission{ID: r.id, ClientID: grantOwnerID, PermissionID: r.permissionID})
			}
			return out
		},
		createMethod: "CreateClientPermission",
		deleteMethod: "DeleteClientPermission",
		created: func(arg any) (int64, int64) {
			cp := arg.(*record.ClientPermission)
			return cp.ClientID, cp.PermissionID
		},
		consolidatedEvent:   audit.EventUpdatedClientPermissions,
		locksAdministrators: true,
		ownerKey:            "client_id",
		handler: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.HandlerFunc {
			return HandleClientPermissionsPut(database, auditLogger)
		},
		body: func(t *testing.T, wanted, expected []int64) string {
			t.Helper()
			if wanted == nil {
				wanted = []int64{}
			}
			body, err := json.Marshal(map[string]any{"permissionIds": wanted, "expectedPermissionIds": expected})
			require.NoError(t, err)
			return string(body)
		},
	},
}

// serve runs the save on a PUT carrying body, as a caller holding authserver:manage, which every
// grant save admits whatever it changes: the cases here are about the save, not the policy in
// front of it, which grant_ceiling_test.go covers (#402). A save that changes anything reads the
// administrative set before its transaction, for the administrative_permission_changed records it
// owes, which administrative_permission_changed_test.go covers; the permissions here are none of
// the six.
func (s grantSave) serve(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	return s.serveWithScope(database, auditLogger, body, "authserver:manage")
}

// serveWithScope runs the save on a PUT carrying body, as a caller whose validated token carries
// scope, or with no validated token at all when scope is empty.
func (s grantSave) serveWithScope(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string, scope string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, s.path, strings.NewReader(body))
	r.SetPathValue("id", "5")
	if scope != "" {
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
	}
	rr := httptest.NewRecorder()
	s.handler(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

// grantCaller is the subject of the token every grant save case is served under.
const grantCaller = "the-calling-client"

// expectOwner registers the owner read the save makes before it validates.
func (s grantSave) expectOwner(database *datamocks.Database) {
	database.On(s.ownerRead, mock.Anything, (*sql.Tx)(nil), grantOwnerID).Return(s.owner, nil).Once()
}

// expectPermissionsExist registers the validation read of each wanted permission, outside the
// transaction.
func expectPermissionsExist(database *datamocks.Database, permissionIDs ...int64) {
	for _, id := range permissionIDs {
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), id).
			Return(&record.Permission{ID: id, PermissionIdentifier: "p"}, nil).Once()
	}
}

// expectStored registers the read of the stored grants on the save's transaction, after the
// administrators' lock for a save that takes it. None of the permissions the cases here grant or
// revoke is manage, so the guard counts nothing.
func (s grantSave) expectStored(database *datamocks.Database, rows ...grantRow) {
	s.expectLock(database)
	if s.kind == "group" || s.kind == "client" {
		database.On(s.ownerRead, mock.Anything, grantsTx, grantOwnerID).Return(s.owner, nil).Once()
	}
	database.On(s.readMethod, mock.Anything, grantsTx, grantOwnerID).Return(s.storedRows(rows), nil).Once()
}

// expectLock registers the administrators' lock on the save's transaction, for a save that takes it.
func (s grantSave) expectLock(database *datamocks.Database) {
	if s.locksAdministrators {
		expectAdministratorsLock(database, grantsTx)
	}
}

// auditRecord is one audit event as a case reads it, the event and the permission it names, in the
// form audited writes it.
type auditRecord string

// audited is the record of one event naming one permission.
func audited(event string, permissionID int64) auditRecord {
	return auditRecord(fmt.Sprintf("%s %d", event, permissionID))
}

// wantAudits is the events a committed save owes for the grants it made and withdrew: one per
// grant and per revocation, or the save's one consolidated event whatever it changed.
func (s grantSave) wantAudits(granted, revoked []int64) []auditRecord {
	if s.consolidatedEvent != "" {
		return []auditRecord{auditRecord(s.consolidatedEvent)}
	}
	var want []auditRecord
	for _, id := range granted {
		want = append(want, audited(s.addedEvent, id))
	}
	for _, id := range revoked {
		want = append(want, audited(s.deletedEvent, id))
	}
	return want
}

// recordAudits accepts every Log call and collects them, checking each names the owner and the
// caller, in order.
func (s grantSave) recordAudits(t *testing.T, auditLogger *handlersmocks.AuditLogger, order *[]string) *[]auditRecord {
	records := &[]auditRecord{}
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			details := args.Get(2).(map[string]interface{})
			assert.Equal(t, grantOwnerID, details[s.ownerKey])
			assert.Contains(t, details, "logged_in_user")
			if s.consolidatedEvent != "" {
				assert.NotContains(t, details, "permission_id")
				*records = append(*records, auditRecord(args.String(1)))
			} else {
				*records = append(*records, audited(args.String(1), details["permission_id"].(int64)))
			}
			if order != nil {
				*order = append(*order, "audit")
			}
		}).Return()
	return records
}

// The save is one transaction: the stored grants are read on the transaction the writes use,
// compared with the set the caller loaded, and replaced by exactly replaceSet's plan, deletes then
// inserts, on that transaction. One audit event per grant made and per grant withdrawn follows the
// commit, never inside it, since an attempt inside can be rolled back and rerun (#406, #428).
func TestGrantListSaves_SaveTheExactPlanInOneTransaction(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 4, 6)
			expectAuthServerPermissions(database)
			var order []string
			stub := datamocks.ExpectRunInTransaction(database, grantsTx, func(edge string) { order = append(order, edge) })
			save.expectStored(database, grantRow{id: 21, permissionID: 3}, grantRow{id: 22, permissionID: 4})
			var deleted []int64
			database.On(save.deleteMethod, mock.Anything, grantsTx, mock.Anything).
				Run(func(args mock.Arguments) {
					deleted = append(deleted, args.Get(2).(int64))
					order = append(order, "delete")
				}).Return(nil).Once()
			var granted []int64
			database.On(save.createMethod, mock.Anything, grantsTx, mock.Anything).
				Run(func(args mock.Arguments) {
					ownerID, permissionID := save.created(args.Get(2))
					assert.Equal(t, grantOwnerID, ownerID)
					granted = append(granted, permissionID)
					order = append(order, "insert")
				}).Return(nil).Once()
			records := save.recordAudits(t, auditLogger, &order)

			rr := save.serve(database, auditLogger, save.body(t, []int64{4, 6}, []int64{3, 4}))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NoError(t, stub.BodyErr)
			assert.Equal(t, []int64{21}, deleted, "the revoked grant's row, and nothing kept")
			assert.Equal(t, []int64{6}, granted, "the new grant, and nothing already stored")
			want := save.wantAudits([]int64{6}, []int64{3})
			assert.Equal(t, want, *records)
			wantOrder := []string{"begin", "delete", "insert", "commit"}
			for range want {
				wantOrder = append(wantOrder, "audit")
			}
			assert.Equal(t, wantOrder, order)
			database.AssertExpectations(t)
		})
	}
}

// Historical duplicate grant rows (such as rows left by older versions before request
// deduplication and the administrators' lock, or seeded directly; concurrent Admin API saves
// serialize under AcquireManagePermissionRow) are repaired on the next save. Revoking the
// permission deletes both copies, where the lookup this replaced deleted one and left the
// permission granted, and audits one revocation. An extra copy of a permission that stays granted
// is deleted too, as a repair, and audited as nothing, since nothing was withdrawn (#406, #428,
// #1135).
func TestGrantListSaves_AStoredDuplicateIsRemovedWithItsOriginal(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 4)
			expectAuthServerPermissions(database)
			datamocks.ExpectRunInTransaction(database, grantsTx)
			save.expectStored(database,
				grantRow{id: 21, permissionID: 3}, grantRow{id: 22, permissionID: 3},
				grantRow{id: 23, permissionID: 4}, grantRow{id: 24, permissionID: 4},
			)
			var deleted []int64
			database.On(save.deleteMethod, mock.Anything, grantsTx, mock.Anything).
				Run(func(args mock.Arguments) { deleted = append(deleted, args.Get(2).(int64)) }).
				Return(nil).Times(3)
			records := save.recordAudits(t, auditLogger, nil)

			rr := save.serve(database, auditLogger, save.body(t, []int64{4}, []int64{3, 4}))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, []int64{21, 22, 24}, deleted, "both copies of the revoked grant, and the extra copy of the kept one")
			assert.Equal(t, save.wantAudits(nil, []int64{3}), *records, "one revocation, and nothing for the repair")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, save.createMethod)
		})
	}
}

// A failure part way through commits nothing: the body hands the driver's error to the helper,
// which is when the real one rolls back, and the answer is one 500 with nothing audited. Written
// autocommitted, as these saves were, the grant made before the failure stayed committed under the
// 500 (#406, #428).
func TestGrantListSaves_AFailedWriteCommitsNothing(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 6)
			expectAuthServerPermissions(database)
			stub := datamocks.ExpectRunInTransaction(database, grantsTx)
			save.expectStored(database, grantRow{id: 21, permissionID: 3})
			database.On(save.deleteMethod, mock.Anything, grantsTx, int64(21)).Return(nil).Once()
			diskFull := errors.New("the disk is full")
			database.On(save.createMethod, mock.Anything, grantsTx, mock.Anything).Return(diskFull).Once()

			rr := save.serve(database, auditLogger, save.body(t, []int64{6}, []int64{3}))

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			require.ErrorIs(t, stub.BodyErr, diskFull, "the body hands the driver's error to the helper, which rolls back")
			assert.Contains(t, stub.BodyErr.Error(), "database error granting permission 6")
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The stored grants failing to read inside the transaction is one 500 under its own message, with
// no write and no audit. Here it guards a revocation: a save withdrawing the one stored grant, with
// the read's error ignored, would find nothing to delete and answer 200 with the grant still in
// force; and with both lists empty it would answer 200 over a read that never happened (#428).
func TestGrantListSaves_AFailedLoadIsAnsweredAsALoadFailure(t *testing.T) {
	variants := []struct {
		name     string
		wanted   []int64
		expected []int64
	}{
		{name: "a save revoking the one stored grant", wanted: []int64{}, expected: []int64{3}},
		{name: "the loaded list and the wanted list are both empty", wanted: []int64{}, expected: []int64{}},
	}

	for _, save := range grantSaves {
		for _, variant := range variants {
			t.Run(save.name+"/"+variant.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				save.expectOwner(database)
				if len(variant.expected) > 0 {
					// The revocation is a change, read for before the transaction.
					expectAuthServerPermissions(database)
				}
				stub := datamocks.ExpectRunInTransaction(database, grantsTx)
				save.expectLock(database)
				if save.kind == "group" || save.kind == "client" {
					database.On(save.ownerRead, mock.Anything, grantsTx, grantOwnerID).Return(save.owner, nil).Once()
				}
				loadErr := errors.New("the read failed")
				database.On(save.readMethod, mock.Anything, grantsTx, grantOwnerID).Return(nil, loadErr).Once()

				rr := save.serve(database, auditLogger, save.body(t, variant.wanted, variant.expected))

				assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
				require.ErrorIs(t, stub.BodyErr, loadErr)
				assert.Contains(t, stub.BodyErr.Error(), "permissions before update")
				database.AssertExpectations(t)
				assertNotAttemptedOnClientDatabase(t, database, save.createMethod, save.deleteMethod)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	}
}

// A body aborted as a deadlock victim on its first attempt and rerun by the helper answers once
// and audits once: the plan is recomputed from a fresh read on each attempt, and the events are
// emitted from the attempt that committed, after it did (#301, #428).
func TestGrantListSaves_ARerunAttemptAnswersAndAuditsOnce(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 6)
			expectAuthServerPermissions(database)

			deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
			attempts := 0
			database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
				for {
					attempts++
					err := fn(grantsTx)
					if err == nil {
						return nil
					}
					require.ErrorIs(t, err, deadlock,
						"the body must hand the driver's error back in the chain, or the helper cannot tell a deadlock from a fault")
					require.Less(t, attempts, 3, "the second attempt was scripted to succeed")
				}
			}).Once()

			// Both attempts take the administrators' lock, read the grants afresh and withdraw
			// permission 3.
			if save.locksAdministrators {
				database.On("AcquireManagePermissionRow", mock.Anything, grantsTx).Return(permManage, nil).Twice()
			}
			if save.kind == "group" || save.kind == "client" {
				database.On(save.ownerRead, mock.Anything, grantsTx, grantOwnerID).Return(save.owner, nil).Twice()
			}
			database.On(save.readMethod, mock.Anything, grantsTx, grantOwnerID).
				Return(save.storedRows([]grantRow{{id: 21, permissionID: 3}}), nil).Twice()
			database.On(save.deleteMethod, mock.Anything, grantsTx, int64(21)).Return(nil).Twice()
			// The first insert is the deadlock victim; the second lands.
			database.On(save.createMethod, mock.Anything, grantsTx, mock.Anything).Return(deadlock).Once()
			database.On(save.createMethod, mock.Anything, grantsTx, mock.Anything).Return(nil).Once()
			records := save.recordAudits(t, auditLogger, nil)

			rr := save.serve(database, auditLogger, save.body(t, []int64{6}, []int64{3}))

			assert.Equal(t, 2, attempts)
			assert.Equal(t, http.StatusOK, rr.Code)
			assert.NotContains(t, rr.Body.String(), "INTERNAL_SERVER_ERROR")
			assert.Equal(t, save.wantAudits([]int64{6}, []int64{3}), *records, "the events of one committed save, not one set per attempt")
			database.AssertExpectations(t)
		})
	}
}

// The helper giving up, a deadlock on every attempt, is one 500 and no audit event.
func TestGrantListSaves_AnExhaustedRetryIsOneFiveHundred(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 6)
			expectAuthServerPermissions(database)
			datamocks.ExpectRunInTransactionRefused(database, errors.New("transaction aborted as a deadlock victim on all 3 attempts"))

			rr := save.serve(database, auditLogger, save.body(t, []int64{6}, []int64{}))

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A loaded set that differs from the grants read on the transaction is a save from an outdated
// page: 409 CONCURRENT_UPDATE, nothing written and nothing audited, where applying the whole set
// would silently re-grant a permission another administrator had just revoked (#428).
func TestGrantListSaves_AnOutdatedLoadedListIsRefused(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 3, 4, 6)
			expectAuthServerPermissions(database)
			stub := datamocks.ExpectRunInTransaction(database, grantsTx)
			// Permission 3 was revoked by another save after this caller loaded {3, 4}.
			save.expectStored(database, grantRow{id: 22, permissionID: 4})

			rr := save.serve(database, auditLogger, save.body(t, []int64{3, 4, 6}, []int64{3, 4}))

			assert.Equal(t, http.StatusConflict, rr.Code)
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "CONCURRENT_UPDATE", code)
			require.ErrorIs(t, stub.BodyErr, errListChanged, "the body refuses, so the helper rolls back")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, save.createMethod, save.deleteMethod)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A loaded set equal to the stored grants as a set proceeds: in another order and with a repeat,
// and [] against no stored grants, which is a page that loaded none and not a missing field (#428).
func TestGrantListSaves_ALoadedListEqualAsASetProceeds(t *testing.T) {
	variants := []struct {
		name     string
		stored   []grantRow
		expected []int64
	}{
		{name: "another order and a repeat", stored: []grantRow{{id: 21, permissionID: 3}, {id: 22, permissionID: 4}}, expected: []int64{4, 3, 4}},
		{name: "an empty loaded list against no stored grants", stored: nil, expected: []int64{}},
	}

	for _, save := range grantSaves {
		for _, variant := range variants {
			t.Run(save.name+"/"+variant.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				save.expectOwner(database)
				expectPermissionsExist(database, 6)
				expectAuthServerPermissions(database)
				datamocks.ExpectRunInTransaction(database, grantsTx)
				save.expectStored(database, variant.stored...)
				for _, row := range variant.stored {
					database.On(save.deleteMethod, mock.Anything, grantsTx, row.id).Return(nil).Once()
				}
				database.On(save.createMethod, mock.Anything, grantsTx, mock.Anything).Return(nil).Once()
				save.recordAudits(t, auditLogger, nil)

				rr := save.serve(database, auditLogger, save.body(t, []int64{6}, variant.expected))

				assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				database.AssertExpectations(t)
			})
		}
	}
}

// Every refusal is decided before the transaction opens, so a refused save writes nothing: the
// strict mock carries the reads each refusal needs and nothing else, and reaching RunInTransaction
// fails the case. The loaded set is required (#428); a permission that does not exist is #406's
// 404, as before.
func TestGrantListSaves_ARefusedSaveNeverOpensTheTransaction(t *testing.T) {
	variants := []struct {
		name            string
		body            string
		missing         int64
		wantStatus      int
		wantCode        string
		wantDescription string
	}{
		{
			name:            "the loaded list is absent",
			body:            `{"permissionIds":[6]}`,
			wantStatus:      http.StatusBadRequest,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedPermissionIds is required",
		},
		{
			name:            "the loaded list is null",
			body:            `{"permissionIds":[6],"expectedPermissionIds":null}`,
			wantStatus:      http.StatusBadRequest,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedPermissionIds is required",
		},
		{
			name:            "a permission that does not exist",
			body:            `{"permissionIds":[6],"expectedPermissionIds":[]}`,
			missing:         6,
			wantStatus:      http.StatusNotFound,
			wantCode:        "NOT_FOUND",
			wantDescription: "Permission not found",
		},
	}

	for _, save := range grantSaves {
		for _, variant := range variants {
			t.Run(save.name+"/"+variant.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				save.expectOwner(database)
				if variant.missing != 0 {
					database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), variant.missing).
						Return((*record.Permission)(nil), nil).Once()
				}

				rr := save.serve(database, auditLogger, variant.body)

				assert.Equal(t, variant.wantStatus, rr.Code)
				code, description := decodeErrorEnvelope(t, rr)
				assert.Equal(t, variant.wantCode, code)
				assert.Contains(t, description, variant.wantDescription)
				database.AssertExpectations(t)
				assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	}
}

// A repeated id in the request is validated once, granted once and audited once. The group and
// client saves always deduplicated; the user save did not, and stored the repeat as two grant rows, one of which
// a later revocation left in force (#406).
func TestGrantListSaves_ARepeatedIDIsGrantedOnce(t *testing.T) {
	for _, save := range grantSaves {
		t.Run(save.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			save.expectOwner(database)
			expectPermissionsExist(database, 6)
			expectAuthServerPermissions(database)
			datamocks.ExpectRunInTransaction(database, grantsTx)
			save.expectStored(database)
			database.On(save.createMethod, mock.Anything, grantsTx, mock.Anything).Return(nil).Once()
			records := save.recordAudits(t, auditLogger, nil)

			rr := save.serve(database, auditLogger, save.body(t, []int64{6, 6}, []int64{}))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, save.wantAudits([]int64{6}, nil), *records)
			database.AssertExpectations(t)
		})
	}
}
