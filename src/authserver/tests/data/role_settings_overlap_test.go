package datatests

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pausedAfterRoleTxRead parks HandleRoleUpdatePut inside its transaction after reloading the role
// under AcquireManagePermissionRow and before writing, so the competing writer passes its
// pre-transaction GetRoleByID on every engine (including locking READ COMMITTED on SQL Server)
// and blocks specifically on AcquireManagePermissionRow.
type pausedAfterRoleTxRead struct {
	data.Database
	b *barrier
}

func (d *pausedAfterRoleTxRead) GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error) {
	role, err := d.Database.GetRoleByID(ctx, tx, roleID)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return role, err
}

func createRoleSwitchOverlapFixture(t *testing.T, db data.Database) *record.Role {
	t.Helper()
	ctx := context.Background()
	ensureManagePermissionOn(t, db)
	role := &record.Role{
		RoleIdentifier:       "role_overlap_" + fake.LetterN(8),
		Description:          "Sales\nSupport",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		VisibleToAllClients:  true,
	}
	require.NoError(t, db.CreateRole(ctx, nil, role))
	t.Cleanup(func() { _ = db.DeleteRole(context.Background(), nil, role.ID) })
	return role
}

func runRoleTokenSwitchOverlapTest(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	role := createRoleSwitchOverlapFixture(t, primary)
	roleIDStr := strconv.FormatInt(role.ID, 10)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	winnerBody, err := json.Marshal(map[string]any{
		"roleIdentifier":           role.RoleIdentifier,
		"expectedRoleIdentifier":   role.RoleIdentifier,
		"includeInIdToken":         false,
		"expectedIncludeInIdToken": true,
	})
	require.NoError(t, err)

	// Competing writer also updates includeInIdToken from the same loaded baseline (even to the
	// same desired value) and changes description: it must be refused with 409 CONCURRENT_UPDATE.
	loserBody, err := json.Marshal(map[string]any{
		"roleIdentifier":           role.RoleIdentifier,
		"expectedRoleIdentifier":   role.RoleIdentifier,
		"description":              "Stale competing edit",
		"expectedDescription":      role.Description,
		"includeInIdToken":         false,
		"expectedIncludeInIdToken": true,
	})
	require.NoError(t, err)

	b := newBarrier(t, "winning role token switch save")
	winnerAudit := &recoveryAuditRecorder{}
	winnerDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		winnerDone <- serveAdminAPI(ctx,
			apihandlers.HandleRoleUpdatePut(&pausedAfterRoleTxRead{Database: primary, b: b}, inputvalidation.NewIdentifierValidator(), winnerAudit),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr,
			map[string]string{"id": roleIDStr}, winnerBody, "editor-a", manageScope)
	}()
	holder := b.awaitParked(t)

	loserAudit := &recoveryAuditRecorder{}
	loser := goBlocked(t, "competing role token switch save waiting for administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		loserDB := &beforeTxHook{Database: secondary, hook: reached}
		return serveAdminAPI(ctx,
			apihandlers.HandleRoleUpdatePut(loserDB, inputvalidation.NewIdentifierValidator(), loserAudit),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr,
			map[string]string{"id": roleIDStr}, loserBody, "editor-b", manageScope)
	})
	loser.requireBlocked(t)
	loser.requireStillWaiting(t)

	b.releaseParked()
	winnerRR := awaitWorker(t, "winning role token switch save", winnerDone)
	require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

	afterWinner, err := primary.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	require.NotNil(t, afterWinner)

	loserRR := loser.await(t)
	require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.Equal(t, "This role's token settings changed after they were loaded. Nothing was saved: read the role again, review it and try again.", errResp.ErrorDescription)

	afterLoser, err := primary.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	require.NotNil(t, afterLoser)
	assert.Equal(t, "Sales\nSupport", afterLoser.Description)
	assert.False(t, afterLoser.IncludeInIDToken)
	assert.False(t, afterLoser.IncludeInAccessToken)
	assert.Equal(t, afterWinner.UpdatedAt, afterLoser.UpdatedAt, "refused stale save must not change updated_at")

	assert.Equal(t, []string{audit.EventUpdatedRole}, winnerAudit.events)
	assert.Empty(t, loserAudit.events, "refused stale save must emit no audit event")
}

func runRoleDisjointTokenSwitchOverlapTest(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	role := createRoleSwitchOverlapFixture(t, primary)
	roleIDStr := strconv.FormatInt(role.ID, 10)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	// Editor A toggles only includeInIdToken (omitting includeInAccessToken).
	bodyA, err := json.Marshal(map[string]any{
		"roleIdentifier":           role.RoleIdentifier,
		"expectedRoleIdentifier":   role.RoleIdentifier,
		"includeInIdToken":         false,
		"expectedIncludeInIdToken": true,
	})
	require.NoError(t, err)

	// Editor B toggles only includeInAccessToken (omitting includeInIdToken).
	bodyB, err := json.Marshal(map[string]any{
		"roleIdentifier":               role.RoleIdentifier,
		"expectedRoleIdentifier":       role.RoleIdentifier,
		"includeInAccessToken":         true,
		"expectedIncludeInAccessToken": false,
	})
	require.NoError(t, err)

	b := newBarrier(t, "first disjoint role switch save")
	doneA := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		doneA <- serveAdminAPI(ctx,
			apihandlers.HandleRoleUpdatePut(&pausedAfterRoleTxRead{Database: primary, b: b}, inputvalidation.NewIdentifierValidator(), &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr,
			map[string]string{"id": roleIDStr}, bodyA, "editor-a", manageScope)
	}()
	holder := b.awaitParked(t)

	second := goBlocked(t, "second disjoint role switch save waiting for administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		dbB := &beforeTxHook{Database: secondary, hook: reached}
		return serveAdminAPI(ctx,
			apihandlers.HandleRoleUpdatePut(dbB, inputvalidation.NewIdentifierValidator(), &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr,
			map[string]string{"id": roleIDStr}, bodyB, "editor-b", manageScope)
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	b.releaseParked()
	rrA := awaitWorker(t, "first disjoint role switch save", doneA)
	require.Equal(t, http.StatusOK, rrA.Code, rrA.Body.String())

	rrB := second.await(t)
	require.Equal(t, http.StatusOK, rrB.Code, rrB.Body.String())

	finalRole, err := primary.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	require.NotNil(t, finalRole)
	assert.False(t, finalRole.IncludeInIDToken, "first editor's ID token switch must be preserved")
	assert.True(t, finalRole.IncludeInAccessToken, "second editor's access token switch must be applied")
}

func TestRoleTokenSwitchSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused(t *testing.T) {
	skipIfSQLite(t)
	runRoleTokenSwitchOverlapTest(t, database, secondDatabase(t))
}

func TestRoleTokenSwitchSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runRoleTokenSwitchOverlapTest(t, f.primary, f.secondary)
}

func TestRoleTokenSwitchSave_DisjointSwitchSavesPreserveBothEdits(t *testing.T) {
	skipIfSQLite(t)
	runRoleDisjointTokenSwitchOverlapTest(t, database, secondDatabase(t))
}

func TestRoleTokenSwitchSave_DisjointSwitchSavesPreserveBothEdits_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runRoleDisjointTokenSwitchOverlapTest(t, f.primary, f.secondary)
}

func TestRoleTokenSwitchSave_SequentialStaleWriteRefusedOnEveryEngine(t *testing.T) {
	ctx := context.Background()
	role := createRoleSwitchOverlapFixture(t, database)
	roleIDStr := strconv.FormatInt(role.ID, 10)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	// Intervening write flips includeInAccessToken from false to true after the stale writer's pre-tx read.
	interveningBody, err := json.Marshal(map[string]any{
		"roleIdentifier":               role.RoleIdentifier,
		"expectedRoleIdentifier":       role.RoleIdentifier,
		"includeInAccessToken":         true,
		"expectedIncludeInAccessToken": false,
	})
	require.NoError(t, err)

	staleBody, err := json.Marshal(map[string]any{
		"roleIdentifier":               role.RoleIdentifier,
		"expectedRoleIdentifier":       role.RoleIdentifier,
		"description":                  "Stale update",
		"expectedDescription":          role.Description,
		"includeInAccessToken":         true,
		"expectedIncludeInAccessToken": false,
	})
	require.NoError(t, err)

	var interveningRR *httptest.ResponseRecorder
	staleDB := &beforeTxHook{
		Database: database,
		hook: func() {
			interveningRR = serveAdminAPI(ctx,
				apihandlers.HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr,
				map[string]string{"id": roleIDStr}, interveningBody, "editor-a", manageScope)
		},
	}

	staleAudit := &recoveryAuditRecorder{}
	staleRR := serveAdminAPI(ctx,
		apihandlers.HandleRoleUpdatePut(staleDB, inputvalidation.NewIdentifierValidator(), staleAudit),
		http.MethodPut, "/api/v1/admin/roles/"+roleIDStr,
		map[string]string{"id": roleIDStr}, staleBody, "editor-b", manageScope)

	require.True(t, staleDB.fired)
	require.NotNil(t, interveningRR)
	require.Equal(t, http.StatusOK, interveningRR.Code, interveningRR.Body.String())

	require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(staleRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.Empty(t, staleAudit.events)

	stored, err := database.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	assert.Equal(t, "Sales\nSupport", stored.Description)
	assert.True(t, stored.IncludeInIDToken)
	assert.True(t, stored.IncludeInAccessToken)
}
