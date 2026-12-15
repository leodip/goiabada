package datatests

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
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

// pausedAfterPermissionsTxRead parks HandleResourcePermissionsPut inside its transaction after
// loading stored permissions (under GetResourceByIDForUpdate, and AcquireManagePermissionRow for
// authserver) and before writing. Pre-transaction reads (tx == nil) pass through without parking.
type pausedAfterPermissionsTxRead struct {
	data.Database
	b *barrier
}

func (d *pausedAfterPermissionsTxRead) GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error) {
	perms, err := d.Database.GetPermissionsByResourceID(ctx, tx, resourceID)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return perms, err
}

// countingTxAttempts counts how many times RunInTransaction's callback executes so overlap tests
// can prove no deadlock retry masked an inverted lock order.
type countingTxAttempts struct {
	data.Database
	attempts *atomic.Int32
}

func (d *countingTxAttempts) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return d.Database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		d.attempts.Add(1)
		return fn(tx)
	})
}

// trackingAuthServerPermLockDB observes AcquireManagePermissionRow and GetResourceByIDForUpdate
// calls inside HandleResourcePermissionsPut while firing reached right before entering the
// transaction so goBlocked can confirm the save blocks on AcquireManagePermissionRow before ever
// attempting GetResourceByIDForUpdate.
type trackingAuthServerPermLockDB struct {
	data.Database
	reached               func()
	reachedFired          bool
	attempts              *atomic.Int32
	acquireManageCalled   *atomic.Bool
	resourceLockAttempted *atomic.Bool
}

func (d *trackingAuthServerPermLockDB) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if !d.reachedFired {
		d.reachedFired = true
		d.reached()
	}
	return d.Database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		d.attempts.Add(1)
		return fn(tx)
	})
}

func (d *trackingAuthServerPermLockDB) AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error) {
	d.acquireManageCalled.Store(true)
	return d.Database.AcquireManagePermissionRow(ctx, tx)
}

func (d *trackingAuthServerPermLockDB) GetResourceByIDForUpdate(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error) {
	d.resourceLockAttempted.Store(true)
	return d.Database.GetResourceByIDForUpdate(ctx, tx, resourceID)
}

func createResourcePermsOverlapFixture(t *testing.T, db data.Database, perms ...record.Permission) (*record.Resource, []record.Permission) {
	t.Helper()
	ctx := context.Background()
	res := &record.Resource{
		ResourceIdentifier: "res_perms_overlap_" + fake.LetterN(8),
		Description:        "Resource permissions overlap",
	}
	require.NoError(t, db.CreateResource(ctx, nil, res))
	t.Cleanup(func() { _ = db.DeleteResource(context.Background(), nil, res.ID) })

	created := make([]record.Permission, 0, len(perms))
	for _, p := range perms {
		row := p
		row.ResourceID = res.ID
		require.NoError(t, db.CreatePermission(ctx, nil, &row))
		created = append(created, row)
	}
	return res, created
}

func permissionUpsertsFrom(perms []record.Permission) []api.ResourcePermissionUpsert {
	out := make([]api.ResourcePermissionUpsert, 0, len(perms))
	for _, p := range perms {
		out = append(out, api.ResourcePermissionUpsert{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
		})
	}
	return out
}

func resourcePermsPutBody(t *testing.T, wanted, expected []api.ResourcePermissionUpsert) []byte {
	t.Helper()
	body, err := json.Marshal(api.UpdateResourcePermissionsRequest{
		Permissions:         wanted,
		ExpectedPermissions: expected,
	})
	require.NoError(t, err)
	return body
}

func serveResourcePermissionsPut(ctx context.Context, db data.Database, auditLogger apihandlers.AuditLogger,
	resourceID int64, body []byte, sub, scope string) *httptest.ResponseRecorder {
	resIDStr := strconv.FormatInt(resourceID, 10)
	return serveAdminAPI(ctx,
		apihandlers.HandleResourcePermissionsPut(db, inputvalidation.NewIdentifierValidator(), auditLogger),
		http.MethodPut, "/api/v1/admin/resources/"+resIDStr+"/permissions",
		map[string]string{"resourceId": resIDStr}, body, sub, scope)
}

// ensureAuthServerBuiltInsOn ensures the authserver resource and all 18 built-in permissions
// exist in db so HandleResourcePermissionsPut can save descriptions on authserver in the unseeded
// data tier. Any newly created built-in rows are removed on cleanup, and manage's original
// description is restored.
func ensureAuthServerBuiltInsOn(t *testing.T, db data.Database) (*record.Resource, []record.Permission, record.Permission) {
	t.Helper()
	ctx := context.Background()

	manage := managePermissionRowOn(t, db)
	res, err := db.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, res)

	existing, err := db.GetPermissionsByResourceID(ctx, nil, res.ID)
	require.NoError(t, err)
	byIdent := make(map[string]record.Permission, len(existing))
	for _, p := range existing {
		byIdent[p.PermissionIdentifier] = p
	}

	var createdIDs []int64
	for _, ident := range builtin.AuthServerPermissionIdentifiers() {
		if _, ok := byIdent[ident]; ok {
			continue
		}
		p := &record.Permission{
			ResourceID:           res.ID,
			PermissionIdentifier: ident,
			Description:          "Built-in " + ident,
		}
		require.NoError(t, db.CreatePermission(ctx, nil, p))
		createdIDs = append(createdIDs, p.ID)
	}

	originalManageDesc := manage.Description
	t.Cleanup(func() {
		cur, readErr := db.GetPermissionByID(context.Background(), nil, manage.ID)
		if readErr == nil && cur != nil && cur.Description != originalManageDesc {
			cur.Description = originalManageDesc
			_ = db.UpdatePermission(context.Background(), nil, cur)
		}
		for _, id := range createdIDs {
			_ = db.DeletePermission(context.Background(), nil, id)
		}
	})

	all, err := db.GetPermissionsByResourceID(ctx, nil, res.ID)
	require.NoError(t, err)
	var manageRow record.Permission
	for _, p := range all {
		if p.ID == manage.ID {
			manageRow = p
			break
		}
	}
	require.NotZero(t, manageRow.ID)
	return res, all, manageRow
}

func runResourcePermissionsOverlapPairs(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	manageResourcesScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageResourcesPermissionIdentifier

	t.Run("starting from an empty list", func(t *testing.T) {
		res, _ := createResourcePermsOverlapFixture(t, primary)
		loaded := []api.ResourcePermissionUpsert{}
		winnerBody := resourcePermsPutBody(t, []api.ResourcePermissionUpsert{
			{PermissionIdentifier: "read", Description: "Read from A"},
		}, loaded)
		loserBody := resourcePermsPutBody(t, []api.ResourcePermissionUpsert{
			{PermissionIdentifier: "write", Description: "Write from B"},
		}, loaded)

		b := newBarrier(t, "winning empty-list permission save")
		winnerAudit := &recoveryAuditRecorder{}
		winnerDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			winnerDone <- serveResourcePermissionsPut(ctx,
				&pausedAfterPermissionsTxRead{Database: primary, b: b}, winnerAudit,
				res.ID, winnerBody, "editor-a", manageResourcesScope)
		}()
		holder := b.awaitParked(t)

		loserAudit := &recoveryAuditRecorder{}
		loser := goBlocked(t, "competing empty-list permission save waiting for resource lock", holder, func(reached func()) *httptest.ResponseRecorder {
			return serveResourcePermissionsPut(ctx, &beforeTxHook{Database: secondary, hook: reached}, loserAudit,
				res.ID, loserBody, "editor-b", manageResourcesScope)
		})
		loser.requireBlocked(t)
		loser.requireStillWaiting(t)

		b.releaseParked()
		winnerRR := awaitWorker(t, "winning empty-list permission save", winnerDone)
		require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

		afterWinner, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)
		require.Len(t, afterWinner, 1)

		loserRR := loser.await(t)
		require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterLoser, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)
		require.Len(t, afterLoser, 1, "stale writer must not merge a second permission")
		assert.Equal(t, "read", afterLoser[0].PermissionIdentifier)
		assert.Equal(t, "Read from A", afterLoser[0].Description)
		assert.Equal(t, afterWinner[0].UpdatedAt, afterLoser[0].UpdatedAt)
		assert.Equal(t, []string{audit.EventUpdatedResourcePermissions}, winnerAudit.events)
		assert.Empty(t, loserAudit.events)
	})

	t.Run("two edits of the same description", func(t *testing.T) {
		res, seeded := createResourcePermsOverlapFixture(t, primary,
			record.Permission{PermissionIdentifier: "read", Description: "Read\nDocs"},
			record.Permission{PermissionIdentifier: "write", Description: "Write"},
		)
		loaded := permissionUpsertsFrom(seeded)
		winnerWanted := permissionUpsertsFrom(seeded)
		winnerWanted[0].Description = "Read\r\nDocs"
		loserWanted := permissionUpsertsFrom(seeded)
		loserWanted[0].Description = "Read from B"

		winnerBody := resourcePermsPutBody(t, winnerWanted, loaded)
		loserBody := resourcePermsPutBody(t, loserWanted, loaded)

		b := newBarrier(t, "winning same-description permission save")
		winnerAudit := &recoveryAuditRecorder{}
		winnerDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			winnerDone <- serveResourcePermissionsPut(ctx,
				&pausedAfterPermissionsTxRead{Database: primary, b: b}, winnerAudit,
				res.ID, winnerBody, "editor-a", manageResourcesScope)
		}()
		holder := b.awaitParked(t)

		loserAudit := &recoveryAuditRecorder{}
		loser := goBlocked(t, "competing same-description permission save waiting for resource lock", holder, func(reached func()) *httptest.ResponseRecorder {
			return serveResourcePermissionsPut(ctx, &beforeTxHook{Database: secondary, hook: reached}, loserAudit,
				res.ID, loserBody, "editor-b", manageResourcesScope)
		})
		loser.requireBlocked(t)
		loser.requireStillWaiting(t)

		b.releaseParked()
		winnerRR := awaitWorker(t, "winning same-description permission save", winnerDone)
		require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

		afterWinner, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)

		loserRR := loser.await(t)
		require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterLoser, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)
		assert.Equal(t, afterWinner, afterLoser, "refused stale save must leave descriptions and timestamps unchanged")
		assert.ElementsMatch(t, winnerWanted, permissionUpsertsFrom(afterLoser))
		assert.Equal(t, []string{audit.EventUpdatedResourcePermissions}, winnerAudit.events)
		assert.Empty(t, loserAudit.events)
	})

	t.Run("two edits of different rows from one list", func(t *testing.T) {
		res, seeded := createResourcePermsOverlapFixture(t, primary,
			record.Permission{PermissionIdentifier: "read", Description: "Read"},
			record.Permission{PermissionIdentifier: "write", Description: "Write"},
		)
		loaded := permissionUpsertsFrom(seeded)
		winnerWanted := permissionUpsertsFrom(seeded)
		winnerWanted[0].Description = "Read updated by A"
		loserWanted := permissionUpsertsFrom(seeded)
		loserWanted[1].Description = "Write updated by B"

		winnerBody := resourcePermsPutBody(t, winnerWanted, loaded)
		loserBody := resourcePermsPutBody(t, loserWanted, loaded)

		b := newBarrier(t, "winning different-row permission save")
		winnerAudit := &recoveryAuditRecorder{}
		winnerDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			winnerDone <- serveResourcePermissionsPut(ctx,
				&pausedAfterPermissionsTxRead{Database: primary, b: b}, winnerAudit,
				res.ID, winnerBody, "editor-a", manageResourcesScope)
		}()
		holder := b.awaitParked(t)

		loserAudit := &recoveryAuditRecorder{}
		loser := goBlocked(t, "competing different-row permission save waiting for resource lock", holder, func(reached func()) *httptest.ResponseRecorder {
			return serveResourcePermissionsPut(ctx, &beforeTxHook{Database: secondary, hook: reached}, loserAudit,
				res.ID, loserBody, "editor-b", manageResourcesScope)
		})
		loser.requireBlocked(t)
		loser.requireStillWaiting(t)

		b.releaseParked()
		winnerRR := awaitWorker(t, "winning different-row permission save", winnerDone)
		require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

		afterWinner, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)

		loserRR := loser.await(t)
		require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterLoser, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)
		assert.Equal(t, afterWinner, afterLoser, "refused stale save must not merge the second row edit or change updated_at")
		assert.ElementsMatch(t, winnerWanted, permissionUpsertsFrom(afterLoser))
		assert.Equal(t, []string{audit.EventUpdatedResourcePermissions}, winnerAudit.events)
		assert.Empty(t, loserAudit.events)
	})
}

func TestResourcePermissionsSave_TwoOverlappingSavesSerializeAndStaleListIsRefused(t *testing.T) {
	skipIfSQLite(t)
	runResourcePermissionsOverlapPairs(t, database, secondDatabase(t))
}

func TestResourcePermissionsSave_TwoOverlappingSavesSerializeAndStaleListIsRefused_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runResourcePermissionsOverlapPairs(t, f.primary, f.secondary)
}

func TestResourcePermissionsSave_SequentialStaleWriteRefusedOnEveryEngine(t *testing.T) {
	ctx := context.Background()
	manageResourcesScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageResourcesPermissionIdentifier

	t.Run("empty list", func(t *testing.T) {
		res, _ := createResourcePermsOverlapFixture(t, database)
		loaded := []api.ResourcePermissionUpsert{}
		interveningBody := resourcePermsPutBody(t, []api.ResourcePermissionUpsert{
			{PermissionIdentifier: "read", Description: "Read A"},
		}, loaded)
		staleBody := resourcePermsPutBody(t, []api.ResourcePermissionUpsert{
			{PermissionIdentifier: "read", Description: "Read B"},
		}, loaded)

		var interveningRR *httptest.ResponseRecorder
		staleDB := &beforeTxHook{
			Database: database,
			hook: func() {
				interveningRR = serveResourcePermissionsPut(ctx, database, &recoveryAuditRecorder{},
					res.ID, interveningBody, "editor-a", manageResourcesScope)
			},
		}
		staleAudit := &recoveryAuditRecorder{}
		staleRR := serveResourcePermissionsPut(ctx, staleDB, staleAudit,
			res.ID, staleBody, "editor-b", manageResourcesScope)

		require.True(t, staleDB.fired)
		require.NotNil(t, interveningRR)
		require.Equal(t, http.StatusOK, interveningRR.Code, interveningRR.Body.String())
		require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
		assert.Contains(t, staleRR.Body.String(), "CONCURRENT_UPDATE")
		assert.Empty(t, staleAudit.events)

		stored, err := database.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)
		require.Len(t, stored, 1)
		assert.Equal(t, "Read A", stored[0].Description)
	})

	t.Run("different rows from one list", func(t *testing.T) {
		res, seeded := createResourcePermsOverlapFixture(t, database,
			record.Permission{PermissionIdentifier: "read", Description: "Read"},
			record.Permission{PermissionIdentifier: "write", Description: "Write"},
		)
		loaded := permissionUpsertsFrom(seeded)
		interveningWanted := permissionUpsertsFrom(seeded)
		interveningWanted[0].Description = "Read A"
		staleWanted := permissionUpsertsFrom(seeded)
		staleWanted[1].Description = "Write B"

		interveningBody := resourcePermsPutBody(t, interveningWanted, loaded)
		staleBody := resourcePermsPutBody(t, staleWanted, loaded)

		var interveningRR *httptest.ResponseRecorder
		staleDB := &beforeTxHook{
			Database: database,
			hook: func() {
				interveningRR = serveResourcePermissionsPut(ctx, database, &recoveryAuditRecorder{},
					res.ID, interveningBody, "editor-a", manageResourcesScope)
			},
		}
		staleAudit := &recoveryAuditRecorder{}
		staleRR := serveResourcePermissionsPut(ctx, staleDB, staleAudit,
			res.ID, staleBody, "editor-b", manageResourcesScope)

		require.True(t, staleDB.fired)
		require.NotNil(t, interveningRR)
		require.Equal(t, http.StatusOK, interveningRR.Code, interveningRR.Body.String())
		require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
		assert.Contains(t, staleRR.Body.String(), "CONCURRENT_UPDATE")
		assert.Empty(t, staleAudit.events)

		stored, err := database.GetPermissionsByResourceID(ctx, nil, res.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, interveningWanted, permissionUpsertsFrom(stored))
	})
}

// Distinct custom resources take only their own resource row lock (never AcquireManagePermissionRow),
// so saving permissions on resource B completes while resource A's permission save is still parked
// holding resource A's lock (#1202 decision 11).
func TestResourcePermissionsSave_DistinctResourcesDoNotBlockEachOther(t *testing.T) {
	skipIfSQLite(t)
	ctx := context.Background()
	other := secondDatabase(t)
	manageResourcesScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageResourcesPermissionIdentifier

	resA, _ := createResourcePermsOverlapFixture(t, database)
	resB, _ := createResourcePermsOverlapFixture(t, database)

	bodyA := resourcePermsPutBody(t, []api.ResourcePermissionUpsert{
		{PermissionIdentifier: "alpha", Description: "Alpha"},
	}, []api.ResourcePermissionUpsert{})
	bodyB := resourcePermsPutBody(t, []api.ResourcePermissionUpsert{
		{PermissionIdentifier: "beta", Description: "Beta"},
	}, []api.ResourcePermissionUpsert{})

	b := newBarrier(t, "resource A permission save")
	auditA := &recoveryAuditRecorder{}
	doneA := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		doneA <- serveResourcePermissionsPut(ctx,
			&pausedAfterPermissionsTxRead{Database: database, b: b}, auditA,
			resA.ID, bodyA, "editor-a", manageResourcesScope)
	}()
	b.awaitParked(t)

	// While A is parked holding resA's row lock, B must finish without blocking.
	auditB := &recoveryAuditRecorder{}
	doneB := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		doneB <- serveResourcePermissionsPut(ctx, other, auditB,
			resB.ID, bodyB, "editor-b", manageResourcesScope)
	}()
	rrB := awaitWorker(t, "resource B permission save while A is parked", doneB)
	require.Equal(t, http.StatusOK, rrB.Code, rrB.Body.String())

	b.releaseParked()
	rrA := awaitWorker(t, "resource A permission save", doneA)
	require.Equal(t, http.StatusOK, rrA.Code, rrA.Body.String())

	permsA, err := database.GetPermissionsByResourceID(ctx, nil, resA.ID)
	require.NoError(t, err)
	require.Len(t, permsA, 1)
	assert.Equal(t, "alpha", permsA[0].PermissionIdentifier)

	permsB, err := database.GetPermissionsByResourceID(ctx, nil, resB.ID)
	require.NoError(t, err)
	require.Len(t, permsB, 1)
	assert.Equal(t, "beta", permsB[0].PermissionIdentifier)
}

func runPermissionAndSettingsOverlapTest(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	manageResourcesScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageResourcesPermissionIdentifier

	res, seeded := createResourcePermsOverlapFixture(t, primary,
		record.Permission{PermissionIdentifier: "read", Description: "Initial read"},
	)
	resIDStr := strconv.FormatInt(res.ID, 10)
	loadedPerms := permissionUpsertsFrom(seeded)
	wantedPerms := permissionUpsertsFrom(seeded)
	wantedPerms[0].Description = "Updated read"
	permsBody := resourcePermsPutBody(t, wantedPerms, loadedPerms)

	settingsBody, err := json.Marshal(api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier,
		Description:        "Updated resource description",
		ExpectedSettings: &api.ExpectedResourceSettings{
			ResourceIdentifier: res.ResourceIdentifier,
			Description:        res.Description,
		},
	})
	require.NoError(t, err)

	var permAttempts, settingsAttempts atomic.Int32
	b := newBarrier(t, "permission save overlapping resource settings save")
	permAudit := &recoveryAuditRecorder{}
	permDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		db := &countingTxAttempts{
			Database: &pausedAfterPermissionsTxRead{Database: primary, b: b},
			attempts: &permAttempts,
		}
		permDone <- serveResourcePermissionsPut(ctx, db, permAudit,
			res.ID, permsBody, "editor-a", manageResourcesScope)
	}()
	holder := b.awaitParked(t)

	settingsAudit := &recoveryAuditRecorder{}
	settings := goBlocked(t, "resource settings save waiting for shared resource lock", holder, func(reached func()) *httptest.ResponseRecorder {
		db := &beforeTxHook{
			Database: &countingTxAttempts{Database: secondary, attempts: &settingsAttempts},
			hook:     reached,
		}
		return serveAdminAPI(ctx,
			apihandlers.HandleResourceUpdatePut(db, inputvalidation.NewIdentifierValidator(), settingsAudit),
			http.MethodPut, "/api/v1/admin/resources/"+resIDStr,
			map[string]string{"id": resIDStr}, settingsBody, "editor-b", manageResourcesScope)
	})
	settings.requireBlocked(t)
	settings.requireStillWaiting(t)

	b.releaseParked()
	permRR := awaitWorker(t, "permission save", permDone)
	require.Equal(t, http.StatusOK, permRR.Code, permRR.Body.String())

	settingsRR := settings.await(t)
	require.Equal(t, http.StatusOK, settingsRR.Code, settingsRR.Body.String())

	assert.Equal(t, int32(1), permAttempts.Load(), "permission save must commit without deadlock retry")
	assert.Equal(t, int32(1), settingsAttempts.Load(), "resource settings save must commit without deadlock retry")

	storedRes, err := primary.GetResourceByID(ctx, nil, res.ID)
	require.NoError(t, err)
	require.NotNil(t, storedRes)
	assert.Equal(t, "Updated resource description", storedRes.Description)

	storedPerms, err := primary.GetPermissionsByResourceID(ctx, nil, res.ID)
	require.NoError(t, err)
	require.Len(t, storedPerms, 1)
	assert.Equal(t, "Updated read", storedPerms[0].Description)
}

func TestResourcePermissionsSave_OverlappingResourceSettingsSavePreservesBothWrites(t *testing.T) {
	skipIfSQLite(t)
	runPermissionAndSettingsOverlapTest(t, database, secondDatabase(t))
}

func TestResourcePermissionsSave_OverlappingResourceSettingsSavePreservesBothWrites_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runPermissionAndSettingsOverlapTest(t, f.primary, f.secondary)
}

// Overlapping an authorized edit of authserver:manage's description with a group settings update
// that holds AcquireManagePermissionRow: on every multi-connection engine (and specifically
// proving MySQL's lock order, where AcquireManagePermissionRow locks authserver:manage exclusively
// and joins authserver FOR SHARE), HandleResourcePermissionsPut on authserver must wait on
// AcquireManagePermissionRow BEFORE attempting GetResourceByIDForUpdate. Both transactions then
// commit in one attempt each (no deadlock retry masking an inverted order) with both edits intact
// (#1202 decision 11).
func TestResourcePermissionsSave_AuthServerOverlapWithAdministratorsLockWriter(t *testing.T) {
	skipIfSQLite(t)
	ctx := context.Background()
	other := secondDatabase(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	authRes, allPerms, managePerm := ensureAuthServerBuiltInsOn(t, database)
	group := createGroupSettingsOverlapFixture(t, database)
	groupIDStr := strconv.FormatInt(group.ID, 10)

	groupBody, err := json.Marshal(api.UpdateGroupRequest{
		GroupIdentifier:      group.GroupIdentifier,
		Description:          "Updated group while holding manage lock",
		IncludeInIDToken:     group.IncludeInIDToken,
		IncludeInAccessToken: group.IncludeInAccessToken,
		ExpectedSettings: &api.ExpectedGroupSettings{
			GroupIdentifier:      group.GroupIdentifier,
			Description:          group.Description,
			IncludeInIDToken:     group.IncludeInIDToken,
			IncludeInAccessToken: group.IncludeInAccessToken,
		},
	})
	require.NoError(t, err)

	loadedPerms := permissionUpsertsFrom(allPerms)
	wantedPerms := permissionUpsertsFrom(allPerms)
	const updatedManageDesc = "Authorized manage description edit during overlap"
	for i := range wantedPerms {
		if wantedPerms[i].ID == managePerm.ID {
			wantedPerms[i].Description = updatedManageDesc
		}
	}
	permsBody := resourcePermsPutBody(t, wantedPerms, loadedPerms)

	var groupAttempts, permAttempts atomic.Int32
	var acquireManageCalled, resourceLockAttempted atomic.Bool

	b := newBarrier(t, "group settings update holding administrators' lock")
	groupAudit := &recoveryAuditRecorder{}
	groupDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		db := &countingTxAttempts{
			Database: &pausedAfterGroupTxRead{Database: database, b: b},
			attempts: &groupAttempts,
		}
		groupDone <- serveAdminAPI(ctx,
			apihandlers.HandleGroupUpdatePut(db, inputvalidation.NewIdentifierValidator(), groupAudit),
			http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
			map[string]string{"id": groupIDStr}, groupBody, "editor-a", manageScope)
	}()
	holder := b.awaitParked(t)

	permAudit := &recoveryAuditRecorder{}
	permSave := goBlocked(t, "authserver permission save waiting for administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		db := &trackingAuthServerPermLockDB{
			Database:              other,
			reached:               reached,
			attempts:              &permAttempts,
			acquireManageCalled:   &acquireManageCalled,
			resourceLockAttempted: &resourceLockAttempted,
		}
		return serveResourcePermissionsPut(ctx, db, permAudit,
			authRes.ID, permsBody, "editor-b", manageScope)
	})
	permSave.requireBlocked(t)
	permSave.requireStillWaiting(t)

	assert.True(t, acquireManageCalled.Load(), "authserver permission save must attempt AcquireManagePermissionRow")
	assert.False(t, resourceLockAttempted.Load(), "authserver permission save must wait on AcquireManagePermissionRow before attempting GetResourceByIDForUpdate")

	b.releaseParked()
	groupRR := awaitWorker(t, "group settings update", groupDone)
	require.Equal(t, http.StatusOK, groupRR.Code, groupRR.Body.String())

	permRR := permSave.await(t)
	require.Equal(t, http.StatusOK, permRR.Code, permRR.Body.String())

	assert.True(t, resourceLockAttempted.Load(), "authserver permission save must take GetResourceByIDForUpdate after AcquireManagePermissionRow")
	assert.Equal(t, int32(1), groupAttempts.Load(), "group update must commit without deadlock retry")
	assert.Equal(t, int32(1), permAttempts.Load(), "authserver permission save must commit without deadlock retry")

	storedGroup, err := database.GetGroupByID(ctx, nil, group.ID)
	require.NoError(t, err)
	require.NotNil(t, storedGroup)
	assert.Equal(t, "Updated group while holding manage lock", storedGroup.Description)

	storedManage, err := database.GetPermissionByID(ctx, nil, managePerm.ID)
	require.NoError(t, err)
	require.NotNil(t, storedManage)
	assert.Equal(t, updatedManageDesc, storedManage.Description)

	assert.Equal(t, []string{audit.EventUpdatedGroup}, groupAudit.events)
	assert.Equal(t, []string{audit.EventUpdatedResourcePermissions}, permAudit.events)
}
