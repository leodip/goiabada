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

func createResourceSettingsOverlapFixture(t *testing.T, db data.Database) *record.Resource {
	t.Helper()
	ctx := context.Background()
	res := &record.Resource{
		ResourceIdentifier: "res_overlap_" + fake.LetterN(8),
		Description:        "Orders\nBilling",
	}
	require.NoError(t, db.CreateResource(ctx, nil, res))
	t.Cleanup(func() { _ = db.DeleteResource(context.Background(), nil, res.ID) })
	return res
}

// GetResourceByIDForUpdate is the locking read Resource Settings takes as the first statement of
// each transaction attempt (#1202 decision 6): it answers the resource as last committed even
// after an earlier read fixed MySQL's snapshot, and holds the row until the transaction ends.
func TestGetResourceByIDForUpdate(t *testing.T) {
	ctx := context.Background()
	res := createResourceSettingsOverlapFixture(t, database)

	plain, err := database.GetResourceByID(ctx, nil, res.ID)
	require.NoError(t, err)

	tx := beginTx(t)
	locked, err := database.GetResourceByIDForUpdate(ctx, tx, res.ID)
	require.NoError(t, err)
	assert.Equal(t, plain, locked, "the same resource GetResourceByID reads")
	require.NoError(t, database.RollbackTransaction(ctx, tx))

	t.Run("a resource that is not there is nil", func(t *testing.T) {
		tx := beginTx(t)
		missing, err := database.GetResourceByIDForUpdate(ctx, tx, res.ID+1_000_000)
		require.NoError(t, err)
		assert.Nil(t, missing)
	})

	t.Run("without a transaction the statement would autocommit and release the row", func(t *testing.T) {
		_, err := database.GetResourceByIDForUpdate(ctx, nil, res.ID)
		require.Error(t, err)
	})
}

func TestGetResourceByIDForUpdate_ReadsWhatCommittedAfterAnEarlierRead(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	res := createResourceSettingsOverlapFixture(t, database)

	tx := beginTx(t)
	_, err := database.GetResourceByID(ctx, tx, res.ID)
	require.NoError(t, err)

	changed, err := other.GetResourceByID(ctx, nil, res.ID)
	require.NoError(t, err)
	require.NotNil(t, changed)
	changed.Description = "Orders\r\nBilling"
	require.NoError(t, other.UpdateResource(ctx, nil, changed))

	locked, err := database.GetResourceByIDForUpdate(ctx, tx, res.ID)
	require.NoError(t, err)
	require.NotNil(t, locked)
	assert.Equal(t, changed.Description, locked.Description, "the locking read answers the change committed after the first read")

	plain, err := database.GetResourceByID(ctx, tx, res.ID)
	require.NoError(t, err)
	require.NotNil(t, plain)
	if dbType() == data.MySQL {
		assert.Equal(t, "Orders\nBilling", plain.Description, "on MySQL a plain read answers the snapshot the first read fixed")
	} else {
		assert.Equal(t, changed.Description, plain.Description, "elsewhere a plain read answers what committed too")
	}
}

func TestGetResourceByIDForUpdate_HoldsTheRowUntilTheTransactionEnds(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	res := createResourceSettingsOverlapFixture(t, database)

	holder := beginTx(t)
	_, err := database.GetResourceByIDForUpdate(ctx, holder, res.ID)
	require.NoError(t, err)

	writer := goBlocked(t, "a resource update", holder, func(reached func()) error {
		tx, err := other.BeginTransaction(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = other.RollbackTransaction(ctx, tx) }()
		edit := *res
		edit.Description = "Updated while held"
		reached()
		if err := other.UpdateResource(ctx, tx, &edit); err != nil {
			return err
		}
		return other.CommitTransaction(ctx, tx)
	})
	writer.requireBlocked(t)
	writer.requireStillWaiting(t)

	require.NoError(t, database.CommitTransaction(ctx, holder))
	require.NoError(t, writer.await(t), "the update goes through once the holder commits")
}

// pausedAfterResourceTxLock parks HandleResourceUpdatePut inside its transaction right after
// GetResourceByIDForUpdate and before writing, so a competing writer passes its pre-transaction
// GetResourceByID on every engine (including locking READ COMMITTED on SQL Server) and blocks
// specifically on GetResourceByIDForUpdate.
type pausedAfterResourceTxLock struct {
	data.Database
	b *barrier
}

func (d *pausedAfterResourceTxLock) GetResourceByIDForUpdate(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error) {
	res, err := d.Database.GetResourceByIDForUpdate(ctx, tx, resourceID)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return res, err
}

func runResourceSettingsOverlapTest(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	res := createResourceSettingsOverlapFixture(t, primary)
	resIDStr := strconv.FormatInt(res.ID, 10)
	manageResourcesScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageResourcesPermissionIdentifier

	expected := &api.ExpectedResourceSettings{
		ResourceIdentifier: res.ResourceIdentifier,
		Description:        res.Description,
	}
	winnerBody, err := json.Marshal(api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier + "_won",
		Description:        "Orders\r\nBilling",
		ExpectedSettings:   expected,
	})
	require.NoError(t, err)

	// Competing writer edits a disjoint field (description only) from the same loaded baseline.
	loserBody, err := json.Marshal(api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier,
		Description:        "Stale description edit",
		ExpectedSettings:   expected,
	})
	require.NoError(t, err)

	b := newBarrier(t, "winning resource settings save")
	winnerAudit := &recoveryAuditRecorder{}
	winnerDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		winnerDone <- serveAdminAPI(ctx,
			apihandlers.HandleResourceUpdatePut(&pausedAfterResourceTxLock{Database: primary, b: b}, inputvalidation.NewIdentifierValidator(), winnerAudit),
			http.MethodPut, "/api/v1/admin/resources/"+resIDStr,
			map[string]string{"id": resIDStr}, winnerBody, "editor-a", manageResourcesScope)
	}()
	holder := b.awaitParked(t)

	loserAudit := &recoveryAuditRecorder{}
	loser := goBlocked(t, "competing resource settings save waiting for resource row lock", holder, func(reached func()) *httptest.ResponseRecorder {
		loserDB := &beforeTxHook{Database: secondary, hook: reached}
		return serveAdminAPI(ctx,
			apihandlers.HandleResourceUpdatePut(loserDB, inputvalidation.NewIdentifierValidator(), loserAudit),
			http.MethodPut, "/api/v1/admin/resources/"+resIDStr,
			map[string]string{"id": resIDStr}, loserBody, "editor-b", manageResourcesScope)
	})
	loser.requireBlocked(t)
	loser.requireStillWaiting(t)

	b.releaseParked()
	winnerRR := awaitWorker(t, "winning resource settings save", winnerDone)
	require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

	afterWinner, err := primary.GetResourceByID(ctx, nil, res.ID)
	require.NoError(t, err)
	require.NotNil(t, afterWinner)

	loserRR := loser.await(t)
	require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.NotContains(t, loserRR.Body.String(), res.ResourceIdentifier+"_won", "conflict must not disclose current values")

	afterLoser, err := primary.GetResourceByID(ctx, nil, res.ID)
	require.NoError(t, err)
	require.NotNil(t, afterLoser)
	assert.Equal(t, res.ResourceIdentifier+"_won", afterLoser.ResourceIdentifier)
	assert.Equal(t, "Orders\r\nBilling", afterLoser.Description)
	assert.Equal(t, afterWinner.UpdatedAt, afterLoser.UpdatedAt, "refused stale save must not change updated_at")

	assert.Equal(t, []string{audit.EventUpdatedResource}, winnerAudit.events)
	assert.Empty(t, loserAudit.events, "refused stale save must emit no audit event")
}

func TestResourceSettingsSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused(t *testing.T) {
	skipIfSQLite(t)
	runResourceSettingsOverlapTest(t, database, secondDatabase(t))
}

func TestResourceSettingsSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runResourceSettingsOverlapTest(t, f.primary, f.secondary)
}

func TestResourceSettingsSave_SequentialStaleWriteRefusedOnEveryEngine(t *testing.T) {
	ctx := context.Background()
	res := createResourceSettingsOverlapFixture(t, database)
	resIDStr := strconv.FormatInt(res.ID, 10)
	manageResourcesScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageResourcesPermissionIdentifier

	// Intervening write changes only line endings (LF -> CRLF) after the stale writer's pre-tx read.
	interveningBody, err := json.Marshal(api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier,
		Description:        "Orders\r\nBilling",
		ExpectedSettings: &api.ExpectedResourceSettings{
			ResourceIdentifier: res.ResourceIdentifier,
			Description:        "Orders\nBilling",
		},
	})
	require.NoError(t, err)

	staleBody, err := json.Marshal(api.UpdateResourceRequest{
		ResourceIdentifier: res.ResourceIdentifier + "_stale",
		Description:        "Orders\nBilling",
		ExpectedSettings: &api.ExpectedResourceSettings{
			ResourceIdentifier: res.ResourceIdentifier,
			Description:        "Orders\nBilling",
		},
	})
	require.NoError(t, err)

	var interveningRR *httptest.ResponseRecorder
	staleDB := &beforeTxHook{
		Database: database,
		hook: func() {
			interveningRR = serveAdminAPI(ctx,
				apihandlers.HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/resources/"+resIDStr,
				map[string]string{"id": resIDStr}, interveningBody, "editor-a", manageResourcesScope)
		},
	}

	staleAudit := &recoveryAuditRecorder{}
	staleRR := serveAdminAPI(ctx,
		apihandlers.HandleResourceUpdatePut(staleDB, inputvalidation.NewIdentifierValidator(), staleAudit),
		http.MethodPut, "/api/v1/admin/resources/"+resIDStr,
		map[string]string{"id": resIDStr}, staleBody, "editor-b", manageResourcesScope)

	require.True(t, staleDB.fired)
	require.NotNil(t, interveningRR)
	require.Equal(t, http.StatusOK, interveningRR.Code, interveningRR.Body.String())

	require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(staleRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.Empty(t, staleAudit.events)

	stored, err := database.GetResourceByID(ctx, nil, res.ID)
	require.NoError(t, err)
	assert.Equal(t, res.ResourceIdentifier, stored.ResourceIdentifier)
	assert.Equal(t, "Orders\r\nBilling", stored.Description)
}
