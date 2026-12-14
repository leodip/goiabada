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

// pausedAfterGroupTxRead parks HandleGroupUpdatePut inside its transaction after reloading the
// group under AcquireManagePermissionRow and before writing, so the competing writer passes its
// pre-transaction GetGroupByID on every engine (including locking READ COMMITTED on SQL Server)
// and blocks specifically on AcquireManagePermissionRow.
type pausedAfterGroupTxRead struct {
	data.Database
	b *barrier
}

func (d *pausedAfterGroupTxRead) GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error) {
	group, err := d.Database.GetGroupByID(ctx, tx, groupID)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return group, err
}

func createGroupSettingsOverlapFixture(t *testing.T, db data.Database) *record.Group {
	t.Helper()
	ctx := context.Background()
	ensureManagePermissionOn(t, db)
	group := &record.Group{
		GroupIdentifier:      "grp_overlap_" + fake.LetterN(8),
		Description:          "Sales\nSupport",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	require.NoError(t, db.CreateGroup(ctx, nil, group))
	t.Cleanup(func() { _ = db.DeleteGroup(context.Background(), nil, group.ID) })
	return group
}

func ensureManagePermissionOn(t *testing.T, db data.Database) {
	t.Helper()
	ctx := context.Background()
	res, err := db.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	if res == nil {
		res = &record.Resource{
			ResourceIdentifier: builtin.AuthServerResourceIdentifier,
			Description:        "Auth server",
		}
		require.NoError(t, db.CreateResource(ctx, nil, res))
	}
	perms, err := db.GetPermissionsByResourceID(ctx, nil, res.ID)
	require.NoError(t, err)
	for _, p := range perms {
		if p.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			return
		}
	}
	require.NoError(t, db.CreatePermission(ctx, nil, &record.Permission{
		ResourceID:           res.ID,
		PermissionIdentifier: builtin.ManagePermissionIdentifier,
		Description:          "Manage",
	}))
}

func runGroupSettingsOverlapTest(t *testing.T, primary, secondary data.Database) {
	t.Helper()
	ctx := context.Background()
	group := createGroupSettingsOverlapFixture(t, primary)
	groupIDStr := strconv.FormatInt(group.ID, 10)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	expected := &api.ExpectedGroupSettings{
		GroupIdentifier:      group.GroupIdentifier,
		Description:          group.Description,
		IncludeInIDToken:     group.IncludeInIDToken,
		IncludeInAccessToken: group.IncludeInAccessToken,
	}
	winnerBody, err := json.Marshal(api.UpdateGroupRequest{
		GroupIdentifier:      group.GroupIdentifier + "_won",
		Description:          "Sales\r\nSupport",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		ExpectedSettings:     expected,
	})
	require.NoError(t, err)

	// Competing writer edits a disjoint field (includeInAccessToken) from the same loaded baseline.
	loserBody, err := json.Marshal(api.UpdateGroupRequest{
		GroupIdentifier:      group.GroupIdentifier,
		Description:          group.Description,
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		ExpectedSettings:     expected,
	})
	require.NoError(t, err)

	b := newBarrier(t, "winning group settings save")
	winnerAudit := &recoveryAuditRecorder{}
	winnerDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		winnerDone <- serveAdminAPI(ctx,
			apihandlers.HandleGroupUpdatePut(&pausedAfterGroupTxRead{Database: primary, b: b}, inputvalidation.NewIdentifierValidator(), winnerAudit),
			http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
			map[string]string{"id": groupIDStr}, winnerBody, "editor-a", manageScope)
	}()
	holder := b.awaitParked(t)

	loserAudit := &recoveryAuditRecorder{}
	loser := goBlocked(t, "competing group settings save waiting for administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		loserDB := &beforeTxHook{Database: secondary, hook: reached}
		return serveAdminAPI(ctx,
			apihandlers.HandleGroupUpdatePut(loserDB, inputvalidation.NewIdentifierValidator(), loserAudit),
			http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
			map[string]string{"id": groupIDStr}, loserBody, "editor-b", manageScope)
	})
	loser.requireBlocked(t)
	loser.requireStillWaiting(t)

	b.releaseParked()
	winnerRR := awaitWorker(t, "winning group settings save", winnerDone)
	require.Equal(t, http.StatusOK, winnerRR.Code, winnerRR.Body.String())

	afterWinner, err := primary.GetGroupByID(ctx, nil, group.ID)
	require.NoError(t, err)
	require.NotNil(t, afterWinner)

	loserRR := loser.await(t)
	require.Equal(t, http.StatusConflict, loserRR.Code, loserRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(loserRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.NotContains(t, loserRR.Body.String(), group.GroupIdentifier+"_won", "conflict must not disclose current values")

	afterLoser, err := primary.GetGroupByID(ctx, nil, group.ID)
	require.NoError(t, err)
	require.NotNil(t, afterLoser)
	assert.Equal(t, group.GroupIdentifier+"_won", afterLoser.GroupIdentifier)
	assert.Equal(t, "Sales\r\nSupport", afterLoser.Description)
	assert.True(t, afterLoser.IncludeInIDToken)
	assert.False(t, afterLoser.IncludeInAccessToken)
	assert.Equal(t, afterWinner.UpdatedAt, afterLoser.UpdatedAt, "refused stale save must not change updated_at")

	assert.Equal(t, []string{audit.EventUpdatedGroup}, winnerAudit.events)
	assert.Empty(t, loserAudit.events, "refused stale save must emit no audit event")
}

func TestGroupSettingsSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused(t *testing.T) {
	skipIfSQLite(t)
	runGroupSettingsOverlapTest(t, database, secondDatabase(t))
}

func TestGroupSettingsSave_TwoOverlappingSavesSerializeAndStaleWriterIsRefused_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runGroupSettingsOverlapTest(t, f.primary, f.secondary)
}

func TestGroupSettingsSave_SequentialStaleWriteRefusedOnEveryEngine(t *testing.T) {
	ctx := context.Background()
	group := createGroupSettingsOverlapFixture(t, database)
	groupIDStr := strconv.FormatInt(group.ID, 10)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	// Intervening write changes only line endings (LF -> CRLF) after the stale writer's pre-tx read.
	interveningBody, err := json.Marshal(api.UpdateGroupRequest{
		GroupIdentifier:      group.GroupIdentifier,
		Description:          "Sales\r\nSupport",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		ExpectedSettings: &api.ExpectedGroupSettings{
			GroupIdentifier:      group.GroupIdentifier,
			Description:          "Sales\nSupport",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
		},
	})
	require.NoError(t, err)

	staleBody, err := json.Marshal(api.UpdateGroupRequest{
		GroupIdentifier:      group.GroupIdentifier,
		Description:          "Sales\nSupport",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
		ExpectedSettings: &api.ExpectedGroupSettings{
			GroupIdentifier:      group.GroupIdentifier,
			Description:          "Sales\nSupport",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
		},
	})
	require.NoError(t, err)

	var interveningRR *httptest.ResponseRecorder
	staleDB := &beforeTxHook{
		Database: database,
		hook: func() {
			interveningRR = serveAdminAPI(ctx,
				apihandlers.HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
				map[string]string{"id": groupIDStr}, interveningBody, "editor-a", manageScope)
		},
	}

	staleAudit := &recoveryAuditRecorder{}
	staleRR := serveAdminAPI(ctx,
		apihandlers.HandleGroupUpdatePut(staleDB, inputvalidation.NewIdentifierValidator(), staleAudit),
		http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
		map[string]string{"id": groupIDStr}, staleBody, "editor-b", manageScope)

	require.True(t, staleDB.fired)
	require.NotNil(t, interveningRR)
	require.Equal(t, http.StatusOK, interveningRR.Code, interveningRR.Body.String())

	require.Equal(t, http.StatusConflict, staleRR.Code, staleRR.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(staleRR.Body.Bytes(), &errResp))
	assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)
	assert.Empty(t, staleAudit.events)

	stored, err := database.GetGroupByID(ctx, nil, group.ID)
	require.NoError(t, err)
	assert.Equal(t, "Sales\r\nSupport", stored.Description)
	assert.True(t, stored.IncludeInIDToken)
	assert.False(t, stored.IncludeInAccessToken)
}
