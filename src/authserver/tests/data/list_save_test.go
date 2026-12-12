package datatests

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The list-save pattern on real engines, through the client redirect-URI save (#428, #1135): one
// transaction per save, taking AcquireManagePermissionRow first so overlapping saves serialize,
// reading the stored rows on the transaction and refusing the save with 409 CONCURRENT_UPDATE when
// they differ from the list the caller loaded. The handler's unit tests prove each failure is
// handed to RunInTransaction and each plan is the one replaceSet returns; what only an engine
// shows is what that buys: a failure rolls the whole save back, two overlapping saves serialize
// with one committed replacement and one stale 409 (no merged rows or duplicates), legacy
// duplicate rows are repaired by the next save, and a save from a list that has since changed is
// refused with nothing written.

// countingAuditLogger stands in for the audit logger, counting the events a save emits.
type countingAuditLogger struct {
	mu     sync.Mutex
	events int
}

func (a *countingAuditLogger) Log(context.Context, string, map[string]interface{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events++
}

func (a *countingAuditLogger) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.events
}

// redirectURIInsertRefused passes every write through and refuses every redirect URI insert, so a
// save that deletes before it inserts has committed nothing only if the delete was rolled back.
type redirectURIInsertRefused struct {
	data.Database
}

func (d redirectURIInsertRefused) CreateRedirectURI(context.Context, *sql.Tx, *record.RedirectURI) error {
	return errs.New("the redirect URI insert was refused")
}

// pausedAfterRedirectURIRead parks the save after it has read the stored rows on its transaction,
// and so after it has decided that they are the list its caller loaded, and before it writes.
// The reload after the commit passes a nil transaction and goes straight through.
type pausedAfterRedirectURIRead struct {
	data.Database
	b *barrier
}

func (d pausedAfterRedirectURIRead) ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error {
	err := d.Database.ClientLoadRedirectURIs(ctx, tx, client)
	if tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// createRedirectClient creates a client whose authorization code flow is enabled, which the save
// requires, holding the given redirect URIs. It also ensures the authserver:manage permission row
// exists so redirect-save tests pass even when run alone (#1135).
func createRedirectClient(t *testing.T, uris ...string) *record.Client {
	t.Helper()
	managePermissionRow(t)
	client := &record.Client{
		ClientIdentifier:         "list_save_" + fake.LetterN(8),
		Description:              "List save client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	for _, uri := range uris {
		require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
			&record.RedirectURI{ClientID: client.ID, URI: uri}))
	}
	return client
}

// saveRedirectURIs serves one save through the real handler against db, with no router.
func saveRedirectURIs(t *testing.T, db data.Database, auditLogger apihandlers.AuditLogger, clientID int64,
	wanted, expected []string) *httptest.ResponseRecorder {

	t.Helper()
	return serveRedirectURIsSave(db, auditLogger, clientID, redirectURIsSaveBody(t, wanted, expected))
}

// redirectURIsSaveBody encodes one save's request body.
func redirectURIsSaveBody(t *testing.T, wanted, expected []string) []byte {
	t.Helper()
	body, err := json.Marshal(api.UpdateClientRedirectURIsRequest{RedirectURIs: wanted, ExpectedRedirectURIs: expected})
	require.NoError(t, err)
	return body
}

// serveRedirectURIsSave serves one encoded save through the real handler against db, with no
// router. It takes no *testing.T, so a worker goroutine can call it: require stops a test only
// from the test's own goroutine, so the body is encoded and checked there first.
func serveRedirectURIsSave(db data.Database, auditLogger apihandlers.AuditLogger, clientID int64, body []byte) *httptest.ResponseRecorder {
	id := strconv.FormatInt(clientID, 10)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/"+id+"/redirect-uris", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("id", id)
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{ID: 1})

	rr := httptest.NewRecorder()
	apihandlers.HandleClientRedirectURIsPut(db, auditLogger).ServeHTTP(rr, req.WithContext(ctx))
	return rr
}

// storedRedirectURIs reads the client's rows back, one entry per row, so a duplicate shows twice.
func storedRedirectURIs(t *testing.T, clientID int64) []string {
	t.Helper()
	rows, err := database.GetRedirectURIsByClientID(context.Background(), nil, clientID)
	require.NoError(t, err)
	uris := make([]string, 0, len(rows))
	for _, row := range rows {
		uris = append(uris, row.URI)
	}
	return uris
}

// A save that removes one URI and adds another, whose insert fails after its delete, leaves the
// stored list exactly as it was: the delete is rolled back with the insert. Written
// autocommitted, as the save was before #428, the removal stayed committed under the 500 (#264).
func TestRedirectURISave_AnInsertFailingAfterTheDeleteLeavesTheStoredListAsItWas(t *testing.T) {
	client := createRedirectClient(t, "https://a.example.com/cb", "https://b.example.com/cb")
	auditLogger := &countingAuditLogger{}

	rr := saveRedirectURIs(t, redirectURIInsertRefused{Database: database}, auditLogger, client.ID,
		[]string{"https://a.example.com/cb", "https://c.example.com/cb"},
		[]string{"https://a.example.com/cb", "https://b.example.com/cb"})

	assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	assert.ElementsMatch(t, []string{"https://a.example.com/cb", "https://b.example.com/cb"},
		storedRedirectURIs(t, client.ID), "the delete of b was rolled back with the refused insert of c")
	assert.Zero(t, auditLogger.count(), "a save that committed nothing audits nothing")
}

// Two saves of one client's redirect URIs, both loaded from the same list and overlapping on a real
// engine: the first is parked after its read while still holding AcquireManagePermissionRow, and
// the second attempts to enter its transaction and waits on that lock. Releasing the first lets it
// commit its replacement; the second then proceeds under the lock, sees the stored list no longer
// matches what it loaded, rolls back with 409 CONCURRENT_UPDATE, writes nothing, and emits no
// audit event. Neither merged rows nor duplicates are left behind (#1135 decision 2).
//
// MySQL, PostgreSQL and SQL Server only: SQLite has one connection, so two saves cannot overlap.
func TestRedirectURISave_TwoOverlappingSavesSerializeAndStaleListIsRefused(t *testing.T) {
	skipIfSQLite(t)

	const (
		a = "https://a.example.com/cb"
		x = "https://x.example.com/cb"
		y = "https://y.example.com/cb"
		z = "https://z.example.com/cb"
	)
	client := createRedirectClient(t, a)
	loaded := []string{a}
	other := secondDatabase(t)
	auditLogger := &countingAuditLogger{}

	b := newBarrier(t, "the first redirect URI save")
	first := make(chan *httptest.ResponseRecorder, 1)
	firstBody := redirectURIsSaveBody(t, []string{a, x, z}, loaded)
	go func() {
		first <- serveRedirectURIsSave(pausedAfterRedirectURIRead{Database: database, b: b}, auditLogger,
			client.ID, firstBody)
	}()
	holder := b.awaitParked(t)

	secondBody := redirectURIsSaveBody(t, []string{a, y, z}, loaded)
	second := goBlocked(t, "the second redirect URI save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		secondDB := &beforeTxHook{Database: other, hook: reached}
		return serveRedirectURIsSave(secondDB, auditLogger, client.ID, secondBody)
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	b.releaseParked()
	firstRR := awaitWorker(t, "the first redirect URI save", first)
	require.Equal(t, http.StatusOK, firstRR.Code, firstRR.Body.String())

	secondRR := second.await(t)
	require.Equal(t, http.StatusConflict, secondRR.Code, secondRR.Body.String())
	assert.Contains(t, secondRR.Body.String(), "CONCURRENT_UPDATE")

	assert.ElementsMatch(t, []string{a, x, z}, storedRedirectURIs(t, client.ID),
		"only the winning replacement persists, with no merged rows or duplicates")
	assert.Equal(t, 1, auditLogger.count(), "only the winning committed save audits")
}

// Legacy duplicate redirect URI rows (such as rows left by older deployments or seeded directly)
// are collapsed to one copy by the next save because replaceSet deletes every extra copy of a
// wanted key, and a save carrying an outdated expected list is refused 409 CONCURRENT_UPDATE with
// nothing written (#428, #1135).
func TestRedirectURISave_LegacyDuplicateIsRepairedAndOutdatedListIsRefused(t *testing.T) {
	const (
		a = "https://a.example.com/cb"
		b = "https://b.example.com/cb"
		c = "https://c.example.com/cb"
	)
	client := createRedirectClient(t, a, b, b)
	require.ElementsMatch(t, []string{a, b, b}, storedRedirectURIs(t, client.ID), "legacy duplicate is present before repair")
	auditLogger := &countingAuditLogger{}

	repair := saveRedirectURIs(t, database, auditLogger, client.ID, []string{a, b, c}, []string{a, b})
	require.Equal(t, http.StatusOK, repair.Code, repair.Body.String())
	assert.ElementsMatch(t, []string{a, b, c}, storedRedirectURIs(t, client.ID),
		"the save collapsed the duplicate row and kept one copy")
	assert.Equal(t, 1, auditLogger.count(), "the committed repair audited once")

	outdated := saveRedirectURIs(t, database, auditLogger, client.ID, []string{a}, []string{a, b})
	assert.Equal(t, http.StatusConflict, outdated.Code, outdated.Body.String())
	assert.Contains(t, outdated.Body.String(), "CONCURRENT_UPDATE")
	assert.ElementsMatch(t, []string{a, b, c}, storedRedirectURIs(t, client.ID),
		"the save from the outdated list removed nothing")
	assert.Equal(t, 1, auditLogger.count(), "the refused save audited nothing")
}
