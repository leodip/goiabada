package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The admin API's list of legal documents (batching document IDs) and a client's legal documents
// (batching candidate document IDs) must each make a fixed number of database statements regardless
// of how many versions exist and up to 1,000 distinct IDs (two more statements per further 1,000),
// and must not load a version's Markdown (#747).

func newLoggedLegalSQLiteDB(t *testing.T) *sqlitedb.Database {
	t.Helper()
	path := filepath.Join(t.TempDir(), "legal-documents-api.db")
	sqlitedbtest.WriteMigrated(t, path)
	db, err := sqlitedb.New(t.Context(), "file:"+path, true)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func captureAPISQLStatements(t *testing.T, fn func()) []string {
	t.Helper()
	logs := logtest.CaptureSlog(t)
	fn()
	var statements []string
	for _, r := range logs.Records() {
		if r.Message == "sql" {
			stmt, _ := r.Attrs["statement"].(string)
			statements = append(statements, stmt)
		}
	}
	return statements
}

func createLegalTestClient(t *testing.T, db *sqlitedb.Database, identifier string) *record.Client {
	t.Helper()
	client := &record.Client{
		ClientIdentifier: identifier,
		Enabled:          true,
		IsPublic:         true,
	}
	require.NoError(t, db.CreateClient(context.Background(), nil, client))
	return client
}

// seedAdminLegalDocuments seeds publishedDocs published documents (each with versionsPerDoc
// versions carrying 100,000 characters of Markdown) and unpublishedDocs never-published documents.
// When selectedClientIDs has at least two ids and publishedDocs > 1, the last published document is
// scoped to those clients in reverse id order so tests can observe that apps stay in the order they
// were added.
func seedAdminLegalDocuments(t *testing.T, db *sqlitedb.Database, publishedDocs, versionsPerDoc, unpublishedDocs int,
	selectedClientIDs ...int64) {
	t.Helper()
	ctx := context.Background()
	// 100,000 characters, the API's bound: loading it would show in the SQL and statement cost.
	markdown := strings.Repeat("0123456789", 10_000)

	for d := 0; d < publishedDocs; d++ {
		appliesToAll := true
		if len(selectedClientIDs) > 0 && d == publishedDocs-1 && publishedDocs > 1 {
			appliesToAll = false
		}
		doc := &record.LegalDocument{
			ShortName:        "doc-" + strconv.Itoa(d+1),
			Kind:             record.LegalDocumentKindMustAccept,
			AppliesToAllApps: appliesToAll,
		}
		require.NoError(t, db.CreateLegalDocument(ctx, nil, doc))
		if !appliesToAll {
			for _, cid := range selectedClientIDs {
				require.NoError(t, db.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{
					LegalDocumentID: doc.ID,
					ClientID:        cid,
				}))
			}
		}
		for v := 1; v <= versionsPerDoc; v++ {
			require.NoError(t, db.CreateLegalDocumentVersion(ctx, nil, &record.LegalDocumentVersion{
				PublishedAt:     time.Date(2026, 10, 1, 9, v, 0, 0, time.UTC),
				LegalDocumentID: doc.ID,
				VersionNumber:   v,
				Title:           "Doc " + strconv.Itoa(d+1) + " v" + strconv.Itoa(v),
				Markdown:        markdown,
			}))
		}
	}
	for u := 0; u < unpublishedDocs; u++ {
		doc := &record.LegalDocument{
			ShortName:        "unpublished-" + strconv.Itoa(u+1),
			Kind:             record.LegalDocumentKindMustAccept,
			DraftTitle:       sql.NullString{String: "Draft " + strconv.Itoa(u+1), Valid: true},
			DraftMarkdown:    sql.NullString{String: "# Draft", Valid: true},
			AppliesToAllApps: true,
		}
		require.NoError(t, db.CreateLegalDocument(ctx, nil, doc))
	}
}

func assertBatchedVersionsAndAppsQueries(t *testing.T, statements []string, wantIDs int) {
	t.Helper()
	var versionQueries []string
	var appQueries []string
	for _, stmt := range statements {
		if strings.Contains(stmt, "legal_document_versions") {
			versionQueries = append(versionQueries, stmt)
		}
		if strings.Contains(stmt, "legal_documents_clients") && strings.Contains(stmt, "WHERE legal_document_id") {
			appQueries = append(appQueries, stmt)
		}
	}
	require.Len(t, versionQueries, 1, "expected one query against legal_document_versions, got %v", versionQueries)
	assert.Equal(t, wantIDs, strings.Count(versionQueries[0], "?"),
		"the versions query should carry one placeholder per id: %s", versionQueries[0])
	assert.NotContains(t, strings.ToLower(versionQueries[0]), "markdown",
		"the versions query must leave markdown out: %s", versionQueries[0])

	require.Len(t, appQueries, 1, "expected one batched query against legal_documents_clients by document id, got %v", appQueries)
	assert.Equal(t, wantIDs, strings.Count(appQueries[0], "?"),
		"the apps query should carry one placeholder per id: %s", appQueries[0])
}

func TestHandleLegalDocumentsGet_StatementCountDoesNotGrowWithDocumentsOrVersions(t *testing.T) {
	run := func(t *testing.T, publishedDocs, versionsPerDoc, unpublishedDocs int) ([]string, api.GetLegalDocumentsResponse, []int64) {
		t.Helper()
		db := newLoggedLegalSQLiteDB(t)
		var addedOrder []int64
		if publishedDocs > 1 {
			first := createLegalTestClient(t, db, "alpha")
			second := createLegalTestClient(t, db, "beta")
			// Add second before first so the added order differs from client_id order.
			addedOrder = []int64{second.ID, first.ID}
		}
		seedAdminLegalDocuments(t, db, publishedDocs, versionsPerDoc, unpublishedDocs, addedOrder...)

		var rr *httptest.ResponseRecorder
		stmts := captureAPISQLStatements(t, func() {
			rr = httptest.NewRecorder()
			HandleLegalDocumentsGet(db).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/admin/legal-documents", nil))
		})
		require.Equal(t, http.StatusOK, rr.Code)

		var resp api.GetLegalDocumentsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		return stmts, resp, addedOrder
	}

	noneStmts, noneResp, _ := run(t, 0, 0, 0)
	assert.Len(t, noneStmts, 1, "no documents: only GetAllLegalDocuments")
	assert.Empty(t, noneResp.LegalDocuments)

	oneStmts, oneResp, _ := run(t, 1, 1, 0)
	manyStmts, manyResp, addedOrder := run(t, 5, 4, 0)
	withUnpublishedStmts, withUnpublishedResp, _ := run(t, 5, 4, 1)

	assert.Len(t, oneStmts, 3, "1 document of 1 version: all docs, current versions, apps")
	assert.Len(t, manyStmts, 3, "5 documents of 4 versions: same 3 statements")
	assert.Len(t, manyStmts, len(oneStmts), "statement count must not grow with documents or versions")
	assert.Len(t, withUnpublishedStmts, 3, "including a never-published document stays at 3 statements")

	require.Len(t, oneResp.LegalDocuments, 1)
	assert.Equal(t, "doc-1", oneResp.LegalDocuments[0].ShortName)
	assert.Equal(t, 1, oneResp.LegalDocuments[0].CurrentVersion)
	assert.Equal(t, "Doc 1 v1", oneResp.LegalDocuments[0].Title)

	require.Len(t, manyResp.LegalDocuments, 5)
	for i, doc := range manyResp.LegalDocuments {
		assert.Equal(t, "doc-"+strconv.Itoa(i+1), doc.ShortName, "in id order")
		assert.Equal(t, 4, doc.CurrentVersion, "latest version")
		assert.Equal(t, "Doc "+strconv.Itoa(i+1)+" v4", doc.Title)
	}
	assert.Equal(t, record.LegalDocumentAppliesToSelectedApps, manyResp.LegalDocuments[4].AppliesTo)
	assert.Equal(t, addedOrder, manyResp.LegalDocuments[4].ClientIDs, "a document's apps stay in the order they were added")

	require.Len(t, withUnpublishedResp.LegalDocuments, 6)
	unpublished := withUnpublishedResp.LegalDocuments[5]
	assert.Equal(t, "unpublished-1", unpublished.ShortName)
	assert.Equal(t, 0, unpublished.CurrentVersion, "a never-published document stays listed with no current version")
	assert.Equal(t, "Draft 1", unpublished.Title)
	assert.Nil(t, unpublished.PublishedAt)

	assertBatchedVersionsAndAppsQueries(t, withUnpublishedStmts, 6)
}

func TestHandleClientLegalDocumentsGet_StatementCountDoesNotGrowWithDocumentsOrVersions(t *testing.T) {
	ctx := context.Background()

	run := func(t *testing.T, publishedDocs, versionsPerDoc, unpublishedDocs int, seedNonMatching bool) ([]string, api.GetClientLegalDocumentsResponse, []int64) {
		t.Helper()
		db := newLoggedLegalSQLiteDB(t)
		target := createLegalTestClient(t, db, "shop")
		other := createLegalTestClient(t, db, "billing")
		// Put other before target when linking a selected-apps document: other.ID > target.ID,
		// so added order is [other.ID, target.ID], distinct from client_id order.
		addedOrder := []int64{other.ID, target.ID}
		seedAdminLegalDocuments(t, db, publishedDocs, versionsPerDoc, unpublishedDocs, addedOrder...)

		if seedNonMatching {
			retired := &record.LegalDocument{
				ShortName:        "retired-doc",
				Kind:             record.LegalDocumentKindMustAccept,
				RetiredAt:        sql.NullTime{Time: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC), Valid: true},
				AppliesToAllApps: true,
			}
			require.NoError(t, db.CreateLegalDocument(ctx, nil, retired))
			require.NoError(t, db.CreateLegalDocumentVersion(ctx, nil, &record.LegalDocumentVersion{
				PublishedAt:     time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC),
				LegalDocumentID: retired.ID,
				VersionNumber:   1,
				Title:           "Retired v1",
				Markdown:        "# Retired",
			}))

			otherOnly := &record.LegalDocument{
				ShortName:        "other-only",
				Kind:             record.LegalDocumentKindForInformation,
				AppliesToAllApps: false,
			}
			require.NoError(t, db.CreateLegalDocument(ctx, nil, otherOnly))
			require.NoError(t, db.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{
				LegalDocumentID: otherOnly.ID,
				ClientID:        other.ID,
			}))
		}

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/"+strconv.FormatInt(target.ID, 10)+"/legal-documents", nil)
		req.SetPathValue("id", strconv.FormatInt(target.ID, 10))

		var rr *httptest.ResponseRecorder
		stmts := captureAPISQLStatements(t, func() {
			rr = httptest.NewRecorder()
			HandleClientLegalDocumentsGet(db).ServeHTTP(rr, req)
		})
		require.Equal(t, http.StatusOK, rr.Code)

		var resp api.GetClientLegalDocumentsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		return stmts, resp, addedOrder
	}

	noneStmts, noneResp, _ := run(t, 0, 0, 0, false)
	assert.Len(t, noneStmts, 3, "no documents: client, all docs, client links")
	assert.Empty(t, noneResp.LegalDocuments)

	noCandidateStmts, noCandidateResp, _ := run(t, 0, 0, 0, true)
	assert.Len(t, noCandidateStmts, 3, "no matching candidate: client, all docs, client links")
	assert.Empty(t, noCandidateResp.LegalDocuments)

	oneStmts, oneResp, _ := run(t, 1, 1, 0, true)
	manyStmts, manyResp, addedOrder := run(t, 5, 4, 0, true)
	withUnpublishedStmts, withUnpublishedResp, _ := run(t, 5, 4, 1, true)

	assert.Len(t, oneStmts, 5, "1 candidate of 1 version: client, all docs, client links, current versions, apps")
	assert.Len(t, manyStmts, 5, "5 candidates of 4 versions: same 5 statements")
	assert.Len(t, manyStmts, len(oneStmts), "statement count must not grow with documents or versions")
	assert.Len(t, withUnpublishedStmts, 5, "an unpublished candidate stays at the same 5 statements")

	require.Len(t, oneResp.LegalDocuments, 1)
	assert.Equal(t, "doc-1", oneResp.LegalDocuments[0].ShortName)
	assert.Equal(t, 1, oneResp.LegalDocuments[0].CurrentVersion)

	require.Len(t, manyResp.LegalDocuments, 5)
	for i, doc := range manyResp.LegalDocuments {
		assert.Equal(t, "doc-"+strconv.Itoa(i+1), doc.ShortName, "in id order")
		assert.Equal(t, 4, doc.CurrentVersion, "latest version")
	}
	assert.Equal(t, record.LegalDocumentAppliesToSelectedApps, manyResp.LegalDocuments[4].AppliesTo)
	assert.Equal(t, addedOrder, manyResp.LegalDocuments[4].ClientIDs, "a candidate's apps stay in the order they were added")

	require.Len(t, withUnpublishedResp.LegalDocuments, 6, "a never-published candidate stays listed alongside published ones")
	unpublished := withUnpublishedResp.LegalDocuments[5]
	assert.Equal(t, "unpublished-1", unpublished.ShortName)
	assert.Equal(t, 0, unpublished.CurrentVersion, "a never-published candidate has no current version")
	assert.Equal(t, "Draft 1", unpublished.Title)
	assert.Nil(t, unpublished.PublishedAt)

	assertBatchedVersionsAndAppsQueries(t, withUnpublishedStmts, 6)
}
