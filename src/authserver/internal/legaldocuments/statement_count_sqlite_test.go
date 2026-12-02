package legaldocuments_test

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two readers of the documents in effect — Owed (sign-in completion, silent sign-in, password
// grant, acceptance step) and ForClient (registration form) — must make a fixed number of database
// statements regardless of how many documents or versions exist, and must not load a version's
// Markdown (#747).

func newLoggedSQLiteDB(t *testing.T) *sqlitedb.Database {
	t.Helper()
	path := filepath.Join(t.TempDir(), "legal-documents.db")
	sqlitedbtest.WriteMigrated(t, path)
	db, err := sqlitedb.New(t.Context(), "file:"+path, true)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// captureSQLStatements runs fn while capturing every SQL statement logged by db and returns their
// SQL texts in execution order.
func captureSQLStatements(t *testing.T, fn func()) []string {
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

func seedLegalDocuments(t *testing.T, db *sqlitedb.Database, publishedDocs, versionsPerDoc, unpublishedDocs int,
	selectedClientID int64) []record.LegalDocument {
	t.Helper()
	ctx := context.Background()
	// 100,000 characters, the API's bound: loading it would show in the returned record and in SQL.
	markdown := strings.Repeat("0123456789", 10_000)

	var created []record.LegalDocument
	for d := 0; d < publishedDocs; d++ {
		appliesToAll := true
		if selectedClientID != 0 && d == publishedDocs-1 && publishedDocs > 1 {
			appliesToAll = false
		}
		doc := &record.LegalDocument{
			ShortName:        "doc-" + strconv.Itoa(d+1),
			Kind:             record.LegalDocumentKindMustAccept,
			AppliesToAllApps: appliesToAll,
		}
		require.NoError(t, db.CreateLegalDocument(ctx, nil, doc))
		if !appliesToAll {
			require.NoError(t, db.CreateLegalDocumentClient(ctx, nil, &record.LegalDocumentClient{
				LegalDocumentID: doc.ID,
				ClientID:        selectedClientID,
			}))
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
		created = append(created, *doc)
	}
	for u := 0; u < unpublishedDocs; u++ {
		doc := &record.LegalDocument{
			ShortName:        "unpublished-" + strconv.Itoa(u+1),
			Kind:             record.LegalDocumentKindMustAccept,
			AppliesToAllApps: true,
		}
		require.NoError(t, db.CreateLegalDocument(ctx, nil, doc))
	}
	return created
}

func createTestClientForLegalDocs(t *testing.T, db *sqlitedb.Database, identifier string) *record.Client {
	t.Helper()
	client := &record.Client{
		ClientIdentifier: identifier,
		Enabled:          true,
		IsPublic:         true,
	}
	require.NoError(t, db.CreateClient(context.Background(), nil, client))
	return client
}

func TestOwed_StatementCountDoesNotGrowWithDocumentsOrVersions(t *testing.T) {
	ctx := context.Background()

	run := func(t *testing.T, publishedDocs, versionsPerDoc, unpublishedDocs int) ([]string, []legaldocuments.InEffect) {
		t.Helper()
		db := newLoggedSQLiteDB(t)
		client := createTestClientForLegalDocs(t, db, "shop")
		seedLegalDocuments(t, db, publishedDocs, versionsPerDoc, unpublishedDocs, client.ID)

		reader := legaldocuments.NewReader(db)
		var owed []legaldocuments.InEffect
		var err error
		stmts := captureSQLStatements(t, func() {
			owed, err = reader.Owed(ctx, client, 42)
		})
		require.NoError(t, err)
		return stmts, owed
	}

	oneStmts, oneOwed := run(t, 1, 1, 0)
	manyStmts, manyOwed := run(t, 5, 4, 0)
	withUnpublishedStmts, withUnpublishedOwed := run(t, 5, 4, 1)

	assert.Len(t, oneStmts, 4, "1 document of 1 version: client links, all docs, current versions, acceptances")
	assert.Len(t, manyStmts, 4, "5 documents of 4 versions: same 4 statements")
	assert.Len(t, manyStmts, len(oneStmts), "statement count must not grow with documents or versions")
	assert.Len(t, withUnpublishedStmts, 4, "an unpublished candidate stays at the same 4 statements")

	require.Len(t, oneOwed, 1)
	assert.Equal(t, 1, oneOwed[0].Current.VersionNumber)
	assert.Empty(t, oneOwed[0].Current.Markdown, "Owed must not load Markdown")

	require.Len(t, manyOwed, 5)
	for i, doc := range manyOwed {
		assert.Equal(t, "doc-"+strconv.Itoa(i+1), doc.Document.ShortName, "in id order")
		assert.Equal(t, 4, doc.Current.VersionNumber, "latest version")
		assert.Empty(t, doc.Current.Markdown, "Owed must not load Markdown")
	}

	require.Len(t, withUnpublishedOwed, 5, "the never-published candidate is left out of what the user owes")
	for i, doc := range withUnpublishedOwed {
		assert.Equal(t, "doc-"+strconv.Itoa(i+1), doc.Document.ShortName)
		assert.Equal(t, 4, doc.Current.VersionNumber)
		assert.Empty(t, doc.Current.Markdown)
	}
	assertVersionsQueryAskedForCandidates(t, withUnpublishedStmts, 6)
}

func TestForClient_StatementCountDoesNotGrowWithDocumentsOrVersions(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name             string
		clientIdentifier string
		seedClient       bool
		wantStatements   int
	}{
		{name: "no app", clientIdentifier: "", seedClient: false, wantStatements: 2},
		{name: "unknown app", clientIdentifier: "unknown-app", seedClient: false, wantStatements: 3},
		{name: "named client", clientIdentifier: "shop", seedClient: true, wantStatements: 4},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := func(t *testing.T, publishedDocs, versionsPerDoc, unpublishedDocs int) ([]string, []legaldocuments.InEffect) {
				t.Helper()
				db := newLoggedSQLiteDB(t)
				var clientID int64
				if tc.seedClient {
					clientID = createTestClientForLegalDocs(t, db, tc.clientIdentifier).ID
				}
				seedLegalDocuments(t, db, publishedDocs, versionsPerDoc, unpublishedDocs, clientID)

				reader := legaldocuments.NewReader(db)
				var inEffect []legaldocuments.InEffect
				var err error
				stmts := captureSQLStatements(t, func() {
					inEffect, err = reader.ForClient(ctx, tc.clientIdentifier)
				})
				require.NoError(t, err)
				return stmts, inEffect
			}

			oneStmts, oneInEffect := run(t, 1, 1, 0)
			manyStmts, manyInEffect := run(t, 5, 4, 0)
			withUnpublishedStmts, withUnpublishedInEffect := run(t, 5, 4, 1)

			assert.Len(t, oneStmts, tc.wantStatements, "1 document of 1 version")
			assert.Len(t, manyStmts, tc.wantStatements, "5 documents of 4 versions")
			assert.Len(t, manyStmts, len(oneStmts), "statement count must not grow with documents or versions")
			assert.Len(t, withUnpublishedStmts, tc.wantStatements, "an unpublished candidate stays at the same statement count")

			require.Len(t, oneInEffect, 1)
			assert.Equal(t, 1, oneInEffect[0].Current.VersionNumber)
			assert.Empty(t, oneInEffect[0].Current.Markdown, "ForClient must not load Markdown")

			require.Len(t, manyInEffect, 5)
			for i, doc := range manyInEffect {
				assert.Equal(t, "doc-"+strconv.Itoa(i+1), doc.Document.ShortName, "in id order")
				assert.Equal(t, 4, doc.Current.VersionNumber, "latest version")
				assert.Empty(t, doc.Current.Markdown, "ForClient must not load Markdown")
			}

			require.Len(t, withUnpublishedInEffect, 5, "the never-published candidate is left out")
			for i, doc := range withUnpublishedInEffect {
				assert.Equal(t, "doc-"+strconv.Itoa(i+1), doc.Document.ShortName)
				assert.Equal(t, 4, doc.Current.VersionNumber)
				assert.Empty(t, doc.Current.Markdown)
			}
			assertVersionsQueryAskedForCandidates(t, withUnpublishedStmts, 6)
		})
	}
}

// assertVersionsQueryAskedForCandidates verifies that one statement read legal_document_versions,
// asked for wantCandidates ids, and did not select markdown.
func assertVersionsQueryAskedForCandidates(t *testing.T, statements []string, wantCandidates int) {
	t.Helper()
	var versionQueries []string
	for _, stmt := range statements {
		if strings.Contains(stmt, "legal_document_versions") {
			versionQueries = append(versionQueries, stmt)
		}
	}
	require.Len(t, versionQueries, 1, "expected one query against legal_document_versions, got %v", versionQueries)
	assert.Equal(t, wantCandidates, strings.Count(versionQueries[0], "?"),
		"the current-versions query should carry one placeholder per candidate, never-published ones included: %s",
		versionQueries[0])
	assert.NotContains(t, strings.ToLower(versionQueries[0]), "markdown",
		"the current-versions query must leave markdown out: %s", versionQueries[0])
}
