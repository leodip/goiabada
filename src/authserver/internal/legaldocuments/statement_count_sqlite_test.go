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

// The readers of legal documents — Owed (sign-in completion, silent sign-in, password grant,
// acceptance step), ForClient (registration form), and AcceptedBy (the Account Hub, a user's page in the
// admin console, the user data export) — must make a fixed number of database statements regardless
// of how many versions exist and up to 1,000 distinct IDs (candidate document IDs for Owed and
// ForClient, accepted version IDs for AcceptedBy; one more statement per further 1,000), and must
// not load a version's Markdown (#747).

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
	assertVersionsQueryAskedForIDs(t, withUnpublishedStmts, 6)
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
			assertVersionsQueryAskedForIDs(t, withUnpublishedStmts, 6)
		})
	}
}

// assertVersionsQueryAskedForIDs verifies that one statement read legal_document_versions,
// asked for wantIDs ids, and did not select markdown.
func assertVersionsQueryAskedForIDs(t *testing.T, statements []string, wantIDs int) {
	t.Helper()
	var versionQueries []string
	for _, stmt := range statements {
		if strings.Contains(stmt, "legal_document_versions") {
			versionQueries = append(versionQueries, stmt)
		}
	}
	require.Len(t, versionQueries, 1, "expected one query against legal_document_versions, got %v", versionQueries)
	assert.Equal(t, wantIDs, strings.Count(versionQueries[0], "?"),
		"the versions query should carry one placeholder per id: %s",
		versionQueries[0])
	assert.NotContains(t, strings.ToLower(versionQueries[0]), "markdown",
		"the versions query must leave markdown out: %s", versionQueries[0])
}

func createTestUserForLegalDocs(t *testing.T, db *sqlitedb.Database, email string) *record.User {
	t.Helper()
	user := &record.User{
		Enabled: true,
		Subject: "sub-" + email,
		Email:   email,
	}
	require.NoError(t, db.CreateUser(context.Background(), nil, user))
	return user
}

func TestAcceptedBy_StatementCountDoesNotGrowWithDocumentsOrVersions(t *testing.T) {
	ctx := context.Background()
	// 100,000 characters, the API's bound: loading it would show in the returned record and in SQL.
	markdown := strings.Repeat("0123456789", 10_000)

	seed := func(t *testing.T, docCount, versionsPerDoc int, acceptedIndexes [][2]int) (*sqlitedb.Database, int64) {
		t.Helper()
		db := newLoggedSQLiteDB(t)
		user := createTestUserForLegalDocs(t, db, "reader@example.com")

		versionIDs := make([][]int64, docCount)
		for d := 0; d < docCount; d++ {
			doc := &record.LegalDocument{
				ShortName:        "doc-" + strconv.Itoa(d+1),
				Kind:             record.LegalDocumentKindMustAccept,
				AppliesToAllApps: true,
			}
			require.NoError(t, db.CreateLegalDocument(ctx, nil, doc))
			versionIDs[d] = make([]int64, versionsPerDoc)
			for v := 1; v <= versionsPerDoc; v++ {
				ver := &record.LegalDocumentVersion{
					PublishedAt:     time.Date(2026, 10, 1, 9, v, 0, 0, time.UTC),
					LegalDocumentID: doc.ID,
					VersionNumber:   v,
					Title:           "Doc " + strconv.Itoa(d+1) + " v" + strconv.Itoa(v),
					Markdown:        markdown,
				}
				require.NoError(t, db.CreateLegalDocumentVersion(ctx, nil, ver))
				versionIDs[d][v-1] = ver.ID
			}
		}

		for i, pair := range acceptedIndexes {
			require.NoError(t, db.CreateLegalDocumentAcceptance(ctx, nil, &record.LegalDocumentAcceptance{
				AcceptedAt:             time.Date(2026, 10, 2, 10, i, 0, 0, time.UTC),
				UserID:                 user.ID,
				LegalDocumentVersionID: versionIDs[pair[0]][pair[1]],
			}))
		}
		return db, user.ID
	}

	run := func(t *testing.T, db *sqlitedb.Database, userID int64) ([]string, []legaldocuments.Accepted) {
		t.Helper()
		var accepted []legaldocuments.Accepted
		var err error
		stmts := captureSQLStatements(t, func() {
			accepted, err = legaldocuments.AcceptedBy(ctx, db, userID)
		})
		require.NoError(t, err)
		return stmts, accepted
	}

	// A user who accepted nothing makes one read and reads no versions or documents.
	noneDB, noneUserID := seed(t, 5, 4, nil)
	noneStmts, noneAccepted := run(t, noneDB, noneUserID)
	assert.Len(t, noneStmts, 1, "a user who accepted nothing makes one read")
	assert.Empty(t, noneAccepted)

	// One document of one version, accepted.
	oneDB, oneUserID := seed(t, 1, 1, [][2]int{{0, 0}})
	oneStmts, oneAccepted := run(t, oneDB, oneUserID)

	// Five documents of four versions, user accepted six versions across all five documents
	// (including an earlier version and the current version of doc-1).
	manyDB, manyUserID := seed(t, 5, 4, [][2]int{
		{0, 0},
		{1, 3},
		{2, 1},
		{3, 3},
		{4, 2},
		{0, 3},
	})
	manyStmts, manyAccepted := run(t, manyDB, manyUserID)

	assert.Len(t, oneStmts, 3, "1 document of 1 version: acceptances, versions by id, all documents")
	assert.Len(t, manyStmts, 3, "5 documents of 4 versions: same 3 statements")
	assert.Len(t, manyStmts, len(oneStmts), "statement count must not grow with documents or versions")

	require.Len(t, oneAccepted, 1)
	assert.Equal(t, "doc-1", oneAccepted[0].Document.ShortName)
	assert.Equal(t, 1, oneAccepted[0].Version.VersionNumber)
	assert.Empty(t, oneAccepted[0].Version.Markdown, "AcceptedBy must not load Markdown")

	require.Len(t, manyAccepted, 6)
	wantOrder := []struct {
		shortName string
		version   int
	}{
		{"doc-1", 4},
		{"doc-5", 3},
		{"doc-4", 4},
		{"doc-3", 2},
		{"doc-2", 4},
		{"doc-1", 1},
	}
	for i, want := range wantOrder {
		assert.Equal(t, want.shortName, manyAccepted[i].Document.ShortName, "latest acceptance first, index %d", i)
		assert.Equal(t, want.version, manyAccepted[i].Version.VersionNumber, "index %d", i)
		assert.Empty(t, manyAccepted[i].Version.Markdown, "AcceptedBy must not load Markdown, index %d", i)
	}

	assertVersionsQueryAskedForIDs(t, manyStmts, 6)
}
