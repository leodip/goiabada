package handlers

import (
	"context"
	"database/sql"
	"html/template"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A legal document's public page makes three database statements for every shown page — the
// document, its versions without their Markdown, and the one version shown with its Markdown —
// regardless of how many documents or versions exist. Unknown, retired, never-published documents
// and missing versions answer not found before any version's Markdown is read (#747 decision 3).

func newLoggedLegalPageSQLiteDB(t *testing.T) *sqlitedb.Database {
	t.Helper()
	path := filepath.Join(t.TempDir(), "legal-page.db")
	sqlitedbtest.WriteMigrated(t, path)
	db, err := sqlitedb.New(t.Context(), "file:"+path, true)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func captureLegalPageSQLStatements(t *testing.T, fn func()) []string {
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

func seedPublicLegalDocuments(t *testing.T, db *sqlitedb.Database, docs, versionsPerDoc int) {
	t.Helper()
	ctx := context.Background()
	padding := strings.Repeat("0123456789", 9_900)

	for d := 1; d <= docs; d++ {
		doc := &record.LegalDocument{
			ShortName:        "doc-" + strconv.Itoa(d),
			Kind:             record.LegalDocumentKindForInformation,
			AppliesToAllApps: true,
		}
		require.NoError(t, db.CreateLegalDocument(ctx, nil, doc))
		for v := 1; v <= versionsPerDoc; v++ {
			marker := "Body of doc-" + strconv.Itoa(d) + " version " + strconv.Itoa(v)
			require.NoError(t, db.CreateLegalDocumentVersion(ctx, nil, &record.LegalDocumentVersion{
				PublishedAt:     time.Date(2026, 10, v, 9, 0, 0, 0, time.UTC),
				LegalDocumentID: doc.ID,
				VersionNumber:   v,
				Title:           "Doc " + strconv.Itoa(d) + " v" + strconv.Itoa(v),
				Markdown:        marker + "\n\n" + padding,
			}))
		}
	}
}

func servePublicLegalPage(t *testing.T, db *sqlitedb.Database, shortName, version string) ([]string, map[string]interface{}) {
	t.Helper()
	pageRenderer := handlersmocks.NewPageRenderer(t)
	var bind map[string]interface{}
	pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/legal_document.html", mock.Anything).
		Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

	stmts := captureLegalPageSQLStatements(t, func() {
		HandleLegalDocumentGet(pageRenderer, db).ServeHTTP(httptest.NewRecorder(), legalDocumentRequest(shortName, version))
	})
	require.NotNil(t, bind)
	return stmts, bind
}

func assertPublicPageStatements(t *testing.T, stmts []string) {
	t.Helper()
	require.Len(t, stmts, 3, "a shown public page executes 3 statements: document, version summaries, one version with Markdown; got %v", stmts)
	assert.Contains(t, stmts[0], "legal_documents")
	assert.Contains(t, stmts[1], "legal_document_versions")
	assert.NotContains(t, strings.ToLower(stmts[1]), "markdown",
		"the list of versions must omit markdown: %s", stmts[1])
	assert.Contains(t, stmts[2], "legal_document_versions")
	assert.Contains(t, strings.ToLower(stmts[2]), "markdown",
		"the single-version read must carry markdown: %s", stmts[2])
	assert.Contains(t, strings.ToLower(stmts[2]), "version_number",
		"the single-version read must select one version by number: %s", stmts[2])
}

func TestHandleLegalDocumentGet_StatementCountDoesNotGrowWithDocumentsOrVersions(t *testing.T) {
	oneDB := newLoggedLegalPageSQLiteDB(t)
	seedPublicLegalDocuments(t, oneDB, 1, 1)
	oneStmts, oneBind := servePublicLegalPage(t, oneDB, "doc-1", "")
	assertPublicPageStatements(t, oneStmts)
	assert.Equal(t, "Doc 1 v1", oneBind["documentTitle"])
	assert.Contains(t, string(oneBind["documentHTML"].(template.HTML)), "Body of doc-1 version 1")
	assert.Equal(t, 1, oneBind["versionNumber"])
	assert.Equal(t, true, oneBind["isCurrent"])
	assert.Equal(t, []legalDocumentVersionLink{{Number: 1}}, oneBind["versions"])

	manyDB := newLoggedLegalPageSQLiteDB(t)
	seedPublicLegalDocuments(t, manyDB, 5, 4)

	currentStmts, currentBind := servePublicLegalPage(t, manyDB, "doc-1", "")
	assertPublicPageStatements(t, currentStmts)
	assert.Len(t, currentStmts, len(oneStmts), "statement count must not grow with documents or versions")
	assert.Equal(t, "Doc 1 v4", currentBind["documentTitle"])
	assert.Contains(t, string(currentBind["documentHTML"].(template.HTML)), "Body of doc-1 version 4")
	assert.NotContains(t, string(currentBind["documentHTML"].(template.HTML)), "Body of doc-1 version 1")
	assert.Equal(t, 4, currentBind["versionNumber"])
	assert.Equal(t, true, currentBind["isCurrent"])
	assert.Equal(t, []legalDocumentVersionLink{{Number: 1}, {Number: 2}, {Number: 3}, {Number: 4}}, currentBind["versions"])

	earlierStmts, earlierBind := servePublicLegalPage(t, manyDB, "doc-1", "2")
	assertPublicPageStatements(t, earlierStmts)
	assert.Equal(t, "Doc 1 v2", earlierBind["documentTitle"])
	assert.Contains(t, string(earlierBind["documentHTML"].(template.HTML)), "Body of doc-1 version 2")
	assert.NotContains(t, string(earlierBind["documentHTML"].(template.HTML)), "Body of doc-1 version 4")
	assert.Equal(t, 2, earlierBind["versionNumber"])
	assert.Equal(t, false, earlierBind["isCurrent"])
	assert.Equal(t, 4, earlierBind["currentVersionNumber"])
}

func TestHandleLegalDocumentGet_NotFoundStopsBeforeReadingVersionMarkdown(t *testing.T) {
	ctx := context.Background()
	db := newLoggedLegalPageSQLiteDB(t)
	seedPublicLegalDocuments(t, db, 1, 2)

	retired := &record.LegalDocument{
		ShortName:        "retired-doc",
		Kind:             record.LegalDocumentKindForInformation,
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

	unpublished := &record.LegalDocument{
		ShortName:        "draft-only",
		Kind:             record.LegalDocumentKindForInformation,
		DraftTitle:       sql.NullString{String: "Draft", Valid: true},
		DraftMarkdown:    sql.NullString{String: "# Draft", Valid: true},
		AppliesToAllApps: true,
	}
	require.NoError(t, db.CreateLegalDocument(ctx, nil, unpublished))

	for _, tc := range []struct {
		name      string
		shortName string
		version   string
		wantStmts int
	}{
		{"unknown document", "no-such-doc", "", 1},
		{"retired document", "retired-doc", "", 1},
		{"never published", "draft-only", "", 2},
		{"missing version", "doc-1", "99", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			pageRenderer.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			stmts := captureLegalPageSQLStatements(t, func() {
				HandleLegalDocumentGet(pageRenderer, db).ServeHTTP(httptest.NewRecorder(), legalDocumentRequest(tc.shortName, tc.version))
			})
			require.Len(t, stmts, tc.wantStmts)
			for _, stmt := range stmts {
				if strings.Contains(stmt, "legal_document_versions") {
					assert.NotContains(t, strings.ToLower(stmt), "markdown",
						"not-found path must not read a version's markdown: %s", stmt)
				}
			}
		})
	}
}
