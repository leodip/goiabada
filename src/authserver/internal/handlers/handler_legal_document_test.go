package handlers

import (
	"database/sql"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A legal document's public pages (#622 decision 5): the current version at /legal/{shortName},
// each version at /legal/{shortName}/versions/{version}, and the not-found page for anything not
// published or retired.

// privacyNotice is a published document for information, at version 2.
func privacyNotice() (*record.LegalDocument, []record.LegalDocumentVersion) {
	return &record.LegalDocument{ID: 9, ShortName: "privacy", Kind: record.LegalDocumentKindForInformation},
		[]record.LegalDocumentVersion{
			{LegalDocumentID: 9, VersionNumber: 1, Title: "Privacy notice", Markdown: "We keep your **email**.",
				PublishedAt: time.Date(2026, 3, 4, 23, 30, 0, 0, time.UTC)},
			{LegalDocumentID: 9, VersionNumber: 2, Title: "Privacy notice, revised", Markdown: "We keep your *address*.",
				PublishedAt: time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)},
		}
}

// legalDocumentRequest is a GET of the page, its path values bound as the router binds them.
func legalDocumentRequest(shortName, version string) *http.Request {
	path := "/legal/" + shortName
	if version != "" {
		path += "/versions/" + version
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.SetPathValue("shortName", shortName)
	if version != "" {
		req.SetPathValue("version", version)
	}
	return req
}

// servedBind serves the page over the document and versions given and answers what it rendered.
func servedBind(t *testing.T, doc *record.LegalDocument, versions []record.LegalDocumentVersion, version string) map[string]interface{} {
	t.Helper()
	return servedBindFor(t, doc, versions, legalDocumentRequest(doc.ShortName, version))
}

// versionSummaries copies versions with Markdown cleared, as
// GetLegalDocumentVersionsByLegalDocumentID returns them (#747 decision 3).
func versionSummaries(versions []record.LegalDocumentVersion) []record.LegalDocumentVersion {
	if versions == nil {
		return nil
	}
	out := make([]record.LegalDocumentVersion, len(versions))
	for i, v := range versions {
		v.Markdown = ""
		out[i] = v
	}
	return out
}

// servedBindFor serves req over the document and versions given and answers what it rendered.
// GetLegalDocumentVersionsByLegalDocumentID returns summaries without Markdown, and
// GetLegalDocumentVersion returns the single requested (or current) version with its Markdown.
func servedBindFor(t *testing.T, doc *record.LegalDocument, versions []record.LegalDocumentVersion, req *http.Request) map[string]interface{} {
	t.Helper()
	database := datamocks.NewDatabase(t)
	database.EXPECT().GetLegalDocumentByShortName(mock.Anything, (*sql.Tx)(nil), doc.ShortName).Return(doc, nil).Once()
	database.EXPECT().GetLegalDocumentVersionsByLegalDocumentID(mock.Anything, (*sql.Tx)(nil), doc.ID).Return(versionSummaries(versions), nil).Once()
	shown := versions[len(versions)-1]
	if requested := req.PathValue("version"); requested != "" {
		for _, v := range versions {
			if strconv.Itoa(v.VersionNumber) == requested {
				shown = v
				break
			}
		}
	}
	shownCopy := shown
	database.EXPECT().GetLegalDocumentVersion(mock.Anything, (*sql.Tx)(nil), doc.ID, shown.VersionNumber).Return(&shownCopy, nil).Once()
	pageRenderer := handlersmocks.NewPageRenderer(t)
	var bind map[string]interface{}
	pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html", "/legal_document.html", mock.Anything).
		Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).Return(nil).Once()

	HandleLegalDocumentGet(pageRenderer, database).ServeHTTP(httptest.NewRecorder(), req)
	require.NotNil(t, bind)
	return bind
}

func TestHandleLegalDocumentGet_TheCurrentVersion(t *testing.T) {
	doc, versions := privacyNotice()
	bind := servedBind(t, doc, versions, "")

	assert.Equal(t, "Privacy notice, revised", bind["documentTitle"])
	assert.Equal(t, template.HTML("<p>We keep your <em>address</em>.</p>\n"), bind["documentHTML"])
	assert.Equal(t, 2, bind["versionNumber"])
	assert.Equal(t, "2026-10-01", bind["publishedAt"])
	assert.Equal(t, true, bind["isCurrent"])
	assert.Equal(t, []legalDocumentVersionLink{{Number: 1}, {Number: 2}}, bind["versions"])
	assert.Equal(t, "privacy", bind["shortName"])
	assert.Equal(t, true, bind["layoutWide"])
	assert.Contains(t, bind, "ceremonyId")
	assert.Empty(t, bind["ceremonyId"], "a page naming no sign-in")
}

// A page reached from a sign-in names it in its URL, and its links to the document's versions name it
// too, so each is drawn in the brand LinkedSignInPageClient draws the page in (#812). An id of the
// wrong shape is not echoed, and a page naming none binds none.
func TestHandleLegalDocumentGet_TheSignInItsURLNamesIsCarriedOnItsLinks(t *testing.T) {
	signIn := ceremony.NewID()
	for _, tc := range []struct {
		name  string
		query string
		want  string
	}{
		{"a well-formed id", "?ceremony=" + signIn, signIn},
		{"an id of the wrong shape", "?ceremony=" + signIn + "x", ""},
		{"a script", "?ceremony=%3Cscript%3E", ""},
		{"the form field's name is not the parameter", "?ceremonyId=" + signIn, ""},
		{"none", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, versions := privacyNotice()
			req := legalDocumentRequest(doc.ShortName, "1")
			req.URL.RawQuery = strings.TrimPrefix(tc.query, "?")
			bind := servedBindFor(t, doc, versions, req)
			assert.Equal(t, tc.want, bind["ceremonyId"])
		})
	}
}

func TestHandleLegalDocumentGet_AnEarlierVersion(t *testing.T) {
	doc, versions := privacyNotice()
	bind := servedBind(t, doc, versions, "1")

	assert.Equal(t, "Privacy notice", bind["documentTitle"])
	assert.Equal(t, template.HTML("<p>We keep your <strong>email</strong>.</p>\n"), bind["documentHTML"])
	assert.Equal(t, 1, bind["versionNumber"])
	assert.Equal(t, "2026-03-04", bind["publishedAt"], "the publish date in UTC")
	assert.Equal(t, false, bind["isCurrent"])
	assert.Equal(t, 2, bind["currentVersionNumber"])
}

func TestHandleLegalDocumentGet_TheCurrentVersionByNumberIsCurrent(t *testing.T) {
	doc, versions := privacyNotice()
	bind := servedBind(t, doc, versions, "2")
	assert.Equal(t, "Privacy notice, revised", bind["documentTitle"])
	assert.Equal(t, true, bind["isCurrent"])
}

func TestHandleLegalDocumentGet_WhatIsNotPublishedIsNotFound(t *testing.T) {
	retired, retiredVersions := privacyNotice()
	retired.RetiredAt = sql.NullTime{Time: time.Now(), Valid: true}
	doc, versions := privacyNotice()

	for _, tc := range []struct {
		name     string
		doc      *record.LegalDocument
		versions []record.LegalDocumentVersion
		version  string
	}{
		{"an unknown short name", nil, nil, ""},
		{"a retired document", retired, retiredVersions, ""},
		{"a retired document's version", retired, retiredVersions, "1"},
		{"a document never published", &record.LegalDocument{ID: 9, ShortName: "privacy"}, []record.LegalDocumentVersion{}, ""},
		{"a version not published yet", doc, versions, "3"},
		{"version 0", doc, versions, "0"},
		{"a version with a leading zero", doc, versions, "01"},
		{"a version with a sign", doc, versions, "+1"},
		{"a version that is not a number", doc, versions, "one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.EXPECT().GetLegalDocumentByShortName(mock.Anything, (*sql.Tx)(nil), "privacy").Return(tc.doc, nil)
			if tc.doc != nil && !tc.doc.IsRetired() {
				database.EXPECT().GetLegalDocumentVersionsByLegalDocumentID(mock.Anything, (*sql.Tx)(nil), int64(9)).Return(versionSummaries(tc.versions), nil).Once()
			}
			pageRenderer := handlersmocks.NewPageRenderer(t)
			pageRenderer.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			HandleLegalDocumentGet(pageRenderer, database).ServeHTTP(httptest.NewRecorder(), legalDocumentRequest("privacy", tc.version))
		})
	}
}

func TestHandleLegalDocumentGet_AFailedReadIsTheErrorPage(t *testing.T) {
	failure := errors.New("database down")
	doc, versions := privacyNotice()
	for name, setUp := range map[string]func(*datamocks.Database){
		"the document": func(database *datamocks.Database) {
			database.EXPECT().GetLegalDocumentByShortName(mock.Anything, (*sql.Tx)(nil), "privacy").Return(nil, failure).Once()
		},
		"its versions": func(database *datamocks.Database) {
			database.EXPECT().GetLegalDocumentByShortName(mock.Anything, (*sql.Tx)(nil), "privacy").Return(doc, nil).Once()
			database.EXPECT().GetLegalDocumentVersionsByLegalDocumentID(mock.Anything, (*sql.Tx)(nil), int64(9)).Return(nil, failure).Once()
		},
		"the version": func(database *datamocks.Database) {
			database.EXPECT().GetLegalDocumentByShortName(mock.Anything, (*sql.Tx)(nil), "privacy").Return(doc, nil).Once()
			database.EXPECT().GetLegalDocumentVersionsByLegalDocumentID(mock.Anything, (*sql.Tx)(nil), int64(9)).Return(versionSummaries(versions), nil).Once()
			database.EXPECT().GetLegalDocumentVersion(mock.Anything, (*sql.Tx)(nil), int64(9), 2).Return(nil, failure).Once()
		},
	} {
		t.Run(name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			setUp(database)
			pageRenderer := handlersmocks.NewPageRenderer(t)
			pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
				return errors.Is(err, failure)
			})).Return().Once()

			HandleLegalDocumentGet(pageRenderer, database).ServeHTTP(httptest.NewRecorder(), legalDocumentRequest("privacy", ""))
		})
	}
}
