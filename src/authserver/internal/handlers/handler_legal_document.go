package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/legalmarkdown"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// legalDocumentPageDatabase is what a legal document's public page needs: the document its short
// name names, its versions without Markdown to list and choose from, and the one version it shows
// with its Markdown.
type legalDocumentPageDatabase interface {
	GetLegalDocumentByShortName(ctx context.Context, tx *sql.Tx, shortName string) (*record.LegalDocument, error)
	GetLegalDocumentVersionsByLegalDocumentID(ctx context.Context, tx *sql.Tx, legalDocumentID int64) ([]record.LegalDocumentVersion, error)
	GetLegalDocumentVersion(ctx context.Context, tx *sql.Tx, legalDocumentID int64, versionNumber int) (*record.LegalDocumentVersion, error)
}

// legalDocumentVersionLink is one version the page lists.
type legalDocumentVersionLink struct {
	Number int
}

// HandleLegalDocumentGet answers a legal document's public pages, which need no sign-in (#622
// decision 5): GET /legal/{shortName} shows its current version, and GET
// /legal/{shortName}/versions/{version} the version numbered so, each with its number and publish
// date and a link to every version. Drafts are never public. A document never published, a retired
// one, and a version the document does not have, all answer the not-found page, as an unknown short
// name does. A version is written in its canonical decimal form: versions/01 names no page, so a
// version has one address.
//
// A page linked from a sign-in, its acceptance step or its registration page, names that sign-in in
// its URL, which LinkedSignInPageClient draws it in the brand of (#812 decision 4). Its links to the
// document's other versions name it too, so every version reached from there is drawn in that brand.
// An id of the wrong shape is not echoed.
func HandleLegalDocumentGet(pageRenderer PageRenderer, database legalDocumentPageDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		doc, err := database.GetLegalDocumentByShortName(r.Context(), nil, r.PathValue("shortName"))
		if err != nil {
			pageRenderer.InternalServerError(w, r, errs.Wrap(err, "unable to read the legal document"))
			return
		}
		if doc == nil || doc.IsRetired() {
			pageRenderer.NotFound(w, r)
			return
		}
		versions, err := database.GetLegalDocumentVersionsByLegalDocumentID(r.Context(), nil, doc.ID)
		if err != nil {
			pageRenderer.InternalServerError(w, r, errs.Wrap(err, "unable to read the legal document's versions"))
			return
		}
		if len(versions) == 0 {
			pageRenderer.NotFound(w, r)
			return
		}
		current := versions[len(versions)-1]

		targetNumber := current.VersionNumber
		if requested := r.PathValue("version"); requested != "" {
			found := false
			number, parseErr := strconv.Atoi(requested)
			if parseErr == nil && strconv.Itoa(number) == requested {
				for i := range versions {
					if versions[i].VersionNumber == number {
						targetNumber = number
						found = true
						break
					}
				}
			}
			if !found {
				pageRenderer.NotFound(w, r)
				return
			}
		}

		shown, err := database.GetLegalDocumentVersion(r.Context(), nil, doc.ID, targetNumber)
		if err != nil {
			pageRenderer.InternalServerError(w, r, errs.Wrap(err, "unable to read the legal document's version"))
			return
		}
		if shown == nil {
			pageRenderer.NotFound(w, r)
			return
		}

		documentHTML, err := legalmarkdown.Render(shown.Markdown)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		links := make([]legalDocumentVersionLink, len(versions))
		for i, v := range versions {
			links[i] = legalDocumentVersionLink{Number: v.VersionNumber}
		}

		ceremonyID := r.URL.Query().Get(ceremony.QueryParameter)
		if !ceremony.IsWellFormedID(ceremonyID) {
			ceremonyID = ""
		}

		bind := map[string]interface{}{
			"ceremonyId":           ceremonyID,
			"shortName":            doc.ShortName,
			"documentTitle":        shown.Title,
			"documentHTML":         documentHTML,
			"versionNumber":        shown.VersionNumber,
			"publishedAt":          shown.PublishedAt.UTC().Format("2006-01-02"),
			"isCurrent":            shown.VersionNumber == current.VersionNumber,
			"currentVersionNumber": current.VersionNumber,
			"versions":             links,
			"layoutWide":           true,
		}
		if err := pageRenderer.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/legal_document.html", bind); err != nil {
			pageRenderer.InternalServerError(w, r, err)
		}
	}
}
