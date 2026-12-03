package legaldocuments

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// Accepted is one version a user accepted: the acceptance, the version, and its document as it is
// now, retired or not.
type Accepted struct {
	Acceptance record.LegalDocumentAcceptance
	Document   record.LegalDocument
	Version    record.LegalDocumentVersion
}

// AcceptedDatabase is what reading a user's acceptances needs: the acceptances, the versions they
// name, and every document. data.Database satisfies it.
type AcceptedDatabase interface {
	GetLegalDocumentAcceptancesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.LegalDocumentAcceptance, error)
	GetLegalDocumentVersionsByIDs(ctx context.Context, tx *sql.Tx, versionIDs []int64) ([]record.LegalDocumentVersion, error)
	GetAllLegalDocuments(ctx context.Context, tx *sql.Tx) ([]record.LegalDocument, error)
}

// AcceptedBy answers every version the user accepted, the latest acceptance first, retired
// documents included (#622 decision 10). An acceptance is written once, at the moment the user
// accepts, so the latest is the one stored last. Only the versions the user accepted are read,
// without their Markdown (#747).
func AcceptedBy(ctx context.Context, db AcceptedDatabase, userID int64) ([]Accepted, error) {
	acceptances, err := db.GetLegalDocumentAcceptancesByUserID(ctx, nil, userID)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the user's legal document acceptances")
	}
	if len(acceptances) == 0 {
		return []Accepted{}, nil
	}

	versionIDs := make([]int64, 0, len(acceptances))
	seen := make(map[int64]bool, len(acceptances))
	for _, acceptance := range acceptances {
		if !seen[acceptance.LegalDocumentVersionID] {
			seen[acceptance.LegalDocumentVersionID] = true
			versionIDs = append(versionIDs, acceptance.LegalDocumentVersionID)
		}
	}

	versions, err := db.GetLegalDocumentVersionsByIDs(ctx, nil, versionIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the legal document versions")
	}
	versionsByID := make(map[int64]record.LegalDocumentVersion, len(versions))
	for _, version := range versions {
		versionsByID[version.ID] = version
	}
	for _, id := range versionIDs {
		if _, ok := versionsByID[id]; !ok {
			// The version's foreign key has no cascade, so a version a user accepted is never
			// deleted, and neither is its document.
			return nil, errs.New("a legal document version the user accepted was not found")
		}
	}

	docs, err := db.GetAllLegalDocuments(ctx, nil)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the legal documents")
	}
	docsByID := make(map[int64]record.LegalDocument, len(docs))
	for _, doc := range docs {
		docsByID[doc.ID] = doc
	}

	accepted := make([]Accepted, 0, len(acceptances))
	for i := len(acceptances) - 1; i >= 0; i-- {
		acceptance := acceptances[i]
		version := versionsByID[acceptance.LegalDocumentVersionID]
		doc, ok := docsByID[version.LegalDocumentID]
		if !ok {
			return nil, errs.New("a legal document the user accepted was not found")
		}
		accepted = append(accepted, Accepted{Acceptance: acceptance, Document: doc, Version: version})
	}
	return accepted, nil
}
