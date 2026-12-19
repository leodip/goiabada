package accountops

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
)

// LegalDocumentAcceptancesDatabase is the narrow database port for listing the
// caller's legal document acceptances.
type LegalDocumentAcceptancesDatabase interface {
	legaldocuments.AcceptedDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// ListLegalDocumentAcceptances returns the caller's legal document acceptances,
// latest first, with each version's public URL derived from baseURL.
func ListLegalDocumentAcceptances(
	ctx context.Context,
	database LegalDocumentAcceptancesDatabase,
	subject string,
	baseURL string,
) (int64, []api.LegalDocumentAcceptanceResponse, error) {
	user, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return 0, nil, err
	}
	if user == nil {
		return 0, nil, ErrUserNotFound
	}

	accepted, err := legaldocuments.AcceptedBy(ctx, database, user.ID)
	if err != nil {
		return user.ID, nil, err
	}

	acceptances := make([]api.LegalDocumentAcceptanceResponse, 0, len(accepted))
	for i := range accepted {
		a := &accepted[i]
		acceptances = append(acceptances,
			apimapping.ToLegalDocumentAcceptanceResponse(&a.Acceptance, &a.Document, &a.Version, baseURL))
	}
	return user.ID, acceptances, nil
}
