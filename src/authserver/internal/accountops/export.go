package accountops

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/userexport"
	"github.com/leodip/goiabada/core/api"
)

// ExportDatabase is the narrow database port for building the caller's account
// export document.
type ExportDatabase interface {
	userexport.LoadDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// PrepareAccountExportInput holds the plain inputs for building a self-service
// account export document.
type PrepareAccountExportInput struct {
	Subject    string
	Settings   *record.Settings
	BaseURL    string
	ExportedAt time.Time
}

// AccountExportResult holds the built export document and the owner's user ID.
type AccountExportResult struct {
	UserID   int64
	Document api.UserExportResponse
}

// PrepareAccountExport resolves the caller and builds their complete user
// export document through userexport.Load. Callers must invoke
// RecordAccountExportAudit only after the response write succeeds (#782
// decision 4).
func PrepareAccountExport(
	ctx context.Context,
	database ExportDatabase,
	in PrepareAccountExportInput,
) (AccountExportResult, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return AccountExportResult{}, err
	}
	if user == nil {
		return AccountExportResult{}, ErrUserNotFound
	}

	exportedAt := in.ExportedAt
	if exportedAt.IsZero() {
		exportedAt = time.Now()
	}

	document, err := userexport.Load(ctx, database, user, in.Settings, in.BaseURL, exportedAt)
	if err != nil {
		if errors.Is(err, rememberedbrowser.ErrOwnerNotFound) {
			return AccountExportResult{UserID: user.ID}, ErrUserNotFound
		}
		return AccountExportResult{UserID: user.ID}, err
	}

	return AccountExportResult{
		UserID:   user.ID,
		Document: document,
	}, nil
}

// RecordAccountExportAudit emits EventExportedOwnUserData after the export
// response has been written (#782 decision 4).
func RecordAccountExportAudit(ctx context.Context, auditLogger AuditLogger, userID int64, subject string) {
	auditLogger.Log(ctx, audit.EventExportedOwnUserData, map[string]interface{}{
		"user_id":        userID,
		"logged_in_user": subject,
	})
}
