package apihandlers

import (
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

type accountExportDatabase = accountops.ExportDatabase

// HandleAccountExportGet - GET /api/v1/account/export
func HandleAccountExportGet(database accountExportDatabase, auditLogger AuditLogger, baseURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		extendWriteDeadline(w, r, userExportWriteTimeout)

		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		prepared, err := accountops.PrepareAccountExport(r.Context(), database, accountops.PrepareAccountExportInput{
			Subject:    subject,
			Settings:   settings,
			BaseURL:    baseURL,
			ExportedAt: time.Now(),
		})
		if err != nil {
			if prepared.UserID > 0 {
				writeAccountOpsError(w, r, err, "user_id", prepared.UserID)
			} else {
				writeAccountOpsError(w, r, err)
			}
			return
		}
		if !writeUserExport(w, r, prepared.Document) {
			return
		}

		accountops.RecordAccountExportAudit(r.Context(), auditLogger, prepared.UserID, subject)
	}
}
