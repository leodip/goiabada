package accountcardhandlers

import (
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
)

func (d *Deps) handleDataGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		bind := d.baseBind(r, cc, CardData)
		bind["formAction"] = cardURL("/account/data", cc.flowID)
		if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_data.html", bind); err != nil {
			d.Renderer.InternalServerError(w, r, err)
		}
	}
}

func (d *Deps) handleDataPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		res, err := accountops.PrepareAccountExport(ctx, d.Database, accountops.PrepareAccountExportInput{
			Subject:    cc.user.Subject,
			Settings:   cc.settings,
			BaseURL:    d.BaseURL,
			ExportedAt: d.now(),
		})
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		payload, err := json.MarshalIndent(res.Document, "", "  ")
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		payload = append(payload, '\n')

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="account-data.json"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if _, writeErr := w.Write(payload); writeErr != nil {
			return
		}
		accountops.RecordAccountExportAudit(ctx, d.AuditLogger, res.UserID, cc.user.Subject)
	}
}
