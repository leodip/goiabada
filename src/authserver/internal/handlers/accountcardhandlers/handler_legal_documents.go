package accountcardhandlers

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
)

func (d *Deps) handleLegalDocumentsGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		_, acceptances, err := accountops.ListLegalDocumentAcceptances(r.Context(), d.Database, cc.user.Subject, d.BaseURL)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		bind := d.baseBind(r, cc, CardLegalDocuments)
		bind["layoutWide"] = true
		bind["acceptances"] = acceptances
		if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_legal_documents.html", bind); err != nil {
			d.Renderer.InternalServerError(w, r, err)
		}
	}
}
