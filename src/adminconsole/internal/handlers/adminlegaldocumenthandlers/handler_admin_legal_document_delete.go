package adminlegaldocumenthandlers

import (
	"context"
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// legalDocumentDeleteAPI is what the delete page needs: the document it confirms, and the delete.
type legalDocumentDeleteAPI interface {
	legalDocumentReader
	DeleteLegalDocument(ctx context.Context, accessToken string, legalDocumentID int64) error
}

// renderDelete draws the delete confirmation of the document beside extra. A published document is
// never deleted, so the record of what users accepted is kept: its page says to retire it instead
// and offers no deletion.
func renderDelete(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, doc api.LegalDocumentResponse,
	extra map[string]interface{}) {
	bind := map[string]interface{}{
		"doc":        doc,
		"published":  doc.CurrentVersion > 0,
		"mustAccept": doc.Kind == kindMustAccept,
	}
	for k, v := range extra {
		bind[k] = v
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_legal_documents_delete.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

func HandleDeleteGet(
	httpHelper HTTPHelper,
	apiClient legalDocumentReader,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		token, ok := accessToken(httpHelper, w, r)
		if !ok {
			return
		}
		detail, ok := loadLegalDocument(httpHelper, w, r, apiClient, token)
		if !ok {
			return
		}

		renderDelete(httpHelper, w, r, detail.LegalDocument, nil)
	}
}

// HandleDeletePost deletes a document never published, once its short name is typed. The API
// refuses a published one, whatever the page offered.
func HandleDeletePost(
	httpHelper HTTPHelper,
	apiClient legalDocumentDeleteAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		token, ok := accessToken(httpHelper, w, r)
		if !ok {
			return
		}
		detail, ok := loadLegalDocument(httpHelper, w, r, apiClient, token)
		if !ok {
			return
		}
		doc := detail.LegalDocument

		typed := r.PostFormValue("shortName")

		renderError := func(message, errorField string) {
			renderDelete(httpHelper, w, r, doc, map[string]interface{}{
				"error":          message,
				"errorField":     errorField,
				"typedShortName": typed,
			})
		}

		if typed == "" {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.legal_document_delete.short_name_required"), "shortName")
			return
		}
		if typed != doc.ShortName {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.legal_document_delete.short_name_mismatch"), "shortName")
			return
		}

		if err := apiClient.DeleteLegalDocument(r.Context(), token, doc.ID); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/legal-documents/%v/delete", doc.ID))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				errorField := "shortName"
				if render.IsAccessRefused(err) {
					errorField = "form"
				}
				renderError(message, errorField)
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/legal-documents", baseURL), http.StatusFound)
	}
}
