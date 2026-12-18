package adminlegaldocumenthandlers

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// legalDocumentsListAPI is what the list needs: the one read it renders.
type legalDocumentsListAPI interface {
	GetAllLegalDocuments(ctx context.Context, accessToken string) ([]api.LegalDocumentResponse, error)
}

func HandleListGet(
	httpHelper HTTPHelper,
	apiClient legalDocumentsListAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		docs, err := apiClient.GetAllLegalDocuments(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		showRetired := r.URL.Query().Get("showRetired") == "true"
		hasRetired := false
		visible := docs[:0]
		for _, doc := range docs {
			if doc.Retired {
				hasRetired = true
				if !showRetired {
					continue
				}
			}
			visible = append(visible, doc)
		}

		bind := map[string]interface{}{
			"legalDocuments": visible,
			"hasRetired":     hasRetired,
			"showRetired":    showRetired,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_legal_documents.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}
