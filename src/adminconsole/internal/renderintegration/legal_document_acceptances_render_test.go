package renderintegration

import (
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
)

// A user's acceptances of legal documents (#622 decision 10): My Account's Legal documents page and
// the user's Legal documents tab, drawn by the real templates in pt-BR from the DTOs the API client
// hands the handlers.

// twoAcceptances is version 1 of "Regras da casa", whose document is retired, accepted after version
// 2 of "Termos de uso", whose document is in effect: the latest first, as the API answers them.
func twoAcceptances() []api.LegalDocumentAcceptanceResponse {
	accepted := time.Date(2026, 10, 21, 14, 5, 0, 0, time.UTC)
	earlier := time.Date(2026, 10, 20, 9, 30, 0, 0, time.UTC)
	url := "https://auth.example/legal/terms/versions/2"
	return []api.LegalDocumentAcceptanceResponse{
		{ID: 4, AcceptedAt: &accepted, LegalDocumentID: 8, ShortName: "house", Version: 1, Title: "Regras da casa", Retired: true},
		{ID: 3, AcceptedAt: &earlier, LegalDocumentID: 7, ShortName: "terms", Version: 2, Title: "Termos de uso", URL: &url},
	}
}

func TestRender_AdminUserLegalDocuments(t *testing.T) {
	t.Run("acceptances", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_users_legal_documents.html", map[string]interface{}{
			"user":        &api.UserResponse{ID: 5, Email: "someone@example.com"},
			"acceptances": twoAcceptances(),
			"page":        "2",
			"query":       "some",
		})

		assert.Contains(t, out, `href="/admin/users/5/legal-documents?page=2&query=some" aria-current="page">Documentos legais</a>`,
			"the tab is marked and keeps the list's page and search")
		assert.Contains(t, out, `href="/admin/legal-documents/8/versions/1">Ver texto`,
			"a retired document's accepted version opens in the console")
		assert.Contains(t, out, `href="/admin/legal-documents/7/versions/2">Ver texto`)
		assert.Contains(t, out, `<span class="font-semibold"><bdi>Regras da casa</bdi></span> <span class="tag">Retirado</span>`)
		assert.NotContains(t, out, `Termos de uso</span> <span class="tag">`, "a document in effect is not marked retired")
		assert.Contains(t, out, `<span class="cell-secondary font-mono text-sm"><bdi dir="ltr">terms</bdi></span>`)
		assert.Contains(t, out, `<td class="sm:whitespace-nowrap" data-label="Aceito em"><bdi dir="ltr">20/10/2026 09:30</bdi></td>`)
		assert.NotContains(t, out, "https://auth.example", "the console opens the text itself")
		assert.Equal(t, 1, strings.Count(out, "<form"), "the tab only reads: its one form is the header's Download data")
		assert.Contains(t, out, `<form method="post" action="/admin/users/5/export">`)
	})

	t.Run("none", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_users_legal_documents.html", map[string]interface{}{
			"user":        &api.UserResponse{ID: 5, Email: "someone@example.com"},
			"acceptances": []api.LegalDocumentAcceptanceResponse{},
			"page":        "",
			"query":       "",
		})

		assert.Contains(t, out, "Este usuário não aceitou nenhum documento legal.")
	})
}
