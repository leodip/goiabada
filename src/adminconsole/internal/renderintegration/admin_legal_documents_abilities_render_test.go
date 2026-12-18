package renderintegration

import (
	"html/template"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestRender_AdminLegalDocuments_Abilities(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()

	t.Run("list gates New legal document and per-row Delete on legal-documents.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"hasRetired": true,
				"legalDocuments": []api.LegalDocumentResponse{
					legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of use", 1),
					legalDocumentAt(8, "privacy", "for_information", "Privacy notice", 0),
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/legal-documents", "/layouts/menu_layout.html", "/admin_legal_documents.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `href="/admin/legal-documents?showRetired=true">Show retired documents</a>`)
		assert.Contains(t, reader, `/admin/legal-documents/7/draft`)
		assert.Contains(t, reader, `/admin/legal-documents/8/draft`)
		assert.NotContains(t, reader, `/admin/legal-documents/new`)
		assert.NotContains(t, reader, `/admin/legal-documents/8/delete`)

		writer := renderPageWithScope(t, renderer, "/admin/legal-documents", "/layouts/menu_layout.html", "/admin_legal_documents.html",
			bind(), nil, "openid authserver:manage-legal-documents", "en", settings)
		assert.Contains(t, writer, `/admin/legal-documents/new`)
		assert.Contains(t, writer, `/admin/legal-documents/8/delete`)
		assert.NotContains(t, writer, `/admin/legal-documents/7/delete`)
	})

	t.Run("header gates Retire, Restore and Delete on legal-documents.write", func(t *testing.T) {
		published := legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of use", 1)
		unpublished := legalDocumentAt(8, "privacy", "for_information", "Privacy notice", 0)
		retired := legalDocumentAt(9, "old-terms", "must_accept", "Old terms", 2)
		retired.Retired = true
		retiredAt := time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
		retired.RetiredAt = &retiredAt

		for _, tc := range []struct {
			name   string
			doc    api.LegalDocumentResponse
			action string
		}{
			{"published retire", published, `/admin/legal-documents/7/retire`},
			{"retired restore", retired, `/admin/legal-documents/9/restore`},
			{"unpublished delete", unpublished, `/admin/legal-documents/8/delete`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bind := func() map[string]interface{} {
					return map[string]interface{}{
						"doc": tc.doc, "versions": []api.LegalDocumentVersionSummaryResponse{},
						"publishedVersion": "", "retired": false, "restored": false, "mustAccept": tc.doc.Kind == "must_accept",
					}
				}

				reader := renderPageWithScope(t, renderer, "/admin/legal-documents/7/versions", "/layouts/menu_layout.html", "/admin_legal_documents_versions.html",
					bind(), nil, "openid authserver:read-settings", "en", settings)
				assert.NotContains(t, reader, tc.action)
				assert.NotContains(t, reader, `id="btnRetire"`)
				assert.NotContains(t, reader, `id="btnRestore"`)
				assert.NotContains(t, reader, `id="confirmRetire"`)
				assert.NotContains(t, reader, `id="confirmRestore"`)
				assert.Contains(t, reader, `/apps`)
				assert.Contains(t, reader, "Not published yet.")
				assert.NotContains(t, reader, "Publishing the draft makes it version 1.")

				writer := renderPageWithScope(t, renderer, "/admin/legal-documents/7/versions", "/layouts/menu_layout.html", "/admin_legal_documents_versions.html",
					bind(), nil, "openid authserver:manage-legal-documents", "en", settings)
				assert.Contains(t, writer, tc.action)
				assert.Contains(t, writer, "Publishing the draft makes it version 1.")
			})
		}
	})

	t.Run("Draft page draws rendered HTML read-only for a reader with no preview script or write controls", func(t *testing.T) {
		doc := legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of use", 2)
		bind := func(hasDraft, retired bool, markdown string, rendered template.HTML) map[string]interface{} {
			d := doc
			d.Retired = retired
			return map[string]interface{}{
				"doc": d, "shortName": d.ShortName, "title": "Terms of use (2027)",
				"markdown": markdown, "renderedHTML": rendered,
				"hasDraft": hasDraft, "shortNameFixed": true, "nextVersion": 3, "mustAccept": true,
			}
		}

		readerDraft := renderPageWithScope(t, renderer, "/admin/legal-documents/7/draft", "/layouts/menu_layout.html", "/admin_legal_documents_draft.html",
			bind(true, false, "# Terms\n\nBe kind.", template.HTML("<h2>Terms</h2>\n<p>Be kind.</p>\n")),
			nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerDraft, `<h2>Terms</h2>`)
		assert.Contains(t, readerDraft, `<p>Be kind.</p>`)
		assert.Contains(t, readerDraft, "# Terms\n\nBe kind.")
		assert.NotContains(t, readerDraft, `legal-document-preview.js`)
		assert.NotContains(t, readerDraft, `data-preview-url`)
		assert.NotContains(t, readerDraft, `<form`)
		assert.NotContains(t, readerDraft, `id="btnSave"`)
		assert.NotContains(t, readerDraft, `id="btnPublish"`)
		assert.NotContains(t, readerDraft, `/retire`)

		readerNoDraft := renderPageWithScope(t, renderer, "/admin/legal-documents/7/draft", "/layouts/menu_layout.html", "/admin_legal_documents_draft.html",
			bind(false, false, "Current text.", template.HTML("<p>Current text.</p>\n")),
			nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerNoDraft, "There&#39;s no draft: the text below is version 2.")
		assert.NotContains(t, readerNoDraft, "Saving it starts a draft.")
		assert.Contains(t, readerNoDraft, `<p>Current text.</p>`)

		readerRetired := renderPageWithScope(t, renderer, "/admin/legal-documents/7/draft", "/layouts/menu_layout.html", "/admin_legal_documents_draft.html",
			bind(true, true, "Retired text.", template.HTML("<p>Retired text.</p>\n")),
			nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerRetired, "This document is retired.")
		assert.NotContains(t, readerRetired, "Restore it to edit it.")
		assert.NotContains(t, readerRetired, `/restore`)

		readerEmpty := renderPageWithScope(t, renderer, "/admin/legal-documents/7/draft", "/layouts/menu_layout.html", "/admin_legal_documents_draft.html",
			bind(true, false, "", ""),
			nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerEmpty, "No text yet.")
		assert.NotContains(t, readerEmpty, `id="legalDocumentPreview"`)

		writer := renderPageWithScope(t, renderer, "/admin/legal-documents/7/draft", "/layouts/menu_layout.html", "/admin_legal_documents_draft.html",
			bind(true, false, "# Terms", template.HTML("<h2>Terms</h2>\n")),
			nil, "openid authserver:manage-legal-documents", "en", settings)
		assert.Contains(t, writer, `<h2>Terms</h2>`)
		assert.Contains(t, writer, `legal-document-preview.js`)
		assert.Contains(t, writer, `data-preview-url="/admin/legal-documents/preview"`)
		assert.Contains(t, writer, `id="btnSave"`)
		assert.Contains(t, writer, `id="btnPublish"`)
	})

	t.Run("Apps tab draws read-only without form, checkboxes or save for a reader", func(t *testing.T) {
		type appChoice struct {
			ID          int64
			Identifier  string
			Description string
			Selected    bool
		}
		doc := legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of use", 1)
		doc.AppliesTo = "selected_apps"
		doc.ClientIDs = []int64{4}
		bind := func(d api.LegalDocumentResponse, allApps bool) map[string]interface{} {
			return map[string]interface{}{
				"doc":     d,
				"allApps": allApps,
				"apps": []appChoice{
					{ID: 4, Identifier: "shop", Description: "The shop", Selected: true},
					{ID: 6, Identifier: "blog", Description: "", Selected: false},
				},
				"expectedClientIds": d.ClientIDs,
				"noApps":            d.AppliesTo != "all_apps" && len(d.ClientIDs) == 0,
			}
		}

		readerSelected := renderPageWithScope(t, renderer, "/admin/legal-documents/7/apps", "/layouts/menu_layout.html", "/admin_legal_documents_apps.html",
			bind(doc, false), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerSelected, "Selected apps")
		assert.Contains(t, readerSelected, "shop")
		assert.Contains(t, readerSelected, "The shop")
		assert.NotContains(t, readerSelected, "blog")
		assert.NotContains(t, readerSelected, `<form`)
		assert.NotContains(t, readerSelected, `<input `)
		assert.NotContains(t, readerSelected, `id="btnSaveApps"`)
		assert.NotContains(t, readerSelected, `legal-document-apps.js`)
		assert.Contains(t, readerSelected, "The apps whose users this document is for.")
		assert.NotContains(t, readerSelected, "Choose the apps")

		noAppsDoc := doc
		noAppsDoc.ClientIDs = []int64{}
		readerNoApps := renderPageWithScope(t, renderer, "/admin/legal-documents/7/apps", "/layouts/menu_layout.html", "/admin_legal_documents_apps.html",
			bind(noAppsDoc, false), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerNoApps, "No app is selected, so this document applies to nobody.")
		assert.NotContains(t, readerNoApps, "Select its apps, or choose All apps.")

		retiredDoc := doc
		retiredDoc.Retired = true
		readerRetired := renderPageWithScope(t, renderer, "/admin/legal-documents/7/apps", "/layouts/menu_layout.html", "/admin_legal_documents_apps.html",
			bind(retiredDoc, false), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerRetired, "This document is retired, so it applies to no app.")
		assert.NotContains(t, readerRetired, "Restore it to change them.")

		writer := renderPageWithScope(t, renderer, "/admin/legal-documents/7/apps", "/layouts/menu_layout.html", "/admin_legal_documents_apps.html",
			bind(doc, false), nil, "openid authserver:manage-legal-documents", "en", settings)
		assert.Contains(t, writer, `id="appsForm"`)
		assert.Contains(t, writer, `id="btnSaveApps"`)
		assert.Contains(t, writer, `legal-document-apps.js`)
	})

	t.Run("Version page draws rendered HTML directly with no preview script", func(t *testing.T) {
		published := time.Date(2026, 10, 2, 8, 0, 0, 0, time.UTC)
		bind := map[string]interface{}{
			"doc": legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of use", 1),
			"version": api.LegalDocumentVersionResponse{
				Version: 1, Title: "Terms of use", Markdown: "# Terms\n\nFirst text.", PublishedAt: &published,
			},
			"renderedHTML": template.HTML("<h2>Terms</h2>\n<p>First text.</p>\n"),
		}

		reader := renderPageWithScope(t, renderer, "/admin/legal-documents/7/versions/1", "/layouts/menu_layout.html", "/admin_legal_documents_version.html",
			bind, nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `id="legalDocumentPreview"><h2>Terms</h2>`)
		assert.Contains(t, reader, `<p>First text.</p>`)
		assert.Contains(t, reader, `<pre class="legal-source" id="versionMarkdown" dir="auto"># Terms`)
		assert.NotContains(t, reader, `legal-document-preview.js`)
		assert.NotContains(t, reader, `data-preview-url`)
		assert.NotContains(t, reader, `id="version-markdown"`)
	})
}
