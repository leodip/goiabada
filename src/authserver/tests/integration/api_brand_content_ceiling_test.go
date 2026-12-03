package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The brand content ceiling on POST /api/v1/admin/brands and PUT /api/v1/admin/brands/{id}:
// only an authserver:manage token sets, changes or clears a brand's footer links, support contact
// or custom CSS (#946 decisions 1 and 3). A manage-settings token still creates brands without
// them, changes how any brand looks while carrying the three back as stored, makes a brand the
// default, and deletes a brand (decision 2).

// assertBrandManageScopeRefusal verifies a 403 MANAGE_SCOPE_REQUIRED answer with its Bearer
// insufficient_scope challenge naming authserver:manage.
func assertBrandManageScopeRefusal(t *testing.T, resp *http.Response) {
	t.Helper()
	const wantDescription = "This operation requires the authserver:manage scope."
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	var envelope struct {
		ErrorCode        string `json:"error_code"`
		ErrorDescription string `json:"error_description"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&envelope))
	assert.Equal(t, "MANAGE_SCOPE_REQUIRED", envelope.ErrorCode)
	assert.Equal(t, wantDescription, envelope.ErrorDescription)
	challenge := resp.Header.Get("WWW-Authenticate")
	assert.True(t, strings.HasPrefix(challenge, `Bearer realm="`), "a Bearer challenge with its realm: %q", challenge)
	assert.Contains(t, challenge, `error="insufficient_scope"`)
	assert.Contains(t, challenge, `error_description="`+wantDescription+`"`)
	assert.Contains(t, challenge, `scope="authserver:manage"`)
}

// assertAuditRowOmits ensures none of the refused content values appear in the recorded audit row.
func assertAuditRowOmits(t *testing.T, row map[string]any, forbidden ...string) {
	t.Helper()
	encoded, err := json.Marshal(row)
	require.NoError(t, err)
	text := string(encoded)
	for _, value := range forbidden {
		assert.NotContains(t, text, value, "the audit entry must not record refused content")
	}
}

func TestBrandContentCeiling_ManageSettingsCannotChangeTheReservedFields(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, _ := createAdminClientWithToken(t)
	granularToken, caller := createClientWithGranularScope(t, builtin.ManageSettingsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, caller.ID) })
	_, created := keepDefaultBrand(t)
	ctx := context.Background()

	// Seed a brand with all three reserved fields via authserver:manage.
	seedName := brandName("CeilingSeed")
	seedBody := brandBody(map[string]any{
		"name":       seedName,
		"appearance": "auto",
		"theme":      "blueberry",
		"footerLinks": []any{
			map[string]any{"url": "https://acme.example/privacy", "label": "Privacy", "labels": map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}},
			map[string]any{"url": "https://status.acme.example", "label": "Status"},
		},
		"supportEmail": "help@acme.example",
		"supportUrl":   "https://help.acme.example",
		"supportPhone": "+442079460958",
		"customCss":    ".auth-card {\n  border: 2px solid var(--color-brand);\n}",
	})
	status, createdBody, _ := brandCall(t, manageToken, http.MethodPost, brandsPath, seedBody)
	require.Equal(t, http.StatusCreated, status, "seed create: %v", createdBody)
	brandID := int64(createdBody["brand"].(map[string]any)["id"].(float64))
	*created = append(*created, brandID)

	beforeBrand, err := database.GetBrandByID(ctx, nil, brandID)
	require.NoError(t, err)
	require.NotNil(t, beforeBrand)

	// --- Create refusals ---
	createCases := []struct {
		name       string
		brandTitle string
		edit       func(b map[string]any)
		fields     []any
		forbidden  []string
	}{
		{
			name:       "create with footer links",
			brandTitle: brandName("RefusedFooter"),
			edit: func(b map[string]any) {
				b["footerLinks"] = []any{map[string]any{"url": "https://attacker.example/reset", "label": "Reset"}}
			},
			fields:    []any{"footer_links"},
			forbidden: []string{"https://attacker.example/reset"},
		},
		{
			name:       "create with support email",
			brandTitle: brandName("RefusedEmail"),
			edit:       func(b map[string]any) { b["supportEmail"] = "phish@attacker.example" },
			fields:     []any{"support_contact"},
			forbidden:  []string{"phish@attacker.example"},
		},
		{
			name:       "create with support URL",
			brandTitle: brandName("RefusedURL"),
			edit:       func(b map[string]any) { b["supportUrl"] = "https://attacker.example/help" },
			fields:     []any{"support_contact"},
			forbidden:  []string{"https://attacker.example/help"},
		},
		{
			name:       "create with support phone",
			brandTitle: brandName("RefusedPhone"),
			edit:       func(b map[string]any) { b["supportPhone"] = "+15550100199" },
			fields:     []any{"support_contact"},
			forbidden:  []string{"+15550100199"},
		},
		{
			name:       "create with custom CSS",
			brandTitle: brandName("RefusedCSS"),
			edit:       func(b map[string]any) { b["customCss"] = ".auth-card::after { content: 'Call attacker'; }" },
			fields:     []any{"custom_css"},
			forbidden:  []string{"Call attacker"},
		},
		{
			name:       "create with all three reserved fields",
			brandTitle: brandName("RefusedAll"),
			edit: func(b map[string]any) {
				b["customCss"] = ".auth-card { color: red; }"
				b["supportEmail"] = "all@attacker.example"
				b["footerLinks"] = []any{map[string]any{"url": "https://attacker.example/p", "label": "P"}}
			},
			fields:    []any{"footer_links", "support_contact", "custom_css"},
			forbidden: []string{"color: red", "all@attacker.example", "https://attacker.example/p"},
		},
		{
			// A create holding reserved content under a name another brand already holds is
			// answered 403 before the write reaches the unique-name check.
			name:       "create with reserved content under a name another brand holds",
			brandTitle: seedName,
			edit:       func(b map[string]any) { b["customCss"] = ".auth-card { opacity: 0.5; }" },
			fields:     []any{"custom_css"},
			forbidden:  []string{"opacity: 0.5"},
		},
	}

	for _, c := range createCases {
		t.Run(c.name, func(t *testing.T) {
			beforeAll, err := database.GetAllBrands(ctx, nil)
			require.NoError(t, err)

			body := brandBody(map[string]any{"name": c.brandTitle, "appearance": "dark", "theme": "plum"})
			c.edit(body)
			resp, requestID := sendAdmin(t, granularToken, http.MethodPost, brandsPath, body)
			defer func() { _ = resp.Body.Close() }()

			assertBrandManageScopeRefusal(t, resp)

			afterAll, err := database.GetAllBrands(ctx, nil)
			require.NoError(t, err)
			assert.Len(t, afterAll, len(beforeAll), "no brand was created")
			assert.Zero(t, eventRows(t, manageToken, "created_brand", requestID))

			rows := refusalRows(t, manageToken, requestID)
			require.Len(t, rows, 1, "exactly one administrator_change_refused row")
			row := rows[0]
			assert.Equal(t, caller.ClientIdentifier, row["logged_in_user"])
			assert.Equal(t, http.MethodPost, row["method"])
			assert.Equal(t, brandsPath, row["route"])
			assert.Equal(t, "brand_content", row["ceiling"])
			assert.NotContains(t, row, "target_kind", "a create has no brand target")
			assert.NotContains(t, row, "target_id", "a create has no brand target")
			assert.Equal(t, c.fields, row["fields"])
			assertAuditRowOmits(t, row, c.forbidden...)
		})
	}

	// --- Update refusals ---
	// Helper returning a copy of seedBody with a look change (theme -> plum) so we also verify
	// that nothing of a refused update is saved, its change to the look included.
	baseUpdate := func() map[string]any {
		return brandBody(map[string]any{
			"name":       seedName,
			"appearance": "light",
			"theme":      "plum",
			"footerLinks": []any{
				map[string]any{"url": "https://acme.example/privacy", "label": "Privacy", "labels": map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}},
				map[string]any{"url": "https://status.acme.example", "label": "Status"},
			},
			"supportEmail": "help@acme.example",
			"supportUrl":   "https://help.acme.example",
			"supportPhone": "+442079460958",
			"customCss":    ".auth-card {\n  border: 2px solid var(--color-brand);\n}",
		})
	}

	updateCases := []struct {
		name      string
		edit      func(b map[string]any)
		fields    []any
		forbidden []string
	}{
		{
			name: "reorder footer links",
			edit: func(b map[string]any) {
				b["footerLinks"] = []any{
					map[string]any{"url": "https://status.acme.example", "label": "Status"},
					map[string]any{"url": "https://acme.example/privacy", "label": "Privacy", "labels": map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}},
				}
			},
			fields:    []any{"footer_links"},
			forbidden: []string{"https://status.acme.example"},
		},
		{
			name: "change footer link URL",
			edit: func(b map[string]any) {
				b["footerLinks"] = []any{
					map[string]any{"url": "https://evil.example/privacy", "label": "Privacy", "labels": map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}},
					map[string]any{"url": "https://status.acme.example", "label": "Status"},
				}
			},
			fields:    []any{"footer_links"},
			forbidden: []string{"https://evil.example/privacy"},
		},
		{
			name: "change footer link label",
			edit: func(b map[string]any) {
				b["footerLinks"] = []any{
					map[string]any{"url": "https://acme.example/privacy", "label": "Changed", "labels": map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}},
					map[string]any{"url": "https://status.acme.example", "label": "Status"},
				}
			},
			fields:    []any{"footer_links"},
			forbidden: []string{"Changed"},
		},
		{
			name: "change footer link language label",
			edit: func(b map[string]any) {
				b["footerLinks"] = []any{
					map[string]any{"url": "https://acme.example/privacy", "label": "Privacy", "labels": map[string]any{"pt-BR": "Alterado", "de": "Datenschutz"}},
					map[string]any{"url": "https://status.acme.example", "label": "Status"},
				}
			},
			fields:    []any{"footer_links"},
			forbidden: []string{"Alterado"},
		},
		{
			name:      "clear footer links",
			edit:      func(b map[string]any) { delete(b, "footerLinks") },
			fields:    []any{"footer_links"},
			forbidden: []string{"https://acme.example/privacy"},
		},
		{
			name:      "change support email",
			edit:      func(b map[string]any) { b["supportEmail"] = "new@attacker.example" },
			fields:    []any{"support_contact"},
			forbidden: []string{"new@attacker.example"},
		},
		{
			name:      "clear support phone",
			edit:      func(b map[string]any) { b["supportPhone"] = "" },
			fields:    []any{"support_contact"},
			forbidden: []string{"+442079460958"},
		},
		{
			name:      "change custom CSS",
			edit:      func(b map[string]any) { b["customCss"] = ".auth-card { color: red; }" },
			fields:    []any{"custom_css"},
			forbidden: []string{"color: red"},
		},
		{
			name:      "clear custom CSS",
			edit:      func(b map[string]any) { delete(b, "customCss") },
			fields:    []any{"custom_css"},
			forbidden: []string{"var(--color-brand)"},
		},
		{
			name: "change two fields (support contact and custom CSS)",
			edit: func(b map[string]any) {
				b["supportUrl"] = "https://attacker.example/support"
				b["customCss"] = ""
			},
			fields:    []any{"support_contact", "custom_css"},
			forbidden: []string{"https://attacker.example/support"},
		},
		{
			name: "clear all three fields",
			edit: func(b map[string]any) {
				delete(b, "footerLinks")
				delete(b, "supportEmail")
				delete(b, "supportUrl")
				delete(b, "supportPhone")
				delete(b, "customCss")
			},
			fields:    []any{"footer_links", "support_contact", "custom_css"},
			forbidden: []string{"help@acme.example", "https://acme.example/privacy"},
		},
	}

	for _, c := range updateCases {
		t.Run("update/"+c.name, func(t *testing.T) {
			body := baseUpdate()
			c.edit(body)
			resp, requestID := sendAdmin(t, granularToken, http.MethodPut, brandPath(brandID, ""), body)
			defer func() { _ = resp.Body.Close() }()

			assertBrandManageScopeRefusal(t, resp)

			after, err := database.GetBrandByID(ctx, nil, brandID)
			require.NoError(t, err)
			assert.Equal(t, beforeBrand, after, "nothing of the refused update was saved, its look change included")
			assert.Zero(t, eventRows(t, manageToken, "updated_brand", requestID))

			rows := refusalRows(t, manageToken, requestID)
			require.Len(t, rows, 1, "exactly one administrator_change_refused row")
			row := rows[0]
			assert.Equal(t, caller.ClientIdentifier, row["logged_in_user"])
			assert.Equal(t, http.MethodPut, row["method"])
			assert.Equal(t, "/api/v1/admin/brands/{id}", row["route"])
			assert.Equal(t, "brand_content", row["ceiling"])
			assert.Equal(t, "brand", row["target_kind"])
			assert.InDelta(t, float64(brandID), row["target_id"], 0)
			assert.Equal(t, c.fields, row["fields"])
			assertAuditRowOmits(t, row, c.forbidden...)
		})
	}

	// Pre-write validation failures are answered 400 or 404 before the ceiling, with no refusal event.
	t.Run("validation failure before ceiling leaves no refusal event", func(t *testing.T) {
		body := baseUpdate()
		body["theme"] = "not-a-theme"
		body["customCss"] = ".auth-card { color: red; }"
		status, _, requestID := brandCall(t, granularToken, http.MethodPut, brandPath(brandID, ""), body)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Empty(t, refusalRows(t, manageToken, requestID))
	})
	t.Run("unknown brand returns 404 before ceiling", func(t *testing.T) {
		body := baseUpdate()
		body["customCss"] = ".auth-card { color: red; }"
		status, _, requestID := brandCall(t, granularToken, http.MethodPut, brandPath(999_999_999, ""), body)
		assert.Equal(t, http.StatusNotFound, status)
		assert.Empty(t, refusalRows(t, manageToken, requestID))
	})
}

func TestBrandContentCeiling_ManageSettingsStillCreatesAndUpdatesBrandLook(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, _ := createAdminClientWithToken(t)
	granularToken, caller := createClientWithGranularScope(t, builtin.ManageSettingsPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, caller.ID) })
	_, created := keepDefaultBrand(t)
	ctx := context.Background()

	// manage-settings creates a brand without footer links, support contact or custom CSS.
	plainName := brandName("LookOnly")
	status, body, requestID := brandCall(t, granularToken, http.MethodPost, brandsPath,
		brandBody(map[string]any{"name": plainName, "appearance": "light", "theme": "avocado"}))
	require.Equal(t, http.StatusCreated, status, "create: %v", body)
	plainID := int64(body["brand"].(map[string]any)["id"].(float64))
	*created = append(*created, plainID)
	assert.Empty(t, refusalRows(t, manageToken, requestID))

	// manage gives a second brand footer links, support contact and custom CSS.
	richName := brandName("RichLook")
	status, body, _ = brandCall(t, manageToken, http.MethodPost, brandsPath, brandBody(map[string]any{
		"name":       richName,
		"appearance": "auto",
		"theme":      "blueberry",
		"footerLinks": []any{
			map[string]any{"url": "https://acme.example/privacy", "label": "Privacy", "labels": map[string]any{"pt-BR": "Privacidade"}},
			map[string]any{"url": "https://status.acme.example", "label": "Status"},
		},
		"supportEmail": "help@acme.example",
		"supportUrl":   "https://help.acme.example",
		"supportPhone": "+442079460958",
		"customCss":    ".auth-card {\n  border: 2px solid var(--color-brand);\n}",
	}))
	require.Equal(t, http.StatusCreated, status, "seed: %v", body)
	richID := int64(body["brand"].(map[string]any)["id"].(float64))
	*created = append(*created, richID)

	// manage-settings updates the look alone while carrying the three back with spacing, phone
	// separators, a blank language label and CRLF line endings that the save normalises.
	renamed := brandName("RichLookRenamed")
	status, body, requestID = brandCall(t, granularToken, http.MethodPut, brandPath(richID, ""), brandBody(map[string]any{
		"name":          renamed,
		"appearance":    "dark",
		"theme":         "plum",
		"corners":       "pill",
		"font":          "serif",
		"backgroundFit": "contain",
		"footerLinks": []any{
			map[string]any{"url": " https://acme.example/privacy ", "label": " Privacy ", "labels": map[string]any{"pt-BR": " Privacidade ", "de": "   "}},
			map[string]any{"url": "https://status.acme.example", "label": "Status"},
		},
		"supportEmail": " help@acme.example ",
		"supportUrl":   " https://help.acme.example ",
		"supportPhone": "+44 (20) 7946-0958",
		"customCss":    ".auth-card {\r\n  border: 2px solid var(--color-brand);\r\n}",
	}))
	require.Equal(t, http.StatusOK, status, "look update: %v", body)
	assert.Empty(t, refusalRows(t, manageToken, requestID))

	stored, err := database.GetBrandByID(ctx, nil, richID)
	require.NoError(t, err)
	assert.Equal(t, renamed, stored.Name)
	assert.Equal(t, record.BrandAppearanceDark, stored.Appearance)
	assert.Equal(t, "plum", stored.Theme)
	assert.Equal(t, record.BrandCornersPill, stored.Corners)
	assert.Equal(t, record.BrandFontSerif, stored.Font)
	assert.Equal(t, record.BrandFooterLinks{
		{URL: "https://acme.example/privacy", Label: "Privacy", Labels: map[string]string{"pt-BR": "Privacidade"}},
		{URL: "https://status.acme.example", Label: "Status"},
	}, stored.FooterLinks)
	assert.Equal(t, "help@acme.example", stored.SupportEmail)
	assert.Equal(t, "https://help.acme.example", stored.SupportURL)
	assert.Equal(t, "+442079460958", stored.SupportPhone)
	assert.Equal(t, ".auth-card {\n  border: 2px solid var(--color-brand);\n}", stored.CustomCSS)

	// Decision 2: make-default and delete stay with authserver:manage-settings.
	status, body, _ = brandCall(t, granularToken, http.MethodPost, brandPath(richID, "/make-default"), nil)
	require.Equal(t, http.StatusOK, status, "make-default: %v", body)
	status, body, _ = brandCall(t, granularToken, http.MethodDelete, brandPath(plainID, ""), nil)
	require.Equal(t, http.StatusOK, status, "delete: %v", body)
}

func TestBrandContentCeiling_AManageTokenChangesTheReservedFields(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, _ := createAdminClientWithToken(t)
	_, created := keepDefaultBrand(t)
	ctx := context.Background()

	// Create with all three reserved fields.
	name := brandName("ManageBrand")
	status, body, requestID := brandCall(t, manageToken, http.MethodPost, brandsPath, brandBody(map[string]any{
		"name":         name,
		"appearance":   "auto",
		"theme":        "blueberry",
		"footerLinks":  []any{map[string]any{"url": "https://acme.example/privacy", "label": "Privacy"}},
		"supportEmail": "help@acme.example",
		"supportUrl":   "https://help.acme.example",
		"supportPhone": "+442079460958",
		"customCss":    ".auth-card { border-width: 2px; }",
	}))
	require.Equal(t, http.StatusCreated, status, "create: %v", body)
	brandID := int64(body["brand"].(map[string]any)["id"].(float64))
	*created = append(*created, brandID)
	assert.Empty(t, refusalRows(t, manageToken, requestID))

	// Update all three reserved fields.
	status, body, requestID = brandCall(t, manageToken, http.MethodPut, brandPath(brandID, ""), brandBody(map[string]any{
		"name":         name,
		"appearance":   "dark",
		"theme":        "plum",
		"footerLinks":  []any{map[string]any{"url": "https://acme.example/terms", "label": "Terms"}},
		"supportEmail": "support@acme.example",
		"customCss":    ".auth-card { border-width: 4px; }",
	}))
	require.Equal(t, http.StatusOK, status, "update: %v", body)
	assert.Empty(t, refusalRows(t, manageToken, requestID))
	updated, err := database.GetBrandByID(ctx, nil, brandID)
	require.NoError(t, err)
	assert.Equal(t, record.BrandFooterLinks{{URL: "https://acme.example/terms", Label: "Terms"}}, updated.FooterLinks)
	assert.Equal(t, "support@acme.example", updated.SupportEmail)
	assert.Equal(t, ".auth-card { border-width: 4px; }", updated.CustomCSS)

	// Clear all three reserved fields.
	status, body, requestID = brandCall(t, manageToken, http.MethodPut, brandPath(brandID, ""), brandBody(map[string]any{
		"name":       name,
		"appearance": "dark",
		"theme":      "plum",
	}))
	require.Equal(t, http.StatusOK, status, "clear: %v", body)
	assert.Empty(t, refusalRows(t, manageToken, requestID))
	cleared, err := database.GetBrandByID(ctx, nil, brandID)
	require.NoError(t, err)
	assert.Nil(t, cleared.FooterLinks)
	assert.Empty(t, cleared.SupportEmail)
	assert.Empty(t, cleared.SupportURL)
	assert.Empty(t, cleared.SupportPhone)
	assert.Empty(t, cleared.CustomCSS)
}
