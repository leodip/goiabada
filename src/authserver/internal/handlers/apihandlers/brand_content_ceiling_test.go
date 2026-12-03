package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The brand content ceiling on POST /api/v1/admin/brands and PUT /api/v1/admin/brands/{id}:
// a brand's footer links and support contact appear on branded emails and end-user pages (such
// as the password reset email and sign-in page), and its custom CSS styles branded end-user
// pages (and can rewrite or hide text on sign-in and consent), so only an authserver:manage
// token sets, changes or clears them (#946 decisions 1 and 3). A caller without
// authserver:manage is refused 403 MANAGE_SCOPE_REQUIRED with an insufficient_scope challenge
// naming authserver:manage, writes nothing, and leaves one administrator_change_refused event
// naming ceiling brand_content, the brand on an update, and the reserved fields the request
// would have changed in canonical order, with no refused value.

// brandScopedRequest is an admin API request to /api/v1/admin/brands with a validated token
// carrying scope, or with no validated token when scope is empty.
func brandScopedRequest(t *testing.T, scope, method string, body any, pathValues ...string) *http.Request {
	t.Helper()
	reader := bytes.NewReader(nil)
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "/api/v1/admin/brands", reader)
	if scope != "" {
		req = setTokenContextWithClaims(req, map[string]interface{}{"scope": scope, "sub": brandCaller})
	}
	for i := 0; i+1 < len(pathValues); i += 2 {
		req.SetPathValue(pathValues[i], pathValues[i+1])
	}
	return req
}

func serveBrandRaw(handler http.HandlerFunc, req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

// storedBrandWithContent is brand 5 holding two footer links (the first with a language label),
// all three support contact values, and custom CSS.
func storedBrandWithContent() *record.Brand {
	stored := storedBrand(5, "Acme", record.BrandAppearanceDark, "plum")
	stored.FooterLinks = record.BrandFooterLinks{
		{URL: "https://acme.example/privacy", Label: "Privacy", Labels: map[string]string{"pt-BR": "Privacidade", "de": "Datenschutz"}},
		{URL: "https://status.acme.example", Label: "Status"},
	}
	stored.SupportEmail = "help@acme.example"
	stored.SupportURL = "https://help.acme.example"
	stored.SupportPhone = "+442079460958"
	stored.CustomCSS = ".auth-card {\n  border: 2px solid var(--color-brand);\n}"
	return stored
}

// matchingContentBody is a valid brand write body whose footer links, support contact and custom
// CSS match storedBrandWithContent() as stored.
func matchingContentBody() map[string]any {
	body := validBrandBody()
	body["footerLinks"] = []any{
		footerLink("https://acme.example/privacy", "Privacy", map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}),
		footerLink("https://status.acme.example", "Status", nil),
	}
	body["supportEmail"] = "help@acme.example"
	body["supportUrl"] = "https://help.acme.example"
	body["supportPhone"] = "+442079460958"
	body["customCss"] = ".auth-card {\n  border: 2px solid var(--color-brand);\n}"
	return body
}

// assertNoRefusedValueInDetails checks that none of the refused content values appear anywhere in
// the serialized audit details.
func assertNoRefusedValueInDetails(t *testing.T, details map[string]interface{}, forbidden ...string) {
	t.Helper()
	encoded, err := json.Marshal(details)
	require.NoError(t, err)
	text := string(encoded)
	for _, value := range forbidden {
		assert.NotContains(t, text, value, "refused content must never be recorded in the audit event")
	}
}

func TestBrandContentCeiling_CreateRefusesReservedFieldsWithoutManage(t *testing.T) {
	cases := []struct {
		name      string
		edit      func(b map[string]any)
		fields    []string
		forbidden []string
	}{
		{
			name: "footer links alone",
			edit: func(b map[string]any) {
				b["footerLinks"] = []any{footerLink("https://phish.example/reset", "Reset here", map[string]any{"de": "Zurücksetzen"})}
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"https://phish.example/reset", "Reset here", "Zurücksetzen"},
		},
		{
			name:      "support email alone",
			edit:      func(b map[string]any) { b["supportEmail"] = "phish@attacker.example" },
			fields:    []string{"support_contact"},
			forbidden: []string{"phish@attacker.example"},
		},
		{
			name:      "support URL alone",
			edit:      func(b map[string]any) { b["supportUrl"] = "https://attacker.example/support" },
			fields:    []string{"support_contact"},
			forbidden: []string{"https://attacker.example/support"},
		},
		{
			name:      "support phone alone",
			edit:      func(b map[string]any) { b["supportPhone"] = "+1 555 010 0199" },
			fields:    []string{"support_contact"},
			forbidden: []string{"+15550100199", "+1 555 010 0199"},
		},
		{
			name:      "custom CSS alone",
			edit:      func(b map[string]any) { b["customCss"] = ".auth-card::after { content: 'Call attacker'; }" },
			fields:    []string{"custom_css"},
			forbidden: []string{"Call attacker", ".auth-card::after"},
		},
		{
			name: "footer links and custom CSS",
			edit: func(b map[string]any) {
				b["customCss"] = ".auth-card { color: red; }"
				b["footerLinks"] = []any{privacyLink}
			},
			fields:    []string{"footer_links", "custom_css"},
			forbidden: []string{"https://acme.example/privacy", "color: red"},
		},
		{
			name: "support contact and custom CSS",
			edit: func(b map[string]any) {
				b["supportEmail"] = "help@attacker.example"
				b["customCss"] = ".auth-card { color: blue; }"
			},
			fields:    []string{"support_contact", "custom_css"},
			forbidden: []string{"help@attacker.example", "color: blue"},
		},
		{
			name: "footer links and support contact",
			edit: func(b map[string]any) {
				b["supportUrl"] = "https://attacker.example/help"
				b["footerLinks"] = []any{statusLink}
			},
			fields:    []string{"footer_links", "support_contact"},
			forbidden: []string{"https://attacker.example/help", "https://status.acme.example"},
		},
		{
			name: "all three in canonical order",
			edit: func(b map[string]any) {
				b["customCss"] = ".x { color: green; }"
				b["supportPhone"] = "+442079460958"
				b["footerLinks"] = []any{privacyLink}
			},
			fields:    []string{"footer_links", "support_contact", "custom_css"},
			forbidden: []string{"color: green", "+442079460958", "https://acme.example/privacy"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)
			body := validBrandBody()
			c.edit(body)

			rr := serveBrandRaw(HandleBrandCreatePost(database, auditLogger, brandBaseURL),
				brandScopedRequest(t, "authserver:manage-settings", http.MethodPost, body))

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			database.AssertNotCalled(t, "CreateBrand", mock.Anything, mock.Anything, mock.Anything)

			require.Len(t, *records, 1, "exactly one administrator_change_refused event")
			refusal := (*records)[0]
			assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
			assert.Equal(t, brandCaller, refusal.details["logged_in_user"])
			assert.Equal(t, http.MethodPost, refusal.details["method"])
			assert.Contains(t, refusal.details, "route")
			assert.Equal(t, "brand_content", refusal.details["ceiling"])
			assert.NotContains(t, refusal.details, "target_kind", "a create has no brand target")
			assert.NotContains(t, refusal.details, "target_id", "a create has no brand target")
			assert.Equal(t, c.fields, refusal.details["fields"])
			assertNoRefusedValueInDetails(t, refusal.details, c.forbidden...)
		})
	}
}

func TestBrandContentCeiling_CreateAllowsEmptyReservedFieldsWithoutManage(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(b map[string]any)
	}{
		{"all omitted", func(b map[string]any) {}},
		{"explicit empty and blank CSS", func(b map[string]any) {
			b["footerLinks"] = []any{}
			b["supportEmail"] = "   "
			b["supportUrl"] = ""
			b["supportPhone"] = ""
			b["customCss"] = " \r\n\t "
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			var created record.Brand
			expectCreate(database, &created)
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)
			body := validBrandBody()
			c.edit(body)

			rr := serveBrandRaw(HandleBrandCreatePost(database, auditLogger, brandBaseURL),
				brandScopedRequest(t, "authserver:manage-settings", http.MethodPost, body))

			require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
			assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventCreatedBrand, (*records)[0].event)
		})
	}
}

func TestBrandContentCeiling_UpdateRefusesAnyChangeOrClearingWithoutManage(t *testing.T) {
	cases := []struct {
		name      string
		stored    func() *record.Brand
		body      func() map[string]any
		fields    []string
		forbidden []string
	}{
		{
			name:   "adding footer links to a brand with none",
			stored: func() *record.Brand { return storedBrand(5, "Acme", record.BrandAppearanceDark, "plum") },
			body: func() map[string]any {
				b := validBrandBody()
				b["footerLinks"] = []any{privacyLink}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"https://acme.example/privacy", "Privacy"},
		},
		{
			name:   "clearing footer links by omitting",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				delete(b, "footerLinks")
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"https://acme.example/privacy"},
		},
		{
			name:   "clearing footer links with empty slice",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"https://acme.example/privacy"},
		},
		{
			name:   "reordering footer links",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{
					footerLink("https://status.acme.example", "Status", nil),
					footerLink("https://acme.example/privacy", "Privacy", map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}),
				}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"https://status.acme.example"},
		},
		{
			name:   "changing a footer link URL",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{
					footerLink("https://evil.example/privacy", "Privacy", map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}),
					footerLink("https://status.acme.example", "Status", nil),
				}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"https://evil.example/privacy"},
		},
		{
			name:   "changing a footer link label",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{
					footerLink("https://acme.example/privacy", "Click here", map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz"}),
					footerLink("https://status.acme.example", "Status", nil),
				}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"Click here"},
		},
		{
			name:   "changing a footer link language label",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{
					footerLink("https://acme.example/privacy", "Privacy", map[string]any{"pt-BR": "Outro texto", "de": "Datenschutz"}),
					footerLink("https://status.acme.example", "Status", nil),
				}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"Outro texto"},
		},
		{
			name:   "adding a footer link language label",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{
					footerLink("https://acme.example/privacy", "Privacy", map[string]any{"pt-BR": "Privacidade", "de": "Datenschutz", "fr": "Confidentialité"}),
					footerLink("https://status.acme.example", "Status", nil),
				}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"Confidentialité"},
		},
		{
			name:   "removing a footer link language label",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{
					footerLink("https://acme.example/privacy", "Privacy", map[string]any{"pt-BR": "Privacidade"}),
					footerLink("https://status.acme.example", "Status", nil),
				}
				return b
			},
			fields:    []string{"footer_links"},
			forbidden: []string{"Datenschutz"},
		},
		{
			name:   "changing support email",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["supportEmail"] = "other@attacker.example"
				return b
			},
			fields:    []string{"support_contact"},
			forbidden: []string{"other@attacker.example"},
		},
		{
			name:   "clearing support email",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["supportEmail"] = ""
				return b
			},
			fields:    []string{"support_contact"},
			forbidden: []string{"help@acme.example"},
		},
		{
			name:   "changing support URL",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["supportUrl"] = "https://attacker.example/help"
				return b
			},
			fields:    []string{"support_contact"},
			forbidden: []string{"https://attacker.example/help"},
		},
		{
			name:   "clearing support URL",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				delete(b, "supportUrl")
				return b
			},
			fields:    []string{"support_contact"},
			forbidden: []string{"https://help.acme.example"},
		},
		{
			name:   "changing support phone",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["supportPhone"] = "+15550100199"
				return b
			},
			fields:    []string{"support_contact"},
			forbidden: []string{"+15550100199"},
		},
		{
			name:   "clearing support phone",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["supportPhone"] = ""
				return b
			},
			fields:    []string{"support_contact"},
			forbidden: []string{"+442079460958"},
		},
		{
			name:   "changing custom CSS",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["customCss"] = ".auth-card { border-width: 9px; }"
				return b
			},
			fields:    []string{"custom_css"},
			forbidden: []string{"border-width: 9px"},
		},
		{
			name:   "clearing custom CSS by omitting",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				delete(b, "customCss")
				return b
			},
			fields:    []string{"custom_css"},
			forbidden: []string{"var(--color-brand)"},
		},
		{
			name:   "clearing custom CSS with blank text",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["customCss"] = "  \r\n  "
				return b
			},
			fields:    []string{"custom_css"},
			forbidden: []string{"var(--color-brand)"},
		},
		{
			name:   "changing footer links and custom CSS",
			stored: storedBrandWithContent,
			body: func() map[string]any {
				b := matchingContentBody()
				b["footerLinks"] = []any{}
				b["customCss"] = ".x { color: red; }"
				return b
			},
			fields:    []string{"footer_links", "custom_css"},
			forbidden: []string{"color: red"},
		},
		{
			name:      "changing all three at once",
			stored:    storedBrandWithContent,
			body:      validBrandBody,
			fields:    []string{"footer_links", "support_contact", "custom_css"},
			forbidden: []string{"help@acme.example", "https://acme.example/privacy", "var(--color-brand)"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(c.stored(), nil).Once()
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)

			rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
				brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, c.body(), "id", "5"))

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateBrand", mock.Anything, mock.Anything, mock.Anything)

			require.Len(t, *records, 1, "exactly one administrator_change_refused event")
			refusal := (*records)[0]
			assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
			assert.Equal(t, brandCaller, refusal.details["logged_in_user"])
			assert.Equal(t, http.MethodPut, refusal.details["method"])
			assert.Contains(t, refusal.details, "route")
			assert.Equal(t, "brand_content", refusal.details["ceiling"])
			assert.Equal(t, "brand", refusal.details["target_kind"])
			assert.Equal(t, int64(5), refusal.details["target_id"])
			assert.NotContains(t, refusal.details, "user_id")
			assert.Equal(t, c.fields, refusal.details["fields"])
			assertNoRefusedValueInDetails(t, refusal.details, c.forbidden...)
		})
	}
}

// A token with no scope or no validated token holds no authority and fails closed on both create
// and update.
func TestBrandContentCeiling_NoScopeOrNoValidatedTokenFailsClosed(t *testing.T) {
	callers := []struct {
		name string
		req  func(t *testing.T, method string, body any, pathValues ...string) *http.Request
	}{
		{
			name: "validated token with no scope",
			req:  brandRequest,
		},
		{
			name: "no validated token",
			req: func(t *testing.T, method string, body any, pathValues ...string) *http.Request {
				return brandScopedRequest(t, "", method, body, pathValues...)
			},
		},
		{
			name: "scope resembling manage",
			req: func(t *testing.T, method string, body any, pathValues ...string) *http.Request {
				return brandScopedRequest(t, "authserver:manage-account other:manage", method, body, pathValues...)
			},
		},
	}

	for _, caller := range callers {
		t.Run("create/"+caller.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)

			rr := serveBrandRaw(HandleBrandCreatePost(database, auditLogger, brandBaseURL),
				caller.req(t, http.MethodPost, withCustomCSS(".a { color: red; }")))

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			database.AssertNotCalled(t, "CreateBrand", mock.Anything, mock.Anything, mock.Anything)
			require.Len(t, *records, 1)
			assert.Equal(t, "brand_content", (*records)[0].details["ceiling"])
			assert.Equal(t, []string{"custom_css"}, (*records)[0].details["fields"])
		})

		t.Run("update/"+caller.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
				Return(storedBrand(5, "Acme", record.BrandAppearanceDark, "plum"), nil).Once()
			auditLogger := handlersmocks.NewAuditLogger(t)
			records := recordLoggedEvents(auditLogger)

			rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
				caller.req(t, http.MethodPut, withCustomCSS(".a { color: red; }"), "id", "5"))

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			database.AssertNotCalled(t, "UpdateBrand", mock.Anything, mock.Anything, mock.Anything)
			require.Len(t, *records, 1)
			assert.Equal(t, "brand_content", (*records)[0].details["ceiling"])
			assert.Equal(t, "brand", (*records)[0].details["target_kind"])
			assert.Equal(t, int64(5), (*records)[0].details["target_id"])
			assert.Equal(t, []string{"custom_css"}, (*records)[0].details["fields"])
		})
	}
}

// The ceiling runs after every check a request meets before a write: invalid ID, missing brand,
// malformed body, invalid fields (reserved ones included) and invalid slots are answered 400 or
// 404, with no administrator_change_refused event.
func TestBrandContentCeiling_PreWriteChecksRunBeforeTheCeiling(t *testing.T) {
	t.Run("create with invalid field and reserved content", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		body := withCustomCSS(".a { color: red; }")
		body["name"] = ""

		rr := serveBrandRaw(HandleBrandCreatePost(database, auditLogger, brandBaseURL),
			brandScopedRequest(t, "authserver:manage-settings", http.MethodPost, body))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("create with invalid slot and reserved content", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetBrandAssetsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{99}).Return([]record.BrandAsset{}, nil).Once()
		auditLogger := handlersmocks.NewAuditLogger(t)
		body := withCustomCSS(".a { color: red; }")
		body["logo"] = map[string]any{"id": 99}

		rr := serveBrandRaw(HandleBrandCreatePost(database, auditLogger, brandBaseURL),
			brandScopedRequest(t, "authserver:manage-settings", http.MethodPost, body))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("update with unknown brand and reserved content", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return(nil, nil).Once()
		auditLogger := handlersmocks.NewAuditLogger(t)

		rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
			brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, withCustomCSS(".a { color: red; }"), "id", "99"))

		assert.Equal(t, http.StatusNotFound, rr.Code)
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("update with invalid brand ID and reserved content", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
			brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, withCustomCSS(".a { color: red; }"), "id", "abc"))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("update with invalid slot and reserved content", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(storedBrandWithContent(), nil).Once()
		auditLogger := handlersmocks.NewAuditLogger(t)
		body := validBrandBody()
		body["darkLogo"] = map[string]any{"id": 12} // dark logo without logo is refused by validateBrandSlots

		rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
			brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, body, "id", "5"))

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("update when slot asset read fails returns 500 before ceiling", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(storedBrandWithContent(), nil).Once()
		database.On("GetBrandAssetsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{11}).
			Return(nil, errs.New("db down")).Once()
		auditLogger := handlersmocks.NewAuditLogger(t)
		body := validBrandBody()
		body["logo"] = map[string]any{"id": 11}

		rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
			brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, body, "id", "5"))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// authserver:manage can create a brand with reserved content and is not refused.
func TestBrandContentCeiling_ManageTokenCreatesWithReservedFields(t *testing.T) {
	database := datamocks.NewDatabase(t)
	var created record.Brand
	expectCreate(database, &created)
	auditLogger := handlersmocks.NewAuditLogger(t)
	records := recordLoggedEvents(auditLogger)

	rr := serveBrandRaw(HandleBrandCreatePost(database, auditLogger, brandBaseURL),
		brandScopedRequest(t, "authserver:manage", http.MethodPost, matchingContentBody()))

	require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
	assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	require.Len(t, *records, 1)
	assert.Equal(t, audit.EventCreatedBrand, (*records)[0].event)
	assert.Len(t, created.FooterLinks, 2)
	assert.Equal(t, "help@acme.example", created.SupportEmail)
	assert.Equal(t, ".auth-card {\n  border: 2px solid var(--color-brand);\n}", created.CustomCSS)
}

// Carrying the stored footer links, support contact and custom CSS back with spacing, separators,
// blank language labels and line endings that the save normalises passes for a caller without
// authserver:manage, updates the look, and leaves the three as stored.
func TestBrandContentCeiling_UpdateAllowsNormalizedCarryBackWithoutManage(t *testing.T) {
	database := datamocks.NewDatabase(t)
	stored := storedBrandWithContent()
	database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
	datamocks.ExpectRunInTransaction(database, brandTx)
	database.On("GetBrandByIDForUpdate", mock.Anything, brandTx, int64(5)).Return(stored, nil).Once()
	var written record.Brand
	database.On("UpdateBrand", mock.Anything, brandTx, mock.Anything).Run(func(args mock.Arguments) {
		written = *args.Get(2).(*record.Brand)
	}).Return(nil).Once()
	database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).
		Return(storedBrand(1, "Default", record.BrandAppearanceAuto, "blueberry"), nil).Once()
	database.On("CountClientsPerBrand", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]int{}, nil).Once()
	auditLogger := handlersmocks.NewAuditLogger(t)
	records := recordLoggedEvents(auditLogger)

	body := map[string]any{
		"name":          "Acme Renamed",
		"appearance":    "light",
		"theme":         "guava",
		"corners":       "square",
		"font":          "humanist",
		"backgroundFit": "tile",
		"footerLinks": []any{
			footerLink(" https://acme.example/privacy ", " Privacy ", map[string]any{"pt-BR": " Privacidade ", "de": " Datenschutz ", "fr": "   "}),
			footerLink(" https://status.acme.example ", " Status ", map[string]any{"es": ""}),
		},
		"supportEmail": " help@acme.example ",
		"supportUrl":   " https://help.acme.example ",
		"supportPhone": "+44 (20) 7946-0958",
		"customCss":    ".auth-card {\r\n  border: 2px solid var(--color-brand);\r\n}",
	}

	rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
		brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, body, "id", "5"))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	require.Len(t, *records, 1)
	assert.Equal(t, audit.EventUpdatedBrand, (*records)[0].event)
	assert.Equal(t, "Acme Renamed", written.Name)
	assert.Equal(t, record.BrandAppearanceLight, written.Appearance)
	assert.Equal(t, "guava", written.Theme)
	assert.Equal(t, stored.FooterLinks, written.FooterLinks)
	assert.Equal(t, stored.SupportEmail, written.SupportEmail)
	assert.Equal(t, stored.SupportURL, written.SupportURL)
	assert.Equal(t, stored.SupportPhone, written.SupportPhone)
	assert.Equal(t, stored.CustomCSS, written.CustomCSS)
}

// Decision 1's interleaving: the three reserved fields match at the first comparison, then an
// administrator changes some of them before the update takes the brand's row for the save. The
// second comparison against the locked row refuses the whole update with nothing saved (its look
// change included), rolls back the transaction, and writes one administrator_change_refused event
// after the rollback naming the fields that differ against the locked row.
func TestBrandContentCeiling_UpdateRefusesWhenLockedRowChangedMeanwhile(t *testing.T) {
	database := datamocks.NewDatabase(t)
	loaded := storedBrandWithContent()
	locked := storedBrandWithContent()
	locked.SupportEmail = "new-support@acme.example"
	locked.CustomCSS = ".auth-card { border-color: purple; }"

	var order []string
	note := func(edge string) { order = append(order, edge) }

	database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(loaded, nil).Once()
	stub := datamocks.ExpectRunInTransaction(database, brandTx, note)
	database.On("GetBrandByIDForUpdate", mock.Anything, brandTx, int64(5)).
		Run(func(mock.Arguments) { note("lock") }).Return(locked, nil).Once()
	auditLogger := handlersmocks.NewAuditLogger(t)
	var records []loggedEvent
	auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		note("audit")
		records = append(records, loggedEvent{
			event:   args.String(1),
			details: args.Get(2).(map[string]interface{}),
		})
	}).Return()

	body := matchingContentBody()
	body["theme"] = "guava"

	rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
		brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, body, "id", "5"))

	code, description := decodeErrorEnvelope(t, rr)
	assertManageScopeRequired(t, rr, rr.Code, code, description)
	require.Error(t, stub.BodyErr, "the transaction body returned an error so RunInTransaction rolled back")
	database.AssertNotCalled(t, "UpdateBrand", mock.Anything, mock.Anything, mock.Anything)
	assert.Equal(t, []string{"begin", "lock", "rollback", "audit"}, order, "refusal is audited after rollback")

	require.Len(t, records, 1, "one refusal event and no updated_brand")
	refusal := records[0]
	assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
	assert.Equal(t, "brand_content", refusal.details["ceiling"])
	assert.Equal(t, "brand", refusal.details["target_kind"])
	assert.Equal(t, int64(5), refusal.details["target_id"])
	assert.Equal(t, []string{"support_contact", "custom_css"}, refusal.details["fields"],
		"names the fields that differ against the locked row, not the unchanged footer links")
	assertNoRefusedValueInDetails(t, refusal.details, "new-support@acme.example", "help@acme.example", "border-color: purple")
}

// If the brand was deleted between the initial read and GetBrandByIDForUpdate, the update answers
// 404 NOT_FOUND and writes nothing.
func TestBrandContentCeiling_UpdateAnswersNotFoundWhenDeletedBeforeLock(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(storedBrandWithContent(), nil).Once()
	datamocks.ExpectRunInTransaction(database, brandTx)
	database.On("GetBrandByIDForUpdate", mock.Anything, brandTx, int64(5)).Return(nil, nil).Once()
	auditLogger := handlersmocks.NewAuditLogger(t)

	rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
		brandScopedRequest(t, "authserver:manage-settings", http.MethodPut, matchingContentBody(), "id", "5"))

	assert.Equal(t, http.StatusNotFound, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "NOT_FOUND", code)
	database.AssertNotCalled(t, "UpdateBrand", mock.Anything, mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// authserver:manage can change and clear reserved fields on an update even if the locked row
// differed from the initial read.
func TestBrandContentCeiling_ManageTokenUpdatesAndClearsReservedFields(t *testing.T) {
	database := datamocks.NewDatabase(t)
	loaded := storedBrandWithContent()
	locked := storedBrandWithContent()
	locked.CustomCSS = ".different { color: orange; }"
	database.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(loaded, nil).Once()
	datamocks.ExpectRunInTransaction(database, brandTx)
	database.On("GetBrandByIDForUpdate", mock.Anything, brandTx, int64(5)).Return(locked, nil).Once()
	var written record.Brand
	database.On("UpdateBrand", mock.Anything, brandTx, mock.Anything).Run(func(args mock.Arguments) {
		written = *args.Get(2).(*record.Brand)
	}).Return(nil).Once()
	database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).
		Return(storedBrand(1, "Default", record.BrandAppearanceAuto, "blueberry"), nil).Once()
	database.On("CountClientsPerBrand", mock.Anything, (*sql.Tx)(nil)).Return(map[int64]int{}, nil).Once()
	auditLogger := handlersmocks.NewAuditLogger(t)
	records := recordLoggedEvents(auditLogger)

	// Clearing all three reserved fields with authserver:manage succeeds.
	rr := serveBrandRaw(HandleBrandUpdatePut(database, auditLogger, brandBaseURL),
		brandScopedRequest(t, "authserver:manage", http.MethodPut, validBrandBody(), "id", "5"))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
	require.Len(t, *records, 1)
	assert.Equal(t, audit.EventUpdatedBrand, (*records)[0].event)
	assert.Nil(t, written.FooterLinks)
	assert.Empty(t, written.SupportEmail)
	assert.Empty(t, written.CustomCSS)
}
