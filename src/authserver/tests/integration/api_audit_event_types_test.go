package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET /api/v1/admin/audit-logs/event-types
//
// Seam 5 (#351). The admin console's audit log viewer no longer compiles an audit event name
// into its binary; it fills its filter dropdown from this response. So the catalog arriving
// over the wire, complete and under the same read scope as the log query it describes, is the
// contract rather than an implementation detail.

const auditEventTypesURL = "/api/v1/admin/audit-logs/event-types"

func TestAPIAuditEventTypesGet_ServesTheWholeCatalog(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	resp := makeAPIRequest(t, "GET", appConfig.AuthServer.BaseURL+auditEventTypesURL, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	bodyBytes, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var body api.GetAuditEventTypesResponse
	require.NoError(t, json.Unmarshal(bodyBytes, &body))

	// Every declared name, in the order the catalog declares them, and nothing else. Equality
	// rather than containment: a catalog that had grown an extra entry would offer the operator
	// a filter value no row can ever carry.
	assert.Equal(t, audit.EventTypes(), body.AuditEventTypes)
	assert.NotContains(t, body.AuditEventTypes, "updated_ui_theme_settings",
		"the theme setting's event is retired with the setting (#810)")
	assert.NotContains(t, body.AuditEventTypes, "revoked_consent_grants",
		"a consent withdrawal writes disconnected_client now, and the old name is retired (#135)")
	assert.Len(t, body.AuditEventTypes, 175,
		"including two recovery code events (#1259), the catalog is the 104 declared names less the four #351 decision 11 deleted, "+
			"plus failed_account_activation_code (#435), requested_password_reset (#404), "+
			"administrator_change_refused, administrative_permission_changed and "+
			"viewed_client_secret (#402), administrative_scope_refused and "+
			"updated_client_administrative_scopes (#499), revoked_consent_grants (#622), renamed "+
			"disconnected_client (#135), revoked_sign_out_grants (#135), "+
			"otp_authenticator_disabled (#489), and revoked_grant, token_revocation_refused, "+
			"revoked_access_token and updated_client_introspection_resources (#676), "+
			"updated_post_logout_redirect_uris (#147), recovery_codes_created, "+
			"auth_success_recovery_code, auth_failed_recovery_code and "+
			"recovery_code_replay_detected (#257), and the six legal document events "+
			"created_legal_document, updated_legal_document_draft, published_legal_document, "+
			"retired_legal_document, restored_legal_document and deleted_legal_document (#622), and "+
			"updated_legal_document_apps (#622), and the acceptance step's accepted_legal_document and "+
			"declined_legal_documents (#622), and updated_turnstile_settings (#642), and "+
			"deleted_own_account (#783), and exported_user_data (#781), and "+
			"updated_client_backchannel_logout and sent_logout_token (#784), and exported_own_user_data (#782), and "+
			"updated_client_dpop (#42), and the four brand events created_brand, updated_brand, "+
			"deleted_brand and updated_default_brand (#810), and updated_client_brand (#812), and "+
			"uploaded_brand_asset (#813), and updated_email_template and reset_email_template (#818), and "+
			"reencrypted_stored_secrets (#492), and requested_own_email_change and "+
			"cancelled_own_email_change (#947), and revoked_password_grants (#949), and "+
			"prepared_admin_console_client_secret_rotation, "+
			"completed_admin_console_client_secret_rotation and "+
			"cancelled_admin_console_client_secret_rotation (#1033), plus the eleven role events "+
			"created_role, updated_role, deleted_role, added_role_permission, deleted_role_permission, "+
			"added_user_role, deleted_user_role, added_group_role, deleted_group_role, "+
			"added_client_role and deleted_client_role (#1116), plus client_added_to_group and "+
			"client_removed_from_group (#1120), plus updated_new_user_defaults (#1122), plus "+
			"updated_remember_browser_settings (#1168), plus the four remembered-browser events "+
			"remembered_browser_created, remembered_browser_used, remembered_browser_forgotten and "+
			"remembered_browser_expiry_shortened (#1170, #1172), plus "+
			"updated_sign_in_methods_settings (#1110), updated_own_username and updated_sign_in_identifier (#674), "+
			"updated_account_return_uris (#1275), updated_client_trusted_first_party (#1278), less "+
			"updated_ui_theme_settings, which #810 retires")

	// The wire end of the chain openapi.yaml declares. The unit tier's
	// TestOpenAPI_SchemaPropertiesMatchTheAPIStructs holds GetAuditEventTypesResponse's schema
	// to the Go struct; this holds the served bytes to that same struct, so a handler writing
	// a body of its own shape would fail here rather than reach a generated client.
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(bodyBytes, &raw))
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	assert.Equal(t, []string{"auditEventTypes"}, keys,
		"the catalog body carries a property the schema does not declare")
}

// The catalog describes GET /api/v1/admin/audit-logs and tells a caller nothing that endpoint
// does not, so it is refused in the same three ways.
func TestAPIAuditEventTypes_UnauthorizedAndScope(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + auditEventTypesURL

	// No token
	req, err := http.NewRequest("GET", url, nil)
	require.NoError(t, err)
	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	bodyBytes, _ := io.ReadAll(resp.Body)
	assert.Contains(t, string(bodyBytes), "Access token required.")

	// Invalid token
	resp2 := makeAPIRequest(t, "GET", url, "invalid-token", nil)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)

	// A real token holding a scope that is not settings-read.
	tok := createClientCredentialsTokenWithoutRouteScope(t)
	resp3 := makeAPIRequest(t, "GET", url, tok, nil)
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp3.StatusCode)
	bodyBytes3, _ := io.ReadAll(resp3.Body)
	assert.Contains(t, string(bodyBytes3), "Insufficient scope.")
}
