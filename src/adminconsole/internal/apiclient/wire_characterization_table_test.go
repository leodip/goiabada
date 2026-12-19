package apiclient

import (
	"context"
	"io"

	"github.com/leodip/goiabada/core/api"
)

// The table wire_characterization_test.go drives. One row per exported *AuthServerClient method, in the order the
// files declare them. See that file's header for what a row pins and what it deliberately does
// not.

// The request values the rows hand to the methods that take one. Each carries a distinctive field
// so a row that sent the wrong value would not compare equal.
var (
	charPictureBytes = []byte("the-picture-bytes")

	charUpdateUserProfile   = &api.UpdateUserProfileRequest{Username: "jdoe"}
	charUpdateUserAddress   = &api.UpdateUserAddressRequest{AddressLine1: "1 Main Street"}
	charUpdateAccountEmail  = &api.UpdateAccountEmailRequest{Email: "jane@example.com", CurrentPassword: "old"}
	charUpdateAccountPhone  = &api.UpdateAccountPhoneRequest{PhoneNumber: "5551234"}
	charUpdateAccountPwd    = &api.UpdateAccountPasswordRequest{CurrentPassword: "old", NewPassword: "new"}
	charVerifyAccountEmail  = &api.VerifyAccountEmailRequest{VerificationCode: "123456"}
	charUpdateAccountOTP    = &api.UpdateAccountOTPRequest{Enabled: true, OTPCode: "654321"}
	charCreateRecoveryCodes = &api.ChangeAccountRecoveryCodesRequest{Password: "the-password"}
	charDeleteAccount       = &api.DeleteAccountRequest{Password: "the-password", RecoveryCode: "7kq2-m9xh-4trw-b3np-j6vd-egac"}
	charAccountLogout       = &api.AccountLogoutRequest{PostLogoutRedirectURI: "https://console.example.com/"}
	charUpdateAuditSettings = &api.UpdateSettingsAuditLogsRequest{AuditLogRetentionDays: 30}

	charCreateClient = &api.CreateClientRequest{ClientIdentifier: "a-new-client", AllowRememberedBrowser: &charBoolFalse}
	charUpdateClient = &api.UpdateClientSettingsRequest{
		ClientIdentifier:       "a-client",
		AllowRememberedBrowser: &charBoolFalse,
		ExpectedSettings:       &api.ExpectedClientSettings{DisabledSignInMethods: []string{}, ClientIdentifier: "a-client", DefaultACRLevel: "urn:goiabada:level2_optional"},
	}
	charUpdateClientAuth  = &api.UpdateClientAuthenticationRequest{IsPublic: true}
	charUpdateClientFlows = &api.UpdateClientOAuth2FlowsRequest{AuthorizationCodeEnabled: true}
	charUpdateClientRedir = &api.UpdateClientRedirectURIsRequest{RedirectURIs: []string{"https://app.example.com/cb"},
		ExpectedRedirectURIs: []string{"https://old.example.com/cb"}}
	charUpdateClientPLRU = &api.UpdateClientPostLogoutRedirectURIsRequest{PostLogoutRedirectURIs: []string{"https://app.example.com/signed-out"},
		ExpectedPostLogoutRedirectURIs: []string{"https://old.example.com/signed-out"}}
	charUpdateClientARU = &api.UpdateClientAccountReturnURIsRequest{AccountReturnURIs: []string{"https://app.example.com/settings"},
		ExpectedAccountReturnURIs: []string{"https://old.example.com/settings"}}
	charBCLURI          = "https://app.example.com/backchannel-logout"
	charBCLRequired     = true
	charUpdateClientBCL = &api.UpdateClientBackchannelLogoutRequest{BackchannelLogoutURI: &charBCLURI,
		BackchannelLogoutSessionRequired: &charBCLRequired}
	charUpdateClientOrig = &api.UpdateClientWebOriginsRequest{WebOrigins: []string{"https://app.example.com"},
		ExpectedWebOrigins: []string{"https://old.example.com"}}
	charUpdateClientToken  = &api.UpdateClientTokensRequest{TokenExpirationInSeconds: 300}
	charUpdateClientPerms  = &api.UpdateClientPermissionsRequest{PermissionIDs: []int64{8}, ExpectedPermissionIDs: []int64{3}}
	charUpdateClientGroups = &api.UpdateClientGroupsRequest{GroupIDs: []int64{5}, ExpectedGroupIDs: []int64{3}}
	charUpdateClientIntro  = &api.UpdateClientIntrospectionResourcesRequest{ResourceIDs: []int64{4}, ExpectedResourceIDs: []int64{2}}
	charAllowed            = true
	charUpdateClientAdmin  = &api.UpdateClientAdministrativeScopesRequest{Allowed: &charAllowed}
	charRequireDPoP        = false
	charUpdateClientDPoP   = &api.UpdateClientDPoPRequest{DPoPBoundAccessTokens: &charRequireDPoP}
	charUpdateClientBrand  = &api.UpdateClientBrandRequest{BrandID: nil}

	charCreateGroupAttr = &api.CreateGroupAttributeRequest{Key: "department", Value: "sales"}
	charUpdateGroupAttr = &api.UpdateGroupAttributeRequest{Key: "department", Value: "support"}
	charCreateGroup     = &api.CreateGroupRequest{GroupIdentifier: "a-new-group"}
	charUpdateGroup     = &api.UpdateGroupRequest{GroupIdentifier: "a-group", ExpectedSettings: &api.ExpectedGroupSettings{GroupIdentifier: "a-group"}}
	charUpdateUserGrps  = &api.UpdateUserGroupsRequest{GroupIDs: []int64{5}, ExpectedGroupIDs: []int64{3}}
	charUpdateGroupPerm = &api.UpdateGroupPermissionsRequest{PermissionIDs: []int64{8}, ExpectedPermissionIDs: []int64{3}}
	charUpdateUserPerm  = &api.UpdateUserPermissionsRequest{PermissionIDs: []int64{8}, ExpectedPermissionIDs: []int64{3}}
	charUpdateResPerms  = &api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{},
		ExpectedPermissions: []api.ResourcePermissionUpsert{{ID: 3, PermissionIdentifier: "read", Description: "Read"}}}

	charUpdateUserPhone = &api.UpdateUserPhoneRequest{PhoneNumber: "5555678"}
	charCreateResource  = &api.CreateResourceRequest{ResourceIdentifier: "a-new-resource"}
	charUpdateResource  = &api.UpdateResourceRequest{ResourceIdentifier: "a-resource", ExpectedSettings: &api.ExpectedResourceSettings{ResourceIdentifier: "a-resource"}}

	charUpdateEmailSettings           = &api.UpdateSettingsEmailRequest{SMTPHost: "smtp.example.com"}
	charSendTestEmail                 = &api.SendTestEmailRequest{To: "jane@example.com"}
	charUpdateGeneralSettings         = &api.UpdateSettingsGeneralRequest{AppName: "Goiabada"}
	charRememberBrowserDays           = 30
	charUpdateRememberBrowserSettings = &api.UpdateSettingsRememberBrowserRequest{Enabled: &charBoolFalse, LifetimeDays: &charRememberBrowserDays}
	charRemoveEmail                   = &api.RemoveEmailRequest{CurrentPassword: "secret"}
	charUsername                      = "Ana23"
	charChangeUsername                = &api.ChangeUsernameRequest{Username: &charUsername, CurrentPassword: "secret"}
	charSignInIdentifier              = &api.UpdateSettingsSignInIdentifierRequest{SignInIdentifier: "username", EmailCollection: "none"}
	charUpdateSignInMethodsSettings   = &api.UpdateSettingsSignInMethodsRequest{Level1: []string{"pwd"}, Level2: []string{"otp"}}
	charUpdateNewUserDefaults         = &api.UpdateSettingsNewUserDefaultsRequest{RoleIDs: []int64{4}, GroupIDs: []int64{7}, ExpectedRoleIDs: []int64{}, ExpectedGroupIDs: []int64{2}}
	charUpdateSessionsSettings        = &api.UpdateSettingsSessionsRequest{UserSessionIdleTimeoutInSeconds: 900}
	charUpdateTokensSettings          = &api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 300}
	charUpdateTurnstile               = &api.UpdateSettingsTurnstileRequest{TurnstileSiteKey: "1x00000000000000000000AA"}

	charCreateUserAttr = &api.CreateUserAttributeRequest{Key: "team", Value: "green"}
	charUpdateUserAttr = &api.UpdateUserAttributeRequest{Key: "team", Value: "blue"}
	charCreateUser     = &api.CreateUserAdminRequest{Email: "new@example.com"}
	charUpdateUserMail = &api.UpdateUserEmailRequest{Email: "jane@example.com"}
	charUpdateUserPwd  = &api.UpdateUserPasswordRequest{NewPassword: "a-new-password"}
	charUpdateUserOTP  = &api.UpdateUserOTPRequest{Enabled: false}

	charInt0             = 0
	charInt1             = 1
	charInt2             = 2
	charBoolFalse        = false
	charBoolTrue         = true
	charRoleDesc         = "Updated role"
	charRoleExpectedDesc = "Old role"
	charRoleClientIDs    = []int64{3, 4}
	charRoleExpectedIDs  = []int64{3}
	charCreateRole       = &api.CreateRoleRequest{RoleIdentifier: "a-new-role", Description: "A new role", IncludeInIDToken: &charBoolTrue, IncludeInAccessToken: &charBoolFalse, VisibleToAllClients: &charBoolFalse, ClientIDs: &charRoleClientIDs}
	charUpdateRole       = &api.UpdateRoleRequest{RoleIdentifier: "a-role", ExpectedRoleIdentifier: "old-role", Description: &charRoleDesc, ExpectedDescription: &charRoleExpectedDesc, IncludeInIDToken: &charBoolFalse, ExpectedIncludeInIDToken: &charBoolTrue, IncludeInAccessToken: &charBoolTrue, ExpectedIncludeInAccessToken: &charBoolFalse, VisibleToAllClients: &charBoolFalse, ClientIDs: &charRoleClientIDs, ExpectedVisibleToAllClients: &charBoolFalse, ExpectedClientIDs: &charRoleExpectedIDs}
	charUpdateRolePerms  = &api.UpdateRolePermissionsRequest{PermissionIDs: []int64{8}, ExpectedPermissionIDs: []int64{}, ExpectedUserCount: &charInt1, ExpectedGroupCount: &charInt2, ExpectedClientCount: &charInt0, ExpectedReachFingerprint: "fp-1"}
	charUpdateUserRoles  = &api.UpdateUserRolesRequest{RoleIDs: []int64{9}, ExpectedRoleIDs: []int64{4}}
	charUpdateGroupRoles = &api.UpdateGroupRolesRequest{RoleIDs: []int64{9}, ExpectedRoleIDs: []int64{4}}
	charUpdateClientRole = &api.UpdateClientRolesRequest{RoleIDs: []int64{9}, ExpectedRoleIDs: []int64{4}}

	charCreateBrand = &api.CreateBrandRequest{Name: "Spring", Appearance: "dark", Theme: "plum"}
	charUpdateBrand = &api.UpdateBrandRequest{Name: "Autumn", Appearance: "light", Theme: "tangerine"}

	charCreateLegalDocument = &api.CreateLegalDocumentRequest{Kind: "must_accept", ShortName: "terms", Title: "Terms"}
	charSaveLegalDocDraft   = &api.SaveLegalDocumentDraftRequest{Title: "Terms", Markdown: "Be kind."}
	charUpdateLegalDocApps  = &api.UpdateLegalDocumentAppsRequest{AppliesTo: "selected_apps", ClientIDs: []int64{3, 4}, ExpectedClientIDs: []int64{3}}

	charSaveEmailTemplate    = &api.SaveEmailTemplateRequest{Subject: "Reset your password", ButtonLabel: "Reset", Body: "Hello {{name}},\n\n{{link}}"}
	charBrandID              = int64(4)
	charPreviewEmailTemplate = &api.PreviewEmailTemplateRequest{Subject: "Reset your password", ButtonLabel: "Reset",
		Body: "Hello {{name}},\n\n{{button}}\n\n{{link}}", BrandID: &charBrandID}
	charSendTestEmailTemplate = &api.SendTestEmailTemplateRequest{To: "jane@example.com", Subject: "Reset your password",
		ButtonLabel: "Reset", Body: "Hello {{name}},\n\n{{link}}", BrandID: &charBrandID}
)

const (
	charJSON      = "application/json"
	charMultipart = "multipart/form-data; boundary="
)

func wireCharacterization() []wireCase {
	return []wireCase{
		// --- account.go -------------------------------------------------------------------
		{
			name: "GetAccountProfile",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountProfile(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/account/profile", contentType: charJSON,
			successStatus: 200, reply: `{"user":{"id":42}}`, want: int64(42),
		},
		{
			name: "UpdateAccountProfile",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateAccountProfile(ctx, charAccessToken, charUpdateUserProfile)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/account/profile", contentType: charJSON,
			bodyOf:        charUpdateUserProfile,
			successStatus: 200, reply: `{"user":{"id":42}}`, want: int64(42),
		},
		{
			name: "RemoveAccountEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RemoveAccountEmail(ctx, charAccessToken, charRemoveEmail)
			},
			verb: "DELETE", path: "/api/v1/account/email", contentType: charJSON, bodyOf: charRemoveEmail, successStatus: 200, reply: `{"user":{"email":""}}`,
		}, {
			name: "ChangeAccountUsername",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.ChangeAccountUsername(ctx, charAccessToken, charChangeUsername)
			},
			verb: "PUT", path: "/api/v1/account/username", contentType: charJSON, bodyOf: charChangeUsername, successStatus: 200, reply: `{"user":{"username":"Ana23"}}`,
		}, {
			name: "UpdateAccountEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateAccountEmail(ctx, charAccessToken, charUpdateAccountEmail)
				if err != nil {
					return nil, err
				}
				return got.PendingEmail, nil
			},
			verb: "PUT", path: "/api/v1/account/email", contentType: charJSON,
			bodyOf:        charUpdateAccountEmail,
			successStatus: 200, reply: `{"user":{"email":"old@example.com","pendingEmail":"jane@example.com"}}`, want: "jane@example.com",
		},
		{
			name: "CancelAccountPendingEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CancelAccountPendingEmail(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.Email, nil
			},
			verb: "DELETE", path: "/api/v1/account/email/pending", contentType: charJSON,
			successStatus: 200, reply: `{"user":{"email":"old@example.com","pendingEmail":""}}`, want: "old@example.com",
		},
		{
			name: "UpdateAccountPhone",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateAccountPhone(ctx, charAccessToken, charUpdateAccountPhone)
				if err != nil {
					return nil, err
				}
				return got.PhoneNumber, nil
			},
			verb: "PUT", path: "/api/v1/account/phone", contentType: charJSON,
			bodyOf:        charUpdateAccountPhone,
			successStatus: 200, reply: `{"user":{"phoneNumber":"5551234"}}`, want: "5551234",
		},
		{
			name: "UpdateAccountAddress",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateAccountAddress(ctx, charAccessToken, charUpdateUserAddress)
				if err != nil {
					return nil, err
				}
				return got.AddressLine1, nil
			},
			verb: "PUT", path: "/api/v1/account/address", contentType: charJSON,
			bodyOf:        charUpdateUserAddress,
			successStatus: 200, reply: `{"user":{"addressLine1":"1 Main Street"}}`, want: "1 Main Street",
		},
		{
			name: "UpdateAccountPassword",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateAccountPassword(ctx, charAccessToken, charUpdateAccountPwd)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/account/password", contentType: charJSON,
			bodyOf:        charUpdateAccountPwd,
			successStatus: 200, reply: `{"user":{"id":42}}`, want: int64(42),
		},
		{
			name: "SendAccountEmailVerification",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.SendAccountEmailVerification(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.EmailDestination, nil
			},
			verb: "POST", path: "/api/v1/account/email/verification/send", contentType: charJSON,
			body:          `{}`,
			successStatus: 200, reply: `{"emailVerificationSent":true,"emailDestination":"jane@example.com"}`,
			want: "jane@example.com",
		},
		{
			name: "VerifyAccountEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.VerifyAccountEmail(ctx, charAccessToken, charVerifyAccountEmail)
				if err != nil {
					return nil, err
				}
				return got.EmailVerified, nil
			},
			verb: "POST", path: "/api/v1/account/email/verification", contentType: charJSON,
			bodyOf:        charVerifyAccountEmail,
			successStatus: 200, reply: `{"user":{"emailVerified":true}}`, want: true,
		},
		{
			name: "GetAccountOTPEnrollment",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountOTPEnrollment(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.SecretKey, nil
			},
			verb: "GET", path: "/api/v1/account/otp/enrollment", contentType: charJSON,
			successStatus: 200, reply: `{"secretKey":"ABCDEF","base64Image":"aW1n"}`, want: "ABCDEF",
		},
		{
			name: "UpdateAccountOTP",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateAccountOTP(ctx, charAccessToken, charUpdateAccountOTP)
				if err != nil {
					return nil, err
				}
				return [2]any{got.User.OTPEnabled, got.RecoveryCodes[1]}, nil
			},
			verb: "PUT", path: "/api/v1/account/otp", contentType: charJSON,
			bodyOf:        charUpdateAccountOTP,
			successStatus: 200, reply: `{"user":{"otpEnabled":true},"recoveryCodes":["aaaa-bbbb-cccc-dddd-eeee-ffff","7kq2-m9xh-4trw-b3np-j6vd-egac"]}`,
			want: [2]any{true, "7kq2-m9xh-4trw-b3np-j6vd-egac"},
		},
		{
			name: "GetAccountRecoveryCodes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountRecoveryCodes(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "GET", path: "/api/v1/account/recovery-codes", contentType: charJSON,
			successStatus: 200, reply: `{"eligible":true,"total":10,"remaining":7,"lockedOut":true}`, want: api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 7, LockedOut: true},
		},
		{
			name: "CreateAccountRecoveryCodes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateAccountRecoveryCodes(ctx, charAccessToken, charCreateRecoveryCodes)
				if err != nil {
					return nil, err
				}
				return got.RecoveryCodes[1], nil
			},
			verb: "POST", path: "/api/v1/account/recovery-codes", contentType: charJSON,
			bodyOf:        charCreateRecoveryCodes,
			successStatus: 200, reply: `{"recoveryCodes":["aaaa-bbbb-cccc-dddd-eeee-ffff","7kq2-m9xh-4trw-b3np-j6vd-egac"]}`,
			want: "7kq2-m9xh-4trw-b3np-j6vd-egac",
		},
		{
			name: "DeleteAccountRecoveryCodes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteAccountRecoveryCodes(ctx, charAccessToken, charCreateRecoveryCodes)
			},
			verb: "DELETE", path: "/api/v1/account/recovery-codes", contentType: charJSON, bodyOf: charCreateRecoveryCodes,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "CreateAccountLogoutRequest",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				form, _, err := c.CreateAccountLogoutRequest(ctx, charAccessToken, charAccountLogout)
				if err != nil {
					return nil, err
				}
				return form.Endpoint, nil
			},
			verb: "POST", path: "/api/v1/account/logout-request", contentType: charJSON,
			bodyOf: charAccountLogout, anySuccess2xx: true,
			reply: `{"method":"POST","endpoint":"https://auth.example.com/auth/logout","params":{"state":"a-state"}}`,
			want:  "https://auth.example.com/auth/logout",
		},
		{
			name: "GetAccountConnectedClients",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountConnectedClients(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].Consent.Scope + " / " + got[0].GrantScope, nil
			},
			verb: "GET", path: "/api/v1/account/connected-clients", contentType: charJSON,
			successStatus: 200,
			reply:         `{"clients":[{"clientId":13,"consent":{"id":4,"scope":"openid profile"},"grantScope":"openid"}]}`,
			want:          "openid profile / openid",
		},
		{
			name: "DisconnectAccountClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DisconnectAccountClient(ctx, charAccessToken, 13)
			},
			verb: "DELETE", path: "/api/v1/account/connected-clients/13", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetAccountProfilePicture",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountProfilePicture(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.PictureURL, nil
			},
			verb: "GET", path: "/api/v1/account/profile-picture", contentType: charJSON,
			successStatus: 200, reply: `{"hasPicture":true,"pictureUrl":"/account/picture.png"}`,
			want: "/account/picture.png",
		},
		{
			name: "UploadAccountProfilePicture",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UploadAccountProfilePicture(ctx, charAccessToken, charPictureBytes, "face.png")
				if err != nil {
					return nil, err
				}
				return got.PictureURL, nil
			},
			verb: "POST", path: "/api/v1/account/profile-picture", contentTypePrefix: charMultipart,
			bodyHas:       []string{`name="picture"`, `filename="face.png"`, "the-picture-bytes"},
			successStatus: 200, reply: `{"success":true,"pictureUrl":"/account/picture.png"}`,
			want: "/account/picture.png",
		},
		{
			name: "DeleteAccountProfilePicture",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteAccountProfilePicture(ctx, charAccessToken)
			},
			verb: "DELETE", path: "/api/v1/account/profile-picture",
			successStatus: 200, reply: `{}`,
		},
		{
			name: "GetAccountExport",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountExport(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				defer func() { _ = got.Body.Close() }()
				body, err := io.ReadAll(got.Body)
				return string(body), err
			},
			verb: "GET", path: "/api/v1/account/export",
			successStatus: 200, reply: `{"formatVersion":1}`, want: `{"formatVersion":1}`,
		},
		{
			name: "DeleteAccount",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteAccount(ctx, charAccessToken, charDeleteAccount)
			},
			verb: "POST", path: "/api/v1/account/deletion", contentType: charJSON,
			bodyOf:        charDeleteAccount,
			successStatus: 200, reply: `{"success":true}`,
		},

		// --- audit_logs.go ----------------------------------------------------------------
		{
			name: "GetSettingsAuditLogs",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsAuditLogs(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.AuditLogRetentionDays, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/audit-logs", contentType: charJSON,
			successStatus: 200, reply: `{"auditLogRetentionDays":30}`, want: 30,
		},
		{
			name: "UpdateSettingsAuditLogs",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsAuditLogs(ctx, charAccessToken, charUpdateAuditSettings)
				if err != nil {
					return nil, err
				}
				return got.AuditLogRetentionDays, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/audit-logs", contentType: charJSON,
			bodyOf:        charUpdateAuditSettings,
			successStatus: 200, reply: `{"auditLogRetentionDays":30}`, want: 30,
		},
		{
			name: "GetAuditLogsPaginated",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAuditLogsPaginated(ctx, charAccessToken, 2, 25, "AuditUserLogin", "a request id", 42)
				if err != nil {
					return nil, err
				}
				return got.Total, nil
			},
			verb: "GET", path: "/api/v1/admin/audit-logs",
			query:         "page=2&size=25&auditEvent=AuditUserLogin&requestId=a+request+id&userId=42",
			contentType:   charJSON,
			successStatus: 200, reply: `{"auditLogs":[],"total":7}`, want: 7,
		},
		{
			name: "GetAuditEventTypes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAuditEventTypes(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.AuditEventTypes, nil
			},
			verb: "GET", path: "/api/v1/admin/audit-logs/event-types", contentType: charJSON,
			successStatus: 200, reply: `{"auditEventTypes":["created_user","deleted_user"]}`,
			want: []string{"created_user", "deleted_user"},
		},

		// --- brands.go --------------------------------------------------------------------
		{
			name: "GetAllBrands",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAllBrands(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].Name, got[0].IsDefault}, nil
			},
			verb: "GET", path: "/api/v1/admin/brands", contentType: charJSON,
			successStatus: 200, reply: `{"brands":[{"id":1,"name":"Default","isDefault":true}]}`,
			want: []any{"Default", true},
		},
		{
			name: "CreateBrand",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateBrand(ctx, charAccessToken, charCreateBrand)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/brands", contentType: charJSON,
			bodyOf:        charCreateBrand,
			successStatus: 201, reply: `{"brand":{"id":5}}`, want: int64(5),
		},
		{
			name: "GetBrandByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetBrandByID(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return got.Theme, nil
			},
			verb: "GET", path: "/api/v1/admin/brands/5", contentType: charJSON,
			successStatus: 200, reply: `{"brand":{"id":5,"theme":"plum"}}`, want: "plum",
		},
		{
			name: "UpdateBrand",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateBrand(ctx, charAccessToken, 5, charUpdateBrand)
				if err != nil {
					return nil, err
				}
				return got.Name, nil
			},
			verb: "PUT", path: "/api/v1/admin/brands/5", contentType: charJSON,
			bodyOf:        charUpdateBrand,
			successStatus: 200, reply: `{"brand":{"id":5,"name":"Autumn"}}`, want: "Autumn",
		},
		{
			name: "DeleteBrand",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteBrand(ctx, charAccessToken, 5)
			},
			verb: "DELETE", path: "/api/v1/admin/brands/5", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "MakeBrandDefault",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.MakeBrandDefault(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return []any{got.ID, got.IsDefault}, nil
			},
			verb: "POST", path: "/api/v1/admin/brands/5/make-default", contentType: charJSON,
			successStatus: 200, reply: `{"brand":{"id":5,"isDefault":true}}`, want: []any{int64(5), true},
		},
		{
			name: "GetBrandThemes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetBrandThemes(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[1].Key, got[1].Dark["brand"]}, nil
			},
			verb: "GET", path: "/api/v1/admin/brand-themes", contentType: charJSON,
			successStatus: 200,
			reply:         `{"brandThemes":[{"key":"blueberry","light":{},"dark":{}},{"key":"plum","light":{"brand":"#7a3aa8"},"dark":{"brand":"#cda4f0"}}]}`,
			want:          []any{"plum", "#cda4f0"},
		},
		{
			name: "UploadBrandAsset",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UploadBrandAsset(ctx, charAccessToken, "background", charPictureBytes, "beach.webp")
				if err != nil {
					return nil, err
				}
				return []any{got.ID, got.Kind, got.URL, got.Width}, nil
			},
			verb: "POST", path: "/api/v1/admin/brand-assets/background", contentTypePrefix: charMultipart,
			bodyHas:       []string{`name="file"; filename="beach.webp"`, "the-picture-bytes"},
			successStatus: 201,
			reply:         `{"brandAsset":{"id":41,"kind":"background","url":"https://auth.example.com/brand-assets/41?v=ab","width":1600}}`,
			want:          []any{int64(41), "background", "https://auth.example.com/brand-assets/41?v=ab", 1600},
		},
		{
			name: "GetBrandAssetByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetBrandAssetByID(ctx, charAccessToken, 41)
				if err != nil {
					return nil, err
				}
				return []any{got.ID, got.ContentType, got.Height}, nil
			},
			verb: "GET", path: "/api/v1/admin/brand-assets/41", contentType: charJSON,
			successStatus: 200, reply: `{"brandAsset":{"id":41,"kind":"logo","contentType":"image/png","height":60}}`,
			want: []any{int64(41), "image/png", 60},
		},

		// --- client_introspection_resources.go --------------------------------------------
		{
			name: "GetClientIntrospectionResources",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				client, resources, err := c.GetClientIntrospectionResources(ctx, charAccessToken, 3)
				if err != nil {
					return nil, err
				}
				return []any{client.ID, resources[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3/introspection-resources",
			successStatus: 200, reply: `{"client":{"id":3},"resources":[{"id":4}]}`,
			want: []any{int64(3), int64(4)},
		},
		{
			name: "UpdateClientIntrospectionResources",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateClientIntrospectionResources(ctx, charAccessToken, 3, charUpdateClientIntro)
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/introspection-resources", contentType: charJSON,
			bodyOf:        charUpdateClientIntro,
			successStatus: 200, reply: `{}`,
		},

		// --- client_groups.go -------------------------------------------------------------
		{
			name: "GetClientGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				client, groups, err := c.GetClientGroups(ctx, charAccessToken, 3)
				if err != nil {
					return nil, err
				}
				return []any{client.ID, groups[0].ID, groups[0].GroupIdentifier}, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3/groups",
			successStatus: 200, reply: `{"client":{"id":3},"groups":[{"id":5,"groupIdentifier":"ops-team","description":"Operations"}]}`,
			want: []any{int64(3), int64(5), "ops-team"},
		},
		{
			name: "UpdateClientGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				client, groups, err := c.UpdateClientGroups(ctx, charAccessToken, 3, charUpdateClientGroups)
				if err != nil {
					return nil, err
				}
				return []any{client.ID, groups[0].ID}, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/groups", contentType: charJSON,
			bodyOf:        charUpdateClientGroups,
			successStatus: 200, reply: `{"client":{"id":3},"groups":[{"id":5,"groupIdentifier":"ops-team"}]}`,
			want: []any{int64(3), int64(5)},
		},

		// --- client_permissions.go --------------------------------------------------------
		{
			name: "GetClientPermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				client, permissions, err := c.GetClientPermissions(ctx, charAccessToken, 3)
				if err != nil {
					return nil, err
				}
				return []any{client.ID, permissions[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3/permissions",
			successStatus: 200, reply: `{"client":{"id":3},"permissions":[{"id":8}]}`,
			want: []any{int64(3), int64(8)},
		},
		{
			name: "GetClientEffectivePermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				resp, err := c.GetClientEffectivePermissions(ctx, charAccessToken, 3, 2, 10)
				if err != nil {
					return nil, err
				}
				return []any{resp.Total, resp.Permissions[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3/effective-permissions", query: "page=2&size=10",
			contentType:   charJSON,
			successStatus: 200, reply: `{"permissions":[{"id":8,"permissionIdentifier":"read","resourceId":1,"resourceIdentifier":"orders","routes":[{"kind":"direct"}]}],"total":12,"page":2,"size":10}`,
			want: []any{12, int64(8)},
		},
		{
			name: "UpdateClientPermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateClientPermissions(ctx, charAccessToken, 3, charUpdateClientPerms)
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/permissions", contentType: charJSON,
			bodyOf:        charUpdateClientPerms,
			successStatus: 200, reply: `{}`,
		},

		// --- clients.go -------------------------------------------------------------------
		{
			name: "GetAllClients",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAllClients(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/clients", contentType: charJSON, anySuccess2xx: true,
			reply: `{"clients":[{"id":3}]}`, want: int64(3),
		},
		{
			name: "GetClientByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetClientByID(ctx, charAccessToken, 3)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3", contentType: charJSON, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "GetClientSecret",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return c.GetClientSecret(ctx, charAccessToken, 3)
			},
			verb: "GET", path: "/api/v1/admin/clients/3/secret", contentType: charJSON,
			successStatus: 200, reply: `{"clientSecret":"the-client-secret"}`, want: "the-client-secret",
		},
		{
			name: "CreateClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateClient(ctx, charAccessToken, charCreateClient)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/clients", contentType: charJSON,
			bodyOf: charCreateClient, anySuccess2xx: true,
			reply: `{"client":{"id":4}}`, want: int64(4),
		},
		{
			name: "UpdateClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClient(ctx, charAccessToken, 3, charUpdateClient)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3", contentType: charJSON,
			bodyOf: charUpdateClient, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientAuthentication",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientAuthentication(ctx, charAccessToken, 3, charUpdateClientAuth)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/authentication", contentType: charJSON,
			bodyOf: charUpdateClientAuth, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientOAuth2Flows",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientOAuth2Flows(ctx, charAccessToken, 3, charUpdateClientFlows)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/oauth2-flows", contentType: charJSON,
			bodyOf: charUpdateClientFlows, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "DeleteClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteClient(ctx, charAccessToken, 3)
			},
			verb: "DELETE", path: "/api/v1/admin/clients/3", contentType: charJSON, anySuccess2xx: true,
			reply: `{}`,
		},
		{
			name: "UpdateClientRedirectURIs",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientRedirectURIs(ctx, charAccessToken, 3, charUpdateClientRedir)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/redirect-uris", contentType: charJSON,
			bodyOf: charUpdateClientRedir, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientPostLogoutRedirectURIs",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientPostLogoutRedirectURIs(ctx, charAccessToken, 3, charUpdateClientPLRU)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/post-logout-redirect-uris", contentType: charJSON,
			bodyOf: charUpdateClientPLRU, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientAccountReturnURIs",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientAccountReturnURIs(ctx, charAccessToken, 3, charUpdateClientARU)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/account-return-uris", contentType: charJSON,
			bodyOf: charUpdateClientARU, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientBackchannelLogout",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientBackchannelLogout(ctx, charAccessToken, 3, charUpdateClientBCL)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/backchannel-logout", contentType: charJSON,
			bodyOf: charUpdateClientBCL, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientWebOrigins",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientWebOrigins(ctx, charAccessToken, 3, charUpdateClientOrig)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/web-origins", contentType: charJSON,
			bodyOf: charUpdateClientOrig, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientTokens",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientTokens(ctx, charAccessToken, 3, charUpdateClientToken)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/tokens", contentType: charJSON,
			bodyOf: charUpdateClientToken, anySuccess2xx: true,
			reply: `{"client":{"id":3}}`, want: int64(3),
		},
		{
			name: "UpdateClientAdministrativeScopes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientAdministrativeScopes(ctx, charAccessToken, 3, charUpdateClientAdmin)
				if err != nil {
					return nil, err
				}
				return got.AdministrativeScopesAllowed, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/administrative-scopes", contentType: charJSON,
			// The literal, not the struct marshalled: the auth server refuses a body without
			// "allowed", so the field's spelling is the contract (#499 decision 5).
			body: `{"allowed":true}`, successStatus: 200,
			reply: `{"client":{"id":3,"administrativeScopesAllowed":true}}`, want: true,
		},
		{
			name: "UpdateClientDPoP",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientDPoP(ctx, charAccessToken, 3, charUpdateClientDPoP)
				if err != nil {
					return nil, err
				}
				return got.DPoPBoundAccessTokens, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/dpop", contentType: charJSON,
			// The literal, not the struct marshalled: the auth server refuses a body without
			// "dpopBoundAccessTokens", so a false is sent, never left out (#42 decision 12).
			body: `{"dpopBoundAccessTokens":false}`, successStatus: 200,
			reply: `{"client":{"id":3,"dpopBoundAccessTokens":false}}`, want: false,
		},
		{
			name: "UpdateClientBrand",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateClientBrand(ctx, charAccessToken, 3, charUpdateClientBrand)
				if err != nil {
					return nil, err
				}
				return got.BrandID == nil, nil
			},
			verb: "PUT", path: "/api/v1/admin/clients/3/brand", contentType: charJSON,
			// The literal, not the struct marshalled: the auth server refuses a body without
			// "brandId", so the default brand is sent as null, never left out (#812 decision 2).
			body: `{"brandId":null}`, successStatus: 200,
			reply: `{"client":{"id":3,"brandId":null}}`, want: true,
		},
		{
			name: "GetClientLogo",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetClientLogo(ctx, charAccessToken, 3)
				if err != nil {
					return nil, err
				}
				return got.LogoURL, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3/logo", contentType: charJSON,
			successStatus: 200, reply: `{"hasLogo":true,"logoUrl":"/clients/3/logo.png"}`,
			want: "/clients/3/logo.png",
		},
		{
			name: "UploadClientLogo",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UploadClientLogo(ctx, charAccessToken, 3, charPictureBytes, "logo.png")
				if err != nil {
					return nil, err
				}
				return got.PictureURL, nil
			},
			verb: "POST", path: "/api/v1/admin/clients/3/logo", contentTypePrefix: charMultipart,
			bodyHas:       []string{`filename="logo.png"`, "the-picture-bytes"},
			successStatus: 200, reply: `{"success":true,"pictureUrl":"/clients/3/logo.png"}`,
			want: "/clients/3/logo.png",
		},
		{
			name: "DeleteClientLogo",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteClientLogo(ctx, charAccessToken, 3)
			},
			verb: "DELETE", path: "/api/v1/admin/clients/3/logo",
			successStatus: 200, reply: `{}`,
		},

		// --- group_attributes.go ----------------------------------------------------------
		{
			name: "GetGroupAttributesByGroupID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetGroupAttributesByGroupID(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/5/attributes", contentType: charJSON,
			successStatus: 200, reply: `{"attributes":[{"id":11}]}`, want: int64(11),
		},
		{
			name: "GetGroupAttributeByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetGroupAttributeByID(ctx, charAccessToken, 11)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/group-attributes/11", contentType: charJSON,
			successStatus: 200, reply: `{"attribute":{"id":11}}`, want: int64(11),
		},
		{
			name: "CreateGroupAttribute",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateGroupAttribute(ctx, charAccessToken, charCreateGroupAttr)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/group-attributes", contentType: charJSON,
			bodyOf:        charCreateGroupAttr,
			successStatus: 201, reply: `{"attribute":{"id":12}}`, want: int64(12),
		},
		{
			name: "UpdateGroupAttribute",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateGroupAttribute(ctx, charAccessToken, 11, charUpdateGroupAttr)
				if err != nil {
					return nil, err
				}
				return got.Value, nil
			},
			verb: "PUT", path: "/api/v1/admin/group-attributes/11", contentType: charJSON,
			bodyOf:        charUpdateGroupAttr,
			successStatus: 200, reply: `{"attribute":{"value":"support"}}`, want: "support",
		},
		{
			name: "DeleteGroupAttribute",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteGroupAttribute(ctx, charAccessToken, 11)
			},
			verb: "DELETE", path: "/api/v1/admin/group-attributes/11", contentType: charJSON,
			successStatus: 200, reply: `{}`,
		},

		// --- group_permissions.go ---------------------------------------------------------
		{
			name: "GetGroupPermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				group, permissions, err := c.GetGroupPermissions(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return []any{group.ID, permissions[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/5/permissions",
			successStatus: 200, reply: `{"group":{"id":5},"permissions":[{"id":8}]}`,
			want: []any{int64(5), int64(8)},
		},
		{
			name: "UpdateGroupPermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateGroupPermissions(ctx, charAccessToken, 5, charUpdateGroupPerm)
			},
			verb: "PUT", path: "/api/v1/admin/groups/5/permissions", contentType: charJSON,
			bodyOf:        charUpdateGroupPerm,
			successStatus: 200, reply: `{}`,
		},

		// --- groups.go --------------------------------------------------------------------
		{
			name: "GetAllGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAllGroups(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/groups",
			successStatus: 200, reply: `{"groups":[{"id":5}]}`, want: int64(5),
		},
		{
			name: "CreateGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateGroup(ctx, charAccessToken, charCreateGroup)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/groups", contentType: charJSON,
			bodyOf:        charCreateGroup,
			successStatus: 201, reply: `{"group":{"id":6}}`, want: int64(6),
		},
		{
			name: "GetGroupByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetGroupByID(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/5",
			successStatus: 200, reply: `{"group":{"id":5}}`, want: int64(5),
		},
		{
			name: "UpdateGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateGroup(ctx, charAccessToken, 5, charUpdateGroup)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/groups/5", contentType: charJSON,
			bodyOf:        charUpdateGroup,
			successStatus: 200, reply: `{"group":{"id":5}}`, want: int64(5),
		},
		{
			name: "DeleteGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteGroup(ctx, charAccessToken, 5)
			},
			verb: "DELETE", path: "/api/v1/admin/groups/5",
			successStatus: 200, reply: `{}`,
		},
		{
			name: "GetUserGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				user, groups, err := c.GetUserGroups(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return []any{user.ID, groups[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/groups",
			successStatus: 200, reply: `{"user":{"id":42},"groups":[{"id":5}]}`,
			want: []any{int64(42), int64(5)},
		},
		{
			name: "GetGroupHoldings",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetGroupHoldings(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return []any{got.Group.ID, got.Permissions[0].ID, got.Roles[0].ID, got.CallerCan.ChangeClientMembers}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/5/holdings",
			successStatus: 200, reply: `{"group":{"id":5,"groupIdentifier":"ops-team"},"permissions":[{"id":11,"permissionIdentifier":"read","resource":{"id":2,"resourceIdentifier":"orders"}}],"roles":[{"id":9,"roleIdentifier":"viewer"}],"callerCan":{"changeClientMembers":true}}`,
			want: []any{int64(5), int64(11), int64(9), true},
		},
		{
			name: "GetGroupMembers",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				members, total, err := c.GetGroupMembers(ctx, charAccessToken, 5, 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{members[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/5/members", query: "page=1&size=10",
			successStatus: 200, reply: `{"members":[{"id":42}],"total":3}`,
			want: []any{int64(42), 3},
		},
		{
			name: "AddUserToGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.AddUserToGroup(ctx, charAccessToken, 5, 42)
			},
			verb: "POST", path: "/api/v1/admin/groups/5/members", contentType: charJSON,
			body:          `{"userId":42}`,
			successStatus: 201, reply: `{}`,
		},
		{
			name: "RemoveUserFromGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RemoveUserFromGroup(ctx, charAccessToken, 5, 42)
			},
			verb: "DELETE", path: "/api/v1/admin/groups/5/members/42",
			successStatus: 200, reply: `{}`,
		},
		{
			name: "GetGroupClientMembers",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				clients, total, err := c.GetGroupClientMembers(ctx, charAccessToken, 5, 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{clients[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/5/client-members", query: "page=1&size=10",
			successStatus: 200, reply: `{"members":[{"id":13}],"total":2}`,
			want: []any{int64(13), 2},
		},
		{
			name: "AddClientToGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.AddClientToGroup(ctx, charAccessToken, 5, 13)
			},
			verb: "POST", path: "/api/v1/admin/groups/5/client-members", contentType: charJSON,
			body:          `{"clientId":13}`,
			successStatus: 201, reply: `{}`,
		},
		{
			name: "RemoveClientFromGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RemoveClientFromGroup(ctx, charAccessToken, 5, 13)
			},
			verb: "DELETE", path: "/api/v1/admin/groups/5/client-members/13",
			successStatus: 200, reply: `{}`,
		},
		{
			name: "SearchUsersWithGroupAnnotation",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				users, total, err := c.SearchUsersWithGroupAnnotation(ctx, charAccessToken, "jane doe", 5, 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{users[0].InGroup, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/search",
			query:         "query=jane+doe&annotateGroupMembership=5&page=1&size=10",
			successStatus: 200, reply: `{"users":[{"id":42,"inGroup":true}],"total":2}`,
			want: []any{true, 2},
		},
		{
			name: "SearchGroupsWithPermissionAnnotation",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				groups, total, err := c.SearchGroupsWithPermissionAnnotation(ctx, charAccessToken, 8, 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{groups[0].HasPermission, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/search",
			query:         "annotatePermissionId=8&page=1&size=10",
			successStatus: 200, reply: `{"groups":[{"id":5,"hasPermission":true}],"total":1}`,
			want: []any{true, 1},
		},
		{
			name: "UpdateUserGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				user, groups, err := c.UpdateUserGroups(ctx, charAccessToken, 42, charUpdateUserGrps)
				if err != nil {
					return nil, err
				}
				return []any{user.ID, groups[0].ID}, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/groups", contentType: charJSON,
			bodyOf:        charUpdateUserGrps,
			successStatus: 200, reply: `{"user":{"id":42},"groups":[{"id":5}]}`,
			want: []any{int64(42), int64(5)},
		},

		// --- permissions.go ---------------------------------------------------------------
		{
			name: "GetUserPermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				user, permissions, err := c.GetUserPermissions(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return []any{user.ID, permissions[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/permissions", contentType: charJSON,
			successStatus: 200, reply: `{"user":{"id":42},"permissions":[{"id":8}]}`,
			want: []any{int64(42), int64(8)},
		},
		{
			name: "GetUserEffectivePermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				resp, err := c.GetUserEffectivePermissions(ctx, charAccessToken, 42, 2, 10)
				if err != nil {
					return nil, err
				}
				return []any{resp.Total, resp.Permissions[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/effective-permissions", query: "page=2&size=10",
			contentType:   charJSON,
			successStatus: 200, reply: `{"permissions":[{"id":8,"permissionIdentifier":"read","resourceId":1,"resourceIdentifier":"orders","routes":[{"kind":"direct"}]}],"total":12,"page":2,"size":10}`,
			want: []any{12, int64(8)},
		},
		{
			name: "UpdateUserPermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateUserPermissions(ctx, charAccessToken, 42, charUpdateUserPerm)
			},
			verb: "PUT", path: "/api/v1/admin/users/42/permissions", contentType: charJSON,
			bodyOf:        charUpdateUserPerm,
			successStatus: 200, reply: `{}`,
		},
		{
			name: "GetPermissionsByResource",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetPermissionsByResource(ctx, charAccessToken, 2)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/resources/2/permissions", contentType: charJSON,
			successStatus: 200, reply: `{"permissions":[{"id":8}]}`, want: int64(8),
		},
		{
			name: "UpdateResourcePermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateResourcePermissions(ctx, charAccessToken, 2, charUpdateResPerms)
			},
			verb: "PUT", path: "/api/v1/admin/resources/2/permissions", contentType: charJSON,
			bodyOf:        charUpdateResPerms,
			successStatus: 200, reply: `{}`,
		},
		{
			name: "GetUsersByPermission",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				users, total, err := c.GetUsersByPermission(ctx, charAccessToken, 8, 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{users[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/permissions/8/users", query: "page=1&size=10",
			contentType:   charJSON,
			successStatus: 200, reply: `{"users":[{"id":42}],"total":4}`,
			want: []any{int64(42), 4},
		},
		{
			name: "SearchUsersWithPermissionAnnotation",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				users, total, err := c.SearchUsersWithPermissionAnnotation(ctx, charAccessToken, 8, "jane doe", 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{users[0].HasPermission, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/search",
			query:         "annotatePermissionId=8&page=1&size=10&query=jane+doe",
			successStatus: 200, reply: `{"users":[{"id":42,"hasPermission":true}],"total":2}`,
			want: []any{true, 2},
		},

		// --- resources.go -----------------------------------------------------------------
		{
			name: "GetAllResources",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAllResources(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/resources", contentType: charJSON,
			successStatus: 200, reply: `{"resources":[{"id":2}]}`, want: int64(2),
		},
		{
			name: "CreateResource",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateResource(ctx, charAccessToken, charCreateResource)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/resources", contentType: charJSON,
			bodyOf:        charCreateResource,
			successStatus: 201, reply: `{"resource":{"id":2}}`, want: int64(2),
		},
		{
			name: "GetResourceByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetResourceByID(ctx, charAccessToken, 2)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/resources/2", contentType: charJSON,
			successStatus: 200, reply: `{"resource":{"id":2}}`, want: int64(2),
		},
		{
			name: "UpdateResource",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateResource(ctx, charAccessToken, 2, charUpdateResource)
				if err != nil {
					return nil, err
				}
				return got.ResourceIdentifier, nil
			},
			verb: "PUT", path: "/api/v1/admin/resources/2", contentType: charJSON,
			bodyOf:        charUpdateResource,
			successStatus: 200, reply: `{"resource":{"resourceIdentifier":"a-resource"}}`, want: "a-resource",
		},
		{
			name: "DeleteResource",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteResource(ctx, charAccessToken, 2)
			},
			verb: "DELETE", path: "/api/v1/admin/resources/2", contentType: charJSON,
			successStatus: 200, reply: `{}`,
		},

		// --- remembered_browsers.go -------------------------------------------------------
		{
			name: "GetUserRememberedBrowsersByUserID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserRememberedBrowsersByUserID(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got[0].ManagementID, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/remembered-browsers", contentType: charJSON,
			successStatus: 200,
			reply:         `{"rememberedBrowsers":[{"managementId":"0123456789abcdef0123456789abcdef"}]}`,
			want:          "0123456789abcdef0123456789abcdef",
		},
		{
			name: "GetAccountRememberedBrowsers",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountRememberedBrowsers(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].ManagementID, nil
			},
			verb: "GET", path: "/api/v1/account/remembered-browsers", contentType: charJSON,
			successStatus: 200,
			reply:         `{"rememberedBrowsers":[{"managementId":"fedcba9876543210fedcba9876543210"}]}`,
			want:          "fedcba9876543210fedcba9876543210",
		},
		{
			name: "ForgetUserRememberedBrowser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.ForgetUserRememberedBrowser(ctx, charAccessToken, 42, "0123456789abcdef0123456789abcdef")
			},
			verb: "DELETE", path: "/api/v1/admin/users/42/remembered-browsers/0123456789abcdef0123456789abcdef", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "ForgetAllUserRememberedBrowsers",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.ForgetAllUserRememberedBrowsers(ctx, charAccessToken, 42)
			},
			verb: "POST", path: "/api/v1/admin/users/42/remembered-browsers/forget-all", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "ForgetAccountRememberedBrowser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.ForgetAccountRememberedBrowser(ctx, charAccessToken, "fedcba9876543210fedcba9876543210")
			},
			verb: "DELETE", path: "/api/v1/account/remembered-browsers/fedcba9876543210fedcba9876543210", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "ForgetAllAccountRememberedBrowsers",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.ForgetAllAccountRememberedBrowsers(ctx, charAccessToken)
			},
			verb: "POST", path: "/api/v1/account/remembered-browsers/forget-all", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},

		// --- sessions.go ------------------------------------------------------------------
		{
			name: "GetUserSessionsByUserID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserSessionsByUserID(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got[0].IsCurrent, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/sessions", contentType: charJSON,
			successStatus: 200, reply: `{"sessions":[{"isCurrent":true}]}`, want: true,
		},
		{
			name: "DeleteUserSessionByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteUserSessionByID(ctx, charAccessToken, 31)
			},
			verb: "DELETE", path: "/api/v1/admin/user-sessions/31", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetClientSessionsByClientID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetClientSessionsByClientID(ctx, charAccessToken, 3, 1, 10)
				if err != nil {
					return nil, err
				}
				return got.Sessions[0].IsCurrent, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3/sessions", query: "page=1&size=10",
			contentType:   charJSON,
			successStatus: 200, reply: `{"sessions":[{"isCurrent":true}],"users":[]}`, want: true,
		},
		{
			name: "GetAccountSessions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountSessions(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].IsCurrent, nil
			},
			verb: "GET", path: "/api/v1/account/sessions", contentType: charJSON,
			successStatus: 200, reply: `{"sessions":[{"isCurrent":true}]}`, want: true,
		},
		{
			name: "DeleteAccountSession",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteAccountSession(ctx, charAccessToken, 31)
			},
			verb: "DELETE", path: "/api/v1/account/sessions/31", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},

		// --- settings_email.go ------------------------------------------------------------
		{
			name: "GetSettingsEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsEmail(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.SMTPHost, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/email", contentType: charJSON,
			successStatus: 200, reply: `{"smtpHost":"smtp.example.com"}`, want: "smtp.example.com",
		},
		{
			name: "UpdateSettingsEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsEmail(ctx, charAccessToken, charUpdateEmailSettings)
				if err != nil {
					return nil, err
				}
				return got.SMTPHost, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/email", contentType: charJSON,
			bodyOf:        charUpdateEmailSettings,
			successStatus: 200, reply: `{"smtpHost":"smtp.example.com"}`, want: "smtp.example.com",
		},
		{
			name: "SendTestEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.SendTestEmail(ctx, charAccessToken, charSendTestEmail)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "POST", path: "/api/v1/admin/settings/email/send-test", contentType: charJSON,
			bodyOf:        charSendTestEmail,
			successStatus: 200, reply: `{"success":true,"encrypted":true}`,
			want: api.SendTestEmailResponse{Success: true, Encrypted: true},
		},

		// --- settings_general.go ----------------------------------------------------------
		{
			name: "GetSettingsGeneral",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsGeneral(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.AppName, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/general", contentType: charJSON,
			successStatus: 200, reply: `{"appName":"Goiabada"}`, want: "Goiabada",
		},
		{
			name: "UpdateSettingsGeneral",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsGeneral(ctx, charAccessToken, charUpdateGeneralSettings)
				if err != nil {
					return nil, err
				}
				return got.AppName, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/general", contentType: charJSON,
			bodyOf:        charUpdateGeneralSettings,
			successStatus: 200, reply: `{"appName":"Goiabada"}`, want: "Goiabada",
		},

		// --- settings_sign_in_methods.go --------------------------------------------------
		{
			name: "GetSettingsSignInMethods",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsSignInMethods(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/sign-in-methods", contentType: charJSON,
			successStatus: 200, reply: `{"level1":["pwd"],"level2":["otp"],"methods":[],"hints":[],"warnings":[],"diagnostics":[]}`,
			want: api.SettingsSignInMethodsResponse{
				Level1:      []string{"pwd"},
				Level2:      []string{"otp"},
				Methods:     []api.SignInMethodResponse{},
				Hints:       []api.SignInMethodAdviceResponse{},
				Warnings:    []api.SignInMethodAdviceResponse{},
				Diagnostics: []api.SignInMethodDiagnosticResponse{},
			},
		},
		{
			name: "UpdateSettingsSignInIdentifier",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return c.UpdateSettingsSignInIdentifier(ctx, charAccessToken, charSignInIdentifier)
			},
			verb: "PUT", path: "/api/v1/admin/settings/sign-in-identifier", contentType: charJSON, bodyOf: charSignInIdentifier, successStatus: 200, reply: `{"signInIdentifier":"username","emailCollection":"none"}`, want: &api.SettingsSignInIdentifierResponse{SignInIdentifier: "username", EmailCollection: "none"},
		}, {
			name: "UpdateSettingsSignInMethods",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsSignInMethods(ctx, charAccessToken, charUpdateSignInMethodsSettings)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/sign-in-methods", contentType: charJSON,
			bodyOf:        charUpdateSignInMethodsSettings,
			successStatus: 200, reply: `{"level1":["pwd"],"level2":["otp"],"methods":[],"hints":[],"warnings":[],"diagnostics":[]}`,
			want: api.SettingsSignInMethodsResponse{
				Level1:      []string{"pwd"},
				Level2:      []string{"otp"},
				Methods:     []api.SignInMethodResponse{},
				Hints:       []api.SignInMethodAdviceResponse{},
				Warnings:    []api.SignInMethodAdviceResponse{},
				Diagnostics: []api.SignInMethodDiagnosticResponse{},
			},
		},

		// --- settings_remember_browser.go -------------------------------------------------
		{
			name: "GetSettingsRememberBrowser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsRememberBrowser(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/remember-browser", contentType: charJSON,
			successStatus: 200, reply: `{"enabled":true,"lifetimeDays":30}`,
			want: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		},
		{
			name: "UpdateSettingsRememberBrowser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsRememberBrowser(ctx, charAccessToken, charUpdateRememberBrowserSettings)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/remember-browser", contentType: charJSON,
			bodyOf:        charUpdateRememberBrowserSettings,
			successStatus: 200, reply: `{"enabled":false,"lifetimeDays":30}`,
			want: api.SettingsRememberBrowserResponse{Enabled: false, LifetimeDays: 30},
		},

		// --- settings_new_user_defaults.go ------------------------------------------------
		{
			name: "GetSettingsNewUserDefaults",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsNewUserDefaults(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/new-user-defaults", contentType: charJSON,
			successStatus: 200,
			reply:         `{"roles":[{"id":4,"roleIdentifier":"customer"}],"groups":[{"id":7,"groupIdentifier":"everyone"}]}`,
			want: &api.SettingsNewUserDefaultsResponse{
				Roles:  []api.NewUserDefaultRoleResponse{{ID: 4, RoleIdentifier: "customer"}},
				Groups: []api.NewUserDefaultGroupResponse{{ID: 7, GroupIdentifier: "everyone"}},
			},
		},
		{
			name: "UpdateSettingsNewUserDefaults",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsNewUserDefaults(ctx, charAccessToken, charUpdateNewUserDefaults)
				if err != nil {
					return nil, err
				}
				return got, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/new-user-defaults", contentType: charJSON,
			bodyOf:        charUpdateNewUserDefaults,
			successStatus: 200,
			reply:         `{"roles":[{"id":4,"roleIdentifier":"customer"}],"groups":[{"id":7,"groupIdentifier":"everyone"}]}`,
			want: &api.SettingsNewUserDefaultsResponse{
				Roles:  []api.NewUserDefaultRoleResponse{{ID: 4, RoleIdentifier: "customer"}},
				Groups: []api.NewUserDefaultGroupResponse{{ID: 7, GroupIdentifier: "everyone"}},
			},
		},

		// --- settings_keys.go -------------------------------------------------------------
		{
			name: "GetSettingsKeys",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsKeys(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].KeyIdentifier, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/keys",
			successStatus: 200, reply: `{"keys":[{"id":1,"keyIdentifier":"a-key-id"}]}`,
			want: "a-key-id", readErrorIsNotAnError: true,
		},
		{
			name: "RotateSettingsKeys",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RotateSettingsKeys(ctx, charAccessToken)
			},
			verb: "POST", path: "/api/v1/admin/settings/keys/rotate", contentType: charJSON,
			body:          `{}`,
			successStatus: 200, reply: `{}`, readErrorIsNotAnError: true,
		},
		{
			name: "DeleteSettingsKey",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteSettingsKey(ctx, charAccessToken, 7)
			},
			verb: "DELETE", path: "/api/v1/admin/settings/keys/7",
			successStatus: 200, reply: `{}`, readErrorIsNotAnError: true,
		},

		// --- settings_sessions.go ---------------------------------------------------------
		{
			name: "GetSettingsSessions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsSessions(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.UserSessionIdleTimeoutInSeconds, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/sessions", contentType: charJSON,
			successStatus: 200, reply: `{"userSessionIdleTimeoutInSeconds":900}`, want: 900,
		},
		{
			name: "UpdateSettingsSessions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsSessions(ctx, charAccessToken, charUpdateSessionsSettings)
				if err != nil {
					return nil, err
				}
				return got.UserSessionIdleTimeoutInSeconds, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/sessions", contentType: charJSON,
			bodyOf:        charUpdateSessionsSettings,
			successStatus: 200, reply: `{"userSessionIdleTimeoutInSeconds":900}`, want: 900,
		},

		// --- settings_tokens.go -----------------------------------------------------------
		{
			name: "GetSettingsTokens",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsTokens(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.TokenExpirationInSeconds, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/tokens", contentType: charJSON,
			successStatus: 200, reply: `{"tokenExpirationInSeconds":300}`, want: 300,
		},
		{
			name: "UpdateSettingsTokens",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsTokens(ctx, charAccessToken, charUpdateTokensSettings)
				if err != nil {
					return nil, err
				}
				return got.TokenExpirationInSeconds, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/tokens", contentType: charJSON,
			bodyOf:        charUpdateTokensSettings,
			successStatus: 200, reply: `{"tokenExpirationInSeconds":300}`, want: 300,
		},

		// --- settings_turnstile.go --------------------------------------------------------
		{
			name: "GetSettingsTurnstile",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetSettingsTurnstile(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got.TurnstileSiteKey, nil
			},
			verb: "GET", path: "/api/v1/admin/settings/turnstile", contentType: charJSON,
			successStatus: 200, reply: `{"turnstileSiteKey":"1x00000000000000000000AA"}`, want: "1x00000000000000000000AA",
		},
		{
			name: "UpdateSettingsTurnstile",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateSettingsTurnstile(ctx, charAccessToken, charUpdateTurnstile)
				if err != nil {
					return nil, err
				}
				return got.HasTurnstileSecretKey, nil
			},
			verb: "PUT", path: "/api/v1/admin/settings/turnstile", contentType: charJSON,
			bodyOf:        charUpdateTurnstile,
			successStatus: 200, reply: `{"hasTurnstileSecretKey":true}`, want: true,
		},

		// --- user_attributes.go -----------------------------------------------------------
		{
			name: "GetUserAttributesByUserID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserAttributesByUserID(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/attributes", contentType: charJSON,
			successStatus: 200, reply: `{"attributes":[{"id":21}]}`, want: int64(21),
		},
		{
			name: "GetUserAttributeByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserAttributeByID(ctx, charAccessToken, 21)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/user-attributes/21", contentType: charJSON,
			successStatus: 200, reply: `{"attribute":{"id":21}}`, want: int64(21),
		},
		{
			name: "CreateUserAttribute",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateUserAttribute(ctx, charAccessToken, charCreateUserAttr)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/user-attributes", contentType: charJSON,
			bodyOf:        charCreateUserAttr,
			successStatus: 201, reply: `{"attribute":{"id":22}}`, want: int64(22),
		},
		{
			name: "UpdateUserAttribute",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserAttribute(ctx, charAccessToken, 21, charUpdateUserAttr)
				if err != nil {
					return nil, err
				}
				return got.Value, nil
			},
			verb: "PUT", path: "/api/v1/admin/user-attributes/21", contentType: charJSON,
			bodyOf:        charUpdateUserAttr,
			successStatus: 200, reply: `{"attribute":{"value":"blue"}}`, want: "blue",
		},
		{
			name: "DeleteUserAttribute",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteUserAttribute(ctx, charAccessToken, 21)
			},
			verb: "DELETE", path: "/api/v1/admin/user-attributes/21", contentType: charJSON,
			successStatus: 200, reply: `{}`,
		},

		// --- user_connected_clients.go ---------------------------------------------------
		{
			name: "GetUserConnectedClients",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserConnectedClients(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got[0].Consent.Scope + " / " + got[0].GrantScope, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/connected-clients", contentType: charJSON,
			successStatus: 200,
			reply:         `{"clients":[{"clientId":13,"consent":{"id":4,"scope":"openid profile"},"grantScope":"openid"}]}`,
			want:          "openid profile / openid",
		},
		{
			name: "DisconnectUserClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DisconnectUserClient(ctx, charAccessToken, 42, 13)
			},
			verb: "DELETE", path: "/api/v1/admin/users/42/connected-clients/13", contentType: charJSON,
			successStatus: 200, reply: `{"success":true}`,
		},

		// --- users.go ---------------------------------------------------------------------
		{
			name: "SearchUsersPaginated",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				users, total, err := c.SearchUsersPaginated(ctx, charAccessToken, "jane doe", 1, 10)
				if err != nil {
					return nil, err
				}
				return []any{users[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/search", query: "page=1&query=jane+doe&size=10",
			contentType:   charJSON,
			successStatus: 200, reply: `{"users":[{"id":42}],"total":5}`,
			want: []any{int64(42), 5},
		},
		{
			name: "GetUserByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserByID(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42", contentType: charJSON,
			successStatus: 200, reply: `{"user":{"id":42}}`, want: int64(42),
		},
		{
			name: "UpdateUserEnabled",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserEnabled(ctx, charAccessToken, 42, true)
				if err != nil {
					return nil, err
				}
				return got.Enabled, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/enabled", contentType: charJSON,
			body:          `{"enabled":true}`,
			successStatus: 200, reply: `{"user":{"enabled":true}}`, want: true,
		},
		{
			name: "UpdateUserProfile",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserProfile(ctx, charAccessToken, 42, charUpdateUserProfile)
				if err != nil {
					return nil, err
				}
				return got.Username, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/profile", contentType: charJSON,
			bodyOf:        charUpdateUserProfile,
			successStatus: 200, reply: `{"user":{"username":"jdoe"}}`, want: "jdoe",
		},
		{
			name: "UpdateUserAddress",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserAddress(ctx, charAccessToken, 42, charUpdateUserAddress)
				if err != nil {
					return nil, err
				}
				return got.AddressLine1, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/address", contentType: charJSON,
			bodyOf:        charUpdateUserAddress,
			successStatus: 200, reply: `{"user":{"addressLine1":"1 Main Street"}}`, want: "1 Main Street",
		},
		{
			name: "UpdateUserPhone",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserPhone(ctx, charAccessToken, 42, charUpdateUserPhone)
				if err != nil {
					return nil, err
				}
				return got.PhoneNumber, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/phone", contentType: charJSON,
			bodyOf:        charUpdateUserPhone,
			successStatus: 200, reply: `{"user":{"phoneNumber":"5555678"}}`, want: "5555678",
		},
		{
			name: "UpdateUserEmail",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserEmail(ctx, charAccessToken, 42, charUpdateUserMail)
				if err != nil {
					return nil, err
				}
				return got.Email, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/email", contentType: charJSON,
			bodyOf:        charUpdateUserMail,
			successStatus: 200, reply: `{"user":{"email":"jane@example.com"}}`, want: "jane@example.com",
		},
		{
			name: "UpdateUserPassword",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserPassword(ctx, charAccessToken, 42, charUpdateUserPwd)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/password", contentType: charJSON,
			bodyOf:        charUpdateUserPwd,
			successStatus: 200, reply: `{"user":{"id":42}}`, want: int64(42),
		},
		{
			name: "UpdateUserOTP",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateUserOTP(ctx, charAccessToken, 42, charUpdateUserOTP)
				if err != nil {
					return nil, err
				}
				return got.OTPEnabled, nil
			},
			verb: "PUT", path: "/api/v1/admin/users/42/otp", contentType: charJSON,
			bodyOf:        charUpdateUserOTP,
			successStatus: 200, reply: `{"user":{"otpEnabled":false}}`, want: false,
		},
		{
			// The answer's setupEmailSent reaches the console as it was written, false included,
			// beside the user (#725).
			name: "CreateUserAdmin",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateUserAdmin(ctx, charAccessToken, charCreateUser)
				if err != nil {
					return nil, err
				}
				if got.SetupEmailSent == nil {
					return []any{got.User.ID, "absent"}, nil
				}
				return []any{got.User.ID, *got.SetupEmailSent}, nil
			},
			verb: "POST", path: "/api/v1/admin/users/create", contentType: charJSON,
			bodyOf:        charCreateUser,
			successStatus: 201, reply: `{"user":{"id":99},"setupEmailSent":false}`, want: []any{int64(99), false},
		},
		{
			name: "GetUserProfilePicture",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserProfilePicture(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got.PictureURL, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/profile-picture", contentType: charJSON,
			successStatus: 200, reply: `{"hasPicture":true,"pictureUrl":"/users/42/picture.png"}`,
			want: "/users/42/picture.png",
		},
		{
			name: "UploadUserProfilePicture",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UploadUserProfilePicture(ctx, charAccessToken, 42, charPictureBytes, "face.png")
				if err != nil {
					return nil, err
				}
				return got.PictureURL, nil
			},
			verb: "POST", path: "/api/v1/admin/users/42/profile-picture", contentTypePrefix: charMultipart,
			bodyHas:       []string{`filename="face.png"`, "the-picture-bytes"},
			successStatus: 200, reply: `{"success":true,"pictureUrl":"/users/42/picture.png"}`,
			want: "/users/42/picture.png",
		},
		{
			name: "GetUserRecoveryCodes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return c.GetUserRecoveryCodes(ctx, charAccessToken, 42)
			},
			verb: "GET", path: "/api/v1/admin/users/42/recovery-codes",
			successStatus: 200, reply: `{"total":10,"remaining":4,"lockedOut":true}`,
			want: &api.UserRecoveryCodesResponse{Total: 10, Remaining: 4, LockedOut: true},
		},
		{
			name: "DeleteUserRecoveryCodes",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteUserRecoveryCodes(ctx, charAccessToken, 42)
			},
			verb: "DELETE", path: "/api/v1/admin/users/42/recovery-codes",
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "DeleteUserProfilePicture",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteUserProfilePicture(ctx, charAccessToken, 42)
			},
			verb: "DELETE", path: "/api/v1/admin/users/42/profile-picture",
			successStatus: 200, reply: `{}`,
		},
		{
			name: "DeleteUser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteUser(ctx, charAccessToken, 42)
			},
			verb: "DELETE", path: "/api/v1/admin/users/42", contentType: charJSON,
			successStatus: 200, reply: `{}`,
		},
		{
			// The answer is not decoded: the body comes back as the bytes that arrived, for the
			// console to pass to the browser (#781 decision 5).
			name: "GetUserExport",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserExport(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				defer func() { _ = got.Body.Close() }()
				body, err := io.ReadAll(got.Body)
				return string(body), err
			},
			verb: "GET", path: "/api/v1/admin/users/42/export",
			successStatus: 200, reply: `{"formatVersion":1}`, want: `{"formatVersion":1}`,
		},
		// --- legal_documents.go -----------------------------------------------------------
		{
			name: "GetAllLegalDocuments",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAllLegalDocuments(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/legal-documents",
			successStatus: 200, reply: `{"legalDocuments":[{"id":7}]}`, want: int64(7),
		},
		{
			name: "CreateLegalDocument",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateLegalDocument(ctx, charAccessToken, charCreateLegalDocument)
				if err != nil {
					return nil, err
				}
				return got.LegalDocument.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/legal-documents", contentType: charJSON,
			bodyOf:        charCreateLegalDocument,
			successStatus: 201, reply: `{"legalDocument":{"id":8}}`, want: int64(8),
		},
		{
			name: "PreviewLegalDocument",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return c.PreviewLegalDocument(ctx, charAccessToken, "# Terms")
			},
			verb: "POST", path: "/api/v1/admin/legal-documents/preview", contentType: charJSON,
			body:          `{"markdown":"# Terms"}`,
			successStatus: 200, reply: `{"html":"<h1>Terms</h1>"}`, want: "<h1>Terms</h1>",
		},
		{
			name: "GetLegalDocumentByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLegalDocumentByID(ctx, charAccessToken, 7)
				if err != nil {
					return nil, err
				}
				return got.LegalDocument.ShortName, nil
			},
			verb: "GET", path: "/api/v1/admin/legal-documents/7",
			successStatus: 200, reply: `{"legalDocument":{"id":7,"shortName":"terms"}}`, want: "terms",
		},
		{
			name: "SaveLegalDocumentDraft",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.SaveLegalDocumentDraft(ctx, charAccessToken, 7, charSaveLegalDocDraft)
				if err != nil {
					return nil, err
				}
				return got.Draft.Markdown, nil
			},
			verb: "PUT", path: "/api/v1/admin/legal-documents/7/draft", contentType: charJSON,
			bodyOf:        charSaveLegalDocDraft,
			successStatus: 200, reply: `{"legalDocument":{"id":7},"draft":{"title":"Terms","markdown":"Be kind."}}`,
			want: "Be kind.",
		},
		{
			name: "PublishLegalDocument",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.PublishLegalDocument(ctx, charAccessToken, 7)
				if err != nil {
					return nil, err
				}
				return got.LegalDocument.CurrentVersion, nil
			},
			verb: "POST", path: "/api/v1/admin/legal-documents/7/publish",
			successStatus: 200, reply: `{"legalDocument":{"id":7,"currentVersion":3}}`, want: 3,
		},
		{
			name: "RetireLegalDocument",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.RetireLegalDocument(ctx, charAccessToken, 7)
				if err != nil {
					return nil, err
				}
				return got.LegalDocument.Retired, nil
			},
			verb: "POST", path: "/api/v1/admin/legal-documents/7/retire",
			successStatus: 200, reply: `{"legalDocument":{"id":7,"retired":true}}`, want: true,
		},
		{
			name: "RestoreLegalDocument",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.RestoreLegalDocument(ctx, charAccessToken, 7)
				if err != nil {
					return nil, err
				}
				return got.LegalDocument.ShortName, nil
			},
			verb: "POST", path: "/api/v1/admin/legal-documents/7/restore",
			successStatus: 200, reply: `{"legalDocument":{"id":7,"shortName":"terms"}}`, want: "terms",
		},
		{
			name: "DeleteLegalDocument",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteLegalDocument(ctx, charAccessToken, 7)
			},
			verb: "DELETE", path: "/api/v1/admin/legal-documents/7",
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetLegalDocumentVersion",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLegalDocumentVersion(ctx, charAccessToken, 7, 2)
				if err != nil {
					return nil, err
				}
				return got.Version.Markdown, nil
			},
			verb: "GET", path: "/api/v1/admin/legal-documents/7/versions/2",
			successStatus: 200, reply: `{"legalDocument":{"id":7},"version":{"version":2,"markdown":"Be kind."}}`,
			want: "Be kind.",
		},
		{
			name: "UpdateLegalDocumentApps",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateLegalDocumentApps(ctx, charAccessToken, 7, charUpdateLegalDocApps)
				if err != nil {
					return nil, err
				}
				return got.LegalDocument.AppliesTo, nil
			},
			verb: "PUT", path: "/api/v1/admin/legal-documents/7/apps", contentType: charJSON,
			body:          `{"appliesTo":"selected_apps","clientIds":[3,4],"expectedClientIds":[3]}`,
			successStatus: 200, reply: `{"legalDocument":{"id":7,"appliesTo":"selected_apps","clientIds":[3,4]}}`,
			want: "selected_apps",
		},
		{
			name: "GetClientLegalDocuments",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetClientLegalDocuments(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got.LegalDocuments[0].ShortName, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/42/legal-documents",
			successStatus: 200, reply: `{"client":{"id":42},"legalDocuments":[{"id":7,"shortName":"terms"}]}`,
			want: "terms",
		},
		{
			name: "GetUserLegalDocumentAcceptances",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUserLegalDocumentAcceptances(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return got[0].ShortName, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/legal-document-acceptances",
			successStatus: 200, reply: `{"acceptances":[{"id":3,"legalDocumentId":7,"shortName":"terms","version":2}]}`,
			want: "terms",
		},
		{
			name: "GetAccountLegalDocumentAcceptances",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAccountLegalDocumentAcceptances(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return *got[0].URL, nil
			},
			verb: "GET", path: "/api/v1/account/legal-document-acceptances",
			successStatus: 200, reply: `{"acceptances":[{"id":3,"shortName":"terms","version":2,"url":"https://auth.example.com/legal/terms/versions/2"}]}`,
			want: "https://auth.example.com/legal/terms/versions/2",
		},

		// --- email_templates.go -----------------------------------------------------------
		{
			name: "GetEmailTemplates",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetEmailTemplates(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].Languages[0].Status, nil
			},
			verb: "GET", path: "/api/v1/admin/email-templates",
			successStatus: 200, reply: `{"emailTemplates":[{"id":"welcome","languages":[{"language":"en","status":"edited"}]}]}`,
			want: "edited",
		},
		{
			name: "GetEmailTemplate",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetEmailTemplate(ctx, charAccessToken, "password_reset_link")
				if err != nil {
					return nil, err
				}
				return got.Languages[0].EditorText.Subject, nil
			},
			verb: "GET", path: "/api/v1/admin/email-templates/password_reset_link",
			successStatus: 200,
			reply:         `{"emailTemplate":{"id":"password_reset_link","languages":[{"language":"en","editorText":{"subject":"Reset","body":"Hi"}}]}}`,
			want:          "Reset",
		},
		{
			name: "SaveEmailTemplate",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.SaveEmailTemplate(ctx, charAccessToken, "password_reset_link", "pt-BR", charSaveEmailTemplate)
				if err != nil {
					return nil, err
				}
				return got.Status, nil
			},
			verb: "PUT", path: "/api/v1/admin/email-templates/password_reset_link/pt-BR", contentType: charJSON,
			bodyOf:        charSaveEmailTemplate,
			successStatus: 200, reply: `{"language":"pt-BR","status":"edited"}`, want: "edited",
		},
		{
			name: "ResetEmailTemplate",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.ResetEmailTemplate(ctx, charAccessToken, "password_reset_link", "pt-BR")
			},
			verb: "DELETE", path: "/api/v1/admin/email-templates/password_reset_link/pt-BR",
			successStatus: 204,
		},
		{
			name: "PreviewEmailTemplate",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.PreviewEmailTemplate(ctx, charAccessToken, "password_reset_link", "pt-BR", charPreviewEmailTemplate)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "POST", path: "/api/v1/admin/email-templates/password_reset_link/pt-BR/preview", contentType: charJSON,
			bodyOf:        charPreviewEmailTemplate,
			successStatus: 200, reply: `{"subject":"Reset your password","html":"<!DOCTYPE html><p>Hello</p>","text":"Hello"}`,
			want: api.PreviewEmailTemplateResponse{Subject: "Reset your password", HTML: "<!DOCTYPE html><p>Hello</p>", Text: "Hello"},
		},
		{
			name: "SendTestEmailTemplate",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.SendTestEmailTemplate(ctx, charAccessToken, "password_reset_link", "pt-BR", charSendTestEmailTemplate)
				if err != nil {
					return nil, err
				}
				return *got, nil
			},
			verb: "POST", path: "/api/v1/admin/email-templates/password_reset_link/pt-BR/send-test", contentType: charJSON,
			bodyOf:        charSendTestEmailTemplate,
			successStatus: 200, reply: `{"success":true,"encrypted":false}`,
			want: api.SendTestEmailResponse{Success: true, Encrypted: false},
		},

		// --- roles.go ---------------------------------------------------------------------
		{
			name: "GetAllRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetAllRoles(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return got[0].ID, nil
			},
			verb: "GET", path: "/api/v1/admin/roles",
			successStatus: 200, reply: `{"roles":[{"id":9}]}`, want: int64(9),
		},
		{
			name: "CreateRole",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.CreateRole(ctx, charAccessToken, charCreateRole)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "POST", path: "/api/v1/admin/roles", contentType: charJSON,
			bodyOf:        charCreateRole,
			successStatus: 201, reply: `{"role":{"id":10}}`, want: int64(10),
		},
		{
			name: "GetRoleByID",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetRoleByID(ctx, charAccessToken, 9)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9",
			successStatus: 200, reply: `{"role":{"id":9}}`, want: int64(9),
		},
		{
			name: "UpdateRole",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.UpdateRole(ctx, charAccessToken, 9, charUpdateRole)
				if err != nil {
					return nil, err
				}
				return got.ID, nil
			},
			verb: "PUT", path: "/api/v1/admin/roles/9", contentType: charJSON,
			bodyOf:        charUpdateRole,
			successStatus: 200, reply: `{"role":{"id":9}}`, want: int64(9),
		},
		{
			name: "DeleteRole",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.DeleteRole(ctx, charAccessToken, 9, 2, 1, 0)
			},
			verb: "DELETE", path: "/api/v1/admin/roles/9",
			query:         "expectedUserCount=2&expectedGroupCount=1&expectedClientCount=0",
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetRoleUsers",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				users, total, err := c.GetRoleUsers(ctx, charAccessToken, 9, 2, 10)
				if err != nil {
					return nil, err
				}
				return []any{users[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9/users", query: "page=2&size=10",
			successStatus: 200, reply: `{"users":[{"id":42}],"total":11,"page":2,"size":10}`,
			want: []any{int64(42), 11},
		},
		{
			name: "AddRoleUser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.AddRoleUser(ctx, charAccessToken, 9, 42)
			},
			verb: "POST", path: "/api/v1/admin/roles/9/users", contentType: charJSON,
			body:          `{"userId":42}`,
			successStatus: 201, reply: `{"success":true}`,
		},
		{
			name: "RemoveRoleUser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RemoveRoleUser(ctx, charAccessToken, 9, 42)
			},
			verb: "DELETE", path: "/api/v1/admin/roles/9/users/42",
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetUserRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				user, roles, err := c.GetUserRoles(ctx, charAccessToken, 42)
				if err != nil {
					return nil, err
				}
				return []any{user.ID, roles[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/42/roles",
			successStatus: 200, reply: `{"user":{"id":42},"roles":[{"id":9}]}`,
			want: []any{int64(42), int64(9)},
		},
		{
			name: "UpdateUserRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateUserRoles(ctx, charAccessToken, 42, charUpdateUserRoles)
			},
			verb: "PUT", path: "/api/v1/admin/users/42/roles", contentType: charJSON,
			bodyOf:        charUpdateUserRoles,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetGroupRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				group, roles, err := c.GetGroupRoles(ctx, charAccessToken, 11)
				if err != nil {
					return nil, err
				}
				return []any{group.ID, roles[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/11/roles",
			successStatus: 200, reply: `{"group":{"id":11},"roles":[{"id":9}]}`,
			want: []any{int64(11), int64(9)},
		},
		{
			name: "UpdateGroupRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateGroupRoles(ctx, charAccessToken, 11, charUpdateGroupRoles)
			},
			verb: "PUT", path: "/api/v1/admin/groups/11/roles", contentType: charJSON,
			bodyOf:        charUpdateGroupRoles,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetClientRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				client, roles, err := c.GetClientRoles(ctx, charAccessToken, 21)
				if err != nil {
					return nil, err
				}
				return []any{client.ID, roles[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/21/roles",
			successStatus: 200, reply: `{"client":{"id":21},"roles":[{"id":9}]}`,
			want: []any{int64(21), int64(9)},
		},
		{
			name: "UpdateClientRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateClientRoles(ctx, charAccessToken, 21, charUpdateClientRole)
			},
			verb: "PUT", path: "/api/v1/admin/clients/21/roles", contentType: charJSON,
			bodyOf:        charUpdateClientRole,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetRoleGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				groups, total, err := c.GetRoleGroups(ctx, charAccessToken, 9, 2, 200)
				if err != nil {
					return nil, err
				}
				return []any{groups[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9/groups", query: "page=2&size=200",
			successStatus: 200, reply: `{"groups":[{"id":11}],"total":205,"page":2,"size":200}`,
			want: []any{int64(11), 205},
		},
		{
			name: "AddRoleGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.AddRoleGroup(ctx, charAccessToken, 9, 11)
			},
			verb: "POST", path: "/api/v1/admin/roles/9/groups", contentType: charJSON,
			body:          `{"groupId":11}`,
			successStatus: 201, reply: `{"success":true}`,
		},
		{
			name: "RemoveRoleGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RemoveRoleGroup(ctx, charAccessToken, 9, 11)
			},
			verb: "DELETE", path: "/api/v1/admin/roles/9/groups/11",
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetRoleClients",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				clients, total, err := c.GetRoleClients(ctx, charAccessToken, 9, 2, 200)
				if err != nil {
					return nil, err
				}
				return []any{clients[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9/clients", query: "page=2&size=200",
			successStatus: 200, reply: `{"clients":[{"id":21}],"total":203,"page":2,"size":200}`,
			want: []any{int64(21), 203},
		},
		{
			name: "AddRoleClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.AddRoleClient(ctx, charAccessToken, 9, 21)
			},
			verb: "POST", path: "/api/v1/admin/roles/9/clients", contentType: charJSON,
			body:          `{"clientId":21}`,
			successStatus: 201, reply: `{"success":true}`,
		},
		{
			name: "RemoveRoleClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.RemoveRoleClient(ctx, charAccessToken, 9, 21)
			},
			verb: "DELETE", path: "/api/v1/admin/roles/9/clients/21",
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetRolesByPermission",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				roles, total, err := c.GetRolesByPermission(ctx, charAccessToken, 8, 2, 10)
				if err != nil {
					return nil, err
				}
				return []any{roles[0].ID, total}, nil
			},
			verb: "GET", path: "/api/v1/admin/permissions/8/roles", query: "page=2&size=10",
			successStatus: 200, reply: `{"roles":[{"id":9}],"total":11,"page":2,"size":10}`,
			want: []any{int64(9), 11},
		},
		{
			name: "GetRolePermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				role, perms, err := c.GetRolePermissions(ctx, charAccessToken, 9)
				if err != nil {
					return nil, err
				}
				return []any{role.ID, perms[0].ID}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9/permissions",
			successStatus: 200, reply: `{"role":{"id":9},"permissions":[{"id":8}]}`,
			want: []any{int64(9), int64(8)},
		},
		{
			name: "UpdateRolePermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				return nil, c.UpdateRolePermissions(ctx, charAccessToken, 9, charUpdateRolePerms)
			},
			verb: "PUT", path: "/api/v1/admin/roles/9/permissions", contentType: charJSON,
			bodyOf:        charUpdateRolePerms,
			successStatus: 200, reply: `{"success":true}`,
		},
		{
			name: "GetRoleReach",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				reach, err := c.GetRoleReach(ctx, charAccessToken, 9, 1, 200)
				if err != nil {
					return nil, err
				}
				return []any{reach.UserTotal, reach.Fingerprint}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9/reach", query: "page=1&size=200",
			successStatus: 200, reply: `{"users":[],"userTotal":3,"clients":[],"clientTotal":0,"page":1,"size":200,"fingerprint":"fp-1"}`,
			want: []any{3, "fp-1"},
		},
		{
			name: "GetRoleHolders",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetRoleHolders(ctx, charAccessToken, 9, 2, 3, 10)
				if err != nil {
					return nil, err
				}
				return []any{got.UsersAndGroups.Total, got.Clients.Total}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9/holders", query: "page=2&clientsPage=3&size=10",
			successStatus: 200, reply: `{"usersAndGroups":{"holders":[],"total":5,"page":2,"size":10},"clients":{"holders":[],"total":4,"page":3,"size":10}}`,
			want: []any{5, 4},
		},
		{
			name: "GetPermissionHolders",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetPermissionHolders(ctx, charAccessToken, 15, 2, 3, 10)
				if err != nil {
					return nil, err
				}
				return []any{got.UsersAndGroups.Total, got.Clients.Total}, nil
			},
			verb: "GET", path: "/api/v1/admin/permissions/15/holders", query: "page=2&clientsPage=3&size=10",
			successStatus: 200, reply: `{"usersAndGroups":{"holders":[],"total":5,"page":2,"size":10},"clients":{"holders":[],"total":4,"page":3,"size":10}}`,
			want: []any{5, 4},
		},

		// --- full-envelope entity reads (callerCan & globalSettings, #1127) ---------------
		{
			name: "GetUser",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetUser(ctx, charAccessToken, 7)
				if err != nil {
					return nil, err
				}
				return []any{got.User.ID, got.CallerCan.Change}, nil
			},
			verb: "GET", path: "/api/v1/admin/users/7", contentType: charJSON,
			successStatus: 200, reply: `{"user":{"id":7},"callerCan":{"change":true}}`,
			want: []any{int64(7), true},
		},
		{
			name: "GetGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetGroups(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].ClientMemberCount, got[0].CallerCan.Change, got[0].CallerCan.ChangeHoldings, got[0].CallerCan.Delete, got[0].EligibleForNewUserDefaults}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups",
			successStatus: 200, reply: `{"groups":[{"id":4,"clientMemberCount":2,"callerCan":{"change":true,"changeHoldings":true,"delete":false},"eligibleForNewUserDefaults":true}]}`,
			want: []any{int64(4), 2, true, true, false, true},
		},
		{
			name: "GetGroup",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetGroup(ctx, charAccessToken, 4)
				if err != nil {
					return nil, err
				}
				return []any{got.Group.ID, got.Group.ClientMemberCount, got.CallerCan.Change, got.CallerCan.ChangeHoldings, got.CallerCan.Delete}, nil
			},
			verb: "GET", path: "/api/v1/admin/groups/4",
			successStatus: 200, reply: `{"group":{"id":4,"clientMemberCount":1},"callerCan":{"change":true,"changeHoldings":false,"delete":false}}`,
			want: []any{int64(4), 1, true, false, false},
		},
		{
			name: "GetRoles",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetRoles(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].CallerCan.Change, got[0].EligibleForNewUserDefaults}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles",
			successStatus: 200, reply: `{"roles":[{"id":9,"callerCan":{"change":true},"eligibleForNewUserDefaults":false}]}`,
			want: []any{int64(9), true, false},
		},
		{
			name: "GetRole",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetRole(ctx, charAccessToken, 9)
				if err != nil {
					return nil, err
				}
				return []any{got.Role.ID, got.Role.VisibleToAllClients, got.Role.ClientIDs, got.CallerCan.Change, got.VisibleClients[0].ClientIdentifier}, nil
			},
			verb: "GET", path: "/api/v1/admin/roles/9",
			successStatus: 200, reply: `{"role":{"id":9,"visibleToAllClients":false,"clientIds":[3]},"callerCan":{"change":false},"visibleClients":[{"id":3,"clientIdentifier":"payroll-web"}]}`,
			want: []any{int64(9), false, []int64{3}, false, "payroll-web"},
		},
		{
			name: "GetClient",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetClient(ctx, charAccessToken, 3)
				if err != nil {
					return nil, err
				}
				return []any{
					got.Client.ID,
					got.Client.AllowRememberedBrowser,
					got.GlobalSettings.TokenExpirationInSeconds,
					got.GlobalSettings.PKCERequired,
					got.GlobalSettings.RememberBrowserEnabled,
					got.GlobalSettings.RememberBrowserBlockedByPolicy,
					got.CallerCan.Change,
					got.CallerCan.ReadOrReplaceSecret,
					got.CallerCan.SwitchAdministrativeScopes,
					got.CallerCan.SetBackchannelLogoutURI,
					got.CallerCan.AddAuthServerToIntrospection,
				}, nil
			},
			verb: "GET", path: "/api/v1/admin/clients/3", contentType: charJSON, anySuccess2xx: true,
			reply: `{"client":{"id":3,"allowRememberedBrowser":true},"globalSettings":{"tokenExpirationInSeconds":300,"pkceRequired":true,"rememberBrowserEnabled":true,"rememberBrowserBlockedByPolicy":true},` +
				`"callerCan":{"change":true,"readOrReplaceSecret":false,"switchAdministrativeScopes":false,` +
				`"setBackchannelLogoutUri":true,"addAuthServerToIntrospection":false}}`,
			want: []any{int64(3), true, 300, true, true, true, true, false, false, true, false},
		},
		{
			name: "GetBrand",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetBrand(ctx, charAccessToken, 5)
				if err != nil {
					return nil, err
				}
				return []any{got.Brand.ID, got.CallerCan.ChangeContent}, nil
			},
			verb: "GET", path: "/api/v1/admin/brands/5", contentType: charJSON,
			successStatus: 200, reply: `{"brand":{"id":5},"callerCan":{"changeContent":true}}`,
			want: []any{int64(5), true},
		},

		// --- lookups.go -------------------------------------------------------------------
		{
			name: "GetLookupResources",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLookupResources(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].ResourceIdentifier, got[0].Description}, nil
			},
			verb: "GET", path: "/api/v1/admin/lookups/resources",
			successStatus: 200, reply: `{"resources":[{"id":2,"resourceIdentifier":"orders","description":"Orders API"}]}`,
			want: []any{int64(2), "orders", "Orders API"},
		},
		{
			name: "GetLookupResourcePermissions",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLookupResourcePermissions(ctx, charAccessToken, 2)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].PermissionIdentifier, got[0].Description}, nil
			},
			verb: "GET", path: "/api/v1/admin/lookups/resources/2/permissions",
			successStatus: 200, reply: `{"permissions":[{"id":8,"permissionIdentifier":"read","description":"Read orders"}]}`,
			want: []any{int64(8), "read", "Read orders"},
		},
		{
			name: "GetLookupClients",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLookupClients(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].ClientIdentifier, got[0].IsSystemLevelClient}, nil
			},
			verb: "GET", path: "/api/v1/admin/lookups/clients",
			successStatus: 200, reply: `{"clients":[{"id":3,"clientIdentifier":"web-app","description":"Web","isSystemLevelClient":false}]}`,
			want: []any{int64(3), "web-app", false},
		},
		{
			name: "GetLookupBrands",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLookupBrands(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].Name, got[0].IsDefault}, nil
			},
			verb: "GET", path: "/api/v1/admin/lookups/brands",
			successStatus: 200, reply: `{"brands":[{"id":1,"name":"Default","isDefault":true}]}`,
			want: []any{int64(1), "Default", true},
		},
		{
			name: "GetLookupGroups",
			call: func(ctx context.Context, c *AuthServerClient) (any, error) {
				got, err := c.GetLookupGroups(ctx, charAccessToken)
				if err != nil {
					return nil, err
				}
				return []any{got[0].ID, got[0].GroupIdentifier, got[0].Description}, nil
			},
			verb: "GET", path: "/api/v1/admin/lookups/groups",
			successStatus: 200, reply: `{"groups":[{"id":5,"groupIdentifier":"ops-team","description":"Operations"}]}`,
			want: []any{int64(5), "ops-team", "Operations"},
		},
	}
}
