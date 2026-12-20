package apiclient

import (
	"slices"

	"github.com/leodip/goiabada/core/abilities"
)

// adminMethodAbilities maps every Admin API method of *AuthServerClient to the core/abilities
// capability (or capabilities) that open its endpoint (#1127 decision 6). Account API methods are
// intentionally absent. TestAuthServerClient_EveryAdminMethodNamesItsAbilityAndEveryAccountMethodNamesNone
// holds this map equal to the abilities every method passes on its apiRequest.
var adminMethodAbilities = map[string][]abilities.Ability{
	// audit_logs.go
	"GetSettingsAuditLogs":    {abilities.AuditLogSettingsRead},
	"UpdateSettingsAuditLogs": {abilities.FullAdministrator},
	"GetAuditLogsPaginated":   {abilities.AuditLogRead},
	"GetAuditEventTypes":      {abilities.AuditLogRead},

	// brands.go
	"GetAllBrands":      {abilities.BrandsRead},
	"CreateBrand":       {abilities.BrandsWrite},
	"GetBrand":          {abilities.BrandsRead},
	"GetBrandByID":      {abilities.BrandsRead},
	"UpdateBrand":       {abilities.BrandsWrite},
	"DeleteBrand":       {abilities.BrandsWrite},
	"MakeBrandDefault":  {abilities.BrandsWrite},
	"GetBrandThemes":    {abilities.BrandsRead},
	"UploadBrandAsset":  {abilities.BrandsWrite},
	"GetBrandAssetByID": {abilities.BrandsRead},

	// client_groups.go
	"GetClientGroups":    {abilities.ClientsRead},
	"UpdateClientGroups": {abilities.ClientsWrite},

	// client_introspection_resources.go
	"GetClientIntrospectionResources":    {abilities.ClientsRead},
	"UpdateClientIntrospectionResources": {abilities.ClientsWrite},

	// client_permissions.go
	"GetClientPermissions":          {abilities.ClientsRead},
	"GetClientEffectivePermissions": {abilities.ClientsRead},
	"UpdateClientPermissions":       {abilities.ClientsWrite},

	// clients.go
	"GetAllClients":                      {abilities.ClientsRead},
	"GetClient":                          {abilities.ClientsRead},
	"GetClientByID":                      {abilities.ClientsRead},
	"CreateClient":                       {abilities.ClientsWrite},
	"UpdateClient":                       {abilities.ClientsWrite},
	"UpdateClientAuthentication":         {abilities.ClientsWrite},
	"UpdateClientOAuth2Flows":            {abilities.ClientsWrite},
	"UpdateClientRedirectURIs":           {abilities.ClientsWrite},
	"UpdateClientPostLogoutRedirectURIs": {abilities.ClientsWrite},
	"UpdateClientAccountReturnURIs":      {abilities.ClientsWrite},
	"UpdateClientBackchannelLogout":      {abilities.ClientsWrite},
	"UpdateClientWebOrigins":             {abilities.ClientsWrite},
	"UpdateClientTokens":                 {abilities.ClientsWrite},
	"DeleteClient":                       {abilities.ClientsWrite},
	"GetClientSecret":                    {abilities.ClientsSecret},
	"UpdateClientAdministrativeScopes":   {abilities.FullAdministrator},
	"UpdateClientTrustedFirstParty":      {abilities.FullAdministrator},
	"UpdateClientDPoP":                   {abilities.ClientsWrite},
	"UpdateClientBrand":                  {abilities.ClientsWrite},
	"GetClientLogo":                      {abilities.ClientsRead},
	"UploadClientLogo":                   {abilities.ClientsWrite},
	"DeleteClientLogo":                   {abilities.ClientsWrite},

	// email_templates.go
	"GetEmailTemplates":     {abilities.SettingsRead},
	"GetEmailTemplate":      {abilities.SettingsRead},
	"SaveEmailTemplate":     {abilities.FullAdministrator},
	"ResetEmailTemplate":    {abilities.FullAdministrator},
	"PreviewEmailTemplate":  {abilities.SettingsRead},
	"SendTestEmailTemplate": {abilities.FullAdministrator},

	// group_attributes.go
	"GetGroupAttributesByGroupID": {abilities.GroupsAttributesRead},
	"GetGroupAttributeByID":       {abilities.GroupsAttributesRead},
	"CreateGroupAttribute":        {abilities.GroupsWrite},
	"UpdateGroupAttribute":        {abilities.GroupsWrite},
	"DeleteGroupAttribute":        {abilities.GroupsWrite},

	// group_permissions.go
	"GetGroupPermissions":    {abilities.GroupsRead},
	"UpdateGroupPermissions": {abilities.GroupsAccessWrite},

	// groups.go
	"GetGroups":                            {abilities.GroupsRead},
	"GetAllGroups":                         {abilities.GroupsRead},
	"CreateGroup":                          {abilities.GroupsWrite},
	"GetGroup":                             {abilities.GroupsRead},
	"GetGroupHoldings":                     {abilities.GroupsHoldingsRead},
	"GetGroupByID":                         {abilities.GroupsRead},
	"UpdateGroup":                          {abilities.GroupsWrite},
	"DeleteGroup":                          {abilities.GroupsWrite},
	"GetUserGroups":                        {abilities.UsersAccessRead},
	"GetGroupMembers":                      {abilities.GroupsRead},
	"AddUserToGroup":                       {abilities.GroupsAccessWrite},
	"RemoveUserFromGroup":                  {abilities.GroupsAccessWrite},
	"GetGroupClientMembers":                {abilities.ClientsRead},
	"AddClientToGroup":                     {abilities.ClientsWrite},
	"RemoveClientFromGroup":                {abilities.ClientsWrite},
	"SearchUsersWithGroupAnnotation":       {abilities.UsersFind, abilities.UsersAccessRead},
	"SearchGroupsWithPermissionAnnotation": {abilities.GroupsRead},
	"UpdateUserGroups":                     {abilities.UsersAccessWrite},

	// legal_documents.go
	"GetAllLegalDocuments":            {abilities.LegalDocumentsRead},
	"CreateLegalDocument":             {abilities.LegalDocumentsWrite},
	"PreviewLegalDocument":            {abilities.LegalDocumentsWrite},
	"GetLegalDocumentByID":            {abilities.LegalDocumentsRead},
	"SaveLegalDocumentDraft":          {abilities.LegalDocumentsWrite},
	"PublishLegalDocument":            {abilities.LegalDocumentsWrite},
	"RetireLegalDocument":             {abilities.LegalDocumentsWrite},
	"RestoreLegalDocument":            {abilities.LegalDocumentsWrite},
	"DeleteLegalDocument":             {abilities.LegalDocumentsWrite},
	"GetLegalDocumentVersion":         {abilities.LegalDocumentsRead},
	"UpdateLegalDocumentApps":         {abilities.LegalDocumentsWrite},
	"GetClientLegalDocuments":         {abilities.ClientsRead},
	"GetUserLegalDocumentAcceptances": {abilities.UsersRecordsRead},

	// lookups.go
	"GetLookupResources":           {abilities.LookupPermissions},
	"GetLookupResourcePermissions": {abilities.LookupPermissions},
	"GetLookupClients":             {abilities.LookupClients},
	"GetLookupBrands":              {abilities.LookupBrands},
	"GetLookupGroups":              {abilities.LookupGroups},

	// permissions.go
	"GetUserPermissions":                  {abilities.UsersAccessRead},
	"GetUserEffectivePermissions":         {abilities.UsersAccessRead},
	"UpdateUserPermissions":               {abilities.UsersAccessWrite},
	"GetPermissionsByResource":            {abilities.ResourcesRead},
	"UpdateResourcePermissions":           {abilities.ResourcesWrite},
	"GetUsersByPermission":                {abilities.UsersAccessRead},
	"GetPermissionHolders":                {abilities.PermissionsHoldersRead},
	"SearchUsersWithPermissionAnnotation": {abilities.UsersFind, abilities.UsersAccessRead},

	// remembered_browsers.go
	"GetUserRememberedBrowsersByUserID": {abilities.UsersSessionsRead},
	"ForgetUserRememberedBrowser":       {abilities.UsersSupport},
	"ForgetAllUserRememberedBrowsers":   {abilities.UsersSupport},

	// resources.go
	"GetAllResources": {abilities.ResourcesRead},
	"CreateResource":  {abilities.ResourcesWrite},
	"GetResourceByID": {abilities.ResourcesRead},
	"UpdateResource":  {abilities.ResourcesWrite},
	"DeleteResource":  {abilities.ResourcesWrite},

	// roles.go
	"GetRoles":              {abilities.RolesRead},
	"GetAllRoles":           {abilities.RolesRead},
	"CreateRole":            {abilities.RolesWrite},
	"GetRole":               {abilities.RolesRead},
	"GetRoleByID":           {abilities.RolesRead},
	"UpdateRole":            {abilities.RolesWrite},
	"DeleteRole":            {abilities.RolesWrite},
	"GetRoleUsers":          {abilities.UsersAccessRead},
	"AddRoleUser":           {abilities.UsersAccessWrite},
	"RemoveRoleUser":        {abilities.UsersAccessWrite},
	"GetUserRoles":          {abilities.UsersAccessRead},
	"UpdateUserRoles":       {abilities.UsersAccessWrite},
	"GetGroupRoles":         {abilities.GroupsRead},
	"UpdateGroupRoles":      {abilities.GroupsAccessWrite},
	"GetClientRoles":        {abilities.ClientsRead},
	"UpdateClientRoles":     {abilities.ClientsWrite},
	"GetRoleGroups":         {abilities.GroupsRead},
	"AddRoleGroup":          {abilities.GroupsAccessWrite},
	"RemoveRoleGroup":       {abilities.GroupsAccessWrite},
	"GetRoleClients":        {abilities.ClientsRead},
	"AddRoleClient":         {abilities.ClientsWrite},
	"RemoveRoleClient":      {abilities.ClientsWrite},
	"GetRolesByPermission":  {abilities.RolesRead},
	"GetRolePermissions":    {abilities.RolesRead},
	"UpdateRolePermissions": {abilities.RolesWrite},
	"GetRoleReach":          {abilities.RolesReachRead},
	"GetRoleHolders":        {abilities.RolesHoldersRead},

	// sessions.go
	"GetUserSessionsByUserID":     {abilities.UsersSessionsRead},
	"DeleteUserSessionByID":       {abilities.UsersSupport},
	"GetClientSessionsByClientID": {abilities.ClientsRead},

	// settings_email.go
	"GetSettingsEmail":    {abilities.SettingsRead},
	"UpdateSettingsEmail": {abilities.FullAdministrator},
	"SendTestEmail":       {abilities.SettingsWrite},

	// settings_general.go
	"GetSettingsGeneral":    {abilities.SettingsRead},
	"UpdateSettingsGeneral": {abilities.SettingsWrite},

	// settings_remember_browser.go
	"GetSettingsRememberBrowser":    {abilities.SettingsRead},
	"UpdateSettingsRememberBrowser": {abilities.SettingsWrite},

	// settings_sign_in_methods.go
	"GetSettingsSignInMethods":       {abilities.SettingsRead},
	"UpdateSettingsSignInIdentifier": {abilities.SettingsWrite},
	"UpdateSettingsSignInMethods":    {abilities.SettingsWrite},

	// settings_new_user_defaults.go
	"GetSettingsNewUserDefaults":    {abilities.SettingsRead},
	"UpdateSettingsNewUserDefaults": {abilities.NewUserDefaultsWrite},

	// settings_keys.go
	"GetSettingsKeys":    {abilities.KeysRead},
	"RotateSettingsKeys": {abilities.KeysWrite},
	"DeleteSettingsKey":  {abilities.KeysWrite},

	// settings_sessions.go
	"GetSettingsSessions":    {abilities.SettingsRead},
	"UpdateSettingsSessions": {abilities.SettingsWrite},

	// settings_tokens.go
	"GetSettingsTokens":    {abilities.SettingsRead},
	"UpdateSettingsTokens": {abilities.SettingsWrite},

	// settings_turnstile.go
	"GetSettingsTurnstile":    {abilities.SettingsRead},
	"UpdateSettingsTurnstile": {abilities.SettingsWrite},

	// user_attributes.go
	"GetUserAttributesByUserID": {abilities.UsersRecordsRead},
	"GetUserAttributeByID":      {abilities.UsersRecordsRead},
	"CreateUserAttribute":       {abilities.UsersWrite},
	"UpdateUserAttribute":       {abilities.UsersWrite},
	"DeleteUserAttribute":       {abilities.UsersWrite},

	// user_connected_clients.go
	"GetUserConnectedClients": {abilities.UsersRecordsRead},
	"DisconnectUserClient":    {abilities.UsersWrite},

	// users.go
	"SearchUsersPaginated":     {abilities.UsersFind},
	"GetUser":                  {abilities.UsersFind},
	"GetUserByID":              {abilities.UsersFind},
	"UpdateUserEnabled":        {abilities.UsersSupport},
	"UpdateUserProfile":        {abilities.UsersWrite},
	"UpdateUserAddress":        {abilities.UsersWrite},
	"UpdateUserPhone":          {abilities.UsersWrite},
	"UpdateUserEmail":          {abilities.UsersWrite},
	"UpdateUserPassword":       {abilities.UsersSupport},
	"UpdateUserOTP":            {abilities.UsersSupport},
	"GetUserRecoveryCodes":     {abilities.UsersFind},
	"DeleteUserRecoveryCodes":  {abilities.UsersSupport},
	"CreateUserAdmin":          {abilities.UsersWrite},
	"GetUserProfilePicture":    {abilities.UsersFind},
	"UploadUserProfilePicture": {abilities.UsersWrite},
	"DeleteUserProfilePicture": {abilities.UsersWrite},
	"DeleteUser":               {abilities.UsersWrite},
	"GetUserExport":            {abilities.UsersExport},
}

// MethodAbilities returns a fresh copy of the Admin API abilities required by the named method of
// *AuthServerClient, or nil for Account API methods and unknown names (#1127 decision 6).
func MethodAbilities(methodName string) []abilities.Ability {
	list, ok := adminMethodAbilities[methodName]
	if !ok {
		return nil
	}
	return slices.Clone(list)
}
