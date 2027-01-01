// Package apimapping owns the auth server's mapping from persistence models to the
// wire types in core/api. It lives here, and not beside the types it produces, so that
// core/api declares JSON and nothing else: the kernel's wire contract must not depend on
// authserver/internal/record, and the admin console must be able to decode a response
// without linking the persistence layer (#350).
package apimapping

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

func ToUserResponse(user *record.User) *api.UserResponse {
	return ToUserResponseAt(user, time.Now().UTC())
}

// ToUserResponseAt maps user as seen at now, evaluating whether any pending email change is still
// live against now so callers with an explicit timestamp (such as userexport.Build and boundary
// tests) share the same mapping (#947 decisions 4 and 5).
func ToUserResponseAt(user *record.User, now time.Time) *api.UserResponse {
	if user == nil {
		return nil
	}

	resp := &api.UserResponse{
		ID:                            user.ID,
		Enabled:                       user.Enabled,
		Subject:                       user.Subject,
		Username:                      user.Username,
		GivenName:                     user.GivenName,
		MiddleName:                    user.MiddleName,
		FamilyName:                    user.FamilyName,
		Nickname:                      user.Nickname,
		Website:                       user.Website,
		Gender:                        user.Gender,
		Email:                         user.Email,
		EmailVerified:                 user.EmailVerified,
		PendingEmail:                  user.ActivePendingEmail(now),
		ZoneInfoCountryName:           user.ZoneInfoCountryName,
		ZoneInfo:                      user.ZoneInfo,
		Locale:                        user.Locale,
		PageLanguage:                  user.PageLanguage,
		PhoneNumberCountryUniqueID:    user.PhoneNumberCountryUniqueID,
		PhoneNumberCountryCallingCode: user.PhoneNumberCountryCallingCode,
		PhoneNumber:                   user.PhoneNumber,
		PhoneNumberVerified:           user.PhoneNumberVerified,
		AddressLine1:                  user.AddressLine1,
		AddressLine2:                  user.AddressLine2,
		AddressLocality:               user.AddressLocality,
		AddressRegion:                 user.AddressRegion,
		AddressPostalCode:             user.AddressPostalCode,
		AddressCountry:                user.AddressCountry,
		OTPEnabled:                    user.OTPEnabled,
		OTPAuthenticatorDisabled:      user.OTPAuthenticatorDisabled(),
	}

	if user.CreatedAt.Valid {
		resp.CreatedAt = &user.CreatedAt.Time
	}
	if user.UpdatedAt.Valid {
		resp.UpdatedAt = &user.UpdatedAt.Time
	}
	if user.BirthDate.Valid {
		resp.BirthDate = &user.BirthDate.Time
	}

	return resp
}

func ToUserResponses(users []record.User) []api.UserResponse {
	if users == nil {
		return nil
	}

	now := time.Now().UTC()
	responses := make([]api.UserResponse, len(users))
	for i, user := range users {
		resp := ToUserResponseAt(&user, now)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

// ToSessionOwnerResponse projects a user down to the six fields a session page shows about
// whoever a listed session belongs to. It is not ToUserResponse narrowed for payload: the
// client-sessions endpoint is the only caller and it is reached with the clients scopes alone,
// so the fields left out are left out because that caller is not entitled to them (#373).
func ToSessionOwnerResponse(user *record.User) *api.SessionOwnerResponse {
	if user == nil {
		return nil
	}

	return &api.SessionOwnerResponse{
		Username:   user.Username,
		ID:         user.ID,
		Email:      user.Email,
		GivenName:  user.GivenName,
		MiddleName: user.MiddleName,
		FamilyName: user.FamilyName,
	}
}

func ToSessionOwnerResponses(users []record.User) []api.SessionOwnerResponse {
	if users == nil {
		return nil
	}

	responses := make([]api.SessionOwnerResponse, len(users))
	for i, user := range users {
		resp := ToSessionOwnerResponse(&user)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

func ToUserAttributeResponse(attr *record.UserAttribute) *api.UserAttributeResponse {
	if attr == nil {
		return nil
	}

	resp := &api.UserAttributeResponse{
		ID:                   attr.ID,
		Key:                  attr.Key,
		Value:                attr.Value,
		IncludeInIDToken:     attr.IncludeInIDToken,
		IncludeInAccessToken: attr.IncludeInAccessToken,
		UserID:               attr.UserID,
	}

	if attr.CreatedAt.Valid {
		resp.CreatedAt = &attr.CreatedAt.Time
	}
	if attr.UpdatedAt.Valid {
		resp.UpdatedAt = &attr.UpdatedAt.Time
	}

	return resp
}

func ToUserAttributeResponses(attrs []record.UserAttribute) []api.UserAttributeResponse {
	if attrs == nil {
		return nil
	}

	responses := make([]api.UserAttributeResponse, len(attrs))
	for i, attr := range attrs {
		resp := ToUserAttributeResponse(&attr)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

// ToUserSessionDetailResponse maps a session for the session endpoints: the base response plus
// whether the session is the caller's own, whether it currently uses the kept-signed-in lifetimes,
// and the identifiers and user-facing names of the clients it authorized.
//
// currentSid is the "sid" claim of the caller's access token, empty when the token carries
// none: client_credentials tokens and offline grants have it suppressed, and a caller holding
// one is correctly told that none of the sessions is its own. Computing it here rather than at
// each producer is what keeps the field meaning the same thing on all endpoints; it was
// assigned at one of the three, so the other two published a constant false (#373).
//
// settings supplies the current KeepSignedIn mode so keptSignedIn follows the same rule as
// UserSessionLifetimes (#1107 decisions 3 and 8).
//
// session.Clients is read as already loaded and the database is never touched: the caller
// hydrates the whole list in one query before calling this, which is why the mapping belongs in
// this package (#350).
func ToUserSessionDetailResponse(session *record.UserSession, settings *record.Settings, currentSid string) *api.UserSessionDetailResponse {
	base := ToUserSessionResponse(session)
	if base == nil {
		return nil
	}

	// Never nil: the schema declares clientIdentifiers a required array, and a nil slice
	// marshals to null, which is not an empty array to anything reading the document.
	clientIdentifiers := make([]string, 0, len(session.Clients))
	clients := make([]api.SessionClientResponse, 0, len(session.Clients))
	for _, usc := range session.Clients {
		clientIdentifiers = append(clientIdentifiers, usc.Client.ClientIdentifier)
		name, unverified := usc.Client.NameForUsers()
		clients = append(clients, api.SessionClientResponse{
			ClientIdentifier: usc.Client.ClientIdentifier,
			Name:             name,
			NameUnverified:   unverified,
		})
	}

	return &api.UserSessionDetailResponse{
		UserSessionResponse: *base,
		IsCurrent:           currentSid != "" && session.SessionIdentifier == currentSid,
		KeptSignedIn:        settings.SessionIsKept(session),
		ClientIdentifiers:   clientIdentifiers,
		Clients:             clients,
	}
}

func ToUserSessionResponse(session *record.UserSession) *api.UserSessionResponse {
	if session == nil {
		return nil
	}

	resp := &api.UserSessionResponse{
		ID:                session.ID,
		SessionIdentifier: session.SessionIdentifier,
		AuthMethods:       session.AuthMethods,
		ACRLevel:          session.ACRLevel.String(),
		IPAddress:         session.IPAddress,
		DeviceName:        session.DeviceName,
		DeviceType:        session.DeviceType,
		DeviceOS:          session.DeviceOS,
		UserAgent:         session.UserAgent,
		UserID:            session.UserID,
	}

	if session.CreatedAt.Valid {
		resp.CreatedAt = &session.CreatedAt.Time
	}
	if session.UpdatedAt.Valid {
		resp.UpdatedAt = &session.UpdatedAt.Time
	}
	if !session.Started.IsZero() {
		resp.Started = &session.Started
	}
	if !session.LastAccessed.IsZero() {
		resp.LastAccessed = &session.LastAccessed
	}
	if !session.AuthTime.IsZero() {
		resp.AuthTime = &session.AuthTime
	}

	return resp
}

func ToUserConsentResponse(consent *record.UserConsent) *api.UserConsentResponse {
	if consent == nil {
		return nil
	}

	resp := &api.UserConsentResponse{
		ID:       consent.ID,
		ClientID: consent.ClientID,
		UserID:   consent.UserID,
		Scope:    consent.Scope,
	}

	if consent.CreatedAt.Valid {
		resp.CreatedAt = &consent.CreatedAt.Time
	}
	if consent.UpdatedAt.Valid {
		resp.UpdatedAt = &consent.UpdatedAt.Time
	}
	if consent.GrantedAt.Valid {
		resp.GrantedAt = &consent.GrantedAt.Time
	}

	// Include client information if loaded
	if consent.Client.ID != 0 {
		resp.ClientIdentifier = consent.Client.ClientIdentifier
		resp.ClientName, resp.ClientNameUnverified = consent.Client.NameForUsers()
		resp.ClientDescription = consent.Client.Description
	}

	return resp
}

func ToUserConsentResponses(consents []record.UserConsent) []api.UserConsentResponse {
	if consents == nil {
		return nil
	}

	responses := make([]api.UserConsentResponse, len(consents))
	for i, consent := range consents {
		resp := ToUserConsentResponse(&consent)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

// ToAccountConsentResponses maps the caller's own consents for the account endpoint: as
// ToUserConsentResponses, with each description as the consent screen shows it, so the user is
// shown nothing of a client that an administrator kept off the sign-in screens.
func ToAccountConsentResponses(consents []record.UserConsent) []api.UserConsentResponse {
	responses := ToUserConsentResponses(consents)
	for i := range responses {
		responses[i].ClientDescription = consents[i].Client.DescriptionForUsers()
	}
	return responses
}

// ToAccountConnectedClientResponse maps one of the caller's own connected clients for the account
// endpoint (#135 decision 4): the client named and described as ToAccountConsentResponses names and
// describes it, its stored consent or nil, the merged scopes of its live grants, and whether it is
// the client the calling token was issued to.
func ToAccountConnectedClientResponse(client *record.Client, consent *record.UserConsent, grantScope string,
	isCurrent bool) api.ConnectedClientResponse {

	resp := api.ConnectedClientResponse{
		ClientID:          client.ID,
		ClientIdentifier:  client.ClientIdentifier,
		ClientDescription: client.DescriptionForUsers(),
		GrantScope:        grantScope,
		IsCurrent:         isCurrent,
	}
	resp.ClientName, resp.ClientNameUnverified = client.NameForUsers()
	if consent != nil {
		resp.Consent = &api.ConnectedClientConsentResponse{ID: consent.ID, Scope: consent.Scope}
		if consent.GrantedAt.Valid {
			resp.Consent.GrantedAt = &consent.GrantedAt.Time
		}
	}
	return resp
}

// ToUserConnectedClientResponse maps one of a user's connected clients for the admin endpoint
// (#135 decision 4): as ToAccountConnectedClientResponse, with the client described as
// ToUserConsentResponse describes it, its stored description in full.
func ToUserConnectedClientResponse(client *record.Client, consent *record.UserConsent, grantScope string,
	isCurrent bool) api.ConnectedClientResponse {

	resp := ToAccountConnectedClientResponse(client, consent, grantScope, isCurrent)
	resp.ClientDescription = client.Description
	return resp
}

func ToGroupResponse(group *record.Group, memberCount, clientMemberCount int) *api.GroupResponse {
	if group == nil {
		return nil
	}

	resp := &api.GroupResponse{
		ID:                   group.ID,
		GroupIdentifier:      group.GroupIdentifier,
		Description:          group.Description,
		IncludeInIDToken:     group.IncludeInIDToken,
		IncludeInAccessToken: group.IncludeInAccessToken,
		MemberCount:          memberCount,
		ClientMemberCount:    clientMemberCount,
	}

	if group.CreatedAt.Valid {
		resp.CreatedAt = &group.CreatedAt.Time
	}
	if group.UpdatedAt.Valid {
		resp.UpdatedAt = &group.UpdatedAt.Time
	}

	return resp
}

func ToGroupResponses(groups []record.Group, memberCounts, clientMemberCounts map[int64]int) []api.GroupResponse {
	if groups == nil {
		return []api.GroupResponse{}
	}

	if len(groups) == 0 {
		return []api.GroupResponse{}
	}

	responses := make([]api.GroupResponse, 0, len(groups))
	for _, group := range groups {
		memberCount := 0
		if memberCounts != nil {
			memberCount = memberCounts[group.ID]
		}
		clientMemberCount := 0
		if clientMemberCounts != nil {
			clientMemberCount = clientMemberCounts[group.ID]
		}
		resp := ToGroupResponse(&group, memberCount, clientMemberCount)
		if resp != nil {
			responses = append(responses, *resp)
		}
	}
	return responses
}

func ToPermissionResponse(perm *record.Permission) *api.PermissionResponse {
	if perm == nil {
		return nil
	}
	return &api.PermissionResponse{
		ID:                   perm.ID,
		PermissionIdentifier: perm.PermissionIdentifier,
		Description:          perm.Description,
		ResourceID:           perm.ResourceID,
		Resource:             *ToResourceResponse(&perm.Resource),
	}
}

func ToPermissionResponses(perms []record.Permission) []api.PermissionResponse {
	if perms == nil {
		return nil
	}
	responses := make([]api.PermissionResponse, len(perms))
	for i, perm := range perms {
		resp := ToPermissionResponse(&perm)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

// ToResourcePermissionResponse maps one permission for GET /api/v1/admin/resources/{resourceId}/permissions,
// carrying rename metadata when rename is non-nil (#1126 decision 20).
func ToResourcePermissionResponse(perm *record.Permission, rename *record.PermissionRename) *api.ResourcePermissionResponse {
	if perm == nil {
		return nil
	}
	resp := &api.ResourcePermissionResponse{
		PermissionResponse: *ToPermissionResponse(perm),
	}
	if rename != nil {
		resp.RenamedFrom = rename.OldPermissionIdentifier
		if !rename.RenamedAt.IsZero() {
			renamedAt := rename.RenamedAt.UTC()
			resp.RenamedAt = &renamedAt
		}
	}
	return resp
}

// ToResourcePermissionResponses maps a resource's permissions for
// GET /api/v1/admin/resources/{resourceId}/permissions, attaching rename metadata by permission ID.
func ToResourcePermissionResponses(perms []record.Permission, renamesByPermissionID map[int64]record.PermissionRename) []api.ResourcePermissionResponse {
	if perms == nil {
		return nil
	}
	responses := make([]api.ResourcePermissionResponse, len(perms))
	for i, perm := range perms {
		var rename *record.PermissionRename
		if r, ok := renamesByPermissionID[perm.ID]; ok {
			rename = &r
		}
		resp := ToResourcePermissionResponse(&perm, rename)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

func ToResourceResponse(resource *record.Resource) *api.ResourceResponse {
	if resource == nil {
		return nil
	}
	return &api.ResourceResponse{
		ID:                    resource.ID,
		ResourceIdentifier:    resource.ResourceIdentifier,
		Description:           resource.Description,
		IsSystemLevelResource: resource.IsSystemLevelResource(),
	}
}

func ToResourceResponses(resources []record.Resource) []api.ResourceResponse {
	if resources == nil {
		return nil
	}
	responses := make([]api.ResourceResponse, len(resources))
	for i, resource := range resources {
		resp := ToResourceResponse(&resource)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

func ToRoleResponse(role *record.Role, counts record.RoleHolderCounts, visibleClientIDs []int64) *api.RoleResponse {
	if role == nil {
		return nil
	}

	clientIDs := []int64{}
	if !role.VisibleToAllClients && len(visibleClientIDs) > 0 {
		clientIDs = slices.Clone(visibleClientIDs)
		slices.Sort(clientIDs)
		clientIDs = slices.Compact(clientIDs)
	}

	resp := &api.RoleResponse{
		ID:                   role.ID,
		RoleIdentifier:       role.RoleIdentifier,
		Description:          role.Description,
		IncludeInIDToken:     role.IncludeInIDToken,
		IncludeInAccessToken: role.IncludeInAccessToken,
		VisibleToAllClients:  role.VisibleToAllClients,
		ClientIDs:            clientIDs,
		UserCount:            counts.UserCount,
		GroupCount:           counts.GroupCount,
		ClientCount:          counts.ClientCount,
	}

	if role.CreatedAt.Valid {
		resp.CreatedAt = &role.CreatedAt.Time
	}
	if role.UpdatedAt.Valid {
		resp.UpdatedAt = &role.UpdatedAt.Time
	}

	return resp
}

func ToRoleResponses(roles []record.Role, counts map[int64]record.RoleHolderCounts, visibleClientIDs map[int64][]int64) []api.RoleResponse {
	if len(roles) == 0 {
		return []api.RoleResponse{}
	}

	responses := make([]api.RoleResponse, 0, len(roles))
	for _, role := range roles {
		var c record.RoleHolderCounts
		if counts != nil {
			c = counts[role.ID]
		}
		var ids []int64
		if visibleClientIDs != nil {
			ids = visibleClientIDs[role.ID]
		}
		if resp := ToRoleResponse(&role, c, ids); resp != nil {
			responses = append(responses, *resp)
		}
	}
	return responses
}

// ToRoleVisibleClientResponses projects chosen clients to the two label fields returned on
// GET /api/v1/admin/roles/{id}, sorted by clientIdentifier (breaking ties by id) (#1119 decision 12).
// Always returns a non-nil slice so an empty selection marshals as [].
func ToRoleVisibleClientResponses(clients []record.Client) []api.RoleVisibleClientResponse {
	if len(clients) == 0 {
		return []api.RoleVisibleClientResponse{}
	}

	responses := make([]api.RoleVisibleClientResponse, 0, len(clients))
	for _, client := range clients {
		responses = append(responses, api.RoleVisibleClientResponse{
			ID:               client.ID,
			ClientIdentifier: client.ClientIdentifier,
		})
	}
	slices.SortFunc(responses, func(a, b api.RoleVisibleClientResponse) int {
		if c := strings.Compare(a.ClientIdentifier, b.ClientIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return responses
}

// ToSettingsNewUserDefaultsResponse projects the stored new-user default roles and groups to the
// narrow ID-and-identifier lists returned by /api/v1/admin/settings/new-user-defaults, sorted by
// identifier ascending (breaking ties by id) (#1122 decision 8). Always returns non-nil slices so
// empty selections marshal as [].
func ToSettingsNewUserDefaultsResponse(defaults record.NewUserDefaults) api.SettingsNewUserDefaultsResponse {
	roles := make([]api.NewUserDefaultRoleResponse, 0, len(defaults.Roles))
	for _, r := range defaults.Roles {
		roles = append(roles, api.NewUserDefaultRoleResponse{
			ID:             r.ID,
			RoleIdentifier: r.RoleIdentifier,
		})
	}
	slices.SortFunc(roles, func(a, b api.NewUserDefaultRoleResponse) int {
		if c := strings.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	groups := make([]api.NewUserDefaultGroupResponse, 0, len(defaults.Groups))
	for _, g := range defaults.Groups {
		groups = append(groups, api.NewUserDefaultGroupResponse{
			ID:              g.ID,
			GroupIdentifier: g.GroupIdentifier,
		})
	}
	slices.SortFunc(groups, func(a, b api.NewUserDefaultGroupResponse) int {
		if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	return api.SettingsNewUserDefaultsResponse{
		Roles:  roles,
		Groups: groups,
	}
}

func ToGroupAttributeResponse(attr *record.GroupAttribute) *api.GroupAttributeResponse {
	if attr == nil {
		return nil
	}

	resp := &api.GroupAttributeResponse{
		ID:                   attr.ID,
		Key:                  attr.Key,
		Value:                attr.Value,
		IncludeInIDToken:     attr.IncludeInIDToken,
		IncludeInAccessToken: attr.IncludeInAccessToken,
		GroupID:              attr.GroupID,
	}

	if attr.CreatedAt.Valid {
		resp.CreatedAt = &attr.CreatedAt.Time
	}
	if attr.UpdatedAt.Valid {
		resp.UpdatedAt = &attr.UpdatedAt.Time
	}

	return resp
}

func ToGroupAttributeResponses(attrs []record.GroupAttribute) []api.GroupAttributeResponse {
	if attrs == nil {
		return nil
	}

	responses := make([]api.GroupAttributeResponse, len(attrs))
	for i, attr := range attrs {
		resp := ToGroupAttributeResponse(&attr)
		if resp != nil {
			responses[i] = *resp
		}
	}
	return responses
}

// toRedirectURIResponses and toWebOriginResponses are unexported because ToClientResponse is their
// only caller: these two shapes reach the wire nested inside a client and nowhere else.
//
// Both preserve nil rather than returning an empty slice, because a client loaded without its
// collections puts "redirectURIs":null on the wire and a client loaded with an empty one puts [],
// and a consumer has to tell "not loaded" from "none" (#350).
func toRedirectURIResponses(ctx context.Context, uris []record.RedirectURI) []api.RedirectURIResponse {
	if uris == nil {
		return nil
	}
	responses := make([]api.RedirectURIResponse, len(uris))
	for i, uri := range uris {
		responses[i] = api.RedirectURIResponse{
			ID:       uri.ID,
			URI:      uri.URI,
			ClientID: uri.ClientID,
			Problems: redirectURIProblems(ctx, uri.URI, urlmatch.RedirectURIListRedirect),
		}
		if uri.CreatedAt.Valid {
			responses[i].CreatedAt = &uris[i].CreatedAt.Time
		}
	}
	return responses
}

// toPostLogoutRedirectURIResponses is toRedirectURIResponses for the sign-out list, preserving nil
// for the same reason (#147).
func toPostLogoutRedirectURIResponses(ctx context.Context, uris []record.PostLogoutRedirectURI) []api.PostLogoutRedirectURIResponse {
	if uris == nil {
		return nil
	}
	responses := make([]api.PostLogoutRedirectURIResponse, len(uris))
	for i, uri := range uris {
		responses[i] = api.PostLogoutRedirectURIResponse{
			ID:       uri.ID,
			URI:      uri.URI,
			ClientID: uri.ClientID,
			Problems: redirectURIProblems(ctx, uri.URI, urlmatch.RedirectURIListPostLogout),
		}
		if uri.CreatedAt.Valid {
			responses[i].CreatedAt = &uris[i].CreatedAt.Time
		}
	}
	return responses
}

// toAccountReturnURIResponses is toRedirectURIResponses for the Account return URIs list,
// preserving nil for the same reason (#1275).
func toAccountReturnURIResponses(ctx context.Context, uris []record.AccountReturnURI) []api.AccountReturnURIResponse {
	if uris == nil {
		return nil
	}
	responses := make([]api.AccountReturnURIResponse, len(uris))
	for i, uri := range uris {
		responses[i] = api.AccountReturnURIResponse{
			ID:       uri.ID,
			URI:      uri.URI,
			ClientID: uri.ClientID,
			Problems: redirectURIProblems(ctx, uri.URI, urlmatch.RedirectURIListAccountReturn),
		}
		if uri.CreatedAt.Valid {
			responses[i].CreatedAt = &uris[i].CreatedAt.Time
		}
	}
	return responses
}

func toWebOriginResponses(origins []record.WebOrigin) []api.WebOriginResponse {
	if origins == nil {
		return nil
	}
	responses := make([]api.WebOriginResponse, len(origins))
	for i, origin := range origins {
		responses[i] = api.WebOriginResponse{
			ID:       origin.ID,
			Origin:   origin.Origin,
			ClientID: origin.ClientID,
		}
		if origin.CreatedAt.Valid {
			responses[i].CreatedAt = &origins[i].CreatedAt.Time
		}
	}
	return responses
}

func ToClientResponse(ctx context.Context, client *record.Client) *api.ClientResponse {
	if client == nil {
		return nil
	}

	disabled, _ := signinmethods.DisabledMethods(client)
	resp := &api.ClientResponse{
		DisabledSignInMethods:                   disabled,
		ID:                                      client.ID,
		ClientIdentifier:                        client.ClientIdentifier,
		Description:                             client.Description,
		WebsiteURL:                              client.WebsiteURL,
		WebsiteURLProblems:                      clientLinkProblems(ctx, client.WebsiteURL, i18n.ErrCodeClientWebsiteURLInvalid),
		PrivacyPolicyURL:                        client.PrivacyPolicyURL,
		PrivacyPolicyURLProblems:                clientLinkProblems(ctx, client.PrivacyPolicyURL, i18n.ErrCodeClientPrivacyPolicyURLInvalid),
		TermsOfServiceURL:                       client.TermsOfServiceURL,
		TermsOfServiceURLProblems:               clientLinkProblems(ctx, client.TermsOfServiceURL, i18n.ErrCodeClientTermsOfServiceURLInvalid),
		DisplayName:                             client.DisplayName,
		Enabled:                                 client.Enabled,
		ConsentRequired:                         client.ConsentRequired,
		RememberConsent:                         client.RememberConsent,
		BackchannelLogoutURI:                    client.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:        client.BackchannelLogoutSessionRequired,
		BackchannelLogoutURIProblems:            backchannelLogoutURIProblems(ctx, client),
		DPoPBoundAccessTokens:                   client.DPoPBoundAccessTokens,
		CreatedViaDCR:                           client.CreatedViaDCR,
		AdministrativeScopesAllowed:             client.MayRequestAdministrativeScopes(),
		TrustedFirstParty:                       client.IsTrustedFirstParty(),
		ShowLogo:                                client.ShowLogo,
		ShowDisplayName:                         client.ShowDisplayName,
		ShowDescription:                         client.ShowDescription,
		ShowWebsiteURL:                          client.ShowWebsiteURL,
		IsPublic:                                client.IsPublic,
		TokenEndpointAuthMethod:                 client.TokenEndpointAuthMethod,
		IsSystemLevelClient:                     client.IsSystemLevelClient(),
		AuthorizationCodeEnabled:                client.AuthorizationCodeEnabled,
		ClientCredentialsEnabled:                client.ClientCredentialsEnabled,
		PKCERequired:                            client.PKCERequired,
		ImplicitGrantEnabled:                    client.ImplicitGrantEnabled,
		ResourceOwnerPasswordCredentialsEnabled: client.ResourceOwnerPasswordCredentialsEnabled,
		TokenExpirationInSeconds:                client.TokenExpirationInSeconds,
		RefreshTokenOfflineIdleTimeoutInSeconds: client.RefreshTokenOfflineIdleTimeoutInSeconds,
		RefreshTokenOfflineMaxLifetimeInSeconds: client.RefreshTokenOfflineMaxLifetimeInSeconds,
		IncludeOpenIDConnectClaimsInAccessToken: client.IncludeOpenIDConnectClaimsInAccessToken,
		IncludeOpenIDConnectClaimsInIDToken:     client.IncludeOpenIDConnectClaimsInIDToken,
		DefaultACRLevel:                         string(client.DefaultACRLevel),
		AllowRememberedBrowser:                  client.AllowRememberedBrowser,
		RedirectURIs:                            toRedirectURIResponses(ctx, client.RedirectURIs),
		PostLogoutRedirectURIs:                  toPostLogoutRedirectURIResponses(ctx, client.PostLogoutRedirectURIs),
		AccountReturnURIs:                       toAccountReturnURIResponses(ctx, client.AccountReturnURIs),
		WebOrigins:                              toWebOriginResponses(client.WebOrigins),
	}

	if client.BrandID.Valid {
		brandID := client.BrandID.Int64
		resp.BrandID = &brandID
	}

	if client.CreatedAt.Valid {
		resp.CreatedAt = &client.CreatedAt.Time
	}
	if client.UpdatedAt.Valid {
		resp.UpdatedAt = &client.UpdatedAt.Time
	}

	// Client secret should be set directly by the handler after decryption
	// We don't decrypt here since we don't have access to settings

	return resp
}

// ToClientSecretRotationStatusResponse maps a pending admin-console-client secret rotation to its
// read-only API status payload, or nil when no rotation is pending (#1033).
func ToClientSecretRotationStatusResponse(r *record.AdminConsoleSecretRotation) *api.ClientSecretRotationStatusResponse {
	if r == nil {
		return nil
	}
	resp := &api.ClientSecretRotationStatusResponse{
		Pending:                      true,
		StartedAt:                    r.StartedAt.UTC(),
		CurrentUsedSinceStagedSignIn: r.CurrentUsedSinceStagedSignIn,
		StagedUsedSinceCurrentSignIn: r.StagedUsedSinceCurrentSignIn,
		ReadyToComplete:              r.CanComplete(),
		SafeToCancel:                 r.CanCancel(),
	}
	if r.StagedLastUsedAt.Valid {
		t := r.StagedLastUsedAt.Time.UTC()
		resp.StagedLastUsedAt = &t
	}
	if r.StagedSignInVerifiedAt.Valid {
		t := r.StagedSignInVerifiedAt.Time.UTC()
		resp.StagedSignInVerifiedAt = &t
	}
	if r.CurrentLastUsedAt.Valid {
		t := r.CurrentLastUsedAt.Time.UTC()
		resp.CurrentLastUsedAt = &t
	}
	if r.CurrentSignInVerifiedAt.Valid {
		t := r.CurrentSignInVerifiedAt.Time.UTC()
		resp.CurrentSignInVerifiedAt = &t
	}
	return resp
}

// ToClientGlobalSettingsResponse projects the installation defaults a client can inherit and the
// remembered-browser policy status for client, returned beside client on
// GET /api/v1/admin/clients/{id} (#1131, #1168, #1110 decision 10).
func ToClientGlobalSettingsResponse(settings *record.Settings, client *record.Client) api.ClientGlobalSettingsResponse {
	return ToClientGlobalSettingsResponseWithRegistry(settings, client, signinmethods.Default())
}

// ToClientGlobalSettingsResponseWithRegistry projects ClientGlobalSettingsResponse evaluating
// RememberBrowserBlockedByPolicy against registry's active deployment policy and the built-in
// admin console's verify-at-entry restriction for client (#1110 decision 10).
func ToClientGlobalSettingsResponseWithRegistry(settings *record.Settings, client *record.Client, registry *signinmethods.Registry) api.ClientGlobalSettingsResponse {
	if settings == nil {
		return api.ClientGlobalSettingsResponse{}
	}
	if registry == nil {
		registry = signinmethods.Default()
	}
	policy := registry.ParsePolicy(settings).Usable
	methods := []api.ClientSignInMethod{}
	for _, m := range registry.Methods() {
		if !m.IsSelectable() {
			continue
		}
		required := registry.BlockedLevel(policy.Excluding([]string{m.ID()}), settings) != 0
		methods = append(methods, api.ClientSignInMethod{ID: m.ID(), Required: required})
	}
	return api.ClientGlobalSettingsResponse{
		SignInMethods:                           methods,
		PKCERequired:                            settings.PKCERequired,
		ImplicitFlowEnabled:                     settings.ImplicitFlowEnabled,
		ResourceOwnerPasswordCredentialsEnabled: settings.ResourceOwnerPasswordCredentialsEnabled,
		TokenExpirationInSeconds:                settings.TokenExpirationInSeconds,
		RefreshTokenOfflineIdleTimeoutInSeconds: settings.RefreshTokenOfflineIdleTimeoutInSeconds,
		RefreshTokenOfflineMaxLifetimeInSeconds: settings.RefreshTokenOfflineMaxLifetimeInSeconds,
		IncludeOpenIDConnectClaimsInAccessToken: settings.IncludeOpenIDConnectClaimsInAccessToken,
		IncludeOpenIDConnectClaimsInIDToken:     settings.IncludeOpenIDConnectClaimsInIDToken,
		RememberBrowserEnabled:                  settings.RememberBrowserEnabled,
		RememberBrowserBlockedByPolicy:          rememberbrowser.PolicyBlocksRememberedBrowser(registry, settings, client),
	}
}

// ToSettingsSignInMethodsResponse projects the complete sign-in methods configuration returned by
// GET and successful PUT /api/v1/admin/settings/sign-in-methods using the default registry (#1110
// decisions 6 and 9).
func ToSettingsSignInMethodsResponse(settings *record.Settings) api.SettingsSignInMethodsResponse {
	return ToSettingsSignInMethodsResponseWithRegistry(settings, signinmethods.Default())
}

// ToSettingsSignInMethodsResponseWithRegistry projects SettingsSignInMethodsResponse against
// registry (#1110 decisions 6 and 9).
func ToSettingsSignInMethodsResponseWithRegistry(settings *record.Settings, registry *signinmethods.Registry) api.SettingsSignInMethodsResponse {
	if registry == nil {
		registry = signinmethods.Default()
	}
	policy := registry.ParsePolicy(settings)
	return ToSettingsSignInMethodsResponseFromPolicy(settings, registry, policy)
}

// ToSettingsSignInMethodsResponseFromPolicy projects SettingsSignInMethodsResponse using an
// already-resolved DeploymentPolicy so callers that already ran ResolvePolicy avoid double logging
// (#1110 decisions 2, 6 and 9).
func ToSettingsSignInMethodsResponseFromPolicy(
	settings *record.Settings,
	registry *signinmethods.Registry,
	policy signinmethods.DeploymentPolicy,
) api.SettingsSignInMethodsResponse {
	if registry == nil {
		registry = signinmethods.Default()
	}

	level1 := nonNilStringSlice(policy.Configured.Level1)
	level2 := nonNilStringSlice(policy.Configured.Level2)

	descs := registry.MethodDescriptors(settings)
	methods := make([]api.SignInMethodResponse, len(descs))
	for i, d := range descs {
		var fallbackOf *string
		if d.FallbackOf != "" {
			fb := d.FallbackOf
			fallbackOf = &fb
		}
		allowed := d.AllowedLevels
		if allowed == nil {
			allowed = []int{}
		}
		methods[i] = api.SignInMethodResponse{
			ID:                 d.ID,
			Kinds:              nonNilStringSlice(d.Kinds),
			AllowedLevels:      allowed,
			RequiresEnrollment: d.RequiresEnrollment,
			Fallback:           d.Fallback,
			FallbackOf:         fallbackOf,
			Needs:              nonNilStringSlice(d.Needs),
			MissingNeeds:       nonNilStringSlice(d.MissingNeeds),
			Available:          d.Available,
		}
	}

	advice := registry.AdviceForPolicy(policy.Configured, settings)
	hints := make([]api.SignInMethodAdviceResponse, len(advice.Hints))
	for i, h := range advice.Hints {
		hints[i] = api.SignInMethodAdviceResponse{
			Code:  h.Code,
			Level: h.Level,
			Kinds: nonNilStringSlice(h.Kinds),
		}
	}
	warnings := make([]api.SignInMethodAdviceResponse, len(advice.Warnings))
	for i, w := range advice.Warnings {
		warnings[i] = api.SignInMethodAdviceResponse{
			Code:  w.Code,
			Level: w.Level,
			Kinds: nonNilStringSlice(w.Kinds),
		}
	}

	diagnostics := make([]api.SignInMethodDiagnosticResponse, len(policy.Diagnostics))
	for i, d := range policy.Diagnostics {
		diagnostics[i] = api.SignInMethodDiagnosticResponse{
			Code:  d.Code,
			Level: d.Level,
		}
	}

	return api.SettingsSignInMethodsResponse{
		Level1:      level1,
		Level2:      level2,
		Methods:     methods,
		Hints:       hints,
		Warnings:    warnings,
		Diagnostics: diagnostics,
	}
}

func nonNilStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func ToClientResponses(ctx context.Context, clients []record.Client) []api.ClientResponse {
	if clients == nil {
		return []api.ClientResponse{}
	}

	if len(clients) == 0 {
		return []api.ClientResponse{}
	}

	responses := make([]api.ClientResponse, 0, len(clients))
	for _, client := range clients {
		resp := ToClientResponse(ctx, &client)
		if resp != nil {
			responses = append(responses, *resp)
		}
	}
	return responses
}

// ToLegalDocumentResponse maps a legal document, its current version, nil when it has never been
// published, in which case the document is named by its draft's title, and the apps it lists
// (#622).
func ToLegalDocumentResponse(doc *record.LegalDocument, current *record.LegalDocumentVersion,
	links []record.LegalDocumentClient) api.LegalDocumentResponse {
	resp := api.LegalDocumentResponse{
		ID:        doc.ID,
		ShortName: doc.ShortName,
		Kind:      doc.Kind,
		Title:     doc.DraftTitle.String,
		HasDraft:  doc.HasDraft(),
		Retired:   doc.IsRetired(),
		AppliesTo: doc.AppliesTo(),
		ClientIDs: make([]int64, 0, len(links)),
	}
	for _, link := range links {
		resp.ClientIDs = append(resp.ClientIDs, link.ClientID)
	}
	if doc.CreatedAt.Valid {
		resp.CreatedAt = &doc.CreatedAt.Time
	}
	if doc.UpdatedAt.Valid {
		resp.UpdatedAt = &doc.UpdatedAt.Time
	}
	if doc.RetiredAt.Valid {
		resp.RetiredAt = &doc.RetiredAt.Time
	}
	if current != nil {
		resp.Title = current.Title
		resp.CurrentVersion = current.VersionNumber
		publishedAt := current.PublishedAt
		resp.PublishedAt = &publishedAt
	}
	return resp
}

// ToLegalDocumentDetailResponse maps a legal document with its draft, its versions, the first
// first, and the apps it lists, which are what the admin console's editor and versions list draw.
func ToLegalDocumentDetailResponse(doc *record.LegalDocument, versions []record.LegalDocumentVersion,
	links []record.LegalDocumentClient) api.LegalDocumentDetailResponse {
	var current *record.LegalDocumentVersion
	if len(versions) > 0 {
		current = &versions[len(versions)-1]
	}
	resp := api.LegalDocumentDetailResponse{
		LegalDocument: ToLegalDocumentResponse(doc, current, links),
		Versions:      make([]api.LegalDocumentVersionSummaryResponse, 0, len(versions)),
	}
	if doc.HasDraft() {
		resp.Draft = &api.LegalDocumentDraftResponse{Title: doc.DraftTitle.String, Markdown: doc.DraftMarkdown.String}
	}
	for _, version := range versions {
		publishedAt := version.PublishedAt
		resp.Versions = append(resp.Versions, api.LegalDocumentVersionSummaryResponse{
			Version:     version.VersionNumber,
			Title:       version.Title,
			PublishedAt: &publishedAt,
		})
	}
	return resp
}

// ToLegalDocumentVersionResponse maps one published version with its Markdown and rendered HTML.
func ToLegalDocumentVersionResponse(version *record.LegalDocumentVersion, renderedHTML string) api.LegalDocumentVersionResponse {
	publishedAt := version.PublishedAt
	return api.LegalDocumentVersionResponse{
		Version:     version.VersionNumber,
		Title:       version.Title,
		Markdown:    version.Markdown,
		HTML:        renderedHTML,
		PublishedAt: &publishedAt,
	}
}

// ToLegalDocumentAcceptanceResponse maps one version a user accepted, with the absolute URL of the
// version's public page on the auth server at baseURL. A retired document's pages all answer "not
// found", so its acceptances carry no URL.
func ToLegalDocumentAcceptanceResponse(acceptance *record.LegalDocumentAcceptance, doc *record.LegalDocument,
	version *record.LegalDocumentVersion, baseURL string) api.LegalDocumentAcceptanceResponse {
	acceptedAt := acceptance.AcceptedAt
	publishedAt := version.PublishedAt
	resp := api.LegalDocumentAcceptanceResponse{
		ID:              acceptance.ID,
		AcceptedAt:      &acceptedAt,
		LegalDocumentID: doc.ID,
		ShortName:       doc.ShortName,
		Version:         version.VersionNumber,
		Title:           version.Title,
		PublishedAt:     &publishedAt,
		Retired:         doc.IsRetired(),
	}
	if !resp.Retired {
		url := baseURL + "/legal/" + doc.ShortName + "/versions/" + strconv.Itoa(version.VersionNumber)
		resp.URL = &url
	}
	return resp
}

// ToAuditLogResponse is an audit log entry as GET /api/v1/admin/audit-logs answers it. The user
// columns are null when the row names no such user, as every row written before the columns
// existed does (#780 decision 6).
func ToAuditLogResponse(log *record.AuditLog) api.AuditLogResponse {
	return api.AuditLogResponse{
		ID:             log.ID,
		CreatedAt:      log.CreatedAt,
		AuditEvent:     log.AuditEvent,
		Details:        log.Details, // JSON string
		RequestID:      log.RequestID,
		UserID:         nullableID(log.UserID),
		LoggedInUserID: nullableID(log.LoggedInUserID),
	}
}

// nullableID is a nullable id column as the wire carries it: the id, or nil for NULL.
func nullableID(id sql.NullInt64) *int64 {
	if !id.Valid {
		return nil
	}
	return &id.Int64
}

// ToPublicKeyPEM answers a signing key's stored public PEM as the admin API exports it. Keys
// created before #424 store SubjectPublicKeyInfo under "RSA PUBLIC KEY", PKCS#1's label; RFC 7468
// section 13 labels SubjectPublicKeyInfo "PUBLIC KEY", and a reader that trusts the label refuses
// the old one. Such a block is re-encoded with the same bytes under "PUBLIC KEY". Anything else,
// a block that really is PKCS#1 included, is answered as stored. The row itself is not rewritten
// (#714).
func ToPublicKeyPEM(stored []byte) string {
	block, rest := pem.Decode(stored)
	if block == nil || block.Type != "RSA PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return string(stored)
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return string(stored)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: block.Bytes}))
}
