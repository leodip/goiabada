package userexport

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// LoadDatabase is what Load reads: every part of a user's export document through the same reads
// the admin and account APIs answer each part with (#781, #782).
type LoadDatabase interface {
	usersession.SessionDetailsDatabase
	legaldocuments.AcceptedDatabase

	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error

	CountGroupMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
	CountGroupClientMembersByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) (map[int64]int, error)
	GetUserAttributesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserAttribute, error)
	UserLoadGroups(ctx context.Context, tx *sql.Tx, user *record.User) error
	GetGroupAttributesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupAttribute, error)
	GroupLoadPermissions(ctx context.Context, tx *sql.Tx, group *record.Group) error
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	UserLoadPermissions(ctx context.Context, tx *sql.Tx, user *record.User) error
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	RolesLoadPermissions(ctx context.Context, tx *sql.Tx, roles []record.Role) error
	GetResourceByID(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	GetConsentsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserConsent, error)
	UserConsentsLoadClients(ctx context.Context, tx *sql.Tx, userConsents []record.UserConsent) error
	GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error)
	UserSessionsLoadClients(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error
	GetUserProfilePictureByUserID(ctx context.Context, tx *sql.Tx, userID int64) (*record.UserProfilePicture, error)
	GetRefreshTokensByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]*record.RefreshToken, error)
	GetCodeByID(ctx context.Context, tx *sql.Tx, codeID int64) (*record.Code, error)
	IsRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (bool, error)
	GetAuditLogsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.AuditLog, error)
}

// Load reads every part of user's export document and builds it, or returns the first read error so
// a document is never emitted with a part missing (#781 decision 5, #782 decision 3). Both the
// Admin API export and self-service account export call Load so the document is identical whoever
// asks.
func Load(ctx context.Context, database LoadDatabase, user *record.User,
	settings *record.Settings, baseURL string, exportedAt time.Time) (api.UserExportResponse, error) {

	attributes, err := database.GetUserAttributesByUserID(ctx, nil, user.ID)
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's attributes for the export")
	}

	resources := permissionResources{database: database, byID: map[int64]*record.Resource{}}
	groups, roles, err := readGroupsAndRoles(ctx, database, user, &resources)
	if err != nil {
		return api.UserExportResponse{}, err
	}

	if err = database.UserLoadPermissions(ctx, nil, user); err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's permissions for the export")
	}
	if err = resources.load(ctx, user.Permissions); err != nil {
		return api.UserExportResponse{}, err
	}

	consents, err := database.GetConsentsByUserID(ctx, nil, user.ID)
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's consents for the export")
	}
	if err = database.UserConsentsLoadClients(ctx, nil, consents); err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the clients of the user's consents for the export")
	}

	userSessions, err := database.GetUserSessionsByUserID(ctx, nil, user.ID)
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's sessions for the export")
	}
	if err = database.UserSessionsLoadClients(ctx, nil, userSessions); err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the clients of the user's sessions for the export")
	}
	for i := range userSessions {
		slices.SortStableFunc(userSessions[i].Clients, func(a, b record.UserSessionClient) int { return cmp.Compare(a.ID, b.ID) })
	}
	sessions, err := usersession.BuildSessionDetails(ctx, database, userSessions, settings, "")
	if err != nil {
		return api.UserExportResponse{}, err
	}

	rememberedBrowsers, err := rememberedbrowser.ListActiveEntries(ctx, database, rememberedbrowser.ListRequest{
		UserID:       user.ID,
		SettingsID:   settings.ID,
		RequireOwner: true,
		Order:        rememberedbrowser.ListOrderByIDAsc,
		Now:          time.Now,
	})
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's remembered browsers for the export")
	}

	accepted, err := legaldocuments.AcceptedBy(ctx, database, user.ID)
	if err != nil {
		return api.UserExportResponse{}, err
	}
	acceptances := make([]api.LegalDocumentAcceptanceResponse, 0, len(accepted))
	for i := range accepted {
		a := &accepted[i]
		acceptances = append(acceptances, apimapping.ToLegalDocumentAcceptanceResponse(&a.Acceptance, &a.Document, &a.Version, baseURL))
	}

	picture, err := database.GetUserProfilePictureByUserID(ctx, nil, user.ID)
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's profile picture for the export")
	}

	refreshTokens, err := readRefreshTokens(ctx, database, user.ID)
	if err != nil {
		return api.UserExportResponse{}, err
	}

	auditLogs, err := database.GetAuditLogsByUserID(ctx, nil, user.ID)
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to read the user's audit events for the export")
	}

	document, err := Build(user, Parts{
		Attributes:               apimapping.ToUserAttributeResponses(attributes),
		Groups:                   groups,
		Permissions:              apimapping.ToPermissionResponses(user.Permissions),
		Roles:                    roles,
		Consents:                 apimapping.ToUserConsentResponses(consents),
		Sessions:                 sessions,
		RememberedBrowsers:       rememberedBrowsers,
		LegalDocumentAcceptances: acceptances,
		ProfilePicture:           picture,
		RefreshTokens:            refreshTokens,
		AuditEvents:              auditLogs,
	}, settings.Issuer, exportedAt)
	if err != nil {
		return api.UserExportResponse{}, errs.Wrap(err, "unable to build the user export")
	}
	return document, nil
}

func readGroupsAndRoles(ctx context.Context, database LoadDatabase, user *record.User,
	resources *permissionResources) ([]Group, []record.Role, error) {

	if err := database.UserLoadGroups(ctx, nil, user); err != nil {
		return nil, nil, errs.Wrap(err, "unable to read the user's groups for the export")
	}
	memberCounts, clientMemberCounts, err := countExportGroupMembers(ctx, database, user.Groups)
	if err != nil {
		return nil, nil, err
	}

	var groupRoleLinks []record.GroupRole
	if len(user.Groups) > 0 {
		groupIDs := make([]int64, len(user.Groups))
		for i, g := range user.Groups {
			groupIDs[i] = g.ID
		}
		groupRoleLinks, err = database.GetGroupRolesByGroupIDs(ctx, nil, groupIDs)
		if err != nil {
			return nil, nil, errs.Wrap(err, "unable to read the groups' roles for the export")
		}
	}

	userRoleLinks, err := database.GetUserRolesByUserID(ctx, nil, user.ID)
	if err != nil {
		return nil, nil, errs.Wrap(err, "unable to read the user's roles for the export")
	}

	roleIDs := make([]int64, 0, len(userRoleLinks)+len(groupRoleLinks))
	seenRoles := make(map[int64]bool, len(userRoleLinks)+len(groupRoleLinks))
	for _, ur := range userRoleLinks {
		if !seenRoles[ur.RoleID] {
			seenRoles[ur.RoleID] = true
			roleIDs = append(roleIDs, ur.RoleID)
		}
	}
	for _, gr := range groupRoleLinks {
		if !seenRoles[gr.RoleID] {
			seenRoles[gr.RoleID] = true
			roleIDs = append(roleIDs, gr.RoleID)
		}
	}

	rolesByID := make(map[int64]record.Role, len(roleIDs))
	if len(roleIDs) > 0 {
		loadedRoles, rolesErr := database.GetRolesByIDs(ctx, nil, roleIDs)
		if rolesErr != nil {
			return nil, nil, errs.Wrap(rolesErr, "unable to read the roles for the export")
		}
		if len(loadedRoles) > 0 {
			if permErr := database.RolesLoadPermissions(ctx, nil, loadedRoles); permErr != nil {
				return nil, nil, errs.Wrap(permErr, "unable to read the roles' permissions for the export")
			}
			for i := range loadedRoles {
				if resErr := resources.load(ctx, loadedRoles[i].Permissions); resErr != nil {
					return nil, nil, resErr
				}
				rolesByID[loadedRoles[i].ID] = loadedRoles[i]
			}
		}
	}

	directRoles := make([]record.Role, 0, len(userRoleLinks))
	for _, ur := range userRoleLinks {
		if role, ok := rolesByID[ur.RoleID]; ok {
			directRoles = append(directRoles, role)
		}
	}

	groupRolesByGroupID := make(map[int64][]record.Role, len(user.Groups))
	for _, gr := range groupRoleLinks {
		if role, ok := rolesByID[gr.RoleID]; ok {
			groupRolesByGroupID[gr.GroupID] = append(groupRolesByGroupID[gr.GroupID], role)
		}
	}

	groups := make([]Group, 0, len(user.Groups))
	for i := range user.Groups {
		group := &user.Groups[i]
		attributes, attrErr := database.GetGroupAttributesByGroupID(ctx, nil, group.ID)
		if attrErr != nil {
			return nil, nil, errs.Wrapf(attrErr, "unable to read the attributes of group %d for the export", group.ID)
		}
		if permErr := database.GroupLoadPermissions(ctx, nil, group); permErr != nil {
			return nil, nil, errs.Wrapf(permErr, "unable to read the permissions of group %d for the export", group.ID)
		}
		if resErr := resources.load(ctx, group.Permissions); resErr != nil {
			return nil, nil, resErr
		}
		groups = append(groups, Group{
			GroupResponse: *apimapping.ToGroupResponse(group, memberCounts[group.ID], clientMemberCounts[group.ID]),
			Attributes:    apimapping.ToGroupAttributeResponses(attributes),
			Permissions:   apimapping.ToPermissionResponses(group.Permissions),
			Roles:         groupRolesByGroupID[group.ID],
		})
	}
	return groups, directRoles, nil
}

func countExportGroupMembers(ctx context.Context, database LoadDatabase, groups []record.Group) (userCounts, clientCounts map[int64]int, err error) {
	userCounts = make(map[int64]int, len(groups))
	clientCounts = make(map[int64]int, len(groups))
	if len(groups) == 0 {
		return userCounts, clientCounts, nil
	}

	seen := make(map[int64]bool, len(groups))
	uniqueGroupIDs := make([]int64, 0, len(groups))
	for _, group := range groups {
		count, countErr := database.CountGroupMembers(ctx, nil, group.ID)
		if countErr != nil {
			return nil, nil, errs.Wrapf(countErr, "unable to count the members of group %d", group.ID)
		}
		userCounts[group.ID] = count
		if !seen[group.ID] {
			seen[group.ID] = true
			uniqueGroupIDs = append(uniqueGroupIDs, group.ID)
		}
	}

	rawClientCounts, err := database.CountGroupClientMembersByGroupIDs(ctx, nil, uniqueGroupIDs)
	if err != nil {
		return nil, nil, errs.Wrap(err, "unable to count the client members of groups")
	}
	for _, group := range groups {
		clientCounts[group.ID] = rawClientCounts[group.ID]
	}

	return userCounts, clientCounts, nil
}

func readRefreshTokens(ctx context.Context, database LoadDatabase, userID int64) ([]RefreshToken, error) {
	rows, err := database.GetRefreshTokensByUserID(ctx, nil, userID)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the user's refresh tokens for the export")
	}

	codes := map[int64]*record.Code{}
	families := map[string]bool{}
	clientIDs := []int64{}
	tokens := make([]RefreshToken, 0, len(rows))
	for _, row := range rows {
		token := RefreshToken{Row: row}
		if row.CodeID.Valid {
			code, read := codes[row.CodeID.Int64]
			if !read {
				code, err = database.GetCodeByID(ctx, nil, row.CodeID.Int64)
				if err != nil {
					return nil, errs.Wrapf(err, "unable to read code %d for the export", row.CodeID.Int64)
				}
				codes[row.CodeID.Int64] = code
			}
			token.Code = code
		}
		if clientID, ok := refreshTokenClientID(token); ok && !slices.Contains(clientIDs, clientID) {
			clientIDs = append(clientIDs, clientID)
		}

		if first := row.FirstRefreshTokenJTI; first != "" {
			revoked, read := families[first]
			if !read {
				revoked, err = database.IsRefreshTokenFamilyRevoked(ctx, nil, first)
				if err != nil {
					return nil, errs.Wrap(err, "unable to read a refresh token family's revocation for the export")
				}
				families[first] = revoked
			}
			token.FamilyRevoked = revoked
		}
		tokens = append(tokens, token)
	}

	clients, err := database.GetClientsByIDs(ctx, nil, clientIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the clients of the user's refresh tokens for the export")
	}
	byID := make(map[int64]*record.Client, len(clients))
	for i := range clients {
		byID[clients[i].ID] = &clients[i]
	}
	for i := range tokens {
		if clientID, ok := refreshTokenClientID(tokens[i]); ok {
			tokens[i].Client = byID[clientID]
		}
	}
	return tokens, nil
}

func refreshTokenClientID(token RefreshToken) (clientID int64, ok bool) {
	if token.Row.CodeID.Valid {
		if token.Code == nil {
			return 0, false
		}
		return token.Code.ClientID, true
	}
	return token.Row.ClientID.Int64, token.Row.ClientID.Valid
}

type permissionResources struct {
	database LoadDatabase
	byID     map[int64]*record.Resource
}

func (p *permissionResources) load(ctx context.Context, permissions []record.Permission) error {
	for i := range permissions {
		resourceID := permissions[i].ResourceID
		resource, read := p.byID[resourceID]
		if !read {
			var err error
			resource, err = p.database.GetResourceByID(ctx, nil, resourceID)
			if err != nil {
				return errs.Wrapf(err, "unable to read resource %d for the export", resourceID)
			}
			p.byID[resourceID] = resource
		}
		if resource != nil {
			permissions[i].Resource = *resource
		}
	}
	return nil
}
