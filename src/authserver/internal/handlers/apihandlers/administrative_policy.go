package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/routing"
)

// The administrative policy, the one rule behind the admin API's route gate: only an
// authserver:manage token creates an administrator, changes one, or changes what reaches one. The
// route gate asks whether a token may call a route; this asks whether it may do what the request
// does, to whom it does it. A granular scope keeps full control of everyone and everything else
// (#402 decision 1).
//
// What reaches an administrator is what their authority in this server and their own sign-in rest
// on: who holds an administrative permission, the administrator's record, and the settings and
// permission descriptions the ceilings name. It is not the claims and ordinary scopes other
// applications read. A change to an ordinary group or resource is not a write to an administrator,
// even when an administrator is a member of the group or holds one of the resource's permissions,
// so a granular scope renames, regrants or deletes it although the administrator's next tokens
// change: it makes and unmakes no administrator and signs in as none (#679).
//
// The caller's authority is the access token's scope, as at the route gate, and a request that
// reached a handler with no validated token holds no authority here: the policy fails closed.
// A refusal is decided before anything is written (and re-checked under lock inside a
// transaction where the target could change concurrently, #402 decision 4, #946).
//
// What is administrative is not decided here: the set lives in core/builtin, and its scope check
// and resolution to rows are permissions.IsAdministrativeScope and
// permissions.AdministrativePermissions, which the authorization and token endpoints read too
// (#499 decision 2, #1117).

// manageScope is the one scope the policy admits.
const manageScope = builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

// manageClientsScope is the scope required alongside user/grant authority when changing holdings
// on or deleting a group with client members (#1120 decision 6).
const manageClientsScope = builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier

// manageScopeRequiredDescription is the refusal's sentence, in the body and in the challenge.
const manageScopeRequiredDescription = "This operation requires the authserver:manage scope."

// groupClientMembersScopeRequiredDescription is the English refusal sentence for the
// WWW-Authenticate challenge when a caller lacks authserver:manage-clients on a group with client
// members (#1120 decision 6). The JSON body carries the localized catalog sentence.
const groupClientMembersScopeRequiredDescription = "This group has client members, so this operation also requires the authserver:manage-clients scope."

// The ceiling a refusal names. The grant ceiling is granting or revoking an administrative
// permission, directly, through a role, or by moving a user or client into or out of a group that
// holds one, deleting such a group or role, and listing the authserver resource on a client's
// introspection resources; the target
// ceiling is any other write on an administrator, switching a client's allowance to request the
// administrative scopes, and changing the description of an administrative permission; the settings
// ceiling is changing the email or the audit-log settings, or saving, resetting or test-sending an email template;
// the back-channel logout URI ceiling is setting or changing a client's back-channel logout URI;
// the brand content ceiling is setting, changing or clearing a brand's footer links, support
// contact or custom CSS (#402 decisions 1, 5 and 7, #499 decision 4, #676 decision 14, #784
// decision 15, #818 decision 9, #946 decisions 1 and 3).
const (
	ceilingGrant                = "grant"
	ceilingTarget               = "target"
	ceilingSettings             = "settings"
	ceilingBackchannelLogoutURI = "backchannel_logout_uri"
	ceilingBrandContent         = "brand_content"
)

// The kind of target a refusal names.
const (
	targetKindUser     = "user"
	targetKindGroup    = "group"
	targetKindClient   = "client"
	targetKindRole     = "role"
	targetKindResource = "resource"
	targetKindBrand    = "brand"
)

// administrativePolicyDatabase is what the policy reads to resolve the administrative set to rows,
// permissions.AdministrativePermissions's port. Every handler a ceiling guards names it in its own
// port.
type administrativePolicyDatabase interface {
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
}

// administrativeRolePolicyDatabase is what the policy reads to judge a write on a role: the
// administrative set and the permissions stored on the role (#1116 decisions 11 and 12).
type administrativeRolePolicyDatabase interface {
	administrativePolicyDatabase
	GetRolePermissionsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RolePermission, error)
}

// roleAssignmentPolicyDatabase is what the policy reads to judge giving or taking roles on a user,
// group or client: the administrative set and the permissions stored on those roles (#1116
// decisions 11, 12, 15 and 23).
type roleAssignmentPolicyDatabase interface {
	administrativePolicyDatabase
	GetRolePermissionsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RolePermission, error)
}

// administrativeGroupPolicyDatabase is what the policy reads to judge a change of group membership
// or a group's deletion: the administrative set, and what the groups hold directly and through
// their roles.
type administrativeGroupPolicyDatabase interface {
	administrativePolicyDatabase
	GetGroupPermissionsByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupPermission, error)
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	GetRolePermissionsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RolePermission, error)
}

// userGroupsPolicyDatabase is what the policy reads to judge a save of a user's groups: beside
// what the groups hold, the memberships the user has.
type userGroupsPolicyDatabase interface {
	administrativeGroupPolicyDatabase
	GetUserGroupsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserGroup, error)
}

// clientGroupsPolicyDatabase is what the policy reads to judge a save of a client's groups: beside
// what the groups hold, the memberships the client has (#1120 decision 5).
type clientGroupsPolicyDatabase interface {
	administrativeGroupPolicyDatabase
	GetClientGroupsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientGroup, error)
}

// userTargetPolicyDatabase is what the policy reads to judge a write on a user: the administrative
// set, the permissions the user holds directly, through their roles, and through their groups (the
// groups' own permissions and the groups' roles).
type userTargetPolicyDatabase interface {
	administrativeGroupPolicyDatabase
	GetUserGroupsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserGroup, error)
	GetUserPermissionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserPermission, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
}

// usersTargetPolicyDatabase is what the policy reads to judge a batch of users together (such as
// the session owners on one page of GET /clients/{id}/sessions): the administrative set, and the
// direct permissions, roles and groups (plus those groups' permissions and roles) of those users
// (#1127 decision 28).
type usersTargetPolicyDatabase interface {
	administrativeGroupPolicyDatabase
	GetUserGroupsByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserGroup, error)
	GetUserPermissionsByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserPermission, error)
	GetUserRolesByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserRole, error)
}

// groupClientMembersPolicyDatabase is what the client-members scope guard reads to check whether
// a group has any client member (#1120 decisions 6 and 9).
type groupClientMembersPolicyDatabase interface {
	CountGroupClientMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
}

// callerHoldsManage reports whether the request's validated token carries authserver:manage.
func callerHoldsManage(r *http.Request) bool {
	token, ok := reqctx.ValidatedTokenFrom(r.Context())
	return ok && token.HasScope(manageScope)
}

// callerHasAbility reports whether the request's validated token satisfies ability from the shared
// core/abilities table. A request with no validated token fails closed.
func callerHasAbility(r *http.Request, ability abilities.Ability) bool {
	token, ok := reqctx.ValidatedTokenFrom(r.Context())
	if !ok {
		return false
	}
	return abilities.SatisfiedBy(ability, token.HasScope)
}

// callerHasClientsWrite reports whether the request's validated token satisfies clients.write
// (authserver:manage-clients or authserver:manage).
func callerHasClientsWrite(r *http.Request) bool {
	return callerHasAbility(r, abilities.ClientsWrite)
}

// refuseGroupClientMembersScope answers a write on an ordinary group with client members when the
// caller lacks authserver:manage-clients (and authserver:manage): 403 INSUFFICIENT_SCOPE with an
// RFC 6750 / RFC 9449 insufficient_scope challenge naming authserver:manage-clients and a
// localized error_description explaining the client-member requirement (#1120 decision 6).
func refuseGroupClientMembersScope(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", middleware.InsufficientScopeChallenge(r.Context(), groupClientMembersScopeRequiredDescription, manageClientsScope))
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.GroupClientMembersScopeRequired, nil), "INSUFFICIENT_SCOPE", http.StatusForbidden)
}

// errGroupClientMembersScopeRequired carries a client-members scope refusal decided inside a
// transaction under the administrators' lock (#1120 decision 9).
var errGroupClientMembersScopeRequired = errors.New("manage-clients scope required for a group with client members")

// handleGroupClientMembersScopeRequired answers err when it is an in-transaction client-members
// scope refusal, reporting whether it handled it.
func handleGroupClientMembersScopeRequired(w http.ResponseWriter, r *http.Request, err error) bool {
	if !errors.Is(err, errGroupClientMembersScopeRequired) {
		return false
	}
	refuseGroupClientMembersScope(w, r)
	return true
}

// groupClientMembersScopeAllows requires clients.write (authserver:manage-clients or
// authserver:manage) before changing holdings on or deleting a group with client members. It runs
// after the administrative ceilings so an administrative group or grant still answers 403
// MANAGE_SCOPE_REQUIRED. Re-checked inside the transaction under the administrators' lock
// (#1120 decisions 6 and 9).
func groupClientMembersScopeAllows(w http.ResponseWriter, r *http.Request, database groupClientMembersPolicyDatabase, groupID int64) bool {
	if callerHasClientsWrite(r) {
		return true
	}
	count, err := database.CountGroupClientMembers(r.Context(), nil, groupID)
	if err != nil {
		writeInternalServerError(w, r, errs.Wrap(err, "unable to count the group's client members for the scope check"), "group_id", groupID)
		return false
	}
	if count == 0 {
		return true
	}
	refuseGroupClientMembersScope(w, r)
	return false
}

// checkGroupClientMembersScopeTx re-checks on tx, under the administrators' lock, whether groupID
// has any client member (#1120 decision 9). Callers that already satisfy clients.write skip this.
func checkGroupClientMembersScopeTx(ctx context.Context, database groupClientMembersPolicyDatabase, tx *sql.Tx, groupID int64) error {
	count, err := database.CountGroupClientMembers(ctx, tx, groupID)
	if err != nil {
		return errs.Wrap(err, "unable to count the group's client members for the scope check")
	}
	if count == 0 {
		return nil
	}
	return errGroupClientMembersScopeRequired
}

// administratorChangeRefusal is what one refusal records beside the caller and the route.
type administratorChangeRefusal struct {
	ceiling string
	// targetKind and targetID name the user, group, role, client, resource or brand the request acts on.
	// A request with no target, such as a settings write or a brand create, leaves targetKind empty
	// and the record names neither.
	targetKind string
	targetID   int64
	// permissionIDs is the administrative permissions whose change caused a grant refusal, or
	// whose description a target refusal of a resource's permissions save would have changed.
	permissionIDs []int64
	// groupIDs is the administrative groups whose membership change caused a grant refusal, when
	// the target is the user or client moved into or out of them.
	groupIDs []int64
	// roleIDs is the administrative roles that caused a refusal, directly or through a group.
	roleIDs []int64
	// resourceIDs is the resources whose listing on a client's introspection resources caused a
	// grant refusal: the authserver resource, the one listing reserved to authserver:manage.
	resourceIDs []int64
	// fields is the reserved brand content fields a refused brand create or update would have
	// changed, from footer_links, support_contact and custom_css, in that order.
	fields []string
}

// refuseAdministratorChange answers a request the policy refused: one administrator_change_refused
// record, then 403 MANAGE_SCOPE_REQUIRED with an insufficient_scope challenge naming
// authserver:manage. RFC 6750 section 3 requires the challenge whenever the token "does not
// enable access to the protected resource", and section 3.1 defines insufficient_scope as "the
// request requires higher privileges than provided by the access token", answered 403, which MAY
// carry the scope. The code is not the route gate's INSUFFICIENT_SCOPE because the remedy differs:
// there the integration requests the route's scope, here no granular scope will ever do (#402
// decisions 4 and 5).
func refuseAdministratorChange(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger, refusal administratorChangeRefusal) {
	details := map[string]interface{}{
		"logged_in_user": callerSubject(r),
		"method":         r.Method,
		"route":          routePattern(r),
		"ceiling":        refusal.ceiling,
	}
	if refusal.targetKind != "" {
		details["target_kind"] = refusal.targetKind
		details["target_id"] = refusal.targetID
	}
	if refusal.targetKind == targetKindUser {
		details["user_id"] = refusal.targetID
	}
	if refusal.permissionIDs != nil {
		details["permission_ids"] = refusal.permissionIDs
	}
	if refusal.groupIDs != nil {
		details["group_ids"] = refusal.groupIDs
	}
	if refusal.roleIDs != nil {
		details["role_ids"] = refusal.roleIDs
	}
	if refusal.resourceIDs != nil {
		details["resource_ids"] = refusal.resourceIDs
	}
	if refusal.fields != nil {
		details["fields"] = refusal.fields
	}
	auditLogger.Log(r.Context(), audit.EventAdministratorChangeRefused, details)

	w.Header().Set("WWW-Authenticate", middleware.InsufficientScopeChallenge(r.Context(), manageScopeRequiredDescription, manageScope))
	writeJSONError(w, manageScopeRequiredDescription, "MANAGE_SCOPE_REQUIRED", http.StatusForbidden)
}

// errAdministratorChangeRefused carries a ceiling refusal decided inside a transaction, under the
// administrators' lock. Returning it rolls the transaction back, and
// handleAdministratorChangeRefused answers the same 403 MANAGE_SCOPE_REQUIRED and
// administrator_change_refused record as a refusal before the transaction (#1116 decision 15).
type errAdministratorChangeRefused struct {
	refusal administratorChangeRefusal
}

func (e *errAdministratorChangeRefused) Error() string {
	return manageScopeRequiredDescription
}

// handleAdministratorChangeRefused answers err when it is an in-transaction ceiling refusal,
// reporting whether it handled it.
func handleAdministratorChangeRefused(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger, err error) bool {
	var refused *errAdministratorChangeRefused
	if !errors.As(err, &refused) {
		return false
	}
	refuseAdministratorChange(w, r, auditLogger, refused.refusal)
	return true
}

func membershipRefusal(userID int64, groups []administrativeGroup) administratorChangeRefusal {
	causeGroups, causes, causeRoles := refusalCauses(groups)
	return administratorChangeRefusal{
		ceiling:       ceilingGrant,
		targetKind:    targetKindUser,
		targetID:      userID,
		permissionIDs: causes,
		groupIDs:      causeGroups,
		roleIDs:       causeRoles,
	}
}

func clientMembershipRefusal(clientID int64, groups []administrativeGroup) administratorChangeRefusal {
	causeGroups, causes, causeRoles := refusalCauses(groups)
	return administratorChangeRefusal{
		ceiling:       ceilingGrant,
		targetKind:    targetKindClient,
		targetID:      clientID,
		permissionIDs: causes,
		groupIDs:      causeGroups,
		roleIDs:       causeRoles,
	}
}

func groupDeletionRefusal(groupID int64, groups []administrativeGroup) administratorChangeRefusal {
	_, causes, causeRoles := refusalCauses(groups)
	return administratorChangeRefusal{
		ceiling:       ceilingGrant,
		targetKind:    targetKindGroup,
		targetID:      groupID,
		permissionIDs: causes,
		roleIDs:       causeRoles,
	}
}

func userTargetRefusal(userID int64, roleIDs []int64) administratorChangeRefusal {
	return administratorChangeRefusal{
		ceiling:    ceilingTarget,
		targetKind: targetKindUser,
		targetID:   userID,
		roleIDs:    roleIDs,
	}
}

func groupTargetRefusal(groupID int64, groups []administrativeGroup) administratorChangeRefusal {
	_, _, causeRoles := refusalCauses(groups)
	return administratorChangeRefusal{
		ceiling:    ceilingTarget,
		targetKind: targetKindGroup,
		targetID:   groupID,
		roleIDs:    causeRoles,
	}
}

func clientTargetRefusal(clientID int64, roleIDs []int64) administratorChangeRefusal {
	return administratorChangeRefusal{
		ceiling:    ceilingTarget,
		targetKind: targetKindClient,
		targetID:   clientID,
		roleIDs:    roleIDs,
	}
}

func roleTargetRefusal(roleID int64) administratorChangeRefusal {
	return administratorChangeRefusal{
		ceiling:    ceilingTarget,
		targetKind: targetKindRole,
		targetID:   roleID,
	}
}

func roleDeletionRefusal(roleID int64, permissionIDs []int64) administratorChangeRefusal {
	return administratorChangeRefusal{
		ceiling:       ceilingGrant,
		targetKind:    targetKindRole,
		targetID:      roleID,
		permissionIDs: permissionIDs,
	}
}

// administrativeRole is a role containing at least one administrative permission, and those
// permissions each once by id and by identifier.
type administrativeRole struct {
	id            int64
	permissionIDs []int64
	identifiers   []string
}

// administrativeRoles returns which of roleIDs contain an administrative permission, in roleIDs'
// order, each with the administrative permissions it holds. Read on tx, or outside any transaction
// when tx is nil; roles holding no permission read nothing more (#1116 decisions 11, 12 and 23).
func administrativeRoles(ctx context.Context, database roleAssignmentPolicyDatabase, tx *sql.Tx, roleIDs []int64) ([]administrativeRole, error) {
	if len(roleIDs) == 0 {
		return nil, nil
	}
	uniqueRoleIDs := firstOccurrences(roleIDs)
	grants, err := database.GetRolePermissionsByRoleIDs(ctx, tx, uniqueRoleIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the roles' permissions for the administrative policy")
	}
	if len(grants) == 0 {
		return nil, nil
	}
	administrative, err := permissions.AdministrativePermissions(ctx, database, tx)
	if err != nil {
		return nil, err
	}

	held := make(map[int64]*administrativeRole)
	for _, grant := range grants {
		identifier := administrative[grant.PermissionID]
		if identifier == "" {
			continue
		}
		role := held[grant.RoleID]
		if role == nil {
			role = &administrativeRole{id: grant.RoleID}
			held[grant.RoleID] = role
		}
		if !slices.Contains(role.permissionIDs, grant.PermissionID) {
			role.permissionIDs = append(role.permissionIDs, grant.PermissionID)
			role.identifiers = append(role.identifiers, identifier)
		}
	}

	var roles []administrativeRole
	for _, roleID := range uniqueRoleIDs {
		if role := held[roleID]; role != nil {
			roles = append(roles, *role)
		}
	}
	return roles, nil
}

func roleAssignmentRefusal(targetKind string, targetID int64, roles []administrativeRole) administratorChangeRefusal {
	var roleIDs, permissionIDs []int64
	for _, role := range roles {
		roleIDs = append(roleIDs, role.id)
		for _, permissionID := range role.permissionIDs {
			if !slices.Contains(permissionIDs, permissionID) {
				permissionIDs = append(permissionIDs, permissionID)
			}
		}
	}
	return administratorChangeRefusal{
		ceiling:       ceilingGrant,
		targetKind:    targetKind,
		targetID:      targetID,
		permissionIDs: permissionIDs,
		roleIDs:       roleIDs,
	}
}

// roleAssignmentCeilingAllows applies the grant ceiling to giving or taking roles on a holder
// (user, group or client): only authserver:manage gives or takes a role containing an
// administrative permission (#1116 decision 12). Re-checked inside the transaction under the
// administrators' lock (#1116 decision 15).
func roleAssignmentCeilingAllows(w http.ResponseWriter, r *http.Request, database roleAssignmentPolicyDatabase, auditLogger AuditLogger,
	targetKind string, targetID int64, roleIDs []int64) bool {
	if len(roleIDs) == 0 || callerHoldsManage(r) {
		return true
	}
	roles, err := administrativeRoles(r.Context(), database, nil, roleIDs)
	if err != nil {
		writeInternalServerError(w, r, err, "target_kind", targetKind, "target_id", targetID, "role_ids", roleIDs)
		return false
	}
	if len(roles) == 0 {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, roleAssignmentRefusal(targetKind, targetID, roles))
	return false
}

// checkRoleAssignmentCeilingTx re-checks the role assignment grant ceiling on tx, under the
// administrators' lock (#1116 decision 15).
func checkRoleAssignmentCeilingTx(ctx context.Context, database roleAssignmentPolicyDatabase, tx *sql.Tx,
	targetKind string, targetID int64, roleIDs []int64) error {
	if len(roleIDs) == 0 {
		return nil
	}
	roles, err := administrativeRoles(ctx, database, tx, roleIDs)
	if err != nil {
		return err
	}
	if len(roles) == 0 {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: roleAssignmentRefusal(targetKind, targetID, roles)}
}

// holderRolesGrantCeilingAllows applies the grant ceiling to a list save replacing a holder's
// direct roles with wanted over expected. Like userGroupsCeilingAllows, only the removed roles the
// holder actually holds are judged, bounding pre-transaction reads by stored assignments (#1116
// decisions 12 and 16).
func holderRolesGrantCeilingAllows(w http.ResponseWriter, r *http.Request, database roleAssignmentPolicyDatabase, auditLogger AuditLogger,
	targetKind string, targetID int64, wanted, expected []int64, loadStoredRoleIDs func() ([]int64, error)) bool {
	if callerHoldsManage(r) {
		return true
	}
	judged, removed := grantedAndRevoked(wanted, expected)
	if len(removed) > 0 {
		storedIDs, err := loadStoredRoleIDs()
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "unable to read the holder's roles for the administrative policy"), "target_kind", targetKind, "target_id", targetID)
			return false
		}
		held := make(map[int64]bool, len(storedIDs))
		for _, roleID := range storedIDs {
			held[roleID] = true
		}
		for _, roleID := range removed {
			if held[roleID] {
				judged = append(judged, roleID)
			}
		}
	}
	return roleAssignmentCeilingAllows(w, r, database, auditLogger, targetKind, targetID, judged)
}

// recordGroupRoleAssignmentAdminChanges writes, after a committed group role assignment change and
// after its own records, one administrative_permission_changed record per administrative role given
// (change granted) or taken (change revoked), naming the group, the role and the group's member
// counts collected under the administrators' lock (#1116 decision 23, #1120 decision 15).
func recordGroupRoleAssignmentAdminChanges(r *http.Request, auditLogger AuditLogger, groupID int64,
	change string, roles []administrativeRole, userCount, clientCount int) {
	for _, role := range roles {
		auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, map[string]interface{}{
			"change":                 change,
			"target_kind":            targetKindGroup,
			"target_id":              groupID,
			"role_id":                role.id,
			"permission_identifiers": role.identifiers,
			"user_count":             userCount,
			"client_count":           clientCount,
			"logged_in_user":         callerSubject(r),
		})
	}
}

// recordGroupAdministrativePermissionChanges writes, after a committed group permission save and
// after its own records, one administrative_permission_changed record per changed direction
// (granted, revoked), carrying the group's user_count and client_count collected under the
// administrators' lock (#402 decision 6, #1120 decision 15).
func recordGroupAdministrativePermissionChanges(r *http.Request, auditLogger AuditLogger, administrative map[int64]string,
	groupID int64, granted, revoked []int64, userCount, clientCount int) {
	for _, direction := range []struct {
		change        string
		permissionIDs []int64
	}{{changeGranted, granted}, {changeRevoked, revoked}} {
		var identifiers []string
		for _, permissionID := range direction.permissionIDs {
			if identifier := administrative[permissionID]; identifier != "" {
				identifiers = append(identifiers, identifier)
			}
		}
		if len(identifiers) == 0 {
			continue
		}
		auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, map[string]interface{}{
			"change":                 direction.change,
			"target_kind":            targetKindGroup,
			"target_id":              groupID,
			"permission_identifiers": identifiers,
			"user_count":             userCount,
			"client_count":           clientCount,
			"logged_in_user":         callerSubject(r),
		})
	}
}

// recordGroupDeletionAdminChange writes, after deleted_group on a committed administrative group
// deletion, one group-target administrative_permission_changed revocation naming the group's unique
// administrative permission identifiers, any contributing role_ids, and its pre-deletion user and
// client counts collected under the administrators' lock (#1120 decision 15).
func recordGroupDeletionAdminChange(r *http.Request, auditLogger AuditLogger, group administrativeGroup, userCount, clientCount int) {
	details := map[string]interface{}{
		"change":                 changeRevoked,
		"target_kind":            targetKindGroup,
		"target_id":              group.id,
		"permission_identifiers": group.identifiers,
		"user_count":             userCount,
		"client_count":           clientCount,
		"logged_in_user":         callerSubject(r),
	}
	if len(group.roleIDs) > 0 {
		details["role_ids"] = group.roleIDs
	}
	auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, details)
}

// recordRoleAssignmentAdminChanges writes, after a committed role assignment change and after its
// own records, one administrative_permission_changed record per administrative role given (change
// granted) or taken (change revoked), naming the holder and the role (#1116 decision 23).
func recordRoleAssignmentAdminChanges(r *http.Request, auditLogger AuditLogger, targetKind string, targetID int64,
	change string, roles []administrativeRole) {
	for _, role := range roles {
		details := map[string]interface{}{
			"change":                 change,
			"target_kind":            targetKind,
			"target_id":              targetID,
			"role_id":                role.id,
			"permission_identifiers": role.identifiers,
			"logged_in_user":         callerSubject(r),
		}
		if targetKind == targetKindUser {
			details["user_id"] = targetID
		}
		auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, details)
	}
}

// roleCreateGrantCeilingAllows applies the grant ceiling to creating a role with initial
// permissions: only authserver:manage creates a role containing an administrative permission.
// A refused create names no target (target_kind and target_id left empty, as a refused brand
// create does, #1116 decision 12). When allowed, it returns the administrative set so the caller
// can write administrative_permission_changed after commit, or nil when permissionIDs is empty.
func roleCreateGrantCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativePolicyDatabase, auditLogger AuditLogger,
	permissionIDs []int64) (map[int64]string, bool) {
	if len(permissionIDs) == 0 {
		return nil, true
	}
	administrative, err := permissions.AdministrativePermissions(r.Context(), database, nil)
	if err != nil {
		writeInternalServerError(w, r, err)
		return nil, false
	}
	if callerHoldsManage(r) {
		return administrative, true
	}
	var causes []int64
	for _, permissionID := range firstOccurrences(permissionIDs) {
		if administrative[permissionID] != "" {
			causes = append(causes, permissionID)
		}
	}
	if len(causes) == 0 {
		return administrative, true
	}
	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{
		ceiling:       ceilingGrant,
		permissionIDs: causes,
	})
	return nil, false
}

// roleAdministrativePermissionsFromRows filters a role's stored permission rows down to the
// administrative permissions it holds, returning their ids and identifiers once each in row order.
// An empty slice reads nothing more.
func roleAdministrativePermissionsFromRows(ctx context.Context, database administrativePolicyDatabase, tx *sql.Tx,
	rows []record.RolePermission) (permissionIDs []int64, identifiers []string, err error) {
	if len(rows) == 0 {
		return nil, nil, nil
	}
	administrative, err := permissions.AdministrativePermissions(ctx, database, tx)
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		identifier := administrative[row.PermissionID]
		if identifier == "" || slices.Contains(permissionIDs, row.PermissionID) {
			continue
		}
		permissionIDs = append(permissionIDs, row.PermissionID)
		identifiers = append(identifiers, identifier)
	}
	return permissionIDs, identifiers, nil
}

// roleAdministrativePermissions reads a role's stored permissions and returns the ids of the
// administrative permissions it holds.
func roleAdministrativePermissions(ctx context.Context, database administrativeRolePolicyDatabase, tx *sql.Tx,
	roleID int64) ([]int64, error) {
	rows, err := database.GetRolePermissionsByRoleID(ctx, tx, roleID)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the role's permissions for the administrative policy")
	}
	permissionIDs, _, err := roleAdministrativePermissionsFromRows(ctx, database, tx, rows)
	return permissionIDs, err
}

// callerCanChangeRole reports whether the administrative policy lets r's caller change or delete
// roleID, returning the administrative permission IDs it holds when false. roleTargetCeilingAllows,
// roleDeletionCeilingAllows and GET /roles/{id}'s callerCan.change all call this predicate so the
// write ceilings and the read cannot disagree (#1131 decision 9).
func callerCanChangeRole(r *http.Request, database administrativeRolePolicyDatabase, roleID int64) (allowed bool, adminPermIDs []int64, err error) {
	if callerHoldsManage(r) {
		return true, nil, nil
	}
	adminPermIDs, err = roleAdministrativePermissions(r.Context(), database, nil, roleID)
	if err != nil {
		return false, nil, err
	}
	return len(adminPermIDs) == 0, adminPermIDs, nil
}

// roleCallerCan builds GET /roles/{id}'s callerCan object from the role ceiling predicate (#1131
// decision 9, assumption 5).
func roleCallerCan(r *http.Request, database administrativeRolePolicyDatabase, roleID int64) (api.RoleCallerCanResponse, error) {
	change, _, err := callerCanChangeRole(r, database, roleID)
	if err != nil {
		return api.RoleCallerCanResponse{}, err
	}
	return api.RoleCallerCanResponse{Change: change}, nil
}

type roleListDecision struct {
	callerCan                  api.RoleCallerCanResponse
	eligibleForNewUserDefaults bool
}

// rolesListDecisions builds callerCan.change and eligibleForNewUserDefaults for a batch of roles
// together, agreeing with roleCallerCan for every role while reading role permissions once for the
// whole list. An authserver:manage caller still gets Change: true for every role, while
// eligibleForNewUserDefaults reflects the administrative policy for every caller (#1127 D1, #1122
// decision 12).
func rolesListDecisions(r *http.Request, database roleAssignmentPolicyDatabase, roleIDs []int64) (map[int64]roleListDecision, error) {
	uniqueRoleIDs := firstOccurrences(roleIDs)
	result := make(map[int64]roleListDecision, len(uniqueRoleIDs))
	if len(uniqueRoleIDs) == 0 {
		return result, nil
	}
	adminRoles, err := administrativeRoles(r.Context(), database, nil, uniqueRoleIDs)
	if err != nil {
		return nil, err
	}
	isAdmin := make(map[int64]bool, len(adminRoles))
	for _, role := range adminRoles {
		isAdmin[role.id] = true
	}
	isFullAdmin := callerHoldsManage(r)
	for _, roleID := range uniqueRoleIDs {
		eligible := !isAdmin[roleID]
		result[roleID] = roleListDecision{
			callerCan:                  api.RoleCallerCanResponse{Change: isFullAdmin || eligible},
			eligibleForNewUserDefaults: eligible,
		}
	}
	return result, nil
}

// roleTargetCeilingAllows applies the target ceiling to a write on an existing role: only
// authserver:manage changes a role containing an administrative permission (its identifier,
// description or ordinary permissions, #1116 decision 12).
func roleTargetCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativeRolePolicyDatabase, auditLogger AuditLogger,
	roleID int64) bool {
	allowed, _, err := callerCanChangeRole(r, database, roleID)
	if err != nil {
		writeInternalServerError(w, r, err, "role_id", roleID)
		return false
	}
	if allowed {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, roleTargetRefusal(roleID))
	return false
}

// checkRoleTargetCeilingTx re-checks the role target ceiling on tx, under the administrators' lock
// (#1116 decision 15).
func checkRoleTargetCeilingTx(ctx context.Context, database administrativeRolePolicyDatabase, tx *sql.Tx, roleID int64) error {
	adminPermIDs, err := roleAdministrativePermissions(ctx, database, tx, roleID)
	if err != nil {
		return err
	}
	if len(adminPermIDs) == 0 {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: roleTargetRefusal(roleID)}
}

// roleDeletionCeilingAllows applies the grant ceiling to deleting a role: only authserver:manage
// deletes a role containing an administrative permission (#1116 decision 12).
func roleDeletionCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativeRolePolicyDatabase, auditLogger AuditLogger,
	roleID int64) bool {
	allowed, adminPermIDs, err := callerCanChangeRole(r, database, roleID)
	if err != nil {
		writeInternalServerError(w, r, err, "role_id", roleID)
		return false
	}
	if allowed {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, roleDeletionRefusal(roleID, adminPermIDs))
	return false
}

// containsAnyAdministrative reports whether any id in permissionIDs is in the administrative set.
func containsAnyAdministrative(permissionIDs []int64, administrative map[int64]string) bool {
	for _, permissionID := range permissionIDs {
		if administrative[permissionID] != "" {
			return true
		}
	}
	return false
}

// recordRoleAdministrativePermissionIdentifiers writes one administrative_permission_changed record
// for a role, naming the administrative permission identifiers and the role's direct holder counts
// (#1116 decision 23).
func recordRoleAdministrativePermissionIdentifiers(r *http.Request, auditLogger AuditLogger, change string,
	roleID int64, identifiers []string, counts record.RoleHolderCounts) {
	if len(identifiers) == 0 {
		return
	}
	auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, map[string]interface{}{
		"change":                 change,
		"target_kind":            targetKindRole,
		"target_id":              roleID,
		"permission_identifiers": identifiers,
		"user_count":             counts.UserCount,
		"group_count":            counts.GroupCount,
		"client_count":           counts.ClientCount,
		"logged_in_user":         callerSubject(r),
	})
}

// recordRoleAdministrativePermissionChanges writes, after a committed role create or permissions
// save and after its own records, one administrative_permission_changed record per direction
// (granted, revoked) that changed administrative permissions (#1116 decision 23).
func recordRoleAdministrativePermissionChanges(r *http.Request, auditLogger AuditLogger, administrative map[int64]string,
	roleID int64, granted, revoked []int64, counts record.RoleHolderCounts) {
	for _, direction := range []struct {
		change        string
		permissionIDs []int64
	}{{changeGranted, granted}, {changeRevoked, revoked}} {
		var identifiers []string
		for _, permissionID := range direction.permissionIDs {
			if identifier := administrative[permissionID]; identifier != "" {
				identifiers = append(identifiers, identifier)
			}
		}
		recordRoleAdministrativePermissionIdentifiers(r, auditLogger, direction.change, roleID, identifiers, counts)
	}
}

// routePattern is the route the request was answered by, in chi's spelling, such as
// /api/v1/admin/users/{id}/permissions, never the path: the path carries ids and a route is what an
// operator filters on, and audit rows written before and after #462 name a route one way (#462
// decision 5). A request that reached no route reads "".
func routePattern(r *http.Request) string {
	return routing.RouteName(r)
}

// grantCeilingAllows applies the grant ceiling to a save replacing a target's permission grants:
// it reports whether the save may go on, and when it may not it has answered the request. When it
// may, it hands back the administrative set, which the save's administrative_permission_changed
// records are written from once it commits, or nil for a save that changes nothing.
//
// The save is judged on what it changes, the permissions in wanted and not in expected and those
// in expected and not in wanted. That is exactly what the save commits or nothing: the save's
// transaction refuses with 409 unless the stored grants are expected as a set, and repairing a
// stored duplicate grants and revokes nothing. A save changing nothing reads nothing here. An
// authserver:manage caller, whose token already carries every authority a grant confers, is never
// refused, but the set is read for it too, before the transaction, so that a change is never
// committed without knowing which records it owes (#402 decision 6).
func grantCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativePolicyDatabase, auditLogger AuditLogger,
	targetKind string, targetID int64, wanted, expected []int64) (map[int64]string, bool) {
	changed := grantChange(wanted, expected)
	if len(changed) == 0 {
		return nil, true
	}

	administrative, err := permissions.AdministrativePermissions(r.Context(), database, nil)
	if err != nil {
		writeInternalServerError(w, r, err, "target_kind", targetKind, "target_id", targetID)
		return nil, false
	}
	if callerHoldsManage(r) {
		return administrative, true
	}
	var causes []int64
	for _, permissionID := range changed {
		if administrative[permissionID] != "" {
			causes = append(causes, permissionID)
		}
	}
	if len(causes) == 0 {
		return administrative, true
	}

	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{
		ceiling:       ceilingGrant,
		targetKind:    targetKind,
		targetID:      targetID,
		permissionIDs: causes,
	})
	return nil, false
}

// The change an administrative_permission_changed record names.
const (
	changeGranted = "granted"
	changeRevoked = "revoked"
)

// recordAdministrativePermissionChanges writes, after a committed permission save and after its own
// records, one administrative_permission_changed record for the administrative permissions it
// granted and one for those it revoked, each only when there are any. administrative is the set
// grantCeilingAllows handed back.
func recordAdministrativePermissionChanges(r *http.Request, auditLogger AuditLogger, administrative map[int64]string,
	targetKind string, targetID int64, granted, revoked []int64) {
	for _, direction := range []struct {
		change        string
		permissionIDs []int64
	}{{changeGranted, granted}, {changeRevoked, revoked}} {
		var identifiers []string
		for _, permissionID := range direction.permissionIDs {
			if identifier := administrative[permissionID]; identifier != "" {
				identifiers = append(identifiers, identifier)
			}
		}
		if len(identifiers) == 0 {
			continue
		}
		details := map[string]interface{}{
			"change":                 direction.change,
			"target_kind":            targetKind,
			"target_id":              targetID,
			"permission_identifiers": identifiers,
			"logged_in_user":         callerSubject(r),
		}
		if targetKind == targetKindUser {
			details["user_id"] = targetID
		}
		auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, details)
	}
}

// grantChange is the permissions a save of wanted over expected grants, in wanted's order, then
// those it revokes, in expected's order, each once.
func grantChange(wanted, expected []int64) []int64 {
	granted, revoked := grantedAndRevoked(wanted, expected)
	return append(granted, revoked...)
}

// grantedAndRevoked is the keys a save of wanted over expected adds, in wanted's order, and those
// it removes, in expected's order, each once.
func grantedAndRevoked(wanted, expected []int64) (granted, revoked []int64) {
	inExpected := make(map[int64]bool, len(expected))
	for _, id := range expected {
		inExpected[id] = true
	}
	inWanted := make(map[int64]bool, len(wanted))
	for _, id := range wanted {
		inWanted[id] = true
	}

	for _, id := range firstOccurrences(wanted) {
		if !inExpected[id] {
			granted = append(granted, id)
		}
	}
	for _, id := range firstOccurrences(expected) {
		if !inWanted[id] {
			revoked = append(revoked, id)
		}
	}
	return granted, revoked
}

// administrativeGroup is a group holding at least one administrative permission, directly or
// through any of its roles, and the administrative permissions it holds, each once, by id and by
// identifier, plus the roles that give any of them.
type administrativeGroup struct {
	id            int64
	permissionIDs []int64
	identifiers   []string
	roleIDs       []int64
}

// administrativeGroups is which of groupIDs hold an administrative permission, directly or through
// any of their roles, in groupIDs' order, each with what it holds of the administrative set and
// which roles give any of it. Read on tx, or outside any transaction when tx is nil; a set of
// groups holding no permission by any route reads nothing more.
func administrativeGroups(ctx context.Context, database administrativeGroupPolicyDatabase, tx *sql.Tx, groupIDs []int64) ([]administrativeGroup, error) {
	grants, err := database.GetGroupPermissionsByGroupIDs(ctx, tx, groupIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the groups' permissions for the administrative policy")
	}
	groupRoles, err := database.GetGroupRolesByGroupIDs(ctx, tx, groupIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the groups' roles for the administrative policy")
	}
	var roleGrants []record.RolePermission
	if len(groupRoles) > 0 {
		roleIDs := make([]int64, 0, len(groupRoles))
		for _, gr := range groupRoles {
			roleIDs = append(roleIDs, gr.RoleID)
		}
		roleGrants, err = database.GetRolePermissionsByRoleIDs(ctx, tx, firstOccurrences(roleIDs))
		if err != nil {
			return nil, errs.Wrap(err, "unable to read the groups' roles' permissions for the administrative policy")
		}
	}
	if len(grants) == 0 && len(roleGrants) == 0 {
		return nil, nil
	}
	administrative, err := permissions.AdministrativePermissions(ctx, database, tx)
	if err != nil {
		return nil, err
	}

	held := make(map[int64]*administrativeGroup)
	recordGrant := func(groupID, permissionID int64, identifier string, roleID int64) {
		group := held[groupID]
		if group == nil {
			group = &administrativeGroup{id: groupID}
			held[groupID] = group
		}
		if !slices.Contains(group.permissionIDs, permissionID) {
			group.permissionIDs = append(group.permissionIDs, permissionID)
			group.identifiers = append(group.identifiers, identifier)
		}
		if roleID != 0 && !slices.Contains(group.roleIDs, roleID) {
			group.roleIDs = append(group.roleIDs, roleID)
		}
	}

	for _, grant := range grants {
		if identifier := administrative[grant.PermissionID]; identifier != "" {
			recordGrant(grant.GroupID, grant.PermissionID, identifier, 0)
		}
	}
	if len(roleGrants) > 0 {
		permsByRole := make(map[int64][]int64)
		for _, rg := range roleGrants {
			permsByRole[rg.RoleID] = append(permsByRole[rg.RoleID], rg.PermissionID)
		}
		for _, gr := range groupRoles {
			for _, permissionID := range permsByRole[gr.RoleID] {
				if identifier := administrative[permissionID]; identifier != "" {
					recordGrant(gr.GroupID, permissionID, identifier, gr.RoleID)
				}
			}
		}
	}

	var groups []administrativeGroup
	for _, groupID := range firstOccurrences(groupIDs) {
		if group := held[groupID]; group != nil {
			groups = append(groups, *group)
		}
	}
	return groups, nil
}

// refusalCauses is the ids of groups, the administrative permissions they hold, and the roles that
// gave any of them, each once, group by group, as a grant refusal names them.
func refusalCauses(groups []administrativeGroup) (groupIDs, permissionIDs, roleIDs []int64) {
	for _, group := range groups {
		groupIDs = append(groupIDs, group.id)
		for _, permissionID := range group.permissionIDs {
			if !slices.Contains(permissionIDs, permissionID) {
				permissionIDs = append(permissionIDs, permissionID)
			}
		}
		for _, roleID := range group.roleIDs {
			if !slices.Contains(roleIDs, roleID) {
				roleIDs = append(roleIDs, roleID)
			}
		}
	}
	return groupIDs, permissionIDs, roleIDs
}

// recordMembershipChanges writes, after a committed change of a user's memberships and after its
// own records, one administrative_permission_changed record per administrative group the user
// joined (change granted) or left (change revoked), naming what the group holds of the set and,
// where the group gives it through roles, those roles (#1116 decision 23).
func recordMembershipChanges(r *http.Request, auditLogger AuditLogger, userID int64, change string, groups []administrativeGroup) {
	for _, group := range groups {
		details := map[string]interface{}{
			"change":                 change,
			"target_kind":            targetKindUser,
			"target_id":              userID,
			"user_id":                userID,
			"group_id":               group.id,
			"permission_identifiers": group.identifiers,
			"logged_in_user":         callerSubject(r),
		}
		if len(group.roleIDs) > 0 {
			details["role_ids"] = group.roleIDs
		}
		auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, details)
	}
}

// recordClientMembershipChanges writes, after a committed change of a client's memberships and
// after its own records, one administrative_permission_changed record per administrative group the
// client joined (change granted) or left (change revoked), naming the client target, the group,
// what the group holds of the set and, where the group gives it through roles, those roles (#1120
// decision 15).
func recordClientMembershipChanges(r *http.Request, auditLogger AuditLogger, clientID int64, change string, groups []administrativeGroup) {
	for _, group := range groups {
		details := map[string]interface{}{
			"change":                 change,
			"target_kind":            targetKindClient,
			"target_id":              clientID,
			"group_id":               group.id,
			"permission_identifiers": group.identifiers,
			"logged_in_user":         callerSubject(r),
		}
		if len(group.roleIDs) > 0 {
			details["role_ids"] = group.roleIDs
		}
		auditLogger.Log(r.Context(), audit.EventAdministrativePermissionChanged, details)
	}
}

// membershipCeilingAllows applies the grant ceiling to moving a user into or out of groups: joining
// a group that holds an administrative permission (directly or through a role) grants it, and
// leaving one revokes it. groupIDs is the groups the request joins or leaves. It reports whether
// the change may go on, and when it may not it has answered the request. An authserver:manage
// caller reads nothing here; each membership write reads what the changed groups hold inside its
// transaction under the administrators' lock so administrative_permission_changed reflects what
// committed (#402 decision 6, #1116 decisions 11, 12, 15 and 23).
func membershipCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativeGroupPolicyDatabase, auditLogger AuditLogger,
	userID int64, groupIDs []int64) bool {
	if len(groupIDs) == 0 || callerHoldsManage(r) {
		return true
	}

	groups, err := administrativeGroups(r.Context(), database, nil, groupIDs)
	if err != nil {
		writeInternalServerError(w, r, err, "user_id", userID, "group_ids", groupIDs)
		return false
	}
	if len(groups) == 0 {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, membershipRefusal(userID, groups))
	return false
}

// checkMembershipCeilingTx re-checks the membership grant ceiling on tx, under the administrators'
// lock, returning *errAdministratorChangeRefused when any of groupIDs holds an administrative
// permission directly or through a role (#1116 decision 15).
func checkMembershipCeilingTx(ctx context.Context, database administrativeGroupPolicyDatabase, tx *sql.Tx,
	userID int64, groupIDs []int64) error {
	if len(groupIDs) == 0 {
		return nil
	}
	groups, err := administrativeGroups(ctx, database, tx, groupIDs)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: membershipRefusal(userID, groups)}
}

// userGroupsCeilingAllows applies the grant ceiling to a save replacing a user's groups with wanted
// over the loaded expected. Like a permission save it is judged on what it changes: the groups it
// joins, wanted and not expected, which is exactly what it adds if it commits, and the groups it
// leaves, expected and not wanted. The save's transaction refuses with 409 unless the stored
// memberships are expected as a set, so a group the user does not belong to is left by nothing
// that commits. Only the groups left that the user belongs to are judged, which bounds what the
// policy reads by the user's memberships rather than by the length of the loaded list.
func userGroupsCeilingAllows(w http.ResponseWriter, r *http.Request, database userGroupsPolicyDatabase, auditLogger AuditLogger,
	userID int64, wanted, expected []int64) bool {
	if callerHoldsManage(r) {
		return true
	}

	judged, left := grantedAndRevoked(wanted, expected)
	if len(left) > 0 {
		stored, err := database.GetUserGroupsByUserID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "unable to read the user's groups for the administrative policy"), "user_id", userID)
			return false
		}
		belongs := make(map[int64]bool, len(stored))
		for _, membership := range stored {
			belongs[membership.GroupID] = true
		}
		for _, groupID := range left {
			if belongs[groupID] {
				judged = append(judged, groupID)
			}
		}
	}

	return membershipCeilingAllows(w, r, database, auditLogger, userID, judged)
}

// clientMembershipCeilingAllows applies the grant ceiling to moving a client into or out of groups:
// joining a group that holds an administrative permission (directly or through a role) grants it,
// and leaving one revokes it (#1120 decision 5). Re-checked inside the transaction under
// AcquireManagePermissionRow (#1120 decision 9).
func clientMembershipCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativeGroupPolicyDatabase, auditLogger AuditLogger,
	clientID int64, groupIDs []int64) bool {
	if len(groupIDs) == 0 || callerHoldsManage(r) {
		return true
	}

	groups, err := administrativeGroups(r.Context(), database, nil, groupIDs)
	if err != nil {
		writeInternalServerError(w, r, err, "client_id", clientID, "group_ids", groupIDs)
		return false
	}
	if len(groups) == 0 {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, clientMembershipRefusal(clientID, groups))
	return false
}

// checkClientMembershipCeilingTx re-checks the client membership grant ceiling on tx, under the
// administrators' lock, returning *errAdministratorChangeRefused when any of groupIDs holds an
// administrative permission directly or through a role (#1120 decisions 5 and 9).
func checkClientMembershipCeilingTx(ctx context.Context, database administrativeGroupPolicyDatabase, tx *sql.Tx,
	clientID int64, groupIDs []int64) error {
	if len(groupIDs) == 0 {
		return nil
	}
	groups, err := administrativeGroups(ctx, database, tx, groupIDs)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: clientMembershipRefusal(clientID, groups)}
}

// clientGroupsCeilingAllows applies the grant ceiling to a save replacing a client's groups with
// wanted over expected: the groups it joins and the groups it leaves that the client actually
// belongs to (#1120 decision 5).
func clientGroupsCeilingAllows(w http.ResponseWriter, r *http.Request, database clientGroupsPolicyDatabase, auditLogger AuditLogger,
	clientID int64, wanted, expected []int64) bool {
	if callerHoldsManage(r) {
		return true
	}

	judged, left := grantedAndRevoked(wanted, expected)
	if len(left) > 0 {
		stored, err := database.GetClientGroupsByClientID(r.Context(), nil, clientID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "unable to read the client's groups for the administrative policy"), "client_id", clientID)
			return false
		}
		belongs := make(map[int64]bool, len(stored))
		for _, membership := range stored {
			belongs[membership.GroupID] = true
		}
		for _, groupID := range left {
			if belongs[groupID] {
				judged = append(judged, groupID)
			}
		}
	}

	return clientMembershipCeilingAllows(w, r, database, auditLogger, clientID, judged)
}

// callerCanChangeGroup reports whether the administrative policy lets r's caller change or delete
// groupID, returning the group's administrative record when false. groupTargetCeilingAllows,
// groupDeletionCeilingAllows and GET /groups/{id}'s callerCan.change all call this predicate so the
// write ceilings and the read cannot disagree (#1131 decision 9).
func callerCanChangeGroup(r *http.Request, database administrativeGroupPolicyDatabase, groupID int64) (allowed bool, groups []administrativeGroup, err error) {
	if callerHoldsManage(r) {
		return true, nil, nil
	}
	groups, err = administrativeGroups(r.Context(), database, nil, []int64{groupID})
	if err != nil {
		return false, nil, err
	}
	return len(groups) == 0, groups, nil
}

// buildGroupCallerCan computes the three distinct actions on a group from its administrative gate
// (change) and client member count (#1120 decision 11).
//   - change keeps the administrative target ceiling alone (settings, attributes and user moves).
//   - changeHoldings requires groups.access.write, the administrative gate, and clients.write when
//     any client belongs to the group.
//   - delete requires groups.write, the administrative gate, and clients.write when any client
//     belongs to the group.
func buildGroupCallerCan(r *http.Request, change bool, clientCount int) api.GroupCallerCanResponse {
	canClients := clientCount == 0 || callerHasClientsWrite(r)
	return api.GroupCallerCanResponse{
		Change:         change,
		ChangeHoldings: change && canClients && callerHasAbility(r, abilities.GroupsAccessWrite),
		Delete:         change && canClients && callerHasAbility(r, abilities.GroupsWrite),
	}
}

// groupCallerCan builds GET /groups/{id}'s callerCan object from the group write predicates (#1131
// decision 9, assumption 5, #1120 decision 11).
func groupCallerCan(r *http.Request, database administrativeGroupPolicyDatabase, groupID int64, clientCount int) (api.GroupCallerCanResponse, error) {
	change, _, err := callerCanChangeGroup(r, database, groupID)
	if err != nil {
		return api.GroupCallerCanResponse{}, err
	}
	return buildGroupCallerCan(r, change, clientCount), nil
}

// groupHoldingsCallerCan builds GET /groups/{id}/holdings's single client-membership decision from
// the shared group administrative ceiling predicate (#1120 decision 10).
func groupHoldingsCallerCan(r *http.Request, database administrativeGroupPolicyDatabase, groupID int64) (api.GroupHoldingsCallerCanResponse, error) {
	change, _, err := callerCanChangeGroup(r, database, groupID)
	if err != nil {
		return api.GroupHoldingsCallerCanResponse{}, err
	}
	return api.GroupHoldingsCallerCanResponse{ChangeClientMembers: change}, nil
}

type groupListDecision struct {
	callerCan                  api.GroupCallerCanResponse
	eligibleForNewUserDefaults bool
}

// groupsListDecisions builds callerCan and eligibleForNewUserDefaults for a batch of groups
// together, agreeing with groupCallerCan for every group while reading group permissions and roles
// once for the whole list. An authserver:manage caller still gets all callerCan actions true for
// every group, while eligibleForNewUserDefaults reflects the administrative policy for every caller
// independently of client membership (#1127 D1, #1120 decision 11, #1122 decision 12).
func groupsListDecisions(r *http.Request, database administrativeGroupPolicyDatabase, groupIDs []int64, clientCounts map[int64]int) (map[int64]groupListDecision, error) {
	uniqueGroupIDs := firstOccurrences(groupIDs)
	result := make(map[int64]groupListDecision, len(uniqueGroupIDs))
	if len(uniqueGroupIDs) == 0 {
		return result, nil
	}
	adminGroups, err := administrativeGroups(r.Context(), database, nil, uniqueGroupIDs)
	if err != nil {
		return nil, err
	}
	isAdmin := make(map[int64]bool, len(adminGroups))
	for _, group := range adminGroups {
		isAdmin[group.id] = true
	}
	isFullAdmin := callerHoldsManage(r)
	for _, groupID := range uniqueGroupIDs {
		eligible := !isAdmin[groupID]
		result[groupID] = groupListDecision{
			callerCan:                  buildGroupCallerCan(r, isFullAdmin || eligible, clientCounts[groupID]),
			eligibleForNewUserDefaults: eligible,
		}
	}
	return result, nil
}

// groupDeletionCeilingAllows applies the grant ceiling to deleting a group: deleting a group that
// holds an administrative permission revokes it from every member at once. It reports whether the
// deletion may go on, and when it may not it has answered the request. An authserver:manage caller
// reads nothing here.
func groupDeletionCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativeGroupPolicyDatabase, auditLogger AuditLogger,
	groupID int64) bool {
	allowed, groups, err := callerCanChangeGroup(r, database, groupID)
	if err != nil {
		writeInternalServerError(w, r, err, "group_id", groupID)
		return false
	}
	if allowed {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, groupDeletionRefusal(groupID, groups))
	return false
}

// checkGroupDeletionCeilingTx re-checks the group deletion grant ceiling on tx, under the
// administrators' lock, returning *errAdministratorChangeRefused when the group holds an
// administrative permission directly or through a role (#1116 decision 15).
func checkGroupDeletionCeilingTx(ctx context.Context, database administrativeGroupPolicyDatabase, tx *sql.Tx, groupID int64) error {
	groups, err := administrativeGroups(ctx, database, tx, []int64{groupID})
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: groupDeletionRefusal(groupID, groups)}
}

// settingsCeilingAllows applies the settings ceiling to a write of the email or the audit-log
// settings. The email settings decide where every reset link and verification code goes, so a
// token that may point SMTP at a server it controls may sign in as any administrator; the audit-log
// settings can switch off the record every other refusal rests on, for every token and not only the
// caller's. Both are reserved to authserver:manage, and so is saving or resetting an email template:
// whoever writes the password reset email can put a second link in the mail every administrator
// receives from the server they trust, so what mail says is reserved as where it goes is (#818
// decision 9). It reports whether the write may go on, and when it may not it has answered the
// request. The ceiling reads nothing: the route is the whole of what it judges (#402 decision 7).
func settingsCeilingAllows(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger) bool {
	if callerHoldsManage(r) {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{ceiling: ceilingSettings})
	return false
}

// backchannelLogoutURIChangeReserved reports whether a save storing wanted over stored sets or
// changes a client's back-channel logout URI, which is authserver:manage's alone: anything but
// clearing it or carrying the stored one back unchanged (#784 decision 15).
func backchannelLogoutURIChangeReserved(stored, wanted string) bool {
	return wanted != "" && wanted != stored
}

// callerCanSetBackchannelLogoutURI reports whether the administrative policy lets r's caller set or
// change a client's back-channel logout URI. Both backchannelLogoutURICeilingAllows and GET
// /clients/{id}'s callerCan.setBackchannelLogoutUri call this predicate (#1131 decision 9).
func callerCanSetBackchannelLogoutURI(r *http.Request) bool {
	return callerHoldsManage(r)
}

// backchannelLogoutURICeilingAllows applies the back-channel logout URI ceiling to a save of a
// client's back-channel logout settings that stores wanted. A URI an administrator registers is
// trusted to reach any address, so whoever sets one points the auth server's own requests into its
// network, a reach authserver:manage-clients has nowhere else; it is reserved to authserver:manage,
// as the SMTP host is. Clearing the URI, or changing the session-required flag alone, is not. It
// reports whether the save may go on, and when it may not it has answered the request. It reads
// nothing: the client as read is what it judges, and the save holds the same comparison again under
// the client's row (#784 decision 15).
func backchannelLogoutURICeilingAllows(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger,
	client *record.Client, wanted string) bool {
	if callerCanSetBackchannelLogoutURI(r) || !backchannelLogoutURIChangeReserved(client.BackchannelLogoutURI, wanted) {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{
		ceiling:    ceilingBackchannelLogoutURI,
		targetKind: targetKindClient,
		targetID:   client.ID,
	})
	return false
}

// The reserved brand content fields named in a brand_content refusal, in canonical order (#946
// decisions 1 and 3).
const (
	brandContentFieldFooterLinks    = "footer_links"
	brandContentFieldSupportContact = "support_contact"
	brandContentFieldCustomCSS      = "custom_css"
)

// brandFooterLinksEqual reports whether two stored footer-link slices are identical in order,
// URLs, fallback labels and per-language labels. Nil and empty slices or maps are equal.
func brandFooterLinksEqual(a, b record.BrandFooterLinks) bool {
	return slices.EqualFunc(a, b, func(x, y record.BrandFooterLink) bool {
		return x.URL == y.URL && x.Label == y.Label && maps.Equal(x.Labels, y.Labels)
	})
}

// brandContentChanges returns which of a brand's reserved content fields wanted would change from
// stored, in canonical order: footer_links, support_contact, custom_css. Both records hold values
// as stored, after trimming and normalising; stored is nil on a create, where any non-empty field
// counts as changed (#946 decisions 1 and 3).
func brandContentChanges(stored, wanted *record.Brand) []string {
	var oldLinks record.BrandFooterLinks
	var oldEmail, oldURL, oldPhone, oldCSS string
	if stored != nil {
		oldLinks = stored.FooterLinks
		oldEmail = stored.SupportEmail
		oldURL = stored.SupportURL
		oldPhone = stored.SupportPhone
		oldCSS = stored.CustomCSS
	}
	var changed []string
	if !brandFooterLinksEqual(oldLinks, wanted.FooterLinks) {
		changed = append(changed, brandContentFieldFooterLinks)
	}
	if oldEmail != wanted.SupportEmail || oldURL != wanted.SupportURL || oldPhone != wanted.SupportPhone {
		changed = append(changed, brandContentFieldSupportContact)
	}
	if oldCSS != wanted.CustomCSS {
		changed = append(changed, brandContentFieldCustomCSS)
	}
	return changed
}

// callerCanChangeBrandContent reports whether the administrative policy lets r's caller set, change
// or clear a brand's footer links, support contact or custom CSS. Both brandContentCeilingAllows
// and GET /brands/{id}'s callerCan.changeContent call this predicate (#1131 decision 9).
func callerCanChangeBrandContent(r *http.Request) bool {
	return callerHoldsManage(r)
}

// brandCallerCan builds GET /brands/{id}'s callerCan object from the brand content ceiling
// predicate (#1131 decision 9, assumption 5).
func brandCallerCan(r *http.Request) api.BrandCallerCanResponse {
	return api.BrandCallerCanResponse{
		ChangeContent: callerCanChangeBrandContent(r),
	}
}

// brandContentCeilingAllows applies the brand content ceiling to a brand create (stored == nil,
// brandID == 0) or update (stored != nil, brandID == stored.ID): only authserver:manage sets,
// changes or clears a brand's footer links, support contact or custom CSS. It reports whether the
// write may go on, and when it may not it has answered the request: ceiling brand_content,
// target_kind brand and target_id on an update (brandID > 0) and neither on a create
// (brandID == 0), and fields naming the reserved fields that differed, never the refused content.
// On an update the save runs brandContentChanges once more under GetBrandByIDForUpdate (#946
// decisions 1 and 3).
func brandContentCeilingAllows(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger,
	brandID int64, stored, wanted *record.Brand) bool {
	if callerCanChangeBrandContent(r) {
		return true
	}
	changed := brandContentChanges(stored, wanted)
	if len(changed) == 0 {
		return true
	}
	refusal := administratorChangeRefusal{
		ceiling: ceilingBrandContent,
		fields:  changed,
	}
	if brandID > 0 {
		refusal.targetKind = targetKindBrand
		refusal.targetID = brandID
	}
	refuseAdministratorChange(w, r, auditLogger, refusal)
	return false
}

// userAdministrativeStatus reports whether the user holds an administrative permission, directly,
// through any of their roles, or through any of their groups (the groups' own permissions or the
// groups' roles), together with the ids of the administrative roles they hold directly or through
// their groups. Read on tx, or outside any transaction when tx is nil; a user holding no
// permission by any route reads nothing more.
func userAdministrativeStatus(ctx context.Context, database userTargetPolicyDatabase, tx *sql.Tx, userID int64) (bool, []int64, error) {
	direct, err := database.GetUserPermissionsByUserID(ctx, tx, userID)
	if err != nil {
		return false, nil, errs.Wrap(err, "unable to read the user's permissions for the administrative policy")
	}
	userRoles, err := database.GetUserRolesByUserID(ctx, tx, userID)
	if err != nil {
		return false, nil, errs.Wrap(err, "unable to read the user's roles for the administrative policy")
	}
	memberships, err := database.GetUserGroupsByUserID(ctx, tx, userID)
	if err != nil {
		return false, nil, errs.Wrap(err, "unable to read the user's groups for the administrative policy")
	}
	nonRoleHeld := make([]int64, 0, len(direct))
	for _, grant := range direct {
		nonRoleHeld = append(nonRoleHeld, grant.PermissionID)
	}
	roleIDs := make([]int64, 0, len(userRoles))
	for _, ur := range userRoles {
		roleIDs = append(roleIDs, ur.RoleID)
	}
	if len(memberships) > 0 {
		groupIDs := make([]int64, 0, len(memberships))
		for _, membership := range memberships {
			groupIDs = append(groupIDs, membership.GroupID)
		}
		grants, groupErr := database.GetGroupPermissionsByGroupIDs(ctx, tx, groupIDs)
		if groupErr != nil {
			return false, nil, errs.Wrap(groupErr, "unable to read the user's groups' permissions for the administrative policy")
		}
		for _, grant := range grants {
			nonRoleHeld = append(nonRoleHeld, grant.PermissionID)
		}
		groupRoles, groupRoleErr := database.GetGroupRolesByGroupIDs(ctx, tx, groupIDs)
		if groupRoleErr != nil {
			return false, nil, errs.Wrap(groupRoleErr, "unable to read the user's groups' roles for the administrative policy")
		}
		for _, gr := range groupRoles {
			roleIDs = append(roleIDs, gr.RoleID)
		}
	}
	uniqueRoleIDs := firstOccurrences(roleIDs)
	var roleGrants []record.RolePermission
	if len(uniqueRoleIDs) > 0 {
		var roleErr error
		roleGrants, roleErr = database.GetRolePermissionsByRoleIDs(ctx, tx, uniqueRoleIDs)
		if roleErr != nil {
			return false, nil, errs.Wrap(roleErr, "unable to read the user's roles' permissions for the administrative policy")
		}
	}
	if len(nonRoleHeld) == 0 && len(roleGrants) == 0 {
		return false, nil, nil
	}

	administrative, err := permissions.AdministrativePermissions(ctx, database, tx)
	if err != nil {
		return false, nil, err
	}
	hasDirectOrGroup := false
	for _, permissionID := range nonRoleHeld {
		if administrative[permissionID] != "" {
			hasDirectOrGroup = true
			break
		}
	}
	adminRoleSet := make(map[int64]bool)
	for _, grant := range roleGrants {
		if administrative[grant.PermissionID] != "" {
			adminRoleSet[grant.RoleID] = true
		}
	}
	var causeRoles []int64
	for _, roleID := range uniqueRoleIDs {
		if adminRoleSet[roleID] {
			causeRoles = append(causeRoles, roleID)
		}
	}
	return hasDirectOrGroup || len(causeRoles) > 0, causeRoles, nil
}

// userIsAdministrator reports whether the user holds an administrative permission, directly,
// through any of their roles, or through any of their groups (the groups' own permissions or the
// groups' roles). Read on tx, or outside any transaction when tx is nil; a user holding no
// permission by any route reads nothing more.
func userIsAdministrator(ctx context.Context, database userTargetPolicyDatabase, tx *sql.Tx, userID int64) (bool, error) {
	administrator, _, err := userAdministrativeStatus(ctx, database, tx, userID)
	return administrator, err
}

// callerCanChangeUser reports whether the administrative policy lets r's caller write to userID,
// returning the administrative role IDs that caused a refusal when false. Both
// userTargetCeilingAllows and GET /users/{id}'s callerCan.change call this predicate so the write
// ceiling and the read cannot disagree (#1131 decision 9).
func callerCanChangeUser(r *http.Request, database userTargetPolicyDatabase, userID int64) (allowed bool, roleIDs []int64, err error) {
	if callerHoldsManage(r) {
		return true, nil, nil
	}
	administrator, roleIDs, err := userAdministrativeStatus(r.Context(), database, nil, userID)
	if err != nil {
		return false, nil, err
	}
	return !administrator, roleIDs, nil
}

// userCallerCan builds GET /users/{id}'s callerCan object from the user target ceiling predicate
// (#1131 decision 9, assumption 5).
func userCallerCan(r *http.Request, database userTargetPolicyDatabase, userID int64) (api.UserCallerCanResponse, error) {
	change, _, err := callerCanChangeUser(r, database, userID)
	if err != nil {
		return api.UserCallerCanResponse{}, err
	}
	return api.UserCallerCanResponse{Change: change}, nil
}

// usersCallerCan builds callerCan.change for a batch of users together, agreeing with userCallerCan
// for every user while reading each relationship once for the whole page. An authserver:manage
// caller reads nothing extra and gets Change: true for every user (#1127 decision 28).
func usersCallerCan(r *http.Request, database usersTargetPolicyDatabase, userIDs []int64) (map[int64]api.UserCallerCanResponse, error) {
	uniqueUserIDs := firstOccurrences(userIDs)
	result := make(map[int64]api.UserCallerCanResponse, len(uniqueUserIDs))
	if len(uniqueUserIDs) == 0 {
		return result, nil
	}
	if callerHoldsManage(r) {
		for _, uid := range uniqueUserIDs {
			result[uid] = api.UserCallerCanResponse{Change: true}
		}
		return result, nil
	}

	ctx := r.Context()
	direct, err := database.GetUserPermissionsByUserIDs(ctx, nil, uniqueUserIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the users' permissions for the administrative policy")
	}
	userRoles, err := database.GetUserRolesByUserIDs(ctx, nil, uniqueUserIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the users' roles for the administrative policy")
	}
	memberships, err := database.GetUserGroupsByUserIDs(ctx, nil, uniqueUserIDs)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the users' groups for the administrative policy")
	}

	var groupPerms []record.GroupPermission
	var groupRoles []record.GroupRole
	if len(memberships) > 0 {
		groupIDs := make([]int64, 0, len(memberships))
		for _, m := range memberships {
			groupIDs = append(groupIDs, m.GroupID)
		}
		uniqueGroupIDs := firstOccurrences(groupIDs)
		groupPerms, err = database.GetGroupPermissionsByGroupIDs(ctx, nil, uniqueGroupIDs)
		if err != nil {
			return nil, errs.Wrap(err, "unable to read the users' groups' permissions for the administrative policy")
		}
		groupRoles, err = database.GetGroupRolesByGroupIDs(ctx, nil, uniqueGroupIDs)
		if err != nil {
			return nil, errs.Wrap(err, "unable to read the users' groups' roles for the administrative policy")
		}
	}

	roleIDs := make([]int64, 0, len(userRoles)+len(groupRoles))
	for _, ur := range userRoles {
		roleIDs = append(roleIDs, ur.RoleID)
	}
	for _, gr := range groupRoles {
		roleIDs = append(roleIDs, gr.RoleID)
	}
	uniqueRoleIDs := firstOccurrences(roleIDs)
	var rolePerms []record.RolePermission
	if len(uniqueRoleIDs) > 0 {
		rolePerms, err = database.GetRolePermissionsByRoleIDs(ctx, nil, uniqueRoleIDs)
		if err != nil {
			return nil, errs.Wrap(err, "unable to read the users' roles' permissions for the administrative policy")
		}
	}

	if len(direct) == 0 && len(groupPerms) == 0 && len(rolePerms) == 0 {
		for _, uid := range uniqueUserIDs {
			result[uid] = api.UserCallerCanResponse{Change: true}
		}
		return result, nil
	}

	administrative, err := permissions.AdministrativePermissions(ctx, database, nil)
	if err != nil {
		return nil, err
	}

	adminRoles := make(map[int64]bool)
	for _, rp := range rolePerms {
		if administrative[rp.PermissionID] != "" {
			adminRoles[rp.RoleID] = true
		}
	}

	adminGroups := make(map[int64]bool)
	for _, gp := range groupPerms {
		if administrative[gp.PermissionID] != "" {
			adminGroups[gp.GroupID] = true
		}
	}
	for _, gr := range groupRoles {
		if adminRoles[gr.RoleID] {
			adminGroups[gr.GroupID] = true
		}
	}

	isAdmin := make(map[int64]bool)
	for _, up := range direct {
		if administrative[up.PermissionID] != "" {
			isAdmin[up.UserID] = true
		}
	}
	for _, ur := range userRoles {
		if adminRoles[ur.RoleID] {
			isAdmin[ur.UserID] = true
		}
	}
	for _, m := range memberships {
		if adminGroups[m.GroupID] {
			isAdmin[m.UserID] = true
		}
	}

	for _, uid := range uniqueUserIDs {
		result[uid] = api.UserCallerCanResponse{Change: !isAdmin[uid]}
	}
	return result, nil
}

// userTargetCeilingAllows applies the target ceiling to a write on a user: a user holding an
// administrative permission, directly, through any of their roles, or through any of their groups
// (the groups' own permissions or the groups' roles), is an administrator, and only an
// authserver:manage token writes to one in any way, its profile, credentials, sessions,
// consents, attributes, memberships or permissions alike. Setting an administrator's password,
// switching off their OTP or changing their email is signing in as them. It reports whether the
// write may go on, and when it may not it has answered the request. An authserver:manage caller
// reads nothing here (#402 decision 1, #1116 decision 11).
//
// A write the grant ceiling also judges, a save of the user's permissions or groups and a change of
// one membership, meets the grant ceiling first, whose refusal names the permissions and groups
// that caused it; this refuses what the grant ceiling lets through, such as granting an
// administrator an ordinary permission or moving one into an ordinary group.
func userTargetCeilingAllows(w http.ResponseWriter, r *http.Request, database userTargetPolicyDatabase, auditLogger AuditLogger,
	userID int64) bool {
	allowed, roleIDs, err := callerCanChangeUser(r, database, userID)
	if err != nil {
		writeInternalServerError(w, r, err, "user_id", userID)
		return false
	}
	if allowed {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, userTargetRefusal(userID, roleIDs))
	return false
}

// checkUserTargetCeilingTx re-checks the user target ceiling on tx, under the administrators' lock,
// returning *errAdministratorChangeRefused when the user holds an administrative permission directly,
// through a role, or through a group (#1116 decision 15).
func checkUserTargetCeilingTx(ctx context.Context, database userTargetPolicyDatabase, tx *sql.Tx, userID int64) error {
	administrator, roleIDs, err := userAdministrativeStatus(ctx, database, tx, userID)
	if err != nil {
		return err
	}
	if !administrator {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: userTargetRefusal(userID, roleIDs)}
}

// groupTargetCeilingAllows applies the target ceiling to a write on a group: a group holding an
// administrative permission is an administrator, and so is every member it gives one, so only an
// authserver:manage token renames it, changes its attributes or changes its permissions, ordinary
// ones included. It reports whether the write may go on, and when it may not it has answered the
// request. An authserver:manage caller reads nothing here (#402 decision 1).
//
// A save of the group's permissions meets the grant ceiling first. Deleting the group and changing
// its members are the grant ceiling's alone, which refuses exactly the groups this would.
func groupTargetCeilingAllows(w http.ResponseWriter, r *http.Request, database administrativeGroupPolicyDatabase, auditLogger AuditLogger,
	groupID int64) bool {
	allowed, groups, err := callerCanChangeGroup(r, database, groupID)
	if err != nil {
		writeInternalServerError(w, r, err, "group_id", groupID)
		return false
	}
	if allowed {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, groupTargetRefusal(groupID, groups))
	return false
}

// checkGroupTargetCeilingTx re-checks the group target ceiling on tx, under the administrators'
// lock, returning *errAdministratorChangeRefused when the group holds an administrative permission
// directly or through a role (#1116 decision 15).
func checkGroupTargetCeilingTx(ctx context.Context, database administrativeGroupPolicyDatabase, tx *sql.Tx, groupID int64) error {
	groups, err := administrativeGroups(ctx, database, tx, []int64{groupID})
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: groupTargetRefusal(groupID, groups)}
}

// clientTargetPolicyDatabase is what the policy reads to judge a write on a client: the
// administrative set and the permissions the client holds, directly, through its roles, or through
// its groups (the groups' own permissions and the groups' roles).
type clientTargetPolicyDatabase interface {
	administrativeGroupPolicyDatabase
	GetClientGroupsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientGroup, error)
	GetClientPermissionsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientPermission, error)
	GetClientRolesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientRole, error)
}

// clientAdministrativeStatus reports whether the client is an administrator: the admin console's own
// client, whatever it holds, a client allowed to request the administrative scopes, or a client
// holding an administrative permission directly, through any of its roles, or through any of its
// groups (the groups' own permissions or the groups' roles), whether its client credentials flow is
// on or off and whether it is public, together with the ids of the administrative roles it holds
// directly or through its groups. The admin console's client is one by what it is, the client every
// administrator signs in through, so that editing its redirect URIs, its flows or its secret stays
// authserver:manage's however its grants are changed. An allowed client is one by what it can
// obtain: an administrator's token for itself, with one link, at any redirect URI it is given, so a
// token that could add one or read its secret could take that authority (#499 decision 4, #1116
// decision 11, #1120 decision 5). Read on tx, or outside any transaction when tx is nil; the admin
// console's client, an allowed client and a client holding no permission by any route read nothing
// more.
func clientAdministrativeStatus(ctx context.Context, database clientTargetPolicyDatabase, tx *sql.Tx, client *record.Client) (bool, []int64, error) {
	if client.IsSystemLevelClient() || client.MayRequestAdministrativeScopes() {
		return true, nil, nil
	}
	direct, err := database.GetClientPermissionsByClientID(ctx, tx, client.ID)
	if err != nil {
		return false, nil, errs.Wrap(err, "unable to read the client's permissions for the administrative policy")
	}
	clientRoles, err := database.GetClientRolesByClientID(ctx, tx, client.ID)
	if err != nil {
		return false, nil, errs.Wrap(err, "unable to read the client's roles for the administrative policy")
	}
	memberships, err := database.GetClientGroupsByClientID(ctx, tx, client.ID)
	if err != nil {
		return false, nil, errs.Wrap(err, "unable to read the client's groups for the administrative policy")
	}
	nonRoleHeld := make([]int64, 0, len(direct))
	for _, grant := range direct {
		nonRoleHeld = append(nonRoleHeld, grant.PermissionID)
	}
	roleIDs := make([]int64, 0, len(clientRoles))
	for _, cr := range clientRoles {
		roleIDs = append(roleIDs, cr.RoleID)
	}
	if len(memberships) > 0 {
		groupIDs := make([]int64, 0, len(memberships))
		for _, membership := range memberships {
			groupIDs = append(groupIDs, membership.GroupID)
		}
		grants, groupErr := database.GetGroupPermissionsByGroupIDs(ctx, tx, groupIDs)
		if groupErr != nil {
			return false, nil, errs.Wrap(groupErr, "unable to read the client's groups' permissions for the administrative policy")
		}
		for _, grant := range grants {
			nonRoleHeld = append(nonRoleHeld, grant.PermissionID)
		}
		groupRoles, groupRoleErr := database.GetGroupRolesByGroupIDs(ctx, tx, groupIDs)
		if groupRoleErr != nil {
			return false, nil, errs.Wrap(groupRoleErr, "unable to read the client's groups' roles for the administrative policy")
		}
		for _, gr := range groupRoles {
			roleIDs = append(roleIDs, gr.RoleID)
		}
	}
	uniqueRoleIDs := firstOccurrences(roleIDs)
	var roleGrants []record.RolePermission
	if len(uniqueRoleIDs) > 0 {
		var roleErr error
		roleGrants, roleErr = database.GetRolePermissionsByRoleIDs(ctx, tx, uniqueRoleIDs)
		if roleErr != nil {
			return false, nil, errs.Wrap(roleErr, "unable to read the client's roles' permissions for the administrative policy")
		}
	}
	if len(nonRoleHeld) == 0 && len(roleGrants) == 0 {
		return false, nil, nil
	}

	administrative, err := permissions.AdministrativePermissions(ctx, database, tx)
	if err != nil {
		return false, nil, err
	}
	hasDirectOrGroup := false
	for _, permissionID := range nonRoleHeld {
		if administrative[permissionID] != "" {
			hasDirectOrGroup = true
			break
		}
	}
	adminRoleSet := make(map[int64]bool)
	for _, grant := range roleGrants {
		if administrative[grant.PermissionID] != "" {
			adminRoleSet[grant.RoleID] = true
		}
	}
	var causeRoles []int64
	for _, roleID := range uniqueRoleIDs {
		if adminRoleSet[roleID] {
			causeRoles = append(causeRoles, roleID)
		}
	}
	return hasDirectOrGroup || len(causeRoles) > 0, causeRoles, nil
}

// clientIsAdministrator reports whether the client is an administrator (#499 decision 4, #1116
// decision 11, #1120 decision 5).
func clientIsAdministrator(ctx context.Context, database clientTargetPolicyDatabase, tx *sql.Tx, client *record.Client) (bool, error) {
	administrator, _, err := clientAdministrativeStatus(ctx, database, tx, client)
	return administrator, err
}

// clientTargetCeilingStatus reports whether the client target ceiling reserves writes (and
// secret reads) on client for authserver:manage: any administrator client, or any client marked
// Trusted First-Party (which can call Tier-2 Account API routes and bypasses consent when
// confidential, so a manage-clients editor must not be able to edit its settings, redirect URIs
// or secret; #1278). Unlike clientAdministrativeStatus, Trusted First-Party alone does not make
// the client an administrator for role-reach reporting.
func clientTargetCeilingStatus(ctx context.Context, database clientTargetPolicyDatabase, tx *sql.Tx, client *record.Client) (bool, []int64, error) {
	if client.TrustedFirstParty {
		return true, nil, nil
	}
	return clientAdministrativeStatus(ctx, database, tx, client)
}

// callerCanChangeClient reports whether the administrative policy lets r's caller write to client,
// returning the administrative role IDs that caused a refusal when false. Both
// clientTargetCeilingAllows and GET /clients/{id}'s callerCan.change call this predicate so the
// write ceiling and the read cannot disagree (#1131 decision 9).
func callerCanChangeClient(r *http.Request, database clientTargetPolicyDatabase, client *record.Client) (allowed bool, roleIDs []int64, err error) {
	if callerHoldsManage(r) {
		return true, nil, nil
	}
	protected, roleIDs, err := clientTargetCeilingStatus(r.Context(), database, nil, client)
	if err != nil {
		return false, nil, err
	}
	return !protected, roleIDs, nil
}

// clientTargetCeilingAllows applies the target ceiling to a write on a client, or to reading its
// secret: only an authserver:manage token writes to an administrator client in any way, its
// settings, authentication, flows, redirect URIs, web origins, token settings, permissions, logo or
// its deletion, or reads its secret. A client holding manage is obtained on a plain
// client_credentials request by whoever holds its secret, so replacing or reading that secret, or
// redirecting the admin console's codes, is taking the client over. It reports whether the request
// may go on, and when it may not it has answered the request. An authserver:manage caller reads
// nothing here (#402 decisions 1 and 8).
//
// A save of the client's permissions meets the grant ceiling first; this refuses what the grant
// ceiling lets through, such as granting an administrator client an ordinary permission.
func clientTargetCeilingAllows(w http.ResponseWriter, r *http.Request, database clientTargetPolicyDatabase, auditLogger AuditLogger,
	client *record.Client) bool {
	allowed, roleIDs, err := callerCanChangeClient(r, database, client)
	if err != nil {
		writeInternalServerError(w, r, err, "client_id", client.ID)
		return false
	}
	if allowed {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, clientTargetRefusal(client.ID, roleIDs))
	return false
}

// checkClientTargetCeilingTx re-checks the client target ceiling on tx, under the administrators'
// lock and against the client row read under its lock (#1116 decision 15).
func checkClientTargetCeilingTx(ctx context.Context, database clientTargetPolicyDatabase, tx *sql.Tx, client *record.Client) error {
	protected, roleIDs, err := clientTargetCeilingStatus(ctx, database, tx, client)
	if err != nil {
		return err
	}
	if !protected {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: clientTargetRefusal(client.ID, roleIDs)}
}

// clientCredentialsPolicyDatabase is what the policy reads to judge reading or replacing a client's
// secret: what the target ceiling reads, and whether the client is listed for the authserver
// resource's tokens.
type clientCredentialsPolicyDatabase interface {
	clientTargetPolicyDatabase
	GetClientIntrospectionResourcesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientIntrospectionResource, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
}

// clientIntrospectsAuthServer reports whether the authserver resource is among the client's
// introspection resources. Read on tx, or outside any transaction when tx is nil; a client with no
// list reads nothing more.
func clientIntrospectsAuthServer(ctx context.Context, database clientCredentialsPolicyDatabase, tx *sql.Tx, client *record.Client) (bool, error) {
	links, err := database.GetClientIntrospectionResourcesByClientID(ctx, tx, client.ID)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the client's introspection resources for the administrative policy")
	}
	if len(links) == 0 {
		return false, nil
	}
	authServer, err := database.GetResourceByResourceIdentifier(ctx, tx, builtin.AuthServerResourceIdentifier)
	if err != nil {
		return false, errs.Wrap(err, "unable to read the authserver resource for the administrative policy")
	}
	if authServer == nil {
		return false, errs.New("the authserver resource is missing")
	}
	for _, link := range links {
		if link.ResourceID == authServer.ID {
			return true, nil
		}
	}
	return false, nil
}

// callerCanReadOrReplaceClientSecretAfterTargetCheck finishes the client credentials predicate once
// callerCanChangeClient has already allowed the client: a confidential client listed for authserver
// introspection still requires authserver:manage.
func callerCanReadOrReplaceClientSecretAfterTargetCheck(r *http.Request, database clientCredentialsPolicyDatabase, client *record.Client) (bool, error) {
	if callerHoldsManage(r) || client.IsPublic {
		return true, nil
	}
	introspects, err := clientIntrospectsAuthServer(r.Context(), database, nil, client)
	if err != nil {
		return false, err
	}
	return !introspects, nil
}

// callerCanReadOrReplaceClientSecret reports whether the administrative policy lets r's caller read
// or replace client's secret, returning the administrative role IDs that caused a refusal when the
// client target ceiling refused it (nil when refused for introspecting authserver). Both
// clientCredentialsCeilingAllows and GET /clients/{id}'s callerCan.readOrReplaceSecret call this
// predicate so the write ceiling and the read cannot disagree (#1131 decision 9).
func callerCanReadOrReplaceClientSecret(r *http.Request, database clientCredentialsPolicyDatabase, client *record.Client) (allowed bool, roleIDs []int64, err error) {
	canChange, roleIDs, err := callerCanChangeClient(r, database, client)
	if err != nil || !canChange {
		return false, roleIDs, err
	}
	canSecret, err := callerCanReadOrReplaceClientSecretAfterTargetCheck(r, database, client)
	return canSecret, nil, err
}

// clientCallerCan builds GET /clients/{id}'s callerCan object from the client ceiling predicates
// (#1131 decision 9, assumption 5).
func clientCallerCan(r *http.Request, database clientCredentialsPolicyDatabase, client *record.Client) (api.ClientCallerCanResponse, error) {
	change, _, err := callerCanChangeClient(r, database, client)
	if err != nil {
		return api.ClientCallerCanResponse{}, err
	}
	readOrReplaceSecret := false
	if change {
		readOrReplaceSecret, err = callerCanReadOrReplaceClientSecretAfterTargetCheck(r, database, client)
		if err != nil {
			return api.ClientCallerCanResponse{}, err
		}
	}
	return api.ClientCallerCanResponse{
		Change:                       change,
		ReadOrReplaceSecret:          readOrReplaceSecret,
		SwitchAdministrativeScopes:   callerCanSwitchAdministrativeScopes(r),
		SwitchTrustedFirstParty:      callerCanSwitchTrustedFirstParty(r),
		SetBackchannelLogoutURI:      callerCanSetBackchannelLogoutURI(r),
		AddAuthServerToIntrospection: callerCanAddAuthServerToIntrospection(r),
	}, nil
}

// clientCredentialsCeilingAllows applies the target ceiling to reading a client's secret or
// replacing it, and holds one more client to authserver:manage there: a client listed for the
// authserver resource's tokens. Listing it takes authserver:manage because the client then
// introspects every sign-in's tokens (#676 decision 14), and whoever reads or sets its secret
// authenticates as it and holds that reach, so a token that could do either would take what the
// listing rule reserves. Only these two are held: the rest of such a client stays
// authserver:manage-clients', removing authserver from its list included, and so does making it
// public, which clears the list. client is the client as the request leaves it: a public one holds
// no secret to read and no list, and a write making it public clears the list in its transaction,
// so it reads nothing more. It reports whether the request may go on, and when it may not it has
// answered the request. An authserver:manage caller reads nothing here.
func clientCredentialsCeilingAllows(w http.ResponseWriter, r *http.Request, database clientCredentialsPolicyDatabase,
	auditLogger AuditLogger, client *record.Client) bool {
	allowed, roleIDs, err := callerCanReadOrReplaceClientSecret(r, database, client)
	if err != nil {
		writeInternalServerError(w, r, err, "client_id", client.ID)
		return false
	}
	if allowed {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, clientTargetRefusal(client.ID, roleIDs))
	return false
}

// checkClientCredentialsCeilingTx re-checks the client credentials ceiling on tx, under the
// administrators' lock and against the client row read under its lock, for a write setting a
// confidential client's secret (#1116 decision 15).
func checkClientCredentialsCeilingTx(ctx context.Context, database clientCredentialsPolicyDatabase, tx *sql.Tx, client *record.Client) error {
	if err := checkClientTargetCeilingTx(ctx, database, tx, client); err != nil {
		return err
	}
	if client.IsPublic {
		return nil
	}
	introspects, err := clientIntrospectsAuthServer(ctx, database, tx, client)
	if err != nil {
		return err
	}
	if !introspects {
		return nil
	}
	return &errAdministratorChangeRefused{refusal: clientTargetRefusal(client.ID, nil)}
}

// callerCanAddAuthServerToIntrospection reports whether the administrative policy lets r's caller
// add the authserver resource to a client's introspection resources. Both
// introspectionResourceCeilingAllows and GET /clients/{id}'s callerCan.addAuthServerToIntrospection
// call this predicate (#1131 decision 9).
func callerCanAddAuthServerToIntrospection(r *http.Request) bool {
	return callerHoldsManage(r)
}

// introspectionResourceCeilingAllows applies the grant ceiling to a save of a client's
// introspection resources: only an authserver:manage token lists the authserver resource there. A
// client listed for it introspects the tokens every sign-in issues, across every app, and reads
// their claims, the same reach over users' sign-ins an administrative permission grants, so listing
// it is held where granting one is (#676 decision 14).
//
// The save is judged, as a permission save is, on what it changes, and here on what it adds: the
// resources in wanted and not in expected, which is exactly what the save adds if it commits, since
// its transaction refuses with 409 unless the stored list is expected as a set. Keeping the
// authserver resource listed, or removing it, takes nothing from anyone. wanted is the resources
// the save names as the request's validation read them. It reports whether the save may go on, and
// when it may not it has answered the request. The ceiling reads nothing.
func introspectionResourceCeilingAllows(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger,
	client *record.Client, wanted []record.Resource, expected []int64) bool {
	listed := make(map[int64]bool, len(expected))
	for _, resourceID := range expected {
		listed[resourceID] = true
	}
	var causes []int64
	for _, resource := range wanted {
		if resource.ResourceIdentifier == builtin.AuthServerResourceIdentifier && !listed[resource.ID] {
			causes = append(causes, resource.ID)
		}
	}
	if len(causes) == 0 || callerCanAddAuthServerToIntrospection(r) {
		return true
	}

	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{
		ceiling:     ceilingGrant,
		targetKind:  targetKindClient,
		targetID:    client.ID,
		resourceIDs: causes,
	})
	return false
}

// callerCanSwitchAdministrativeScopes reports whether the administrative policy lets r's caller
// switch a client's allowance to request the administrative scopes. Both allowanceCeilingAllows
// and GET /clients/{id}'s callerCan.switchAdministrativeScopes call this predicate (#1131 decision
// 9).
func callerCanSwitchAdministrativeScopes(r *http.Request) bool {
	return callerHoldsManage(r)
}

// allowanceCeilingAllows applies the target ceiling to switching a client's allowance to request
// the administrative scopes, either way: switching it on makes the client an administrator, and
// switching it off changes one, so only an authserver:manage token does either, whatever the client
// is now. It reports whether the switch may go on, and when it may not it has answered the request.
// The ceiling reads nothing: the route is the whole of what it judges (#499 decision 4).
func allowanceCeilingAllows(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger, client *record.Client) bool {
	if callerCanSwitchAdministrativeScopes(r) {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{
		ceiling:    ceilingTarget,
		targetKind: targetKindClient,
		targetID:   client.ID,
	})
	return false
}

// callerCanSwitchTrustedFirstParty reports whether the administrative policy lets r's caller
// toggle a client's Trusted First-Party switch (#1278).
func callerCanSwitchTrustedFirstParty(r *http.Request) bool {
	return callerHoldsManage(r)
}

// trustedFirstPartyCeilingAllows applies the target ceiling to switching a client's Trusted
// First-Party status either way: turning it on puts the client under the administrator target
// ceiling, and turning it off changes one, so only authserver:manage may toggle it (#1278).
func trustedFirstPartyCeilingAllows(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger, client *record.Client) bool {
	if callerCanSwitchTrustedFirstParty(r) {
		return true
	}
	refuseAdministratorChange(w, r, auditLogger, administratorChangeRefusal{
		ceiling:    ceilingTarget,
		targetKind: targetKindClient,
		targetID:   client.ID,
	})
	return false
}

// checkPermissionDescriptionCeiling applies the target ceiling to a save of a resource's
// permissions against the locked resource and stored rows inside the transaction. The description
// of an administrative permission is what the admin console shows an operator choosing a permission
// to grant, and #402 decision 3 rewrote the seeded ones to state the boundary, so a token that
// could rewrite one could relabel authserver:manage as something harmless for the next operator
// holding it to hand out. Only an authserver:manage token changes one. The identifiers need no
// ceiling: the save refuses adding or renaming any permission on authserver, and deleting any
// built-in one, to every caller.
//
// The change is judged as grantCeilingAllows judges a grant, each wanted entry against the entry
// the caller loaded, because that is exactly what the save commits or nothing: its transaction
// refuses with 409 unless the stored rows are the loaded list. An administrative row the loaded
// list leaves out counts as changed. Returning *errAdministratorChangeRefused rolls the
// transaction back so handleAdministratorChangeRefused answers 403 MANAGE_SCOPE_REQUIRED and
// emits the refusal audit outside RunInTransaction (#402 decisions 1 and 3, #1202 decision 11).
func checkPermissionDescriptionCeiling(r *http.Request,
	resource *record.Resource, stored []record.Permission, wanted, expected []api.ResourcePermissionUpsert) error {
	if resource.ResourceIdentifier != builtin.AuthServerResourceIdentifier {
		return nil
	}

	administrative := make(map[int64]bool)
	for _, permission := range stored {
		if permissions.IsAdministrativeScope(resource.ResourceIdentifier + ":" + permission.PermissionIdentifier) {
			administrative[permission.ID] = true
		}
	}
	loaded := make(map[int64]string, len(expected))
	for _, entry := range expected {
		loaded[entry.ID] = entry.Description
	}
	var causes []int64
	for _, entry := range wanted {
		if !administrative[entry.ID] {
			continue
		}
		if description, ok := loaded[entry.ID]; ok && description == entry.Description {
			continue
		}
		causes = append(causes, entry.ID)
	}
	if len(causes) == 0 || callerHoldsManage(r) {
		return nil
	}

	return &errAdministratorChangeRefused{
		refusal: administratorChangeRefusal{
			ceiling:       ceilingTarget,
			targetKind:    targetKindResource,
			targetID:      resource.ID,
			permissionIDs: causes,
		},
	}
}
