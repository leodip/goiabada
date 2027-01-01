package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// errGroupSettingsChanged is returned from HandleGroupUpdatePut's transaction when any field of
// the locked group row differs from the caller's expectedSettings (#1202 decision 6).
var errGroupSettingsChanged = errors.New("group settings changed")

// errGroupIdentifierTaken is returned from HandleGroupUpdatePut's transaction when another group
// already holds the desired groupIdentifier, including a concurrent rename collision.
var errGroupIdentifierTaken = errors.New("group identifier taken")

// groupsDatabase is what the group endpoints need: the group row, the member counts that
// decide whether it can go, and what the administrative policy reads and locks for updates and
// deletions.
type groupsDatabase interface {
	administrativeGroupPolicyDatabase
	groupClientMembersPolicyDatabase
	groupMemberCounter
	lastAdministratorDatabase
	CreateGroup(ctx context.Context, tx *sql.Tx, group *record.Group) error
	DeleteGroup(ctx context.Context, tx *sql.Tx, groupID int64) error
	GetAllGroups(ctx context.Context, tx *sql.Tx) ([]record.Group, error)
	GetGroupByGroupIdentifier(ctx context.Context, tx *sql.Tx, groupIdentifier string) (*record.Group, error)
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateGroup(ctx context.Context, tx *sql.Tx, group *record.Group) error
}

func HandleGroupsGet(
	database groupsDatabase,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		groups, err := database.GetAllGroups(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all groups"))
			return
		}

		memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, groups)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		var decisions map[int64]groupListDecision
		if len(groups) > 0 {
			groupIDs := make([]int64, len(groups))
			for i := range groups {
				groupIDs[i] = groups[i].ID
			}
			decisions, err = groupsListDecisions(r, database, groupIDs, clientMemberCounts)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
		}

		groupResponses := apimapping.ToGroupResponses(groups, memberCounts, clientMemberCounts)
		items := make([]api.GroupListItemResponse, len(groupResponses))
		for i, grpResp := range groupResponses {
			decision := decisions[grpResp.ID]
			items[i] = api.GroupListItemResponse{
				GroupResponse:              grpResp,
				CallerCan:                  decision.callerCan,
				EligibleForNewUserDefaults: decision.eligibleForNewUserDefaults,
			}
		}

		response := api.GetGroupsResponse{
			Groups: items,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupCreatePost(
	database groupsDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		var createReq api.CreateGroupRequest
		err := json.NewDecoder(r.Body).Decode(&createReq)
		if err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate group identifier
		if strings.TrimSpace(createReq.GroupIdentifier) == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupIdentifierRequired, nil))
			return
		}

		// Validate description length
		const maxLengthDescription = 100
		if inputvalidation.TextLength(createReq.Description) > maxLengthDescription {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(createReq.Description, i18n.ErrCodeDescriptionAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Validate identifier format
		err = identifierValidator.Validate(createReq.GroupIdentifier, true)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Check if group identifier already exists
		existingGroup, err := database.GetGroupByGroupIdentifier(r.Context(), nil, createReq.GroupIdentifier)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking group existence by identifier"), "group_identifier", createReq.GroupIdentifier)
			return
		}
		if existingGroup != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupIdentifierInUse, nil))
			return
		}

		// Create the group
		group := &record.Group{
			GroupIdentifier:      strings.TrimSpace(createReq.GroupIdentifier),
			Description:          strings.TrimSpace(createReq.Description),
			IncludeInIDToken:     createReq.IncludeInIDToken,
			IncludeInAccessToken: createReq.IncludeInAccessToken,
		}

		err = database.CreateGroup(r.Context(), nil, group)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error creating group"), "group_identifier", group.GroupIdentifier)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventCreatedGroup, map[string]interface{}{
			"group_id":         group.ID,
			"group_identifier": group.GroupIdentifier,
			"logged_in_user":   callerSubject(r),
		})

		// Return created group
		response := api.CreateGroupResponse{
			Group: *apimapping.ToGroupResponse(group, 0, 0), // New group has 0 members and 0 client members
		}

		writeJSON(w, r, http.StatusCreated, response)
	}
}

func HandleGroupGet(
	database groupsDatabase,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, []record.Group{*group})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		callerCan, err := groupCallerCan(r, database, group.ID, clientMemberCounts[group.ID])
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID)
			return
		}

		response := api.GetGroupResponse{
			Group:     *apimapping.ToGroupResponse(group, memberCounts[group.ID], clientMemberCounts[group.ID]),
			CallerCan: callerCan,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupUpdatePut(
	database groupsDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for update"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Shadow ExpectedSettings with json.RawMessage so malformed or wrong-typed expectedSettings
		// values surface as 400 VALIDATION_ERROR from parseExpectedGroupSettings instead of
		// INVALID_REQUEST_BODY (#1202 decision 6).
		var rawReq struct {
			api.UpdateGroupRequest
			ExpectedSettings json.RawMessage `json:"expectedSettings"`
		}
		rootObj, ok := decodePutBody(w, r, &rawReq, putDecodeOptions{
			schemaType: reflect.TypeOf(api.UpdateGroupRequest{}),
			skipFields: map[string]bool{"expectedSettings": true},
			missingRefusals: map[string]putFieldRefusal{
				"groupIdentifier": localizedRequiredField(i18n.ErrCodeGroupIdentifierRequired, "groupIdentifier"),
			},
		})
		if !ok {
			return
		}
		updateReq := rawReq.UpdateGroupRequest

		expected, fieldErr := parseExpectedGroupSettings(rootObj)
		if fieldErr != nil {
			writeExpectedFieldError(w, fieldErr)
			return
		}

		// Validate group identifier
		if strings.TrimSpace(updateReq.GroupIdentifier) == "" {
			writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeGroupIdentifierRequired, nil), "groupIdentifier"))
			return
		}

		// Validate description length
		const maxLengthDescription = 100
		if inputvalidation.TextLength(updateReq.Description) > maxLengthDescription {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(updateReq.Description, i18n.ErrCodeDescriptionAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Validate identifier format
		err = identifierValidator.Validate(updateReq.GroupIdentifier, true)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Only authserver:manage writes to an administrative group (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-4, #1202 decision 6).
		if !groupTargetCeilingAllows(w, r, database, auditLogger, group.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		trimmedIdentifier := strings.TrimSpace(updateReq.GroupIdentifier)
		var updatedGroup *record.Group
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			updatedGroup = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetGroupByID(r.Context(), tx, group.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading group under lock")
			}
			if current == nil {
				return errGroupNotFound
			}
			if !holdsManage {
				if ceilingErr := checkGroupTargetCeilingTx(r.Context(), database, tx, current.ID); ceilingErr != nil {
					return ceilingErr
				}
			}

			// Compare expectedSettings byte-for-byte against the locked row after rechecking
			// authority and before checking identifier availability or mutating (#1202 decision 6).
			if current.GroupIdentifier != expected.GroupIdentifier ||
				current.Description != expected.Description ||
				current.IncludeInIDToken != expected.IncludeInIDToken ||
				current.IncludeInAccessToken != expected.IncludeInAccessToken {
				return errGroupSettingsChanged
			}

			existingGroup, lookupErr := database.GetGroupByGroupIdentifier(r.Context(), tx, trimmedIdentifier)
			if lookupErr != nil {
				return errs.Wrap(lookupErr, "database error checking group existence by identifier for update")
			}
			if existingGroup != nil && existingGroup.ID != current.ID {
				return errGroupIdentifierTaken
			}

			updated := *current
			updated.GroupIdentifier = trimmedIdentifier
			updated.Description = resolveUpdatedDescription(current.Description, updateReq.Description)
			updated.IncludeInIDToken = updateReq.IncludeInIDToken
			updated.IncludeInAccessToken = updateReq.IncludeInAccessToken
			if writeErr := database.UpdateGroup(r.Context(), tx, &updated); writeErr != nil {
				if errors.Is(writeErr, data.ErrUniqueViolation) {
					return errGroupIdentifierTaken
				}
				return errs.Wrap(writeErr, "database error updating group")
			}
			updatedGroup = &updated
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errGroupSettingsChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.GroupSettingsChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if errors.Is(err, errGroupIdentifierTaken) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupIdentifierInUse, nil))
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID, "group_identifier", trimmedIdentifier)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventUpdatedGroup, map[string]interface{}{
			"group_id":         updatedGroup.ID,
			"group_identifier": updatedGroup.GroupIdentifier,
			"logged_in_user":   callerSubject(r),
		})

		memberCounts, clientMemberCounts, err := countGroupMembers(r.Context(), database, []record.Group{*updatedGroup})
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Return updated group
		response := api.UpdateGroupResponse{
			Group: *apimapping.ToGroupResponse(updatedGroup, memberCounts[updatedGroup.ID], clientMemberCounts[updatedGroup.ID]),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupDelete(
	database groupsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Check if group exists
		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for deletion"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// The grant ceiling, after the request's 404 and before the transaction: only
		// authserver:manage deletes a group holding an administrative permission (#402). Such a
		// group is an administrator, and the grant ceiling refuses exactly the groups the target
		// ceiling would, so it is the one check here. Once a group has any client member, deletion
		// also requires authserver:manage-clients alongside authserver:manage-users (#1120 decision
		// 6). Both are re-checked inside the transaction under the administrators' lock (#1116
		// decision 15, #1120 decision 9).
		if !groupDeletionCeilingAllows(w, r, database, auditLogger, group.ID) {
			return
		}
		if !groupClientMembersScopeAllows(w, r, database, group.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)
		holdsClientsWrite := callerHasClientsWrite(r)

		// Delete the group. Deleting a group that gives manage takes it from every member at once
		// and can remove the last administrator, so the deletion runs in a transaction that takes
		// the administrators' lock first, re-checks the grant ceiling and client-members scope
		// requirement for callers below authserver:manage, collects pre-deletion administrative
		// facts and member counts for an administrative group, decides from what the group holds
		// as read under the lock, and is rolled back when it would leave no enabled user holding
		// manage (#402 decisions 10 and 11, #1116 decision 15, #1120 decisions 6, 9 and 15).
		var deletedAdminGroup *administrativeGroup
		var deletedGroupIdentifier string
		var deletedUserCount, deletedClientCount int
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			var attemptAdminGroup *administrativeGroup
			var attemptUserCount, attemptClientCount int

			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			currentGroup, readErr := database.GetGroupByID(r.Context(), tx, group.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading group under lock")
			}
			if currentGroup == nil {
				return errGroupNotFound
			}
			if !holdsManage {
				if ceilingErr := checkGroupDeletionCeilingTx(r.Context(), database, tx, group.ID); ceilingErr != nil {
					return ceilingErr
				}
				if !holdsClientsWrite {
					if scopeErr := checkGroupClientMembersScopeTx(r.Context(), database, tx, group.ID); scopeErr != nil {
						return scopeErr
					}
				}
			} else {
				adminGroups, readErr := administrativeGroups(r.Context(), database, tx, []int64{group.ID})
				if readErr != nil {
					return readErr
				}
				if len(adminGroups) > 0 {
					adminGroup := adminGroups[0]
					attemptAdminGroup = &adminGroup
					givesManage := slices.Contains(adminGroup.permissionIDs, administrators.manageID)
					if decideErr := administrators.decide(r.Context(), givesManage); decideErr != nil {
						return decideErr
					}
					attemptUserCount, attemptClientCount, readErr = countGroupMembersTx(r.Context(), database, tx, group.ID)
					if readErr != nil {
						return readErr
					}
				}
			}
			if deleteErr := database.DeleteGroup(r.Context(), tx, group.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting group")
			}
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
			}
			deletedAdminGroup = attemptAdminGroup
			deletedGroupIdentifier = currentGroup.GroupIdentifier
			deletedUserCount, deletedClientCount = attemptUserCount, attemptClientCount
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if handleGroupClientMembersScopeRequired(w, r, err) {
			return
		}
		if errors.Is(err, errGroupNotFound) {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", group.ID, "group_identifier", group.GroupIdentifier)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventDeletedGroup, map[string]interface{}{
			"group_id":         group.ID,
			"group_identifier": deletedGroupIdentifier,
			"logged_in_user":   callerSubject(r),
		})
		if deletedAdminGroup != nil {
			recordGroupDeletionAdminChange(r, auditLogger, *deletedAdminGroup, deletedUserCount, deletedClientCount)
		}

		// Return success response
		response := api.SuccessResponse{
			Success: true,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}
