package render

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

// HandleHolderRolesSaveError answers a failure from updating a user's, group's or client's direct
// roles. The Admin API returns 404 both when the holder itself is gone and when a chosen role was
// deleted meanwhile. On 404, this checks whether the holder still exists (checkHolder) and, if so,
// reads the current roles (getAllRoles) to refuse with a sentence naming the deleted role(s) while
// the browser keeps the list in the page; when the holder itself is gone it answers not found
// (#1117 decision 9).
func HandleHolderRolesSaveError(
	httpHelper ErrorWriter,
	w http.ResponseWriter,
	r *http.Request,
	err error,
	chosenRoleIDs []int64,
	chosenIdentifiers map[string]string,
	checkHolder func() (bool, error),
	getAllRoles func() ([]api.RoleResponse, error),
) {
	var apiErr *apiclient.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		HandleAPIErrorJSON(httpHelper, w, r, err)
		return
	}

	exists, checkErr := checkHolder()
	if checkErr != nil {
		HandleAPIErrorJSON(httpHelper, w, r, checkErr)
		return
	}
	if !exists {
		JSONNotFound(httpHelper, w, r)
		return
	}
	if len(chosenRoleIDs) == 0 {
		JSONNotFound(httpHelper, w, r)
		return
	}
	if getAllRoles == nil {
		message := i18n.T(r.Context(), "adminconsole.refusal.holder_roles.chosen_role_not_found")
		httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus("role_not_found", message, http.StatusConflict))
		return
	}

	allRoles, rolesErr := getAllRoles()
	if rolesErr != nil {
		HandleAPIErrorJSON(httpHelper, w, r, rolesErr)
		return
	}

	existing := make(map[int64]struct{}, len(allRoles))
	for _, role := range allRoles {
		existing[role.ID] = struct{}{}
	}

	seen := make(map[int64]struct{}, len(chosenRoleIDs))
	var missingIDs []int64
	for _, id := range chosenRoleIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if _, ok := existing[id]; !ok {
			missingIDs = append(missingIDs, id)
		}
	}

	missingNames := make([]string, 0, len(missingIDs))
	allNamed := len(missingIDs) > 0
	for _, id := range missingIDs {
		name := strings.TrimSpace(chosenIdentifiers[strconv.FormatInt(id, 10)])
		if name == "" {
			allNamed = false
			break
		}
		missingNames = append(missingNames, name)
	}

	var message string
	switch {
	case allNamed && len(missingNames) == 1:
		message = i18n.T(r.Context(), "adminconsole.refusal.holder_roles.role_not_found", map[string]any{
			"role": missingNames[0],
		})
	case allNamed && len(missingNames) > 1:
		message = i18n.T(r.Context(), "adminconsole.refusal.holder_roles.roles_not_found", map[string]any{
			"roles": strings.Join(missingNames, i18n.T(r.Context(), "common.list_separator")),
		})
	default:
		message = i18n.T(r.Context(), "adminconsole.refusal.holder_roles.chosen_role_not_found")
	}

	if len(missingIDs) == 0 {
		httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus("role_not_found", message, http.StatusConflict))
		return
	}

	// Carry the confirmed deleted role IDs back so holder-roles.js can drop only those IDs from
	// its expectedRoleIds on retry, allowing a reviewed save to succeed when a previously assigned
	// role was deleted while still catching any unrelated concurrent edit.
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusConflict)
	if encErr := json.NewEncoder(w).Encode(struct {
		Error            string  `json:"error"`
		ErrorDescription string  `json:"error_description"`
		MissingRoleIDs   []int64 `json:"missingRoleIds"`
	}{
		Error:            "role_not_found",
		ErrorDescription: message,
		MissingRoleIDs:   missingIDs,
	}); encErr != nil {
		httpHelper.InternalServerError(w, r, encErr)
	}
}
