package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

// rememberedBrowsersListDatabase is the narrow port required by both active remembered-browser
// list handlers to read locked owner, settings, and entry rows through rememberedbrowser.ListActiveEntries.
type rememberedBrowsersListDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// accountRememberedBrowsersDatabase extends rememberedBrowsersListDatabase with subject resolution
// for the authenticated Account API caller.
type accountRememberedBrowsersDatabase interface {
	rememberedBrowsersListDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// HandleAccountRememberedBrowsersGet - GET /api/v1/account/remembered-browsers
// Lists the authenticated user's currently active remembered browsers (#1170 decisions 2, 3 and 6).
func HandleAccountRememberedBrowsersGet(database accountRememberedBrowsersDatabase) http.HandlerFunc {
	return handleAccountRememberedBrowsersGetWithClock(database, time.Now)
}

func handleAccountRememberedBrowsersGetWithClock(database accountRememberedBrowsersDatabase, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		writeActiveRememberedBrowsers(w, r, database, user.ID, settings.ID, now)
	}
}

// HandleUserRememberedBrowsersGet - GET /api/v1/admin/users/{id}/remembered-browsers
// Lists the selected user's currently active remembered browsers (#1170 decisions 2, 3 and 6).
func HandleUserRememberedBrowsersGet(database rememberedBrowsersListDatabase) http.HandlerFunc {
	return handleUserRememberedBrowsersGetWithClock(database, time.Now)
}

func handleUserRememberedBrowsersGetWithClock(database rememberedBrowsersListDatabase, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeJSONError(w, "Invalid user ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		writeActiveRememberedBrowsers(w, r, database, id, settings.ID, now)
	}
}

func writeActiveRememberedBrowsers(
	w http.ResponseWriter,
	r *http.Request,
	database rememberedBrowsersListDatabase,
	userID int64,
	settingsID int64,
	now func() time.Time,
) {
	entries, err := rememberedbrowser.ListActiveEntries(r.Context(), database, rememberedbrowser.ListRequest{
		UserID:       userID,
		SettingsID:   settingsID,
		RequireOwner: true,
		Now:          now,
	})
	if err != nil {
		if errors.Is(err, rememberedbrowser.ErrOwnerNotFound) {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		writeInternalServerError(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, api.GetRememberedBrowsersResponse{
		RememberedBrowsers: apimapping.ToRememberedBrowserResponses(entries),
	})
}
