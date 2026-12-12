package apihandlers

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
)

// settingsNewUserDefaultsReader is what GET /api/v1/admin/settings/new-user-defaults needs: a
// single coherent read of the selected default role and group identifiers.
type settingsNewUserDefaultsReader interface {
	GetNewUserDefaults(ctx context.Context, tx *sql.Tx, settingsID int64) (record.NewUserDefaults, error)
}

// HandleSettingsNewUserDefaultsGet - GET /api/v1/admin/settings/new-user-defaults
func HandleSettingsNewUserDefaultsGet(database settingsNewUserDefaultsReader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		defaults, err := database.GetNewUserDefaults(r.Context(), nil, settings.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error reading new user defaults"))
			return
		}

		writeJSON(w, r, http.StatusOK, apimapping.ToSettingsNewUserDefaultsResponse(defaults))
	}
}
