package sessionbackend

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/sessionstore"
)

// MaxLifetimeDatabase is what the auth server's session maximum-lifetime rule reads: the settings
// row when the request carries none, and the user session the browser session points to.
type MaxLifetimeDatabase interface {
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
}

// NewMaxLifetime is the second rule the auth server's session store asks, on every write or touch
// of a signed-in browser session, for that session's maximum lifetime (#1107 decision 9): it reads
// the user session named by sessionkeys.SessionIdentifier and answers the maximum from
// Settings.UserSessionLifetimes. When the contents name no user session or the pointer names no
// stored row, it answers the regular maximum (Settings.UserSessionLifetimes(nil)).
//
// The settings are the request's, as in NewKeepSignedIn and the backend, falling back to the
// settings row when the context carries none. A failed settings or user-session read is returned
// as an error rather than guessed.
func NewMaxLifetime(database MaxLifetimeDatabase) sessionstore.MaxLifetime {
	return func(ctx context.Context, values map[string]any) (time.Duration, error) {
		settings, err := settingsFor(ctx, database)
		if err != nil {
			return 0, err
		}

		var userSession *record.UserSession
		if sessionIdentifier, _ := values[sessionkeys.SessionIdentifier].(string); sessionIdentifier != "" {
			userSession, err = database.GetUserSessionBySessionIdentifier(ctx, nil, sessionIdentifier)
			if err != nil {
				return 0, errs.Wrap(err, "unable to read the user session for the browser session maximum lifetime")
			}
		}

		_, maxLifetimeInSeconds := settings.UserSessionLifetimes(userSession)
		return time.Duration(maxLifetimeInSeconds) * time.Second, nil
	}
}
