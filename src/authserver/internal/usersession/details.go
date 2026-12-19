package usersession

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// SessionDetailsDatabase is what BuildSessionDetails needs: the clients a session authorized.
type SessionDetailsDatabase interface {
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
}

// BuildSessionDetails is the one loop behind every session listing and user export: filter to the
// sessions still active under the current settings, hydrate the clients they authorized in one
// batch query, and map each survivor (#373).
//
// sessions must already have their Clients loaded, through UserSessionsLoadClients; this fills in
// each UserSessionClient's Client. currentSid is the caller's own session identifier, empty when
// the access token carries no sid claim or when building an export.
func BuildSessionDetails(
	ctx context.Context,
	database SessionDetailsDatabase,
	sessions []record.UserSession,
	settings *record.Settings,
	currentSid string,
) ([]api.UserSessionDetailResponse, error) {

	valid := make([]record.UserSession, 0, len(sessions))
	for _, session := range sessions {
		if !SessionIsLive(&session, settings) {
			continue
		}
		valid = append(valid, session)
	}

	if err := loadSessionClients(ctx, database, valid); err != nil {
		return nil, err
	}

	details := make([]api.UserSessionDetailResponse, 0, len(valid))
	for i := range valid {
		detail := apimapping.ToUserSessionDetailResponse(&valid[i], settings, currentSid)
		if detail == nil {
			continue
		}
		details = append(details, *detail)
	}

	return details, nil
}

// SessionIsLive is the one rule the session endpoints judge a stored session by: within the idle
// timeout and the maximum lifetime under the current settings. A session outside them is gone to
// the API, left out of lists and answered 404 by single-session reads and terminations (#373
// decision 2, #651 decisions 4 and 5).
func SessionIsLive(session *record.UserSession, settings *record.Settings) bool {
	idleTimeout, maxLifetime := settings.UserSessionLifetimes(session)
	return session.IsValid(time.Now().UTC(), idleTimeout, maxLifetime, nil)
}

func loadSessionClients(ctx context.Context, database SessionDetailsDatabase, sessions []record.UserSession) error {
	clientIDs := make([]int64, 0)
	seen := make(map[int64]bool)
	for _, session := range sessions {
		for _, usc := range session.Clients {
			if !seen[usc.ClientID] {
				seen[usc.ClientID] = true
				clientIDs = append(clientIDs, usc.ClientID)
			}
		}
	}
	if len(clientIDs) == 0 {
		return nil
	}

	clients, err := database.GetClientsByIDs(ctx, nil, clientIDs)
	if err != nil {
		return errs.Wrap(err, "unable to get clients by ids")
	}

	clientsByID := make(map[int64]record.Client, len(clients))
	for _, client := range clients {
		clientsByID[client.ID] = client
	}

	for _, session := range sessions {
		for i, usc := range session.Clients {
			client, ok := clientsByID[usc.ClientID]
			if !ok {
				return errs.Errorf("client with id %d not found", usc.ClientID)
			}
			session.Clients[i].Client = client
		}
	}

	return nil
}
