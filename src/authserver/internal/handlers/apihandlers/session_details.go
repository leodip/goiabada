package apihandlers

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// sessionDetailsDatabase is what buildSessionDetails needs: the clients a session authorized.
type sessionDetailsDatabase interface {
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
}

// buildSessionDetails is the one loop behind all three session list endpoints: filter to the
// sessions still active under the current settings, hydrate the clients they authorized, and map
// each survivor.
//
// It exists because the three producers each carried their own copy of it, which is how one of
// them came to set isCurrent while the other two published a constant false. Sharing it means the
// next divergence has nowhere to happen: every endpoint's rows are built by this function calling
// one mapper (#373).
//
// sessions must already have their Clients loaded, through UserSessionsLoadClients; this fills in
// each UserSessionClient's Client. currentSid is the caller's own session identifier, empty when
// the access token carries no sid claim.
func buildSessionDetails(
	ctx context.Context,
	database sessionDetailsDatabase,
	sessions []record.UserSession,
	settings *record.Settings,
	currentSid string,
) ([]api.UserSessionDetailResponse, error) {

	valid := make([]record.UserSession, 0, len(sessions))
	for _, session := range sessions {
		// Invalid sessions are omitted rather than reported: the endpoints list what is live,
		// and the background worker deletes the rest within its sweep interval (#373 decision 2).
		if !sessionIsLive(&session, settings) {
			continue
		}
		valid = append(valid, session)
	}

	// One GetClientsByIDs over the union of client ids across the whole page, in place of the
	// per-session UserSessionClientsLoadClients the three loops used to call: at 50 sessions that
	// was 50 queries to name the handful of clients a deployment has (#373 decision 9).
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

// sessionIsLive is the one rule the session endpoints judge a stored session by: within the idle
// timeout and the maximum lifetime under the current settings. A session outside them is gone to
// the API, left out of the lists and answered 404 by the single-session GET and both session
// DELETEs, whether or not the background worker has swept its row yet (#373 decision 2, #651
// decisions 4 and 5).
func sessionIsLive(session *record.UserSession, settings *record.Settings) bool {
	idleTimeout, maxLifetime := settings.UserSessionLifetimes(session)
	return session.IsValid(time.Now().UTC(), idleTimeout, maxLifetime, nil)
}

// loadSessionClients fills in the Client on every UserSessionClient of every session given, in
// one lookup. It is UserSessionClientsLoadClients hoisted out of the per-session loop, and it
// keeps that method's refusal of an id with no row: a session naming a client that does not
// exist is a broken row rather than a session with one fewer client, and answering 200 with the
// client silently missing would hide it.
//
// The union it hands over is bounded by the deployment's client count and by nothing else, so
// GetClientsByIDs is the one that decides how many ids a single statement may bind; an id list
// longer than that is read in several statements there rather than refused by the engine (#373).
func loadSessionClients(ctx context.Context, database sessionDetailsDatabase, sessions []record.UserSession) error {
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
