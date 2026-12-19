package apihandlers

import (
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// sessionSettings and liveSession are shared test fixtures for session handler tests; the
// BuildSessionDetails unit suite lives beside usersession.BuildSessionDetails in
// internal/usersession/details_test.go.
var sessionSettings = &record.Settings{
	Issuer:                          "https://auth.example.com",
	UserSessionIdleTimeoutInSeconds: 86400,
	UserSessionMaxLifetimeInSeconds: 604800,
}

func liveSession(id int64, identifier string, clientIDs ...int64) record.UserSession {
	now := time.Now().UTC()
	session := record.UserSession{
		ID:                id,
		SessionIdentifier: identifier,
		Started:           now.Add(-time.Hour),
		LastAccessed:      now.Add(-time.Minute),
		UserID:            42,
	}
	for _, clientID := range clientIDs {
		session.Clients = append(session.Clients, record.UserSessionClient{
			UserSessionID: id,
			ClientID:      clientID,
			Started:       now.Add(-time.Hour),
			LastAccessed:  now.Add(-time.Minute),
		})
	}
	return session
}
