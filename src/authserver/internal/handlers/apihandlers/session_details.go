package apihandlers

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/api"
)

type sessionDetailsDatabase = usersession.SessionDetailsDatabase

func buildSessionDetails(
	ctx context.Context,
	database sessionDetailsDatabase,
	sessions []record.UserSession,
	settings *record.Settings,
	currentSid string,
) ([]api.UserSessionDetailResponse, error) {
	return usersession.BuildSessionDetails(ctx, database, sessions, settings, currentSid)
}

func sessionIsLive(session *record.UserSession, settings *record.Settings) bool {
	return usersession.SessionIsLive(session, settings)
}
