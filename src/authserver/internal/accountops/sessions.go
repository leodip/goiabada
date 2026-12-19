package accountops

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/api"
)

// SessionsDatabase is the narrow database port for listing and ending the
// caller's own sessions.
type SessionsDatabase interface {
	usersession.SessionDetailsDatabase
	revocation.Database

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserSessionByID(ctx context.Context, tx *sql.Tx, userSessionID int64) (*record.UserSession, error)
	GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error)
	UserSessionsLoadClients(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error
}

// ListSessionsInput holds the plain inputs for listing a user's live sessions.
type ListSessionsInput struct {
	Subject          string
	CurrentSessionID string
	Settings         *record.Settings
}

// EndSessionInput holds the plain inputs for ending one of the caller's own
// sessions.
type EndSessionInput struct {
	Subject   string
	SessionID int64
	Settings  *record.Settings
}

// ListSessions returns the caller's live sessions with hydrated client
// identifiers and IsCurrent marking.
func ListSessions(ctx context.Context, database SessionsDatabase, in ListSessionsInput) ([]api.UserSessionDetailResponse, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	userSessions, err := database.GetUserSessionsByUserID(ctx, nil, user.ID)
	if err != nil {
		return nil, err
	}

	if err := database.UserSessionsLoadClients(ctx, nil, userSessions); err != nil {
		return nil, err
	}

	return usersession.BuildSessionDetails(ctx, database, userSessions, in.Settings, in.CurrentSessionID)
}

// EndSession terminates one live session owned by the caller (including the
// current session), emits audit events, and sends back-channel logout tokens.
func EndSession(
	ctx context.Context,
	database SessionsDatabase,
	auditLogger AuditLogger,
	logoutTokens LogoutTokenSender,
	in EndSessionInput,
) error {
	us, err := database.GetUserSessionByID(ctx, nil, in.SessionID)
	if err != nil {
		return err
	}
	if us == nil {
		return ErrSessionNotFound
	}

	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return err
	}
	if user == nil || us.UserID != user.ID {
		return ErrForbidden
	}

	// Checked after ownership so another user's session is always ErrForbidden
	// whether dead or live (#651 decision 5).
	if !usersession.SessionIsLive(us, in.Settings) {
		return ErrSessionNotFound
	}

	result, err := revocation.TerminateUserSessionTx(ctx, database, us, true)
	if err != nil {
		return err
	}

	auditLogger.Log(ctx, audit.EventDeletedUserSession, map[string]interface{}{
		"user_session_id": in.SessionID,
		"user_id":         us.UserID,
		"logged_in_user":  in.Subject,
		"reason":          audit.DeletedUserSessionEndedByUser,
	})
	revocation.LogTerminatedUserSession(ctx, auditLogger, us, in.Subject, result)
	logoutTokens.Send(ctx, in.Settings.Issuer, result.LogoutDeliveries)

	return nil
}
