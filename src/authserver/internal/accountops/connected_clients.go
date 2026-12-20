package accountops

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/api"
)

// ConnectedClientsDatabase is the narrow database port for listing and
// disconnecting the caller's connected clients.
type ConnectedClientsDatabase interface {
	revocation.ConnectedClientsDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// ListConnectedClientsInput holds the plain inputs for listing a user's
// connected clients.
type ListConnectedClientsInput struct {
	Subject        string
	CallerClientID string
	Now            time.Time
}

// DisconnectConnectedClientInput holds the plain inputs for disconnecting a
// client from the caller's account.
type DisconnectConnectedClientInput struct {
	Subject  string
	ClientID int64
	Settings *record.Settings
}

// ConnectedClientRow is a connected client entry with its live TrustedFirstParty
// flag so server-rendered account cards can word authserver:manage-account
// accurately without changing api.ConnectedClientResponse's wire shape.
type ConnectedClientRow struct {
	api.ConnectedClientResponse
	TrustedFirstParty bool
}

// ListConnectedClients lists the caller's connected clients (those with stored
// consents or live refresh tokens), marking CallerClientID as current.
func ListConnectedClients(ctx context.Context, database ConnectedClientsDatabase, in ListConnectedClientsInput) ([]ConnectedClientRow, error) {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	connected, err := revocation.ConnectedClientsOf(ctx, database, user.ID, now)
	if err != nil {
		return nil, err
	}

	rows := make([]ConnectedClientRow, 0, len(connected))
	for _, c := range connected {
		isCurrent := in.CallerClientID != "" && c.Client.ClientIdentifier == in.CallerClientID
		rows = append(rows, ConnectedClientRow{
			ConnectedClientResponse: apimapping.ToAccountConnectedClientResponse(c.Client, c.Consent, c.GrantScope, isCurrent),
			TrustedFirstParty:       c.Client.IsTrustedFirstParty(),
		})
	}
	return rows, nil
}

// DisconnectConnectedClient disconnects clientID from the caller, deleting any
// stored consent, revoking codes and refresh tokens, emitting audits, and
// sending back-channel logout deliveries.
func DisconnectConnectedClient(
	ctx context.Context,
	database ConnectedClientsDatabase,
	auditLogger AuditLogger,
	logoutTokens LogoutTokenSender,
	in DisconnectConnectedClientInput,
) error {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}

	client, err := database.GetClientByID(ctx, nil, in.ClientID)
	if err != nil {
		return err
	}
	if client == nil {
		return ErrClientNotFound
	}

	result, consentID, err := revocation.DisconnectClient(ctx, database, user.ID, client.ID, in.Settings)
	if err != nil {
		return err
	}
	if !result.Changed() {
		return ErrNothingHeldWithClient
	}

	if result.ConsentDeleted {
		auditLogger.Log(ctx, audit.EventDeletedOwnUserConsent, map[string]interface{}{
			"user_id":        user.ID,
			"consent_id":     consentID,
			"logged_in_user": in.Subject,
		})
	}
	revocation.LogDisconnectedClient(ctx, auditLogger, user.ID, client.ID, in.Subject, result)
	logoutTokens.Send(ctx, in.Settings.Issuer, result.LogoutDeliveries)

	return nil
}
