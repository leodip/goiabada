package accountops

import (
	"context"
	"database/sql"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
)

// ConsentsDatabase is the narrow database port for listing and withdrawing the
// caller's own consents.
type ConsentsDatabase interface {
	revocation.Database

	DeleteUserConsent(ctx context.Context, tx *sql.Tx, userConsentID int64) (bool, error)
	GetConsentsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserConsent, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserConsentByID(ctx context.Context, tx *sql.Tx, userConsentID int64) (*record.UserConsent, error)
	UserConsentsLoadClients(ctx context.Context, tx *sql.Tx, userConsents []record.UserConsent) error
}

// DeleteConsentInput holds the plain inputs for withdrawing one consent.
type DeleteConsentInput struct {
	Subject   string
	ConsentID int64
	Settings  *record.Settings
}

// ListConsents returns the caller's stored consents with hydrated clients.
func ListConsents(ctx context.Context, database ConsentsDatabase, subject string) ([]record.UserConsent, error) {
	user, err := database.GetUserBySubject(ctx, nil, subject)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	consents, err := database.GetConsentsByUserID(ctx, nil, user.ID)
	if err != nil {
		return nil, err
	}

	if err := database.UserConsentsLoadClients(ctx, nil, consents); err != nil {
		return nil, err
	}
	return consents, nil
}

// DeleteConsent verifies ownership and withdraws consentID by disconnecting its
// client in one transaction, emitting audits and back-channel logout tokens.
func DeleteConsent(
	ctx context.Context,
	database ConsentsDatabase,
	auditLogger AuditLogger,
	logoutTokens LogoutTokenSender,
	in DeleteConsentInput,
) error {
	user, err := database.GetUserBySubject(ctx, nil, in.Subject)
	if err != nil {
		return err
	}
	if user == nil {
		return ErrUserNotFound
	}

	consent, err := database.GetUserConsentByID(ctx, nil, in.ConsentID)
	if err != nil {
		return err
	}
	if consent == nil {
		return ErrConsentNotFound
	}
	if consent.UserID != user.ID {
		return ErrForbidden
	}

	result, err := revocation.DisconnectClientTx(ctx, database, consent.UserID, consent.ClientID,
		revocation.LiveUnder(in.Settings), func(tx *sql.Tx) (bool, error) {
			return database.DeleteUserConsent(ctx, tx, in.ConsentID)
		})
	if err != nil {
		return err
	}
	if !result.Changed() {
		return ErrConsentNotFound
	}

	if result.ConsentDeleted {
		auditLogger.Log(ctx, audit.EventDeletedOwnUserConsent, map[string]interface{}{
			"user_id":        user.ID,
			"consent_id":     in.ConsentID,
			"logged_in_user": in.Subject,
		})
	}
	revocation.LogDisconnectedClient(ctx, auditLogger, consent.UserID, consent.ClientID,
		in.Subject, result)
	logoutTokens.Send(ctx, in.Settings.Issuer, result.LogoutDeliveries)

	return nil
}
