package revocation

import (
	"context"
	"database/sql"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// ConnectedClientsDatabase is what listing and disconnecting a user's connected clients needs on
// either API: the user's consents and live grants and the clients those name, plus the consent
// deletion callback beside revocation.Database (#135 decisions 1, 2 and 4).
type ConnectedClientsDatabase interface {
	Database

	DeleteUserConsent(ctx context.Context, tx *sql.Tx, userConsentID int64) (bool, error)
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetConsentByUserIDAndClientIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
	GetConsentsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserConsent, error)
	GetLiveGrantsByUserID(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) ([]record.LiveGrant, error)
}

// ConnectedClient is one client a user is connected to: the client, its stored consent or nil,
// and the merged scopes its live refresh-token grants record.
type ConnectedClient struct {
	Client     *record.Client
	Consent    *record.UserConsent
	GrantScope string
}

// ConnectedClientsOf reads the clients the user is connected to, in client id order: every client
// the user holds a stored consent with or a live refresh token with (#135 decision 4). Each
// client's GrantScope is the scopes its live refresh tokens record, in the order they first appear
// across tokens taken oldest first, each once.
func ConnectedClientsOf(ctx context.Context, database ConnectedClientsDatabase, userID int64,
	now time.Time) ([]ConnectedClient, error) {

	consents, err := database.GetConsentsByUserID(ctx, nil, userID)
	if err != nil {
		return nil, err
	}
	grants, err := database.GetLiveGrantsByUserID(ctx, nil, userID, now)
	if err != nil {
		return nil, err
	}

	consentOf := map[int64]*record.UserConsent{}
	for i := range consents {
		if _, seen := consentOf[consents[i].ClientID]; !seen {
			consentOf[consents[i].ClientID] = &consents[i]
		}
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].RefreshTokenID < grants[j].RefreshTokenID })
	scopesOf := map[int64][]string{}
	for _, grant := range grants {
		for _, scope := range strings.Fields(grant.Scope) {
			if !slices.Contains(scopesOf[grant.ClientID], scope) {
				scopesOf[grant.ClientID] = append(scopesOf[grant.ClientID], scope)
			}
		}
		if _, listed := scopesOf[grant.ClientID]; !listed {
			scopesOf[grant.ClientID] = []string{}
		}
	}

	clientIDs := make([]int64, 0, len(consentOf)+len(scopesOf))
	for clientID := range consentOf {
		clientIDs = append(clientIDs, clientID)
	}
	for clientID := range scopesOf {
		if _, withConsent := consentOf[clientID]; !withConsent {
			clientIDs = append(clientIDs, clientID)
		}
	}
	sort.Slice(clientIDs, func(i, j int) bool { return clientIDs[i] < clientIDs[j] })

	clients, err := database.GetClientsByIDs(ctx, nil, clientIDs)
	if err != nil {
		return nil, err
	}
	clientOf := map[int64]*record.Client{}
	for i := range clients {
		clientOf[clients[i].ID] = &clients[i]
	}

	connected := make([]ConnectedClient, 0, len(clientIDs))
	for _, clientID := range clientIDs {
		client, found := clientOf[clientID]
		if !found {
			continue
		}
		connected = append(connected, ConnectedClient{
			Client:     client,
			Consent:    consentOf[clientID],
			GrantScope: strings.Join(scopesOf[clientID], " "),
		})
	}
	return connected, nil
}

// DeleteUserClientConsent builds the consent-deletion callback shared by self-service and
// administrative connected-client disconnects (#135 decision 1, #1135).
func DeleteUserClientConsent(ctx context.Context, database ConnectedClientsDatabase, userID int64,
	clientID int64, consentID *int64) func(tx *sql.Tx) (bool, error) {
	return func(tx *sql.Tx) (bool, error) {
		*consentID = 0
		consent, getErr := database.GetConsentByUserIDAndClientIDForUpdate(ctx, tx, userID, clientID)
		if getErr != nil || consent == nil {
			return false, getErr
		}
		*consentID = consent.ID
		return database.DeleteUserConsent(ctx, tx, consent.ID)
	}
}

// DisconnectClient disconnects clientID from userID, deleting any stored consent and revoking
// unredeemed codes and refresh tokens in one transaction (#135 decisions 1 and 2).
func DisconnectClient(ctx context.Context, database ConnectedClientsDatabase, userID int64, clientID int64,
	settings *record.Settings) (DisconnectResult, int64, error) {

	var consentID int64
	result, err := DisconnectClientTx(ctx, database, userID, clientID,
		LiveUnder(settings), DeleteUserClientConsent(ctx, database, userID, clientID, &consentID))
	if err != nil || !result.ConsentDeleted {
		consentID = 0
	}
	return result, consentID, err
}

// DisconnectClientWithBeforeHook is DisconnectClient through DisconnectClientWithHooksTx so
// administrative callers can lock and re-check policy before recipient reads, consent deletion,
// and grant sweeps (#1135 decision 6).
func DisconnectClientWithBeforeHook(ctx context.Context, database ConnectedClientsDatabase, userID int64,
	clientID int64, settings *record.Settings,
	beforeDisconnect func(tx *sql.Tx) error) (DisconnectResult, int64, error) {

	var consentID int64
	result, err := DisconnectClientWithHooksTx(ctx, database, userID, clientID,
		LiveUnder(settings), DisconnectHooks{
			BeforeDisconnect: beforeDisconnect,
			DeleteConsent:    DeleteUserClientConsent(ctx, database, userID, clientID, &consentID),
		})
	if err != nil || !result.ConsentDeleted {
		consentID = 0
	}
	return result, consentID, err
}
