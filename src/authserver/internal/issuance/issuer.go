package issuance

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
)

// tokenIssuerDatabase is what the token issuer needs: the claim on the code or refresh token being
// redeemed, the containment of a replayed refresh token's family and the record of it that a
// rotation checks, the user row a rotation takes first and the presented token's row it re-reads,
// the signing key, the claims
// that go into the tokens, and, for the implicit grant, the session row it takes and the
// transaction it takes it in.
type tokenIssuerDatabase interface {
	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error)
	CodeLoadClient(ctx context.Context, tx *sql.Tx, code *record.Code) error
	CodeLoadUser(ctx context.Context, tx *sql.Tx, code *record.Code) error
	CreateRefreshToken(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	GetClientByIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetCurrentSigningKey(ctx context.Context, tx *sql.Tx) (*record.KeyPair, error)
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	GetRefreshTokenByID(ctx context.Context, tx *sql.Tx, refreshTokenID int64) (*record.RefreshToken, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	GroupsLoadAttributes(ctx context.Context, tx *sql.Tx, groups []record.Group) error
	IsRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (bool, error)
	MarkCodeAsUsed(ctx context.Context, tx *sql.Tx, codeID int64) (bool, error)
	MarkRefreshTokenAsRevoked(ctx context.Context, tx *sql.Tx, refreshTokenID int64) (bool, error)
	RecordRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string, reason string) (bool, error)
	RefreshTokenLoadClient(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	RefreshTokenLoadUser(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	RevokeRefreshTokenFamily(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (int64, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UserHasProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	UserLoadAttributes(ctx context.Context, tx *sql.Tx, user *record.User) error
	UserLoadGroups(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// sessionBumper keeps a browser session alive when a refresh token bound to it is redeemed, which is
// the one session write a token grant makes. *usersession.Manager satisfies it.
type sessionBumper interface {
	BumpUserSession(ctx context.Context, sessionIdentifier string, clientID int64,
		authMethods string, acrLevel record.ACRLevel, ipAddress string) (*record.UserSession, error)
}

type TokenIssuer struct {
	database            tokenIssuerDatabase
	baseURL             string
	adminConsoleBaseURL string
	dataCipher          *encryption.DataCipher
	sessions            sessionBumper
	registry            *signinmethods.Registry
	now                 func() time.Time
}

func (ti *TokenIssuer) currentTime() time.Time {
	if ti.now != nil {
		return ti.now().UTC()
	}
	return time.Now().UTC()
}

// WithRegistry configures the sign-in method registry; nil uses signinmethods.Default().
func (ti *TokenIssuer) WithRegistry(registry *signinmethods.Registry) *TokenIssuer {
	if registry == nil {
		registry = signinmethods.Default()
	}
	ti.registry = registry
	return ti
}

func (ti *TokenIssuer) registryOrDefault() *signinmethods.Registry {
	if ti.registry == nil {
		return signinmethods.Default()
	}
	return ti.registry
}

func NewTokenIssuer(database tokenIssuerDatabase, baseURL string, adminConsoleBaseURL string,
	dataCipher *encryption.DataCipher, sessions sessionBumper) *TokenIssuer {
	return &TokenIssuer{
		database:            database,
		baseURL:             baseURL,
		adminConsoleBaseURL: adminConsoleBaseURL,
		dataCipher:          dataCipher,
		sessions:            sessions,
		registry:            signinmethods.Default(),
	}
}
