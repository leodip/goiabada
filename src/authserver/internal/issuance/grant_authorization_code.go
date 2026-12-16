package issuance

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/userclaims"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// ErrCodeNotClaimed is a redemption that lost the claim on its code: no row changed when it was
// marked used. Usually another request redeemed the same code concurrently and won, and since #129
// it can also mean the code was revoked between validation and the claim because its session was
// terminated. The two are not distinguishable here and need not be: both are refused generically.
var ErrCodeNotClaimed = errors.New("the authorization code was no longer unused when it was claimed")

// ErrAuthorizationCodeUserDisabled means the code's user was disabled after validation and before
// the grant wrote its first refresh token (#1220). The code was already claimed and stays spent;
// nothing is issued. The token endpoint answers with the authorization code grant's generic
// invalid_grant refusal and writes audit.EventUserDisabled, matching a validation-time refusal.
var ErrAuthorizationCodeUserDisabled = errors.New("the authorization code's user account is disabled")

// ErrAuthorizationCodeStale means the code's user was deleted or had their authentication
// generation advanced after validation and before the grant wrote its first refresh token (#1220).
// The code was already claimed and stays spent; nothing is issued. The token endpoint answers with
// the authorization code grant's generic invalid_grant refusal and writes no user_disabled event.
var ErrAuthorizationCodeStale = errors.New("the authorization code's authentication is no longer current")

// IssueAuthorizationCodeGrant redeems a validated authorization code: it claims the code, then
// mints the access token, the ID token when openid was granted, and the first refresh token.
//
// The claim is a compare-and-set on `used`, made BEFORE anything is minted. Redemption spans a read
// in the validator and this mark, so a plain read then unconditional update leaves a window in which
// two concurrent requests both observe used=false and both mint tokens. MarkCodeAsUsed returns true
// only for the request that flips the flag, which is the one winner allowed to proceed (#77).
//
// A failed mint after a successful claim consumes the code, and the client must authenticate again.
// That is acceptable, since codes are one-time and 60 seconds lived, and it is the price of never
// issuing two token sets from one code.
//
// A lost claim is ErrCodeNotClaimed, and it runs no session-wide reuse cascade. In the race the
// winner is a legitimate redemption in flight (a concurrent duplicate still had to carry the right
// PKCE verifier), and tearing the session down would fight its mint on the same rows; in the revoked
// case the session is already gone and its grants already swept. Reuse protection is not weakened:
// a genuine LATER replay of a used code is detected by the validator and cascaded by the token
// handler (#77).
//
// dpopThumbprint binds the access token to the request's proof key, empty for a bearer token, and a
// public client's refresh token too, the first of its family (#42 decision 11).
func (t *TokenIssuer) IssueAuthorizationCodeGrant(ctx context.Context, settings *record.Settings,
	code *record.Code, dpopThumbprint string) (*oauth.TokenResponse, error) {

	claimed, err := t.database.MarkCodeAsUsed(ctx, nil, code.ID)
	if err != nil {
		return nil, err
	}
	if !claimed {
		slog.DebugContext(ctx, "code could not be claimed, rejecting the redemption",
			"grant_type", oidc.GrantTypeAuthorizationCode.String(),
			"code_id", code.ID)
		return nil, ErrCodeNotClaimed
	}

	return t.mintAuthorizationCodeTokens(ctx, settings, code, dpopThumbprint)
}

// mintAuthorizationCodeTokens mints a claimed code's tokens and inserts its first refresh token.
func (t *TokenIssuer) mintAuthorizationCodeTokens(ctx context.Context, settings *record.Settings,
	code *record.Code, dpopThumbprint string) (*oauth.TokenResponse, error) {

	err := t.database.CodeLoadClient(ctx, nil, code)
	if err != nil {
		return nil, err
	}

	tokenExpirationInSeconds := tokenLifetimeSeconds(settings, &code.Client)

	var tokenResponse = oauth.TokenResponse{
		TokenType: ResponseTokenType(dpopThumbprint),
		ExpiresIn: int64(tokenExpirationInSeconds),
	}

	privKey, keyIdentifier, err := t.loadSigningKey(ctx, nil)
	if err != nil {
		return nil, err
	}

	now := t.currentTime()

	// access_token -----------------------------------------------------------------------

	err = t.database.CodeLoadUser(ctx, nil, code)
	if err != nil {
		return nil, err
	}

	scopes := strings.Split(code.Scope, " ")
	roles, err := userclaims.LoadGroupsAttributesAndRoles(ctx, t.database, nil, &code.User, scopes)
	if err != nil {
		return nil, err
	}

	// The grant's identifier is the jti its first refresh token takes, fixed here so the access token
	// minted before that token can name its grant (#676 decision 1).
	grantID := uuid.New()

	// nil parent: this is the initial code exchange, so the code is the authorizing credential.
	accessTokenStr, err := t.generateAccessToken(ctx, nil, settings, code, roles, code.Scope, now, privKey, keyIdentifier, nil, grantID, dpopThumbprint)
	if err != nil {
		return nil, err
	}
	tokenResponse.AccessToken = accessTokenStr
	tokenResponse.Scope = code.Scope

	// id_token ---------------------------------------------------------------------------

	if slices.Contains(scopes, "openid") {
		idTokenStr, idTokenErr := t.generateIDToken(ctx, nil, settings, code, roles, code.Scope, now, privKey, keyIdentifier, nil)
		if idTokenErr != nil {
			return nil, idTokenErr
		}
		tokenResponse.IDToken = idTokenStr
	}

	// refresh_token ----------------------------------------------------------------------

	// Recheck the account and insert the first refresh token in one transaction under the
	// user's row lock (#1220), matching the password grant (#1206) and account revocation's
	// users-first lock order:
	//
	//  - Account revocation advances auth_state_generation (and disables or deletes the user)
	//    under the user's row lock before sweeping grants.
	//  - If account revocation committed first, this read sees the missing account, disabled
	//    flag or advanced generation and refuses without writing a refresh token. Disabled is
	//    checked before the generation so a concurrent disable preserves its user_disabled
	//    audit reason, while an account disabled and enabled again is still refused on its
	//    advanced generation without writing user_disabled.
	//  - If issuance commits first, the revocation's sweep sees the newly inserted refresh
	//    token and applies the account change to it.
	//
	// The code claim above stays committed separately before this transaction, so a refused
	// exchange leaves the code spent and preserves single-use and replay semantics.
	// Opened through RunInTransaction so a deadlock reruns the locking read, account checks,
	// session lookup and insert together (#301).
	var refreshToken string
	var refreshExpiresIn int64
	err = t.database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		currentUser, readErr := t.database.GetUserByIDForUpdate(ctx, tx, code.UserID)
		if readErr != nil {
			return readErr
		}
		if currentUser == nil {
			return errs.WithStack(ErrAuthorizationCodeStale)
		}
		if !currentUser.Enabled {
			return errs.WithStack(ErrAuthorizationCodeUserDisabled)
		}
		if currentUser.AuthStateGeneration != code.AuthStateGeneration {
			return errs.WithStack(ErrAuthorizationCodeStale)
		}
		rt, exp, writeErr := t.generateRefreshToken(ctx, tx, settings, code, code.Scope, now, privKey, keyIdentifier, nil, grantID,
			dpopThumbprint)
		if writeErr != nil {
			return writeErr
		}
		refreshToken = rt
		refreshExpiresIn = exp
		return nil
	})
	if err != nil {
		if errors.Is(err, errSessionRowGone) {
			// The code's session has ended since it was issued (a sign-out, a newer sign-in
			// from the same device, the sweep), so the grant is refused as a revoked code is.
			// Its access and ID tokens carry a sid naming a session the server no longer
			// holds, which /userinfo and the APIs refuse at once. The code is spent, as with
			// any failed mint after the claim (#530).
			slog.DebugContext(ctx, "code's session is gone, rejecting the redemption",
				"grant_type", oidc.GrantTypeAuthorizationCode.String(),
				"code_id", code.ID)
			return nil, oauth.NewErrorDetailWithHTTPStatus("invalid_grant", "Code is invalid.", http.StatusBadRequest)
		}
		return nil, err
	}
	tokenResponse.RefreshToken = refreshToken
	tokenResponse.RefreshExpiresIn = refreshExpiresIn

	return &tokenResponse, nil
}
