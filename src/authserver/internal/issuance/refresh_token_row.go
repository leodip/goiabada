package issuance

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// grantIsOffline reports whether an authorization-code grant is offline, from the
// AUTHORIZED scope rather than whatever a later request asked for. Mirrors the branch
// generateRefreshToken uses to choose the token type, so the two cannot disagree.
func grantIsOffline(authorizedScope string, sessionIdentifier string) bool {
	return oidc.HasOfflineAccessScope(authorizedScope) ||
		sessionIdentifier == ""
}

// generateRefreshToken signs a refresh token for a code-descended grant and inserts its row.
//
// jti is the new token's: on the code exchange the grant's identifier, which the access token issued
// beside it already names, and on a refresh a fresh one (#676 decision 1).
//
// tx is the transaction the row is inserted in and the session read behind the max lifetime runs
// in. An initial code exchange hands over its own so the user-row lock and account check commit
// with the first refresh token (#1220), and a rotation hands over its own so the child commits
// with the claim on its parent and the check of the family's revocation record (#132, #437).
//
// dpopThumbprint is the request's proof key, empty for none, which binds the token when
// refreshTokenBinding says so; code.Client must be loaded.
func (t *TokenIssuer) generateRefreshToken(ctx context.Context, tx *sql.Tx, settings *record.Settings, code *record.Code, scope string,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string, refreshToken *record.RefreshToken, jti string,
	dpopThumbprint string) (string, int64, error) {

	claims := make(jwt.MapClaims)

	claims["iss"] = settings.Issuer
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["jti"] = jti
	claims["aud"] = settings.Issuer
	claims["sub"] = code.User.Subject

	// Use Offline type if the offline_access scope was granted, or if the code names no session.
	// In both cases the refresh token cannot be bound to a user session. Shared with the access
	// token's sid decision through grantIsOffline, so the two cannot disagree about what "offline"
	// means.
	if grantIsOffline(scope, code.SessionIdentifier) {
		// offline refresh token (not related to user session)
		claims["typ"] = TokenTypeOffline.String()

		exp, err := t.getRefreshTokenExpiration(TokenTypeOffline, now, settings, &code.Client, nil)
		if err != nil {
			return "", 0, err
		}

		var maxLifetime int64
		if refreshToken != nil {
			// if we are refreshing a refresh token, we need to use the max lifetime of the original refresh token
			maxLifetime = refreshToken.MaxLifetime.Time.Unix()
		} else {
			maxLifetime, err = t.getRefreshTokenMaxLifetime(TokenTypeOffline, now, settings, &code.Client, nil)
			if err != nil {
				return "", 0, err
			}
		}
		claims["offline_access_max_lifetime"] = maxLifetime

		if exp < maxLifetime {
			claims["exp"] = exp
		} else {
			claims["exp"] = maxLifetime
		}

	} else {
		// normal refresh token (associated with user session)
		claims["typ"] = TokenTypeRefresh.String()
		claims["sid"] = code.SessionIdentifier

		userSession, err := t.getRefreshTokenUserSession(ctx, tx, code.SessionIdentifier)
		if err != nil {
			return "", 0, err
		}

		exp, err := t.getRefreshTokenExpiration(TokenTypeRefresh, now, settings, &code.Client, userSession)
		if err != nil {
			return "", 0, err
		}

		maxLifetime, err := t.getRefreshTokenMaxLifetime(TokenTypeRefresh, now, settings, &code.Client, userSession)
		if err != nil {
			return "", 0, err
		}

		if exp < maxLifetime {
			claims["exp"] = exp
		} else {
			claims["exp"] = maxLifetime
		}
	}
	claims["scope"] = scope

	refreshTokenEntity := &record.RefreshToken{
		RefreshTokenJTI:  jti,
		IssuedAt:         sql.NullTime{Time: now, Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Unix(claims["exp"].(int64), 0), Valid: true},
		CodeID:           sql.NullInt64{Int64: code.ID, Valid: true},
		RefreshTokenType: claims["typ"].(string),
		Scope:            claims["scope"].(string),
		Revoked:          false,
		DPoPJkt:          refreshTokenBinding(refreshToken, &code.Client, dpopThumbprint),
	}

	if refreshToken != nil {
		refreshTokenEntity.PreviousRefreshTokenJTI = refreshToken.RefreshTokenJTI
		refreshTokenEntity.FirstRefreshTokenJTI = refreshToken.FirstRefreshTokenJTI
		// Copied from the PARENT, never re-read from the code or the user. The parent may
		// have been promoted while the code was not, and reading the user's current value
		// would let an old grant launder itself into a new generation (#106 rule 5).
		refreshTokenEntity.AuthStateGeneration = refreshToken.AuthStateGeneration
	} else {
		// first refresh token issued
		refreshTokenEntity.FirstRefreshTokenJTI = jti
		refreshTokenEntity.AuthStateGeneration = code.AuthStateGeneration
	}

	// Store either max lifetime (for Offline type) or session identifier (for Refresh type)
	if claims["typ"].(string) == TokenTypeOffline.String() {
		t := time.Unix(claims["offline_access_max_lifetime"].(int64), 0)
		refreshTokenEntity.MaxLifetime = sql.NullTime{Time: t, Valid: true}
	} else {
		refreshTokenEntity.SessionIdentifier = claims["sid"].(string)
	}
	err := t.database.CreateRefreshToken(ctx, tx, refreshTokenEntity)
	if err != nil {
		return "", 0, err
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyIdentifier
	rt, err := token.SignedString(signingKey)
	if err != nil {
		return "", 0, errs.Wrap(err, "unable to sign refresh_token")
	}
	refreshExpiresIn := claims["exp"].(int64) - now.Unix()

	return rt, refreshExpiresIn, nil
}

// refreshTokenBinding is the DPoP key a new refresh token is bound to, as its RFC 7638 thumbprint,
// or NULL for an unbound token (RFC 9449 section 5, #42 decision 11).
//
// A rotation's child takes its parent's binding, never the request's: a bound family stays bound to
// its key whatever the client's type is now, and the rotation has already refused a request whose
// proof is not by that key (ErrRefreshTokenBindingMismatch). Otherwise, for the family's first token
// and for the refresh of an unbound family, the token is bound to the request's proof key when the
// client is public at that moment, and left unbound for a confidential client, whose client
// authentication already ties the token to it and whose key rotation the binding would take away.
// client is the client as the issuer loaded it for this grant.
func refreshTokenBinding(parent *record.RefreshToken, client *record.Client, dpopThumbprint string) sql.NullString {
	if parent != nil && parent.DPoPJkt.Valid {
		return parent.DPoPJkt
	}
	if client.IsPublic && dpopThumbprint != "" {
		return sql.NullString{String: dpopThumbprint, Valid: true}
	}
	return sql.NullString{}
}

// getRefreshTokenUserSession loads the user session backing a session-bound refresh token, on tx
// when the caller holds one: sqlitedb has one connection, so a read on nil waits on the connection
// the caller's transaction holds until the context expires (#139, #437).
func (t *TokenIssuer) getRefreshTokenUserSession(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error) {
	userSession, err := t.database.GetUserSessionBySessionIdentifier(ctx, tx, sessionIdentifier)
	if err != nil {
		return nil, err
	}
	if userSession == nil {
		// The session backing this Refresh token no longer exists: swept once it idled
		// out or reached its maximum lifetime, or torn down by a sign-out or a newer
		// sign-in from the same device. Named for the caller to answer: the initial
		// code exchange refuses the code (#530).
		return nil, errs.Wrapf(errSessionRowGone, "user session %q", sessionIdentifier)
	}
	return userSession, nil
}

func (t *TokenIssuer) getRefreshTokenExpiration(refreshTokenType TokenType, now time.Time, settings *record.Settings,
	client *record.Client, userSession *record.UserSession) (int64, error) {
	switch refreshTokenType {
	case TokenTypeOffline:
		refreshTokenExpirationInSeconds := client.OfflineIdleTimeoutInSeconds(settings.RefreshTokenOfflineIdleTimeoutInSeconds)
		exp := now.Add(time.Second * time.Duration(refreshTokenExpirationInSeconds)).Unix()
		return exp, nil
	case TokenTypeRefresh:
		idleTimeoutInSeconds, _ := settings.UserSessionLifetimes(userSession)
		exp := now.Add(time.Second * time.Duration(idleTimeoutInSeconds)).Unix()
		return exp, nil
	}
	return 0, errs.Errorf("invalid refresh token type: %v", refreshTokenType)
}

// errSessionRowGone names the ended-session condition behind a session-bound refresh token:
// the row its lifetimes are computed from is gone, swept once the session idled out or
// reached its maximum lifetime, or deleted by a sign-out or a newer sign-in from the same
// device. It is named rather than failed over inline, because the initial code exchange
// refuses it with invalid_grant, as a revoked code is refused (#530), and a rotation does too
// (ErrRefreshSessionGone).
var errSessionRowGone = errors.New("the user session backing a session-bound refresh token is gone")

// getRefreshTokenMaxLifetime is the instant a grant's refresh tokens stop being redeemable.
func (t *TokenIssuer) getRefreshTokenMaxLifetime(refreshTokenType TokenType, now time.Time, settings *record.Settings,
	client *record.Client, userSession *record.UserSession) (int64, error) {
	switch refreshTokenType {
	case TokenTypeOffline:
		maxLifetimeInSeconds := client.OfflineMaxLifetimeInSeconds(settings.RefreshTokenOfflineMaxLifetimeInSeconds)
		maxLifetime := now.Add(time.Second * time.Duration(maxLifetimeInSeconds)).Unix()
		return maxLifetime, nil
	case TokenTypeRefresh:
		if userSession == nil {
			return 0, errs.WithStack(errSessionRowGone)
		}
		_, maxLifetimeInSeconds := settings.UserSessionLifetimes(userSession)
		maxLifetime := userSession.Started.Add(
			time.Second * time.Duration(maxLifetimeInSeconds)).Unix()
		return maxLifetime, nil
	}
	return 0, errs.Errorf("invalid refresh token type: %v", refreshTokenType)
}

// generateRefreshTokenForROPC creates a refresh token specifically for ROPC flow.
// Unlike auth code flow, ROPC tokens store UserID and ClientID directly on the RefreshToken
// instead of referencing a Code entity. jti is generateRefreshToken's, and the binding is decided
// as it is there, from input.DPoPThumbprint and input.Client.
func (t *TokenIssuer) generateRefreshTokenForROPC(ctx context.Context, tx *sql.Tx, settings *record.Settings, input *ROPCGrantInput, scope string,
	now time.Time, signingKey *rsa.PrivateKey, keyIdentifier string, previousRefreshToken *record.RefreshToken, jti string) (string, int64, error) {

	claims := make(jwt.MapClaims)

	claims["iss"] = settings.Issuer
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["jti"] = jti
	claims["aud"] = settings.Issuer
	claims["sub"] = input.User.Subject

	// ROPC tokens are always Offline type since there's no browser session
	// (The user authenticates directly with username/password via API)
	claims["typ"] = TokenTypeOffline.String()

	exp, err := t.getRefreshTokenExpiration(TokenTypeOffline, now, settings, input.Client, nil)
	if err != nil {
		return "", 0, err
	}

	var maxLifetime int64
	if previousRefreshToken != nil {
		// if we are refreshing a refresh token, we need to use the max lifetime of the original refresh token
		maxLifetime = previousRefreshToken.MaxLifetime.Time.Unix()
	} else {
		maxLifetime = now.Add(time.Second * time.Duration(
			input.Client.OfflineMaxLifetimeInSeconds(settings.RefreshTokenOfflineMaxLifetimeInSeconds))).Unix()
	}
	claims["offline_access_max_lifetime"] = maxLifetime

	if exp < maxLifetime {
		claims["exp"] = exp
	} else {
		claims["exp"] = maxLifetime
	}

	claims["scope"] = scope

	// Create refresh token entity with direct UserID and ClientID (no Code reference)
	refreshTokenEntity := &record.RefreshToken{
		RefreshTokenJTI:  jti,
		IssuedAt:         sql.NullTime{Time: now, Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Unix(claims["exp"].(int64), 0), Valid: true},
		UserID:           sql.NullInt64{Int64: input.User.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: input.Client.ID, Valid: true},
		RefreshTokenType: claims["typ"].(string),
		Scope:            claims["scope"].(string),
		Revoked:          false,
		MaxLifetime:      sql.NullTime{Time: time.Unix(maxLifetime, 0), Valid: true},
		DPoPJkt:          refreshTokenBinding(previousRefreshToken, input.Client, input.DPoPThumbprint),
	}

	if previousRefreshToken != nil {
		refreshTokenEntity.PreviousRefreshTokenJTI = previousRefreshToken.RefreshTokenJTI
		refreshTokenEntity.FirstRefreshTokenJTI = previousRefreshToken.FirstRefreshTokenJTI
		// From the PARENT. The refresh path reloads the user, so reading input.User here
		// would stamp the current generation onto a grant authenticated under an older one
		// (#106 rule 5 and decision 13).
		refreshTokenEntity.AuthStateGeneration = previousRefreshToken.AuthStateGeneration
		// From the PARENT too: the password was checked once, when the family began (#125).
		refreshTokenEntity.AuthenticatedAt = previousRefreshToken.AuthenticatedAt
	} else {
		// first refresh token issued
		refreshTokenEntity.FirstRefreshTokenJTI = jti
		// The User snapshot the password validation returned, not a reload.
		refreshTokenEntity.AuthStateGeneration = input.User.AuthStateGeneration
		// The password grant's own instant, which its access and ID tokens carry too.
		refreshTokenEntity.AuthenticatedAt = sql.NullTime{Time: input.AuthenticatedAt, Valid: true}
	}

	err = t.database.CreateRefreshToken(ctx, tx, refreshTokenEntity)
	if err != nil {
		return "", 0, err
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyIdentifier
	rt, err := token.SignedString(signingKey)
	if err != nil {
		return "", 0, errs.Wrap(err, "unable to sign refresh_token")
	}
	refreshExpiresIn := claims["exp"].(int64) - now.Unix()

	return rt, refreshExpiresIn, nil
}
