package issuance

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/userclaims"
	"github.com/leodip/goiabada/authserver/internal/uuid"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// RefreshTokenGrantInput is what a refresh redemption reads: the presented token as the validator
// read it, the client that owns it, the narrower scope the request asked for (empty keeps the
// token's own), and which grant minted the token.
//
// IsROPC is the validator's answer and is not derived again here, so the two cannot disagree about
// what a password grant's token is. A password grant's token carries no code: its user and client
// are on the token row. Otherwise they are on RefreshToken.Code, which the validator loaded.
type RefreshTokenGrantInput struct {
	Client         *record.Client
	RefreshToken   *record.RefreshToken
	ScopeRequested string
	IsROPC         bool
	// DPoPThumbprint is the request's proof key, empty for none. It binds the new access token, and
	// the new refresh token of a public client's unbound family; a bound family's token is refreshed
	// only with a proof by its own key (#42 decision 11).
	DPoPThumbprint string
}

// RefreshOutcome is what a successful refresh did besides answering, for the token handler's audit.
type RefreshOutcome struct {
	// BumpedSession is the browser session the refresh kept alive: nil for a password grant's token,
	// which has no session, for a token bound to none, and when the bump failed (#701).
	BumpedSession *record.UserSession
}

// RefreshTokenReplayedError is a refresh whose token was already revoked when it was read, answered
// after its rotation family was contained. FamilyRevokedCount is how many live members containment
// revoked, and FamilyRecorded is whether this containment wrote the family's revocation record;
// either one is what makes the replay worth an audit event.
type RefreshTokenReplayedError struct {
	FamilyRevokedCount int64
	FamilyRecorded     bool
}

func (e *RefreshTokenReplayedError) Error() string {
	return fmt.Sprintf("the presented refresh token was already revoked; containment revoked %d live family members",
		e.FamilyRevokedCount)
}

// RevokedFamilyReasonReplay is the reason a family's revocation record carries when containment
// wrote it, after a revoked refresh token was presented again.
const RevokedFamilyReasonReplay = "refresh_token_replay"

var (
	// ErrRefreshFlowDisabled is a refresh whose token was minted by a flow now switched off for its
	// client (#250).
	ErrRefreshFlowDisabled = errors.New("the flow that issued the refresh token is disabled for the client")

	// ErrRefreshTokenNotClaimed is a refresh that lost the claim on its token: the row was no longer
	// live when it was marked revoked (#128).
	ErrRefreshTokenNotClaimed = errors.New("the refresh token was no longer live when it was claimed")

	// ErrRefreshFamilyRevoked is a refresh whose family was recorded as revoked between the
	// validator's read and the rotation's own transaction: a revocation that ends a family
	// (package revocation) or replay containment committed in that gap. The rotation rolls back,
	// so the claim on the presented token is undone and no child is inserted (#132, #259).
	ErrRefreshFamilyRevoked = errors.New("the refresh token's family was revoked before its rotation committed")

	// ErrRefreshSessionGone is a refresh whose user session ended between the validator's read and
	// the rotation's own. The rotation rolls back, so the presented token is not spent; it is
	// refused all the same, because the session's end is what ends it.
	ErrRefreshSessionGone = errors.New("the refresh token's user session ended before its rotation committed")

	// ErrRefreshTokenBindingMismatch is a refresh of a token bound to a DPoP key whose request did
	// not prove that key: it carried no proof, or one by another key (#42 decision 11). The token
	// endpoint's validator refuses such a request before the issuer is asked; the rotation refuses it
	// again, on the row it holds, and rolls back, so nothing is claimed.
	ErrRefreshTokenBindingMismatch = errors.New("the refresh token is bound to a DPoP key the request did not prove")
)

// IssueRefreshTokenGrant redeems a validated refresh (RFC 6749 section 6). In order: it contains the
// family of a token that was already revoked, refuses a token whose issuing flow is switched off,
// then in ONE transaction takes the token's user row, claims the presented token, checks that the
// family is not recorded as revoked, re-reads the presented token, and mints the new token set and
// inserts its child, and finally bumps the browser session a code-descended token is bound to.
//
// The claim and the insert share a transaction so that a revocation of the family cannot fall
// between them: it either commits before the check, which refuses the rotation and rolls the claim
// back, or after the insert, when it finds the child and revokes it too, or in the window between,
// where the child is born into a family that is already recorded and the validator refuses it (#132,
// #259). The session bump opens a transaction of its own and stays after the commit, and a bump
// that fails is logged rather than answered, since the presented token is spent by then (#701).
//
// The user's row comes first, so a credential change that revokes the user's grants and this
// rotation serialize on it: the change takes that row before it moves a generation or sweeps a
// token, and a rotation that arrives second reads the token as the change left it, where before it
// stamped the child from the copy the validator read and could insert one the next refresh refuses
// (#131).
//
// A refusal is a *RefreshTokenReplayedError, ErrRefreshFlowDisabled, ErrRefreshTokenNotClaimed,
// ErrRefreshFamilyRevoked, ErrRefreshSessionGone or ErrRefreshTokenBindingMismatch, which the token
// handler answers; anything else is a fault.
func (t *TokenIssuer) IssueRefreshTokenGrant(ctx context.Context, settings *record.Settings,
	input *RefreshTokenGrantInput) (*oauth.TokenResponse, *RefreshOutcome, error) {

	refreshToken := input.RefreshToken
	if refreshToken.Revoked {
		// The validation-time read observed this token already revoked, so it is a replay
		// CANDIDATE: rotation retired it and it came back. Contain the whole rotation family, since
		// a thief holding one member can otherwise keep rotating while the victim is locked out
		// (#128).
		//
		// Attempt containment even though the server cannot distinguish a malicious replay from a
		// legitimate concurrent duplicate whose lookup landed after the winner's claim. That is RFC
		// 9700 Section 4.14.2's strict model, and it is deliberate: no overlap window, because any
		// window leaves the defining theft scenario uncontained.
		//
		// The handler audits after it returns, so an audit row is never written for a containment
		// that rolled back.
		revokedCount, recorded, err := t.containRefreshTokenFamily(ctx, refreshToken.FirstRefreshTokenJTI)
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, &RefreshTokenReplayedError{FamilyRevokedCount: revokedCount, FamilyRecorded: recorded}
	}

	// A refresh is governed by the switch of the flow that ISSUED the token, not by the
	// authorization code flag alone. Until this landed every refresh was refused on
	// !AuthorizationCodeEnabled, so an ROPC-only client could never redeem the token ROPC handed
	// it, and turning ROPC off stopped nothing already issued (#250).
	//
	// It sits BELOW containment on purpose. A stolen token replayed while its flow is switched off
	// must still revoke its rotation family and still be audited; refusing first would leave the
	// family live and the theft unrecorded.
	//
	// It sits ABOVE MarkRefreshTokenAsRevoked on purpose too, so a token this refuses is not spent:
	// the operator may turn the switch back on, and a live token should still be live when they do.
	//
	// The ROPC arm resolves the global setting rather than reading only the per-client override,
	// because the password grant does. Otherwise turning the global switch off would block new
	// logins while inheriting clients kept refreshing indefinitely, which is not what the switch
	// says it does.
	if !input.Client.IsRefreshIssuingFlowEnabled(input.IsROPC, settings.ResourceOwnerPasswordCredentialsEnabled) {
		return nil, nil, ErrRefreshFlowDisabled
	}

	// Atomically claim the row before minting anything. Until this landed the token was read
	// during validation and then written unconditionally, so two presentations of one refresh
	// token could both observe revoked = false and each mint a token set (#128).
	//
	// A false return does NOT mean specifically "another rotation claimed it". It means the row is
	// no longer live, which a concurrent rotation, a concurrent security revocation such as
	// revocation.RevokeUserAuthState, or the row having been deleted all produce.
	//
	// Refusing without any family cascade follows from that AMBIGUITY, not from the three cases
	// being individually harmless. One of them is a concurrent rotation whose freshly minted child a
	// cascade would destroy, and nothing here can tell which case this is, so containment must not
	// fire. Same reasoning as the authorization code's lost claim (#77): it protects the requests
	// whose lookup preceded the winning claim, so a legitimate double-submit does not tear down the
	// winner's mint in flight.
	//
	// A credential-change revocation is genuinely benign here, since it advanced the user's
	// generation and the validator rejects the whole family before this runs. A DELETED row is an
	// accepted residual: deletion is row-scoped and says nothing about descendants, so live family
	// members can outlive their deleted ancestor without being contained on this path. Containment
	// still fires on the next replay presented against any surviving member, because that request
	// reads its own row revoked.
	//
	// It does not protect EVERY concurrent duplicate. One whose lookup lands after the winner's
	// claim reads the row already revoked and takes the containment branch above instead. That is
	// the strict rotation policy, chosen deliberately: the server cannot tell a delayed legitimate
	// duplicate from a malicious replay from the token and the row alone.
	//
	// The user's row is the first statement of the rotation's transaction, the claim the second, and
	// every read and write after them runs on that transaction. A lost claim or a revoked family
	// leaves the body as an error, so the helper rolls the transaction back: nothing is claimed and
	// nothing is inserted.
	//
	// The body is safe to rerun after a deadlock (#301): the presented token is only read, every
	// token minted carries a fresh jti, and tokenResponse is whatever the attempt that committed
	// minted.
	var tokenResponse *oauth.TokenResponse
	err := t.database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		// The user's row, taken BEFORE anything else, as issuance takes the session row first (#139).
		// revocation.RevokeUserAuthState begins by writing this row, both through the credential
		// write that calls it and through the generation's increment, so whichever of the two reaches
		// it second waits for the other to commit. A rotation that waited then reads its token as the
		// change left it, promoted or revoked. One that went first inserts its child before the change
		// starts, and the change's sweep finds it. Both take the user row first, so the pair cannot
		// deadlock on each other (#131, #301). Only a lock on the user: updated_at is left alone.
		if err := t.database.AcquireUserRow(ctx, tx, refreshOwnerUserID(input)); err != nil {
			return err
		}

		claimed, err := t.database.MarkRefreshTokenAsRevoked(ctx, tx, refreshToken.ID)
		if err != nil {
			return err
		}
		if !claimed {
			slog.DebugContext(ctx, "refresh token was no longer live at claim time, rejecting",
				"grant_type", oidc.GrantTypeRefreshToken.String(),
				"refresh_token_id", refreshToken.ID)
			return ErrRefreshTokenNotClaimed
		}

		// The family's record, read on the rotation's own transaction and BELOW the claim. The
		// validator asked the same question at presentation, but a revocation that ends a family
		// (package revocation) or replay containment can commit between that read and this claim,
		// and the live-row sweep it ran found no child to revoke, because this rotation had not
		// inserted one yet. The record is what that
		// sweep left behind for this check to find. Without it the rotation goes on to insert a live
		// child into a family the operator believes is revoked, and nothing but a record refuses it
		// (#132, #259). A revocation that commits after this read and before the insert leaves the
		// child born into a recorded family, which the validator refuses when it is presented.
		revoked, err := t.database.IsRefreshTokenFamilyRevoked(ctx, tx, refreshToken.FirstRefreshTokenJTI)
		if err != nil {
			return err
		}
		if revoked {
			return ErrRefreshFamilyRevoked
		}

		// The presented token's row as it is now, under the user's lock. The validator read it before
		// this transaction began, and a credential change that preserved this token's session can
		// have promoted its generation since: the change committed, this rotation waited for it, and
		// the copy in hand still carries the old number. A child stamped from that copy is born a
		// generation behind the user and the next refresh refuses it, a refresh that succeeded and
		// handed out a token that cannot be redeemed (#131). The child is stamped, and its access
		// token claims, from the row this read returns (#106 rule 5 still holds: the parent's
		// generation, never the user's). A token the change revoked never gets here, because its
		// claim above was lost.
		current, err := t.database.GetRefreshTokenByID(ctx, tx, refreshToken.ID)
		if err != nil {
			return err
		}
		if current == nil {
			return errs.Errorf("the refresh token %d vanished while its rotation held it", refreshToken.ID)
		}
		parent := *refreshToken
		parent.AuthStateGeneration = current.AuthStateGeneration

		// The family's DPoP binding, read on the row this rotation holds, and the child takes it
		// from there (#42 decision 11). The validator refused a request without a proof by the bound
		// key before this ran; this refuses one again, whatever hands it in, so no rotation mints from
		// a bound token without its key or inserts an unbound child into a bound family. The claim
		// above rolls back with it, so the token is not spent.
		parent.DPoPJkt = current.DPoPJkt
		if parent.DPoPJkt.Valid && parent.DPoPJkt.String != input.DPoPThumbprint {
			return ErrRefreshTokenBindingMismatch
		}

		if input.IsROPC {
			tokenResponse, err = t.mintROPCRefreshTokens(ctx, tx, settings, &parent, input.ScopeRequested, input.DPoPThumbprint)
		} else {
			tokenResponse, err = t.mintCodeRefreshTokens(ctx, tx, settings, &parent.Code, &parent, input.ScopeRequested, input.DPoPThumbprint)
		}
		if errors.Is(err, errSessionRowGone) {
			return ErrRefreshSessionGone
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}

	if input.IsROPC {
		// A password grant's token has no browser session to bump.
		return tokenResponse, &RefreshOutcome{}, nil
	}

	outcome := &RefreshOutcome{}
	if len(refreshToken.SessionIdentifier) > 0 {
		// No step-up happens on a refresh, so empty authentication methods and ACR level leave the
		// session's own. The address is left as recorded too: a session holds the latest address
		// its user's browser was seen from, and a refresh request often comes from the client's
		// server instead (#243).
		//
		// A bump that fails still hands out the tokens. The rotation has committed, so the presented
		// token is spent: answering a fault would leave the client nothing to refresh with, and its
		// retry with the spent token would read as a replay and revoke the family, the child minted
		// here included (#701). Nothing the tokens carry depends on the bump, which records the
		// session's last use and the client's association with it. A session that ended in the
		// meantime fails the bump too, and the validator refuses the child at its next refresh.
		bumped, bumpErr := t.sessions.BumpUserSession(ctx, refreshToken.SessionIdentifier,
			refreshToken.Code.ClientID, "", "", "")
		if bumpErr != nil {
			slog.WarnContext(ctx, "unable to bump the user session after a refresh token rotation",
				"grant_type", oidc.GrantTypeRefreshToken.String(),
				"refresh_token_id", refreshToken.ID,
				"client_id", refreshToken.Code.ClientID,
				"error", bumpErr)
		} else {
			outcome.BumpedSession = bumped
		}
	}
	return tokenResponse, outcome, nil
}

// refreshOwnerUserID is the user a presented refresh token belongs to: the token's own for a
// password grant's, which records none through a code, and the code's otherwise. The rotation takes
// this user's row first (#131).
func refreshOwnerUserID(input *RefreshTokenGrantInput) int64 {
	if input.IsROPC {
		return input.RefreshToken.UserID.Int64
	}
	return input.RefreshToken.Code.UserID
}

// containRefreshTokenFamily records a rotation family as revoked and revokes every live member, in
// one transaction, and reports how many members it revoked and whether it wrote the record.
//
// The record is written first and in the same transaction as the sweep, so a family is never
// swept without a record: a rotation that claimed its parent and has not inserted its child holds
// no live row for the sweep to find, and only the record refuses the child when it arrives (#132).
// A replay of a token whose family is already recorded writes nothing and revokes nothing, which
// the handler reads as a repeated replay.
//
// Two containments of one new family can both read the record absent and the second insert then
// loses on the key. RunInTransactionRetryingConflict runs the loser once more, and it finds the
// record the winner committed.
func (t *TokenIssuer) containRefreshTokenFamily(ctx context.Context, firstRefreshTokenJTI string) (int64, bool, error) {
	var revokedCount int64
	var recorded bool
	err := data.RunInTransactionRetryingConflict(ctx, t.database, func(tx *sql.Tx) error {
		var err error
		recorded, err = t.database.RecordRefreshTokenFamilyRevoked(ctx, tx, firstRefreshTokenJTI, RevokedFamilyReasonReplay)
		if err != nil {
			return err
		}
		revokedCount, err = t.database.RevokeRefreshTokenFamily(ctx, tx, firstRefreshTokenJTI)
		return err
	})
	if err != nil {
		return 0, false, err
	}
	return revokedCount, recorded, nil
}

// mintCodeRefreshTokens mints the token set for a claimed refresh token descended from an
// authorization code, and inserts its child. Every statement runs on tx, the rotation's own
// transaction: the reads because sqlitedb has one connection, which tx holds, and a read on nil
// would wait on it until the context expired, dropping the picture claim without an error (#437).
func (t *TokenIssuer) mintCodeRefreshTokens(ctx context.Context, tx *sql.Tx, settings *record.Settings,
	code *record.Code, parent *record.RefreshToken, scopeRequested string, dpopThumbprint string) (*oauth.TokenResponse, error) {

	err := t.database.CodeLoadClient(ctx, tx, code)
	if err != nil {
		return nil, err
	}

	scopeToUse := code.Scope
	if len(scopeRequested) > 0 {
		scopeToUse = scopeRequested
	}

	tokenExpirationInSeconds := tokenLifetimeSeconds(settings, &code.Client)

	var tokenResponse = oauth.TokenResponse{
		TokenType: ResponseTokenType(dpopThumbprint),
		ExpiresIn: int64(tokenExpirationInSeconds),
	}

	privKey, keyIdentifier, err := t.loadSigningKey(ctx, tx)
	if err != nil {
		return nil, err
	}

	now := t.currentTime()

	// access_token -----------------------------------------------------------------------

	err = t.database.CodeLoadUser(ctx, tx, code)
	if err != nil {
		return nil, err
	}

	scopes := strings.Split(scopeToUse, " ")
	roles, err := userclaims.LoadGroupsAttributesAndRoles(ctx, t.database, tx, &code.User, scopes)
	if err != nil {
		return nil, err
	}

	// The PARENT refresh token is the authorizing credential here, not the code, and its family is
	// the grant the access token names (#676 decision 1).
	accessTokenStr, err := t.generateAccessToken(ctx, tx, settings, code, roles, scopeToUse, now, privKey, keyIdentifier, parent,
		parent.FirstRefreshTokenJTI, dpopThumbprint)
	if err != nil {
		return nil, err
	}
	tokenResponse.AccessToken = accessTokenStr
	tokenResponse.Scope = scopeToUse

	// id_token ---------------------------------------------------------------------------

	if slices.Contains(scopes, "openid") {
		idTokenStr, idTokenErr := t.generateIDToken(ctx, tx, settings, code, roles, scopeToUse, now, privKey, keyIdentifier, parent)
		if idTokenErr != nil {
			return nil, idTokenErr
		}
		tokenResponse.IDToken = idTokenStr
	}

	// refresh_token ----------------------------------------------------------------------

	// RFC 6749 Section 6: New refresh token scope MUST be identical to the original refresh token's scope
	originalRefreshTokenScope := parent.Scope
	refreshToken, refreshExpiresIn, err := t.generateRefreshToken(ctx, tx, settings, code, originalRefreshTokenScope, now, privKey, keyIdentifier, parent,
		uuid.New(), dpopThumbprint)
	if err != nil {
		return nil, err
	}
	tokenResponse.RefreshToken = refreshToken
	tokenResponse.RefreshExpiresIn = refreshExpiresIn

	return &tokenResponse, nil
}

// mintROPCRefreshTokens mints the token set for a claimed refresh token the password grant issued,
// and inserts its child. Unlike a code-descended token's, its user and client are on the token row.
func (t *TokenIssuer) mintROPCRefreshTokens(ctx context.Context, tx *sql.Tx, settings *record.Settings,
	parent *record.RefreshToken, scopeRequested string, dpopThumbprint string) (*oauth.TokenResponse, error) {

	// The token endpoint refuses a token with no instant before it gets here: without one there is
	// no auth_time this refresh could issue that OpenID Connect Core 1.0 section 12.2 allows (#125).
	if !parent.AuthenticatedAt.Valid {
		return nil, errs.New("the ROPC refresh token records no authentication instant")
	}

	// Load the User and Client from the refresh token
	err := t.database.RefreshTokenLoadUser(ctx, tx, parent)
	if err != nil {
		return nil, err
	}

	err = t.database.RefreshTokenLoadClient(ctx, tx, parent)
	if err != nil {
		return nil, err
	}

	scopeToUse := parent.Scope
	if len(scopeRequested) > 0 {
		scopeToUse = scopeRequested
	}

	tokenExpirationInSeconds := tokenLifetimeSeconds(settings, &parent.Client)

	var tokenResponse = oauth.TokenResponse{
		TokenType: ResponseTokenType(dpopThumbprint),
		ExpiresIn: int64(tokenExpirationInSeconds),
	}

	privKey, keyIdentifier, err := t.loadSigningKey(ctx, tx)
	if err != nil {
		return nil, err
	}

	now := t.currentTime()

	scopes := strings.Split(scopeToUse, " ")
	roles, err := userclaims.LoadGroupsAttributesAndRoles(ctx, t.database, tx, &parent.User, scopes)
	if err != nil {
		return nil, err
	}

	// Create ROPCGrantInput for token generation. The instant is the parent's, so every token of
	// the family reports the password check that started it, not this refresh (#125).
	ropcInput := &ROPCGrantInput{
		Client:          &parent.Client,
		User:            &parent.User,
		Scope:           scopeToUse,
		AuthenticatedAt: parent.AuthenticatedAt.Time,
		DPoPThumbprint:  dpopThumbprint,
	}

	// access_token -----------------------------------------------------------------------

	// The parent refresh token authorizes this, not the reloaded user.
	accessTokenStr, err := t.generateROPCAccessToken(ctx, tx, settings, ropcInput, roles, scopeToUse, now, privKey, keyIdentifier, parent,
		parent.FirstRefreshTokenJTI)
	if err != nil {
		return nil, err
	}
	tokenResponse.AccessToken = accessTokenStr
	tokenResponse.Scope = scopeToUse

	// id_token ---------------------------------------------------------------------------

	if slices.Contains(scopes, "openid") {
		idTokenStr, idTokenErr := t.generateROPCIDToken(ctx, tx, settings, ropcInput, roles, scopeToUse, now, privKey, keyIdentifier)
		if idTokenErr != nil {
			return nil, idTokenErr
		}
		tokenResponse.IDToken = idTokenStr
	}

	// refresh_token ----------------------------------------------------------------------

	// RFC 6749 Section 6: New refresh token scope MUST be identical to the original refresh token's scope
	originalRefreshTokenScope := parent.Scope
	refreshToken, refreshExpiresIn, err := t.generateRefreshTokenForROPC(ctx, tx, settings, ropcInput, originalRefreshTokenScope, now, privKey, keyIdentifier, parent,
		uuid.New())
	if err != nil {
		return nil, err
	}
	tokenResponse.RefreshToken = refreshToken
	tokenResponse.RefreshExpiresIn = refreshExpiresIn

	return &tokenResponse, nil
}
