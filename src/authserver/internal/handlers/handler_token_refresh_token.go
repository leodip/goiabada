package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

// authCodeNotAuthorizedErrorMsg refuses a refresh token that an authorization code minted, for a
// client whose authorization code flow is now off. The wording is what the token validator's
// refresh arm carried before the gate moved below replay containment, kept verbatim so that half of
// the endpoint's observable behaviour did not change (#250). The gate itself is the refresh
// redemption's, in issuance; the answer is this handler's.
const authCodeNotAuthorizedErrorMsg = "The client associated with the provided client_id does not support authorization code flow."

// revokedRefreshTokenMessage answers a refresh token that is no longer live, whether the validator
// read it revoked (a replay, whose family was just contained) or its claim was lost to a concurrent
// rotation or revocation. The client can act on neither differently (#128).
const revokedRefreshTokenMessage = "This refresh token has been revoked."

// respondRefreshToken redeems a validated refresh (RFC 6749 section 6) and answers with the new
// token set. Its refusals are the redemption's: a replayed token, audited when containment revoked
// anything; a token whose issuing flow is off for the client (#250); a lost claim; and a bound token
// without its key (#42 decision 11).
func (tr tokenResponder) respondRefreshToken(w http.ResponseWriter, r *http.Request,
	settings *record.Settings, grant *protocolvalidation.RefreshTokenGrant, dpopThumbprint string) {

	tokenResponse, outcome, err := tr.issuer.IssueRefreshTokenGrant(r.Context(), settings, &issuance.RefreshTokenGrantInput{
		Client:         grant.Client,
		RefreshToken:   grant.RefreshToken,
		ScopeRequested: grant.ScopeRequested,
		IsROPC:         grant.IsROPC,
		DPoPThumbprint: dpopThumbprint,
	})
	var replayed *issuance.RefreshTokenReplayedError
	switch {
	case errors.As(err, &replayed):
		tr.auditRefreshTokenReplay(r.Context(), grant, replayed.FamilyRevokedCount, replayed.FamilyRecorded)
		tr.refuse(w, r, oidc.GrantTypeRefreshToken, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			revokedRefreshTokenMessage, http.StatusBadRequest))
		return
	case errors.Is(err, issuance.ErrRefreshFlowDisabled):
		description := authCodeNotAuthorizedErrorMsg
		if grant.IsROPC {
			description = protocolvalidation.ROPCNotAuthorizedErrorMsg
		}
		tr.refuse(w, r, oidc.GrantTypeRefreshToken, oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
			description, http.StatusBadRequest))
		return
	case errors.Is(err, issuance.ErrRefreshTokenNotClaimed), errors.Is(err, issuance.ErrRefreshFamilyRevoked):
		// A family revoked between the validator's read and the rotation gets the lost claim's
		// answer: the client can act on neither differently, and the record says nothing about
		// why (#132, #259).
		tr.refuse(w, r, oidc.GrantTypeRefreshToken, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			revokedRefreshTokenMessage, http.StatusBadRequest))
		return
	case errors.Is(err, issuance.ErrRefreshSessionGone):
		// A session that ended between the validator's read and the rotation gets the validator's
		// answer for one already gone.
		tr.refuse(w, r, oidc.GrantTypeRefreshToken, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			protocolvalidation.EndedSessionRefreshTokenMessage, http.StatusBadRequest))
		return
	case errors.Is(err, issuance.ErrRefreshTokenBindingMismatch):
		// The validator refuses a refresh without the bound key before the redemption; the
		// rotation refusing it again, on the row it holds, gets the validator's answer (#42
		// decision 11).
		tr.refuse(w, r, oidc.GrantTypeRefreshToken, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			protocolvalidation.BoundRefreshTokenMessage, http.StatusBadRequest))
		return
	case err != nil:
		tr.refuse(w, r, oidc.GrantTypeRefreshToken, err)
		return
	}

	refreshToken := grant.RefreshToken
	if grant.IsROPC {
		tr.auditLogger.Log(r.Context(), audit.EventTokenIssuedRefreshTokenResponse, map[string]interface{}{
			"user_id":           refreshToken.UserID.Int64,
			"client_id":         refreshToken.ClientID.Int64,
			"refresh_token_jti": refreshToken.RefreshTokenJTI,
			"flow":              "ropc",
		})
	} else {
		if outcome.BumpedSession != nil {
			tr.auditLogger.Log(r.Context(), audit.EventBumpedUserSession, map[string]interface{}{
				"user_id":   outcome.BumpedSession.UserID,
				"client_id": refreshToken.Code.ClientID,
			})
		}
		tr.auditLogger.Log(r.Context(), audit.EventTokenIssuedRefreshTokenResponse, map[string]interface{}{
			"code_id":           refreshToken.Code.ID,
			"user_id":           refreshToken.Code.UserID,
			"client_id":         refreshToken.Code.ClientID,
			"refresh_token_jti": refreshToken.RefreshTokenJTI,
			"flow":              "auth_code",
		})
	}

	tr.writeTokenResponse(w, r, oidc.GrantTypeRefreshToken, tokenResponse)
}

// auditRefreshTokenReplay records a replay whose containment moved at least one family member from
// live to revoked, or wrote the family's revocation record. A zero count and no record means
// containment changed no state, which an already-swept family, an earlier auth-code-reuse cascade
// and a repeated replay all produce. Suppressing the event there avoids duplicate and misattributed
// audit rows and stops a client amplifying the log by replaying the same token repeatedly.
//
// The record counts on its own because a rotation in flight holds no live row to revoke: the
// containment that arrives between its claim and its insert revokes nothing, yet it contained the
// family, and the event is the only trace of the theft it answered (#132).
//
// It does NOT classify the presentation as benign. A repeated replay may well be malicious; it
// simply caused no new containment, and the presentation that DID contain the family is the one
// that recorded it.
func (tr tokenResponder) auditRefreshTokenReplay(ctx context.Context, grant *protocolvalidation.RefreshTokenGrant,
	revokedCount int64, recorded bool) {

	refreshToken := grant.RefreshToken
	if revokedCount == 0 && !recorded {
		slog.DebugContext(ctx, "revoked refresh token presented, with no live family members to revoke",
			"grant_type", oidc.GrantTypeRefreshToken.String(),
			"refresh_token_id", refreshToken.ID)
		return
	}

	// The principal fields are populated uniformly for both linkage shapes, so a security-event
	// consumer does not need flow-specific logic just to identify the client and user. This
	// deliberately departs from EventTokenIssuedRefreshTokenResponse, which logs codeID on one shape
	// and userID/clientID on the other.
	replayClientID := refreshToken.ClientID.Int64
	replayUserID := refreshToken.UserID.Int64
	replayFlow := "ropc"
	if !grant.IsROPC {
		replayClientID = refreshToken.Code.ClientID
		replayUserID = refreshToken.Code.UserID
		replayFlow = "auth_code"
	}

	tr.auditLogger.Log(ctx, audit.EventRefreshTokenReplayDetected, map[string]interface{}{
		"presented_refresh_token_jti": refreshToken.RefreshTokenJTI,
		"first_refresh_token_jti":     refreshToken.FirstRefreshTokenJTI,
		"revoked_count":               revokedCount,
		"client_id":                   replayClientID,
		"user_id":                     replayUserID,
		"flow":                        replayFlow,
	})
}
