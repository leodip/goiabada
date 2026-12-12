package datatests

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTerminateUserSessionTx_SweepsAfterTheSessionRowIsDeleted is the data half of #139 decision 2.
//
// The delete moved to the FRONT of the termination transaction, because it is the statement that
// takes the user_sessions row and that row is what makes an authorization ceremony minting a code
// wait for this transaction, or this transaction wait for it. The unit test in the handlers
// package pins the order; what it cannot pin is that the two sweeps still find their rows once the
// session row is gone, because a mock returns whatever it was told to whichever order the calls
// arrive in.
//
// That question is only answerable against a real catalog, and it has to be asked on every engine:
// the argument for safety is that neither sweep reads user_sessions and that codes carries no
// foreign key to it, and a foreign key or a cascade present on one engine and not another is
// exactly the kind of divergence #282 found shipping for months.
//
// The offline token is the load-bearing row. Its own session_identifier is empty, so only the join
// through codes ties it to this session, and that join is the one thing a deleted session row could
// plausibly have disturbed.
func TestTerminateUserSessionTx_SweepsAfterTheSessionRowIsDeleted(t *testing.T) {
	client := createTestClient(t)
	user := createTestUser(t)

	session := createTestUserSession(t, user.ID)
	sessionBoundCode := createTestCodeInSession(t, client.ID, user.ID, session.SessionIdentifier)
	offlineCode := createTestCodeInSession(t, client.ID, user.ID, session.SessionIdentifier)

	// Session-bound: the row carries the identifier itself.
	sessionBoundToken := createTokenOfCode(t, client.ID, user.ID, sessionBoundCode.ID, session.SessionIdentifier)
	// Offline: the row carries NO identifier, and is reachable only through its code.
	offlineToken := createTokenOfCode(t, client.ID, user.ID, offlineCode.ID, "")

	// The negative control, on a session of its own. Without it this test passes against a
	// termination that revokes every code and every token in the table, which would sign out
	// every other device of every user.
	otherSession := createTestUserSession(t, user.ID)
	otherCode := createTestCodeInSession(t, client.ID, user.ID, otherSession.SessionIdentifier)
	otherToken := createTokenOfCode(t, client.ID, user.ID, otherCode.ID, otherSession.SessionIdentifier)

	result, err := revocation.TerminateUserSessionTx(context.Background(), database, session, false)
	if err != nil {
		t.Fatalf("revocation.TerminateUserSessionTx returned error: %v", err)
	}

	if result.RevokedCodeCount != 2 {
		t.Errorf("RevokedCodeCount = %d, want 2", result.RevokedCodeCount)
	}
	if len(result.RevokedRefreshTokenJTIs) != 2 {
		t.Errorf("RevokedRefreshTokenJtis = %v, want the two tokens of this session",
			result.RevokedRefreshTokenJTIs)
	}

	// The row is gone, which is what the first statement did.
	gone, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
	if err != nil {
		t.Fatalf("GetUserSessionByID after terminating: %v", err)
	}
	if gone != nil {
		t.Error("the terminated session row must be gone")
	}

	// And the two sweeps still ran, against a session row that no longer existed when they did.
	assertCodeRevoked(t, sessionBoundCode.ID, true, "the code of the terminated session")
	assertCodeRevoked(t, offlineCode.ID, true, "the offline grant's code of the terminated session")
	assertTokenRevoked(t, sessionBoundToken.ID, true, "the session-bound token of the terminated session")
	assertTokenRevoked(t, offlineToken.ID, true, "the offline token of the terminated session")

	assertCodeRevoked(t, otherCode.ID, false, "a code of an unrelated session")
	assertTokenRevoked(t, otherToken.ID, false, "a token of an unrelated session")

	stillThere, err := database.GetUserSessionByID(context.Background(), nil, otherSession.ID)
	if err != nil {
		t.Fatalf("GetUserSessionByID for the unrelated session: %v", err)
	}
	if stillThere == nil {
		t.Error("an unrelated session must survive the termination")
	}
}

// createTokenOfCode makes a refresh token descending from one code. sessionIdentifier is the
// token's OWN column, which an offline token leaves empty: the sid its grant came from lives on
// the codes row, and the sid-scoped sweep reaches it through that join alone.
func createTokenOfCode(t *testing.T, clientID, userID, codeID int64, sessionIdentifier string) *record.RefreshToken {
	return createTokenOfCodeOn(t, database, clientID, userID, codeID, sessionIdentifier)
}

// createTokenOfCodeOn takes the handle, for the reason createTestUserOn does.
func createTokenOfCodeOn(t *testing.T, db data.Database, clientID, userID, codeID int64, sessionIdentifier string) *record.RefreshToken {
	t.Helper()
	tokenType := "Refresh"
	if sessionIdentifier == "" {
		tokenType = "Offline"
	}
	token := &record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: codeID, Valid: true},
		UserID:            sql.NullInt64{Int64: userID, Valid: true},
		ClientID:          sql.NullInt64{Int64: clientID, Valid: true},
		RefreshTokenJTI:   fake.UUID(),
		SessionIdentifier: sessionIdentifier,
		RefreshTokenType:  tokenType,
		Scope:             "openid profile offline_access",
		IssuedAt:          sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:         sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
		MaxLifetime:       sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := db.CreateRefreshToken(context.Background(), nil, token); err != nil {
		t.Fatalf("Failed to create test refresh token: %v", err)
	}
	return token
}

// assertTokenRevoked reloads a refresh token and checks the marker, for the same reason
// assertCodeRevoked reloads a code: what the column says on a later read is the whole point of
// writing it.
func assertTokenRevoked(t *testing.T, tokenID int64, want bool, what string) {
	t.Helper()
	assertTokenRevokedOn(t, database, tokenID, want, what)
}

// assertTokenRevokedOn reloads through the handle it is given, for the reason assertCodeRevokedOn
// does.
func assertTokenRevokedOn(t *testing.T, db data.Database, tokenID int64, want bool, what string) {
	t.Helper()
	token, err := db.GetRefreshTokenByID(context.Background(), nil, tokenID)
	if err != nil {
		t.Fatalf("Failed to reload refresh token %d: %v", tokenID, err)
	}
	if token == nil {
		t.Fatalf("Refresh token %d disappeared", tokenID)
	}
	if token.Revoked != want {
		t.Errorf("%s: Revoked = %v, want %v", what, token.Revoked, want)
	}
}

// hookBeforeSessionDelete runs its hook once right before DeleteUserSession inside a transaction.
type hookBeforeSessionDelete struct {
	data.Database
	beforeDelete func()
}

func (d *hookBeforeSessionDelete) DeleteUserSession(ctx context.Context, tx *sql.Tx, userSessionID int64) error {
	if tx != nil && d.beforeDelete != nil {
		hook := d.beforeDelete
		d.beforeDelete = nil
		hook()
	}
	return d.Database.DeleteUserSession(ctx, tx, userSessionID)
}

// TestHandleUserSessionDelete_SweepsOfflineFamilyCommittedAfterPolicyRead drives the Admin API
// session termination handler for a narrower-scope caller (authserver:manage-users). The policy
// check inside AfterSessionLock performs ordinary reads that fix InnoDB's REPEATABLE READ snapshot
// on MySQL before DeleteUserSession runs. When another connection commits the first offline refresh
// token of a claimed code on that session right before DeleteUserSession, the termination sweep
// must still see that row as last committed, record its family revoked, revoke the row, report its
// committed counts in the audit event, and leave family liveness false (#1135).
func TestHandleUserSessionDelete_SweepsOfflineFamilyCommittedAfterPolicyRead(t *testing.T) {
	skipOnSQLite(t)
	ctx := context.Background()
	_ = managePermissionRow(t)
	other := secondDatabase(t)

	client := createTestClient(t)
	user := createTestUser(t)
	session := createTestUserSession(t, user.ID)
	offlineCode := createTestCodeInSession(t, client.ID, user.ID, session.SessionIdentifier)
	offlineCode.Scope = "openid offline_access"
	require.NoError(t, database.UpdateCode(ctx, nil, offlineCode))
	claimed, err := database.MarkCodeAsUsed(ctx, nil, offlineCode.ID)
	require.NoError(t, err)
	require.True(t, claimed, "MarkCodeAsUsed must claim the test offline code")

	var committedToken *record.RefreshToken
	db := &hookBeforeSessionDelete{
		Database: database,
		beforeDelete: func() {
			jti := fake.UUID()
			token := &record.RefreshToken{
				CodeID:               sql.NullInt64{Int64: offlineCode.ID, Valid: true},
				RefreshTokenJTI:      jti,
				FirstRefreshTokenJTI: jti,
				SessionIdentifier:    "",
				RefreshTokenType:     "Offline",
				Scope:                "openid offline_access",
				IssuedAt:             sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
				ExpiresAt:            sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
				MaxLifetime:          sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
			}
			require.NoError(t, other.CreateRefreshToken(ctx, nil, token), "second connection committing first offline refresh token")
			committedToken = token
		},
	}

	sessionIDStr := strconv.FormatInt(session.ID, 10)
	req := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/api/v1/admin/user-sessions/"+sessionIDStr, nil)
	req.SetPathValue("id", sessionIDStr)
	reqCtx := reqctx.WithSettings(req.Context(), &record.Settings{
		ID:                              1,
		Issuer:                          "https://issuer.example",
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	})
	reqCtx = reqctx.WithValidatedToken(reqCtx, oauth.JWTToken{Claims: map[string]interface{}{
		"sub":   "granular-admin",
		"scope": builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier,
	}})

	audits := &recoveryAuditRecorder{}
	rr := httptest.NewRecorder()
	apihandlers.HandleUserSessionDelete(db, audits, noLogoutTokens{}).ServeHTTP(rr, req.WithContext(reqCtx))

	require.NotNil(t, committedToken, "the hook must run inside the termination transaction")
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	gone, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	assert.Nil(t, gone, "terminated session must be deleted")

	assertCodeRevoked(t, offlineCode.ID, true, "claimed offline code of the terminated session")
	assertTokenRevoked(t, committedToken.ID, true, "offline refresh token committed after policy read")

	recorded, err := database.IsRefreshTokenFamilyRevoked(ctx, nil, committedToken.FirstRefreshTokenJTI)
	require.NoError(t, err)
	assert.True(t, recorded, "offline refresh token family must be recorded revoked")

	liveness, err := database.GetRefreshTokenFamilyLiveness(ctx, nil, committedToken.FirstRefreshTokenJTI)
	require.NoError(t, err)
	assert.False(t, liveness.Live, "offline refresh token family must no longer be live")

	require.Equal(t, []string{audit.EventDeletedUserSession, audit.EventTerminatedUserSession}, audits.events)
	termDetails := audits.details[1]
	assert.Equal(t, int64(1), termDetails["revoked_code_count"])
	assert.Equal(t, []string{committedToken.RefreshTokenJTI}, termDetails["revoked_refresh_token_jtis"])
}
