package datatests

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateRefreshToken(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	if refreshToken.ID == 0 {
		t.Error("Expected non-zero ID after creation")
	}
	if !refreshToken.CreatedAt.Valid || refreshToken.CreatedAt.Time.IsZero() {
		t.Error("Expected CreatedAt to be set")
	}
	if !refreshToken.UpdatedAt.Valid || refreshToken.UpdatedAt.Time.IsZero() {
		t.Error("Expected UpdatedAt to be set")
	}

	retrievedRefreshToken, err := database.GetRefreshTokenByID(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve created refresh token: %v", err)
	}

	compareRefreshTokens(t, refreshToken, retrievedRefreshToken)
}

func TestUpdateRefreshToken(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	client := createTestClient(t)
	user := createTestUser(t)
	updatedCode := createTestCode(t, client.ID, user.ID)

	originalCodeID := refreshToken.CodeID
	refreshToken.CodeID = sql.NullInt64{Int64: updatedCode.ID, Valid: true}
	refreshToken.RefreshTokenJTI = "updated_jti"
	refreshToken.PreviousRefreshTokenJTI = "previous_jti"
	refreshToken.FirstRefreshTokenJTI = "first_jti"
	refreshToken.SessionIdentifier = "updated_session"
	refreshToken.RefreshTokenType = "updated_type"
	refreshToken.Scope = "updated_scope"
	refreshToken.IssuedAt = sql.NullTime{Time: time.Now().UTC().Add(-1 * time.Hour).Truncate(time.Microsecond), Valid: true}
	refreshToken.ExpiresAt = sql.NullTime{Time: time.Now().UTC().Add(2 * time.Hour).Truncate(time.Microsecond), Valid: true}
	refreshToken.MaxLifetime = sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true}
	refreshToken.Revoked = true

	time.Sleep(timestampTick)

	err := database.UpdateRefreshToken(context.Background(), nil, refreshToken)
	if err != nil {
		t.Fatalf("Failed to update refresh token: %v", err)
	}

	updatedRefreshToken, err := database.GetRefreshTokenByID(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve updated refresh token: %v", err)
	}

	// Compare all properties. code_id is NOT among them: it is dont-update, along with user_id and
	// client_id, so this statement leaves the token pointing at the code it descended from. That is
	// TestUpdateRefreshToken_TheKeysAreNotRewritten's subject, and the reason is a SQL Server
	// foreign key re-check that put a shared clients lock under every grant sweep (#139).
	if updatedRefreshToken.CodeID != originalCodeID {
		t.Errorf("Expected CodeID to stay %v, got %v", originalCodeID, updatedRefreshToken.CodeID)
	}
	if updatedRefreshToken.RefreshTokenJTI != refreshToken.RefreshTokenJTI {
		t.Errorf("Expected RefreshTokenJTI %s, got %s", refreshToken.RefreshTokenJTI, updatedRefreshToken.RefreshTokenJTI)
	}
	if updatedRefreshToken.PreviousRefreshTokenJTI != refreshToken.PreviousRefreshTokenJTI {
		t.Errorf("Expected PreviousRefreshTokenJTI %s, got %s", refreshToken.PreviousRefreshTokenJTI, updatedRefreshToken.PreviousRefreshTokenJTI)
	}
	if updatedRefreshToken.FirstRefreshTokenJTI != refreshToken.FirstRefreshTokenJTI {
		t.Errorf("Expected FirstRefreshTokenJTI %s, got %s", refreshToken.FirstRefreshTokenJTI, updatedRefreshToken.FirstRefreshTokenJTI)
	}
	if updatedRefreshToken.SessionIdentifier != refreshToken.SessionIdentifier {
		t.Errorf("Expected SessionIdentifier %s, got %s", refreshToken.SessionIdentifier, updatedRefreshToken.SessionIdentifier)
	}
	if updatedRefreshToken.RefreshTokenType != refreshToken.RefreshTokenType {
		t.Errorf("Expected RefreshTokenType %s, got %s", refreshToken.RefreshTokenType, updatedRefreshToken.RefreshTokenType)
	}
	if updatedRefreshToken.Scope != refreshToken.Scope {
		t.Errorf("Expected Scope %s, got %s", refreshToken.Scope, updatedRefreshToken.Scope)
	}
	if !updatedRefreshToken.IssuedAt.Time.Equal(refreshToken.IssuedAt.Time) {
		t.Errorf("Expected IssuedAt %v, got %v", refreshToken.IssuedAt, updatedRefreshToken.IssuedAt)
	}
	if !updatedRefreshToken.ExpiresAt.Time.Equal(refreshToken.ExpiresAt.Time) {
		t.Errorf("Expected ExpiresAt %v, got %v", refreshToken.ExpiresAt, updatedRefreshToken.ExpiresAt)
	}
	if !updatedRefreshToken.MaxLifetime.Time.Equal(refreshToken.MaxLifetime.Time) {
		t.Errorf("Expected MaxLifetime %v, got %v", refreshToken.MaxLifetime, updatedRefreshToken.MaxLifetime)
	}
	if updatedRefreshToken.Revoked != refreshToken.Revoked {
		t.Errorf("Expected Revoked %v, got %v", refreshToken.Revoked, updatedRefreshToken.Revoked)
	}

	if !updatedRefreshToken.UpdatedAt.Time.After(updatedRefreshToken.CreatedAt.Time) {
		t.Error("Expected UpdatedAt to be after CreatedAt")
	}
}

func TestGetRefreshTokenByID(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	retrievedRefreshToken, err := database.GetRefreshTokenByID(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Failed to get refresh token by ID: %v", err)
	}

	compareRefreshTokens(t, refreshToken, retrievedRefreshToken)

	nonExistentRefreshToken, err := database.GetRefreshTokenByID(context.Background(), nil, 99999)
	if err != nil {
		t.Errorf("Expected no error for non-existent refresh token, got: %v", err)
	}
	if nonExistentRefreshToken != nil {
		t.Errorf("Expected nil for non-existent refresh token, got a refresh token with ID: %d", nonExistentRefreshToken.ID)
	}
}

func TestRefreshTokenLoadCode(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	err := database.RefreshTokenLoadCode(context.Background(), nil, refreshToken)
	if err != nil {
		t.Fatalf("Failed to load code for refresh token: %v", err)
	}

	if refreshToken.Code.ID != refreshToken.CodeID.Int64 {
		t.Errorf("Expected loaded Code ID to match CodeID, got %d and %d", refreshToken.Code.ID, refreshToken.CodeID.Int64)
	}
}

func TestRefreshTokenLoadUser(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	err := database.RefreshTokenLoadUser(context.Background(), nil, refreshToken)
	if err != nil {
		t.Fatalf("Failed to load user for refresh token: %v", err)
	}

	if refreshToken.User.ID != refreshToken.UserID.Int64 {
		t.Errorf("Expected loaded User ID to match UserID, got %d and %d", refreshToken.User.ID, refreshToken.UserID.Int64)
	}

	// Test loading user for refresh token with nil UserID
	refreshTokenNoUser := createTestRefreshToken(t)
	refreshTokenNoUser.UserID = sql.NullInt64{Valid: false}
	err = database.UpdateRefreshToken(context.Background(), nil, refreshTokenNoUser)
	if err != nil {
		t.Fatalf("Failed to update refresh token: %v", err)
	}

	err = database.RefreshTokenLoadUser(context.Background(), nil, refreshTokenNoUser)
	if err != nil {
		t.Fatalf("Failed to load user for refresh token with nil UserID: %v", err)
	}
}

func TestRefreshTokenLoadClient(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	err := database.RefreshTokenLoadClient(context.Background(), nil, refreshToken)
	if err != nil {
		t.Fatalf("Failed to load client for refresh token: %v", err)
	}

	if refreshToken.Client.ID != refreshToken.ClientID.Int64 {
		t.Errorf("Expected loaded Client ID to match ClientID, got %d and %d", refreshToken.Client.ID, refreshToken.ClientID.Int64)
	}

	// Test loading client for refresh token with nil ClientID
	refreshTokenNoClient := createTestRefreshToken(t)
	refreshTokenNoClient.ClientID = sql.NullInt64{Valid: false}
	err = database.UpdateRefreshToken(context.Background(), nil, refreshTokenNoClient)
	if err != nil {
		t.Fatalf("Failed to update refresh token: %v", err)
	}

	err = database.RefreshTokenLoadClient(context.Background(), nil, refreshTokenNoClient)
	if err != nil {
		t.Fatalf("Failed to load client for refresh token with nil ClientID: %v", err)
	}
}

func TestGetRefreshTokenByJTI(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	retrievedRefreshToken, err := database.GetRefreshTokenByJTI(context.Background(), nil, refreshToken.RefreshTokenJTI)
	if err != nil {
		t.Fatalf("Failed to get refresh token by JTI: %v", err)
	}

	compareRefreshTokens(t, refreshToken, retrievedRefreshToken)

	nonExistentRefreshToken, err := database.GetRefreshTokenByJTI(context.Background(), nil, "non_existent_jti")
	if err != nil {
		t.Errorf("Expected no error for non-existent refresh token, got: %v", err)
	}
	if nonExistentRefreshToken != nil {
		t.Errorf("Expected nil for non-existent refresh token, got a refresh token with ID: %d", nonExistentRefreshToken.ID)
	}
}

func TestDeleteRefreshToken(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	err := database.DeleteRefreshToken(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Failed to delete refresh token: %v", err)
	}

	deletedRefreshToken, err := database.GetRefreshTokenByID(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Error while checking for deleted refresh token: %v", err)
	}
	if deletedRefreshToken != nil {
		t.Errorf("Refresh token still exists after deletion")
	}

	err = database.DeleteRefreshToken(context.Background(), nil, 99999)
	if err != nil {
		t.Errorf("Expected no error when deleting non-existent refresh token, got: %v", err)
	}
}

func createTestRefreshToken(t *testing.T) *record.RefreshToken {
	client := createTestClient(t)
	user := createTestUser(t)
	code := createTestCode(t, client.ID, user.ID)
	refreshToken := &record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: code.ID, Valid: true},
		UserID:            sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:          sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenJTI:   fake.UUID(),
		SessionIdentifier: fake.UUID(),
		RefreshTokenType:  "Bearer",
		Scope:             "openid profile",
		IssuedAt:          sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:         sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
		MaxLifetime:       sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
		Revoked:           false,
	}
	err := database.CreateRefreshToken(context.Background(), nil, refreshToken)
	if err != nil {
		t.Fatalf("Failed to create test refresh token: %v", err)
	}
	return refreshToken
}

func compareRefreshTokens(t *testing.T, expected, actual *record.RefreshToken) {
	if actual.ID != expected.ID {
		t.Errorf("Expected ID %d, got %d", expected.ID, actual.ID)
	}
	if actual.CodeID != expected.CodeID {
		t.Errorf("Expected CodeID %v, got %v", expected.CodeID, actual.CodeID)
	}
	if actual.UserID != expected.UserID {
		t.Errorf("Expected UserID %v, got %v", expected.UserID, actual.UserID)
	}
	if actual.ClientID != expected.ClientID {
		t.Errorf("Expected ClientID %v, got %v", expected.ClientID, actual.ClientID)
	}
	if actual.RefreshTokenJTI != expected.RefreshTokenJTI {
		t.Errorf("Expected RefreshTokenJTI %s, got %s", expected.RefreshTokenJTI, actual.RefreshTokenJTI)
	}
	if actual.PreviousRefreshTokenJTI != expected.PreviousRefreshTokenJTI {
		t.Errorf("Expected PreviousRefreshTokenJTI %s, got %s", expected.PreviousRefreshTokenJTI, actual.PreviousRefreshTokenJTI)
	}
	if actual.FirstRefreshTokenJTI != expected.FirstRefreshTokenJTI {
		t.Errorf("Expected FirstRefreshTokenJTI %s, got %s", expected.FirstRefreshTokenJTI, actual.FirstRefreshTokenJTI)
	}
	if actual.SessionIdentifier != expected.SessionIdentifier {
		t.Errorf("Expected SessionIdentifier %s, got %s", expected.SessionIdentifier, actual.SessionIdentifier)
	}
	if actual.RefreshTokenType != expected.RefreshTokenType {
		t.Errorf("Expected RefreshTokenType %s, got %s", expected.RefreshTokenType, actual.RefreshTokenType)
	}
	if actual.Scope != expected.Scope {
		t.Errorf("Expected Scope %s, got %s", expected.Scope, actual.Scope)
	}
	if !actual.IssuedAt.Time.Equal(expected.IssuedAt.Time) {
		t.Errorf("Expected IssuedAt %v, got %v", expected.IssuedAt, actual.IssuedAt)
	}
	if !actual.ExpiresAt.Time.Equal(expected.ExpiresAt.Time) {
		t.Errorf("Expected ExpiresAt %v, got %v", expected.ExpiresAt, actual.ExpiresAt)
	}
	if !actual.MaxLifetime.Time.Equal(expected.MaxLifetime.Time) {
		t.Errorf("Expected MaxLifetime %v, got %v", expected.MaxLifetime, actual.MaxLifetime)
	}
	if actual.Revoked != expected.Revoked {
		t.Errorf("Expected Revoked %v, got %v", expected.Revoked, actual.Revoked)
	}
	if actual.AuthenticatedAt.Valid != expected.AuthenticatedAt.Valid ||
		!actual.AuthenticatedAt.Time.Equal(expected.AuthenticatedAt.Time) {
		t.Errorf("Expected AuthenticatedAt %v, got %v", expected.AuthenticatedAt, actual.AuthenticatedAt)
	}
}

func TestGetRefreshTokensByCodeID(t *testing.T) {
	client := createTestClient(t)
	user := createTestUser(t)
	code := createTestCode(t, client.ID, user.ID)

	rt1 := &record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: code.ID, Valid: true},
		RefreshTokenJTI:  fake.UUID(),
		RefreshTokenType: "Refresh",
		Scope:            "openid",
		IssuedAt:         sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), nil, rt1); err != nil {
		t.Fatalf("Failed to create rt1: %v", err)
	}

	rt2 := &record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: code.ID, Valid: true},
		RefreshTokenJTI:  fake.UUID(),
		RefreshTokenType: "Offline",
		Scope:            "openid offline_access",
		IssuedAt:         sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), nil, rt2); err != nil {
		t.Fatalf("Failed to create rt2: %v", err)
	}

	// Unrelated refresh token under a different code (must not be returned).
	otherCode := createTestCode(t, client.ID, user.ID)
	rtOther := &record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: otherCode.ID, Valid: true},
		RefreshTokenJTI:  fake.UUID(),
		RefreshTokenType: "Refresh",
		Scope:            "openid",
		IssuedAt:         sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), nil, rtOther); err != nil {
		t.Fatalf("Failed to create rtOther: %v", err)
	}

	got, err := database.GetRefreshTokensByCodeID(context.Background(), nil, code.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByCodeID failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Expected 2 refresh tokens for code %d, got %d", code.ID, len(got))
	}
	seen := map[string]bool{}
	for _, rt := range got {
		seen[rt.RefreshTokenJTI] = true
	}
	if !seen[rt1.RefreshTokenJTI] || !seen[rt2.RefreshTokenJTI] {
		t.Errorf("Expected both rt1 and rt2 to be returned, got: %v", seen)
	}

	// Unknown code id returns empty.
	gotEmpty, err := database.GetRefreshTokensByCodeID(context.Background(), nil, 99999999)
	if err != nil {
		t.Fatalf("GetRefreshTokensByCodeID(unknown) failed: %v", err)
	}
	if len(gotEmpty) != 0 {
		t.Errorf("Expected empty result for unknown code id, got %d", len(gotEmpty))
	}
}

func TestGetRefreshTokensBySessionIdentifier(t *testing.T) {
	client := createTestClient(t)
	user := createTestUser(t)

	sessionID := "sess_" + fake.LetterN(12)

	// Two codes share the same session identifier (e.g., user federated to two clients
	// during the same SSO session, or one online + one offline exchange).
	codeA := &record.Code{
		ClientID:            client.ID,
		UserID:              user.ID,
		Code:                "code_a_" + fake.LetterN(6),
		CodeHash:            "hash_a_" + fake.LetterN(6),
		CodeChallenge:       sql.NullString{String: "challenge_a_" + fake.LetterN(6), Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid",
		IPAddress:           "127.0.0.1",
		UserAgent:           "test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   sessionID,
		ACRLevel:            "1",
		AuthMethods:         "pwd",
		Used:                true,
	}
	if err := database.CreateCode(context.Background(), nil, codeA); err != nil {
		t.Fatalf("Failed to create codeA: %v", err)
	}

	codeB := &record.Code{
		ClientID:            client.ID,
		UserID:              user.ID,
		Code:                "code_b_" + fake.LetterN(6),
		CodeHash:            "hash_b_" + fake.LetterN(6),
		CodeChallenge:       sql.NullString{String: "challenge_b_" + fake.LetterN(6), Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid offline_access",
		IPAddress:           "127.0.0.1",
		UserAgent:           "test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   sessionID,
		ACRLevel:            "1",
		AuthMethods:         "pwd",
		Used:                true,
	}
	if err := database.CreateCode(context.Background(), nil, codeB); err != nil {
		t.Fatalf("Failed to create codeB: %v", err)
	}

	// Online refresh token (carries session_identifier on the row).
	rtOnline := &record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: codeA.ID, Valid: true},
		RefreshTokenJTI:   fake.UUID(),
		SessionIdentifier: sessionID,
		RefreshTokenType:  "Refresh",
		Scope:             "openid",
		IssuedAt:          sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:         sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), nil, rtOnline); err != nil {
		t.Fatalf("Failed to create rtOnline: %v", err)
	}

	// Offline refresh token (empty session_identifier on the row, but its code carries it).
	rtOffline := &record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: codeB.ID, Valid: true},
		RefreshTokenJTI:  fake.UUID(),
		RefreshTokenType: "Offline",
		Scope:            "openid offline_access",
		IssuedAt:         sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), nil, rtOffline); err != nil {
		t.Fatalf("Failed to create rtOffline: %v", err)
	}

	// Unrelated refresh token under a different session must not appear.
	unrelatedCode := &record.Code{
		ClientID:            client.ID,
		UserID:              user.ID,
		Code:                "code_c_" + fake.LetterN(6),
		CodeHash:            "hash_c_" + fake.LetterN(6),
		CodeChallenge:       sql.NullString{String: "challenge_c_" + fake.LetterN(6), Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid",
		IPAddress:           "127.0.0.1",
		UserAgent:           "test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   "different_" + fake.LetterN(8),
		ACRLevel:            "1",
		AuthMethods:         "pwd",
		Used:                true,
	}
	if err := database.CreateCode(context.Background(), nil, unrelatedCode); err != nil {
		t.Fatalf("Failed to create unrelatedCode: %v", err)
	}
	rtUnrelated := &record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: unrelatedCode.ID, Valid: true},
		RefreshTokenJTI:  fake.UUID(),
		RefreshTokenType: "Refresh",
		Scope:            "openid",
		IssuedAt:         sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:        sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), nil, rtUnrelated); err != nil {
		t.Fatalf("Failed to create rtUnrelated: %v", err)
	}

	got, err := database.GetRefreshTokensBySessionIdentifier(context.Background(), nil, sessionID)
	if err != nil {
		t.Fatalf("GetRefreshTokensBySessionIdentifier failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("Expected 2 refresh tokens for session %s, got %d", sessionID, len(got))
	}
	seen := map[string]bool{}
	for _, rt := range got {
		seen[rt.RefreshTokenJTI] = true
	}
	if !seen[rtOnline.RefreshTokenJTI] || !seen[rtOffline.RefreshTokenJTI] {
		t.Errorf("Expected both online and offline refresh tokens, got: %v", seen)
	}
	if seen[rtUnrelated.RefreshTokenJTI] {
		t.Errorf("Did not expect unrelated refresh token to be returned")
	}

	// Unknown session identifier returns empty.
	gotEmpty, err := database.GetRefreshTokensBySessionIdentifier(context.Background(), nil, "no-such-session-"+fake.LetterN(8))
	if err != nil {
		t.Fatalf("GetRefreshTokensBySessionIdentifier(unknown) failed: %v", err)
	}
	if len(gotEmpty) != 0 {
		t.Errorf("Expected empty result for unknown session, got %d", len(gotEmpty))
	}
}

func TestGetRefreshTokensBySessionIdentifier_RejectsEmpty(t *testing.T) {
	// Defends against over-revocation: if the caller passes an empty string,
	// the JOIN would otherwise match every code with an empty session_identifier.
	got, err := database.GetRefreshTokensBySessionIdentifier(context.Background(), nil, "")
	if err != nil {
		t.Fatalf("Expected no error for empty session identifier, got: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("Expected empty result for empty session identifier, got %d refresh tokens", len(got))
	}
}

// TestDeleteExpiredRefreshTokens is the exhaustive table for the cleanup predicate,
// which after #128 is exactly `expires_at < now OR max_lifetime < now`. There is no
// third disjunct.
//
// TWO ROWS DELIBERATELY REVERSE THE BEHAVIOUR THIS TEST ASSERTED BEFORE, and both are
// marked below. Do not "correct" them back. Being revoked used to be a reason to delete
// a row, and that erased the replay-detection signal on the cleanup worker's schedule:
// once the row is gone a replay is refused but never detected, and its live family is
// never contained. Retention now coincides with the interval in which detection is
// possible, since an expired token is rejected by the JWT check before its row is read.
func TestDeleteExpiredRefreshTokens(t *testing.T) {
	past := sql.NullTime{Time: time.Now().UTC().Add(-1 * time.Hour), Valid: true}
	future := sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour), Valid: true}
	farFuture := sql.NullTime{Time: time.Now().UTC().Add(48 * time.Hour), Valid: true}
	absent := sql.NullTime{}

	testCases := []struct {
		name        string
		revoked     bool
		expiresAt   sql.NullTime
		maxLifetime sql.NullTime
		wantKept    bool
		why         string
	}{
		{
			name: "revoked but unexpired", revoked: true, expiresAt: future, maxLifetime: farFuture,
			wantKept: true,
			why:      "KEEP THIS ROW: it reverses the old behaviour and is the whole of the retention change",
		},
		{
			name: "revoked and past expires_at", revoked: true, expiresAt: past, maxLifetime: farFuture,
			wantKept: false,
			why:      "expired, so no longer presentable and no longer worth retaining",
		},
		{
			name: "revoked, unexpired, past max_lifetime", revoked: true, expiresAt: future, maxLifetime: past,
			wantKept: false,
			why:      "the offline branch of the predicate",
		},
		{
			name: "live and past expires_at", revoked: false, expiresAt: past, maxLifetime: farFuture,
			wantKept: false,
			why:      "unchanged by #128",
		},
		{
			name: "live and unexpired", revoked: false, expiresAt: future, maxLifetime: farFuture,
			wantKept: true,
			why:      "unchanged by #128",
		},
		{
			name: "live, unexpired, NULL max_lifetime", revoked: false, expiresAt: future, maxLifetime: absent,
			wantKept: true,
			why:      "NULL < now must not delete a session-bound row, which never sets max_lifetime",
		},
		{
			name: "live, past expires_at, NULL max_lifetime", revoked: false, expiresAt: past, maxLifetime: absent,
			wantKept: false,
			why:      "the same NULL asymmetry in the other direction: one disjunct still matches",
		},
		{
			name: "revoked with both timestamps NULL", revoked: true, expiresAt: absent, maxLifetime: absent,
			wantKept: true,
			why: "KEEP THIS ROW: it also reverses the old behaviour. Both comparisons yield NULL, " +
				"so the sweep can never reap it. No issuer creates such a row, so it means legacy or " +
				"imported data, and the row is the detection signal: an imported row with no expiry " +
				"columns can still back a signed token with an unexpired exp. Deleting it would " +
				"recreate the exact defect retention exists to fix, and there is no principled " +
				"deletion time to compute from the row. Operator cleanup, not this sweep, removes it",
		},
	}

	ids := make([]int64, len(testCases))
	for i, tc := range testCases {
		rt := createTestRefreshToken(t)
		rt.Revoked = tc.revoked
		rt.ExpiresAt = tc.expiresAt
		rt.MaxLifetime = tc.maxLifetime
		if err := database.UpdateRefreshToken(context.Background(), nil, rt); err != nil {
			t.Fatalf("failed to seed %q: %v", tc.name, err)
		}
		ids[i] = rt.ID
	}

	// One sweep for the whole table: the cases must not be able to influence each other
	// through repeated deletes.
	if err := database.DeleteExpiredRefreshTokens(context.Background(), nil); err != nil {
		t.Fatalf("DeleteExpiredRefreshTokens failed: %v", err)
	}

	for i, tc := range testCases {
		row, err := database.GetRefreshTokenByID(context.Background(), nil, ids[i])
		if err != nil {
			t.Fatalf("error checking %q: %v", tc.name, err)
		}
		if tc.wantKept && row == nil {
			t.Errorf("%q was deleted but must be retained (%s)", tc.name, tc.why)
		}
		if !tc.wantKept && row != nil {
			t.Errorf("%q was retained but must be deleted (%s)", tc.name, tc.why)
		}
	}
}

// TestUpdateRefreshToken_DoesNotClobberAuthStateGeneration pins decision 11(b) of
// #106 for refresh tokens. See TestUpdateUser_DoesNotClobberAuthStateGeneration for
// why the tag matters and why the value is deliberately nonzero.
//
// This is the case with the tightest race: the refresh endpoint marks the presented
// token revoked with a full-row update while a credential change may be promoting
// that same token's siblings. Without the tag, the update would write back the
// generation the model was read with.
func TestUpdateRefreshToken_DoesNotClobberAuthStateGeneration(t *testing.T) {
	refreshToken := createTestRefreshToken(t)

	refreshToken.AuthStateGeneration = 7
	refreshToken.ID = 0
	refreshToken.RefreshTokenJTI = fake.UUID()
	if err := database.CreateRefreshToken(context.Background(), nil, refreshToken); err != nil {
		t.Fatalf("Failed to create refresh token with a generation: %v", err)
	}

	created, err := database.GetRefreshTokenByID(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Failed to reload created refresh token: %v", err)
	}
	if created.AuthStateGeneration != 7 {
		t.Fatalf("CreateRefreshToken must persist auth_state_generation, got %d want 7",
			created.AuthStateGeneration)
	}

	created.AuthStateGeneration = 0
	created.Revoked = true
	if updateRefreshTokenErr := database.UpdateRefreshToken(context.Background(), nil, created); updateRefreshTokenErr != nil {
		t.Fatalf("Failed to update refresh token: %v", updateRefreshTokenErr)
	}

	after, err := database.GetRefreshTokenByID(context.Background(), nil, refreshToken.ID)
	if err != nil {
		t.Fatalf("Failed to reload updated refresh token: %v", err)
	}
	if after.AuthStateGeneration != 7 {
		t.Errorf("UpdateRefreshToken regressed auth_state_generation to %d, want 7 (is the dont-update tag missing?)",
			after.AuthStateGeneration)
	}
	if !after.Revoked {
		t.Error("the rest of the update must still apply, Revoked = false")
	}
}

// TestGetRefreshTokensByUserID is the exhaustive owner of this query's linkage-shape
// coverage (#106 decision 1). Later stages test their consumers thinly and say so.
//
// The shapes exist because a refresh token reaches its user two different ways: through
// codes.user_id for the authorization code flow, and directly through
// refresh_tokens.user_id for ROPC, where there is no code at all. The query is two
// UNION ALL branches over those two columns, so every shape below has to be enumerated
// or a whole class of token escapes revocation.
//
// The row that matters most is the offline token whose session row has been DELETED.
// That is the stolen-laptop case: at seeded defaults a session is reaped after two hours
// while an offline refresh token lives a year, so it is the normal resting state of an
// offline grant rather than an edge case, and it is exactly what the issue's own
// session-walk proposal could not reach.
func TestGetRefreshTokensByUserID(t *testing.T) {
	client := createTestClient(t)
	user := createTestUser(t)
	otherUser := createTestUser(t)

	newCode := func(sessionID string) *record.Code {
		code := &record.Code{
			ClientID:            client.ID,
			UserID:              user.ID,
			Code:                "code_" + fake.LetterN(8),
			CodeHash:            "hash_" + fake.LetterN(8),
			CodeChallenge:       sql.NullString{String: "chal_" + fake.LetterN(8), Valid: true},
			CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
			RedirectURI:         "https://example.com/callback",
			Scope:               "openid",
			IPAddress:           "127.0.0.1",
			UserAgent:           "test",
			ResponseMode:        "query",
			AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
			SessionIdentifier:   sessionID,
			ACRLevel:            "1",
			AuthMethods:         "pwd",
			Used:                true,
		}
		if err := database.CreateCode(context.Background(), nil, code); err != nil {
			t.Fatalf("Failed to create code: %v", err)
		}
		return code
	}

	newToken := func(rt *record.RefreshToken) *record.RefreshToken {
		rt.RefreshTokenJTI = fake.UUID()
		rt.Scope = "openid"
		rt.IssuedAt = sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true}
		rt.ExpiresAt = sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true}
		if err := database.CreateRefreshToken(context.Background(), nil, rt); err != nil {
			t.Fatalf("Failed to create refresh token: %v", err)
		}
		return rt
	}

	// Shape 1: session-bound, session still alive.
	liveSession := createTestUserSession(t, user.ID)
	boundCode := newCode(liveSession.SessionIdentifier)
	sessionBound := newToken(&record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: boundCode.ID, Valid: true},
		SessionIdentifier: liveSession.SessionIdentifier,
		RefreshTokenType:  "Refresh",
	})

	// Shape 2: offline, session still alive. Offline rows carry no session identifier of
	// their own; theirs lives on the code.
	offlineLiveCode := newCode(liveSession.SessionIdentifier)
	offlineLive := newToken(&record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: offlineLiveCode.ID, Valid: true},
		RefreshTokenType: "Offline",
		MaxLifetime:      sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	})

	// Shape 3: offline whose session row is GONE. The decisive row.
	reapedSession := createTestUserSession(t, user.ID)
	reapedCode := newCode(reapedSession.SessionIdentifier)
	offlineReaped := newToken(&record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: reapedCode.ID, Valid: true},
		RefreshTokenType: "Offline",
		MaxLifetime:      sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	})
	if err := database.DeleteUserSession(context.Background(), nil, reapedSession.ID); err != nil {
		t.Fatalf("Failed to delete the session being reaped: %v", err)
	}

	// Shape 4: ROPC, linked straight to the user with no code.
	ropc := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType: "Offline",
		MaxLifetime:      sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	})

	// Negative: a token belonging to somebody else, in both linkage shapes. These vary
	// only the user, so neither can pass with the predicate removed.
	otherCode := &record.Code{
		ClientID: client.ID, UserID: otherUser.ID,
		Code: "code_o_" + fake.LetterN(8), CodeHash: "hash_o_" + fake.LetterN(8),
		CodeChallenge: sql.NullString{String: "chal_o", Valid: true}, CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI: "https://example.com/callback", Scope: "openid", IPAddress: "127.0.0.1",
		UserAgent: "test", ResponseMode: "query",
		AuthenticatedAt:   time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier: "sess_o_" + fake.LetterN(8), ACRLevel: "1", AuthMethods: "pwd", Used: true,
	}
	if err := database.CreateCode(context.Background(), nil, otherCode); err != nil {
		t.Fatalf("Failed to create the other user's code: %v", err)
	}
	otherViaCode := newToken(&record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: otherCode.ID, Valid: true},
		RefreshTokenType: "Refresh",
	})
	otherDirect := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: otherUser.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType: "Offline",
	})

	got, err := database.GetRefreshTokensByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserID failed: %v", err)
	}

	found := make(map[int64]bool, len(got))
	for _, rt := range got {
		found[rt.ID] = true
	}

	for _, want := range []struct {
		label string
		id    int64
	}{
		{"session-bound with a live session", sessionBound.ID},
		{"offline with a live session", offlineLive.ID},
		{"offline whose session row was reaped", offlineReaped.ID},
		{"ROPC linked directly to the user", ropc.ID},
	} {
		if !found[want.id] {
			t.Errorf("missing shape: %s (id %d)", want.label, want.id)
		}
	}

	for _, unwanted := range []struct {
		label string
		id    int64
	}{
		{"another user's token via a code", otherViaCode.ID},
		{"another user's ROPC token", otherDirect.ID},
	} {
		if found[unwanted.id] {
			t.Errorf("returned a token that is not this user's: %s (id %d)", unwanted.label, unwanted.id)
		}
	}

	// The union must not double-count: an auth-code token matches only the first branch.
	if len(got) != 4 {
		t.Errorf("expected exactly 4 tokens for this user, got %d (duplicates from the UNION ALL?)", len(got))
	}
}

// TestGetRefreshTokensByUserID_NoTokens covers the empty result, and the zero-id guard.
func TestGetRefreshTokensByUserID_NoTokens(t *testing.T) {
	user := createTestUser(t)

	got, err := database.GetRefreshTokensByUserID(context.Background(), nil, user.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserID failed: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for a fresh user, got %d", len(got))
	}

	got, err = database.GetRefreshTokensByUserID(context.Background(), nil, 0)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserID(0) should not error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for user id 0, got %d", len(got))
	}
}

// newWithdrawalCode creates a used code of one user with one client, for the consent
// withdrawal's enumeration tests (#622).
func newWithdrawalCode(t *testing.T, clientID int64, userID int64) *record.Code {
	t.Helper()
	code := &record.Code{
		ClientID:            clientID,
		UserID:              userID,
		Code:                "code_" + fake.LetterN(8),
		CodeHash:            "hash_" + fake.LetterN(8),
		CodeChallenge:       sql.NullString{String: "chal_" + fake.LetterN(8), Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid",
		IPAddress:           "127.0.0.1",
		UserAgent:           "test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   "sess_" + fake.LetterN(8),
		ACRLevel:            "1",
		AuthMethods:         "pwd",
		Used:                true,
	}
	if err := database.CreateCode(context.Background(), nil, code); err != nil {
		t.Fatalf("Failed to create code: %v", err)
	}
	return code
}

// newWithdrawalToken fills a refresh token's jti, scope and times and creates it, keeping the
// linkage, type, family and revoked flag the caller set.
func newWithdrawalToken(t *testing.T, rt *record.RefreshToken) *record.RefreshToken {
	t.Helper()
	rt.RefreshTokenJTI = fake.UUID()
	rt.Scope = "openid"
	rt.IssuedAt = sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true}
	rt.ExpiresAt = sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true}
	if err := database.CreateRefreshToken(context.Background(), nil, rt); err != nil {
		t.Fatalf("Failed to create refresh token: %v", err)
	}
	return rt
}

// TestGetRefreshTokensByUserIDAndClientID pins the consent withdrawal's enumeration (#622): both
// linkage shapes with the client predicate added to each, revoked rows of both shapes returned
// beside the live ones, the same user's tokens with another client and another user's tokens with
// the same client both refused, and no double-counting from the UNION ALL.
func TestGetRefreshTokensByUserIDAndClientID(t *testing.T) {
	client := createTestClient(t)
	otherClient := createTestClient(t)
	user := createTestUser(t)
	otherUser := createTestUser(t)

	newCode := func(clientID int64, userID int64) *record.Code {
		return newWithdrawalCode(t, clientID, userID)
	}
	newToken := func(rt *record.RefreshToken) *record.RefreshToken {
		return newWithdrawalToken(t, rt)
	}

	// The two shapes that must match: this user's tokens with THIS client, one through a code
	// and one linked directly.
	viaCode := newToken(&record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: newCode(client.ID, user.ID).ID, Valid: true},
		RefreshTokenType: "Refresh",
	})
	ropc := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType: "Offline",
		MaxLifetime:      sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	})

	// Revoked rows of both shapes, each the only member of its family, must match too: the
	// withdrawal records the family of every row returned, and a family whose members are all
	// revoked can still have a child mid-rotation that only the record refuses.
	revokedViaCode := newToken(&record.RefreshToken{
		CodeID:               sql.NullInt64{Int64: newCode(client.ID, user.ID).ID, Valid: true},
		RefreshTokenType:     "Refresh",
		FirstRefreshTokenJTI: "family_" + fake.UUID(),
		Revoked:              true,
	})
	revokedRopc := newToken(&record.RefreshToken{
		UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType:     "Offline",
		FirstRefreshTokenJTI: "family_" + fake.UUID(),
		Revoked:              true,
	})

	// The four that must not, one per branch per predicate, so that removing either predicate
	// fails here rather than at the withdrawal.
	otherClientViaCode := newToken(&record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: newCode(otherClient.ID, user.ID).ID, Valid: true},
		RefreshTokenType: "Refresh",
	})
	otherClientRopc := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: otherClient.ID, Valid: true},
		RefreshTokenType: "Offline",
	})
	otherUserViaCode := newToken(&record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: newCode(client.ID, otherUser.ID).ID, Valid: true},
		RefreshTokenType: "Refresh",
	})
	otherUserRopc := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: otherUser.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType: "Offline",
	})

	got, err := database.GetRefreshTokensByUserIDAndClientID(context.Background(), nil, user.ID, client.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserIDAndClientID failed: %v", err)
	}

	found := make(map[int64]bool, len(got))
	for _, rt := range got {
		found[rt.ID] = true
	}

	for _, want := range []struct {
		label string
		id    int64
	}{
		{"the user's auth-code token with this client", viaCode.ID},
		{"the user's ROPC token with this client", ropc.ID},
		{"the user's revoked auth-code token with this client", revokedViaCode.ID},
		{"the user's revoked ROPC token with this client", revokedRopc.ID},
	} {
		if !found[want.id] {
			t.Errorf("missing shape: %s (id %d)", want.label, want.id)
		}
	}

	for _, unwanted := range []struct {
		label string
		id    int64
	}{
		{"the same user's auth-code token with another client", otherClientViaCode.ID},
		{"the same user's ROPC token with another client", otherClientRopc.ID},
		{"another user's auth-code token with this client", otherUserViaCode.ID},
		{"another user's ROPC token with this client", otherUserRopc.ID},
	} {
		if found[unwanted.id] {
			t.Errorf("returned a token outside this user and client: %s (id %d)", unwanted.label, unwanted.id)
		}
	}

	// The union must not double-count: an auth-code token carries no client of its own and
	// matches only the first branch.
	if len(got) != 4 {
		t.Errorf("expected exactly 4 tokens for this user and client, got %d (duplicates from the UNION ALL?)", len(got))
	}
}

// TestDisconnectClientTx_RecordsFamiliesWithNoLiveMember runs the real disconnect over a user's
// families with one client whose stored members are all revoked already, one of each linkage
// shape (#622, #135). The sweep has nothing left to flip, so it reports no token, but both
// families must be recorded, and the call reports them as its change: a rotation that claimed a
// member before the disconnect can still insert a live child after it, and only the record
// refuses that child. Another client's family of the same user is left unrecorded, and the same
// disconnect again records nothing and reports no change.
func TestDisconnectClientTx_RecordsFamiliesWithNoLiveMember(t *testing.T) {
	ctx := context.Background()
	client := createTestClient(t)
	otherClient := createTestClient(t)
	user := createTestUser(t)

	// A code-descended family rotated once: parent and child both revoked.
	codeFamily := "family_" + fake.UUID()
	codeID := sql.NullInt64{Int64: newWithdrawalCode(t, client.ID, user.ID).ID, Valid: true}
	parent := newWithdrawalToken(t, &record.RefreshToken{
		CodeID: codeID, RefreshTokenType: "Refresh", FirstRefreshTokenJTI: codeFamily, Revoked: true,
	})
	newWithdrawalToken(t, &record.RefreshToken{
		CodeID: codeID, RefreshTokenType: "Refresh", FirstRefreshTokenJTI: codeFamily,
		PreviousRefreshTokenJTI: parent.RefreshTokenJTI, Revoked: true,
	})

	// A password grant family, its one member revoked.
	directFamily := "family_" + fake.UUID()
	newWithdrawalToken(t, &record.RefreshToken{
		UserID:           sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType: "Offline", FirstRefreshTokenJTI: directFamily, Revoked: true,
	})

	// The same user's revoked family with another client, which the withdrawal does not reach.
	otherClientFamily := "family_" + fake.UUID()
	newWithdrawalToken(t, &record.RefreshToken{
		CodeID:           sql.NullInt64{Int64: newWithdrawalCode(t, otherClient.ID, user.ID).ID, Valid: true},
		RefreshTokenType: "Refresh", FirstRefreshTokenJTI: otherClientFamily, Revoked: true,
	})

	result, err := revocation.DisconnectClientTx(ctx, database, user.ID, client.ID, nil, nil)
	require.NoError(t, err, "DisconnectClientTx")
	assert.Empty(t, result.RevokedRefreshTokenJTIs, "every member was revoked already, so the sweep flips none")
	assert.Equal(t, 2, result.RecordedFamilyCount, "the call newly recorded both families with this client")
	assert.True(t, result.Changed())

	again, err := revocation.DisconnectClientTx(ctx, database, user.ID, client.ID, nil, nil)
	require.NoError(t, err, "DisconnectClientTx again")
	assert.Equal(t, 0, again.RecordedFamilyCount, "both families were recorded by the first call")
	assert.False(t, again.Changed(), "the second call changed nothing: %+v", again)

	for _, f := range []struct {
		label string
		jti   string
		want  bool
	}{
		{"the code-descended family with this client", codeFamily, true},
		{"the password grant family with this client", directFamily, true},
		{"the family with another client", otherClientFamily, false},
	} {
		recorded, err := database.IsRefreshTokenFamilyRevoked(ctx, nil, f.jti)
		require.NoError(t, err, "IsRefreshTokenFamilyRevoked")
		assert.Equal(t, f.want, recorded, "%s recorded", f.label)
	}
}

// TestGetRefreshTokensByUserIDAndClientID_NoTokens covers the empty result and the zero-id
// guards, one per identifier.
func TestGetRefreshTokensByUserIDAndClientID_NoTokens(t *testing.T) {
	user := createTestUser(t)
	client := createTestClient(t)

	got, err := database.GetRefreshTokensByUserIDAndClientID(context.Background(), nil, user.ID, client.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserIDAndClientID failed: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for a fresh user and client, got %d", len(got))
	}

	got, err = database.GetRefreshTokensByUserIDAndClientID(context.Background(), nil, 0, client.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserIDAndClientID(0, client) should not error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for user id 0, got %d", len(got))
	}

	got, err = database.GetRefreshTokensByUserIDAndClientID(context.Background(), nil, user.ID, 0)
	if err != nil {
		t.Fatalf("GetRefreshTokensByUserIDAndClientID(user, 0) should not error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for client id 0, got %d", len(got))
	}
}

// TestGetRefreshTokensByClientID is the exhaustive owner of this query's linkage-shape
// coverage (seam 6, #245). The confidential-to-public flip sweeps through it, so a shape
// the query cannot reach is a grant that survives the flip.
//
// The shapes exist because a refresh token reaches its client two different ways: through
// codes.client_id for the authorization code flow, where refresh_tokens.client_id is left
// null, and directly through refresh_tokens.client_id for ROPC, where there is no code at
// all. The query is two UNION ALL branches over those two columns, so both have to be
// enumerated or a whole class of token escapes the sweep.
//
// The ROPC branch is not a formality here. The password arm's entire client
// authentication block sits under `if !client.IsPublic`, so a public client can use ROPC
// presenting nothing at all, and its tokens carry no code for the marker to reach.
func TestGetRefreshTokensByClientID(t *testing.T) {
	client := createTestClient(t)
	otherClient := createTestClient(t)
	user := createTestUser(t)

	newToken := func(rt *record.RefreshToken) *record.RefreshToken {
		rt.RefreshTokenJTI = fake.UUID()
		rt.Scope = "openid"
		rt.IssuedAt = sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true}
		rt.ExpiresAt = sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true}
		if err := database.CreateRefreshToken(context.Background(), nil, rt); err != nil {
			t.Fatalf("Failed to create refresh token: %v", err)
		}
		return rt
	}

	// Shape 1: authorization code flow. The client is on the code; generateRefreshToken
	// writes code_id and leaves the token's own client_id null.
	code := createTestCode(t, client.ID, user.ID)
	viaCode := newToken(&record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: code.ID, Valid: true},
		SessionIdentifier: code.SessionIdentifier,
		RefreshTokenType:  "Refresh",
	})

	// Shape 2: ROPC. generateRefreshTokenForROPC does the reverse, writing user_id and
	// client_id straight onto the token with no code at all.
	ropc := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: client.ID, Valid: true},
		RefreshTokenType: "Offline",
		MaxLifetime:      sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	})

	// Negatives: the same two shapes for a different client. Each varies only the
	// client, so neither can pass with its branch's predicate removed.
	otherCode := createTestCode(t, otherClient.ID, user.ID)
	otherViaCode := newToken(&record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: otherCode.ID, Valid: true},
		SessionIdentifier: otherCode.SessionIdentifier,
		RefreshTokenType:  "Refresh",
	})
	otherRopc := newToken(&record.RefreshToken{
		UserID:           sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:         sql.NullInt64{Int64: otherClient.ID, Valid: true},
		RefreshTokenType: "Offline",
		MaxLifetime:      sql.NullTime{Time: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Microsecond), Valid: true},
	})

	got, err := database.GetRefreshTokensByClientID(context.Background(), nil, client.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByClientID failed: %v", err)
	}

	found := make(map[int64]bool, len(got))
	for _, rt := range got {
		found[rt.ID] = true
	}

	for _, want := range []struct {
		label string
		id    int64
	}{
		{"authorization code token reached through codes.client_id", viaCode.ID},
		{"ROPC token reached through refresh_tokens.client_id", ropc.ID},
	} {
		if !found[want.id] {
			t.Errorf("missing shape: %s (id %d)", want.label, want.id)
		}
	}

	for _, unwanted := range []struct {
		label string
		id    int64
	}{
		{"another client's token via a code", otherViaCode.ID},
		{"another client's ROPC token", otherRopc.ID},
	} {
		if found[unwanted.id] {
			t.Errorf("returned a token that is not this client's: %s (id %d)", unwanted.label, unwanted.id)
		}
	}

	// The union must not double-count. The two branches are mutually exclusive in
	// production because the issuer writes one linkage column or the other, never both,
	// so an auth-code token matches only the first branch.
	if len(got) != 2 {
		t.Errorf("expected exactly 2 tokens for this client, got %d (duplicates from the UNION ALL?)", len(got))
	}
}

// TestGetRefreshTokensByClientID_NoTokens covers the empty result, and the zero-id guard.
func TestGetRefreshTokensByClientID_NoTokens(t *testing.T) {
	client := createTestClient(t)

	got, err := database.GetRefreshTokensByClientID(context.Background(), nil, client.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByClientID failed: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for a fresh client, got %d", len(got))
	}

	got, err = database.GetRefreshTokensByClientID(context.Background(), nil, 0)
	if err != nil {
		t.Fatalf("GetRefreshTokensByClientID(0) should not error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected no tokens for client id 0, got %d", len(got))
	}
}

// TestGetRefreshTokensByClientID_TransactionAndFailurePath answers the two questions a
// mock can never answer about a new data method: does it enlist in the caller's
// transaction rather than reading through the pool, and does its failure path return an
// error rather than a benign empty slice.
//
// Both matter for the flip, which reads this inside the same transaction as the client
// write. A read through the pool would miss rows written earlier in that transaction, and
// a database fault collapsed into (nil, nil) would have the flip commit a sweep that
// revoked nothing and audit it as a success.
func TestGetRefreshTokensByClientID_TransactionAndFailurePath(t *testing.T) {
	client := createTestClient(t)
	user := createTestUser(t)

	tx := beginTx(t)

	random := fake.LetterN(6)
	code := &record.Code{
		ClientID:            client.ID,
		UserID:              user.ID,
		Code:                "txcode_" + random,
		CodeHash:            "txhash_" + random,
		CodeChallenge:       sql.NullString{String: "txchal_" + random, Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid",
		IPAddress:           "127.0.0.1",
		UserAgent:           "test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   "txsess_" + random,
		ACRLevel:            "1",
		AuthMethods:         "pwd",
	}
	if err := database.CreateCode(context.Background(), tx, code); err != nil {
		t.Fatalf("CreateCode in a transaction: %v", err)
	}
	refreshToken := &record.RefreshToken{
		CodeID:            sql.NullInt64{Int64: code.ID, Valid: true},
		SessionIdentifier: code.SessionIdentifier,
		RefreshTokenJTI:   fake.UUID(),
		RefreshTokenType:  "Refresh",
		Scope:             "openid",
		IssuedAt:          sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:         sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
	}
	if err := database.CreateRefreshToken(context.Background(), tx, refreshToken); err != nil {
		t.Fatalf("CreateRefreshToken in a transaction: %v", err)
	}

	// Neither row is committed, so only a query enlisted in this transaction can see
	// them. A query through the pool returns nothing here.
	got, err := database.GetRefreshTokensByClientID(context.Background(), tx, client.ID)
	if err != nil {
		t.Fatalf("GetRefreshTokensByClientID in a transaction returned error: %v", err)
	}
	if len(got) != 1 || got[0].ID != refreshToken.ID {
		t.Fatalf("expected the transaction's own uncommitted token, got %d rows", len(got))
	}

	if rollbackErr := database.RollbackTransaction(context.Background(), tx); rollbackErr != nil {
		t.Fatalf("RollbackTransaction: %v", rollbackErr)
	}

	// The failure path, forced by the same finished transaction.
	got, err = database.GetRefreshTokensByClientID(context.Background(), tx, client.ID)
	if err == nil {
		t.Error("a query that cannot run must return an error, not a benign empty slice")
	}
	if len(got) != 0 {
		t.Errorf("a failed call must return no rows, got %d", len(got))
	}
}

// TestPromoteRefreshTokenGenerations checks that promotion moves every named row
// (including already-revoked ones of any earlier generation) to the new generation
// without changing revoked, leaves unnamed rows alone, and treats an empty id list
// as a no-op (#106, #910).
//
// The empty-list row is not a formality: an empty IN () is a syntax error on some engines
// and matches every row on others, so without the guard this would either fail loudly or
// silently promote the entire table.
func TestPromoteRefreshTokenGenerations(t *testing.T) {
	named := createTestRefreshToken(t)
	unnamed := createTestRefreshToken(t)
	revoked := createTestRefreshToken(t)
	earlierRevoked := createTestRefreshToken(t)
	unnamedRevoked := createTestRefreshToken(t)

	// Place named and revoked on generation 5 first, leaving earlierRevoked behind at
	// generation 0, so the promotion below exercises both a retired token from the
	// replaced generation and one left behind by an earlier password change (#910).
	if err := database.PromoteRefreshTokenGenerations(context.Background(), nil, []int64{named.ID, revoked.ID}, 5); err != nil {
		t.Fatalf("initial PromoteRefreshTokenGenerations failed: %v", err)
	}

	for _, rt := range []*record.RefreshToken{revoked, earlierRevoked, unnamedRevoked} {
		rt.Revoked = true
		if err := database.UpdateRefreshToken(context.Background(), nil, rt); err != nil {
			t.Fatalf("Failed to revoke a token: %v", err)
		}
	}

	if err := database.PromoteRefreshTokenGenerations(context.Background(), nil,
		[]int64{named.ID, revoked.ID, earlierRevoked.ID}, 7); err != nil {
		t.Fatalf("PromoteRefreshTokenGenerations failed: %v", err)
	}

	reload := func(id int64) *record.RefreshToken {
		rt, err := database.GetRefreshTokenByID(context.Background(), nil, id)
		if err != nil {
			t.Fatalf("Failed to reload refresh token %d: %v", id, err)
		}
		return rt
	}

	gotNamed := reload(named.ID)
	if gotNamed.AuthStateGeneration != 7 {
		t.Errorf("named token generation = %d, want 7", gotNamed.AuthStateGeneration)
	}
	if gotNamed.Revoked {
		t.Errorf("named live token must stay unrevoked")
	}

	gotRevoked := reload(revoked.ID)
	if gotRevoked.AuthStateGeneration != 7 {
		t.Errorf("revoked token generation = %d, want 7 (retired tokens must move with their family)", gotRevoked.AuthStateGeneration)
	}
	if !gotRevoked.Revoked {
		t.Errorf("carried-over retired token must stay revoked")
	}

	gotEarlierRevoked := reload(earlierRevoked.ID)
	if gotEarlierRevoked.AuthStateGeneration != 7 {
		t.Errorf("earlier-generation revoked token generation = %d, want 7 (retired tokens of any earlier generation must move)", gotEarlierRevoked.AuthStateGeneration)
	}
	if !gotEarlierRevoked.Revoked {
		t.Errorf("carried-over earlier-generation retired token must stay revoked")
	}

	gotUnnamed := reload(unnamed.ID)
	if gotUnnamed.AuthStateGeneration != 0 {
		t.Errorf("unnamed token generation = %d, want 0 (promotion must not touch it)", gotUnnamed.AuthStateGeneration)
	}
	if gotUnnamed.Revoked {
		t.Errorf("unnamed live token must stay unrevoked")
	}

	gotUnnamedRevoked := reload(unnamedRevoked.ID)
	if gotUnnamedRevoked.AuthStateGeneration != 0 {
		t.Errorf("unnamed revoked token generation = %d, want 0 (promotion must not touch it)", gotUnnamedRevoked.AuthStateGeneration)
	}
	if !gotUnnamedRevoked.Revoked {
		t.Errorf("unnamed revoked token must stay revoked")
	}

	// Empty list: no error, and nothing changes.
	if err := database.PromoteRefreshTokenGenerations(context.Background(), nil, nil, 9); err != nil {
		t.Fatalf("PromoteRefreshTokenGenerations with an empty list must be a no-op, got: %v", err)
	}
	if got := reload(unnamed.ID).AuthStateGeneration; got != 0 {
		t.Errorf("after an empty promotion, unnamed generation = %d, want 0", got)
	}
	if got := reload(unnamedRevoked.ID).AuthStateGeneration; got != 0 {
		t.Errorf("after an empty promotion, unnamed revoked generation = %d, want 0", got)
	}
}

// TestMarkRefreshTokenAsRevoked pins the compare-and-set that makes refresh token
// single use atomic (#128). Modelled on TestMarkCodeAsUsed, which guards the same
// shape of race on authorization codes (#77).
func TestMarkRefreshTokenAsRevoked(t *testing.T) {
	rt := createTestRefreshToken(t)

	// Sanity: a freshly created refresh token is live.
	if rt.Revoked {
		t.Fatalf("expected a freshly created refresh token to be live")
	}

	// First claim wins: the compare-and-set flips revoked=false -> true.
	claimed, err := database.MarkRefreshTokenAsRevoked(context.Background(), nil, rt.ID)
	if err != nil {
		t.Fatalf("first MarkRefreshTokenAsRevoked returned error: %v", err)
	}
	if !claimed {
		t.Fatalf("first MarkRefreshTokenAsRevoked should claim the token, got claimed=false")
	}

	reloaded, err := database.GetRefreshTokenByID(context.Background(), nil, rt.ID)
	if err != nil {
		t.Fatalf("failed to reload refresh token: %v", err)
	}
	if !reloaded.Revoked {
		t.Errorf("expected the refresh token to be revoked after a successful claim")
	}

	// Second claim loses: the WHERE revoked=false predicate no longer matches. This
	// is what stops two concurrent presentations of one refresh token from each
	// minting a token set.
	claimed, err = database.MarkRefreshTokenAsRevoked(context.Background(), nil, rt.ID)
	if err != nil {
		t.Fatalf("second MarkRefreshTokenAsRevoked returned error: %v", err)
	}
	if claimed {
		t.Errorf("second MarkRefreshTokenAsRevoked must not claim an already-revoked token, got claimed=true")
	}

	// A token revoked by some OTHER path also loses. Same predicate miss, but
	// reached without this method having run at all, which is the case a security
	// revocation or a family cascade produces.
	other := createTestRefreshToken(t)
	other.Revoked = true
	if updateRefreshTokenErr := database.UpdateRefreshToken(context.Background(), nil, other); updateRefreshTokenErr != nil {
		t.Fatalf("failed to revoke a token by another path: %v", updateRefreshTokenErr)
	}
	claimed, err = database.MarkRefreshTokenAsRevoked(context.Background(), nil, other.ID)
	if err != nil {
		t.Fatalf("MarkRefreshTokenAsRevoked on an externally revoked token returned error: %v", err)
	}
	if claimed {
		t.Errorf("MarkRefreshTokenAsRevoked must not claim a token revoked elsewhere, got claimed=true")
	}

	// A non-existent id affects zero rows: claimed=false, and no error. Reporting it
	// as an error would make a deleted row indistinguishable from a broken query.
	claimed, err = database.MarkRefreshTokenAsRevoked(context.Background(), nil, 999999999)
	if err != nil {
		t.Fatalf("MarkRefreshTokenAsRevoked for a missing token returned error: %v", err)
	}
	if claimed {
		t.Errorf("MarkRefreshTokenAsRevoked for a non-existent id must return claimed=false")
	}

	// Guard: id 0 is rejected outright, and must be an ERROR rather than
	// claimed=false. The bare SQL affects zero rows for id 0, so asserting false here
	// would pass with the guard deleted and would be indistinguishable from the
	// missing-id case above. The guard is the only thing under test.
	_, err = database.MarkRefreshTokenAsRevoked(context.Background(), nil, 0)
	if err == nil {
		t.Errorf("MarkRefreshTokenAsRevoked(0) must return an error")
	}
}

// TestMarkRefreshTokenAsRevoked_DoesNotClobberAuthStateGeneration pins that the
// compare-and-set writes only revoked and updated_at.
//
// It does NOT show that rewriting this as UpdateRefreshToken would regress the column:
// that path already excludes auth_state_generation through the field's dont-update tag,
// and TestUpdateRefreshToken_DoesNotClobberAuthStateGeneration covers it. This is an
// independent contract for the narrow writer, so the boundary holds without depending
// on struct tags a future full-row writer might not honour (#106).
func TestMarkRefreshTokenAsRevoked_DoesNotClobberAuthStateGeneration(t *testing.T) {
	rt := createTestRefreshToken(t)

	if err := database.PromoteRefreshTokenGenerations(context.Background(), nil, []int64{rt.ID}, 5); err != nil {
		t.Fatalf("failed to set the token's generation: %v", err)
	}

	claimed, err := database.MarkRefreshTokenAsRevoked(context.Background(), nil, rt.ID)
	if err != nil {
		t.Fatalf("MarkRefreshTokenAsRevoked returned error: %v", err)
	}
	if !claimed {
		t.Fatalf("expected to claim a live token")
	}

	reloaded, err := database.GetRefreshTokenByID(context.Background(), nil, rt.ID)
	if err != nil {
		t.Fatalf("failed to reload refresh token: %v", err)
	}
	if reloaded.AuthStateGeneration != 5 {
		t.Errorf("auth_state_generation = %d after the claim, want 5 (the claim must not touch it)",
			reloaded.AuthStateGeneration)
	}
	if !reloaded.Revoked {
		t.Errorf("expected the token to be revoked")
	}
}

// familyTokenSpec describes one seeded member of a rotation family. A zero CodeID is
// the ROPC shape: no code at all, with the user and client on the refresh token row
// itself. That is the shape a code-scoped query would miss entirely.
type familyTokenSpec struct {
	FamilyJTI         string
	CodeID            int64
	UserID            int64
	ClientID          int64
	SessionIdentifier string
	Revoked           bool
}

func seedFamilyToken(t *testing.T, spec familyTokenSpec) *record.RefreshToken {
	t.Helper()

	rt := &record.RefreshToken{
		RefreshTokenJTI:      fake.UUID(),
		FirstRefreshTokenJTI: spec.FamilyJTI,
		SessionIdentifier:    spec.SessionIdentifier,
		RefreshTokenType:     "Refresh",
		Scope:                "openid",
		IssuedAt:             sql.NullTime{Time: time.Now().UTC().Truncate(time.Microsecond), Valid: true},
		ExpiresAt:            sql.NullTime{Time: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), Valid: true},
		Revoked:              spec.Revoked,
	}
	if spec.CodeID != 0 {
		rt.CodeID = sql.NullInt64{Int64: spec.CodeID, Valid: true}
	}
	if spec.UserID != 0 {
		rt.UserID = sql.NullInt64{Int64: spec.UserID, Valid: true}
	}
	if spec.ClientID != 0 {
		rt.ClientID = sql.NullInt64{Int64: spec.ClientID, Valid: true}
	}

	if err := database.CreateRefreshToken(context.Background(), nil, rt); err != nil {
		t.Fatalf("failed to seed family token: %v", err)
	}
	return rt
}

// seedCodeOnSession creates a used authorization code bound to a chosen session
// identifier, so a test can put two independent families on one browser session.
// createTestCode generates its own session identifier and cannot express that.
func seedCodeOnSession(t *testing.T, clientID, userID int64, sessionIdentifier string) *record.Code {
	t.Helper()

	random := fake.LetterN(6)
	code := &record.Code{
		ClientID:            clientID,
		UserID:              userID,
		Code:                "famcode_" + random,
		CodeHash:            "famhash_" + random,
		CodeChallenge:       sql.NullString{String: "famchallenge_" + random, Valid: true},
		CodeChallengeMethod: sql.NullString{String: "S256", Valid: true},
		RedirectURI:         "https://example.com/callback",
		Scope:               "openid",
		IPAddress:           "127.0.0.1",
		UserAgent:           "test",
		ResponseMode:        "query",
		AuthenticatedAt:     time.Now().UTC().Truncate(time.Microsecond),
		SessionIdentifier:   sessionIdentifier,
		ACRLevel:            "1",
		AuthMethods:         "pwd",
		Used:                true,
	}
	if err := database.CreateCode(context.Background(), nil, code); err != nil {
		t.Fatalf("failed to create code on session %s: %v", sessionIdentifier, err)
	}
	return code
}

// refreshTokenIsRevoked reloads a row and reports its revoked flag.
func refreshTokenIsRevoked(t *testing.T, id int64) bool {
	t.Helper()
	rt, err := database.GetRefreshTokenByID(context.Background(), nil, id)
	if err != nil {
		t.Fatalf("failed to reload refresh token %d: %v", id, err)
	}
	if rt == nil {
		t.Fatalf("refresh token %d disappeared", id)
	}
	return rt.Revoked
}

// TestRevokeRefreshTokenFamily is the exhaustive owner of the family predicate's
// semantics (#128). The handler tests in later stages are deliberately thin on it and
// assert only that the handler calls it and branches on the returned count.
func TestRevokeRefreshTokenFamily(t *testing.T) {

	t.Run("retired parent and live child", func(t *testing.T) {
		client := createTestClient(t)
		user := createTestUser(t)
		code := createTestCode(t, client.ID, user.ID)
		family := fake.UUID()

		parent := seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID, Revoked: true})
		child := seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID})

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, family)
		if err != nil {
			t.Fatalf("RevokeRefreshTokenFamily failed: %v", err)
		}
		if count != 1 {
			t.Errorf("count = %d, want 1 (only the live child transitions)", count)
		}
		if !refreshTokenIsRevoked(t, child.ID) {
			t.Errorf("the live child must be revoked")
		}
		if !refreshTokenIsRevoked(t, parent.ID) {
			t.Errorf("the already-revoked parent must stay revoked")
		}
	})

	t.Run("forked family with two live children", func(t *testing.T) {
		// The fork defect 1 can currently produce: one parent, two children minted
		// from it. Containment has to cover every branch, not just the newest.
		client := createTestClient(t)
		user := createTestUser(t)
		code := createTestCode(t, client.ID, user.ID)
		family := fake.UUID()

		seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID, Revoked: true})
		childA := seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID})
		childB := seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID})

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, family)
		if err != nil {
			t.Fatalf("RevokeRefreshTokenFamily failed: %v", err)
		}
		if count != 2 {
			t.Errorf("count = %d, want 2 (both forked children transition)", count)
		}
		if !refreshTokenIsRevoked(t, childA.ID) || !refreshTokenIsRevoked(t, childB.ID) {
			t.Errorf("both forked children must be revoked")
		}
	})

	t.Run("family already fully revoked", func(t *testing.T) {
		// The zero-count case the audit gate reads as "nothing to contain": an
		// idempotent no-op, not an incident.
		client := createTestClient(t)
		user := createTestUser(t)
		code := createTestCode(t, client.ID, user.ID)
		family := fake.UUID()

		seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID, Revoked: true})
		seedFamilyToken(t, familyTokenSpec{FamilyJTI: family, CodeID: code.ID, Revoked: true})

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, family)
		if err != nil {
			t.Fatalf("RevokeRefreshTokenFamily failed: %v", err)
		}
		if count != 0 {
			t.Errorf("count = %d, want 0 (nothing left to transition)", count)
		}
	})

	t.Run("unknown family identifier", func(t *testing.T) {
		client := createTestClient(t)
		user := createTestUser(t)
		code := createTestCode(t, client.ID, user.ID)

		bystander := seedFamilyToken(t, familyTokenSpec{FamilyJTI: fake.UUID(), CodeID: code.ID})

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, "no-such-family-"+fake.UUID())
		if err != nil {
			t.Fatalf("RevokeRefreshTokenFamily failed: %v", err)
		}
		if count != 0 {
			t.Errorf("count = %d, want 0 for an unknown family", count)
		}
		if refreshTokenIsRevoked(t, bystander.ID) {
			t.Errorf("an unrelated live token must not be revoked: the predicate is not a match-all")
		}
	})

	t.Run("two families on one browser session", func(t *testing.T) {
		// Decision 3: containment is family-scoped, not session-scoped. Revoking
		// family A must leave family B untouched even though both descend from codes
		// carrying the same session identifier, which is what a user federated to two
		// clients in one SSO session looks like.
		client := createTestClient(t)
		user := createTestUser(t)
		sessionID := "sess_" + fake.LetterN(12)
		codeA := seedCodeOnSession(t, client.ID, user.ID, sessionID)
		codeB := seedCodeOnSession(t, client.ID, user.ID, sessionID)

		familyA := fake.UUID()
		familyB := fake.UUID()

		seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: familyA, CodeID: codeA.ID, SessionIdentifier: sessionID, Revoked: true})
		childA := seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: familyA, CodeID: codeA.ID, SessionIdentifier: sessionID})

		parentB := seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: familyB, CodeID: codeB.ID, SessionIdentifier: sessionID})
		childB := seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: familyB, CodeID: codeB.ID, SessionIdentifier: sessionID})

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, familyA)
		if err != nil {
			t.Fatalf("RevokeRefreshTokenFamily failed: %v", err)
		}
		if count != 1 {
			t.Errorf("count = %d, want 1 (only family A's live member)", count)
		}
		if !refreshTokenIsRevoked(t, childA.ID) {
			t.Errorf("family A's live member must be revoked")
		}
		if refreshTokenIsRevoked(t, parentB.ID) || refreshTokenIsRevoked(t, childB.ID) {
			t.Errorf("family B shares the browser session but not the family: it must stay live")
		}
	})

	t.Run("ROPC family with no code at all", func(t *testing.T) {
		// Decision 3 again, from the other side: this is where
		// first_refresh_token_jti materially differs from code_id. A code-scoped
		// containment query would find nothing here, and the predicate must involve
		// no join for it to work.
		client := createTestClient(t)
		user := createTestUser(t)
		family := fake.UUID()

		parent := seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: family, UserID: user.ID, ClientID: client.ID, Revoked: true})
		child := seedFamilyToken(t, familyTokenSpec{
			FamilyJTI: family, UserID: user.ID, ClientID: client.ID})

		if parent.CodeID.Valid || child.CodeID.Valid {
			t.Fatalf("the ROPC fixture must leave code_id NULL")
		}

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, family)
		if err != nil {
			t.Fatalf("RevokeRefreshTokenFamily failed: %v", err)
		}
		if count != 1 {
			t.Errorf("count = %d, want 1 (the live ROPC child)", count)
		}
		if !refreshTokenIsRevoked(t, child.ID) {
			t.Errorf("the live ROPC child must be revoked")
		}
	})

	t.Run("empty family identifier is an error", func(t *testing.T) {
		// The trap this row exists for: no production row carries an empty
		// first_refresh_token_jti, so asserting "revokes nothing" would be the benign
		// instance of the class and would pass with the guard deleted. Confirmed by
		// deleting the guard and re-running: the statement revoked the seeded row and
		// returned a nonzero count. So the assertion has to be the ERROR, and the
		// fixture has to seed a LIVE row carrying an empty identifier for the
		// assertion to have anything to protect.
		client := createTestClient(t)
		user := createTestUser(t)
		code := createTestCode(t, client.ID, user.ID)

		emptyFamily := seedFamilyToken(t, familyTokenSpec{FamilyJTI: "", CodeID: code.ID})

		count, err := database.RevokeRefreshTokenFamily(context.Background(), nil, "")
		if err == nil {
			t.Errorf("RevokeRefreshTokenFamily(\"\") must return an error, got count=%d", count)
		}
		if refreshTokenIsRevoked(t, emptyFamily.ID) {
			t.Errorf("a live row with an empty family identifier must not be revoked")
		}
	})
}
