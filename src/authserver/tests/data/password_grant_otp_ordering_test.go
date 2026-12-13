package datatests

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Turning two-factor authentication on revokes every live password-grant grant the user holds at
// every client in the enrolment's own transaction (#949 decision 5). A first password grant has no
// code for that sweep to mark and, until its first refresh token is written, no family to record,
// so the grant is ordered against the enrolment through the user's row (#949 decision 8): it takes
// the user's row with GetUserByIDForUpdate before the client's row and reads otp_enabled again.
// Either the grant commits before the enrolment, whose sweep then revokes its token and records its
// family under two_factor_enabled, or the grant runs after and reads otp_enabled = true and issues
// nothing. Never a live password-grant grant for a user with two-factor authentication on.
//
// This file tests the new password-grant query, the enrolment sweep's family-reason preservation,
// and both ordering directions on real engines through the shipping functions:
// issuance.TokenIssuer.IssuePasswordGrant and otpcredential.Establish.

// pausingEstablish wraps a database handle so otpcredential.Establish pauses at the end of its
// transaction (GetUserByIDForUpdate, after TryEstablishUserOTP has locked the user's row and
// RevokePasswordGrants has swept password grants) until proceed() is called.
type pausingEstablish struct {
	data.Database
	paused      chan *sql.Tx
	release     chan struct{}
	once        sync.Once
	releaseOnce sync.Once
}

func newPausingEstablish(t *testing.T, db data.Database) *pausingEstablish {
	p := &pausingEstablish{Database: db, paused: make(chan *sql.Tx, 1), release: make(chan struct{})}
	t.Cleanup(p.proceed)
	return p
}

func (p *pausingEstablish) proceed() {
	p.releaseOnce.Do(func() { close(p.release) })
}

func (p *pausingEstablish) GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error) {
	p.once.Do(func() {
		p.paused <- tx
		<-p.release
	})
	return p.Database.GetUserByIDForUpdate(ctx, tx, userID)
}

// TestGetPasswordGrantRefreshTokensByUserID checks the SQL statement on all four engines: it
// returns every password-grant refresh token (live and revoked, across every client) of the target
// user, excludes code-descended (browser sign-in) refresh tokens of the same user, excludes other
// users' password-grant tokens, and returns nothing for userID 0.
func TestGetPasswordGrantRefreshTokensByUserID(t *testing.T) {
	ctx := context.Background()
	userA := createTestUser(t)
	userB := createTestUser(t)
	client1 := createTestClient(t)
	client2 := createTestClient(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	newROPC := func(userID, clientID int64, revoked bool) *record.RefreshToken {
		jti := fake.UUID()
		rt := &record.RefreshToken{
			UserID:               sql.NullInt64{Int64: userID, Valid: true},
			ClientID:             sql.NullInt64{Int64: clientID, Valid: true},
			RefreshTokenJTI:      jti,
			FirstRefreshTokenJTI: jti,
			RefreshTokenType:     "Offline",
			Scope:                "openid offline_access",
			IssuedAt:             sql.NullTime{Time: now, Valid: true},
			ExpiresAt:            sql.NullTime{Time: now.Add(time.Hour), Valid: true},
			MaxLifetime:          sql.NullTime{Time: now.Add(2 * time.Hour), Valid: true},
			Revoked:              revoked,
		}
		require.NoError(t, database.CreateRefreshToken(ctx, nil, rt))
		return rt
	}

	ropcA1Live := newROPC(userA.ID, client1.ID, false)
	ropcA2Revoked := newROPC(userA.ID, client2.ID, true)
	_ = newROPC(userB.ID, client1.ID, false)

	// A browser sign-in token for user A (descended from an authorization code, so code_id is set).
	code := createTestCode(t, client1.ID, userA.ID)
	browserJTI := fake.UUID()
	browserRT := &record.RefreshToken{
		CodeID:               sql.NullInt64{Int64: code.ID, Valid: true},
		UserID:               sql.NullInt64{Int64: userA.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client1.ID, Valid: true},
		RefreshTokenJTI:      browserJTI,
		FirstRefreshTokenJTI: browserJTI,
		SessionIdentifier:    fake.UUID(),
		RefreshTokenType:     "Normal",
		Scope:                "openid",
		IssuedAt:             sql.NullTime{Time: now, Valid: true},
		ExpiresAt:            sql.NullTime{Time: now.Add(time.Hour), Valid: true},
		MaxLifetime:          sql.NullTime{Time: now.Add(2 * time.Hour), Valid: true},
		Revoked:              false,
	}
	require.NoError(t, database.CreateRefreshToken(ctx, nil, browserRT))

	got, err := database.GetPasswordGrantRefreshTokensByUserID(ctx, nil, userA.ID)
	require.NoError(t, err)
	jtis := make([]string, 0, len(got))
	for _, rt := range got {
		jtis = append(jtis, rt.RefreshTokenJTI)
	}
	assert.ElementsMatch(t, []string{ropcA1Live.RefreshTokenJTI, ropcA2Revoked.RefreshTokenJTI}, jtis,
		"only user A's password-grant tokens (live and revoked, across clients) are returned")

	empty, err := database.GetPasswordGrantRefreshTokensByUserID(ctx, nil, 0)
	require.NoError(t, err)
	assert.Empty(t, empty)
}

// TestOTPEnrolment_RevokesPasswordGrantsAndPreservesEarlierFamilyReason checks otpcredential.Establish
// on every engine: live password-grant tokens across clients are revoked and recorded under
// two_factor_enabled, an already-revoked family keeps its first reason and timestamp and is omitted
// from RevokedRefreshTokenJTIs, and a browser sign-in token is untouched.
func TestOTPEnrolment_RevokesPasswordGrantsAndPreservesEarlierFamilyReason(t *testing.T) {
	ctx := context.Background()
	user := createEnrollableUser(t)
	client1 := createTestClient(t)
	client2 := createTestClient(t)
	now := time.Now().UTC().Truncate(time.Microsecond)

	newROPC := func(clientID int64, revoked bool) *record.RefreshToken {
		jti := fake.UUID()
		rt := &record.RefreshToken{
			UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
			ClientID:             sql.NullInt64{Int64: clientID, Valid: true},
			RefreshTokenJTI:      jti,
			FirstRefreshTokenJTI: jti,
			RefreshTokenType:     "Offline",
			Scope:                "openid offline_access",
			IssuedAt:             sql.NullTime{Time: now, Valid: true},
			ExpiresAt:            sql.NullTime{Time: now.Add(time.Hour), Valid: true},
			MaxLifetime:          sql.NullTime{Time: now.Add(2 * time.Hour), Valid: true},
			Revoked:              revoked,
		}
		require.NoError(t, database.CreateRefreshToken(ctx, nil, rt))
		return rt
	}

	live1 := newROPC(client1.ID, false)
	live2 := newROPC(client2.ID, false)
	earlier := newROPC(client1.ID, true)
	created, err := database.RecordRefreshTokenFamilyRevoked(ctx, nil, earlier.FirstRefreshTokenJTI, revocation.ReasonClientRevoked)
	require.NoError(t, err)
	require.True(t, created)
	earlierReasonBefore, earlierAtBefore, foundBefore := familyRevocationRow(t, earlier.FirstRefreshTokenJTI)
	require.True(t, foundBefore)
	require.Equal(t, revocation.ReasonClientRevoked, earlierReasonBefore)

	// Browser sign-in token must stay live and unrecorded.
	code := createTestCode(t, client1.ID, user.ID)
	browserJTI := fake.UUID()
	browserRT := &record.RefreshToken{
		CodeID:               sql.NullInt64{Int64: code.ID, Valid: true},
		UserID:               sql.NullInt64{Int64: user.ID, Valid: true},
		ClientID:             sql.NullInt64{Int64: client1.ID, Valid: true},
		RefreshTokenJTI:      browserJTI,
		FirstRefreshTokenJTI: browserJTI,
		SessionIdentifier:    fake.UUID(),
		RefreshTokenType:     "Normal",
		Scope:                "openid",
		IssuedAt:             sql.NullTime{Time: now, Valid: true},
		ExpiresAt:            sql.NullTime{Time: now.Add(time.Hour), Valid: true},
		MaxLifetime:          sql.NullTime{Time: now.Add(2 * time.Hour), Valid: true},
		Revoked:              false,
	}
	require.NoError(t, database.CreateRefreshToken(ctx, nil, browserRT))

	time.Sleep(timestampTick)

	established, err := otpcredential.Establish(ctx, database, dataCipher, user, otptest.NewSecret(t))
	require.NoError(t, err)
	require.True(t, established.Established)
	assert.ElementsMatch(t, []string{live1.RefreshTokenJTI, live2.RefreshTokenJTI},
		established.RevokedPasswordGrants.RevokedRefreshTokenJTIs,
		"only tokens this enrolment moved from live to revoked are reported")

	for _, rt := range []*record.RefreshToken{live1, live2} {
		reloaded, readErr := database.GetRefreshTokenByJTI(ctx, nil, rt.RefreshTokenJTI)
		require.NoError(t, readErr)
		require.NotNil(t, reloaded)
		assert.True(t, reloaded.Revoked)
		reason, _, found := familyRevocationRow(t, rt.FirstRefreshTokenJTI)
		require.True(t, found)
		assert.Equal(t, revocation.ReasonTwoFactorEnabled, reason)
	}

	earlierReasonAfter, earlierAtAfter, foundAfter := familyRevocationRow(t, earlier.FirstRefreshTokenJTI)
	require.True(t, foundAfter)
	assert.Equal(t, revocation.ReasonClientRevoked, earlierReasonAfter,
		"an already-revoked family keeps its first reason")
	assert.True(t, earlierAtBefore.Equal(earlierAtAfter),
		"an already-revoked family keeps its first revoked_at time")

	browserAfter, err := database.GetRefreshTokenByJTI(ctx, nil, browserRT.RefreshTokenJTI)
	require.NoError(t, err)
	require.NotNil(t, browserAfter)
	assert.False(t, browserAfter.Revoked, "browser sign-in tokens are untouched")
	assert.False(t, familyIsRevoked(t, browserRT.FirstRefreshTokenJTI),
		"browser sign-in families are not recorded revoked")
}

// TestOTPEnrolment_ExcludesAlreadyRecordedFamiliesAndExpiredRowsFromAudit covers R1-3 on every
// engine: an unmarked child row in a family already recorded revoked (the rotation-ordering state)
// and an expired unswept row are still marked revoked in storage while preserving earlier family
// metadata, and neither is reported in RevokedPasswordGrants.RevokedRefreshTokenJTIs — tested both
// alone and alongside a live password-grant token (#949 decision 5).
func TestOTPEnrolment_ExcludesAlreadyRecordedFamiliesAndExpiredRowsFromAudit(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	createROPC := func(userID, clientID int64, firstJTI string, expiresAt, maxLifetime time.Time) *record.RefreshToken {
		jti := fake.UUID()
		if firstJTI == "" {
			firstJTI = jti
		}
		rt := &record.RefreshToken{
			UserID:               sql.NullInt64{Int64: userID, Valid: true},
			ClientID:             sql.NullInt64{Int64: clientID, Valid: true},
			RefreshTokenJTI:      jti,
			FirstRefreshTokenJTI: firstJTI,
			RefreshTokenType:     "Offline",
			Scope:                "openid offline_access",
			IssuedAt:             sql.NullTime{Time: now.Add(-2 * time.Hour), Valid: true},
			ExpiresAt:            sql.NullTime{Time: expiresAt, Valid: true},
			MaxLifetime:          sql.NullTime{Time: maxLifetime, Valid: true},
			Revoked:              false,
		}
		require.NoError(t, database.CreateRefreshToken(ctx, nil, rt))
		return rt
	}

	t.Run("unmarked child in an already-recorded family alone returns empty audit list", func(t *testing.T) {
		user := createEnrollableUser(t)
		client := createTestClient(t)
		familyJTI := fake.UUID()
		created, err := database.RecordRefreshTokenFamilyRevoked(ctx, nil, familyJTI, revocation.ReasonClientRevoked)
		require.NoError(t, err)
		require.True(t, created)
		reasonBefore, atBefore, foundBefore := familyRevocationRow(t, familyJTI)
		require.True(t, foundBefore)
		require.Equal(t, revocation.ReasonClientRevoked, reasonBefore)

		orphanChild := createROPC(user.ID, client.ID, familyJTI, now.Add(time.Hour), now.Add(2*time.Hour))
		time.Sleep(timestampTick)

		established, err := otpcredential.Establish(ctx, database, dataCipher, user, otptest.NewSecret(t))
		require.NoError(t, err)
		require.True(t, established.Established)
		assert.Empty(t, established.RevokedPasswordGrants.RevokedRefreshTokenJTIs)

		reloaded, err := database.GetRefreshTokenByJTI(ctx, nil, orphanChild.RefreshTokenJTI)
		require.NoError(t, err)
		require.NotNil(t, reloaded)
		assert.True(t, reloaded.Revoked, "unmarked child row is still marked revoked in storage")

		reasonAfter, atAfter, foundAfter := familyRevocationRow(t, familyJTI)
		require.True(t, foundAfter)
		assert.Equal(t, revocation.ReasonClientRevoked, reasonAfter)
		assert.True(t, atBefore.Equal(atAfter))
	})

	t.Run("expired unswept rows alone return empty audit list", func(t *testing.T) {
		user := createEnrollableUser(t)
		client := createTestClient(t)
		idleExpired := createROPC(user.ID, client.ID, "", now.Add(-time.Minute), now.Add(time.Hour))
		maxExpired := createROPC(user.ID, client.ID, "", now.Add(time.Hour), now.Add(-time.Minute))

		established, err := otpcredential.Establish(ctx, database, dataCipher, user, otptest.NewSecret(t))
		require.NoError(t, err)
		require.True(t, established.Established)
		assert.Empty(t, established.RevokedPasswordGrants.RevokedRefreshTokenJTIs)

		for _, rt := range []*record.RefreshToken{idleExpired, maxExpired} {
			reloaded, err := database.GetRefreshTokenByJTI(ctx, nil, rt.RefreshTokenJTI)
			require.NoError(t, err)
			require.NotNil(t, reloaded)
			assert.True(t, reloaded.Revoked, "expired unswept row is still marked revoked in storage")
			assert.True(t, familyIsRevoked(t, rt.FirstRefreshTokenJTI))
		}
	})

	t.Run("alongside a live grant, only the live grant is audited", func(t *testing.T) {
		user := createEnrollableUser(t)
		client := createTestClient(t)

		earlierFamily := fake.UUID()
		created, err := database.RecordRefreshTokenFamilyRevoked(ctx, nil, earlierFamily, revocation.ReasonClientRevoked)
		require.NoError(t, err)
		require.True(t, created)
		_, atBefore, foundBefore := familyRevocationRow(t, earlierFamily)
		require.True(t, foundBefore)

		orphanChild := createROPC(user.ID, client.ID, earlierFamily, now.Add(time.Hour), now.Add(2*time.Hour))
		expiredRow := createROPC(user.ID, client.ID, "", now.Add(-time.Minute), now.Add(time.Hour))
		liveRow := createROPC(user.ID, client.ID, "", now.Add(time.Hour), now.Add(2*time.Hour))
		time.Sleep(timestampTick)

		established, err := otpcredential.Establish(ctx, database, dataCipher, user, otptest.NewSecret(t))
		require.NoError(t, err)
		require.True(t, established.Established)
		assert.Equal(t, []string{liveRow.RefreshTokenJTI}, established.RevokedPasswordGrants.RevokedRefreshTokenJTIs)

		for _, rt := range []*record.RefreshToken{orphanChild, expiredRow, liveRow} {
			reloaded, err := database.GetRefreshTokenByJTI(ctx, nil, rt.RefreshTokenJTI)
			require.NoError(t, err)
			require.NotNil(t, reloaded)
			assert.True(t, reloaded.Revoked)
		}

		reasonAfter, atAfter, foundAfter := familyRevocationRow(t, earlierFamily)
		require.True(t, foundAfter)
		assert.Equal(t, revocation.ReasonClientRevoked, reasonAfter)
		assert.True(t, atBefore.Equal(atAfter))

		liveReason, _, liveFound := familyRevocationRow(t, liveRow.FirstRefreshTokenJTI)
		require.True(t, liveFound)
		assert.Equal(t, revocation.ReasonTwoFactorEnabled, liveReason)
	})
}

// The sequential half of #949 decision 8, on every engine: a password grant whose validation read
// otp_enabled = false before an enrolment committed is refused inside its transaction and writes
// no refresh token.
func TestPasswordGrant_RefusedAfterOTPEnrollmentCommittedSinceValidation(t *testing.T) {
	ctx := context.Background()
	withRealSigningKeyOn(t, database)
	client := createTestClient(t)
	user := createEnrollableUser(t)
	input := passwordGrantInput(client, user)

	established, err := otpcredential.Establish(ctx, database, dataCipher, user, otptest.NewSecret(t))
	require.NoError(t, err)
	require.True(t, established.Established)

	response, err := passwordGrantIssuerOn(database).IssuePasswordGrant(ctx, rotationSettings(), input)

	require.ErrorIs(t, err, issuance.ErrPasswordGrantTwoFactorEnabled)
	assert.Nil(t, response)
	assert.Empty(t, refreshTokensOfClientOn(t, database, client.ID), "no refresh token is written")
}

// An enrolment followed by removal returns otp_enabled to false while advancing
// otp_config_generation twice. A password grant validated before the enrolment is still refused
// because its snapshot generation is stale; a fresh grant validated after the removal matches the
// current generation and succeeds (#949 decision 8).
func TestPasswordGrant_RefusedAfterInterveningOTPEnrolmentAndRemoval(t *testing.T) {
	ctx := context.Background()
	withRealSigningKeyOn(t, database)
	client := createTestClient(t)
	user := createEnrollableUser(t)
	staleSnapshot := *user
	staleInput := passwordGrantInput(client, &staleSnapshot)

	established, err := otpcredential.Establish(ctx, database, dataCipher, user, otptest.NewSecret(t))
	require.NoError(t, err)
	require.True(t, established.Established)

	removed, err := otpcredential.Remove(ctx, database, user)
	require.NoError(t, err)
	require.True(t, removed.Removed)

	response, err := passwordGrantIssuerOn(database).IssuePasswordGrant(ctx, rotationSettings(), staleInput)
	require.ErrorIs(t, err, issuance.ErrPasswordGrantTwoFactorEnabled)
	assert.Nil(t, response)
	assert.Empty(t, refreshTokensOfClientOn(t, database, client.ID), "stale request writes no refresh token")

	freshUser, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, freshUser)
	require.False(t, freshUser.OTPEnabled)
	require.Equal(t, staleSnapshot.OTPConfigGeneration+2, freshUser.OTPConfigGeneration)

	freshResponse, err := passwordGrantIssuerOn(database).IssuePasswordGrant(ctx, rotationSettings(),
		passwordGrantInput(client, freshUser))
	require.NoError(t, err)
	require.NotNil(t, freshResponse)
	assert.NotEmpty(t, freshResponse.RefreshToken)
	assert.Len(t, refreshTokensOfClientOn(t, database, client.ID), 1)
}

// TestPasswordGrantOrdering_AgainstOTPEnrollment is the race on a real engine, both ways round.
func TestPasswordGrantOrdering_AgainstOTPEnrollment(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runPasswordGrantOrderingAgainstOTPEnrollment(t, database, secondDatabase(t))
}

// TestPasswordGrantOrdering_AgainstOTPEnrollment_RCSI is the same pair on a SQL Server database
// with READ_COMMITTED_SNAPSHOT on. It skips on the other three engines.
func TestPasswordGrantOrdering_AgainstOTPEnrollment_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runPasswordGrantOrderingAgainstOTPEnrollment(t, f.primary, f.secondary)
}

func runPasswordGrantOrderingAgainstOTPEnrollment(t *testing.T, db data.Database, other data.Database) {
	type grantOutcome struct {
		response *oauth.TokenResponse
		err      error
	}
	type enrolOutcome struct {
		result otpcredential.EstablishResult
		err    error
	}

	t.Run("the grant goes first and the enrolment waits", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, db)
		client := createTestClientOn(t, db)
		user := createEnrollableUserOn(t, db)

		// The real grant, held at its refresh token's insert: it has locked the user's row (and
		// then the client's row) and not yet written or committed.
		pause := newPausingInserts(t, db)
		granted := make(chan grantOutcome, 1)
		go func() {
			response, err := passwordGrantIssuerOn(pause).IssuePasswordGrant(ctx, rotationSettings(), passwordGrantInput(client, user))
			granted <- grantOutcome{response, err}
		}()
		var grantTx *sql.Tx
		select {
		case grantTx = <-pause.paused:
		case o := <-granted:
			t.Fatalf("the grant finished before it wrote its refresh token: %v", o.err)
		}
		require.NotNil(t, grantTx, "the grant writes its first refresh token in a transaction")

		enrolUser := *user
		enrol := goBlocked(t, "the enrolment", grantTx, func(reached func()) enrolOutcome {
			reached()
			res, err := otpcredential.Establish(ctx, other, dataCipher, &enrolUser, otptest.NewSecret(t))
			return enrolOutcome{res, err}
		})

		enrol.requireBlocked(t)
		enrol.requireStillWaiting(t)
		pause.proceed()

		grant := <-granted
		require.NoError(t, grant.err, "the grant held the user's row first, and commits")
		require.NotNil(t, grant.response)
		jti := claimsOf(t, grant.response.RefreshToken)["jti"].(string)

		enrolled := enrol.await(t)
		require.NoError(t, enrolled.err, "the enrolment waits for the grant and then commits")
		require.True(t, enrolled.result.Established)
		assert.Equal(t, []string{jti}, enrolled.result.RevokedPasswordGrants.RevokedRefreshTokenJTIs,
			"the enrolment's sweep ran after the grant committed, so it found the grant's refresh token")

		row, err := db.GetRefreshTokenByJTI(ctx, nil, jti)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.True(t, row.Revoked, "the grant's refresh token is revoked")
		recorded, err := db.IsRefreshTokenFamilyRevoked(ctx, nil, jti)
		require.NoError(t, err)
		assert.True(t, recorded, "and its family recorded as revoked")
	})

	t.Run("the enrolment goes first and the grant waits", func(t *testing.T) {
		ctx := context.Background()
		withRealSigningKeyOn(t, db)
		client := createTestClientOn(t, db)
		user := createEnrollableUserOn(t, db)
		input := passwordGrantInput(client, user)

		// The real enrolment, held at GetUserByIDForUpdate at the end of its transaction:
		// TryEstablishUserOTP has locked the user's row and flipped otp_enabled = true, and
		// RevokePasswordGrants has run, and the transaction has not yet committed.
		pause := newPausingEstablish(t, db)
		enrolUser := *user
		enrolled := make(chan enrolOutcome, 1)
		go func() {
			res, err := otpcredential.Establish(ctx, pause, dataCipher, &enrolUser, otptest.NewSecret(t))
			enrolled <- enrolOutcome{res, err}
		}()
		var enrolTx *sql.Tx
		select {
		case enrolTx = <-pause.paused:
		case o := <-enrolled:
			t.Fatalf("the enrolment finished before its final read: established=%v err=%v", o.result.Established, o.err)
		}
		require.NotNil(t, enrolTx, "the enrolment runs in a transaction")

		grant := goBlocked(t, "the grant", enrolTx, func(reached func()) grantOutcome {
			reached()
			response, err := passwordGrantIssuerOn(other).IssuePasswordGrant(ctx, rotationSettings(), input)
			return grantOutcome{response, err}
		})

		grant.requireBlocked(t)
		grant.requireStillWaiting(t)
		pause.proceed()

		enrolRes := <-enrolled
		require.NoError(t, enrolRes.err, "the enrolment commits")
		require.True(t, enrolRes.result.Established)

		outcome := grant.await(t)
		require.ErrorIs(t, outcome.err, issuance.ErrPasswordGrantTwoFactorEnabled,
			"the grant waits for the enrolment, then reads otp_enabled = true and refuses")
		assert.Nil(t, outcome.response)
		assert.Empty(t, refreshTokensOfClientOn(t, db, client.ID), "no refresh token is written")
	})
}
