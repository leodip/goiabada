package revocation

import (
	"context"
	"database/sql"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Seam 3 for the revoked-family record a client's revocation writes (#259, #437). The sweep reaches
// the refresh tokens that exist when its transaction reads them, and a rotation that claimed its
// parent and has not inserted its child holds no live row: the child then commits live into a family
// the operator believes is revoked. The record is written in the same transaction, for every family
// the client holds a token of, and is what the validator and the rotation's own transaction refuse
// that child with. What an engine then does with two writers of one key is the data tier's.

// expectClientFamilyRecords expects one record per family, on the revoking transaction, carrying the
// reason a client's revocation gives.
func expectClientFamilyRecords(db *datamocks.Database, families ...string) {
	for _, family := range families {
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, family, ReasonClientBecamePublic).
			Return(true, nil).Once()
	}
}

// A family is recorded although every one of its members is already revoked: the sibling that is
// mid-rotation is the one a sweep cannot see, and the family is what its child will be born into.
// Two members of one family are one record, and a token with no family identifier is skipped, since
// no issuer writes one and recording an empty jti is refused as a caller bug.
func TestRevokeClientGrants_RecordsEachFamilyOnceWhateverItsMembersState(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tokens := []*record.RefreshToken{
		{ID: 1, RefreshTokenJTI: "a-1", FirstRefreshTokenJTI: "fam-all-revoked", Revoked: true},
		{ID: 2, RefreshTokenJTI: "a-2", FirstRefreshTokenJTI: "fam-all-revoked", Revoked: true},
		{ID: 3, RefreshTokenJTI: "b-1", FirstRefreshTokenJTI: "fam-live"},
		{ID: 4, RefreshTokenJTI: "no-family"},
	}
	db.On("RevokeCodesByClientID", mock.Anything, revokeTx, revokeClientID).Return(int64(0), nil).Once()
	db.On("GetRefreshTokensByClientID", mock.Anything, revokeTx, revokeClientID).Return(tokens, nil).Once()
	expectClientFamilyRecords(db, "fam-all-revoked", "fam-live")
	db.On("UpdateRefreshToken", mock.Anything, revokeTx, tokens[2]).Return(nil).Once()
	db.On("UpdateRefreshToken", mock.Anything, revokeTx, tokens[3]).Return(nil).Once()

	result, err := RevokeClientGrants(context.Background(), db, revokeTx, revokeClientID, ReasonClientBecamePublic)

	require.NoError(t, err)
	assert.Equal(t, []string{"b-1", "no-family"}, result.RevokedRefreshTokenJTIs,
		"the record changes what is swept by nothing: only the live tokens are revoked and reported")
	db.AssertNumberOfCalls(t, "RecordRefreshTokenFamilyRevoked", 2)
}

// The sweep stores the reason its caller gives on each family it records, so a rename's families say
// client_identifier_changed and a switch to public's say client_became_public (#710 decision 5).
func TestRevokeClientGrants_RecordsTheFamiliesUnderTheCallersReason(t *testing.T) {
	for _, reason := range []string{"client_identifier_changed", "client_became_public"} {
		t.Run(reason, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			tokens := []*record.RefreshToken{
				{ID: 1, RefreshTokenJTI: "a-1", FirstRefreshTokenJTI: "fam-a"},
				{ID: 2, RefreshTokenJTI: "b-1", FirstRefreshTokenJTI: "fam-b"},
			}
			db.On("RevokeCodesByClientID", mock.Anything, revokeTx, revokeClientID).Return(int64(0), nil).Once()
			db.On("GetRefreshTokensByClientID", mock.Anything, revokeTx, revokeClientID).Return(tokens, nil).Once()
			db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-a", reason).Return(true, nil).Once()
			db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-b", reason).Return(true, nil).Once()
			db.On("UpdateRefreshToken", mock.Anything, revokeTx, tokens[0]).Return(nil).Once()
			db.On("UpdateRefreshToken", mock.Anything, revokeTx, tokens[1]).Return(nil).Once()

			result, err := RevokeClientGrants(context.Background(), db, revokeTx, revokeClientID, reason)

			require.NoError(t, err)
			assert.Equal(t, []string{"a-1", "b-1"}, result.RevokedRefreshTokenJTIs)
		})
	}
}

// RevokeClientGrantsTx hands its caller's reason to the sweep.
func TestRevokeClientGrantsTx_RecordsTheFamiliesUnderTheCallersReason(t *testing.T) {
	db := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(db, revokeTx)
	token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
	db.On("RevokeCodesByClientID", mock.Anything, revokeTx, revokeClientID).Return(int64(2), nil).Once()
	db.On("GetRefreshTokensByClientID", mock.Anything, revokeTx, revokeClientID).
		Return([]*record.RefreshToken{token}, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", "client_identifier_changed").
		Return(true, nil).Once()
	db.On("UpdateRefreshToken", mock.Anything, revokeTx, token).Return(nil).Once()

	result, err := RevokeClientGrantsTx(context.Background(), db, revokeClientID, ReasonClientIdentifierChanged,
		func(tx *sql.Tx) (bool, error) { return true, nil })

	require.NoError(t, err)
	assert.Equal(t, int64(2), result.RevokedCodeCount)
	assert.Equal(t, []string{"rt-1"}, result.RevokedRefreshTokenJTIs)
}

// A record that cannot be written leaves the revocation as an error, with no token swept: the
// transaction rolls back, so a caller never audits a revocation that did not happen.
func TestRevokeClientGrants_AFailedRecordSweepsNothing(t *testing.T) {
	db := datamocks.NewDatabase(t)
	tokens := clientGrantFixture()
	boom := errs.New("connection refused")
	db.On("RevokeCodesByClientID", mock.Anything, revokeTx, revokeClientID).Return(int64(1), nil).Once()
	db.On("GetRefreshTokensByClientID", mock.Anything, revokeTx, revokeClientID).Return(tokens, nil).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-session", ReasonClientBecamePublic).
		Return(false, boom).Once()

	result, err := RevokeClientGrants(context.Background(), db, revokeTx, revokeClientID, ReasonClientBecamePublic)

	require.ErrorIs(t, err, boom)
	assert.Equal(t, ClientGrantResult{}, result)
	assertNotAttempted(t, db, "UpdateRefreshToken")
}

// A containment of the same family can win the key while the flip's transaction holds its read. The
// write loses as a unique violation, which on PostgreSQL aborts the transaction, so the flip runs
// its body once more and reads the record the containment committed (#259, #437). The second
// attempt's result is the one that commits.
func TestRevokeClientGrantsTx_ALostKeyRunsTheRevocationOnceMore(t *testing.T) {
	lostTheKey := errs.Errorf("%w: a containment recorded the family first", data.ErrUniqueViolation)

	t.Run("the second attempt commits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		first := datamocks.ExpectRunInTransaction(db, revokeTx)
		second := datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("RevokeCodesByClientID", mock.Anything, revokeTx, revokeClientID).Return(int64(1), nil).Twice()
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		db.On("GetRefreshTokensByClientID", mock.Anything, revokeTx, revokeClientID).
			Return([]*record.RefreshToken{token}, nil).Twice()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientBecamePublic).
			Return(false, lostTheKey).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientBecamePublic).
			Return(false, nil).Once()
		db.On("UpdateRefreshToken", mock.Anything, revokeTx, token).Return(nil).Once()

		writes := 0
		result, err := RevokeClientGrantsTx(context.Background(), db, revokeClientID, ReasonClientBecamePublic, func(tx *sql.Tx) (bool, error) {
			writes++
			return true, nil
		})

		require.NoError(t, err)
		assert.Equal(t, 2, writes, "the client write is part of the body that reran")
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.NoError(t, second.BodyErr)
		assert.Equal(t, []string{"rt-1"}, result.RevokedRefreshTokenJTIs)
		assert.Equal(t, int64(1), result.RevokedCodeCount)
	})

	t.Run("a second loss is an error with the zero result", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(db, revokeTx)
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("RevokeCodesByClientID", mock.Anything, revokeTx, revokeClientID).Return(int64(1), nil).Twice()
		db.On("GetRefreshTokensByClientID", mock.Anything, revokeTx, revokeClientID).
			Return([]*record.RefreshToken{{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}}, nil).Twice()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientBecamePublic).
			Return(false, lostTheKey).Twice()

		result, err := RevokeClientGrantsTx(context.Background(), db, revokeClientID, ReasonClientBecamePublic, func(tx *sql.Tx) (bool, error) {
			return true, nil
		})

		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Equal(t, ClientGrantResult{}, result)
	})
}

// The disconnect writes the same family records, so it loses the same key to the same containment,
// and reruns its body once for the same reason (#622, #135). The consent deletion and the code mark
// are part of the body that reruns, and the second attempt's result is the one that commits: the
// family the containment recorded first is not counted as this call's.
func TestDisconnectClientTx_ALostKeyRunsTheDisconnectOnceMore(t *testing.T) {
	lostTheKey := errs.Errorf("%w: a containment recorded the family first", data.ErrUniqueViolation)

	t.Run("the second attempt commits", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		first := datamocks.ExpectRunInTransaction(db, revokeTx)
		second := datamocks.ExpectRunInTransaction(db, revokeTx)
		expectClientWithoutLogoutURI(db)
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		// The first attempt's mark rolled back with it, so the second makes it again and reports it.
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return(int64(1), nil).Twice()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{token}, nil).Twice()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientDisconnected).
			Return(false, lostTheKey).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientDisconnected).
			Return(false, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, revokeTx, token.ID).Return(true, nil).Once()

		deletions := 0
		result, err := DisconnectClientTx(context.Background(), db, disconnectUserID, disconnectClientID, nil,
			func(tx *sql.Tx) (bool, error) {
				deletions++
				return true, nil
			})

		require.NoError(t, err)
		assert.Equal(t, 2, deletions, "the consent deletion is part of the body that reran")
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.NoError(t, second.BodyErr)
		assert.Equal(t, DisconnectResult{
			ConsentDeleted:          true,
			RevokedCodeCount:        1,
			RevokedRefreshTokenJTIs: []string{"rt-1"},
		}, result)
	})

	t.Run("a second loss is an error with the zero result", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(db, revokeTx)
		datamocks.ExpectRunInTransaction(db, revokeTx)
		expectClientWithoutLogoutURI(db)
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return(int64(1), nil).Twice()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}}, nil).Twice()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientDisconnected).
			Return(false, lostTheKey).Twice()

		result, err := DisconnectClientTx(context.Background(), db, disconnectUserID, disconnectClientID, nil,
			deletesTheConsent)

		require.ErrorIs(t, err, data.ErrUniqueViolation)
		assert.Equal(t, DisconnectResult{}, result)
		assertNotAttempted(t, db, "UpdateRefreshToken")
	})
}

// expectTerminationFamilyRecords expects one record per family, on the terminating transaction,
// carrying the reason a session's termination gives.
func expectTerminationFamilyRecords(db *datamocks.Database, families ...string) {
	for _, family := range families {
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, family, ReasonSessionTerminated).
			Return(true, nil).Once()
	}
}

// A termination and the response to a reused code sweep the tokens their transaction read, so a
// rotation that claimed its parent before the read inserts a child neither reaches. The revoked code
// refuses that child at the refresh grant, but the access token the rotation minted names only its
// grant, so each records every family it read: that is what the access-token check refuses the
// token by (#676 decision 1). A losing record leaves both to run once more, as a client's revocation
// does.
func TestTerminateUserSessionTx_ALostKeyRunsTheTerminationOnceMore(t *testing.T) {
	lostTheKey := errs.Errorf("%w: a containment recorded the family first", data.ErrUniqueViolation)
	db := datamocks.NewDatabase(t)
	first := datamocks.ExpectRunInTransaction(db, revokeTx)
	second := datamocks.ExpectRunInTransaction(db, revokeTx)
	token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
	db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).Return(nil).Twice()
	db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).Return(int64(1), nil).Twice()
	db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
		Return([]*record.RefreshToken{token}, nil).Twice()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonSessionTerminated).
		Return(false, lostTheKey).Once()
	db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonSessionTerminated).
		Return(false, nil).Once()
	db.On("UpdateRefreshToken", mock.Anything, revokeTx, token).Return(nil).Once()

	result, err := TerminateUserSessionTx(context.Background(), db, terminatedSession(), false)

	require.NoError(t, err)
	require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
	require.NoError(t, second.BodyErr)
	assert.Equal(t, []string{"rt-1"}, result.RevokedRefreshTokenJTIs)
	assert.Equal(t, int64(1), result.RevokedCodeCount)
}

// sameTx matches an exact *sql.Tx pointer rather than comparing zero-valued sql.Tx structs by
// reflect.DeepEqual, so two distinct attempt transactions cannot satisfy each other's expectations.
func sameTx(want *sql.Tx) interface{} {
	return mock.MatchedBy(func(got *sql.Tx) bool { return got == want })
}

// TestTerminateUserSessionWithHooksTx_RetryRunsHooksOnEachAttempt verifies conflict and deadlock
// retries with termination hooks (#1135 decision 6): both hooks run on each attempt's transaction,
// a refusal on retry discards the first attempt and stops before recipient reads or sweeps, and a
// deadlock rerun returns only the committing attempt's counts and deliveries.
func TestTerminateUserSessionWithHooksTx_RetryRunsHooksOnEachAttempt(t *testing.T) {
	lostTheKey := errs.Errorf("%w: a containment recorded the family first", data.ErrUniqueViolation)

	t.Run("unique-key retry reruns both hooks on the new transaction and commits attempt two", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx1, tx2 := new(sql.Tx), new(sql.Tx)
		first := datamocks.ExpectRunInTransaction(db, tx1)
		second := datamocks.ExpectRunInTransaction(db, tx2)
		token1 := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		token2 := &record.RefreshToken{ID: 2, RefreshTokenJTI: "rt-2", FirstRefreshTokenJTI: "fam-1"}

		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()

		// Attempt 1 hits ErrUniqueViolation on family record.
		db.On("AcquireUserSessionRow", mock.Anything, sameTx(tx1), terminateSid).Return(true, nil).Once()
		db.On("GetCommittedUserSessionClients", mock.Anything, sameTx(tx1), terminateSessionID).
			Return([]record.UserSessionClient{
				{ID: 1, UserSessionID: terminateSessionID, ClientID: 11,
					Client: record.Client{ID: 11, ClientIdentifier: "old-app", BackchannelLogoutURI: "https://old.example/bc"}},
			}, nil).Once()
		db.On("DeleteUserSession", mock.Anything, sameTx(tx1), terminateSessionID).Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, sameTx(tx1), terminateSid).Return(int64(3), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, sameTx(tx1), terminateSid).
			Return([]*record.RefreshToken{token1}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameTx(tx1), "fam-1", ReasonSessionTerminated).
			Return(false, lostTheKey).Once()

		// Attempt 2 succeeds on tx2 with updated apps and counts.
		db.On("AcquireUserSessionRow", mock.Anything, sameTx(tx2), terminateSid).Return(true, nil).Once()
		db.On("GetCommittedUserSessionClients", mock.Anything, sameTx(tx2), terminateSessionID).
			Return([]record.UserSessionClient{
				{ID: 2, UserSessionID: terminateSessionID, ClientID: 12,
					Client: record.Client{ID: 12, ClientIdentifier: "new-app", BackchannelLogoutURI: "https://new.example/bc"}},
			}, nil).Once()
		db.On("DeleteUserSession", mock.Anything, sameTx(tx2), terminateSessionID).Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, sameTx(tx2), terminateSid).Return(int64(1), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, sameTx(tx2), terminateSid).
			Return([]*record.RefreshToken{token2}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameTx(tx2), "fam-1", ReasonSessionTerminated).
			Return(false, nil).Once()
		db.On("UpdateRefreshToken", mock.Anything, sameTx(tx2), token2).Return(nil).Once()

		var beforeTxs, afterTxs []*sql.Tx
		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(tx *sql.Tx) error {
				beforeTxs = append(beforeTxs, tx)
				return nil
			},
			AfterSessionLock: func(tx *sql.Tx) error {
				afterTxs = append(afterTxs, tx)
				return nil
			},
		})

		require.NoError(t, err)
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.NoError(t, second.BodyErr)
		require.Len(t, beforeTxs, 2)
		assert.Same(t, tx1, beforeTxs[0])
		assert.Same(t, tx2, beforeTxs[1])
		require.Len(t, afterTxs, 2)
		assert.Same(t, tx1, afterTxs[0])
		assert.Same(t, tx2, afterTxs[1])
		assert.Equal(t, TerminationResult{
			RevokedCodeCount:        1,
			RevokedRefreshTokenJTIs: []string{"rt-2"},
			LogoutDeliveries: []backchannel.Delivery{
				{ClientID: 12, ClientIdentifier: "new-app", URI: "https://new.example/bc",
					UserID: revokeUserID, Subject: "subject-of-7", SessionIdentifier: terminateSid},
			},
		}, result)
	})

	t.Run("unique-key retry refusal on second attempt discards first attempt and skips sweep", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx1, tx2 := new(sql.Tx), new(sql.Tx)
		first := datamocks.ExpectRunInTransaction(db, tx1)
		second := datamocks.ExpectRunInTransaction(db, tx2)
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		refused := &hookRefusalError{reason: "promoted between attempts"}

		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		db.On("AcquireUserSessionRow", mock.Anything, sameTx(tx1), terminateSid).Return(true, nil).Once()
		db.On("GetCommittedUserSessionClients", mock.Anything, sameTx(tx1), terminateSessionID).
			Return([]record.UserSessionClient{}, nil).Once()
		db.On("DeleteUserSession", mock.Anything, sameTx(tx1), terminateSessionID).Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, sameTx(tx1), terminateSid).Return(int64(1), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, sameTx(tx1), terminateSid).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameTx(tx1), "fam-1", ReasonSessionTerminated).
			Return(false, lostTheKey).Once()

		// Attempt 2 acquires the session row and is then refused in AfterSessionLock.
		db.On("AcquireUserSessionRow", mock.Anything, sameTx(tx2), terminateSid).Return(true, nil).Once()

		attempt := 0
		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { return nil },
			AfterSessionLock: func(tx *sql.Tx) error {
				attempt++
				if attempt == 2 {
					assert.Same(t, tx2, tx)
					return refused
				}
				assert.Same(t, tx1, tx)
				return nil
			},
		})

		var got *hookRefusalError
		require.ErrorAs(t, err, &got)
		assert.Same(t, refused, got)
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.ErrorAs(t, second.BodyErr, &got)
		assert.Equal(t, TerminationResult{}, result)
		db.AssertNotCalled(t, "GetCommittedUserSessionClients", mock.Anything, sameTx(tx2), mock.Anything)
		db.AssertNotCalled(t, "DeleteUserSession", mock.Anything, sameTx(tx2), mock.Anything)
	})

	t.Run("deadlock retry discards earlier attempt deliveries and counts", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), revokeUserID).
			Return(&record.User{ID: revokeUserID, Subject: "subject-of-7"}, nil).Once()
		datamocks.ExpectRunInTransactionRerun(db, revokeTx)

		// Attempt 1 finds the session live with a client and revokes 2 codes and 1 token.
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(true, nil).Once()
		db.On("GetCommittedUserSessionClients", mock.Anything, revokeTx, terminateSessionID).
			Return([]record.UserSessionClient{
				{ID: 1, UserSessionID: terminateSessionID, ClientID: 11,
					Client: record.Client{ID: 11, ClientIdentifier: "web", BackchannelLogoutURI: "https://web.example/bc"}},
			}, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).Return(int64(2), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonSessionTerminated).
			Return(true, nil).Once()
		db.On("UpdateRefreshToken", mock.Anything, revokeTx, token).Return(nil).Once()

		// Attempt 2 (after deadlock abort) sees the session already gone and nothing left to revoke.
		db.On("AcquireUserSessionRow", mock.Anything, revokeTx, terminateSid).Return(false, nil).Once()
		db.On("DeleteUserSession", mock.Anything, revokeTx, terminateSessionID).Return(nil).Once()
		db.On("RevokeCodesBySessionIdentifier", mock.Anything, revokeTx, terminateSid).Return(int64(0), nil).Once()
		db.On("GetRefreshTokensBySessionIdentifier", mock.Anything, revokeTx, terminateSid).
			Return([]*record.RefreshToken{}, nil).Once()

		beforeCalls, afterCalls := 0, 0
		result, err := TerminateUserSessionWithHooksTx(context.Background(), db, terminatedSession(), true, TerminationHooks{
			BeforeSessionLock: func(*sql.Tx) error { beforeCalls++; return nil },
			AfterSessionLock:  func(*sql.Tx) error { afterCalls++; return nil },
		})

		require.NoError(t, err)
		assert.Equal(t, 2, beforeCalls)
		assert.Equal(t, 2, afterCalls)
		assert.Equal(t, TerminationResult{
			RevokedCodeCount:        0,
			RevokedRefreshTokenJTIs: []string{},
			LogoutDeliveries:        nil,
		}, result)
	})
}

// TestDisconnectClientWithHooksTx_RetryRunsBeforeHookOnEachAttempt verifies conflict and deadlock
// retries with disconnect hooks (#1135 decision 6): BeforeDisconnect runs on each attempt's
// transaction, a refusal on retry discards the first attempt and stops before recipient reads or
// sweeps, and a deadlock rerun returns only the committing attempt's changes and deliveries.
func TestDisconnectClientWithHooksTx_RetryRunsBeforeHookOnEachAttempt(t *testing.T) {
	lostTheKey := errs.Errorf("%w: a containment recorded the family first", data.ErrUniqueViolation)

	t.Run("unique-key retry reruns before hook on the new transaction and commits attempt two", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx1, tx2 := new(sql.Tx), new(sql.Tx)
		first := datamocks.ExpectRunInTransaction(db, tx1)
		second := datamocks.ExpectRunInTransaction(db, tx2)
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}

		// Attempt 1 hits ErrUniqueViolation on family record.
		db.On("GetClientsByIDs", mock.Anything, sameTx(tx1), []int64{disconnectClientID}).
			Return([]record.Client{tellableClient(false)}, nil).Once()
		db.On("GetUserByID", mock.Anything, sameTx(tx1), disconnectUserID).
			Return(&record.User{ID: disconnectUserID, Subject: disconnectSubject}, nil).Once()
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, sameTx(tx1), disconnectUserID, disconnectClientID).
			Return(int64(1), nil).Once()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, sameTx(tx1), disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameTx(tx1), "fam-1", ReasonClientDisconnected).
			Return(false, lostTheKey).Once()

		// Attempt 2 succeeds on tx2.
		db.On("GetClientsByIDs", mock.Anything, sameTx(tx2), []int64{disconnectClientID}).
			Return([]record.Client{tellableClient(false)}, nil).Once()
		db.On("GetUserByID", mock.Anything, sameTx(tx2), disconnectUserID).
			Return(&record.User{ID: disconnectUserID, Subject: disconnectSubject}, nil).Once()
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, sameTx(tx2), disconnectUserID, disconnectClientID).
			Return(int64(1), nil).Once()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, sameTx(tx2), disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameTx(tx2), "fam-1", ReasonClientDisconnected).
			Return(false, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, sameTx(tx2), token.ID).Return(true, nil).Once()

		var beforeTxs, consentTxs []*sql.Tx
		result, err := DisconnectClientWithHooksTx(context.Background(), db, disconnectUserID, disconnectClientID, nil, DisconnectHooks{
			BeforeDisconnect: func(tx *sql.Tx) error {
				beforeTxs = append(beforeTxs, tx)
				return nil
			},
			DeleteConsent: func(tx *sql.Tx) (bool, error) {
				consentTxs = append(consentTxs, tx)
				return true, nil
			},
		})

		require.NoError(t, err)
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.NoError(t, second.BodyErr)
		require.Len(t, beforeTxs, 2)
		assert.Same(t, tx1, beforeTxs[0])
		assert.Same(t, tx2, beforeTxs[1])
		require.Len(t, consentTxs, 2)
		assert.Same(t, tx1, consentTxs[0])
		assert.Same(t, tx2, consentTxs[1])
		assert.Equal(t, DisconnectResult{
			ConsentDeleted:          true,
			RevokedCodeCount:        1,
			RevokedRefreshTokenJTIs: []string{"rt-1"},
			LogoutDeliveries: []backchannel.Delivery{{
				ClientID: disconnectClientID, ClientIdentifier: "dcr_disconnected",
				URI: "https://app.example/bc?x=1", IsPublic: true, CreatedViaDCR: true,
				UserID: disconnectUserID, Subject: disconnectSubject,
			}},
		}, result)
	})

	t.Run("unique-key retry refusal on second attempt discards first attempt and skips deliveries and sweep", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tx1, tx2 := new(sql.Tx), new(sql.Tx)
		first := datamocks.ExpectRunInTransaction(db, tx1)
		second := datamocks.ExpectRunInTransaction(db, tx2)
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		refused := &hookRefusalError{reason: "promoted between attempts"}

		db.On("GetClientsByIDs", mock.Anything, sameTx(tx1), []int64{disconnectClientID}).
			Return([]record.Client{tellableClient(false)}, nil).Once()
		db.On("GetUserByID", mock.Anything, sameTx(tx1), disconnectUserID).
			Return(&record.User{ID: disconnectUserID, Subject: disconnectSubject}, nil).Once()
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, sameTx(tx1), disconnectUserID, disconnectClientID).
			Return(int64(1), nil).Once()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, sameTx(tx1), disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, sameTx(tx1), "fam-1", ReasonClientDisconnected).
			Return(false, lostTheKey).Once()

		attempt := 0
		consentCalls := 0
		result, err := DisconnectClientWithHooksTx(context.Background(), db, disconnectUserID, disconnectClientID, nil, DisconnectHooks{
			BeforeDisconnect: func(tx *sql.Tx) error {
				attempt++
				if attempt == 2 {
					assert.Same(t, tx2, tx)
					return refused
				}
				assert.Same(t, tx1, tx)
				return nil
			},
			DeleteConsent: func(*sql.Tx) (bool, error) {
				consentCalls++
				return true, nil
			},
		})

		var got *hookRefusalError
		require.ErrorAs(t, err, &got)
		assert.Same(t, refused, got)
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.ErrorAs(t, second.BodyErr, &got)
		assert.Equal(t, 1, consentCalls, "attempt two refused before consent deletion")
		assert.Equal(t, DisconnectResult{}, result)
		assert.False(t, result.Changed())
		db.AssertNotCalled(t, "GetClientsByIDs", mock.Anything, sameTx(tx2), mock.Anything)
		db.AssertNotCalled(t, "RevokeUnusedCodesByUserIDAndClientID", mock.Anything, sameTx(tx2), mock.Anything, mock.Anything)
	})

	t.Run("deadlock retry discards earlier attempt changes and deliveries when second attempt changes nothing", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransactionRerun(db, revokeTx)

		// Attempt 1 changes consent + 1 token with a tellable client.
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		db.On("GetClientsByIDs", mock.Anything, revokeTx, []int64{disconnectClientID}).
			Return([]record.Client{tellableClient(false)}, nil).Twice()
		db.On("GetUserByID", mock.Anything, revokeTx, disconnectUserID).
			Return(&record.User{ID: disconnectUserID, Subject: disconnectSubject}, nil).Twice()
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return(int64(1), nil).Once()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonClientDisconnected).
			Return(true, nil).Once()
		db.On("MarkRefreshTokenAsRevoked", mock.Anything, revokeTx, token.ID).Return(true, nil).Once()

		// Attempt 2 finds nothing left to change.
		db.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return(int64(0), nil).Once()
		db.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, revokeTx, disconnectUserID, disconnectClientID).
			Return([]*record.RefreshToken{}, nil).Once()

		beforeCalls := 0
		consentAttempt := 0
		result, err := DisconnectClientWithHooksTx(context.Background(), db, disconnectUserID, disconnectClientID, nil, DisconnectHooks{
			BeforeDisconnect: func(*sql.Tx) error {
				beforeCalls++
				return nil
			},
			DeleteConsent: func(*sql.Tx) (bool, error) {
				consentAttempt++
				return consentAttempt == 1, nil
			},
		})

		require.NoError(t, err)
		assert.Equal(t, 2, beforeCalls)
		assert.False(t, result.Changed())
		assert.Equal(t, DisconnectResult{RevokedRefreshTokenJTIs: []string{}}, result)
		assert.Nil(t, result.LogoutDeliveries)
	})
}

func TestRevokeOnAuthCodeReuse_RecordsEveryFamilyItSweeps(t *testing.T) {
	t.Run("each family once, a revoked member's included", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		tokens := []*record.RefreshToken{
			{ID: 1, RefreshTokenJTI: "a-1", FirstRefreshTokenJTI: "fam-a", Revoked: true},
			{ID: 2, RefreshTokenJTI: "a-2", FirstRefreshTokenJTI: "fam-a"},
			{ID: 3, RefreshTokenJTI: "b-1", FirstRefreshTokenJTI: "fam-b", Revoked: true},
		}
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("GetRefreshTokensByCodeID", mock.Anything, revokeTx, int64(42)).Return(tokens, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-a", ReasonAuthCodeReuse).
			Return(true, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-b", ReasonAuthCodeReuse).
			Return(true, nil).Once()
		db.On("UpdateRefreshToken", mock.Anything, revokeTx, tokens[1]).Return(nil).Once()

		result, err := RevokeOnAuthCodeReuseTx(context.Background(), db, &record.Code{ID: 42, SessionIdentifier: reuseSid})

		require.NoError(t, err)
		assert.Equal(t, []string{"a-2"}, result.RevokedRefreshTokenJTIs)
		db.AssertNumberOfCalls(t, "RecordRefreshTokenFamilyRevoked", 2)
	})

	t.Run("a failed record sweeps nothing", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		boom := errs.New("connection refused")
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		datamocks.ExpectRunInTransaction(db, revokeTx)
		db.On("GetRefreshTokensByCodeID", mock.Anything, revokeTx, int64(42)).
			Return([]*record.RefreshToken{token}, nil).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonAuthCodeReuse).
			Return(false, boom).Once()

		result, err := RevokeOnAuthCodeReuseTx(context.Background(), db, &record.Code{ID: 42, SessionIdentifier: reuseSid})

		require.ErrorIs(t, err, boom)
		assert.Equal(t, AuthCodeReuseResult{}, result)
		assertNotAttempted(t, db, "UpdateRefreshToken", "DeleteUserSession")
	})

	t.Run("a lost key runs the response once more", func(t *testing.T) {
		lostTheKey := errs.Errorf("%w: a containment recorded the family first", data.ErrUniqueViolation)
		db := datamocks.NewDatabase(t)
		first := datamocks.ExpectRunInTransaction(db, revokeTx)
		second := datamocks.ExpectRunInTransaction(db, revokeTx)
		token := &record.RefreshToken{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}
		db.On("GetRefreshTokensByCodeID", mock.Anything, revokeTx, int64(42)).
			Return([]*record.RefreshToken{token}, nil).Twice()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonAuthCodeReuse).
			Return(false, lostTheKey).Once()
		db.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, "fam-1", ReasonAuthCodeReuse).
			Return(false, nil).Once()
		db.On("UpdateRefreshToken", mock.Anything, revokeTx, token).Return(nil).Once()

		result, err := RevokeOnAuthCodeReuseTx(context.Background(), db, &record.Code{ID: 42, SessionIdentifier: reuseSid})

		require.NoError(t, err)
		require.ErrorIs(t, first.BodyErr, data.ErrUniqueViolation)
		require.NoError(t, second.BodyErr)
		assert.Equal(t, []string{"rt-1"}, result.RevokedRefreshTokenJTIs)
	})
}
