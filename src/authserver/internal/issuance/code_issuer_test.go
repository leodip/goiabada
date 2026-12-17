package issuance

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/uuid/uuidtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// assertAuthCodeShape pins what createAuthCode emits: a canonical v4 with its hyphens stripped,
// followed by 96 characters of the security alphabet, 128 in all. The prefix is 32 hex digits
// because a UUID is what produces it, so re-inserting the hyphens has to give something the
// generator's own parser accepts. Nothing about the code's format may change while its consumers
// hash a fixed-width secret (#278): the library swap kept the bytes, and this says so.
func assertAuthCodeShape(t *testing.T, authCode string) {
	t.Helper()

	require.Len(t, authCode, 128)

	hyphenated := authCode[0:8] + "-" + authCode[8:12] + "-" + authCode[12:16] + "-" +
		authCode[16:20] + "-" + authCode[20:32]
	parsed, err := uuidtest.Parse(hyphenated)
	require.NoError(t, err, "the first 32 characters must be a canonical UUID with its hyphens removed")
	assert.Equal(t, hyphenated, parsed, "the generator must emit lowercase")

	const securityAlphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_."
	for i, r := range authCode[32:] {
		assert.Contains(t, securityAlphabet, string(r),
			"character %d of the random suffix is outside the security alphabet", i)
	}
}

// codeAuthTime is the auth time a ceremony hands the issuer with every code: IssueAuthCode refuses a
// code without one.
func codeAuthTime() *time.Time {
	authTime := time.Date(2026, time.October, 14, 9, 30, 0, 0, time.UTC)
	return &authTime
}

func TestCreateAuthCode(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	codeIssuer := NewCodeIssuer(mockDB)

	testClient := &record.Client{
		ID:               1,
		ClientIdentifier: "test-client",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(testClient, nil)
	mockDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, testClient.ID).Return(testClient, nil)
	mockDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).Return(nil)

	input := &CreateCodeInput{
		ClientID:            "test-client",
		UserID:              123,
		ConsentedScope:      "openid profile",
		Scope:               "openid profile email",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		RedirectURI:         "https://example.com/callback",
		State:               "state123",
		Nonce:               "nonce456",
		UserAgent:           "Mozilla/5.0",
		ResponseMode:        "query",
		IPAddress:           "127.0.0.1",
		ACRLevel:            record.ACRLevel1,
		AuthMethods:         "pwd",
		AuthenticatedAt:     codeAuthTime(),
		SessionIdentifier:   "session123",
	}

	code, err := codeIssuer.createAuthCode(context.Background(), nil, input)

	require.NoError(t, err)
	assert.NotNil(t, code)
	assert.Equal(t, testClient.ID, code.ClientID)
	assert.Equal(t, input.UserID, code.UserID)
	assert.Equal(t, input.ConsentedScope, code.Scope)
	assert.Equal(t, input.CodeChallenge, code.CodeChallenge.String)
	assert.Equal(t, input.CodeChallengeMethod, code.CodeChallengeMethod.String)
	assert.Equal(t, input.RedirectURI, code.RedirectURI)
	assert.Equal(t, input.State, code.State)
	assert.Equal(t, input.Nonce, code.Nonce)
	assert.Equal(t, input.UserAgent, code.UserAgent)
	assert.Equal(t, input.ResponseMode, code.ResponseMode)
	assert.Equal(t, input.IPAddress, code.IPAddress)
	assert.Equal(t, input.ACRLevel, code.ACRLevel)
	assert.Equal(t, input.AuthMethods, code.AuthMethods)
	assert.Equal(t, input.SessionIdentifier, code.SessionIdentifier)
	assert.False(t, code.Used)
	assertAuthCodeShape(t, code.Code)
	assert.NotEmpty(t, code.CodeHash)
	assert.Equal(t, *input.AuthenticatedAt, code.AuthenticatedAt,
		"the code's auth_time is the ceremony's, never the moment it was issued")

	mockDB.AssertExpectations(t)

	// Project AMR once at the code insert boundary without mutating the ceremony input (#1109 decision 4).
	amrCases := []struct {
		name      string
		acrLevel  record.ACRLevel
		inMethods string
		wantSaved string
	}{
		{name: "password alone", acrLevel: record.ACRLevel1, inMethods: "pwd", wantSaved: "pwd"},
		{name: "password plus otp at mandatory level", acrLevel: record.ACRLevel2Mandatory, inMethods: "pwd otp", wantSaved: "pwd otp mfa"},
		{name: "password plus otp at optional level", acrLevel: record.ACRLevel2Optional, inMethods: "pwd otp", wantSaved: "pwd otp mfa"},
		{name: "password plus recovery code", acrLevel: record.ACRLevel2Mandatory, inMethods: "pwd recovery_code", wantSaved: "pwd recovery_code mfa"},
		{name: "remembered browser skip stays unmarked for mfa", acrLevel: record.ACRLevel2Optional, inMethods: "pwd remembered_browser", wantSaved: "pwd remembered_browser"},
		{name: "supplied mfa without multi-factor proof is discarded", acrLevel: record.ACRLevel1, inMethods: "pwd mfa", wantSaved: "pwd"},
		{name: "empty methods stay empty", acrLevel: record.ACRLevel1, inMethods: "", wantSaved: ""},
	}
	for _, tc := range amrCases {
		t.Run("projects AMR at insert: "+tc.name, func(t *testing.T) {
			caseDB := datamocks.NewDatabase(t)
			caseIssuer := NewCodeIssuer(caseDB)
			var persisted *record.Code

			caseDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(testClient, nil).Once()
			caseDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, testClient.ID).Return(testClient, nil).Once()
			caseDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).
				Run(func(args mock.Arguments) {
					persisted = args.Get(2).(*record.Code)
				}).
				Return(nil).Once()

			caseInput := &CreateCodeInput{
				ClientID:          "test-client",
				UserID:            123,
				Scope:             "openid",
				RedirectURI:       "https://example.com/callback",
				ACRLevel:          tc.acrLevel,
				AuthMethods:       tc.inMethods,
				AuthenticatedAt:   codeAuthTime(),
				SessionIdentifier: "session123",
			}

			got, createErr := caseIssuer.createAuthCode(context.Background(), nil, caseInput)
			require.NoError(t, createErr)
			require.NotNil(t, persisted)
			assert.Equal(t, tc.wantSaved, persisted.AuthMethods)
			assert.Equal(t, tc.wantSaved, got.AuthMethods)
			assert.Equal(t, tc.inMethods, caseInput.AuthMethods, "input methods must not be mutated")
			caseDB.AssertExpectations(t)
		})
	}
}

// A code requested with dpop_jkt is written bound to that key, and one requested without it is
// written unbound, NULL, as every code before #42 decision 14 was.
func TestCreateAuthCode_WritesTheDPoPJkt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dpopJkt string
		want    sql.NullString
	}{
		{"bound", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", sql.NullString{String: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", Valid: true}},
		{"unbound", "", sql.NullString{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
			mockDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, int64(1)).
				Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
			var written *record.Code
			mockDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).
				Run(func(args mock.Arguments) { written = args.Get(2).(*record.Code) }).Return(nil)

			_, err := NewCodeIssuer(mockDB).createAuthCode(context.Background(), nil, &CreateCodeInput{
				ClientID: "test-client", UserID: 123, Scope: "openid", RedirectURI: "https://example.com/callback",
				AuthenticatedAt: codeAuthTime(), SessionIdentifier: "session123", DPoPJkt: tc.dpopJkt,
			})

			require.NoError(t, err)
			require.NotNil(t, written)
			assert.Equal(t, tc.want, written.DPoPJkt)
		})
	}
}

// TestCreateAuthCode_BoundsTheUserAgent is decision 5 of #281, and the defect it closes was live:
// codes.user_agent is varchar(512) on three engines and a User-Agent of 513 bytes or more made
// CreateCode fail, so /auth/issue answered 500 to that browser after a completed ceremony. The
// bound sits at this one writer of the column rather than at the handler that reads the header, so
// every future caller is covered by it.
//
// What reaches CreateCode is captured rather than read off the returned struct: the column is what
// refuses the value, and the database is what sees it.
func TestCreateAuthCode_BoundsTheUserAgent(t *testing.T) {
	testCases := []struct {
		name      string
		userAgent string
		want      string
	}{
		{
			name:      "a 600-byte header reaches the column at 512 bytes",
			userAgent: strings.Repeat("a", 600),
			want:      strings.Repeat("a", 512),
		},
		{
			name:      "a 4-byte rune straddling byte 512 is dropped whole",
			userAgent: strings.Repeat("a", 510) + "\U0001F600",
			want:      strings.Repeat("a", 510),
		},
		{
			// RFC 9110 10.1.5 admits obs-text, and PostgreSQL and MySQL both refuse the insert
			// outright rather than storing the byte.
			name:      "a lone latin1 byte is repaired to U+FFFD",
			userAgent: "\xe9 Chrome",
			want:      "\uFFFD Chrome",
		},
		{
			name:      "a header inside the width is stored verbatim",
			userAgent: "curl/8.5.0",
			want:      "curl/8.5.0",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			codeIssuer := NewCodeIssuer(mockDB)

			mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
			mockDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, int64(1)).Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)

			var persisted string
			mockDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).Run(
				func(args mock.Arguments) {
					persisted = args.Get(2).(*record.Code).UserAgent
				}).Return(nil)

			_, err := codeIssuer.createAuthCode(context.Background(), nil, &CreateCodeInput{
				ClientID:          "test-client",
				UserID:            123,
				ConsentedScope:    "openid",
				Scope:             "openid",
				RedirectURI:       "https://example.com/callback",
				UserAgent:         tc.userAgent,
				ResponseMode:      "query",
				IPAddress:         "127.0.0.1",
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthenticatedAt:   codeAuthTime(),
				SessionIdentifier: "session123",
			})

			require.NoError(t, err)
			assert.Equal(t, tc.want, persisted)
			assert.LessOrEqual(t, len(persisted), 512,
				"codes.user_agent is varchar(512) on three engines: a longer value is refused, not truncated")
			mockDB.AssertExpectations(t)
		})
	}
}

func TestCreateAuthCode_DefaultResponseMode(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	codeIssuer := NewCodeIssuer(mockDB)

	testClient := &record.Client{
		ID:               1,
		ClientIdentifier: "test-client",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(testClient, nil)
	mockDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, testClient.ID).Return(testClient, nil)
	mockDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).Return(nil)

	input := &CreateCodeInput{
		ClientID: "test-client",
		UserID:   123,
		// ResponseMode is intentionally left empty
		AuthenticatedAt:   codeAuthTime(),
		SessionIdentifier: "session123",
	}

	code, err := codeIssuer.createAuthCode(context.Background(), nil, input)

	require.NoError(t, err)
	assert.NotNil(t, code)
	assert.Equal(t, "query", code.ResponseMode)

	mockDB.AssertExpectations(t)
}

func TestCreateAuthCode_ScopeHandling(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	codeIssuer := NewCodeIssuer(mockDB)

	testClient := &record.Client{
		ID:               1,
		ClientIdentifier: "test-client",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(testClient, nil)
	mockDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, testClient.ID).Return(testClient, nil)
	mockDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).Return(nil)

	testCases := []struct {
		name           string
		consentedScope string
		scope          string
		expectedScope  string
	}{
		{
			name:           "ConsentedScope is used when present",
			consentedScope: "openid profile",
			scope:          "openid profile email",
			expectedScope:  "openid profile",
		},
		{
			name:           "Scope is used when ConsentedScope is empty",
			consentedScope: "",
			scope:          "openid profile email",
			expectedScope:  "openid profile email",
		},
		{
			name:           "Extra whitespace is removed",
			consentedScope: "  openid   profile  ",
			scope:          "",
			expectedScope:  "openid profile",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			input := &CreateCodeInput{
				ClientID:          "test-client",
				UserID:            123,
				ConsentedScope:    tc.consentedScope,
				Scope:             tc.scope,
				AuthenticatedAt:   codeAuthTime(),
				SessionIdentifier: "session123",
			}

			code, err := codeIssuer.createAuthCode(context.Background(), nil, input)

			require.NoError(t, err)
			assert.NotNil(t, code)
			assert.Equal(t, tc.expectedScope, code.Scope)
		})
	}

	mockDB.AssertExpectations(t)
}

func TestCreateAuthCode_DatabaseError(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	codeIssuer := NewCodeIssuer(mockDB)

	testClient := &record.Client{
		ID:               1,
		ClientIdentifier: "test-client",
	}

	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(testClient, nil)
	mockDB.On("GetClientByIDForShare", mock.Anything, mock.Anything, testClient.ID).Return(testClient, nil)
	mockDB.On("CreateCode", mock.Anything, mock.Anything, mock.AnythingOfType("*record.Code")).Return(errors.New("database error"))

	input := &CreateCodeInput{
		ClientID:          "test-client",
		UserID:            123,
		AuthenticatedAt:   codeAuthTime(),
		SessionIdentifier: "session123",
	}

	code, err := codeIssuer.createAuthCode(context.Background(), nil, input)

	require.Error(t, err)
	assert.Nil(t, code)
	assert.Contains(t, err.Error(), "database error")

	mockDB.AssertExpectations(t)
}

// TestCreateAuthCode_RefusesAMissingClient is #248 part 5, folded into #139 because that branch
// changed its reachability.
//
// The client this ceremony started against can be deleted while the ceremony is in flight, and
// the lookup here then returns nil, which the line building the code dereferenced for client.ID.
// That was a narrow race before; since #139 issuance takes a SHARED lock on the client row, so a
// deletion that got there first makes this transaction WAIT and then proceed into this lookup,
// and the panic becomes the reliable outcome of losing that race rather than an unlucky one.
//
// A sentinel rather than a wrapped message, because /auth/issue branches on it: a deleted client
// is answered the way a vanished session is, by restarting the browser at level 1 or telling a
// silent request login_required, and not by a 500 that reads as a fault in this server.
func TestCreateAuthCode_RefusesAMissingClient(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	codeIssuer := NewCodeIssuer(mockDB)

	// nil, nil is the shape GetClientByClientIdentifier reports for a client that is not there:
	// an absence rather than a failure.
	mockDB.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "deleted-client").
		Return((*record.Client)(nil), nil)

	code, err := codeIssuer.createAuthCode(context.Background(), nil, &CreateCodeInput{
		ClientID: "deleted-client", UserID: 123,
		SessionIdentifier: "session123",
	})

	require.ErrorIs(t, err, ErrIssuingClientGone,
		"the caller branches on this error, so it has to be identifiable rather than merely non-nil")
	assert.Nil(t, code, "no code is built for a client that no longer exists")

	// And nothing was written. The insert is what would bind a grant to a registration that is
	// gone, and its foreign key would refuse it anyway, with an error nobody could branch on.
	mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	mockDB.AssertExpectations(t)
}

// The lookup by identifier is a plain read, so a rename holding the client's row can still be
// answered the identifier it is giving up. The row read again under the shared lock decides: a
// client renamed while issuance waited for that lock, or deleted while it did, is refused as a
// client that is gone, and nothing is written, so no code is left redeemable under the identifier
// the rename gave (#866). A failure of the read is a failure, not a refusal.
func TestCreateAuthCode_DecidesOnTheClientRowItHolds(t *testing.T) {
	looked := &record.Client{ID: 7, ClientIdentifier: "test-client"}
	boom := errors.New("lock wait failed")

	for _, tc := range []struct {
		name    string
		held    *record.Client
		heldErr error
		refused bool
	}{
		{name: "renamed while issuance waited", held: &record.Client{ID: 7, ClientIdentifier: "renamed-client"}, refused: true},
		{name: "deleted while issuance waited", held: nil, refused: true},
		{name: "the read fails", heldErr: boom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			mockDB.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").Return(looked, nil).Once()
			mockDB.On("GetClientByIDForShare", mock.Anything, issueTx, looked.ID).Return(tc.held, tc.heldErr).Once()

			code, err := NewCodeIssuer(mockDB).createAuthCode(context.Background(), issueTx, &CreateCodeInput{
				ClientID: "test-client", UserID: 123, SessionIdentifier: "session123",
			})

			if tc.refused {
				require.ErrorIs(t, err, ErrIssuingClientGone)
			} else {
				require.ErrorIs(t, err, boom)
				require.NotErrorIs(t, err, ErrIssuingClientGone, "a failed read is answered 500, not by restarting the ceremony")
			}
			assert.Nil(t, code)
			mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// issueTx is an opaque non-nil transaction for the cases below: every statement is matched on it,
// so a statement issued on the pool or on another transaction matches nothing.
var issueTx = &sql.Tx{}

const issueSid = "sid-issuing"

func issueCodeInput() *CreateCodeInput {
	return &CreateCodeInput{
		ClientID:          "test-client",
		UserID:            123,
		Scope:             "openid profile",
		RedirectURI:       "https://example.com/callback",
		ACRLevel:          record.ACRLevel1,
		AuthMethods:       "pwd",
		AuthenticatedAt:   codeAuthTime(),
		SessionIdentifier: issueSid,
	}
}

// TestIssueAuthCodeTx_TakesTheSessionRowBeforeTheInsert pins the transaction's shape, which is the
// whole of what the issuer contributes to the #139 property: one RunInTransaction, and inside it
// the acquisition, then the client lookup and its shared lock (#866), then the insert, every one on
// that transaction. A mock
// recording the sequence is the only place this choice is observable: the acquisition is a
// single-row UPDATE of a column nothing reads. What two real transactions of this shape do to a
// termination is the data tier's, in TestIssuanceOrdering_AgainstTermination, which calls
// IssueAuthCode itself.
func TestIssueAuthCodeTx_TakesTheSessionRowBeforeTheInsert(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)

	var order []string
	note := func(what string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, what) }
	}
	datamocks.ExpectRunInTransaction(mockDB, issueTx, func(edge string) { order = append(order, edge) })
	mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Run(note("session row")).Return(true, nil).Once()
	mockDB.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").Run(note("client")).
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
	mockDB.On("GetClientByIDForShare", mock.Anything, issueTx, int64(1)).Run(note("client lock")).
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
	mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).Run(note("insert")).
		Return(nil).Once()

	code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), issueCodeInput())

	require.NoError(t, err)
	require.NotNil(t, code)
	assert.Equal(t, issueSid, code.SessionIdentifier, "the code is bound to the session whose row was taken")
	assert.Equal(t, []string{"begin", "session row", "client", "client lock", "insert", "commit"}, order,
		"the session row is taken first, the client's row is held before the insert, and every statement shares the one transaction")
}

// TestIssueAuthCodeTx_RefusesOnlyAfterTheRollback holds the second SQLite self-deadlock hazard of
// this move: either refusal reaches the caller only after the transaction has rolled back. The
// caller answers a refusal through the server-side session store on a nil transaction, and on
// SQLite that is the one connection the transaction holds, so a refusal handed back while it was
// open would wait on itself (#139). Nothing is inserted on either row.
func TestIssueAuthCodeTx_RefusesOnlyAfterTheRollback(t *testing.T) {
	cases := []struct {
		name     string
		sentinel error
		setup    func(db *datamocks.Database)
	}{
		{
			name:     "the session row is gone",
			sentinel: ErrIssuingSessionGone,
			setup: func(db *datamocks.Database) {
				db.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(false, nil).Once()
			},
		},
		{
			name:     "the client is gone",
			sentinel: ErrIssuingClientGone,
			setup: func(db *datamocks.Database) {
				db.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Once()
				db.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").Return(nil, nil).Once()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)

			var order []string
			stub := datamocks.ExpectRunInTransaction(mockDB, issueTx, func(edge string) { order = append(order, edge) })
			tc.setup(mockDB)

			code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), issueCodeInput())
			order = append(order, "returned")

			require.ErrorIs(t, err, tc.sentinel, "the caller branches on the sentinel, so it must survive the helper")
			assert.Nil(t, code)
			require.ErrorIs(t, stub.BodyErr, tc.sentinel, "the body hands the sentinel to the helper, which rolls back")
			assert.Equal(t, []string{"begin", "rollback", "returned"}, order,
				"the sentinel reaches the caller only after the rollback")
			mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("a gone session is not looked up any further", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(false, nil).Once()

		_, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), issueCodeInput())

		require.ErrorIs(t, err, ErrIssuingSessionGone)
		require.NotErrorIs(t, err, ErrIssuingClientGone, "the two refusals are distinct sentinels")
		mockDB.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
	})
}

// TestIssueAuthCode_RefusesANilTransaction holds the precondition at entry: on an autocommitted
// statement the acquisition releases the row before the insert, which is the whole of what it buys.
func TestIssueAuthCode_RefusesANilTransaction(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)

	code, err := NewCodeIssuer(mockDB).IssueAuthCode(context.Background(), nil, issueCodeInput())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires a transaction")
	assert.Nil(t, code)
	assert.Empty(t, mockDB.Calls, "no statement may run without the transaction")
}

// TestIssueAuthCode_RefusesACodeWithNoAuthTime: a code's auth time becomes the auth_time of every
// token redeemed from it, and every ceremony that reaches issuance carries one, so a missing one is
// a defect. The issuer used to stamp the moment of issuance in its place, which tells a client
// checking max_age that the user had just authenticated; it refuses instead, before any statement,
// as the implicit arm refuses the same ceremony.
func TestIssueAuthCode_RefusesACodeWithNoAuthTime(t *testing.T) {
	cases := map[string]*time.Time{
		"nil":  nil,
		"zero": {},
	}
	for name, authenticatedAt := range cases {
		t.Run(name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			input := issueCodeInput()
			input.AuthenticatedAt = authenticatedAt

			code, err := NewCodeIssuer(mockDB).IssueAuthCode(context.Background(), issueTx, input)

			require.Error(t, err)
			assert.Contains(t, err.Error(), "no auth time")
			require.NotErrorIs(t, err, ErrIssuingSessionGone, "a defect is answered 500, not by restarting the ceremony")
			require.NotErrorIs(t, err, ErrIssuingClientGone, "a defect is answered 500, not by restarting the ceremony")
			assert.Nil(t, code)
			assert.Empty(t, mockDB.Calls, "nothing is read, and no code is stored")
		})
	}
}

// TestIssueAuthCodeTx_FailuresAreNotRefusals: a statement that did not run has not established that
// the session is gone, so an acquisition failure comes back as itself, never as a sentinel that
// would restart a ceremony whose session is alive, and so does a commit the engine refuses.
func TestIssueAuthCodeTx_FailuresAreNotRefusals(t *testing.T) {
	boom := errors.New("connection refused")

	t.Run("the acquisition fails", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		stub := datamocks.ExpectRunInTransaction(mockDB, issueTx)
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(false, boom).Once()

		code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), issueCodeInput())

		require.ErrorIs(t, err, boom)
		require.NotErrorIs(t, err, ErrIssuingSessionGone)
		assert.Nil(t, code)
		require.ErrorIs(t, stub.BodyErr, boom)
		mockDB.AssertNotCalled(t, "CreateCode", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("the commit fails", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		datamocks.ExpectRunInTransactionThenFail(mockDB, issueTx, boom)
		mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Once()
		mockDB.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").
			Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
		mockDB.On("GetClientByIDForShare", mock.Anything, issueTx, int64(1)).
			Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Once()
		mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).Return(nil).Once()

		code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), issueCodeInput())

		// The code row's fate is indeterminate, so no code is handed out to be delivered.
		require.ErrorIs(t, err, boom)
		assert.Nil(t, code)
	})
}

// TestIssueAuthCodeTx_ARerunReturnsTheCommittingAttemptsCode: a deadlock victim's body is rerun by
// RunInTransaction (#301), and the first attempt's code never committed, so the code returned must
// be the one the second attempt inserted.
func TestIssueAuthCodeTx_ARerunReturnsTheCommittingAttemptsCode(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransactionRerun(mockDB, issueTx)
	mockDB.On("AcquireUserSessionRow", mock.Anything, issueTx, issueSid).Return(true, nil).Twice()
	mockDB.On("GetClientByClientIdentifier", mock.Anything, issueTx, "test-client").
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Twice()
	mockDB.On("GetClientByIDForShare", mock.Anything, issueTx, int64(1)).
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil).Twice()
	var inserted []*record.Code
	mockDB.On("CreateCode", mock.Anything, issueTx, mock.AnythingOfType("*record.Code")).
		Run(func(args mock.Arguments) { inserted = append(inserted, args.Get(2).(*record.Code)) }).
		Return(nil).Twice()

	code, err := NewCodeIssuer(mockDB).IssueAuthCodeTx(context.Background(), issueCodeInput())

	require.NoError(t, err)
	require.Len(t, inserted, 2)
	assert.Same(t, inserted[1], code, "the returned code is the committing attempt's")
	assert.NotEqual(t, inserted[0].Code, code.Code)
}
