package server

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/introspectionmetrics"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocationmetrics"
	"github.com/leodip/goiabada/authserver/internal/tokenmetrics"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestInitRoutes_EmailChangeMailRouting verifies email routing at the routes for self-service
// email change requests and administrator email changes (#947 decisions 1, 7 and 8): asking for a
// self-service change mails a verification code to the pending address and sends nothing to the
// previous address (which is told only when the change is confirmed), and an administrator
// changing a user's address sends nothing to either address.
func TestInitRoutes_EmailChangeMailRouting(t *testing.T) {
	const (
		previousEmail = "previous@example.com"
		newEmail      = "new@example.com"
		password      = "the account's real password"
	)

	passwordHash, err := passwordhash.Hash(password)
	require.NoError(t, err)

	newServer := noticeTestServer
	request := noticeTestRequest

	t.Run("a self-service change request mails the pending address and nothing to the previous one", func(t *testing.T) {
		capture := newSMTPCapture(t)

		database := datamocks.NewDatabase(t)
		tx := expectIdentifierLocks(database, previousEmail, 1)
		database.On("GetUserBySubject", mock.Anything, mock.Anything, routesTestSubject).Return(&record.User{
			ID:            1,
			Enabled:       true,
			Subject:       routesTestSubject,
			Email:         previousEmail,
			EmailVerified: true,
			PasswordHash:  passwordHash,
		}, nil)
		database.On("TryStorePendingEmailChange", mock.Anything, tx, int64(1),
			previousEmail, true, passwordHash, sql.NullString{}, []byte(nil), newEmail, mock.Anything, mock.Anything).
			Return(true, time.Now().UTC().Truncate(time.Microsecond), nil).Once()
		// The verification mail is drawn in the brand of the client the token names, as an email
		// sent through the account API is: that client is on the default, here none (#817 decision 1).
		database.On("GetClientPageBrand", mock.Anything, mock.Anything, routesTestAPIClientID).Return((*record.Brand)(nil), nil).Once()
		database.On("GetDefaultBrand", mock.Anything, mock.Anything).Return((*record.Brand)(nil), nil).Once()
		// It is sent with the verification template's edit in its recipient's language, here none (#818).
		database.On("GetEmailTemplate", mock.Anything, mock.Anything, "verification_code", "en").Return((*record.EmailTemplate)(nil), nil).Once()
		s := newServer(t, database)

		body := `{"email":"` + newEmail + `","currentPassword":"` + password + `"}`
		recorder := serve(s, request(capture, "/api/v1/account/email", body, accountAPIToken().Claims))
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		require.True(t, s.jobs.Wait(30*time.Second), "any after-response jobs must finish")
		assert.Equal(t, []string{newEmail}, capture.recipients(), "only the pending address receives the verification code")
	})

	t.Run("an administrator's change notifies neither address", func(t *testing.T) {
		capture := newSMTPCapture(t)

		database := datamocks.NewDatabase(t)
		tx := expectIdentifierLocks(database, previousEmail, 1)
		database.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(3)).
			Return([]string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier}, nil).Once()
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:      1,
			Enabled: true,
			Subject: routesTestSubject,
			Email:   previousEmail,
		}, nil)
		database.On("GetUserBySubject", mock.Anything, mock.Anything, routesTestSubject).Return(&record.User{
			ID:      1,
			Subject: routesTestSubject,
			Email:   previousEmail,
		}, nil)

		database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), newEmail).Return((*record.User)(nil), nil)
		database.On("SetUserEmail", mock.Anything, tx, mock.MatchedBy(func(user *record.User) bool {
			return user.ID == 1 && user.Email == newEmail
		})).Return(nil).Once()
		s := newServer(t, database)

		// A client_credentials token with the manage scope: no auth_time, so no session to check,
		// and no current password in the body, which an administrator's change does not take.
		adminClaims := jwt.MapClaims{
			"sub":   "admin-console-client",
			"scope": builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier,
		}
		body := `{"email":"` + newEmail + `","emailVerified":true}`
		recorder := serve(s, request(capture, "/api/v1/admin/users/1/email", body, adminClaims))
		require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())

		require.True(t, s.jobs.Wait(30*time.Second), "every job the change started must finish")
		assert.Zero(t, capture.connectionCount(), "no mail of any kind may be attempted")
		assert.Empty(t, capture.recipients(), "neither the previous nor the new address is told")
	})

	t.Run("confirming a pending self-service change notifies the previous verified address once across twin submissions", func(t *testing.T) {
		const code = "ABCD1234"
		capture := newSMTPCapture(t)

		dataCipher, err := encryption.NewDataCipher(bytes.Repeat([]byte{0x42}, 32))
		require.NoError(t, err)
		sealed, err := dataCipher.Encrypt("pending:" + newEmail + "\n" + code)
		require.NoError(t, err)

		var mu sync.Mutex
		row := record.User{
			ID:                             1,
			Enabled:                        true,
			Subject:                        routesTestSubject,
			Email:                          previousEmail,
			EmailVerified:                  true,
			PendingEmail:                   sql.NullString{String: newEmail, Valid: true},
			EmailVerificationCodeEncrypted: sealed,
			EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		}
		const twins = 4
		arrived := 0
		allArrived := make(chan struct{})

		database := datamocks.NewDatabase(t)
		tx := expectIdentifierLocks(database, previousEmail, twins)
		database.EXPECT().GetUserBySubject(mock.Anything, mock.Anything, routesTestSubject).
			RunAndReturn(func(context.Context, *sql.Tx, string) (*record.User, error) {
				mu.Lock()
				defer mu.Unlock()
				read := row
				return &read, nil
			}).Maybe()
		database.On("GetClientPageBrand", mock.Anything, mock.Anything, routesTestAPIClientID).Return((*record.Brand)(nil), nil).Once()
		database.On("GetDefaultBrand", mock.Anything, mock.Anything).Return((*record.Brand)(nil), nil).Once()
		database.On("GetEmailTemplate", mock.Anything, mock.Anything, "email_address_changed", "en").Return((*record.EmailTemplate)(nil), nil).Once()
		database.EXPECT().TryConfirmPendingEmailChange(mock.Anything, tx, int64(1),
			previousEmail, true, newEmail, sealed).
			RunAndReturn(func(context.Context, *sql.Tx, int64, string, bool, string, []byte) (bool, time.Time, error) {
				mu.Lock()
				arrived++
				if arrived == twins {
					close(allArrived)
				}
				mu.Unlock()
				select {
				case <-allArrived:
				case <-time.After(10 * time.Second):
					return false, time.Time{}, errs.New("not every twin reached TryConfirmPendingEmailChange")
				}
				mu.Lock()
				defer mu.Unlock()
				if row.Email != previousEmail || !row.EmailVerified || !row.PendingEmail.Valid ||
					row.PendingEmail.String != newEmail || !bytes.Equal(row.EmailVerificationCodeEncrypted, sealed) {
					return false, time.Time{}, nil
				}
				updatedAt := time.Now().UTC().Truncate(time.Microsecond)
				row.Email = newEmail
				row.EmailVerified = true
				row.PendingEmail = sql.NullString{}
				row.EmailVerificationCodeEncrypted = nil
				row.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
				return true, updatedAt, nil
			}).Times(twins)

		s := newServer(t, database)

		codes := make([]int, twins)
		var wg sync.WaitGroup
		for i := 0; i < twins; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				req := noticeTestRequest(capture, "/api/v1/account/email/verification", `{"verificationCode":"`+code+`"}`, accountAPIToken().Claims)
				req.Method = http.MethodPost
				codes[i] = serve(s, req).Code
			}(i)
		}
		wg.Wait()

		for i, status := range codes {
			assert.Equal(t, http.StatusOK, status, "twin %d must answer 200", i)
		}
		require.True(t, s.jobs.Wait(30*time.Second), "the after-response notice job must finish")
		assert.Equal(t, []string{previousEmail}, capture.recipients(), "exactly one notice is sent to the previous verified address")
	})
}

// noticeTestServer runs the real initRoutes on database, with the server's own after-response
// runner, which is what the notice tests wait on before they read their capture.
func noticeTestServer(t *testing.T, database *datamocks.Database) *Server {
	t.Helper()
	armRoutesTestAPIClient(database)
	dataCipher, err := encryption.NewDataCipher(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	registry := metrics.NewRegistry()
	s := &Server{
		router:               routing.New(),
		database:             database,
		sessionStore:         newTestSessionStore(),
		templateFS:           web.TemplateFS(),
		staticFS:             web.StaticFS(),
		dataCipher:           dataCipher,
		cfg:                  &config.Config{},
		jobs:                 afterresponse.New(registry),
		metrics:              registry,
		tokenMetrics:         tokenmetrics.Register(registry),
		revocationMetrics:    revocationmetrics.Register(registry),
		introspectionMetrics: introspectionmetrics.Register(registry),
	}
	s.initRoutes(appBranches{pages: s.router, files: s.router, protocol: s.router, api: s.router, token: s.router, revoke: s.router, introspect: s.router, public: s.router})
	return s
}

// noticeTestRequest is a PUT to target carrying claims as the validated bearer token, with SMTP on
// and pointed at capture.
func noticeTestRequest(capture *smtpCapture, target string, body string, claims jwt.MapClaims) *http.Request {
	settings := routesTestSettings()
	settings.SMTPHost = "127.0.0.1"
	settings.SMTPPort = capture.port
	settings.SMTPEncryption = "none"
	settings.SMTPFromEmail = "noreply@example.com"

	r := httptest.NewRequest(http.MethodPut, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	ctx := reqctx.WithBearerToken(r.Context(), routesTestAccessToken(claims))
	return r.WithContext(reqctx.WithSettings(ctx, settings))
}

// TestInitRoutes_ConcurrentEmailChangeRequestsMailOneVerificationCode pins concurrency on
// PUT /api/v1/account/email through the production routes, handler and mail sender (#947).
// Every caller reads the same row and waits at TryStorePendingEmailChange until all have arrived,
// so exactly one matches the conditional write and mails its verification code, while the rest
// answer 409 CONCURRENT_UPDATE and mail nothing.
func TestInitRoutes_ConcurrentEmailChangeRequestsMailOneVerificationCode(t *testing.T) {
	// Five, the account-password limit's budget: that limit holds whatever the rate limiter switch
	// says, and counts a check still in flight against it, so a sixth concurrent change from the
	// one user would be refused before reaching the handler (#542).
	const (
		changes       = 5
		previousEmail = "previous@example.com"
		password      = "the account's real password"
	)
	passwordHash, err := passwordhash.Hash(password)
	require.NoError(t, err)

	var mu sync.Mutex
	row := record.User{ID: 1, Enabled: true, Subject: routesTestSubject, Email: previousEmail,
		EmailVerified: true, PasswordHash: passwordHash}
	var winnerEmail string

	arrived := 0
	allArrived := make(chan struct{})

	database := datamocks.NewDatabase(t)
	tx := expectIdentifierLocks(database, previousEmail, changes)
	database.EXPECT().GetUserBySubject(mock.Anything, mock.Anything, routesTestSubject).
		RunAndReturn(func(context.Context, *sql.Tx, string) (*record.User, error) {
			mu.Lock()
			defer mu.Unlock()
			read := row
			return &read, nil
		}).Maybe()
	// The one verification email is drawn in the brand of the token's client, which is on the
	// default, here none (#817 decision 1).
	database.On("GetClientPageBrand", mock.Anything, mock.Anything, routesTestAPIClientID).Return((*record.Brand)(nil), nil).Once()
	database.On("GetDefaultBrand", mock.Anything, mock.Anything).Return((*record.Brand)(nil), nil).Once()
	// It is sent with the verification template's edit in its recipient's language, here none (#818).
	database.On("GetEmailTemplate", mock.Anything, mock.Anything, "verification_code", "en").Return((*record.EmailTemplate)(nil), nil).Once()
	database.EXPECT().TryStorePendingEmailChange(mock.Anything, tx, int64(1),
		mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		RunAndReturn(func(_ context.Context, _ *sql.Tx, _ int64, fromEmail string, fromVerified bool,
			fromPasswordHash string, fromPending sql.NullString, fromCode []byte, pendingEmail string, codeEncrypted []byte, issuedAt time.Time) (bool, time.Time, error) {
			mu.Lock()
			arrived++
			if arrived == changes {
				close(allArrived)
			}
			mu.Unlock()
			select {
			case <-allArrived:
			case <-time.After(10 * time.Second):
				return false, time.Time{}, errs.New("not every change reached the write")
			}

			mu.Lock()
			defer mu.Unlock()
			if row.Email != fromEmail || row.EmailVerified != fromVerified ||
				row.PendingEmail != fromPending || !bytes.Equal(row.EmailVerificationCodeEncrypted, fromCode) ||
				row.PasswordHash != fromPasswordHash {
				return false, time.Time{}, nil
			}
			updatedAt := time.Now().UTC().Truncate(time.Microsecond)
			row.PendingEmail = sql.NullString{String: pendingEmail, Valid: true}
			row.EmailVerificationCodeEncrypted = codeEncrypted
			row.EmailVerificationCodeIssuedAt = sql.NullTime{Time: issuedAt, Valid: true}
			row.UpdatedAt = sql.NullTime{Time: updatedAt, Valid: true}
			winnerEmail = pendingEmail
			return true, updatedAt, nil
		}).Times(changes)

	capture := newSMTPCapture(t)
	s := noticeTestServer(t, database)

	codes := make([]int, changes)
	var wg sync.WaitGroup
	for i := 0; i < changes; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"email":"new-%d@example.com","currentPassword":"%s"}`, i, password)
			codes[i] = serve(s, noticeTestRequest(capture, "/api/v1/account/email", body, accountAPIToken().Claims)).Code
		}(i)
	}
	wg.Wait()

	changed, conflicted := 0, 0
	for i, code := range codes {
		switch code {
		case http.StatusOK:
			changed++
		case http.StatusConflict:
			conflicted++
		default:
			t.Errorf("change %d answered %d", i, code)
		}
	}
	assert.Equal(t, 1, changed, "every request read the same row, so exactly one change is stored")
	assert.Equal(t, changes-1, conflicted, "every other change answers 409")

	require.True(t, s.jobs.Wait(30*time.Second), "any after-response jobs must finish")
	assert.Equal(t, []string{winnerEmail}, capture.recipients(), "only the winning pending address is mailed a code")
}

// smtpCapture is an SMTP relay on a loopback port that accepts every message and records each
// connection and recipient. A connection is counted when it is accepted, before the greeting the
// client waits for, so a send that has returned has been counted.
type smtpCapture struct {
	port int

	mu          sync.Mutex
	connections int
	rcpts       []string
}

func newSMTPCapture(t *testing.T) *smtpCapture {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	c := &smtpCapture{port: listener.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			c.mu.Lock()
			c.connections++
			c.mu.Unlock()
			go c.serve(conn)
		}
	}()
	return c
}

func (c *smtpCapture) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	r := bufio.NewReader(conn)
	say := func(s string) { _, _ = fmt.Fprint(conn, s+"\r\n") }

	say("220 capture ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			say("250 capture")
		case strings.HasPrefix(up, "RCPT TO:"):
			rcpt := strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			c.mu.Lock()
			c.rcpts = append(c.rcpts, rcpt)
			c.mu.Unlock()
			say("250 ok")
		case up == "DATA":
			say("354 go ahead")
			for {
				dataLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if dataLine == ".\r\n" {
					break
				}
			}
			say("250 ok")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (c *smtpCapture) connectionCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connections
}

func (c *smtpCapture) recipients() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.rcpts...)
}

func expectIdentifierLocks(db *datamocks.Database, email string, requests int) *sql.Tx {
	tx := &sql.Tx{}
	for range requests {
		datamocks.ExpectRunInTransaction(db, tx)
	}
	db.On("GetUserByIDForUpdate", mock.Anything, tx, int64(1)).Return(&record.User{ID: 1, Subject: routesTestSubject, Enabled: true, Email: email}, nil).Times(requests)
	db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(&record.Settings{ID: 1, SMTPEnabled: true}, nil).Times(requests)
	return tx
}
