package data

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// Database is composition-only. No handler, middleware or application service takes it: each
// declares a port of its own, beside the function that takes it, naming the operations that file
// needs (#386 decisions 3 and 8). Four things still need the whole list, and they are the whole of
// the list:
//
//   - datafactory, which builds one and returns it; its own two readers, the email case pre-flight
//     and the startup task, take ports like everything else (#438 decision 8);
//   - server.Server, which holds it and hands it to every constructor, each of which narrows it;
//   - tests/data, which exercises these methods on every engine, and is the tier that proves
//     each one works there;
//   - this declaration itself, which is the compiler's check that the four engine adapters still
//     implement a complete set -- worth more since #416 replaced their explicit delegations with
//     embedding, because a method lost in commondb is no longer lost in four visible places.
//
// The generated mock is of this interface and of no port, which is what lets a handler declaring a
// three-method port still be tested with the double every other test uses (#386 decision 12).
type Database interface {
	// Close closes the connection pool. The process calls it once, after everything that uses the
	// database has stopped; on SQLite it checkpoints the WAL into the database file.
	Close() error
	BeginTransaction(ctx context.Context) (*sql.Tx, error)
	CommitTransaction(ctx context.Context, tx *sql.Tx) error
	RollbackTransaction(ctx context.Context, tx *sql.Tx) error
	// RunInTransaction opens a transaction, runs fn on it, commits when fn returns nil and rolls
	// back when it does not, returning fn's error unchanged. When the engine aborts the
	// transaction as a deadlock victim, inside fn or at the commit, the whole body is rerun,
	// bounded, and only the last such error surfaces. It is how every transaction owner opens
	// its transaction: beyond the lock orders docs/development/data.md states, no additional global
	// lock order is imposed, so a deadlock between two transactions on the same account is answered
	// here, by rerunning the victim (#301). fn must keep its effects inside the
	// transaction and write any audit event after this returns, so a rerun is a first run.
	//
	// A cancelled ctx stops the helper before it starts another attempt and interrupts the
	// pause between them: the error then satisfies errors.Is for context.Canceled or
	// context.DeadlineExceeded, with the deadlock that caused the retry joined to it where
	// there was one (#386 decision 13).
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	// ScanEmailCase reads every users row as its id, its stored address and that address as
	// THIS engine's own LOWER() reduces it, which is the read behind the startup pre-flight
	// (the auth server's datafactory.CheckEmailCaseBeforeMigrating). It compares nothing: the
	// engines disagree about what LOWER() means and the rule is Go's strings.ToLower, so the
	// comparison is the caller's (#351). It replaced BackfillLowercaseEmails, which repaired
	// the data at startup rather than refusing to migrate it.
	ScanEmailCase(ctx context.Context) ([]record.EmailCaseRow, error)
	// ReencryptStoredSecrets is the re-encryption sweep, which runs beside serving auth servers
	// (#492 decisions 4 to 6). It moves every stored secret under previousKey to currentKey, row
	// by row: it reads each column in bounded batches with no transaction across a table, and
	// writes a value only while its row still holds the bytes it read, so a value a server
	// replaced or cleared meanwhile stays as the server left it. The signing keys go last, and
	// the current one last of all. A value neither key opens is left as it is and handed to
	// unreadable as the sweep reaches it, never held until the end, and the sweep goes on. With
	// previousKey absent, or equal to currentKey, it writes nothing and checks that everything
	// opens under currentKey. currentKey is 32 bytes, and so is a previousKey given. A run that
	// stops early, its context cancelled or a statement failing, answers what it did up to there
	// beside the error, and can be run again: a write the cancellation reaches is rolled back,
	// and one that commits is counted, so the count is what the database holds.
	ReencryptStoredSecrets(ctx context.Context, currentKey, previousKey []byte,
		unreadable func(record.StoredSecret)) (record.Reencryption, error)
	IsEmpty(ctx context.Context) (bool, error)
	// PoolStats answers the connection pool's statistics as database/sql keeps them: its cap, its
	// connections by state, the requests that waited for one and for how long, and the connections
	// it closed by reason. It is the one read of the pool from above this layer, which the metrics
	// a scrape reports are read through (#400 decision 5). It runs no statement and takes no
	// context, because it reads counters the pool already holds in memory.
	PoolStats() sql.DBStats

	CreateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
	UpdateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
	// SetClientIdentifier gives a client a new identifier, and nothing else but updated_at. It takes
	// the client's row with a locking read, writes only when the identifier given differs byte for
	// byte from the one the row holds, and reports whether it did: false for the row's own
	// identifier, which leaves the row untouched, and for a client that is not there. It is the
	// column's one writer after creation: UpdateClient never writes it (#710 decision 4). A
	// transaction is required, as for GetClientByIDForUpdate.
	SetClientIdentifier(ctx context.Context, tx *sql.Tx, clientID int64, clientIdentifier string) (changed bool, err error)
	// SetClientPublic makes one client public and reports whether THIS call performed
	// the confidential-to-public transition, which is the write that removes the
	// client's obligation to authenticate and so the one that must revoke its
	// outstanding grants (see #245). True means this call made the change; false means
	// the client was already public and nothing was taken away.
	//
	// A transaction is required. The answer is established by the statements
	// themselves rather than by a read the caller compares against, because a read and
	// the write after it can straddle another writer's commit, and a classification
	// taken from the stale side leaves the grants alive.
	SetClientPublic(ctx context.Context, tx *sql.Tx, clientID int64) (bool, error)
	// SetClientAdministrativeScopesAllowed writes whether a client may request the administrative
	// authserver scopes. It is that column's one writer: UpdateClient never writes it (#499).
	SetClientAdministrativeScopesAllowed(ctx context.Context, tx *sql.Tx, clientID int64, allowed bool) error
	// SetClientTrustedFirstParty writes whether a client is opted in as a Trusted First-Party
	// client for Tier-2 Account API routes and (when confidential) the AlwaysOwed consent
	// exemption. UpdateClient never writes it (#1278).
	SetClientTrustedFirstParty(ctx context.Context, tx *sql.Tx, clientID int64, trusted bool) error
	// SetClientRememberConsent writes a client's Remember consent, and nothing else but updated_at.
	// UpdateClient never writes the column: only this, CreateClient and SetClientPublic's transition
	// do (#711 decision 5).
	SetClientRememberConsent(ctx context.Context, tx *sql.Tx, clientID int64, remember bool) error
	// SetClientBackchannelLogout writes a client's back-channel logout URI and whether it requires
	// the session identifier, and nothing else but updated_at. UpdateClient never writes either
	// column: only this and CreateClient do (#784 decisions 14 and 15).
	SetClientBackchannelLogout(ctx context.Context, tx *sql.Tx, clientID int64, uri string, sessionRequired bool) error
	// SetClientDPoPBoundAccessTokens writes whether a client requires DPoP for its token requests,
	// and nothing else but updated_at. UpdateClient never writes the column: only this and
	// CreateClient do (#42 decision 12).
	SetClientDPoPBoundAccessTokens(ctx context.Context, tx *sql.Tx, clientID int64, required bool) error
	// SetClientBrand gives a client a brand of its own, or with an empty brandID puts it back on the
	// default, and nothing else but updated_at. It takes (or reacquires) the settings row's lock
	// first, as the brand deletion that clears the column does, and answers ErrBrandNotFound, writing
	// nothing, for a brand that is not there; callers that lock or check the client ahead of it take
	// the settings row before the client and before any ordinary read (#1135 decision 12). It answers
	// whether it wrote: false for a client that already has that brand, or is not there. UpdateClient
	// never writes the column (#812 decision 1). A transaction is required, as for
	// AcquireSettingsRow.
	SetClientBrand(ctx context.Context, tx *sql.Tx, clientID int64, brandID sql.NullInt64) (changed bool, err error)
	// GetClientPageBrand answers the brand the pages of the client with this identifier are drawn
	// in: its own brand, or the default brand when it has none. It answers nil when there is no
	// such client, or when it has no brand of its own and there is no default (#812 decision 1).
	GetClientPageBrand(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Brand, error)
	// AcquireClientRow takes the client's row inside the caller's transaction and holds it
	// until that transaction ends, so a read taken afterwards cannot be invalidated by
	// another writer before the caller writes it back (see #245).
	//
	// It exists because a re-read is not atomic with the write that follows it. A caller
	// that reads a column to decide what to preserve, and then writes the whole row, can
	// have another transaction commit in the gap and will write the value it read before
	// that commit. Acquiring first makes the read happen under this transaction's own row
	// lock, which is the only thing that makes the pair atomic.
	//
	// A transaction is required: without one the statement autocommits and the row is
	// released before the read even runs.
	AcquireClientRow(ctx context.Context, tx *sql.Tx, clientID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	// GetClientByIDForUpdate reads the client as last committed and takes its row until the
	// transaction ends, writing nothing: a writer of the row, a rename among them, waits for that
	// transaction, and this read waits for a writer's. The initial password grant reads its client
	// so before it writes its first refresh token (#710 decision 5). A transaction is required.
	GetClientByIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	// GetClientByIDForShare reads the client as last committed and holds a shared lock on its row
	// until the transaction ends, writing nothing: a rename or a deletion of the client waits for
	// that transaction, and this read waits for theirs. On MySQL, PostgreSQL and SQL Server two such
	// readers do not wait for each other; SQLite's is a plain read, its pool's one connection running
	// one transaction at a time. Code issuance reads its client so before it inserts the code (#866).
	// A transaction is required.
	GetClientByIDForShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	// GetClientByIDForPolicyShare reads the client as last committed and holds a non-mutating
	// shared lock on its row until the transaction ends, blocking non-key client saves
	// (AcquireClientRow, UpdateClient) as well as renames and deletions on every multi-connection
	// engine (#1169 decision 7). Concurrent shared policy readers do not wait for each other;
	// SQLite's is a plain read on its single connection. A transaction is required.
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetAllClients(ctx context.Context, tx *sql.Tx) ([]record.Client, error)
	// DeleteClient deletes the client, its refresh tokens and, by cascade, every row referencing it,
	// and records its identifier as deleted, in one transaction (#676 decision 6).
	DeleteClient(ctx context.Context, tx *sql.Tx, clientID int64) error

	CreateAdminConsoleSecretRotation(ctx context.Context, tx *sql.Tx, rotation *record.AdminConsoleSecretRotation) error
	GetAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error)
	GetAdminConsoleSecretRotationByClientIDForUpdate(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error)
	DeleteAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) error
	RecordAdminConsoleSecretRotationUsage(ctx context.Context, tx *sql.Tx, rotationID int64, usedStaged bool, verifiedFreshAdminSignIn bool, at time.Time) (bool, error)
	// GetDeletedClientByClientIdentifier returns the latest deletion of a client with this
	// identifier, or nil when none was deleted. An empty identifier is an error.
	GetDeletedClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.DeletedClient, error)
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadPostLogoutRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadWebOrigins(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadPermissions(ctx context.Context, tx *sql.Tx, client *record.Client) error

	CreateUser(ctx context.Context, tx *sql.Tx, user *record.User) error
	UpdateUser(ctx context.Context, tx *sql.Tx, user *record.User) error
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	// GetUserByIDForUpdate reads the user as last committed and takes the row until the
	// transaction ends. Unlike GetUserByID it answers what committed while the caller waited on a
	// lock even after an earlier read in the same transaction, which on MySQL fixes the snapshot
	// every later consistent read answers from (#498). A transaction is required.
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUsersByIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) (map[int64]record.User, error)
	CountIdentifiers(ctx context.Context, tx *sql.Tx) (*record.IdentifierCounts, error)
	GetUserByUsername(ctx context.Context, tx *sql.Tx, username string) (*record.User, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error)
	// GetUserByForgotPasswordCodeHash finds the user holding an outstanding reset code,
	// by an unsalted SHA-256 of that code. This is what lets the reset link carry the
	// code and nothing else, so no email address travels in it (#112). An empty codeHash
	// returns (nil, nil) without querying: '' is the dormant value on every row with no
	// code outstanding, so a query would match one of them.
	GetUserByForgotPasswordCodeHash(ctx context.Context, tx *sql.Tx, codeHash string) (*record.User, error)
	SearchUsersPaginated(ctx context.Context, tx *sql.Tx, query string, page int, pageSize int) ([]record.User, int, error)
	DeleteUser(ctx context.Context, tx *sql.Tx, userID int64) error
	// AcquireUserRow takes the user's row inside the caller's transaction and holds it until
	// that transaction ends, the third of its kind beside AcquireUserSessionRow and
	// AcquireClientRow. A refresh rotation takes it first, and a credential change takes the same
	// row first through its write and IncrementUserAuthStateGeneration, so the two serialize and a
	// child token is never stamped from a parent a revocation has already moved past (#131). A
	// sign-in takes it first too, so one user's concurrent sign-ins take turns.
	//
	// It changes nothing and leaves updated_at alone, because the admin console shows that column as
	// "Last updated at" and a refresh is not an edit of the account. Inserting a row that references
	// the user does not wait for a transaction that holds the row only through this, except on MySQL.
	//
	// A user that is not there is not an error: there is nothing to hold, and the read that follows
	// decides whether the user exists.
	//
	// A transaction is required: without one the statement autocommits and the row is released
	// before the caller can use it.
	AcquireUserRow(ctx context.Context, tx *sql.Tx, userID int64) error
	// IncrementUserAuthStateGeneration advances the user's authentication generation
	// and returns the new value. Separate from UpdateUser because the column is tagged
	// dont-update: credential handlers used to write the whole user back, so an ordinary
	// update would have let a stale model regress the boundary (#106). None does now, and
	// golangci-lint's forbidigo holds it, but fixtures still seed through UpdateUser (#471).
	//
	// tx is REQUIRED and a nil transaction is rejected. The increment and the read-back
	// cannot be one statement portably across the four engines, so outside a
	// transaction a concurrent increment can land between them and this caller would
	// return the other caller's generation.
	IncrementUserAuthStateGeneration(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	// IncrementUserLevel2Generation advances the user's level-2 configuration generation
	// (otp_config_generation) and returns the new value. Called at every site that establishes or
	// removes a level-2 credential, inside the same transaction as the write that changed it, so
	// there is no state in which the credential has changed and no session knows (#242, #1109
	// decision 6). Separate from UpdateUser because the column is tagged dont-update, for the
	// reason IncrementUserAuthStateGeneration gives.
	//
	// tx is REQUIRED and a nil transaction is rejected, as above and for the same
	// reason. The browser enrollment caller needs the returned value: it captured the
	// pre-enrollment generation at /auth/level2 and would otherwise promote that stale
	// value at /auth/completed, leaving a session that just enrolled and verified owing
	// another prompt at once. Computing the successor in Go instead is what the
	// read-back exists to refuse.
	IncrementUserLevel2Generation(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	// SetUserPasswordHash writes a password hash and clears any outstanding
	// forgot-password code in the same statement. Narrow rather than a full-row
	// update, so a concurrent admin disable cannot be undone by it (#106).
	SetUserPasswordHash(ctx context.Context, tx *sql.Tx, userID int64, passwordHash string) error
	// SetUserProfile writes the user's profile columns (username, the username_key derived from it,
	// the four names, website, gender, birth date, the zone's country and zone, and locale) from
	// user, the page language too when withPageLanguage is set, and updated_at, and no other
	// column; it sets
	// user.UpdatedAt to what it stored. A save whose request left the optional page language
	// out passes false, so the column keeps what the row holds then (#631 decision 8). SetUserAddress
	// does the same for the six address columns, and SetUserPhone for the phone's country,
	// calling code, number and verified flag. Each is an unconditional write shared by the
	// self-service and the administrator's save of its group, so the last save of a group wins;
	// narrow rather than a full-row update of the user the request read, so neither save can
	// undo a concurrent disable, password change or OTP change (#471).
	SetUserProfile(ctx context.Context, tx *sql.Tx, user *record.User, withPageLanguage bool) error
	SetUserAddress(ctx context.Context, tx *sql.Tx, user *record.User) error
	SetUserPhone(ctx context.Context, tx *sql.Tx, user *record.User) error
	// TryStorePendingEmailChange stores a pending self-service email change, its sealed
	// verification code ciphertext and issued-at timestamp, only while the account still holds
	// fromEmail, fromVerified, fromPasswordHash, fromPendingEmail and fromCodeEncrypted, and
	// reports whether it did along with the persisted updated_at timestamp. Matching
	// fromPasswordHash prevents a request that verified a pre-reset password from storing a
	// pending change after a password reset completed (#947 decisions 1 and 14). Narrow rather
	// than writing back the loaded user row, and conditional so of concurrent requests from one
	// read exactly one takes effect; there is no cooldown in the predicate because asking mails a
	// code at once and restarts the cooldown (#947 decisions 3, 7 and 13). Leaves email,
	// email_verified and any outstanding reset code untouched.
	TryStorePendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string,
		fromVerified bool, fromPasswordHash string, fromPendingEmail sql.NullString, fromCodeEncrypted []byte,
		pendingEmail string, codeEncrypted []byte, issuedAt time.Time) (bool, time.Time, error)
	// SetUserEmail writes the administrator's email change: the address and verified flag from
	// user, a cleared pending email change, verification code and issued-at, a reset code cleared
	// when the row held another address, and updated_at, and no other column; it sets
	// user.UpdatedAt to what it stored. Unconditional, so the last change wins; narrow rather
	// than a full-row update, so it cannot undo a concurrent disable, password change or OTP
	// change. A taken address is ErrUniqueViolation (#471, #947 decision 3).
	SetUserEmail(ctx context.Context, tx *sql.Tx, user *record.User) error
	// TryIssueEmailVerificationCode stores the code the administrator generates, encrypted,
	// issued at issuedAt, unverifies the address, and removes any pending email change, only
	// while the account still holds email, the address the request read and reports, and reports
	// whether it did (#471, #947 decision 3).
	TryIssueEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		issuedAt time.Time) (bool, error)
	// TryStoreEmailVerificationCode stores a verification code, encrypted, issued at
	// issuedAt, only while the account still holds email, unverified, no code was
	// issued after issuedNotAfter, and no live pending email change to a different address is
	// active (removing any lapsed or equal-address pending_email in the same write so the fresh
	// date never revives it), and reports whether it did. It is the resend cooldown as one
	// conditional write: of concurrent sends exactly one claims the code and mails it, where a
	// read then a write let every one of them pass the check (#404, #947 decisions 3, 4 and 13).
	TryStoreEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		issuedAt time.Time, issuedNotAfter time.Time) (bool, error)
	// TryStorePendingEmailVerificationCode stores a freshly issued sealed verification code
	// and issued-at timestamp for an active pending email change, only while the account still
	// holds email with pendingEmail, its latest code has not lapsed
	// (email_verification_code_issued_at >= PendingEmailChangeLapsedBefore(issuedAt)), and no
	// code was issued after issuedNotAfter, and reports whether it did (#947 decisions 3, 4,
	// 5 and 13).
	TryStorePendingEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string,
		pendingEmail string, codeEncrypted []byte, issuedAt time.Time, issuedNotAfter time.Time) (bool, error)
	// TryVerifyUserEmail marks a user's address verified, clears the code and retires any
	// redundant pending_email equal to email, only while the account still holds email,
	// unverified, with codeEncrypted still the pending code, which is the ciphertext the caller
	// compared; the issued-at stays for the resend cooldown. It reports whether it did along with
	// the persisted updated_at timestamp. Narrow rather than writing back the row the request
	// loaded, which could undo a concurrent admin disable or email change (#404, #947).
	TryVerifyUserEmail(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte) (bool, time.Time, error)
	// TryConfirmPendingEmailChange moves a user from fromEmail to pendingEmail, marks the new
	// address verified, clears pending_email, the verification code and any outstanding reset
	// code in the same statement, and writes no other column; the verification code's
	// issued-at stays for the resend cooldown. It matches only while the row still holds
	// fromEmail, fromVerified, pendingEmail and codeEncrypted, and reports whether it did along
	// with the persisted updated_at timestamp. A taken address arrives as ErrUniqueViolation
	// (#947 decisions 1, 3, 5, 6, 8 and 13).
	TryConfirmPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, fromEmail string,
		fromVerified bool, pendingEmail string, codeEncrypted []byte) (bool, time.Time, error)
	// TryDropPendingEmailChange clears pending_email and the verification code, only while the
	// row still holds pendingEmail and codeEncrypted, leaving email, email_verified,
	// email_verification_code_issued_at and any outstanding reset code untouched, and reports
	// whether it did. Used when confirming a pending change loses to ErrUniqueViolation so a
	// change asked for in between stays (#947 decision 6).
	TryDropPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, pendingEmail string,
		codeEncrypted []byte) (bool, error)
	// TryCancelPendingEmailChange clears pending_email and the verification code, only while the
	// row still holds email, pendingEmail, codeEncrypted (or NULL when empty), and a live
	// issued-at timestamp (email_verification_code_issued_at >= lapsedBefore), leaving email,
	// email_verified, email_verification_code_issued_at and any outstanding reset code untouched,
	// and reports whether it did along with the persisted updated_at timestamp (#947 decisions 3,
	// 4, 5 and 9).
	TryCancelPendingEmailChange(ctx context.Context, tx *sql.Tx, userID int64, email string,
		pendingEmail string, codeEncrypted []byte, lapsedBefore time.Time) (bool, time.Time, error)
	// ClearLapsedPendingEmailChanges clears pending_email and email_verification_code_encrypted
	// on every user row that holds a pending email change whose latest code was issued before
	// lapsedBefore or has no issued-at timestamp. A pending change issued exactly at lapsedBefore
	// is kept, matching record.User.ActivePendingEmail (#947 decisions 3 and 4).
	ClearLapsedPendingEmailChanges(ctx context.Context, tx *sql.Tx, lapsedBefore time.Time) error
	// TryConsumeForgotPasswordCode writes a password hash, claims the outstanding reset
	// code, marks the address verified, since redeeming a link sent to it proves it, and clears
	// any pending email change and verification code in one conditional UPDATE, reporting whether
	// this call is the one that made the transition (#112, #404, #947 decision 14). Compare-and-set
	// for the same reason MarkCodeAsUsed is: a read-then-unconditional-write lets two concurrent
	// requests both believe they completed the reset.
	//
	// Separate from SetUserPasswordHash rather than a fourth parameter on it, because
	// its callers (the administrator's password change, the account password change, `recover`) hold
	// no outstanding code and would have to pass a meaningless predicate. An empty codeHash
	// or a zero userID is an error rather than a false: '' is the dormant value on every
	// row with no code outstanding, so an empty predicate would claim one of them (#112).
	// It claims nothing on a disabled account, so a reset never sets a password there (#404).
	TryConsumeForgotPasswordCode(ctx context.Context, tx *sql.Tx, userID int64, codeHash string, passwordHash string) (bool, error)
	// TryStoreForgotPasswordCode stores a reset code on a user, its encrypted form, its
	// hash and when it was issued, only while the account is still enabled, its address
	// is still verified and still the one given, and reports whether it did. Narrow and
	// conditional rather than a full-row update of the user the request loaded, so a
	// concurrent admin disable is neither undone by it nor followed by a mail (#404).
	TryStoreForgotPasswordCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		codeHash string, issuedAt time.Time) (bool, error)
	// TrySetUserEnabled flips enabled from expected to desired, reporting whether this
	// call made the transition. Compare-and-set for the same reason MarkCodeAsUsed is.
	// The disable direction's return gates the revocation sweep (#106).
	TrySetUserEnabled(ctx context.Context, tx *sql.Tx, userID int64, expected bool, desired bool) (bool, error)
	// TryConsumeUserOTPStep records step as the user's most recently consumed TOTP
	// time step, only if it is strictly newer than what is stored, and reports whether
	// this call made the transition. Compare-and-set for the same reason MarkCodeAsUsed
	// is: accepting a code and recording it as used must not be separable, or two
	// concurrent submissions of one code both pass (#111). The enrolment claim: it names
	// no authenticator state, because it runs while otp_enabled is still off and the
	// establish that follows is the compare-and-set on the authenticator (#471). False
	// means no row transitioned, which is a replay in all but a rare interleaving, never
	// specifically proof of one.
	TryConsumeUserOTPStep(ctx context.Context, tx *sql.Tx, userID int64, step int64) (bool, error)
	// TryConsumeEnrolledUserOTPStep is the verification claim: TryConsumeUserOTPStep's
	// claim, matching only while otp_enabled is on at expectedGeneration, the
	// otp_config_generation read with the secret the passcode was checked against. A
	// passcode checked against an authenticator removed, or removed and replaced, under
	// the request is refused rather than asserting otp for one that no longer exists
	// (#111, #144, #471). False carries the same imprecision as TryConsumeUserOTPStep's.
	//
	// The same statement also returns otp_consecutive_failures to 0, and refuses while
	// that count stands at record.OTPConsecutiveFailureLimit: a success disregards the
	// attempts before it, and an authenticator at the limit is disabled until it is
	// rebound (NIST SP 800-63B section 3.2.2, #489). Clearing beside the claim is what
	// keeps the two from being separable -- the verification that succeeded is the one
	// that moved the count -- and holding the limit in the predicate is what makes the
	// disable answer the row rather than the caller's snapshot of it.
	TryConsumeEnrolledUserOTPStep(ctx context.Context, tx *sql.Tx, userID int64, step int64,
		expectedGeneration int64) (bool, error)
	// ResetUserOTPStep returns the consumed-step marker to 0. Called when OTP is
	// disabled: the marker belongs to the enrolled authenticator, and it is the only
	// remedy if a clock jump strands the marker in the future (#111).
	ResetUserOTPStep(ctx context.Context, tx *sql.Tx, userID int64) error
	// IncrementUserOTPConsecutiveFailures advances the count of consecutive failed
	// attempts against the user's enrolled authenticator by one, stopping at
	// record.OTPConsecutiveFailureLimit, where the authenticator is disabled until it is
	// rebound (NIST SP 800-63B section 3.2.2, #489). Called by otpcredential.VerifyStored
	// on every failed attempt, the verification whose refusal moved the count: a wrong
	// code and a replayed one both count, as the otp rate tier already charges both.
	// Beyond the limit the statement matches no row, so grinding a disabled authenticator
	// writes nothing. Bound to the authenticator the code was checked against: it matches
	// only while OTP is on at expectedGeneration, so a refusal in flight across a removal
	// or a replacement charges nothing to the replacement. True means this call moved the
	// count to the limit, which exactly one call can, so the disable is audited once.
	IncrementUserOTPConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64,
		expectedGeneration int64) (bool, error)
	// ClearUserOTPConsecutiveFailures returns the consecutive-failure count to 0. Called
	// inside the same transaction as the write that binds a fresh authenticator
	// (otpcredential.Establish), because rebinding is the one path back from the limit,
	// and a count left standing would refuse the very enrolment that exists to clear it
	// (#489).
	ClearUserOTPConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error
	// TryInstallPendingOTPEnrollment records a TOTP enrollment the server has just
	// issued, only if the user has no live one and no authenticator already, and
	// reports whether this call installed it. Compare-and-set is what makes the
	// issuing endpoint idempotent: concurrent requests all find nothing pending,
	// exactly one wins, and the losers answer with the winner's seed rather than
	// handing out a second QR code that invalidates the one already scanned. An
	// existing value counts as replaceable when it is absent or was issued before
	// staleBefore, which keeps the lifetime itself in the handler (#247).
	TryInstallPendingOTPEnrollment(ctx context.Context, tx *sql.Tx, userID int64, secretEncrypted []byte,
		issuedAt time.Time, staleBefore time.Time) (bool, error)
	// TryEstablishUserOTP installs an authenticator: it stores the encrypted seed and turns
	// otp_enabled on, and writes no other column but updated_at, only while OTP is still off at
	// expectedGeneration, the otp_config_generation the request read. It reports whether it did,
	// so of two enrolments from one read exactly one lands, and an enrolment read before an
	// enable and a disable landed in between is refused rather than installed over them. Narrow
	// rather than a full-row update, so it cannot undo a concurrent disable or password change
	// (#144, #471).
	TryEstablishUserOTP(ctx context.Context, tx *sql.Tx, userID int64, expectedGeneration int64,
		secretEncrypted []byte) (bool, error)
	// TryRemoveUserOTP removes an authenticator: it clears the seed and turns otp_enabled off,
	// and writes no other column but updated_at, only while OTP is still on at
	// expectedGeneration, the otp_config_generation the request read. It reports whether it did,
	// so a removal read before the authenticator was replaced does not remove the replacement
	// (#471).
	TryRemoveUserOTP(ctx context.Context, tx *sql.Tx, userID int64, expectedGeneration int64) (bool, error)
	// ClearPendingOTPEnrollment returns the pending enrollment pair to NULL. Called
	// inside the transaction that establishes the authenticator, so no committed
	// state has OTP enabled with a live pending seed still installed (#247).
	ClearPendingOTPEnrollment(ctx context.Context, tx *sql.Tx, userID int64) error
	// ReplaceUserRecoveryCodes makes codeHashes the user's set of recovery codes, each unused: it
	// deletes every code the user had, used or not, and inserts one row per hash. tx is required,
	// so the old set goes only if the whole new one lands. The hashes are the codes' SHA-256 in
	// lowercase hex; the data tier never sees a code (#257 decisions 2 and 3).
	ReplaceUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, codeHashes []string) error
	// DeleteUserRecoveryCodes reports whether the account had a set, including spent codes.
	DeleteUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	CountUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
	// IncrementUserRecoveryCodeConsecutiveFailures reports only the transition to lockout.
	IncrementUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	ClearUserRecoveryCodeConsecutiveFailures(ctx context.Context, tx *sql.Tx, userID int64) error
	// TryUseUserRecoveryCode marks the user's code with the hash codeHash used, only while it is
	// unused, and reports whether this call did: one conditional write, so of two submissions of
	// one code exactly one is accepted. False means the user's set holds no such unused code: a
	// wrong code, one of a replaced set, or one already used (#257 decision 3).
	TryUseUserRecoveryCode(ctx context.Context, tx *sql.Tx, userID int64, codeHash string) (bool, error)
	// UserRecoveryCodeExists reports whether the user's set holds a code with the hash codeHash,
	// used or not. After a refused claim, true means the code is a used one of the current set,
	// which the sign-in audits as a replay (#257 decision 10).
	UserRecoveryCodeExists(ctx context.Context, tx *sql.Tx, userID int64, codeHash string) (bool, error)
	// CountUnusedUserRecoveryCodes is how many of the user's recovery codes are unused.
	CountUnusedUserRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64) (int, error)
	UserLoadGroups(ctx context.Context, tx *sql.Tx, user *record.User) error
	UsersLoadGroups(ctx context.Context, tx *sql.Tx, users []record.User) error
	UserLoadPermissions(ctx context.Context, tx *sql.Tx, user *record.User) error
	UsersLoadPermissions(ctx context.Context, tx *sql.Tx, users []record.User) error
	UserLoadAttributes(ctx context.Context, tx *sql.Tx, user *record.User) error

	CreateCode(ctx context.Context, tx *sql.Tx, code *record.Code) error
	UpdateCode(ctx context.Context, tx *sql.Tx, code *record.Code) error
	// MarkCodeAsUsed atomically flips a code from unused to used and reports
	// whether this call is the one that made the transition. It is the guard
	// against double-spending a single authorization code (see #77). A revoked
	// code is never claimable, which is what stops a redemption that validated
	// just before its session was terminated (see #129). False means no row
	// transitioned, whether used, revoked or missing, and never specifically
	// reuse: that is the validator's finding, not this one's.
	MarkCodeAsUsed(ctx context.Context, tx *sql.Tx, codeID int64) (bool, error)
	// RevokeCodesBySessionIdentifier marks every not-yet-revoked code of one session
	// revoked and reports how many rows it transitioned. Ending a session durably
	// cuts off the grants that session authorized, and marking the code reaches
	// every refresh token descended from it, present and future, because a rotated
	// child inherits its parent's code_id (see #129).
	RevokeCodesBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (int64, error)
	// RevokeCodesByClientID marks every not-yet-revoked code of one client revoked and
	// reports how many rows it transitioned. It is the durable half of flipping a
	// client from confidential to public: marking the code reaches every refresh token
	// descended from it, present and future, because a rotated child inherits its
	// parent's code_id, so a token inserted after this statement committed is born
	// already rejected. The count is what this call transitioned and not what the
	// client has, so a second flip reports 0 (see #245).
	RevokeCodesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (int64, error)
	// RevokeUnusedCodesByUserIDAndClientID marks every unused, not-yet-revoked code one
	// user holds with one client revoked and reports how many rows it transitioned. A
	// consent withdrawal marks them, so a code issued before it cannot be redeemed after
	// it for a grant the withdrawal's sweep never saw. Used codes are left alone: their
	// grants are the refresh tokens the same withdrawal sweeps (see #622).
	RevokeUnusedCodesByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (int64, error)
	// RevokeUnusedCodesBySessionIdentifierAndClientID marks every unused, not-yet-revoked code
	// one client holds from one session revoked and reports how many rows it transitioned. A
	// sign-out with a confirmed id_token_hint marks the departing client's, so a code issued
	// before it cannot start a grant on the session after it. Used codes are left alone: their
	// grants are the refresh tokens the same sign-out sweeps, and an offline one among them must
	// survive (see #135 decision 9).
	RevokeUnusedCodesBySessionIdentifierAndClientID(ctx context.Context, tx *sql.Tx, sessionIdentifier string, clientID int64) (int64, error)
	GetCodeByID(ctx context.Context, tx *sql.Tx, codeID int64) (*record.Code, error)
	GetCodeByCodeHash(ctx context.Context, tx *sql.Tx, codeHash string, used bool) (*record.Code, error)
	DeleteCode(ctx context.Context, tx *sql.Tx, codeID int64) error
	CodeLoadClient(ctx context.Context, tx *sql.Tx, code *record.Code) error
	CodeLoadUser(ctx context.Context, tx *sql.Tx, code *record.Code) error
	// DeleteCodesWithoutRefreshTokens reaps every code created before createdBefore
	// that no refresh token references: redeemed without a refresh token following,
	// revoked while still unredeemed (#129), or never redeemed at all (#436). The
	// reference test is null-safe, so a ROPC refresh token's NULL code_id stops
	// nothing (#130).
	//
	// createdBefore is a required grace cutoff. Without it the sweep races the token
	// endpoint, which marks a code used and only then inserts the refresh token that
	// references it, so a code mid-redemption matches and its deletion fails the
	// insert with a foreign key violation. Past the 60 second code lifetime no code
	// can gain a refresh token, so a cutoff comfortably beyond 60 seconds is safe.
	//
	// A code any refresh token still references is deliberately out of reach, revoked
	// or not, because that marker is what rejects the token.
	DeleteCodesWithoutRefreshTokens(ctx context.Context, tx *sql.Tx, createdBefore time.Time) error

	CreateResource(ctx context.Context, tx *sql.Tx, resource *record.Resource) error
	UpdateResource(ctx context.Context, tx *sql.Tx, resource *record.Resource) error
	GetResourceByID(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	// GetResourceByIDForUpdate reads the resource as last committed and takes its row until the
	// caller's transaction ends, without writing it (#1202 decision 6). tx is required.
	GetResourceByIDForUpdate(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	GetResourcesByIDs(ctx context.Context, tx *sql.Tx, resourceIDs []int64) ([]record.Resource, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
	GetAllResources(ctx context.Context, tx *sql.Tx) ([]record.Resource, error)
	// GetIdentifiersSharedByClientsAndResources answers every string that is both a client's
	// identifier and a resource's, compared exactly, in order. The admin API refuses a new one
	// (#151), so what it answers was stored before that check, or by two overlapping writes, one
	// per table, which the check cannot see; the startup warning reads it.
	GetIdentifiersSharedByClientsAndResources(ctx context.Context, tx *sql.Tx) ([]string, error)
	DeleteResource(ctx context.Context, tx *sql.Tx, resourceID int64) error

	CreatePermission(ctx context.Context, tx *sql.Tx, permission *record.Permission) error
	UpdatePermission(ctx context.Context, tx *sql.Tx, permission *record.Permission) error
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetPermissionsByIDs(ctx context.Context, tx *sql.Tx, permissionIDs []int64) ([]record.Permission, error)
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
	DeletePermission(ctx context.Context, tx *sql.Tx, permissionID int64) error
	PermissionsLoadResources(ctx context.Context, tx *sql.Tx, permissions []record.Permission) error
	// AcquireManagePermissionRow takes the authserver resource's manage permission row inside the
	// caller's transaction, holds it until that transaction ends, and answers that permission's
	// id. It is the one row every write that can remove the last holder of authserver:manage takes
	// first, so two such removals serialize and the second decides, from rows it reads after the
	// wait, what the first committed (#402 decision 11).
	//
	// A database with no manage permission is an error rather than an acquisition of nothing,
	// because a guard behind a lock that holds nothing would count without serializing anything.
	//
	// A transaction is required: without one the statement autocommits and the row is released
	// before the caller can count under it.
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	// AcquireManagePermissionRowForShare takes a shared lock on the authserver resource's manage
	// permission row inside the caller's transaction, holds it until that transaction ends, and
	// answers that permission's id. Account creation takes it as its transaction's first statement
	// so concurrent sign-ups can overlap while waiting for and blocking exclusive holders
	// (new-user default saves and role or group deletions) (#1122 decision 5).
	//
	// A database with no manage permission is an error rather than an acquisition of nothing. A
	// transaction is required.
	AcquireManagePermissionRowForShare(ctx context.Context, tx *sql.Tx) (int64, error)
	// GetAllPermissionRenames answers every permission rename recorded by an upgrade, in id order,
	// with RenamedAt in UTC (#1126 decision 16).
	GetAllPermissionRenames(ctx context.Context, tx *sql.Tx) ([]record.PermissionRename, error)
	// GetPermissionRenamesByOldIdentifiers answers every permission rename whose
	// old_permission_identifier matches one of oldIdentifiers exactly (case-sensitive, no
	// trailing-space folding), in id order, with RenamedAt in UTC (#1126 decision 16). An empty
	// list returns (nil, nil) without querying.
	GetPermissionRenamesByOldIdentifiers(ctx context.Context, tx *sql.Tx, oldIdentifiers []string) ([]record.PermissionRename, error)

	CreateKeyPair(ctx context.Context, tx *sql.Tx, keyPair *record.KeyPair) error
	UpdateKeyPair(ctx context.Context, tx *sql.Tx, keyPair *record.KeyPair) error
	// UpdateKeyPairState moves one key from an expected state to a new one, and reports
	// whether this call is the one that made the transition. Compare-and-set for the same
	// reason MarkCodeAsUsed is: a read-then-unconditional-write lets two concurrent
	// rotations both act on the snapshot they read, and the loser then destroys the key
	// the winner had just demoted for the grace period rotation exists to provide (#251).
	//
	// A false return means no row transitioned, so the caller lost a race or the row is
	// gone. It is not an error.
	UpdateKeyPairState(ctx context.Context, tx *sql.Tx, keyPairID int64, fromState string, toState string) (bool, error)
	GetKeyPairByID(ctx context.Context, tx *sql.Tx, keyPairID int64) (*record.KeyPair, error)
	GetAllSigningKeys(ctx context.Context, tx *sql.Tx) ([]record.KeyPair, error)
	// GetCurrentSigningKey returns an error when no key is in the current state, rather
	// than the (nil, nil) this codebase returns for a lookup that may legitimately miss.
	// The current signing key is a singleton the server cannot run without: every caller
	// dereferences the result to read key material, so (nil, nil) is a nil-pointer panic
	// at each of them and one more at every call site added later. Narrowing the contract
	// here is what makes all of them correct at once, as IncrementUserAuthStateGeneration
	// rejects a nil transaction rather than tolerating it (#251).
	GetCurrentSigningKey(ctx context.Context, tx *sql.Tx) (*record.KeyPair, error)
	DeleteKeyPair(ctx context.Context, tx *sql.Tx, keyPairID int64) error

	CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error
	GetRedirectURIByID(ctx context.Context, tx *sql.Tx, redirectURIID int64) (*record.RedirectURI, error)
	GetRedirectURIsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.RedirectURI, error)
	DeleteRedirectURI(ctx context.Context, tx *sql.Tx, redirectURIID int64) error

	CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error
	GetPostLogoutRedirectURIsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.PostLogoutRedirectURI, error)
	// GetClientsByPostLogoutRedirectURI answers the clients whose sign-out redirect URIs hold uri,
	// matched exactly on every engine, each client once (#147 decision 10).
	GetClientsByPostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, uri string) ([]record.Client, error)
	DeletePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURIID int64) error

	CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error
	GetAccountReturnURIsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.AccountReturnURI, error)
	DeleteAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURIID int64) error

	CreateWebOrigin(ctx context.Context, tx *sql.Tx, webOrigin *record.WebOrigin) error
	GetWebOriginByID(ctx context.Context, tx *sql.Tx, webOriginID int64) (*record.WebOrigin, error)
	GetAllWebOrigins(ctx context.Context, tx *sql.Tx) ([]record.WebOrigin, error)
	GetWebOriginsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.WebOrigin, error)
	WebOriginExists(ctx context.Context, tx *sql.Tx, origin string) (bool, error)
	DeleteWebOrigin(ctx context.Context, tx *sql.Tx, webOriginID int64) error

	CreateSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error
	// CreateInitialSettings writes a deployment's one settings row at the id IsEmpty and every
	// reader ask for, whatever the engine's counter would hand out, inside the transaction it is
	// given and never outside one: the first seed's settings row (#424 decision 14).
	CreateInitialSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error
	UpdateSettings(ctx context.Context, tx *sql.Tx, settings *record.Settings) error
	// AcquireSettingsRow takes the settings row inside the caller's transaction and holds it until
	// that transaction ends, as AcquireClientRow does a client's. Each settings section's save
	// takes it, reads the row again on the transaction and writes its own section onto what it
	// read, so a save of another section committed meanwhile is not written back over (#407).
	//
	// A transaction is required: without one the statement autocommits and the row is released
	// before the read even runs.
	AcquireSettingsRow(ctx context.Context, tx *sql.Tx, settingsID int64) error
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	// GetSettingsByIDForShare reads the settings row as last committed and holds a non-mutating
	// shared lock on it for the rest of the caller's transaction (#1169 decision 7). Writers
	// (AcquireSettingsRow, UpdateSettings) wait for this transaction to end, and this read waits
	// for theirs and answers what they committed, without touching settings.updated_at or
	// serializing concurrent shared readers on multi-connection engines (including SQL Server with
	// READ_COMMITTED_SNAPSHOT on). On SQLite, whose statement is a plain read, the pool's single
	// connection runs one transaction at a time. A transaction is required.
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	// TryClaimCleanupRun atomically claims the next background cleanup run via a
	// conditional update on settings.last_cleanup_at, and reports whether this
	// caller won it. claimableBefore is the cutoff (pass now minus the interval).
	// This is what keeps the cleanup single-flight across instances and puts the
	// schedule on the wall clock instead of one process's uptime.
	TryClaimCleanupRun(ctx context.Context, tx *sql.Tx, now time.Time, claimableBefore time.Time) (bool, error)

	// New-user default roles and groups (#1122 decisions 3 and 8).
	CreateNewUserDefaultRole(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultRole) error
	GetNewUserDefaultRolesBySettingsID(ctx context.Context, tx *sql.Tx, settingsID int64) ([]record.NewUserDefaultRole, error)
	DeleteNewUserDefaultRole(ctx context.Context, tx *sql.Tx, id int64) error
	CreateNewUserDefaultGroup(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultGroup) error
	GetNewUserDefaultGroupsBySettingsID(ctx context.Context, tx *sql.Tx, settingsID int64) ([]record.NewUserDefaultGroup, error)
	DeleteNewUserDefaultGroup(ctx context.Context, tx *sql.Tx, id int64) error
	// GetNewUserDefaults reads both default sets and their live target identifiers sorted by
	// identifier ascending (#1122 decision 8). Callers that need a coherent pair against concurrent
	// saves on locking READ COMMITTED engines (such as SQL Server) run it inside a transaction
	// after AcquireManagePermissionRowForShare.
	GetNewUserDefaults(ctx context.Context, tx *sql.Tx, settingsID int64) (record.NewUserDefaults, error)
	// IsGroupInNewUserDefaults reports whether groupID is currently selected in new_user_default_groups (#1122 decision 10).
	IsGroupInNewUserDefaults(ctx context.Context, tx *sql.Tx, groupID int64) (bool, error)
	// IsRoleInNewUserDefaults reports whether roleID is currently selected in new_user_default_roles
	// or held by any group selected in new_user_default_groups (#1122 decision 10).
	IsRoleInNewUserDefaults(ctx context.Context, tx *sql.Tx, roleID int64) (bool, error)
	// ApplyNewUserDefaults inserts the live default roles and group memberships for userID inside
	// tx, joining each default table to its surviving targets so a concurrent deletion omits a
	// target cleanly, and returns the committed direct roles and groups sorted by identifier
	// ascending (breaking ties by ID) (#1122 decisions 4, 5 and 6). Requires a non-nil tx and
	// non-zero userID.
	ApplyNewUserDefaults(ctx context.Context, tx *sql.Tx, userID int64) (record.NewUserDefaults, error)

	// Brands (#810). A brand is a name, an appearance, a theme, a kit (#813), its support contact
	// and footer links, its palette and its custom CSS; one is the default,
	// the brand the settings row's DefaultBrandID points at. CreateBrand and UpdateBrand refuse a
	// name another brand holds with ErrUniqueViolation, and the engine refuses a slot naming no
	// brand asset with its foreign key.
	CreateBrand(ctx context.Context, tx *sql.Tx, brand *record.Brand) error
	// UpdateBrand writes the whole brand but its created_at: its name, appearance and theme, its
	// kit and slots, its support contact and footer links, its palette and its custom CSS. An asset
	// a slot named before and names no longer
	// is left as it is, unattached unless another slot names it.
	UpdateBrand(ctx context.Context, tx *sql.Tx, brand *record.Brand) error
	GetBrandByID(ctx context.Context, tx *sql.Tx, brandID int64) (*record.Brand, error)
	// GetBrandByIDForUpdate reads the brand as last committed and takes its row until the
	// transaction ends, without writing it. A transaction is required: an autocommitted statement
	// releases the row before the caller decides on it.
	GetBrandByIDForUpdate(ctx context.Context, tx *sql.Tx, brandID int64) (*record.Brand, error)
	// GetAllBrands answers every brand, in id order.
	GetAllBrands(ctx context.Context, tx *sql.Tx) ([]record.Brand, error)
	// GetDefaultBrand answers the brand the settings row points at, or nil when there is no
	// settings row or its pointer is empty.
	GetDefaultBrand(ctx context.Context, tx *sql.Tx) (*record.Brand, error)
	// MakeBrandDefault moves the settings row's pointer to brandID under the settings row's lock,
	// and answers the brand it pointed at before, 0 when it was empty. It answers brandID itself,
	// writing nothing, when that brand already is the default, and ErrBrandNotFound, writing
	// nothing, when there is no such brand. A transaction is required, as for AcquireSettingsRow.
	MakeBrandDefault(ctx context.Context, tx *sql.Tx, brandID int64) (previousDefaultBrandID int64, err error)
	// DeleteBrand deletes a brand, reading the default under the settings row's lock: it answers
	// ErrDefaultBrandNotDeletable for the default brand and ErrBrandNotFound for a brand that is not
	// there, deleting nothing. Under that lock it first puts every client given the brand back on
	// the default, and answers how many it moved (#812 decision 1). A transaction is required, as
	// for AcquireSettingsRow.
	DeleteBrand(ctx context.Context, tx *sql.Tx, brandID int64) (movedClients int, err error)
	// CountClientsPerBrand answers, by brand id, how many clients are drawn in each brand: those
	// given it and, for the default brand, those with no brand of their own, so the counts add up
	// to every client while there is a default. A brand no client is drawn in is absent (#812
	// decision 3).
	CountClientsPerBrand(ctx context.Context, tx *sql.Tx) (map[int64]int, error)

	// Brand assets (#813 decision 2): the files of the brands' kits, each stored once and never
	// changed. CreateBrandAsset stamps created_at and answers the new id on the record.
	CreateBrandAsset(ctx context.Context, tx *sql.Tx, asset *record.BrandAsset) error
	// GetBrandAssetByID answers the asset with its bytes, or nil when there is no such asset.
	GetBrandAssetByID(ctx context.Context, tx *sql.Tx, assetID int64) (*record.BrandAsset, error)
	// GetBrandAssetsByIDs answers the assets of the ids that name one, without their bytes
	// (Content is nil), in no particular order; an id naming none is left out.
	GetBrandAssetsByIDs(ctx context.Context, tx *sql.Tx, assetIDs []int64) ([]record.BrandAsset, error)
	// DeleteUnattachedBrandAssets deletes every asset no brand's slot names that was created before
	// createdBefore, and answers how many. It is the only thing that deletes an asset.
	DeleteUnattachedBrandAssets(ctx context.Context, tx *sql.Tx, createdBefore time.Time) (int, error)

	CreateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error
	UpdateUserPermission(ctx context.Context, tx *sql.Tx, userPermission *record.UserPermission) error
	GetUserPermissionByID(ctx context.Context, tx *sql.Tx, userPermissionID int64) (*record.UserPermission, error)
	GetUsersByPermissionIDPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.User, int, error)
	GetUserPermissionByUserIDAndPermissionID(ctx context.Context, tx *sql.Tx, userID, permissionID int64) (*record.UserPermission, error)
	GetUserPermissionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserPermission, error)
	GetUserPermissionsByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserPermission, error)
	DeleteUserPermission(ctx context.Context, tx *sql.Tx, userPermissionID int64) error
	// CountEnabledUsersHoldingPermission counts the enabled users holding the permission, directly,
	// through any of their roles, or through any of their groups (the groups' own permissions or
	// the groups' roles), each once. Read on tx, it counts what the transaction itself has written.
	// It is what the last-administrator guard counts, under AcquireManagePermissionRow, before and
	// after a write that can remove a holder of authserver:manage (#402 decision 10, #1116 decision 7).
	CountEnabledUsersHoldingPermission(ctx context.Context, tx *sql.Tx, permissionID int64) (int, error)
	// GetUserPermissionScopes returns the distinct permission scopes (resource:permission) userID
	// holds across all resources, directly, through any of their roles, or through any of their
	// groups (the groups' own permissions or the groups' roles), in one indexed read. Read on tx,
	// it sees what the transaction itself has written (#969 decision 5, #1116 decision 7).
	GetUserPermissionScopes(ctx context.Context, tx *sql.Tx, userID int64) ([]string, error)
	// GetUserEffectivePermissionsPaginated returns one page of the distinct permissions userID
	// holds directly, through any of their roles, or through any of their groups (the groups' own
	// permissions or the groups' roles), ordered by resource identifier, permission identifier and
	// permission id, each carrying all of its distinct routes, together with the total distinct
	// permission count (#1121).
	GetUserEffectivePermissionsPaginated(ctx context.Context, tx *sql.Tx, userID int64, page int, pageSize int) ([]record.EffectivePermission, int, error)

	CreateGroup(ctx context.Context, tx *sql.Tx, group *record.Group) error
	UpdateGroup(ctx context.Context, tx *sql.Tx, group *record.Group) error
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	GetGroupByGroupIdentifier(ctx context.Context, tx *sql.Tx, groupIdentifier string) (*record.Group, error)
	GetGroupsByIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.Group, error)
	GetAllGroups(ctx context.Context, tx *sql.Tx) ([]record.Group, error)
	GetAllGroupsPaginated(ctx context.Context, tx *sql.Tx, page int, pageSize int) ([]record.Group, int, error)
	GetGroupMembersPaginated(ctx context.Context, tx *sql.Tx, groupID int64, page int, pageSize int) ([]record.User, int, error)
	CountGroupMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
	// GetGroupClientMembersPaginated answers one page of the clients belonging to groupID, ordered
	// by client_identifier ascending and then id ascending, together with the total client count on
	// the same transaction (#1120 decision 7).
	GetGroupClientMembersPaginated(ctx context.Context, tx *sql.Tx, groupID int64, page int, pageSize int) ([]record.Client, int, error)
	// CountGroupClientMembers answers how many clients belong to groupID (#1120 decision 7).
	CountGroupClientMembers(ctx context.Context, tx *sql.Tx, groupID int64) (int, error)
	// CountGroupClientMembersByGroupIDs answers, by group id, how many clients belong to each
	// named group. Groups with no client members and unknown ids are absent; an empty list issues
	// no statement (#1120 decisions 7 and 11).
	CountGroupClientMembersByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) (map[int64]int, error)
	DeleteGroup(ctx context.Context, tx *sql.Tx, groupID int64) error
	GroupsLoadAttributes(ctx context.Context, tx *sql.Tx, groups []record.Group) error
	GroupsLoadPermissions(ctx context.Context, tx *sql.Tx, groups []record.Group) error
	GroupLoadPermissions(ctx context.Context, tx *sql.Tx, group *record.Group) error

	CreateUserAttribute(ctx context.Context, tx *sql.Tx, userAttribute *record.UserAttribute) error
	UpdateUserAttribute(ctx context.Context, tx *sql.Tx, userAttribute *record.UserAttribute) error
	GetUserAttributeByID(ctx context.Context, tx *sql.Tx, userAttributeID int64) (*record.UserAttribute, error)
	GetUserAttributesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserAttribute, error)
	DeleteUserAttribute(ctx context.Context, tx *sql.Tx, userAttributeID int64) error

	CreateUserProfilePicture(ctx context.Context, tx *sql.Tx, profilePicture *record.UserProfilePicture) error
	UpdateUserProfilePicture(ctx context.Context, tx *sql.Tx, profilePicture *record.UserProfilePicture) error
	GetUserProfilePictureByUserID(ctx context.Context, tx *sql.Tx, userID int64) (*record.UserProfilePicture, error)
	DeleteUserProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) error
	UserHasProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)

	CreateClientLogo(ctx context.Context, tx *sql.Tx, clientLogo *record.ClientLogo) error
	UpdateClientLogo(ctx context.Context, tx *sql.Tx, clientLogo *record.ClientLogo) error
	GetClientLogoByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.ClientLogo, error)
	DeleteClientLogo(ctx context.Context, tx *sql.Tx, clientID int64) error
	ClientHasLogo(ctx context.Context, tx *sql.Tx, clientID int64) (bool, error)

	CreateAuditLog(ctx context.Context, tx *sql.Tx, auditLog *record.AuditLog) error
	DeleteOldAuditLogs(ctx context.Context, tx *sql.Tx, cutoff time.Time, maxDeletions int) (int, error)
	GetAuditLogsPaginated(ctx context.Context, tx *sql.Tx, page int, pageSize int, filter record.AuditLogFilter) ([]record.AuditLog, int, error)
	// GetAuditLogsByUserID answers every audit row about the user or made by them (user_id or
	// logged_in_user_id is userID), each once, in id order, oldest first, and unpaged, as a
	// user's data export lists them (#781 decision 5).
	GetAuditLogsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.AuditLog, error)

	CreateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error
	UpdateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error
	GetClientPermissionByID(ctx context.Context, tx *sql.Tx, clientPermissionID int64) (*record.ClientPermission, error)
	GetClientPermissionByClientIDAndPermissionID(ctx context.Context, tx *sql.Tx, clientID, permissionID int64) (*record.ClientPermission, error)
	GetClientPermissionsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientPermission, error)
	DeleteClientPermission(ctx context.Context, tx *sql.Tx, clientPermissionID int64) error
	// GetClientPermissionScopes returns the distinct permission scopes (resource:permission)
	// clientID holds across all resources, directly, through any of its roles, or through any of
	// its groups (the groups' own permissions or the groups' roles), in one indexed read. Read on
	// tx, it sees what the transaction itself has written (#969 decision 5, #1116 decision 7,
	// #1120 decision 3).
	GetClientPermissionScopes(ctx context.Context, tx *sql.Tx, clientID int64) ([]string, error)
	// GetClientEffectivePermissionsPaginated returns one page of the distinct permissions clientID
	// holds directly, through any of its roles, or through any of its groups (the groups' own
	// permissions or the groups' roles), ordered by resource identifier, permission identifier and
	// permission id, each carrying all of its distinct routes, together with the total distinct
	// permission count (#1121).
	GetClientEffectivePermissionsPaginated(ctx context.Context, tx *sql.Tx, clientID int64, page int, pageSize int) ([]record.EffectivePermission, int, error)

	// The resources whose tokens a confidential client may introspect, one row per client and
	// resource, removed with either side (#676 decisions 5 and 14). A second row of one pair is a
	// unique violation.
	CreateClientIntrospectionResource(ctx context.Context, tx *sql.Tx, link *record.ClientIntrospectionResource) error
	GetClientIntrospectionResourcesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientIntrospectionResource, error)
	DeleteClientIntrospectionResource(ctx context.Context, tx *sql.Tx, clientIntrospectionResourceID int64) error
	// DeleteClientIntrospectionResourcesByClientID clears a client's list, which making the client
	// public does in the transaction that revokes its grants: a public client cannot authenticate,
	// so it never introspects.
	DeleteClientIntrospectionResourcesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) error

	// Legal documents and their published versions (#622). A second document with a short name
	// already taken, or a second version of one number in a document, is a unique violation.
	// UpdateLegalDocument writes the whole row but its kind, which is fixed at creation, and its
	// Applies to, which UpdateLegalDocumentAppliesToAllApps writes. A version
	// has no update: once published it is never rewritten. DeleteLegalDocument is refused by the
	// engine for a document that has a published version, which is retired instead.
	CreateLegalDocument(ctx context.Context, tx *sql.Tx, legalDocument *record.LegalDocument) error
	// AcquireLegalDocumentRow takes the document's row inside the caller's transaction and holds
	// it until that transaction ends, as AcquireClientRow does a client's. Every write of a
	// document's lifecycle (a draft save, publish, retire, restore, delete and a change of apps)
	// takes it first and reads the document again under it, so none decides on a copy another
	// committed over: a publish clears only the draft it froze, a save cannot rename a document
	// published meanwhile, and a save cannot undo a retirement. The transaction is required.
	AcquireLegalDocumentRow(ctx context.Context, tx *sql.Tx, legalDocumentID int64) error
	UpdateLegalDocument(ctx context.Context, tx *sql.Tx, legalDocument *record.LegalDocument) error
	GetLegalDocumentByID(ctx context.Context, tx *sql.Tx, legalDocumentID int64) (*record.LegalDocument, error)
	// GetLegalDocumentByShortName answers the document whose short name is exactly shortName.
	GetLegalDocumentByShortName(ctx context.Context, tx *sql.Tx, shortName string) (*record.LegalDocument, error)
	// GetAllLegalDocuments answers every document, retired ones included, in id order.
	GetAllLegalDocuments(ctx context.Context, tx *sql.Tx) ([]record.LegalDocument, error)
	DeleteLegalDocument(ctx context.Context, tx *sql.Tx, legalDocumentID int64) error
	CreateLegalDocumentVersion(ctx context.Context, tx *sql.Tx, version *record.LegalDocumentVersion) error
	// GetLegalDocumentVersionsByLegalDocumentID answers a document's versions without their
	// Markdown (Markdown is left empty), the first first.
	GetLegalDocumentVersionsByLegalDocumentID(ctx context.Context, tx *sql.Tx, legalDocumentID int64) ([]record.LegalDocumentVersion, error)
	// GetCurrentLegalDocumentVersionsByLegalDocumentIDs answers the latest published version of each
	// named document without its Markdown (Markdown is left empty). Documents never published and
	// ids naming no document produce no row; a retired document's current version is answered like
	// any other; an empty list issues no statement.
	GetCurrentLegalDocumentVersionsByLegalDocumentIDs(ctx context.Context, tx *sql.Tx, legalDocumentIDs []int64) ([]record.LegalDocumentVersion, error)
	// GetLegalDocumentVersionsByIDs answers the named versions without their Markdown (Markdown is
	// left empty). Unknown ids produce no row; an empty list issues no statement.
	GetLegalDocumentVersionsByIDs(ctx context.Context, tx *sql.Tx, versionIDs []int64) ([]record.LegalDocumentVersion, error)
	// GetLegalDocumentVersion answers one version of a document by its number, with its Markdown,
	// or nil.
	GetLegalDocumentVersion(ctx context.Context, tx *sql.Tx, legalDocumentID int64, versionNumber int) (*record.LegalDocumentVersion, error)
	// UpdateLegalDocumentAppliesToAllApps writes a document's Applies to, which UpdateLegalDocument
	// leaves alone: true is all apps, false the apps its LegalDocumentClient rows list.
	UpdateLegalDocumentAppliesToAllApps(ctx context.Context, tx *sql.Tx, legalDocumentID int64, appliesToAllApps bool) error

	// The apps a legal document set to selected apps applies to (#622). A document lists an app
	// once, and a second row for the same pair is a unique violation. Deleting either the document
	// or the client removes the row.
	CreateLegalDocumentClient(ctx context.Context, tx *sql.Tx, link *record.LegalDocumentClient) error
	// GetLegalDocumentClientsByLegalDocumentID answers a document's apps, in id order.
	GetLegalDocumentClientsByLegalDocumentID(ctx context.Context, tx *sql.Tx, legalDocumentID int64) ([]record.LegalDocumentClient, error)
	// GetLegalDocumentClientsByLegalDocumentIDs answers the apps of each named document, each
	// document's in id order (the order they were added). Documents listing no apps and ids naming
	// no document produce no row; an empty list issues no statement.
	GetLegalDocumentClientsByLegalDocumentIDs(ctx context.Context, tx *sql.Tx, legalDocumentIDs []int64) ([]record.LegalDocumentClient, error)
	// GetLegalDocumentClientsByClientID answers the documents that list a client, in id order.
	GetLegalDocumentClientsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.LegalDocumentClient, error)
	DeleteLegalDocumentClient(ctx context.Context, tx *sql.Tx, legalDocumentClientID int64) error

	// A user's acceptances of legal document versions (#622). A user accepts a version once, and a
	// second row for the same pair is a unique violation. An acceptance is never rewritten or
	// removed by hand; deleting the user removes it.
	CreateLegalDocumentAcceptance(ctx context.Context, tx *sql.Tx, acceptance *record.LegalDocumentAcceptance) error
	// GetLegalDocumentAcceptancesByUserID answers a user's acceptances, in id order.
	GetLegalDocumentAcceptancesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.LegalDocumentAcceptance, error)

	// Email template edits (#818 decision 7): at most one row for an email and a language, holding
	// only the fields that differ from the built-in text. The email and the language are matched
	// exactly; holding them to the built-in emails and the built-in languages is the caller's.
	//
	// SaveEmailTemplate stores the edit of its email and language in one statement, creating the
	// row or replacing the fields of the one already there, so of two saves at once the last wins
	// and neither is refused as a second row. It stamps the record's UpdatedAt, and its CreatedAt
	// with the same time, which is what a new row gets: a replaced row keeps the created_at of its
	// first save. It answers the row's id on the record, and refuses an edit with no field set,
	// whose row is deleted instead. Two first saves of one email and language can deadlock each
	// other on MySQL and SQL Server, so a save runs inside RunInTransaction, which retries the
	// victim.
	SaveEmailTemplate(ctx context.Context, tx *sql.Tx, edit *record.EmailTemplate) error
	// GetEmailTemplate answers the edit of the email in the language, or nil when there is none.
	GetEmailTemplate(ctx context.Context, tx *sql.Tx, emailTemplate string, language string) (*record.EmailTemplate, error)
	// GetAllEmailTemplates answers every edit, in id order.
	GetAllEmailTemplates(ctx context.Context, tx *sql.Tx) ([]record.EmailTemplate, error)
	// DeleteEmailTemplate removes the edit of the email in the language, and answers whether there
	// was one.
	DeleteEmailTemplate(ctx context.Context, tx *sql.Tx, emailTemplate string, language string) (deleted bool, err error)

	CreateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	UpdateUserSession(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	GetUserSessionByID(ctx context.Context, tx *sql.Tx, userSessionID int64) (*record.UserSession, error)
	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	GetUserSessionsByClientIDPaginated(ctx context.Context, tx *sql.Tx, clientID int64, page int, pageSize int) ([]record.UserSession, int, error)
	GetUserSessionsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserSession, error)
	DeleteUserSession(ctx context.Context, tx *sql.Tx, userSessionID int64) error
	// AcquireUserSessionRow takes the session's row inside the caller's transaction and
	// holds it until that transaction ends, the way AcquireClientRow does for a client
	// (#245). It keys on the session identifier because that is what a ceremony holds,
	// and that column is UNIQUE on all four engines, so the statement is a single-row
	// lock everywhere.
	//
	// What it buys is an order between two transactions that would otherwise not have
	// one: a ceremony inserting an authorization code and a termination sweeping that
	// session's grants both write this row before the session's grants, so one waits
	// for the other. Whichever waits then learns its answer after the wait rather than
	// from a snapshot taken before it (#139).
	//
	// True means the row was still there, false means it is gone. The answer is
	// reported rather than left to a later read, because "the session is gone" is the
	// condition the caller acts on and asking it twice would let the two answers
	// disagree.
	//
	// A transaction is required: without one the statement autocommits and the row is
	// released before the caller can use it, which is the whole of what this buys. An
	// empty session identifier is refused, because no row carries one and the statement
	// would otherwise report "gone" for every session there is.
	AcquireUserSessionRow(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (bool, error)
	// PromoteUserSessionGeneration moves one session to a new authentication
	// generation. Narrow because BumpUserSession writes the whole row on every
	// request and would otherwise undo the promotion (#106). Errors if no row matched:
	// a caller preserving a session and its tokens together must not have half of that
	// silently succeed.
	PromoteUserSessionGeneration(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error
	// PromoteUserSessionLevel2Generation records that this session has satisfied the
	// level 2 question against the given level-2 configuration generation
	// (otp_config_generation). Narrow for the reason PromoteUserSessionGeneration is:
	// BumpUserSession writes the whole row on every request and would otherwise undo the
	// promotion. Errors if no row matched, also for that reason.
	//
	// Called from usersession.Manager.BindUserSession inside the binding transaction for
	// /auth/completed's reuse arm, with a value captured earlier in the ceremony rather than read
	// live: a level-2 credential change landing between /auth/level2 and here must not be
	// discharged by a ceremony that never saw it (#242, #106 decision 11, #1172 decision 7, #1109
	// decision 6).
	PromoteUserSessionLevel2Generation(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error
	// LowerUserSessions lowers every session of the user that claims more than remainingAuthMethods,
	// reaches above reachableACRLevel, or carries a remembered-browser association to the
	// registry-derived remaining state: auth_methods becomes remainingAuthMethods, any acr_level
	// higher than reachableACRLevel is reduced to reachableACRLevel while preserving lower levels,
	// auth_time becomes password_auth_time, and remembered_browser_management_id is cleared to
	// NULL. One atomic statement per engine, so it reads each row as it writes it and never writes
	// back a copy read earlier (#542, #1172 decision 7, #1109 decision 6).
	LowerUserSessions(ctx context.Context, tx *sql.Tx, userID int64, remainingAuthMethods string, reachableACRLevel record.ACRLevel) error
	// SetUserSessionRememberedBrowserManagementID records the opaque 32-character remembered-browser
	// management ID snapshot on one session owned by userID inside tx, reporting whether an owned
	// session row matched (#1169 decision 3). Narrow because UpdateUserSession leaves
	// remembered_browser_management_id untouched (dont-update). Requires a non-nil tx, positive
	// session and user IDs, and a canonical 32-character lowercase hex management ID.
	SetUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64, managementID string) (bool, error)
	// ClearUserSessionRememberedBrowserManagementID clears the remembered-browser management ID
	// snapshot to NULL on one session owned by userID inside tx, reporting whether an owned session
	// row matched (#1169 decision 3). Narrow because UpdateUserSession leaves
	// remembered_browser_management_id untouched (dont-update). Requires a non-nil tx and positive
	// session and user IDs.
	ClearUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64) (bool, error)

	// Remembered browsers (#1169 decision 3): revocable, time-limited browser entries keyed by
	// globally unique secret_hash (private SHA-256 digest of the canonical cookie secret) and
	// globally unique opaque 32-character management_id. Safe record reads omit secret_hash so
	// digests never leave storage, and SQL errors from these operations strip driver details
	// (including duplicate-key values) while preserving classification (#1169 decision 7).
	CreateRememberedBrowser(ctx context.Context, tx *sql.Tx, entry *record.RememberedBrowser, secretHash record.RememberedBrowserSecretHash) error
	GetRememberedBrowserByID(ctx context.Context, tx *sql.Tx, rememberedBrowserID int64) (*record.RememberedBrowser, error)
	GetRememberedBrowserByManagementID(ctx context.Context, tx *sql.Tx, managementID string) (*record.RememberedBrowser, error)
	GetRememberedBrowserBySecretHash(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	// GetRememberedBrowserBySecretHashForUpdate reads the remembered_browsers row matching
	// secretHash as currently committed under a row lock on multi-connection engines so a MySQL
	// REPEATABLE READ transaction still sees commits made while waiting on earlier locks (#1169
	// decisions 5 and 7). A transaction and non-zero secretHash are required, and secret_hash is
	// never projected back into Go.
	GetRememberedBrowserBySecretHashForUpdate(ctx context.Context, tx *sql.Tx, secretHash record.RememberedBrowserSecretHash) (*record.RememberedBrowser, error)
	// GetRememberedBrowsersByUserID returns every remembered_browsers row owned by userID in
	// newest-first order (created_at DESC, id DESC), projecting only the safe columns without
	// secret_hash (#1169 decision 7).
	GetRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	// GetRememberedBrowsersByUserIDForUpdate returns every remembered_browsers row owned by userID
	// as currently committed in newest-first order (created_at DESC, id DESC), taking row locks on
	// multi-connection engines so a MySQL REPEATABLE READ transaction still sees commits made
	// while waiting on earlier locks (#1169 decision 7). A transaction is required.
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	// DeleteRememberedBrowserByUserIDAndManagementID physically deletes the remembered_browsers row
	// matching userID and the exact canonical managementID (active or stale) and reports whether a
	// row was deleted (#1169 decision 7). Noncanonical management IDs return (false, nil) before
	// querying the database.
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	// DeleteRememberedBrowsersByUserID physically deletes every remembered_browsers row owned by
	// userID (active and stale alike) and returns the number of rows deleted (#1169 decision 7).
	DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	// DeleteAllRememberedBrowsers physically deletes every row in remembered_browsers inside tx
	// (leaving user_sessions untouched) and returns the number of rows deleted (#1169 decision 4).
	// Called under AcquireSettingsRow when the global remembered-browser policy switches off.
	// A transaction is required.
	DeleteAllRememberedBrowsers(ctx context.Context, tx *sql.Tx) (int64, error)
	// CapRememberedBrowserExpiries permanently shortens every remembered_browsers row whose
	// expires_at exceeds created_at + lifetimeDays elapsed 24-hour days (at UTC microsecond
	// precision, independent of daylight-saving transitions) to that capped instant inside tx,
	// never increasing an earlier deadline, and returns the number of rows shortened (#1169
	// decision 4). Called under AcquireSettingsRow when the global remembered-browser lifetime is
	// shortened. Requires a non-nil tx and positive lifetimeDays.
	CapRememberedBrowserExpiries(ctx context.Context, tx *sql.Tx, lifetimeDays int) (int64, error)
	// RecordRememberedBrowserLastUsedAt monotonically advances last_used_at to usedAt (normalized
	// to UTC microseconds) on the exact remembered_browsers row matching userID and canonical
	// managementID inside tx, only when last_used_at is NULL or earlier than usedAt, and reports
	// whether the row was updated (#1169 decision 6). Never recreates a deleted row or modifies
	// expires_at. Noncanonical management IDs return (false, nil) before querying the database.
	// Requires a non-nil tx, positive userID, and non-zero usedAt.
	RecordRememberedBrowserLastUsedAt(ctx context.Context, tx *sql.Tx, userID int64, managementID string, usedAt time.Time) (bool, error)
	// DeleteExpiredOrInvalidatedRememberedBrowsers physically deletes every remembered_browsers row
	// that is expired at now (normalized to UTC microseconds; equality is expired) or whose owning
	// user no longer exists, is disabled, has no enrolled TOTP authenticator with a non-empty
	// secret, has an authenticator disabled by consecutive failures
	// (otp_consecutive_failures >= record.OTPConsecutiveFailureLimit), or has moved past the row's
	// auth_state_generation or otp_config_generation snapshot (#1169 decision 8). Leaves
	// user_sessions and rows that only a client refuses untouched. Requires a non-zero now and
	// returns the deleted row count.
	DeleteExpiredOrInvalidatedRememberedBrowsers(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error)
	UserSessionLoadUser(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	UserSessionsLoadUsers(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error
	UserSessionLoadClients(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	UserSessionsLoadClients(ctx context.Context, tx *sql.Tx, userSessions []record.UserSession) error
	// DeleteIdleSessions deletes user sessions whose last_accessed is past their idle timeout:
	// idleTimeout for regular sessions (keep_signed_in = false) and keptIdleTimeout for kept
	// sessions (keep_signed_in = true).
	DeleteIdleSessions(ctx context.Context, tx *sql.Tx, idleTimeout time.Duration, keptIdleTimeout time.Duration) error
	// DeleteExpiredSessions deletes user sessions whose started time is past their maximum
	// lifetime: maxLifetime for regular sessions (keep_signed_in = false) and keptMaxLifetime
	// for kept sessions (keep_signed_in = true).
	DeleteExpiredSessions(ctx context.Context, tx *sql.Tx, maxLifetime time.Duration, keptMaxLifetime time.Duration) error

	// A browser session is the state the session cookie used to carry. The cookie now
	// holds an opaque identifier and the row holds everything else (#266).
	//
	// Every method is keyed on (owner, sessionIDHash) rather than on the surrogate id,
	// because the store never holds the id: it has an identifier from a cookie and the
	// name of the application asking. That pair is the table's unique index.
	CreateBrowserSession(ctx context.Context, tx *sql.Tx, browserSession *record.BrowserSession) error
	// GetBrowserSessionByOwnerAndSessionIDHash returns the live session, or nil if there
	// is none. `now` is an active-expiry predicate and not a hint: the statement matches
	// only expires_at > now, so an expired row reads as absent whether or not the reaper
	// has reached it. Without that term the idle timeout and the maximum lifetime would
	// be a deletion schedule rather than a request-time rule, and a session would
	// survive every one of its own deadlines until a sweep happened to run.
	//
	// nil and an error are different answers and must stay that way: nil is "there is no
	// such session", which is a fresh session, and an error is "I could not ask", which
	// is a refused request. Collapsing the second into the first would silently sign
	// everyone out during any database interruption.
	GetBrowserSessionByOwnerAndSessionIDHash(ctx context.Context, tx *sql.Tx, owner, sessionIDHash string, now time.Time) (*record.BrowserSession, error)
	// UpdateBrowserSessionData replaces one session's contents and moves its deadlines.
	// Narrow rather than the house's full-row Update<Model> because it sits on a
	// per-request path and because the caller holds no id, the reason
	// PromoteUserSessionLevel2Generation is narrow.
	//
	// It reports whether a row TRANSITIONED, not whether one matched: false means the
	// session is gone or expired, which is what lets the caller tell "written" from "the
	// row is no longer there". The expires_at > now term is in the WHERE for the reason
	// it is in the read, so a write can never touch an expired row back to life.
	UpdateBrowserSessionData(ctx context.Context, tx *sql.Tx, owner, sessionIDHash, data string, now, expiresAt time.Time) (bool, error)
	// TouchBrowserSession records that a live session was used, and reports whether a row
	// transitioned. It moves expires_at as well as last_accessed: the idle window is
	// expressed in expires_at, so a touch that left it alone would never extend the
	// session and the idle timeout would behave as an absolute one.
	TouchBrowserSession(ctx context.Context, tx *sql.Tx, owner, sessionIDHash string, now, expiresAt time.Time) (bool, error)
	DeleteBrowserSession(ctx context.Context, tx *sql.Tx, owner, sessionIDHash string) error
	// UpdateBrowserSessionDataIfUnchanged is UpdateBrowserSessionData on condition that the
	// row's data is still expectedData, the value a fresh read returned. false means no row
	// transitioned: another write changed the data since, or the session is gone or expired. A
	// touch moves no data, so it never makes this lose (#579).
	UpdateBrowserSessionDataIfUnchanged(ctx context.Context, tx *sql.Tx, owner, sessionIDHash, expectedData, data string, now, expiresAt time.Time) (bool, error)
	// DeleteBrowserSessionIfUnchanged removes one live session on the same condition, and
	// reports whether it did: a rotation removes the row it read and nothing written since (#579).
	DeleteBrowserSessionIfUnchanged(ctx context.Context, tx *sql.Tx, owner, sessionIDHash, expectedData string, now time.Time) (bool, error)
	// DeleteExpiredBrowserSessions reaps on expires_at alone, across both owners. The
	// row was already unusable before this ran, by the predicate above; this is what
	// stops the table growing.
	DeleteExpiredBrowserSessions(ctx context.Context, tx *sql.Tx, now time.Time) error

	// A parked request is what a POST to /auth/authorize or /auth/logout leaves for the GET it
	// answers with (#246, #437, #948). Keyed on the handle's digest and scoped to its endpoint,
	// like a browser session on its owner and identifier's digest.
	CreateParkedRequest(ctx context.Context, tx *sql.Tx, parkedRequest *record.ParkedRequest) error
	// GetParkedRequestByEndpointAndHandleHash returns the live request parked for endpoint, or nil:
	// `now` is an active-expiry predicate, so an expired row reads as absent whether or not the
	// sweep has reached it. A row parked for another endpoint reads as nil too. On SQL Server the
	// read takes the row with WITH (UPDLOCK, ROWLOCK) for the transaction so competing consumers
	// queue at the read rather than deadlocking against the winner's delete (#890).
	GetParkedRequestByEndpointAndHandleHash(ctx context.Context, tx *sql.Tx, endpoint, handleHash string, now time.Time) (*record.ParkedRequest, error)
	// ClaimParkedRequest deletes one request and reports whether THIS call did, the one-winner
	// claim in MarkCodeAsUsed's shape: only the caller told true may act on what it read.
	ClaimParkedRequest(ctx context.Context, tx *sql.Tx, parkedRequestID int64) (bool, error)
	// DeleteExpiredParkedRequests reaps on expires_at alone, across every endpoint.
	DeleteExpiredParkedRequests(ctx context.Context, tx *sql.Tx, now time.Time) error

	// A rate-limit counter is one shared tier's count for one key digest in one window, which is
	// what lets every replica spend the same credential-guessing budget (#394).
	//
	// ReserveRateLimitHit charges one hit to keyHash's current window when admit, handed the
	// current and previous windows' counts before this hit, answers true, and reports whether it
	// charged. The read, the decision and the charge are atomic across every handle on the
	// database, across a window's roll too: the charge takes the previous window's row and then
	// the current one's, and admit is asked again under both, so two pods can never both take the
	// last slot, whichever of two adjacent windows each is charging. A key that already has a row
	// for a later window is ErrRateLimitWindowMoved, with nothing charged. A refusal writes
	// nothing. It owns its transaction rather than taking one, because creating a window's row
	// can lose a race on the key, which on PostgreSQL aborts the transaction it ran in. expiresAt
	// is when the current window's row stops counting.
	ReserveRateLimitHit(ctx context.Context, keyHash string, current, previous, expiresAt time.Time,
		admit func(curr, prev int) bool) (bool, error)
	// RefundRateLimitHit takes one hit back from the window it was charged in, never below zero.
	RefundRateLimitHit(ctx context.Context, tx *sql.Tx, keyHash string, windowStart time.Time) error
	// GetRateLimitCounts reports keyHash's hits in the current and the previous window, zero
	// where there is no row.
	GetRateLimitCounts(ctx context.Context, tx *sql.Tx, keyHash string, current, previous time.Time) (curr, prev int, err error)
	// DeleteExpiredRateLimitCounters reaps on expires_at alone.
	DeleteExpiredRateLimitCounters(ctx context.Context, tx *sql.Tx, now time.Time) error

	CreateUserConsent(ctx context.Context, tx *sql.Tx, userConsent *record.UserConsent) error
	UpdateUserConsent(ctx context.Context, tx *sql.Tx, userConsent *record.UserConsent) error
	GetUserConsentByID(ctx context.Context, tx *sql.Tx, userConsentID int64) (*record.UserConsent, error)
	GetConsentByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
	// GetConsentByUserIDAndClientIDForUpdate reads the user's consent to the client as last
	// committed and takes its row until the transaction ends: what a disconnect deletes, read so
	// that a consent committed after the transaction's first read is not missed on MySQL (#135).
	// A transaction is required.
	GetConsentByUserIDAndClientIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) (*record.UserConsent, error)
	GetConsentsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserConsent, error)
	DeleteUserConsent(ctx context.Context, tx *sql.Tx, userConsentID int64) (bool, error)
	DeleteAllUserConsent(ctx context.Context, tx *sql.Tx) error
	UserConsentsLoadClients(ctx context.Context, tx *sql.Tx, userConsents []record.UserConsent) error

	CreatePreRegistration(ctx context.Context, tx *sql.Tx, preRegistration *record.PreRegistration) error
	UpdatePreRegistration(ctx context.Context, tx *sql.Tx, preRegistration *record.PreRegistration) error
	GetPreRegistrationByID(ctx context.Context, tx *sql.Tx, preRegistrationID int64) (*record.PreRegistration, error)
	GetPreRegistrationByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.PreRegistration, error)
	// GetPreRegistrationByVerificationCodeHash finds the pre-registration an activation
	// code belongs to, by an unsalted SHA-256 of that code. This is what lets the
	// activation link carry the code and nothing else, so no email address travels in it
	// (#112). An empty codeHash returns (nil, nil) without querying, as the user lookup
	// does.
	GetPreRegistrationByVerificationCodeHash(ctx context.Context, tx *sql.Tx, codeHash string) (*record.PreRegistration, error)
	// TryReplacePreRegistrationCode gives a dead pending registration a fresh code, only while
	// the row still holds the dead code the caller read, and reports whether this call did.
	// Compare-and-set for the same reason MarkCodeAsUsed is: of two repeats racing for one dead
	// row, exactly one replaces it and sends a link (#207 decision 6).
	TryReplacePreRegistrationCode(ctx context.Context, tx *sql.Tx, preRegistrationID int64, deadCodeHash string,
		codeEncrypted []byte, codeHash string, issuedAt time.Time) (bool, error)
	DeletePreRegistration(ctx context.Context, tx *sql.Tx, preRegistrationID int64) error
	// DeletePreRegistrationHoldingCode deletes a pending registration only while it still holds
	// the code the caller read, and reports whether this call did. A replacement keeps the row's
	// id, so a delete by id alone from a caller that read the row before it would take the fresh
	// link with it (#207 decision 6).
	DeletePreRegistrationHoldingCode(ctx context.Context, tx *sql.Tx, preRegistrationID int64, codeHash string) (bool, error)
	// DeleteDeadPreRegistrations sweeps every pending registration whose code was issued before
	// deadBefore, or never issued, and leaves every other. The caller passes
	// emaillinks.PreRegistrationDeadBefore, the one definition of a pending registration that can
	// no longer complete, so the sweep and the replacement never disagree about a row (#207
	// decision 7).
	DeleteDeadPreRegistrations(ctx context.Context, tx *sql.Tx, deadBefore time.Time) error

	CreateUserGroup(ctx context.Context, tx *sql.Tx, userGroup *record.UserGroup) error
	UpdateUserGroup(ctx context.Context, tx *sql.Tx, userGroup *record.UserGroup) error
	GetUserGroupByID(ctx context.Context, tx *sql.Tx, userGroupID int64) (*record.UserGroup, error)
	GetUserGroupByUserIDAndGroupID(ctx context.Context, tx *sql.Tx, userID, groupID int64) (*record.UserGroup, error)
	GetUserGroupsByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserGroup, error)
	GetUserGroupsByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserGroup, error)
	DeleteUserGroup(ctx context.Context, tx *sql.Tx, userGroupID int64) error

	// Client memberships in groups (#1120 decision 2). A client belongs to a group at most once,
	// and a second row for the same pair is ErrUniqueViolation. Deleting either the client or the
	// group removes the row.
	CreateClientGroup(ctx context.Context, tx *sql.Tx, clientGroup *record.ClientGroup) error
	GetClientGroupByID(ctx context.Context, tx *sql.Tx, clientGroupID int64) (*record.ClientGroup, error)
	GetClientGroupByClientIDAndGroupID(ctx context.Context, tx *sql.Tx, clientID, groupID int64) (*record.ClientGroup, error)
	GetClientGroupsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientGroup, error)
	GetClientGroupsByClientIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.ClientGroup, error)
	DeleteClientGroup(ctx context.Context, tx *sql.Tx, clientGroupID int64) error

	CreateGroupAttribute(ctx context.Context, tx *sql.Tx, groupAttribute *record.GroupAttribute) error
	UpdateGroupAttribute(ctx context.Context, tx *sql.Tx, groupAttribute *record.GroupAttribute) error
	GetGroupAttributeByID(ctx context.Context, tx *sql.Tx, groupAttributeID int64) (*record.GroupAttribute, error)
	GetGroupAttributesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupAttribute, error)
	GetGroupAttributesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupAttribute, error)
	DeleteGroupAttribute(ctx context.Context, tx *sql.Tx, groupAttributeID int64) error

	CreateGroupPermission(ctx context.Context, tx *sql.Tx, groupPermission *record.GroupPermission) error
	UpdateGroupPermission(ctx context.Context, tx *sql.Tx, groupPermission *record.GroupPermission) error
	GetGroupPermissionByID(ctx context.Context, tx *sql.Tx, groupPermissionID int64) (*record.GroupPermission, error)
	GetGroupPermissionByGroupIDAndPermissionID(ctx context.Context, tx *sql.Tx, groupID, permissionID int64) (*record.GroupPermission, error)
	GetGroupPermissionsByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupPermission, error)
	GetGroupPermissionsByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupPermission, error)
	DeleteGroupPermission(ctx context.Context, tx *sql.Tx, groupPermissionID int64) error

	// Roles, their permissions, direct holder assignments, holder counts and reach (#1116).
	CreateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error
	UpdateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleByRoleIdentifier(ctx context.Context, tx *sql.Tx, roleIdentifier string) (*record.Role, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetAllRoles(ctx context.Context, tx *sql.Tx) ([]record.Role, error)
	DeleteRole(ctx context.Context, tx *sql.Tx, roleID int64) error
	RoleLoadPermissions(ctx context.Context, tx *sql.Tx, role *record.Role) error
	RolesLoadPermissions(ctx context.Context, tx *sql.Tx, roles []record.Role) error
	GetRolesByPermissionIDPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Role, int, error)
	GetRoleUsersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.User, int, error)
	GetRoleGroupsPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Group, int, error)
	GetRoleClientsPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Client, int, error)
	// CountRoleHolders counts how many users, groups and clients hold roleID directly (#1116
	// decision 17). Read on tx, it counts what the transaction itself has written.
	CountRoleHolders(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleHolderCounts, error)
	// CountHoldersPerRole answers, by role id, how many users, groups and clients hold each role
	// directly. A role with no direct holder is absent (#1116 decision 20).
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
	// GetRoleReach answers the deduplicated, id-ordered sets of users (direct or through a group,
	// disabled users included) and clients (direct or through a group, public, disabled and
	// flow-off clients included) that roleID reaches (#1116 decision 18, #1120 decision 4). Read
	// on tx, it sees what the transaction itself has written.
	GetRoleReach(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleReach, error)
	// GetRoleUserAndGroupHoldersPaginated returns one page of distinct users (direct or through a
	// group, disabled users included) and groups (direct, empty groups included) holding roleID
	// with all of their distinct routes, plus the combined total distinct user and group count
	// (#1121).
	GetRoleUserAndGroupHoldersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Holder, int, error)
	// GetRoleClientHoldersPaginated returns one page of distinct clients (direct or through a
	// group, disabled, public and flow-off clients included) holding roleID with all of their
	// distinct routes, plus the total distinct client count (#1121).
	GetRoleClientHoldersPaginated(ctx context.Context, tx *sql.Tx, roleID int64, page int, pageSize int) ([]record.Holder, int, error)
	// GetPermissionUserAndGroupHoldersPaginated returns one page of distinct users (direct,
	// through a direct role, through a group's own permission, or through a group's role; disabled
	// users included) and groups (direct or through a role; empty groups included) holding
	// permissionID with all of their distinct routes, plus the combined total distinct user and
	// group count (#1121).
	GetPermissionUserAndGroupHoldersPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Holder, int, error)
	// GetPermissionClientHoldersPaginated returns one page of distinct clients (direct, through a
	// direct role, through a group's own permission, or through a group's role; disabled, public
	// and flow-off clients included) holding permissionID with all of their distinct routes, plus
	// the total distinct client count (#1121).
	GetPermissionClientHoldersPaginated(ctx context.Context, tx *sql.Tx, permissionID int64, page int, pageSize int) ([]record.Holder, int, error)

	CreateRolePermission(ctx context.Context, tx *sql.Tx, rolePermission *record.RolePermission) error
	GetRolePermissionByID(ctx context.Context, tx *sql.Tx, rolePermissionID int64) (*record.RolePermission, error)
	GetRolePermissionByRoleIDAndPermissionID(ctx context.Context, tx *sql.Tx, roleID, permissionID int64) (*record.RolePermission, error)
	GetRolePermissionsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RolePermission, error)
	GetRolePermissionsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RolePermission, error)
	DeleteRolePermission(ctx context.Context, tx *sql.Tx, rolePermissionID int64) error

	CreateUserRole(ctx context.Context, tx *sql.Tx, userRole *record.UserRole) error
	GetUserRoleByID(ctx context.Context, tx *sql.Tx, userRoleID int64) (*record.UserRole, error)
	GetUserRoleByUserIDAndRoleID(ctx context.Context, tx *sql.Tx, userID, roleID int64) (*record.UserRole, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
	GetUserRolesByUserIDs(ctx context.Context, tx *sql.Tx, userIDs []int64) ([]record.UserRole, error)
	DeleteUserRole(ctx context.Context, tx *sql.Tx, userRoleID int64) error

	CreateClientRole(ctx context.Context, tx *sql.Tx, clientRole *record.ClientRole) error
	GetClientRoleByID(ctx context.Context, tx *sql.Tx, clientRoleID int64) (*record.ClientRole, error)
	GetClientRoleByClientIDAndRoleID(ctx context.Context, tx *sql.Tx, clientID, roleID int64) (*record.ClientRole, error)
	GetClientRolesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientRole, error)
	GetClientRolesByClientIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.ClientRole, error)
	DeleteClientRole(ctx context.Context, tx *sql.Tx, clientRoleID int64) error

	CreateGroupRole(ctx context.Context, tx *sql.Tx, groupRole *record.GroupRole) error
	GetGroupRoleByID(ctx context.Context, tx *sql.Tx, groupRoleID int64) (*record.GroupRole, error)
	GetGroupRoleByGroupIDAndRoleID(ctx context.Context, tx *sql.Tx, groupID, roleID int64) (*record.GroupRole, error)
	GetGroupRolesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupRole, error)
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	DeleteGroupRole(ctx context.Context, tx *sql.Tx, groupRoleID int64) error

	CreateRoleVisibleClient(ctx context.Context, tx *sql.Tx, roleVisibleClient *record.RoleVisibleClient) error
	GetRoleVisibleClientByID(ctx context.Context, tx *sql.Tx, roleVisibleClientID int64) (*record.RoleVisibleClient, error)
	GetRoleVisibleClientByRoleIDAndClientID(ctx context.Context, tx *sql.Tx, roleID, clientID int64) (*record.RoleVisibleClient, error)
	GetRoleVisibleClientsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RoleVisibleClient, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	GetRoleVisibleClientsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.RoleVisibleClient, error)
	DeleteRoleVisibleClient(ctx context.Context, tx *sql.Tx, roleVisibleClientID int64) error

	CreateRefreshToken(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	UpdateRefreshToken(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	// MarkRefreshTokenAsRevoked atomically flips a refresh token from live to revoked
	// and reports whether this call is the one that made the transition. It is the
	// guard against double-spending a single refresh token, for the same reason
	// MarkCodeAsUsed guards an authorization code (#128).
	MarkRefreshTokenAsRevoked(ctx context.Context, tx *sql.Tx, refreshTokenID int64) (bool, error)
	// RevokeRefreshTokenFamily revokes every currently live member of one rotation
	// family, identified by the first_refresh_token_jti its members share, and returns
	// the exact number of rows it moved from live to revoked. An empty identifier is an
	// error rather than a no-op, since on a revocation path it can only be a caller
	// bug (#128).
	RevokeRefreshTokenFamily(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (int64, error)
	// RecordRefreshTokenFamilyRevoked writes the durable record that a rotation family is
	// revoked, and reports whether this call wrote it. A family already recorded is left as it
	// was. A sweep of live rows cannot catch a child a rotation inserts after the sweep, and a
	// record outlives every member, so a child born into a recorded family is refused (#132,
	// #259). Two overlapping first writes of one family lose on the key as ErrUniqueViolation,
	// and the caller reruns its transaction once.
	RecordRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string, reason string) (bool, error)
	// IsRefreshTokenFamilyRevoked reports whether a rotation family has a revocation record.
	IsRefreshTokenFamilyRevoked(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (bool, error)
	// GetRefreshTokenFamilyLiveness reports whether a rotation family stands for a live grant
	// (it has no revocation record and still has a member that is not revoked) and, when live,
	// whether the grant was issued by the password flow (whose members carry no code_id) rather
	// than the authorization code flow (#676 decision 1, #968 decision 1).
	GetRefreshTokenFamilyLiveness(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) (record.RefreshTokenFamilyLiveness, error)
	// DeleteOrphanedRefreshTokenFamilyRevocations removes the records of families that have no
	// refresh token left, which is when a record has nothing left to refuse.
	DeleteOrphanedRefreshTokenFamilyRevocations(ctx context.Context, tx *sql.Tx) error
	// RecordAccessTokenRevoked stores the jti of a revoked access token without a grant, with the
	// token's expiry, and reports whether this call stored it (#676 decision 1). A jti already
	// stored is left as it was and reported false, a first write lost to an overlapping one
	// included. An empty jti is an error.
	RecordAccessTokenRevoked(ctx context.Context, tx *sql.Tx, jti string, expiresAt time.Time) (bool, error)
	// IsAccessTokenRevoked reports whether an access token's jti is stored as revoked. An empty jti
	// is an error.
	IsAccessTokenRevoked(ctx context.Context, tx *sql.Tx, jti string) (bool, error)
	// DeleteExpiredRevokedAccessTokens reaps on expires_at alone, deleting rows whose expires_at is
	// before now (the caller's cutoff, which the cleanup worker sets
	// record.InstanceClockSkewAllowance behind its clock).
	DeleteExpiredRevokedAccessTokens(ctx context.Context, tx *sql.Tx, now time.Time) error
	// RecordDPoPProof stores an accepted DPoP proof's replay key, the SHA-256 hex digest of its
	// normalized htu and its jti, until expiresAt, and reports whether this call stored it: false is
	// a replay, the key already stored by an earlier use of the proof, here or at another instance
	// (#42 decision 9). A key that is not a lower-case SHA-256 hex digest is an error.
	RecordDPoPProof(ctx context.Context, tx *sql.Tx, proofHash string, expiresAt time.Time) (bool, error)
	// DeleteExpiredDPoPProofs reaps on expires_at alone: past it the proof could no longer be
	// accepted, so its record has nothing left to refuse.
	DeleteExpiredDPoPProofs(ctx context.Context, tx *sql.Tx, now time.Time) error
	GetRefreshTokenByID(ctx context.Context, tx *sql.Tx, refreshTokenID int64) (*record.RefreshToken, error)
	GetRefreshTokenByJTI(ctx context.Context, tx *sql.Tx, jti string) (*record.RefreshToken, error)
	// GetRefreshTokenOwnerClientIDByJTI returns the owning client's internal id for the refresh
	// token named by jti (refresh_tokens.client_id for a password-grant token, codes.client_id for
	// one descended from an authorization code), reading no grant state columns (#949 decision 4).
	// Reports found = false when no row matches that exact jti or when no owner client id is set.
	GetRefreshTokenOwnerClientIDByJTI(ctx context.Context, tx *sql.Tx, jti string) (int64, bool, error)
	// GetRefreshTokensByFirstRefreshTokenJTI returns every member of one rotation family, live and
	// revoked, which is what a client revoking the grant ends (#676 decision 1). An empty identifier
	// is an error, for the reason RevokeRefreshTokenFamily states.
	GetRefreshTokensByFirstRefreshTokenJTI(ctx context.Context, tx *sql.Tx, firstRefreshTokenJTI string) ([]*record.RefreshToken, error)
	GetRefreshTokensByCodeID(ctx context.Context, tx *sql.Tx, codeID int64) ([]*record.RefreshToken, error)
	// GetRefreshTokensBySessionIdentifier returns every refresh token whose originating
	// authorization code carries sessionIdentifier (both session-bound and offline tokens). On
	// MySQL it is a FOR UPDATE locking read over refresh_tokens and codes so a termination sweep
	// sees tokens committed after an earlier ordinary read fixed InnoDB's snapshot (#1135).
	GetRefreshTokensBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) ([]*record.RefreshToken, error)
	// GetSessionBoundRefreshTokensBySessionIdentifierAndClientID returns the session-bound
	// refresh tokens one client holds from one session, revoked ones included: the tokens of the
	// client's codes on the session whose own session identifier is the session's, which an
	// offline token's is not. A sign-out with a confirmed id_token_hint revokes them and records
	// their families (see #135 decision 9).
	GetSessionBoundRefreshTokensBySessionIdentifierAndClientID(ctx context.Context, tx *sql.Tx, sessionIdentifier string, clientID int64) ([]*record.RefreshToken, error)
	// GetRefreshTokensByUserID returns every refresh token belonging to a user,
	// through either linkage shape: codes.user_id for the authorization code flow and
	// refresh_tokens.user_id for ROPC. GetRefreshTokensBySessionIdentifier cannot
	// substitute for it, because that query joins through codes and so excludes ROPC
	// rows, and because it needs a live session row to supply the identifier (#106).
	GetRefreshTokensByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]*record.RefreshToken, error)
	// GetPasswordGrantRefreshTokensByUserID returns every password-grant refresh token belonging to
	// a user across every client (refresh_tokens.user_id = userID and code_id IS NULL), live and
	// revoked alike, excluding tokens descended from an authorization code. Turning two-factor
	// authentication on sweeps these in the enrolment's transaction (#949 decision 5).
	GetPasswordGrantRefreshTokensByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]*record.RefreshToken, error)
	// GetUsableRefreshTokenClientIDsByUserID answers the clients holding one of the user's refresh
	// tokens that is unrevoked and unexpired at now, each once, through either linkage shape. It is
	// the grants a user-wide end tells (#784 decision 3).
	GetUsableRefreshTokenClientIDsByUserID(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) ([]int64, error)
	// GetLiveGrantsByUserID answers one row for each live refresh token the user holds, through
	// either linkage shape, with its client and the scope it records: a token whose row is not
	// revoked, whose expiry is set and after now, and whose rotation family has no revocation
	// record. It is what the list of the user's connected clients reads (#135 decision 4).
	GetLiveGrantsByUserID(ctx context.Context, tx *sql.Tx, userID int64, now time.Time) ([]record.LiveGrant, error)
	// GetRefreshTokensByUserIDAndClientID returns every refresh token one user holds
	// with one client, through either linkage shape: codes.user_id with codes.client_id
	// for the authorization code flow, refresh_tokens.user_id with
	// refresh_tokens.client_id for ROPC. It is what a consent withdrawal sweeps, and
	// GetRefreshTokensByUserID plus a client filter cannot substitute for it, because
	// an auth-code token's row carries no client to filter on (#622). Revoked rows are
	// returned too, on purpose: the withdrawal records the family of every row it reads. The
	// rows are read as last committed, a locking read on MySQL, so a grant committed after the
	// transaction's first read is swept too (#135).
	GetRefreshTokensByUserIDAndClientID(ctx context.Context, tx *sql.Tx, userID int64, clientID int64) ([]*record.RefreshToken, error)
	// GetRefreshTokensByClientID returns every refresh token belonging to a client,
	// through either linkage shape: codes.client_id for the authorization code flow,
	// where refresh_tokens.client_id is null, and refresh_tokens.client_id for ROPC,
	// where there is no code at all. GetRefreshTokensBySessionIdentifier cannot
	// substitute for it, for the two reasons it cannot substitute for the by-user
	// query: it joins through codes and so excludes ROPC rows, and it needs a live
	// session row to supply the identifier. Used by the confidential-to-public flip,
	// which must reach every grant the client holds however it was issued (#245).
	GetRefreshTokensByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]*record.RefreshToken, error)
	// PromoteRefreshTokenGenerations moves every named refresh token — revoked ones of any
	// earlier generation included — to a new authentication generation without changing
	// revoked. An empty id list is a no-op (#106, #910).
	PromoteRefreshTokenGenerations(ctx context.Context, tx *sql.Tx, refreshTokenIDs []int64, generation int64) error
	DeleteRefreshToken(ctx context.Context, tx *sql.Tx, refreshTokenID int64) error
	RefreshTokenLoadCode(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	RefreshTokenLoadUser(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	RefreshTokenLoadClient(ctx context.Context, tx *sql.Tx, refreshToken *record.RefreshToken) error
	// DeleteExpiredRefreshTokens deletes refresh tokens the protocol can no longer
	// accept, by expires_at or max_lifetime. Being revoked is NOT a reason to delete
	// a row: a revoked row is the replay-detection signal, and reaping it early means
	// a replay is refused but never detected and its live family never contained
	// (#128, RFC 9700 Section 4.14.2).
	DeleteExpiredRefreshTokens(ctx context.Context, tx *sql.Tx) error

	CreateUserSessionClient(ctx context.Context, tx *sql.Tx, userSessionClient *record.UserSessionClient) error
	UpdateUserSessionClient(ctx context.Context, tx *sql.Tx, userSessionClient *record.UserSessionClient) error
	GetUserSessionClientByID(ctx context.Context, tx *sql.Tx, userSessionClientID int64) (*record.UserSessionClient, error)
	GetUserSessionsClientByIDs(ctx context.Context, tx *sql.Tx, userSessionClientIDs []int64) ([]record.UserSessionClient, error)
	GetUserSessionClientsByUserSessionID(ctx context.Context, tx *sql.Tx, userSessionID int64) ([]record.UserSessionClient, error)
	GetUserSessionClientsByUserSessionIDs(ctx context.Context, tx *sql.Tx, userSessionIDs []int64) ([]record.UserSessionClient, error)
	DeleteUserSessionClient(ctx context.Context, tx *sql.Tx, userSessionClientID int64) error
	UserSessionClientsLoadClients(ctx context.Context, tx *sql.Tx, userSessionClients []record.UserSessionClient) error
	// GetCommittedUserSessionClients answers a session's apps, each with its client, as last
	// committed, on the caller's transaction: what an end of the session tells, read under the
	// session's row (#784).
	GetCommittedUserSessionClients(ctx context.Context, tx *sql.Tx, userSessionID int64) ([]record.UserSessionClient, error)
}

// ErrUniqueViolation is what a caller asks about when it wants to know whether a write lost a race
// for a unique key: an insert or an update the engine refused because some unique index already
// holds that value.
//
// It exists so that question has one answer on all four engines. Each driver reports the violation
// its own way -- SQLite code 2067, MySQL 1062, PostgreSQL SQLSTATE 23505, SQL Server 2627 or 2601,
// by value or by pointer -- and before this the one caller that cared read the driver's English
// sentence looking for the words "email" and "already", which matched none of the four engines'
// actual texts and so had never once fired. commondb tags a failure it classifies as one with this
// sentinel on the way out of the data layer, so every caller above it asks errors.Is and nothing
// else (#279).
//
// It is a plain stdlib errors.New written directly in its var, which .golangci.yml's err113 rule
// allows for package-level sentinels: a sentinel must carry no stack, because a stack captured at
// init records the program's startup rather than the failure, and would then masquerade as the
// origin of every error wrapping it.
//
// It says nothing about WHICH key was violated. A caller that needs to distinguish two unique keys
// on one table has to look at the driver error itself, which is still reachable through errors.As
// below this.
var ErrUniqueViolation = errors.New("unique constraint violation")

// ErrCommitOutcomeUnknown is what RunInTransaction returns when a commit fails for a reason other
// than a deadlock: the one exit whose outcome the caller cannot know, because the server may have
// committed before the failure reached it. Replaying such a transaction would apply the body
// twice, so a caller that receives this must inspect what the transaction changed before it
// tries again (#371). A commit whose context was already done does not carry it: the driver is
// never asked, the transaction is rolled back, and the run answers with the context's error. A
// cancellation that lands while the driver's COMMIT is in flight does carry it, even when the
// driver answers with the context's own error, as pgx and go-mssqldb do, since the server may
// have committed.
//
// It exists for the same reason ErrUniqueViolation does: the driver's own text cannot be matched.
// Every engine phrases a commit failure its own way and none of them says whether the server had
// already committed, so commondb tags such a commit error with this sentinel on the way out of
// the data layer and a caller above asks errors.Is and nothing else. The commit's own error stays
// in the tree and is still reachable through errors.As below this.
//
// Like ErrUniqueViolation it is a plain stdlib errors.New written directly in its var, which
// .golangci.yml's err113 rule allows for package-level sentinels: a sentinel must carry no stack,
// because a stack captured at init records the program's startup rather than the failure, and would
// then masquerade as the origin of every error wrapping it.
var ErrCommitOutcomeUnknown = errors.New("the transaction commit's outcome is unknown")

// ErrRateLimitWindowMoved is ReserveRateLimitHit finding a row for a window later than the one it
// was asked to charge: another pod has opened that window for the key, and may have admitted
// against a count this charge would change after the fact, so nothing is charged. The caller
// places the reservation again, in the later window (#394).
var ErrRateLimitWindowMoved = errors.New("the rate limit window has moved on")

// ErrBrandNotFound is MakeBrandDefault or DeleteBrand finding no brand of the id it was given, read
// under the settings row's lock: another deletion committed first, or there never was one (#810).
var ErrBrandNotFound = errors.New("the brand does not exist")

// ErrDefaultBrandNotDeletable is DeleteBrand finding, under the settings row's lock, that the brand
// it was asked to delete is the default one. The default is moved first, then the brand deleted
// (#810 decision 1).
var ErrDefaultBrandNotDeletable = errors.New("the default brand cannot be deleted")
