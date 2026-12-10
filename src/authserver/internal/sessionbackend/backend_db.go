// Package sessionbackend is the database backend of core/sessionstore: the browser_sessions rows
// both applications' server-side sessions live in, one owner apiece, keyed by a digest of the
// identifier the cookie carries. A row's deadlines come from the settings row — or, when the
// store's MaxLifetime rule attached a session-specific maximum lifetime to the write context
// (#1107 decision 9), from that duration — so an administrator changing the session lifetimes
// changes them for every browser at its next request (#266, #334). It is not usersession, which
// holds the signed-in user's session, nor sessionstore, which holds the codec and the cookie.
package sessionbackend

import (
	"context"
	"database/sql"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/sessionstore"
)

// BrowserSessionDatabase is what the browser session store needs: the row it creates, reads,
// touches, updates and deletes, and the settings that give it a lifetime.
//
// Exported, unlike most ports here, because the endpoint that puts this backend on the wire lives
// in apihandlers and its own port has to name this capability to hand it on (#386 decision 8).
type BrowserSessionDatabase interface {
	CreateBrowserSession(ctx context.Context, tx *sql.Tx, browserSession *record.BrowserSession) error
	DeleteBrowserSession(ctx context.Context, tx *sql.Tx, owner, sessionIDHash string) error
	DeleteBrowserSessionIfUnchanged(ctx context.Context, tx *sql.Tx, owner, sessionIDHash, expectedData string, now time.Time) (bool, error)
	GetBrowserSessionByOwnerAndSessionIDHash(ctx context.Context, tx *sql.Tx, owner, sessionIDHash string, now time.Time) (*record.BrowserSession, error)
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	TouchBrowserSession(ctx context.Context, tx *sql.Tx, owner, sessionIDHash string, now, expiresAt time.Time) (bool, error)
	UpdateBrowserSessionData(ctx context.Context, tx *sql.Tx, owner, sessionIDHash, data string, now, expiresAt time.Time) (bool, error)
	UpdateBrowserSessionDataIfUnchanged(ctx context.Context, tx *sql.Tx, owner, sessionIDHash, expectedData, data string, now, expiresAt time.Time) (bool, error)
}

// dbBackend keeps browser sessions in the database this deployment already runs. It is
// what the auth server uses directly, and it is also what the session endpoint runs on
// behalf of the admin console.
//
// Every method keys the row by hashutil.HashString(id), and that digest is what reaches the
// column. The identifier itself is never persisted: the model tags it db:"-", the shape migration
// 000028 established for reset and activation codes (#112, #266).
type dbBackend struct {
	database    BrowserSessionDatabase
	owner       string
	enforceIdle bool
	now         func() time.Time
}

// NewAuthServerBackend returns a database backend scoped to the auth server's rows. It is a
// ConditionalBackend, which the auth server's store is built with (#579); its signed-in rows
// carry no idle deadline of their own and end one maximum lifetime after creation, leaving idle
// enforcement to user_sessions (#1107 decision 2). The admin console's, below, is the same type
// returned as a plain Backend, because nothing writes its rows on condition, and keeps both
// deadlines.
func NewAuthServerBackend(database BrowserSessionDatabase) sessionstore.ConditionalBackend {
	return newBackend(database, sessionkeys.AuthServerSessionName, false)
}

// NewAdminConsoleBackend returns a database backend scoped to the admin console's rows.
//
// One table holds both applications' sessions, and the owner is all that keeps them
// apart. Fixing it in these constructors rather than accepting it from a caller makes
// it impossible for the session endpoint to select the auth server's rows (#334).
// Admin console sessions have no separate user_sessions row and keep both the idle timeout
// and maximum lifetime deadlines (#1107 decision 2).
func NewAdminConsoleBackend(database BrowserSessionDatabase) sessionstore.Backend {
	return newBackend(database, builtin.AdminConsoleSessionName, true)
}

func newBackend(database BrowserSessionDatabase, owner string, enforceIdle bool) *dbBackend {
	return &dbBackend{
		database:    database,
		owner:       owner,
		enforceIdle: enforceIdle,
		now:         func() time.Time { return time.Now().UTC() },
	}
}

func (b *dbBackend) Load(ctx context.Context, id string) (*sessionstore.Record, error) {
	browserSession, err := b.database.GetBrowserSessionByOwnerAndSessionIDHash(ctx, nil, b.owner,
		hashutil.HashString(id), b.now())
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the browser session")
	}
	if browserSession == nil {
		return nil, sessionstore.ErrNotFound
	}

	return &sessionstore.Record{
		Data:         []byte(browserSession.Data),
		LastAccessed: browserSession.LastAccessed,
		ExpiresAt:    browserSession.ExpiresAt,
	}, nil
}

func (b *dbBackend) Create(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	now := b.now()

	var expiresAt time.Time
	if authenticated {
		idleTimeout, maxLifetime, err := b.deadlines(ctx)
		if err != nil {
			return time.Time{}, err
		}

		// A row being created now was created now, so the absolute deadline is measured
		// from this instant without reading anything back.
		expiresAt = b.expiresAt(now, now, true, idleTimeout, maxLifetime)
	} else {
		expiresAt = sessionstore.ExpiresAt(now, now, false, 0, 0)
	}

	browserSession := &record.BrowserSession{
		Owner:         b.owner,
		SessionID:     id,
		SessionIDHash: hashutil.HashString(id),
		Data:          string(data),
		LastAccessed:  now,
		ExpiresAt:     expiresAt,
	}

	if err := b.database.CreateBrowserSession(ctx, nil, browserSession); err != nil {
		return time.Time{}, errs.Wrap(err, "unable to create the browser session")
	}

	return expiresAt, nil
}

func (b *dbBackend) Update(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	now := b.now()
	hash := hashutil.HashString(id)

	expiresAt, err := b.expiryFor(ctx, hash, authenticated, now)
	if err != nil {
		return time.Time{}, err
	}
	if !b.enforceIdle && !expiresAt.After(now) {
		if delErr := b.database.DeleteBrowserSession(ctx, nil, b.owner, hash); delErr != nil {
			return time.Time{}, errs.Wrap(delErr, "unable to delete the expired browser session")
		}
		return time.Time{}, sessionstore.ErrNotFound
	}

	updated, err := b.database.UpdateBrowserSessionData(ctx, nil, b.owner, hash, string(data), now, expiresAt)
	if err != nil {
		return time.Time{}, errs.Wrap(err, "unable to update the browser session")
	}
	if !updated {
		return time.Time{}, sessionstore.ErrNotFound
	}

	return expiresAt, nil
}

func (b *dbBackend) Touch(ctx context.Context, id string, authenticated bool) (time.Time, error) {
	now := b.now()
	hash := hashutil.HashString(id)

	expiresAt, err := b.expiryFor(ctx, hash, authenticated, now)
	if err != nil {
		return time.Time{}, err
	}
	if !b.enforceIdle && !expiresAt.After(now) {
		if delErr := b.database.DeleteBrowserSession(ctx, nil, b.owner, hash); delErr != nil {
			return time.Time{}, errs.Wrap(delErr, "unable to delete the expired browser session")
		}
		return time.Time{}, sessionstore.ErrNotFound
	}

	touched, err := b.database.TouchBrowserSession(ctx, nil, b.owner, hash, now, expiresAt)
	if err != nil {
		return time.Time{}, errs.Wrap(err, "unable to touch the browser session")
	}
	if !touched {
		return time.Time{}, sessionstore.ErrNotFound
	}

	return expiresAt, nil
}

func (b *dbBackend) Delete(ctx context.Context, id string) error {
	if err := b.database.DeleteBrowserSession(ctx, nil, b.owner, hashutil.HashString(id)); err != nil {
		return errs.Wrap(err, "unable to delete the browser session")
	}
	return nil
}

// UpdateIfUnchanged is Update with the contents the store read in the statement's WHERE, so the
// write lands only while the row still holds them (#579). The deadline is computed as Update
// computes it; on the auth server backend (enforceIdle false), when the recomputed deadline has
// already passed (e.g., after shortening the session lifetime or mode, #1107 decision 3), the row
// is conditionally removed rather than written with a past expiry so callers treat it as expired
// and save new work in a fresh row. The admin console backend keeps its existing write behavior
// unchanged (#1107 decision 9).
func (b *dbBackend) UpdateIfUnchanged(ctx context.Context, id string, expected, data []byte, authenticated bool) (time.Time, error) {
	now := b.now()
	hash := hashutil.HashString(id)

	expiresAt, err := b.expiryFor(ctx, hash, authenticated, now)
	if err != nil {
		return time.Time{}, err
	}
	if !b.enforceIdle && !expiresAt.After(now) {
		deleted, delErr := b.database.DeleteBrowserSessionIfUnchanged(ctx, nil, b.owner, hash, string(expected), now)
		if delErr != nil {
			return time.Time{}, errs.Wrap(delErr, "unable to delete the expired browser session")
		}
		if !deleted {
			return time.Time{}, sessionstore.ErrChanged
		}
		return time.Time{}, sessionstore.ErrNotFound
	}

	updated, err := b.database.UpdateBrowserSessionDataIfUnchanged(ctx, nil, b.owner, hash, string(expected), string(data),
		now, expiresAt)
	if err != nil {
		return time.Time{}, errs.Wrap(err, "unable to update the browser session")
	}
	if !updated {
		return time.Time{}, sessionstore.ErrChanged
	}

	return expiresAt, nil
}

// DeleteIfUnchanged removes the row only while it still holds the contents the store read.
func (b *dbBackend) DeleteIfUnchanged(ctx context.Context, id string, expected []byte) error {
	deleted, err := b.database.DeleteBrowserSessionIfUnchanged(ctx, nil, b.owner, hashutil.HashString(id), string(expected), b.now())
	if err != nil {
		return errs.Wrap(err, "unable to delete the browser session")
	}
	if !deleted {
		return sessionstore.ErrChanged
	}
	return nil
}

// expiryFor computes the new deadline for a session that already exists.
//
// An authenticated session's maximum lifetime is measured from when its row was created,
// so this reads the row to find out. That read is the price of deriving created_at
// server-side, and it is not optional: a value supplied by a caller would let anyone
// holding the admin console's credential extend a session past the maximum lifetime the
// operator configured, which is the one deadline no amount of activity may move.
//
// A session that has not authenticated needs neither the row nor the settings: its
// deadline is a flat constant. That is the path an unauthenticated caller hitting
// /auth/authorize in a loop takes, so it deliberately costs no read at all.
func (b *dbBackend) expiryFor(ctx context.Context, hash string, authenticated bool, now time.Time) (time.Time, error) {
	if !authenticated {
		return sessionstore.ExpiresAt(now, now, false, 0, 0), nil
	}

	idleTimeout, maxLifetime, err := b.deadlines(ctx)
	if err != nil {
		return time.Time{}, err
	}

	browserSession, err := b.database.GetBrowserSessionByOwnerAndSessionIDHash(ctx, nil, b.owner, hash, now)
	if err != nil {
		return time.Time{}, errs.Wrap(err, "unable to read the browser session")
	}
	if browserSession == nil {
		return time.Time{}, sessionstore.ErrNotFound
	}

	// created_at is written by CreateBrowserSession on every insert, so an invalid one
	// cannot happen; treating it as the current instant keeps a corrupt row usable for
	// one more window rather than making it unreadable.
	createdAt := now
	if browserSession.CreatedAt.Valid {
		createdAt = browserSession.CreatedAt.Time
	}

	return b.expiresAt(now, createdAt, true, idleTimeout, maxLifetime), nil
}

// expiresAt applies this backend's deadline policy: the auth server's signed-in rows carry no idle
// deadline of their own (idleTimeout = 0), while the admin console's keep both deadlines.
func (b *dbBackend) expiresAt(now, createdAt time.Time, authenticated bool, idleTimeout, maxLifetime time.Duration) time.Time {
	if !b.enforceIdle {
		idleTimeout = 0
	}
	return sessionstore.ExpiresAt(now, createdAt, authenticated, idleTimeout, maxLifetime)
}

// deadlines returns the idle timeout and maximum lifetime for a signed-in write under ctx.
//
// When the store's MaxLifetime rule attached a session-specific maximum lifetime to ctx (#1107
// decision 9), that duration supplies maxLifetime; on the auth server backend (enforceIdle false)
// no idle deadline applies, so no settings read is needed. Without one, both deadlines come from
// the deployment's settings as before.
func (b *dbBackend) deadlines(ctx context.Context) (idleTimeout, maxLifetime time.Duration, err error) {
	if override, ok := sessionstore.MaxLifetimeFrom(ctx); ok {
		if !b.enforceIdle {
			return 0, override, nil
		}
		idleTimeout, _, err = b.lifetimes(ctx)
		if err != nil {
			return 0, 0, err
		}
		return idleTimeout, override, nil
	}
	return b.lifetimes(ctx)
}

// lifetimes returns the deployment's session deadlines, from the settings settingsFor reads.
func (b *dbBackend) lifetimes(ctx context.Context) (idleTimeout, maxLifetime time.Duration, err error) {
	settings, err := settingsFor(ctx, b.database)
	if err != nil {
		return 0, 0, err
	}

	return time.Duration(settings.UserSessionIdleTimeoutInSeconds) * time.Second,
		time.Duration(settings.UserSessionMaxLifetimeInSeconds) * time.Second, nil
}

// settingsReader is what settingsFor reads the settings row through.
type settingsReader interface {
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
}

// settingsFor returns the deployment's settings for this request.
//
// The auth server's settings middleware has already read them for this request and put
// them in the context, so the common path costs nothing; the fallback covers a caller
// that has no request behind it. Both halves read the same settings, so which one runs
// changes no outcome, only whether a read happens.
func settingsFor(ctx context.Context, database settingsReader) (*record.Settings, error) {
	if settings, ok := reqctx.SettingsFrom(ctx); ok {
		return settings, nil
	}

	settings, err := database.GetSettingsByID(ctx, nil, 1)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read the settings")
	}
	if settings == nil {
		return nil, errs.New("settings row is missing")
	}
	return settings, nil
}
