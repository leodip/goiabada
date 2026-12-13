package cleanup

import (
	"context"
	"database/sql"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/metrics"
)

const (
	// cleanupInterval is how often the cleanup task should run, in wall-clock
	// terms. It is enforced through the settings.last_cleanup_at claim rather than
	// by a process-local timer, so restarts no longer reset the schedule and
	// several instances do not each run their own copy of it.
	cleanupInterval = 12 * time.Hour

	// pollInterval is how often an instance checks whether the next run is
	// claimable. It must be well under cleanupInterval so a due run is picked up
	// promptly, and short enough that an instance restarted just after a run does
	// not leave the next one late.
	pollInterval = 5 * time.Minute

	// codeCleanupGrace keeps the code sweep away from codes that are still being
	// redeemed. The token endpoint marks a code used and only then inserts the refresh
	// token referencing it, so during token generation a healthy code looks exactly
	// like a dead one to that sweep, and deleting it makes the insert fail on
	// fk_refresh_tokens_code. The client gets a 500 instead of its tokens.
	//
	// Codes expire after 60 seconds (token_grant_authorization_code.go), so anything older than that
	// can never be redeemed and can never gain a refresh token. Five minutes is that
	// bound with generous room for clock skew and slow signing. It bounds every class
	// the sweep reaps, used, revoked or never redeemed (#129, #436): past the lifetime
	// each of them is dead for the same reason.
	codeCleanupGrace = 5 * time.Minute

	// startupDelay holds the first poll back so the server can finish coming up
	// first. Unlike the unconditional sleep this replaces, it is interruptible.
	startupDelay = 10 * time.Second

	// maxStartupJitter spreads the first poll out across instances, so replicas
	// started together do not all contend for the claim in the same instant.
	maxStartupJitter = 30 * time.Second

	// auditLogDeleteBatchSize and auditLogDeleteMaxBatches bound how much audit
	// history one run will delete, so a long-neglected table does not turn into a
	// single enormous statement.
	auditLogDeleteBatchSize  = 1000
	auditLogDeleteMaxBatches = 100

	// brandAssetSweepAge is how old an asset no brand uses must be before the sweep deletes it
	// (#813 decision 2). An upload is stored at once and attached only when the brand that names
	// it is saved, so an asset not yet attached may be an editor's work in progress; a day leaves
	// that editor all the time a session takes.
	brandAssetSweepAge = 24 * time.Hour
)

// backgroundWorkerDatabase is what the cleanup worker needs: the claim that makes one instance
// the sweeper, and the fifteen sweeps it runs.
type backgroundWorkerDatabase interface {
	DeleteExpiredParkedRequests(ctx context.Context, tx *sql.Tx, now time.Time) error
	DeleteExpiredBrowserSessions(ctx context.Context, tx *sql.Tx, now time.Time) error
	DeleteExpiredRateLimitCounters(ctx context.Context, tx *sql.Tx, now time.Time) error
	DeleteExpiredRefreshTokens(ctx context.Context, tx *sql.Tx) error
	DeleteExpiredSessions(ctx context.Context, tx *sql.Tx, maxLifetime time.Duration, keptMaxLifetime time.Duration) error
	DeleteOrphanedRefreshTokenFamilyRevocations(ctx context.Context, tx *sql.Tx) error
	DeleteExpiredRevokedAccessTokens(ctx context.Context, tx *sql.Tx, now time.Time) error
	DeleteExpiredDPoPProofs(ctx context.Context, tx *sql.Tx, now time.Time) error
	DeleteIdleSessions(ctx context.Context, tx *sql.Tx, idleTimeout time.Duration, keptIdleTimeout time.Duration) error
	DeleteOldAuditLogs(ctx context.Context, tx *sql.Tx, cutoff time.Time, maxDeletions int) (int, error)
	DeleteCodesWithoutRefreshTokens(ctx context.Context, tx *sql.Tx, createdBefore time.Time) error
	DeleteDeadPreRegistrations(ctx context.Context, tx *sql.Tx, deadBefore time.Time) error
	DeleteUnattachedBrandAssets(ctx context.Context, tx *sql.Tx, createdBefore time.Time) (int, error)
	ClearLapsedPendingEmailChanges(ctx context.Context, tx *sql.Tx, lapsedBefore time.Time) error
	DeleteExpiredOrInvalidatedRememberedBrowsers(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error)
	GetSettingsByID(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	TryClaimCleanupRun(ctx context.Context, tx *sql.Tx, now time.Time, claimableBefore time.Time) (bool, error)
}

// The ways a claimed run ends, the outcome label's closed set (#400 decision 4). A run is completed
// when every step ran and none failed, failed when a step failed, whether or not the steps after it
// ran, and interrupted when shutdown cut it short.
const (
	outcomeCompleted   = "completed"
	outcomeFailed      = "failed"
	outcomeInterrupted = "interrupted"
)

type Worker struct {
	database backgroundWorkerDatabase

	// The claimed run on the metrics listener (#400 decision 5). Only the instance that wins the
	// claim runs, so each instance reports its own runs, and the deployment's last success is the
	// latest across instances.
	runs         *metrics.Counter
	lastDuration *metrics.Gauge
	lastSuccess  *metrics.Gauge

	// cancel and done are created by Start. cancel being nil means the worker was
	// never started, which Stop treats as a no-op.
	cancel context.CancelFunc
	done   chan struct{}

	// now returns the current instant; defaults to time.Now so tests can pin or step the clock
	// without sleeping or bounding against wall time (#872).
	now func() time.Time
}

// New builds the worker and registers its three families on reg.
func New(database backgroundWorkerDatabase, reg *metrics.Registry) *Worker {
	return &Worker{
		database: database,
		runs: reg.Counter("goiabada_cleanup_runs_total",
			"Claimed cleanup runs this instance performed, by how they ended.",
			metrics.Enum("outcome", outcomeCompleted, outcomeFailed, outcomeInterrupted)),
		lastDuration: reg.Gauge("goiabada_cleanup_last_run_duration_seconds",
			"How long this instance's last claimed cleanup run took, in seconds, however it ended."),
		lastSuccess: reg.Gauge("goiabada_cleanup_last_success_timestamp_seconds",
			"When this instance's last claimed cleanup run completed, in Unix seconds, or 0 when none has."),
	}
}

func (w *Worker) currentTime() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

func (w *Worker) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	w.done = make(chan struct{})

	go w.run(ctx)
	slog.Info("background worker service started")
}

// Stop signals the worker and waits, up to timeout, for it to finish.
//
// Cancelling now reaches the statement itself: every database call this worker makes is
// issued under the context Start opened, so a sweep already in flight is abandoned rather than
// waited out (#386). The wait stays bounded anyway, because what the driver does with a
// cancellation is the driver's to decide and shutdown is not the place to find out. Stop is also
// safe to call more than once, and safe to call on a worker that was never started.
//
// It reports whether the worker stopped: false means a sweep may still be using the database,
// so the caller must not close it.
func (w *Worker) Stop(timeout time.Duration) bool {
	if w.cancel == nil {
		return true
	}

	w.cancel()

	select {
	case <-w.done:
		slog.Info("background worker service stopped")
		return true
	case <-time.After(timeout):
		slog.Warn("the background worker did not stop within the timeout, continuing shutdown",
			"timeout", timeout)
		return false
	}
}

func (w *Worker) run(ctx context.Context) {
	defer close(w.done)

	if !waitOrDone(ctx, startupDelay+jitter(maxStartupJitter)) {
		return
	}

	w.poll(ctx)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			w.poll(ctx)
		case <-ctx.Done():
			return
		}
	}
}

// poll is what one tick of the worker does, and the two halves are deliberately unequal.
//
// The browser session reap, the parked request reap, the rate-limit counter reap and
// the DPoP proof reap run on every instance every time, outside the claim. The rest of the cleanup
// runs on at most one instance every cleanupInterval, behind the claim. The calls live here rather
// than inline in run so the pairing is one thing a test can exercise without waiting out the
// startup delay (#266 decision 19, #437, #394, #42, #948).
func (w *Worker) poll(ctx context.Context) {
	w.reapBrowserSessions(ctx)
	w.reapParkedRequests(ctx)
	w.reapRateLimitCounters(ctx)
	w.reapDPoPProofs(ctx)
	w.runIfClaimed(ctx)
}

// reapDPoPProofs deletes the replay store's records of DPoP proofs that could no longer be accepted.
//
// The fourth sweep outside the claim, for the rate it faces. Every DPoP request that succeeds
// writes a row, at whatever rate DPoP clients make them, and a row has nothing left to refuse once
// its proof's nonce has expired, ten minutes at most (#42 decision 9). At a hundred requests a
// second that is some 60,000 live rows, which a sweep every five minutes keeps within half as many
// again; on the twelve hour claim the table would grow to 72 times its live rows between sweeps.
//
// Single-flight is given up on the same terms as the other three: the delete is idempotent and keyed
// on an indexed column. Do not move this call into performTask.
func (w *Worker) reapDPoPProofs(ctx context.Context) {
	if err := w.database.DeleteExpiredDPoPProofs(ctx, nil, w.currentTime().UTC()); err != nil {
		slog.ErrorContext(ctx, "unable to delete expired dpop proofs", "error", err)
	}
}

// reapRateLimitCounters deletes the shared credential counters whose two windows have both passed.
//
// The third sweep outside the claim, for the reason the other two are. On PostgreSQL, MySQL and SQL
// Server every credential check charges a row before it runs, for any address, real or not, so an
// unauthenticated caller produces rows as fast as the per-IP tier in front lets it try, on every
// pod at once. A
// row is no use once its windows have passed, an hour at most, and on the twelve hour claim it
// would go on existing for up to twelve. It runs whatever the rate limiter switch says, since the
// account-wide password tier counts here with the switch off too (#503), and a delete on an empty
// table costs nothing. On SQLite the table stays empty, since the tiers count in memory there.
//
// Single-flight is given up on the same terms: the delete is idempotent and keyed on an indexed
// column. Do not move this call into performTask (#394 decision 3).
func (w *Worker) reapRateLimitCounters(ctx context.Context) {
	if err := w.database.DeleteExpiredRateLimitCounters(ctx, nil, w.currentTime().UTC()); err != nil {
		slog.ErrorContext(ctx, "unable to delete expired rate limit counters", "error", err)
	}
}

// reapParkedRequests deletes parked requests whose expires_at has passed.
//
// It is the second sweep that runs outside the claim, for the reason the first one does. Each
// endpoint writes a row for every accepted POST that passes its admission checks: POST
// /auth/authorize parks once its address and response-mode validation succeeds
// (AuthorizationParking.Run, open to any unauthenticated caller that knows a real client and
// redirect URI), and POST /auth/logout parks once its id_token_hint passes classification without
// browser-session comparison (HandleLogoutPost, open to any holder of a valid ID token). The
// admission rate limiters bound how fast one address may spend those rows only while the rate
// limiter switch is on, so with it off a caller that can pass either gate can produce rows as fast
// as it can send requests, each holding the stored parameters of the request (#504, #948). A
// request stops being consumable after five minutes (parkedrequest.Lifetime), and on the twelve
// hour claim the row would go on EXISTING for up to twelve. Every five minutes keeps the physical
// bound within one poll of the logical one, the relationship #266 decision 19 argued for browser
// sessions.
//
// Single-flight is given up on the same terms: the delete is idempotent and keyed on an indexed
// column. Do not move this call into performTask (#437, #948).
func (w *Worker) reapParkedRequests(ctx context.Context) {
	if err := w.database.DeleteExpiredParkedRequests(ctx, nil, w.currentTime().UTC()); err != nil {
		slog.ErrorContext(ctx, "unable to delete expired parked requests", "error", err)
	}
}

// reapBrowserSessions deletes browser sessions whose expires_at has passed.
//
// It runs on the poll, outside the claim, which is the one sweep in this worker that does.
// The reason is a rate the others do not face: /auth/authorize saves a browser session on
// every request that passes its first validation, and the authorize admission tier bounds
// how fast one address may spend those rows only while the rate limiter switch is on, so
// with it off an unauthenticated caller can still produce them as fast as it can send
// requests (#504). The admin console writes none of these: its sign-in handshake rides in
// a sealed cookie until the callback creates the authenticated session (#620). A
// pre-authentication session stops being usable after thirty minutes, but on the twelve
// hour claim it would go on EXISTING for up to twelve, and a sustained hundred requests a
// second would leave about 4.3 million rows waiting for one enormous DELETE. Every five
// minutes puts the physical bound below the logical one, which is the relationship the
// thirty minute lifetime was argued on, and each sweep then deletes five minutes of
// accumulation rather than half a day's.
//
// Giving up single-flight is affordable here and is not affordable for the sweeps inside
// performTask. This delete is idempotent and keyed on an indexed column, so two instances
// running it in the same instant do the same harmless thing; the code sweep beside it
// races the token endpoint's foreign key, which is what codeCleanupGrace exists for.
// Do not move this call into performTask (#266 decision 19).
func (w *Worker) reapBrowserSessions(ctx context.Context) {
	if err := w.database.DeleteExpiredBrowserSessions(ctx, nil, w.currentTime().UTC()); err != nil {
		slog.ErrorContext(ctx, "unable to delete expired browser sessions", "error", err)
	}
}

// runIfClaimed performs the cleanup only if this instance wins the claim for the
// current interval. Every instance polls; at most one runs.
func (w *Worker) runIfClaimed(ctx context.Context) {
	now := w.currentTime().UTC()

	claimed, err := w.database.TryClaimCleanupRun(ctx, nil, now, now.Add(-cleanupInterval))
	if err != nil {
		slog.ErrorContext(ctx, "unable to claim the cleanup run", "error", err)
		return
	}
	if !claimed {
		// Either another instance is running it, or it is not due yet.
		return
	}

	w.performTask(ctx)
}

// waitOrDone waits for d, or returns false as soon as ctx is cancelled.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// jitter returns a random duration in [0, limit).
func jitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	//nolint:gosec // G404: scheduling jitter, not a secret
	return time.Duration(rand.Int64N(int64(limit)))
}

// performTask executes the main worker task, and reports how it ended and how long it took.
//
// The duration is measured once, and is both the completion record's duration attribute and the
// last-run gauge, so a deployment that does not enable metrics still sees a run growing (#400
// decision 11). The completion record is written, as before, when every step ran, whether or not
// one of them failed; a run that stopped at the settings row or at shutdown writes none.
func (w *Worker) performTask(ctx context.Context) {
	slog.InfoContext(ctx, "worker task started")
	started := w.currentTime()

	ranEveryStep, stepFailed := w.sweep(ctx)

	finished := w.currentTime()
	duration := finished.Sub(started)
	outcome := outcomeCompleted
	switch {
	case ctx.Err() != nil:
		outcome = outcomeInterrupted
	case stepFailed:
		outcome = outcomeFailed
	}

	if ranEveryStep && outcome != outcomeInterrupted {
		slog.InfoContext(ctx, "worker task completed", "duration", duration)
	}

	w.runs.Inc(outcome)
	w.lastDuration.Set(duration.Seconds())
	if outcome == outcomeCompleted {
		w.lastSuccess.Set(float64(finished.Unix()))
	}
}

// sweep runs the claimed run's steps, and reports whether it reached the end of them and whether
// any failed.
//
// Each step logs its own failure and the next one still runs: this is
// housekeeping, so one failing delete should not block the others. Cancellation is checked
// between steps AND reaches into each of them, since every call below is issued under this
// context (#386): the check between steps is what stops the next delete from starting, and the
// context is what abandons the one already running.
func (w *Worker) sweep(ctx context.Context) (ranEveryStep, stepFailed bool) {

	// Revoked rows are deliberately NOT swept here. They are the replay-detection
	// signal, retained until the token itself expires (#128).
	err := w.database.DeleteExpiredRefreshTokens(ctx, nil)
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete expired refresh tokens", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted expired refresh tokens")
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	// After the tokens, since a family's record is removed when its last token is. A record whose
	// family still has a member, live or revoked, stays: it is what refuses a child born into a
	// revoked family (#132, #259).
	err = w.database.DeleteOrphanedRefreshTokenFamilyRevocations(ctx, nil)
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete orphaned refresh token family revocations", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted orphaned refresh token family revocations")
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	// The jtis of revoked access tokens without a grant, once their tokens expired more than
	// record.InstanceClockSkewAllowance ago (#676, #949 decision 6). Stored expires_at stays the
	// token's own exp; subtracting the allowance at the sweep keeps a row while another instance
	// whose clock runs behind the sweeper's could still take the token as unexpired, sharing the
	// one clock-skew definition the DPoP replay store keeps for its records.
	err = w.database.DeleteExpiredRevokedAccessTokens(ctx, nil, w.currentTime().UTC().Add(-record.InstanceClockSkewAllowance))
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete expired revoked access tokens", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted expired revoked access tokens")
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	err = w.database.DeleteCodesWithoutRefreshTokens(ctx, nil, w.currentTime().UTC().Add(-codeCleanupGrace))
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete codes without refresh tokens", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted codes without refresh tokens")
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	// Before the settings read, since it needs nothing from settings. The cutoff is the one
	// definition of a pending registration that can no longer complete, the one the registration's
	// replacement of a dead row reads, so this never deletes a row that could still be activated
	// (#207 decision 7). On the claim rather than the poll: registration writes at most one row per
	// address, and only after a well-formed submission at the cost of a sent mail.
	err = w.database.DeleteDeadPreRegistrations(ctx, nil, emaillinks.PreRegistrationDeadBefore(w.currentTime().UTC()))
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete dead pre-registrations", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted dead pre-registrations")
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	// Before the settings read, as the pre-registration sweep is, since it needs nothing from
	// settings: the brand assets no brand uses that are a day old (#813 decision 2). It is the only
	// thing that deletes an asset. A Save that attaches an old asset while this runs makes the
	// slot's foreign key refuse the delete; the run logs it and the next one sweeps what is left.
	deleted, err := w.database.DeleteUnattachedBrandAssets(ctx, nil, w.currentTime().UTC().Add(-brandAssetSweepAge))
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete unattached brand assets", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted unattached brand assets", "deleted", deleted)
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	// Before the settings read, as the pre-registration sweep is, since it needs nothing from
	// settings. The cutoff is the one definition of a lapsed pending email change, the one
	// every reader judges by, so this never clears a pending change that is still live (#947
	// decision 4).
	err = w.database.ClearLapsedPendingEmailChanges(ctx, nil, record.PendingEmailChangeLapsedBefore(w.currentTime().UTC()))
	if err != nil {
		slog.ErrorContext(ctx, "unable to clear lapsed pending email changes", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "cleared lapsed pending email changes")
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	// Before the settings read: this sweep relies on each row's stored expires_at and user state
	// without reading settings, while the combined settings save with #1168 must apply global
	// disable and lifetime-shortening transitions via ApplyPolicyTransitionTx in the settings
	// transaction (#1169 decisions 1, 4 and 8).
	deletedRemembered, err := w.database.DeleteExpiredOrInvalidatedRememberedBrowsers(ctx, nil, w.currentTime().UTC())
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete expired or invalidated remembered browsers", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted expired or invalidated remembered browsers", "deleted", deletedRemembered)
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	settings, err := w.database.GetSettingsByID(ctx, nil, 1)
	if err != nil {
		slog.ErrorContext(ctx, "unable to read the settings row", "error", err)
		return false, true
	}
	// GetSettingsByID returns (nil, nil) when the row is absent. Every remaining
	// step reads a value from settings, so there is nothing to salvage here, but
	// it must not be dereferenced.
	if settings == nil {
		slog.ErrorContext(ctx, "settings row not found, skipping the cleanup steps that need it")
		return false, true
	}

	// Ask the one lifetimes rule for both regular (keep_signed_in = false) and kept (true) sessions so the
	// cleanup sweep agrees with every live-session check, including when the mode is always or
	// never (#1107 decision 3).
	regularIdleSeconds, regularMaxSeconds := settings.UserSessionLifetimes(&record.UserSession{KeepSignedIn: false})
	keptIdleSeconds, keptMaxSeconds := settings.UserSessionLifetimes(&record.UserSession{KeepSignedIn: true})

	err = w.database.DeleteIdleSessions(ctx, nil,
		time.Duration(regularIdleSeconds)*time.Second,
		time.Duration(keptIdleSeconds)*time.Second)
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete idle sessions", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted idle sessions",
			"idle_timeout_seconds", regularIdleSeconds,
			"kept_idle_timeout_seconds", keptIdleSeconds)
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	err = w.database.DeleteExpiredSessions(ctx, nil,
		time.Duration(regularMaxSeconds)*time.Second,
		time.Duration(keptMaxSeconds)*time.Second)
	if err != nil {
		slog.ErrorContext(ctx, "unable to delete expired sessions", "error", err)
		stepFailed = true
	} else {
		slog.InfoContext(ctx, "deleted expired sessions",
			"max_lifetime_seconds", regularMaxSeconds,
			"kept_max_lifetime_seconds", keptMaxSeconds)
	}

	if cancelled(ctx) {
		return false, stepFailed
	}

	if !w.deleteOldAuditLogs(ctx, settings.AuditLogRetentionDays) {
		stepFailed = true
	}

	return true, stepFailed
}

// deleteOldAuditLogs removes audit history past the retention window, in batches, and reports
// false when a batch failed. Zero days means retain forever.
func (w *Worker) deleteOldAuditLogs(ctx context.Context, retentionDays int) bool {
	if retentionDays <= 0 {
		return true
	}

	cutoff := w.currentTime().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	totalDeleted := 0
	failed := false

	for i := 0; i < auditLogDeleteMaxBatches; i++ {
		// Checked per batch, not just per task: this loop is the longest running
		// part of the cleanup, so it is where a shutdown is most likely to land.
		if cancelled(ctx) {
			break
		}

		deleted, err := w.database.DeleteOldAuditLogs(ctx, nil, cutoff, auditLogDeleteBatchSize)
		if err != nil {
			slog.ErrorContext(ctx, "unable to delete old audit logs", "error", err)
			failed = true
			break
		}

		totalDeleted += deleted
		if deleted < auditLogDeleteBatchSize {
			break
		}
	}

	if totalDeleted > 0 {
		slog.InfoContext(ctx, "deleted old audit logs",
			"deleted", totalDeleted,
			"retention_days", retentionDays)
	}
	return !failed
}

// cancelled reports whether the worker has been asked to stop, logging once so a
// truncated task run is visible in the log rather than looking like it silently
// did less work.
func cancelled(ctx context.Context) bool {
	if ctx.Err() != nil {
		slog.InfoContext(ctx, "worker task interrupted by shutdown")
		return true
	}
	return false
}
