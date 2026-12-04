// Package ratelimit is the counting half of the auth server's rate limiter: the
// sliding-window request counter, the failures-only limiter and the two-tier account
// limiter built on it, the account-identifier key rule, and the client-IP canonicaliser.
// The HTTP half -- tier names, audit reporting and refusal shapes -- is the middleware's.
//
// A Limiter divides time into fixed windows anchored at its own construction instant
// and keeps a count per key for the current window and the previous one. The in-process
// store used by limiters and audit gates keys its window maps by a SHA-256 digest of each
// key with plain int counts, never retaining caller-supplied key strings. The rate a
// Limiter answers with is the current window's count plus the previous window's, decayed
// linearly by how far into the current window the request arrived:
//
//	rate = prev*(window-elapsed)/window + curr
//
// A key is admitted while round(rate)+1 is within the limit. That is the arithmetic
// and the predicate go-chi/httprate applied, reproduced here so that retiring it
// changed no budget, no key and no admit-or-refuse decision at any tier (#276).
// The tiers, budgets and keys themselves are #219's and are not this package's to
// decide; it only counts.
package ratelimit

import (
	"errors"
	"math"
	"sync"
	"time"
)

// Limiter counts hits per key over a sliding window and answers whether one more
// would exceed the limit. It is safe for concurrent use.
type Limiter struct {
	limit  int
	window time.Duration

	// anchor fixes the phase of every window: they start at anchor + k*window. It is
	// the construction instant, not a wall-clock boundary, so two limiters built a
	// moment apart roll at different instants. Gate exists because the audit gate
	// must not be one of those (#276).
	anchor time.Time

	// store is the in-process store in production. For a capped limiter, its Add
	// returns errStoreFull when the current window is full for an uncounted key; it
	// cannot produce any other error, so only this package's own tests replace it with
	// a failing store to reach the generic fail-closed error paths. Unexported for the
	// clock's reason below, and with no option to set it, since nothing above this
	// package needs a failing store (#439, #950).
	store store

	// now is time.Now in production. Only this package's own tests replace it: the
	// alternative, an exported clock option, is a public test hook on a
	// security-relevant type, and nothing above this package needs to move time.
	now func() time.Time

	// ceiling: one mutex serialises every key of this limiter, so a tier admits one
	// check-and-charge at a time per process. That is httprate's own shape, and the
	// limited routes are login forms and a token grant rather than a hot path.
	// Revisit when a profile shows contention here contributing measurably to the
	// latency of a limited route; sharding the store by key is the next shape (#276).
	mu sync.Mutex
}

// Verdict is the outcome of a Limiter check.
type Verdict int

const (
	// VerdictAllowed means the hit was within the key's budget and was charged.
	VerdictAllowed Verdict = iota
	// VerdictLimitExceeded means the key's own budget was exceeded, or the store failed.
	VerdictLimitExceeded
	// VerdictLimiterFull means a capped limiter's current window already holds its maximum
	// number of distinct keys and this key is not yet counted in it; nothing was charged.
	VerdictLimiterFull
)

// New returns a Limiter admitting limit hits per key per window, anchored at this
// instant, with no per-window entry cap.
func New(limit int, window time.Duration) *Limiter {
	return newLimiter(limit, window, 0)
}

// NewCapped returns a Limiter admitting limit hits per key per window while holding at most
// maxKeys distinct keys per window in its in-process store (#950 decision 3). Past the cap,
// an uncounted key in the current window is refused with VerdictLimiterFull and counts
// nothing, while a key already counted in the current window keeps its own count and budget.
// Panics when maxKeys <= 0.
func NewCapped(limit int, window time.Duration, maxKeys int) *Limiter {
	if maxKeys <= 0 {
		panic("ratelimit: maxKeys must be positive")
	}
	return newLimiter(limit, window, maxKeys)
}

func newLimiter(limit int, window time.Duration, maxKeys int) *Limiter {
	l := &Limiter{
		limit:  limit,
		window: window,
		store:  newCappedMemStore(window, maxKeys),
		now:    time.Now,
	}
	l.anchor = l.now()
	return l
}

// MaxKeys returns the per-window distinct-key cap, or 0 when the limiter is uncapped.
func (l *Limiter) MaxKeys() int {
	if s, ok := l.store.(*memStore); ok {
		return s.maxKeys
	}
	return 0
}

// Allow reports whether one more hit on key is within the budget, and charges it when
// it is. It is the check-and-charge the every-request tiers need, atomic because the
// whole of it happens under the limiter's mutex.
//
// It answers false when the store fails or when a capped limiter's current window is full
// and key is not yet counted in it (a key already counted in the current window keeps its
// own budget): a limiter that cannot count refuses rather than admits (#276, #950).
func (l *Limiter) Allow(key string) bool {
	return l.Check(key) == VerdictAllowed
}

// Check reports whether one more hit on key is admitted, charging it when it is, and
// distinguishes a key exceeding its own budget (VerdictLimitExceeded) from a capped
// limiter refusing an uncounted key because the current window is full
// (VerdictLimiterFull).
//
// A store error answers VerdictLimitExceeded (fail closed).
func (l *Limiter) Check(key string) Verdict {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkLocked(key)
}

// Rate returns the decayed hit count for key without charging anything. The
// failures-only tier reads it to decide whether a request may be reserved, and applies
// its own predicate to the result.
func (l *Limiter) Rate(key string) (float64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	current, previous, elapsed := l.windows(l.now())
	curr, prev, err := l.store.Get(key, current, previous)
	if err != nil {
		return 0, err
	}
	return l.rate(curr, prev, elapsed), nil
}

// Add charges one hit against key without checking the budget. The failures-only tier
// calls it to record a failure it has already decided to count.
func (l *Limiter) Add(key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	current, _, _ := l.windows(l.now())
	return l.store.Add(key, current)
}

// checkLocked is Check's body. The caller holds l.mu.
func (l *Limiter) checkLocked(key string) Verdict {
	current, previous, elapsed := l.windows(l.now())
	curr, prev, err := l.store.Get(key, current, previous)
	if err != nil {
		return VerdictLimitExceeded
	}
	if int(math.Round(l.rate(curr, prev, elapsed)))+1 > l.limit {
		return VerdictLimitExceeded
	}
	err = l.store.Add(key, current)
	if errors.Is(err, errStoreFull) {
		return VerdictLimiterFull
	}
	if err != nil {
		return VerdictLimitExceeded
	}
	return VerdictAllowed
}

// windows returns the start of the window now falls in, the start of the one before
// it, and how far into the current window now is.
//
// now is always at or after the anchor: both come from the same clock, and the anchor
// is taken when the limiter is built. Production reads time.Now, whose monotonic
// reading makes Sub immune to a wall-clock step, and the tests' clock only advances.
func (l *Limiter) windows(now time.Time) (current, previous time.Time, elapsed time.Duration) {
	current = l.anchor.Add(now.Sub(l.anchor).Truncate(l.window))
	return current, current.Add(-l.window), now.Sub(current)
}

// rate decays the previous window's count by how far into the current window the
// request arrived, and adds the current window's.
func (l *Limiter) rate(curr, prev int, elapsed time.Duration) float64 {
	return float64(prev)*float64(l.window-elapsed)/float64(l.window) + float64(curr)
}
