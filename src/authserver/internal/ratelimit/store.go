package ratelimit

import (
	"crypto/sha256"
	"errors"
	"time"
)

// errStoreFull is returned by memStore.Add when a capped store's current window already holds
// maxKeys distinct keys and the incoming key is not yet counted in that window.
var errStoreFull = errors.New("ratelimit: store entry cap reached")

// store keeps the per-key counts of a limiter's current and previous window. The
// window boundaries are computed by the Limiter and handed in, so a store needs no
// clock of its own.
//
// Errors exist so that a store which can fail (or refuse an uncounted key at its entry cap)
// has a way to say so. The in-process store returns errStoreFull only when capped and full;
// a Limiter treats any error as a refusal, so a store that cannot count makes the limiter
// fail closed rather than admit the request (#276, #950).
//
// A store is called under the mutex of the Limiter that owns it, and needs no locking of
// its own.
//
// Unexported, with memStore its one production implementation and a failing store in this
// package's tests the only other: a store shared between processes is #394's question, and
// re-exporting this is the small change that would follow from it (#439).
type store interface {
	// Get reports the hits recorded for key in the current and the previous window.
	// It never evicts.
	Get(key string, current, previous time.Time) (curr, prev int, err error)
	// Add records one hit for key in the current window, evicting anything older
	// than the previous window first. A capped store returns errStoreFull without
	// recording anything when the current window is already at its entry cap and
	// key is not yet counted in it.
	Add(key string, current time.Time) error
}

// memStore is the in-process store: one map of counts for the current window and one
// for the previous, keyed by each key's SHA-256 digest and swapped when a write arrives
// in a later window. Every entry is a fixed-size [32]byte digest and a plain int count,
// so memory per entry does not depend on key length and no caller-supplied string is
// retained. When maxKeys > 0, the current window holds at most maxKeys distinct entries,
// refusing uncounted keys with errStoreFull until the window rolls. Eviction happens on
// write, so there is no goroutine and no timer to own. That is the eviction model httprate
// gave before this package replaced it, and the reason the replacement can be a drop-in
// (#276, #950).
//
// A limiter that stops receiving writes holds its last two windows of digests until the
// next write, which is bounded and is what the deployment already had.
//
// memStore holds no lock of its own: every access goes through the Limiter or Gate
// that owns it, which serialises callers with its mutex.
type memStore struct {
	// window is needed to tell one roll from two: a write two or more windows on
	// must clear both maps rather than promote a stale current to previous.
	window time.Duration
	// maxKeys caps the number of distinct entries held in curr per window; 0 means uncapped.
	maxKeys int
	// Keys are stored as fixed-size SHA-256 digests and counts as plain ints, so
	// neither a caller-supplied string nor a per-entry pointer lives in the maps.
	curr, prev   map[[sha256.Size]byte]int
	latestWindow time.Time
}

func newMemStore(window time.Duration) *memStore {
	return newCappedMemStore(window, 0)
}

func newCappedMemStore(window time.Duration, maxKeys int) *memStore {
	return &memStore{
		window:  window,
		maxKeys: maxKeys,
		curr:    make(map[[sha256.Size]byte]int),
		prev:    make(map[[sha256.Size]byte]int),
	}
}

// Get implements store. It never returns an error.
func (s *memStore) Get(key string, current, previous time.Time) (int, int, error) {
	curr, prev := s.get(key, current, previous)
	return curr, prev, nil
}

// Add implements store. When the store is capped (maxKeys > 0) and the current window
// already holds maxKeys distinct keys, an uncounted key is refused with errStoreFull and
// the store is left unchanged.
func (s *memStore) Add(key string, current time.Time) error {
	s.roll(current)
	k := digestKey(key)
	if s.maxKeys > 0 {
		if _, ok := s.curr[k]; !ok && len(s.curr) >= s.maxKeys {
			return errStoreFull
		}
	}
	s.curr[k]++
	return nil
}

// digestKey hashes key into the fixed-size map key memStore retains.
func digestKey(key string) [sha256.Size]byte {
	return sha256.Sum256([]byte(key))
}

// get reads without evicting. When the store's latest write is older than the window
// being asked about, the counts it holds belong to earlier windows and read as zero.
func (s *memStore) get(key string, current, previous time.Time) (int, int) {
	switch {
	case s.latestWindow.Equal(current):
		k := digestKey(key)
		return s.curr[k], s.prev[k]
	case s.latestWindow.Equal(previous):
		return 0, s.curr[digestKey(key)]
	default:
		return 0, 0
	}
}

// roll advances the window maps before a write, evicting anything older than the previous
// window. Fresh maps rather than clear(), so a flood of keys does not leave its backing
// capacity allocated for the life of the process.
func (s *memStore) roll(current time.Time) {
	switch {
	case s.latestWindow.Equal(current):
		// Same window as the last write: nothing to evict.
	case current.Equal(s.latestWindow.Add(s.window)):
		// One roll: the current window's counts become the previous window's.
		s.prev, s.curr = s.curr, make(map[[sha256.Size]byte]int)
	default:
		// Two or more windows on (or the first write ever): nothing held is recent
		// enough to count. Fresh maps rather than clear(), so a flood of keys does
		// not leave its backing capacity allocated for the life of the process.
		s.prev, s.curr = make(map[[sha256.Size]byte]int), make(map[[sha256.Size]byte]int)
	}
	s.latestWindow = current
}

// add implements gateStore: it evicts and records one hit for key in the current window
// without a cap (audit gates are uncapped and have no failure path).
//
// Each key is hashed with SHA-256 into a fixed-size [32]byte map key before storage, so
// an entry's size does not depend on what the caller submitted and the map holds no
// reference to the caller's string or its backing array. A rate-limit key is often a
// substring of a parsed request body -- the account key comes from the submitted form,
// whose backing array also holds the submitted password -- and storing the digest instead
// of the string means neither that backing array nor a cloned copy of the key is retained,
// and counts can be plain ints updated in place rather than values behind pointers (#276,
// #950).
//
// SHA-256 is 256 bits wide, so making two distinct keys share a bucket requires a SHA-256
// collision (around 2^128 attempts) or a second preimage for a chosen target (around
// 2^256), preserving bucket isolation without keeping exact key strings.
func (s *memStore) add(key string, current time.Time) {
	s.roll(current)
	s.curr[digestKey(key)]++
}
