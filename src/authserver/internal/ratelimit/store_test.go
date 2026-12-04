package ratelimit

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
)

func mustHexDigest(t *testing.T, s string) [sha256.Size]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("setup: invalid hex digest %q: %v", s, err)
	}
	if len(b) != sha256.Size {
		t.Fatalf("setup: digest %q is %d bytes, want %d", s, len(b), sha256.Size)
	}
	var out [sha256.Size]byte
	copy(out[:], b)
	return out
}

// assertDigestMap verifies that m is a map keyed by fixed-size SHA-256 digests with plain
// int counts (no caller strings, no clones, and no per-entry pointers).
func assertDigestMap(t *testing.T, name string, m any) map[[sha256.Size]byte]int {
	t.Helper()
	wantType := reflect.TypeFor[map[[sha256.Size]byte]int]()
	gotType := reflect.TypeOf(m)
	if gotType != wantType {
		t.Fatalf("%s has type %v, want %v: the in-process store must key by SHA-256 digest with plain int counts",
			name, gotType, wantType)
	}
	return m.(map[[sha256.Size]byte]int)
}

// TestMemStore_KeysBySHA256Digest pins that the in-process store for every limiter and audit
// gate keys its maps by fixed-size SHA-256 digests with plain int counts, never storing the
// caller's string, a clone of it, or a count behind a pointer (#276, #950).
func TestMemStore_KeysBySHA256Digest(t *testing.T) {
	// printf 'person@example.com' | sha256sum
	personDigest := mustHexDigest(t, "542d240129883c019e106e3b1b2d3f3cb3537c43c425364de8e951d5a3083345")
	// printf 'other@example.com' | sha256sum
	otherDigest := mustHexDigest(t, "5b71ed5f946240dc76f3b7c24bdcbbc3528284ec5f4519249fb702686f0df5b8")

	t.Run("limiter", func(t *testing.T) {
		c := newClock()
		l := newAt(c, 5, testWindow)

		// The shape r.PostFormValue returns: a substring of the parsed body, sharing its
		// backing array with the credential beside it.
		body1 := "email=person@example.com&password=credential-marker"
		body2 := "email=person@example.com&password=another-marker"
		if !l.Allow(body1[6:24]) {
			t.Fatal("first Allow refused, want admitted")
		}
		if !l.Allow(body2[6:24]) {
			t.Fatal("second Allow refused, want admitted")
		}

		s, ok := l.store.(*memStore)
		if !ok {
			t.Fatalf("store is %T, want *memStore", l.store)
		}
		curr := assertDigestMap(t, "s.curr", s.curr)
		prev := assertDigestMap(t, "s.prev", s.prev)
		if len(curr) != 1 || curr[personDigest] != 2 {
			t.Errorf("curr = %v, want single entry %x with count 2", curr, personDigest)
		}
		if len(prev) != 0 {
			t.Errorf("prev has %d entries before roll, want 0", len(prev))
		}

		c.advance(testWindow)
		if !l.Allow("other@example.com") {
			t.Fatal("Allow after roll refused, want admitted")
		}

		curr = assertDigestMap(t, "s.curr after roll", s.curr)
		prev = assertDigestMap(t, "s.prev after roll", s.prev)
		if len(prev) != 1 || prev[personDigest] != 2 {
			t.Errorf("prev after roll = %v, want single entry %x with count 2", prev, personDigest)
		}
		if len(curr) != 1 || curr[otherDigest] != 1 {
			t.Errorf("curr after roll = %v, want single entry %x with count 1", curr, otherDigest)
		}
		mustRate(t, l, "person@example.com", 2)
		mustRate(t, l, "other@example.com", 1)
	})

	t.Run("audit gate", func(t *testing.T) {
		c := newClock()
		g := newAt(c, 5, testWindow).Gate()

		if !g.First("person@example.com") {
			t.Fatal("first First returned false, want true")
		}
		if g.First("person@example.com") {
			t.Fatal("second First in same window returned true, want false")
		}

		s, ok := g.store.(*memStore)
		if !ok {
			t.Fatalf("gate store is %T, want *memStore", g.store)
		}
		curr := assertDigestMap(t, "gate s.curr", s.curr)
		prev := assertDigestMap(t, "gate s.prev", s.prev)
		if len(curr) != 1 || curr[personDigest] != 1 {
			t.Errorf("gate curr = %v, want single entry %x with count 1", curr, personDigest)
		}
		if len(prev) != 0 {
			t.Errorf("gate prev has %d entries before roll, want 0", len(prev))
		}

		c.advance(testWindow)
		if !g.First("other@example.com") {
			t.Fatal("First after roll returned false, want true")
		}

		curr = assertDigestMap(t, "gate s.curr after roll", s.curr)
		prev = assertDigestMap(t, "gate s.prev after roll", s.prev)
		if len(prev) != 1 || prev[personDigest] != 1 {
			t.Errorf("gate prev after roll = %v, want single entry %x with count 1", prev, personDigest)
		}
		if len(curr) != 1 || curr[otherDigest] != 1 {
			t.Errorf("gate curr after roll = %v, want single entry %x with count 1", curr, otherDigest)
		}
	})

	t.Run("in-process failure limiter", func(t *testing.T) {
		c := newClock()
		f := newFailureAt(c, 5, testWindow)

		if !fail(t, f, "person@example.com") {
			t.Fatal("first failure refused, want admitted")
		}

		s, ok := f.rl.store.(*memStore)
		if !ok {
			t.Fatalf("failure limiter store is %T, want *memStore", f.rl.store)
		}
		curr := assertDigestMap(t, "failure limiter s.curr", s.curr)
		if len(curr) != 1 || curr[personDigest] != 1 {
			t.Errorf("failure limiter curr = %v, want single entry %x with count 1", curr, personDigest)
		}
	})
}

// TestMemStore_KeysSharingALongPrefixStayIsolated pins that the store hashes the full key
// rather than truncating it to fit the 32-byte map key.
func TestMemStore_KeysSharingALongPrefixStayIsolated(t *testing.T) {
	prefix := strings.Repeat("a", sha256.Size)
	keyA := prefix + "-one@example.com"
	keyB := prefix + "-two@example.com"

	t.Run("limiter", func(t *testing.T) {
		c := newClock()
		l := newAt(c, 2, testWindow)

		for i := 1; i <= 2; i++ {
			if !l.Allow(keyA) {
				t.Fatalf("setup: Allow #%d for keyA refused, want admitted", i)
			}
		}
		if l.Allow(keyA) {
			t.Fatal("keyA admitted past budget of 2")
		}
		for i := 1; i <= 2; i++ {
			if !l.Allow(keyB) {
				t.Errorf("Allow #%d for keyB refused despite its own budget: two keys sharing a 32-byte prefix collided", i)
			}
		}
		if l.Allow(keyB) {
			t.Error("keyB admitted past budget of 2")
		}
		mustRate(t, l, keyA, 2)
		mustRate(t, l, keyB, 2)
	})

	t.Run("audit gate", func(t *testing.T) {
		c := newClock()
		g := newAt(c, 2, testWindow).Gate()

		if !g.First(keyA) {
			t.Fatal("setup: first report for keyA refused")
		}
		if !g.First(keyB) {
			t.Error("first report for keyB refused: two keys sharing a 32-byte prefix collided in Gate")
		}
		if g.First(keyA) || g.First(keyB) {
			t.Error("second report in same window admitted")
		}
	})
}
