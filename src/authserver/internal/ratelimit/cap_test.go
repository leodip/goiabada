package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func newCappedAt(c *clock, limit int, window time.Duration, maxKeys int) *Limiter {
	l := NewCapped(limit, window, maxKeys)
	l.now = c.now
	l.anchor = c.t
	return l
}

// TestLimiter_CappedRefusesNewKeysAndKeepsCountingKnown verifies that a capped limiter
// admits up to maxKeys distinct keys in the current window, refuses any uncounted key past
// the cap with VerdictLimiterFull without adding an entry, and keeps counting already-counted
// keys against their own budget (#950 decision 3).
func TestLimiter_CappedRefusesNewKeysAndKeepsCountingKnown(t *testing.T) {
	c := newClock()
	l := newCappedAt(c, 5, testWindow, 3)

	if got := l.MaxKeys(); got != 3 {
		t.Fatalf("MaxKeys() = %d, want 3", got)
	}

	for _, k := range []string{"k1", "k2", "k3"} {
		if got := l.Check(k); got != VerdictAllowed {
			t.Fatalf("Check(%q) = %v, want VerdictAllowed", k, got)
		}
	}
	if got := heldKeys(t, l); got != 3 {
		t.Fatalf("heldKeys = %d, want 3", got)
	}

	// Past the cap, a key not yet counted in the current window is refused as full and
	// adds nothing to the store.
	if got := l.Check("k4"); got != VerdictLimiterFull {
		t.Errorf("Check(k4) at cap = %v, want VerdictLimiterFull", got)
	}
	if l.Allow("k4") {
		t.Error("Allow(k4) at cap = true, want false")
	}
	if got := heldKeys(t, l); got != 3 {
		t.Errorf("heldKeys after cap refusal = %d, want 3: refused keys must add no entry", got)
	}
	mustRate(t, l, "k4", 0)

	// A key already counted in the current window keeps its own count and budget.
	for hit := 2; hit <= 5; hit++ {
		if got := l.Check("k1"); got != VerdictAllowed {
			t.Fatalf("known key k1 hit #%d at cap = %v, want VerdictAllowed", hit, got)
		}
	}
	mustRate(t, l, "k1", 5)
	if got := heldKeys(t, l); got != 3 {
		t.Errorf("heldKeys after known-key hits = %d, want 3", got)
	}

	// Exceeding the known key's own budget at the cap is VerdictLimitExceeded, not
	// VerdictLimiterFull.
	if got := l.Check("k1"); got != VerdictLimitExceeded {
		t.Errorf("known key k1 hit #6 at cap = %v, want VerdictLimitExceeded", got)
	}

	// Another distinct uncounted key is still refused as full.
	if got := l.Check("k5"); got != VerdictLimiterFull {
		t.Errorf("Check(k5) at cap = %v, want VerdictLimiterFull", got)
	}
	if got := heldKeys(t, l); got != 3 {
		t.Errorf("heldKeys after second cap refusal = %d, want 3", got)
	}
}

// TestLimiter_CapResetsOnWindowRoll verifies that the cap applies per window: rolling into
// the next window frees all slots in the new current window, a key from the previous window
// that is not yet in the new current window is refused as full once the new window fills
// (unless its decayed rate already exceeds its own budget, which is VerdictLimitExceeded),
// and a Gate taken from the capped limiter rolls at the same boundary (#950 decisions 3 and 5).
func TestLimiter_CapResetsOnWindowRoll(t *testing.T) {
	c := newClock()
	l := newCappedAt(c, 5, testWindow, 3)
	gate := l.Gate()

	// Fill window 1: k1 spends its full budget of 5; k2 and k3 spend 1 each.
	for i := 0; i < 5; i++ {
		if got := l.Check("k1"); got != VerdictAllowed {
			t.Fatalf("setup: Check(k1) #%d = %v, want VerdictAllowed", i+1, got)
		}
	}
	for _, k := range []string{"k2", "k3"} {
		if got := l.Check(k); got != VerdictAllowed {
			t.Fatalf("setup: Check(%q) = %v, want VerdictAllowed", k, got)
		}
	}
	if got := l.Check("k4"); got != VerdictLimiterFull {
		t.Fatalf("window 1 Check(k4) = %v, want VerdictLimiterFull", got)
	}
	if !gate.First("full") {
		t.Fatal("window 1 first gate report = false, want true")
	}
	if gate.First("full") {
		t.Fatal("window 1 second gate report = true, want false")
	}

	// Advance into window 2 (1% elapsed): k1's decayed rate is 4.95 (round(4.95)+1 = 6 > 5),
	// k2's decayed rate is 0.99 (within budget of 5), and window 2 has 0 entries so far.
	c.advance(testWindow + testWindow/100)

	// Rolling freed the cap and the gate.
	if got := l.Check("k4"); got != VerdictAllowed {
		t.Fatalf("window 2 Check(k4) = %v, want VerdictAllowed", got)
	}
	if !gate.First("full") {
		t.Error("window 2 first gate report = false, want true")
	}
	for _, k := range []string{"k5", "k6"} {
		if got := l.Check(k); got != VerdictAllowed {
			t.Fatalf("window 2 Check(%q) = %v, want VerdictAllowed", k, got)
		}
	}
	if got := heldKeys(t, l); got != 6 {
		t.Fatalf("heldKeys in window 2 (3 curr + 3 prev) = %d, want 6", got)
	}

	// Window 2 is now full: brand-new key k7 is refused as full and adds nothing.
	if got := l.Check("k7"); got != VerdictLimiterFull {
		t.Errorf("window 2 Check(k7) = %v, want VerdictLimiterFull", got)
	}
	if got := heldKeys(t, l); got != 6 {
		t.Errorf("heldKeys after k7 refusal = %d, want 6", got)
	}

	// k2 was counted in the previous window only (not yet in window 2) and is within its
	// own budget: past window 2's cap it is refused as full and adds no entry to window 2.
	if got := l.Check("k2"); got != VerdictLimiterFull {
		t.Errorf("window 2 Check(k2) = %v, want VerdictLimiterFull", got)
	}
	mustRate(t, l, "k2", 0.99)
	if got := heldKeys(t, l); got != 6 {
		t.Errorf("heldKeys after k2 refusal = %d, want 6", got)
	}

	// k1 was counted in the previous window with 5 hits, so its decayed rate (4.95) already
	// exceeds its own budget: it is refused as VerdictLimitExceeded, not VerdictLimiterFull.
	if got := l.Check("k1"); got != VerdictLimitExceeded {
		t.Errorf("window 2 Check(k1) at decayed rate 4.95 = %v, want VerdictLimitExceeded", got)
	}

	// Two windows later, both previous maps drop and new keys are admitted again.
	c.advance(2 * testWindow)
	if got := l.Check("k7"); got != VerdictAllowed {
		t.Errorf("two windows later Check(k7) = %v, want VerdictAllowed", got)
	}
	if got := heldKeys(t, l); got != 1 {
		t.Errorf("heldKeys two windows later = %d, want 1", got)
	}
}

func TestLimiter_UncappedHasNoKeyCap(t *testing.T) {
	c := newClock()
	l := newAt(c, 5, testWindow)

	if got := l.MaxKeys(); got != 0 {
		t.Fatalf("uncapped MaxKeys() = %d, want 0", got)
	}
	for i := 0; i < 10; i++ {
		if got := l.Check(fmt.Sprintf("key-%d", i)); got != VerdictAllowed {
			t.Fatalf("uncapped Check(key-%d) = %v, want VerdictAllowed", i, got)
		}
	}
}

func TestLimiter_NewCappedPanicsOnNonPositiveCap(t *testing.T) {
	for _, capVal := range []int{0, -1, -100} {
		t.Run(fmt.Sprintf("maxKeys=%d", capVal), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("NewCapped(..., %d) did not panic, want panic", capVal)
				}
			}()
			NewCapped(5, testWindow, capVal)
		})
	}

	t.Run("maxKeys=1 is the lowest valid cap", func(t *testing.T) {
		c := newClock()
		l := newCappedAt(c, 5, testWindow, 1)
		if got := l.MaxKeys(); got != 1 {
			t.Fatalf("MaxKeys() = %d, want 1", got)
		}
		if got := l.Check("k1"); got != VerdictAllowed {
			t.Fatalf("Check(k1) = %v, want VerdictAllowed", got)
		}
		if got := l.Check("k2"); got != VerdictLimiterFull {
			t.Errorf("Check(k2) = %v, want VerdictLimiterFull", got)
		}
	})
}

// TestLimiter_CappedConcurrentCheckRespectsCap verifies that concurrent callers with
// distinct keys never admit more than maxKeys distinct keys in one window.
func TestLimiter_CappedConcurrentCheckRespectsCap(t *testing.T) {
	const capVal = 10
	const callers = 200
	l := NewCapped(5, testWindow, capVal)

	verdicts := make([]Verdict, callers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			verdicts[i] = l.Check(fmt.Sprintf("caller-%d@example.com", i))
		}(i)
	}
	close(start)
	wg.Wait()

	allowed, full, other := 0, 0, 0
	for _, v := range verdicts {
		switch v {
		case VerdictAllowed:
			allowed++
		case VerdictLimiterFull:
			full++
		default:
			other++
		}
	}
	if allowed != capVal || full != callers-capVal || other != 0 {
		t.Errorf("concurrent verdicts: allowed=%d, full=%d, other=%d; want allowed=%d, full=%d, other=0",
			allowed, full, other, capVal, callers-capVal)
	}
	if got := heldKeys(t, l); got != capVal {
		t.Errorf("heldKeys = %d, want %d", got, capVal)
	}
}
