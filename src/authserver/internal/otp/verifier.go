package otp

import (
	"time"
)

// StepSeconds is the TOTP time step in seconds, X in RFC 6238 section 4, counted from the
// Unix epoch (T0 = 0). GenerateKeyURL writes it into every key as period=30, and the step
// is what identifies a consumed code.
const StepSeconds = 30

const (
	// pastSteps and futureSteps are the accepted window around the current step: the
	// previous step and the current one, and no step after it (#142). RFC 6238 section 5.2
	// recommends "at most one time step is allowed as the network delay", which is the
	// previous step; the next step's code is what a fast device clock produces (and what one
	// guess in a million lands on), and accepting it doubled how long a stolen code stays
	// usable. MatchStep tells a code that matches only that next step apart instead, as
	// ClockAhead, so setup flows can tell the user to check the device's time while
	// stored-authenticator flows refuse, charge and count it as a wrong code and still audit
	// reason clock_ahead (#142, #950). The window pquerna/otp's totp.Validate applied before
	// the primitive became this package's (#646) was one step either side.
	pastSteps   = 1
	futureSteps = 0

	// lookbackSteps is how far below a step MatchStep looks for an earlier one
	// producing the same passcode. Derived from the window rather than written as a
	// literal, so changing the window changes this with it.
	//
	// Step A is acceptable while the current step is A-futureSteps through A+pastSteps,
	// pastSteps+futureSteps+1 current steps, so two steps producing one passcode are
	// acceptable over an unbroken run of current steps only when they are at most that
	// far apart: 2 under the window above. A wider pair has a gap in which the passcode
	// is refused, and by the time it is accepted again the authenticator is legitimately
	// displaying those same digits for a new step, which no marker recording a step can
	// tell apart (#111 decision 11).
	lookbackSteps = pastSteps + futureSteps + 1

	// maxLookbackScans bounds how far the walk in matchStepWith repeats, so resolving
	// a chain of colliding steps costs at most maxLookbackScans*lookbackSteps HMAC
	// computations. Reaching it refuses the passcode rather than answering with a step
	// that may not be the bottom of its chain, which fails in the same direction as
	// the error branches below: a refusal costs the user one code and their next one
	// works, while claiming a step above the bottom is a replay.
	//
	// The cap is not what makes the walk terminate. Each scan searches strictly below
	// the step it last found, so the loop is already a total function; what the cap
	// bounds is work per request, turning a bound of the whole step axis into a small
	// constant.
	//
	// 5 is read off an executed sweep of the step axis rather than rounded to a
	// comfortable number. Every scan that finds something
	// needs one more step producing the same six digits within lookbackSteps below the
	// last, and the sweep measured that link rate instead of assuming it: 55 links in
	// 20,000,000 steps over 4 secrets, 2.75e-06 per step against the 3.0e-06 an
	// independent-uniform model predicts. Links are independent, so a chain of n steps
	// is (3e-06)^(n-1) per presentation. That sweep, 19 years of one authenticator,
	// could not reach a chain of 3 at all. The criterion for the cap is that it must
	// first refuse at a chain whose expected count stays under one in a billion across
	// 1e18 presentations, an absurdly generous bound on every authentication every
	// deployment of this server will ever perform. 5 scans is the first value that
	// clears it, refusing at a chain of 6 steps, 2.4e-28 per presentation; the probe
	// prints the whole ladder so the number is checkable rather than asserted.
	maxLookbackScans = 5
)

// Match is what MatchStep found for a passcode.
type Match int

const (
	// NoMatch is a passcode no step in the window, or just after it, produces: a wrong
	// code. The zero value, so a Match nobody set refuses.
	NoMatch Match = iota
	// Matched is a passcode a step inside the window produces, and the only answer that
	// accepts it. The step MatchStep reports with it is the one to claim.
	Matched
	// ClockAhead is a passcode the step after the window produces and none inside it does (#142).
	// It is refused and names no step: setup callers tell the user to check the device's time
	// without spending failure budget, while stored-authenticator callers answer, charge and count
	// it as a wrong code and audit reason clock_ahead (#950).
	ClockAhead
)

// producesPasscode reports whether the given time step produces the passcode being
// verified. MatchStep supplies the HOTP of the user's secret at that step. A test
// supplies an explicit set of steps instead, which is the only way to reach a chain of
// colliding steps at all, since no secret anyone can enrol exhibits one (#111
// decision 12, which amends the seams for exactly this reason).
type producesPasscode func(step int64) (bool, error)

// MatchStep reports which time step produced passcode, within the accepted window of the
// previous and current step, so the caller can record that step as consumed. now is a
// parameter rather than read here so the window can be tested at a pinned instant.
//
// A passcode does not name a step. Several steps can produce the same six digits, so
// the step reported is the lowest one in the chain of such steps, found by walking
// lookbackSteps down at a time from the match. That answer is the same at every current
// step in one unbroken run of accepting steps, which is what makes the first claim of it
// refuse every later presentation in that run. Steps spread wider than lookbackSteps
// apart have a refused gap between their runs and so a different answer either side,
// which is the residual lookbackSteps records as inherent. Reporting the step that
// matched inside the window instead would let one passcode be consumed once against each
// colliding step as the window slides (#111 decision 11), and applying the lookback once
// rather than walking it would do the same for three or more colliding steps (#111
// decision 12). What is accepted does not change either way: only a match inside the
// window accepts, and the walk moves nothing but the answer.
//
// A passcode produced by the step after the window and by none inside it is ClockAhead,
// and names no step: it is not accepted, so there is nothing to claim. The walk does not
// run for it.
//
// A secret that decodes to no key, empty or whitespace alone, matches nothing (#111
// decision 9), refused where every secret is decoded, in decodeSecret.
func MatchStep(passcode string, secret string, now time.Time) (int64, Match) {
	produces := func(step int64) (bool, error) {
		//nolint:gosec // G115: steps count 30-second periods since 1970 from the current time, never negative
		return passcodeMatches(passcode, uint64(step), secret)
	}

	step, match, err := matchStepWith(produces, now.Unix()/StepSeconds)
	if err != nil {
		// Errors collapse to "no match" rather than propagating, as pquerna/otp's
		// totp.Validate did. A wrong-length passcode, an unparseable secret or one that
		// decodes to no key stays a generic incorrect-OTP response instead of becoming a 500.
		return 0, NoMatch
	}
	return step, match
}

// matchStepWith is MatchStep's step arithmetic over a step predicate rather than over
// the HMAC directly, so the walk below can be pinned against a chain of colliding steps
// that no real secret produces.
func matchStepWith(produces producesPasscode, current int64) (int64, Match, error) {
	lowest, matched, err := lowestMatch(produces, current-pastSteps, current+futureSteps)
	if err != nil {
		return 0, NoMatch, err
	}
	if !matched {
		// Checked only once nothing inside the window matched, so a passcode both an
		// accepted step and the next one produce is accepted as the accepted step's.
		ahead, err := produces(current + futureSteps + 1)
		if err != nil || !ahead {
			return 0, NoMatch, err
		}
		return 0, ClockAhead, nil
	}

	// Walk down from the matched step rather than searching one fixed interval below
	// the window. Three steps producing one passcode chain their acceptance ranges into
	// one unbroken run of current steps when each adjacent gap is at most lookbackSteps,
	// and one fixed interval then stops reaching the bottom of that chain while the run
	// is still live: the answer advances as the window slides, and the passcode is
	// consumed a second time with no refusal in between (#111 decision 12).
	//
	// Each scan takes the lowest step it finds. That is enough to reach the bottom of
	// the chain in one pass down: a higher step in the same scan is within lookbackSteps
	// of the step being searched below, so anything it could reach is itself within
	// lookbackSteps of the lowest one, and the next scan sees it.
	for scans := 1; ; scans++ {
		earlier, found, err := lowestMatch(produces, lowest-lookbackSteps, lowest-1)
		if err != nil {
			// Unreachable through MatchStep once the window has matched: the
			// predicate's errors are a secret that does not decode to a key and a
			// wrong-length passcode, and none depends on the step. Refused anyway rather than answered with a
			// step whose chain has not been walked to the bottom.
			return 0, NoMatch, err
		}
		if !found {
			return lowest, Matched, nil
		}
		if scans == maxLookbackScans {
			// A chain longer than anything reachable, so this is a fault rather than a
			// user. Refuse, for the reason maxLookbackScans records.
			return 0, NoMatch, nil
		}
		lowest = earlier
	}
}

// lowestMatch reports the lowest step in [lo, hi] that produces the passcode.
func lowestMatch(produces producesPasscode, lo int64, hi int64) (int64, bool, error) {
	for step := lo; step <= hi; step++ {
		ok, err := produces(step)
		if err != nil {
			return 0, false, err
		}
		if ok {
			return step, true, nil
		}
	}
	return 0, false, nil
}
