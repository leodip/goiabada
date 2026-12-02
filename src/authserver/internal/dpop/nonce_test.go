package dpop_test

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/authserver/internal/dpop"
)

// Auth server instances sharing a configuration share a session authentication key; while a
// session key rotation is under way, an instance also holds its previous key, and another key is
// neither.
var (
	sessionKey         = []byte(strings.Repeat("k", 64))
	previousSessionKey = []byte(strings.Repeat("p", 64))
	otherSessionKey    = []byte(strings.Repeat("o", 64))
)

// RFC 9449 section 8.1: a nonce is one or more NQCHAR, %x21 / %x23-5B / %x5D-7E.
var nqchars = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

func TestNonces_MintAValueAProofCanCarry(t *testing.T) {
	nonce := dpop.NewNonces(sessionKey, nil).Mint(now)

	assert.Regexp(t, nqchars, nonce)
	assert.True(t, dpop.NewNonces(sessionKey, nil).Accepts(nonce, now))
}

// The nonce format and HKDF derivation stay compatible across a rolling upgrade (#893): this
// literal is the nonce the previous release minted for 64 ASCII "k" bytes at Unix second
// 1800000000, pinned for both minting under that current key and accepting under that previous key.
func TestNonces_KeepThePublishedNonceFormat(t *testing.T) {
	const previousReleaseNonce = "AAAAAGtJ0gA8--93FJinbfFH4U5iU48hKWfa2DoYq9oAqpgSKNEDFA"

	assert.Equal(t, previousReleaseNonce, dpop.NewNonces(sessionKey, nil).Mint(now))
	assert.True(t, dpop.NewNonces(otherSessionKey, sessionKey).Accepts(previousReleaseNonce, now))
}

// A nonce is good for ten minutes from the moment it was minted, at any instance sharing the key
// (#42 decision 7), and no longer.
func TestNonces_AreGoodForTenMinutes(t *testing.T) {
	nonce := dpop.NewNonces(sessionKey, nil).Mint(now)
	nonces := dpop.NewNonces(sessionKey, nil)

	assert.True(t, nonces.Accepts(nonce, now.Add(10*time.Minute)), "ten minutes on")
	assert.False(t, nonces.Accepts(nonce, now.Add(10*time.Minute+time.Second)), "a second past ten minutes")
	assert.False(t, nonces.Accepts(nonce, now.Add(24*time.Hour)), "a day on")
}

// An instance whose clock is a little behind the one that minted the nonce still takes it, for as
// long as the window the resources allow a proof's iat (#42 decision 8), so a client is not sent
// round a retry loop between two instances; a nonce from further ahead is refused.
func TestNonces_AllowAMinuteOfClockSkewBetweenInstances(t *testing.T) {
	nonce := dpop.NewNonces(sessionKey, nil).Mint(now)
	nonces := dpop.NewNonces(sessionKey, nil)

	assert.True(t, nonces.Accepts(nonce, now.Add(-60*time.Second)), "a minute behind")
	assert.False(t, nonces.Accepts(nonce, now.Add(-61*time.Second)), "more than a minute behind")
}

// Every instance accepts nonces minted under its current session authentication key and, while a
// previous key is configured, under its previous key, within each nonce's own ten minutes and
// minute of clock skew; minting always uses the current key (#42 decision 7, #893). With no
// previous key configured, or for a key that is neither current nor previous, another key's nonce
// is refused.
func TestNonces_AcceptTheCurrentAndPreviousKeys(t *testing.T) {
	withPrevious := dpop.NewNonces(sessionKey, previousSessionKey)
	withoutPrevious := dpop.NewNonces(sessionKey, nil)

	currentNonce := withPrevious.Mint(now)
	assert.Regexp(t, nqchars, currentNonce)
	assert.True(t, dpop.NewNonces(sessionKey, nil).Accepts(currentNonce, now), "minted under the current key")
	assert.False(t, dpop.NewNonces(previousSessionKey, nil).Accepts(currentNonce, now), "not minted under the previous key")
	assert.True(t, withPrevious.Accepts(currentNonce, now), "accepted under the current key")

	previousNonce := dpop.NewNonces(previousSessionKey, nil).Mint(now)
	assert.True(t, withPrevious.Accepts(previousNonce, now), "previous key's nonce accepted at mint time")
	assert.True(t, withPrevious.Accepts(previousNonce, now.Add(10*time.Minute)), "previous key's nonce accepted ten minutes on")
	assert.False(t, withPrevious.Accepts(previousNonce, now.Add(10*time.Minute+time.Second)), "previous key's nonce refused a second past ten minutes")
	assert.True(t, withPrevious.Accepts(previousNonce, now.Add(-60*time.Second)), "previous key's nonce accepted a minute behind")
	assert.False(t, withPrevious.Accepts(previousNonce, now.Add(-61*time.Second)), "previous key's nonce refused more than a minute behind")

	thirdNonce := dpop.NewNonces(otherSessionKey, nil).Mint(now)
	assert.False(t, withPrevious.Accepts(thirdNonce, now), "a key that is neither current nor previous is refused")
	assert.False(t, withoutPrevious.Accepts(previousNonce, now), "without a previous key, another key's nonce is refused")
	assert.False(t, withoutPrevious.Accepts(thirdNonce, now), "without a previous key, a third key's nonce is refused")

	// An empty previous key does not derive a second key anyone could compute.
	emptyKeyNonce := dpop.NewNonces([]byte{}, nil).Mint(now)
	assert.False(t, withoutPrevious.Accepts(emptyKeyNonce, now), "nil previous key refuses an empty-key nonce")
	assert.False(t, dpop.NewNonces(sessionKey, []byte{}).Accepts(emptyKeyNonce, now), "empty previous key refuses an empty-key nonce")

	// A previous key equal to current behaves as no separate previous key.
	sameAsCurrent := dpop.NewNonces(sessionKey, sessionKey)
	assert.True(t, sameAsCurrent.Accepts(currentNonce, now))
	assert.False(t, sameAsCurrent.Accepts(previousNonce, now))
}

// Only a nonce the server minted is accepted: an altered one, a truncated one, one extended or
// re-encoded, and values no server mints are refused.
func TestNonces_RefuseWhatTheServerDidNotMint(t *testing.T) {
	nonces := dpop.NewNonces(sessionKey, nil)
	nonce := nonces.Mint(now)

	flipped := []byte(nonce)
	if flipped[3] == 'A' {
		flipped[3] = 'B'
	} else {
		flipped[3] = 'A'
	}
	lastFlipped := []byte(nonce)
	if lastFlipped[len(lastFlipped)-2] == 'A' {
		lastFlipped[len(lastFlipped)-2] = 'B'
	} else {
		lastFlipped[len(lastFlipped)-2] = 'A'
	}

	for name, value := range map[string]string{
		"empty":                    "",
		"its timestamp altered":    string(flipped),
		"its tag altered":          string(lastFlipped),
		"a character short":        nonce[:len(nonce)-1],
		"a character longer":       nonce + "A",
		"padded":                   nonce + "==",
		"a line break inside":      nonce[:10] + "\n" + nonce[10:],
		"in standard base64":       strings.NewReplacer("-", "+", "_", "/").Replace(nonce) + "+",
		"a value no server mints":  "eyJhbGciOiJub25lIn0",
		"another key's nonce":      dpop.NewNonces(otherSessionKey, nil).Mint(now),
		"a nonce from an hour ago": nonces.Mint(now.Add(-time.Hour)),
		"a nonce from an hour on":  nonces.Mint(now.Add(time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, nonces.Accepts(value, now))
		})
	}
}
