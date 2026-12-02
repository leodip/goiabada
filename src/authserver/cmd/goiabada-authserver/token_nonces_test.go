package main

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/core/sessionstore"
)

// Pins the auth server's startup wiring for DPoP nonces: main hands both the current session
// authentication key and, when configured, the previous one to dpop.NewNonces. Without this,
// every dpop and handler test still passes while a deployed auth server drops the previous key
// during a session key rotation (#893).
func TestNewTokenNonces_WiresCurrentAndOptionalPreviousAuthenticationKey(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	oldPair := sessionstore.KeyPair{
		AuthenticationKey: []byte(strings.Repeat("a", 64)),
		EncryptionKey:     []byte(strings.Repeat("b", 32)),
	}
	newPair := sessionstore.KeyPair{
		AuthenticationKey: []byte(strings.Repeat("c", 64)),
		EncryptionKey:     []byte(strings.Repeat("d", 32)),
	}
	thirdAuthKey := []byte(strings.Repeat("e", 64))

	oldNonce := dpop.NewNonces(oldPair.AuthenticationKey, nil).Mint(now)
	newNonce := dpop.NewNonces(newPair.AuthenticationKey, nil).Mint(now)
	thirdNonce := dpop.NewNonces(thirdAuthKey, nil).Mint(now)
	oldEncNonce := dpop.NewNonces(oldPair.EncryptionKey, nil).Mint(now)
	newEncNonce := dpop.NewNonces(newPair.EncryptionKey, nil).Mint(now)

	t.Run("with previous pair configured", func(t *testing.T) {
		nonces := newTokenNonces(newPair, &oldPair)

		minted := nonces.Mint(now)
		assert.True(t, dpop.NewNonces(newPair.AuthenticationKey, nil).Accepts(minted, now), "mints under the current authentication key")
		assert.False(t, dpop.NewNonces(oldPair.AuthenticationKey, nil).Accepts(minted, now), "does not mint under the previous authentication key")
		assert.False(t, dpop.NewNonces(newPair.EncryptionKey, nil).Accepts(minted, now), "does not mint under the encryption key")

		assert.True(t, nonces.Accepts(newNonce, now), "accepts a nonce minted under the current authentication key")
		assert.True(t, nonces.Accepts(oldNonce, now), "accepts a nonce minted under the previous authentication key")
		assert.False(t, nonces.Accepts(thirdNonce, now), "refuses a nonce minted under an unconfigured key")
		assert.False(t, nonces.Accepts(oldEncNonce, now), "refuses a nonce minted under the previous encryption key")
		assert.False(t, nonces.Accepts(newEncNonce, now), "refuses a nonce minted under the current encryption key")
	})

	t.Run("without previous pair configured", func(t *testing.T) {
		nonces := newTokenNonces(newPair, nil)

		minted := nonces.Mint(now)
		assert.True(t, dpop.NewNonces(newPair.AuthenticationKey, nil).Accepts(minted, now), "mints under the current authentication key")
		assert.True(t, nonces.Accepts(newNonce, now), "accepts a nonce minted under the current authentication key")
		assert.False(t, nonces.Accepts(oldNonce, now), "refuses another key's nonce when no previous pair is configured")
		assert.False(t, nonces.Accepts(dpop.NewNonces([]byte{}, nil).Mint(now), now), "refuses an empty-key nonce when no previous pair is configured")
	})
}
