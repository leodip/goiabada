package accounthandlers

import (
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

// consoleBaseURL is the admin console base URL every handler in these tests is built with. It is
// not the configuration's default, http://localhost:9091, so a handler building a redirect from
// anything but the value it was given cannot pass a test that reads the redirect (#441).
const consoleBaseURL = "https://console.example.test"

// newFlashTestStore is a real session store over an in-memory backend so tests verify round-trip
// session writes and clears rather than a stubbed store.
func newFlashTestStore() *sessionstore.ServerSideStore {
	store, err := sessionstore.NewServerSideStore(
		sessiontest.NewMemoryBackend(),
		sessionkeys.JWT,
		false,
		sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	if err != nil {
		panic(err)
	}
	return store
}
