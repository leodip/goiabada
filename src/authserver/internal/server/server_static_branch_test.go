package server

import (
	"database/sql"
	"github.com/stretchr/testify/mock"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/handlers"
	"github.com/leodip/goiabada/authserver/internal/introspectionmetrics"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/revocationmetrics"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/tokenmetrics"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/routing"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The static file branch carries neither the settings read nor the session load (#266
// decision 17).
//
// This cannot be asserted anywhere but here. middleware.Settings and httpmw.CookieReset
// both have their own tests and both pass whatever router they are mounted on; what decides
// the cost of a page view is which branch serveStaticFiles registers against, and that is a
// property of this file alone.
//
// The cost it removes is not marginal. An auth page references seven same-origin assets and
// an admin console page nine to eleven, middleware.Settings reads settings from the database
// uncached on every request, and after #266 a session load is a database read too. Mounted
// on the root, one page view would cost seven settings reads and seven session reads for
// files that can use neither.
//
// datamocks.NewDatabase(t) fails the test on any call nobody expected, so the absence of a
// GetSettingsByID expectation in the static case IS the assertion.

func TestInitMiddleware_StaticFilesSkipTheSettingsAndSessionChain(t *testing.T) {
	database := datamocks.NewDatabase(t)

	s := newStaticBranchTestServer(database)
	app := s.initMiddleware().pages
	s.serveStaticFiles()
	app.Get("/auth/authorize", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	s.router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/static/probe.css", nil))

	result := recorder.Result()
	defer func() { _ = result.Body.Close() }()

	require.Equal(t, http.StatusOK, result.StatusCode, "the file must still be served")
	database.AssertNotCalled(t, "GetSettingsByID", mock.Anything, nilTx, int64(1))
}

// TestInitMiddleware_ApplicationRoutesKeepTheSettingsAndSessionChain is the other half, and
// without it the case above is satisfied by a chain that was never mounted at all.
func TestInitMiddleware_ApplicationRoutesKeepTheSettingsAndSessionChain(t *testing.T) {
	database := datamocks.NewDatabase(t)
	// A page reads the default brand; none leaves it automatic, in the built-in colors.
	database.On("GetDefaultBrand", mock.Anything, mock.Anything).Return(nil, nil).Maybe()
	database.On("GetSettingsByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.Settings{ID: 1}, nil).Once()

	s := newStaticBranchTestServer(database)
	app := s.initMiddleware().pages
	s.serveStaticFiles()

	reached := false
	app.Get("/auth/authorize", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	s.router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/authorize", nil))

	assert.True(t, reached, "the request must reach the handler")
	database.AssertExpectations(t)
	database.AssertNumberOfCalls(t, "GetSettingsByID", 1)
}

// nilTx is the transaction middleware.Settings passes, spelled out so AssertNotCalled names
// the exact call it is denying rather than any call at all.
var nilTx = (*sql.Tx)(nil)

// testProfilePictureMaxSizeBytes is the configured image size newStaticBranchTestServer hands the
// chain. It is not the default, so a body-limit row that read the default instead of the
// configured value would admit the row's bound plus one byte and fail
// TestBodyLimitPolicy_EachRowAtItsBoundary (#434).
const testProfilePictureMaxSizeBytes = 100 << 10

func newStaticBranchTestServer(database *datamocks.Database) *Server {
	cfg := &config.Config{}
	cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes

	registry := metrics.NewRegistry()
	return &Server{
		router:               routing.New(),
		database:             database,
		sessionStore:         newTestSessionStore(),
		staticFS:             fstest.MapFS{"probe.css": &fstest.MapFile{Data: []byte("body{}")}},
		cfg:                  cfg,
		metrics:              registry,
		tokenMetrics:         tokenmetrics.Register(registry),
		revocationMetrics:    revocationmetrics.Register(registry),
		introspectionMetrics: introspectionmetrics.Register(registry),
	}
}

// newTestSessionStore is the real store over an in-memory backend, which is what these
// tests drive now that the browser session is a row rather than a cookie (#266). It
// replaces a cookie store built from a random key: nothing here asserts on the cookie's
// contents, so what the double owed was a working Get and Save, and the real store over
// sessiontest.NewMemoryBackend gives both without a second implementation of either.
//
// The keys are literals rather than freshly generated ones, matching the pattern the
// store's other test callers already use. They never vary and nothing reads them, so
// generating them would only add an error to check in a helper that cannot fail.
func newTestSessionStore() *sessionstore.ConditionalStore {
	return newTestSessionStoreOver(sessiontest.NewMemoryBackend())
}

// newTestSessionStoreOver is newTestSessionStore over a backend the caller holds, for a test
// that counts what the store writes.
func newTestSessionStoreOver(backend sessionstore.ConditionalBackend) *sessionstore.ConditionalStore {
	store, err := sessionstore.NewServerSideStore(
		backend,
		sessionkeys.SessionIdentifier,
		false,
		sessionstore.PersistentCookie(sessiontest.KeepEverySignedInSession),
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	if err != nil {
		// The keys are literals above and the derivation cannot fail on them, so this is
		// unreachable. Panicking rather than dropping it keeps it that way.
		panic(err)
	}
	conditional, err := sessionstore.NewConditionalStore(store, backend)
	if err != nil {
		panic(err)
	}
	return conditional
}

// testTokenProofs checks DPoP proofs for the token endpoint the way main builds the check, for
// a server whose tests send none.
func testTokenProofs(t *testing.T) handlers.TokenProofs {
	t.Helper()
	checker, err := dpop.NewChecker("https://auth.example.com")
	require.NoError(t, err)
	return handlers.TokenProofs{Checker: checker, Nonces: dpop.NewNonces([]byte("a session authentication key for the tests"), nil)}
}
