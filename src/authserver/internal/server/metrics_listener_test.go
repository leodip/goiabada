package server

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/metrics/metricstest"
)

// The metrics listener and the HTTP metrics on the main router (#400 decisions 3 and 5). The
// listener is reached over a real socket, built by the constructor every listener is built by, so
// what is tested is the handler Start serves on it; the HTTP metrics are read the way a scraper
// reads them, from that handler's exposition after requests through the real chain.

// metricsContentType is the text exposition format 0.0.4's media type, which Prometheus 3 needs to
// accept a scrape (#400 decision 2).
const metricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// testPoolStats is what the database's pool reports in these tests, every field distinct so a
// family reading the wrong one shows.
var testPoolStats = sql.DBStats{
	MaxOpenConnections: 20,
	OpenConnections:    8,
	InUse:              3,
	Idle:               5,
	WaitCount:          11,
	WaitDuration:       1500 * time.Millisecond,
	MaxIdleClosed:      2,
	MaxIdleTimeClosed:  4,
	MaxLifetimeClosed:  6,
}

// newMetricsTestServer is the server main builds, through NewServer, with its routes registered as
// Start registers them. The database answers the settings read the application branch makes, and
// nothing else.
func newMetricsTestServer(t *testing.T) *Server {
	t.Helper()

	database := datamocks.NewDatabase(t)
	// A page reads the default brand; none leaves it automatic, in the built-in colors.
	database.On("GetDefaultBrand", mock.Anything, mock.Anything).Return(nil, nil).Maybe()
	database.On("GetSettingsByID", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return(&record.Settings{ID: 1, AppName: "Goiabada"}, nil).Maybe()
	database.On("PoolStats").Return(testPoolStats).Maybe()

	cfg := &config.Config{}
	cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes

	s := NewServer(routing.New(), database, newTestSessionStore(), nil, nil, cfg, testTokenProofs(t))
	s.registerRoutes()
	return s
}

// get sends one request to addr and answers its status, Content-Type and body.
func get(t *testing.T, method, url string) (int, string, string) {
	t.Helper()

	req, err := http.NewRequest(method, url, nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
}

// scrape reads the server's exposition through the metrics listener's handler.
func scrape(t *testing.T, s *Server) string {
	t.Helper()

	rec := httptest.NewRecorder()
	metricsHandler(s.metrics).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	return rec.Body.String()
}

// The listener answers GET /metrics with the exposition and 404 for every other path, the paths
// net/http/pprof and expvar register on Go's default mux included. Neither is linked any more, and
// rule 7 refuses both in every shipped binary (#462), so the default mux answers both 404 here: this
// test binary links the server package's whole production closure, so a dependency bringing either
// back makes it answer 200.
func TestMetricsListener_ServesTheExpositionAndNothingElse(t *testing.T) {
	for _, path := range []string{"/debug/pprof/", "/debug/vars"} {
		rec := httptest.NewRecorder()
		http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusNotFound, rec.Code,
			"the default mux answers %s in this binary, so something links net/http/pprof or expvar again", path)
	}

	s := newMetricsTestServer(t)
	served := servedOnLoopback(t, metricsHandler(s.metrics))
	go func() { _ = served.serve() }()
	base := "http://" + served.server.Addr

	status, contentType, body := get(t, http.MethodGet, base+"/metrics")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, metricsContentType, contentType)
	assert.Contains(t, body, "# TYPE goiabada_build_info gauge\n")
	assert.Contains(t, body, "# TYPE goiabada_http_requests_total counter\n")

	for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/vars", "/", "/metrics/", "/health", "/auth/token"} {
		pathStatus, _, pathBody := get(t, http.MethodGet, base+path)
		assert.Equal(t, http.StatusNotFound, pathStatus, "%s on the metrics listener", path)
		assert.NotContains(t, pathBody, "goiabada_", "%s on the metrics listener", path)
	}

	status, _, body = get(t, http.MethodPost, base+"/metrics")
	assert.Equal(t, http.StatusMethodNotAllowed, status, "the listener answers GET /metrics, not a POST")
	assert.NotContains(t, body, "goiabada_")
}

// The main listener has no /metrics: the endpoint is on its own listener so no gateway route
// publishes it (#400 decision 3).
func TestRegisterRoutes_TheMainRouterServesNoMetrics(t *testing.T) {
	s := newMetricsTestServer(t)

	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.NotContains(t, rec.Body.String(), "goiabada_http_requests_total")
}

// Every request the main router answers is counted by its route, method and status, and timed by
// route and method, a request no route answered under unmatched; a panic is counted as the 500 its
// client received, which holds only while the middleware sits above the panic recovery. A scrape,
// served by the metrics listener's own handler, is not a request the main router answered.
func TestRegisterRoutes_CountsTheRequestsTheMainRouterAnswers(t *testing.T) {
	s := newMetricsTestServer(t)
	s.router.Get("/probe/panic", func(http.ResponseWriter, *http.Request) { panic("a handler panicked") })

	for _, req := range []struct {
		target string
		status int
	}{
		{"/health", http.StatusOK},
		{"/health", http.StatusOK},
		{"/no/such/route", http.StatusNotFound},
		{"/probe/panic", http.StatusInternalServerError},
	} {
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, req.target, nil))
		require.Equal(t, req.status, rec.Code, "GET %s", req.target)
	}

	scrape(t, s)
	exposition := scrape(t, s)
	metricstest.CheckExposition(t, exposition)

	for _, line := range []string{
		`goiabada_http_requests_total{route="/health",method="GET",status="200"} 2`,
		`goiabada_http_requests_total{route="unmatched",method="GET",status="404"} 1`,
		`goiabada_http_requests_total{route="/probe/panic",method="GET",status="500"} 1`,
		`goiabada_http_request_duration_seconds_count{route="/health",method="GET"} 2`,
		`goiabada_http_request_duration_seconds_bucket{route="/health",method="GET",le="60"} 2`,
		`goiabada_build_info{version="development",commit="development"} 1`,
	} {
		assert.Contains(t, exposition, line+"\n")
	}
	assert.Contains(t, exposition, "# TYPE go_goroutines gauge\n")
	assert.Contains(t, exposition, "# TYPE go_memstats_heap_inuse_bytes gauge\n")
	assert.NotContains(t, exposition, `route="/metrics"`, "a scrape is not a request the main router answered")
	assert.Equal(t, 3, strings.Count(exposition, "goiabada_http_requests_total{"),
		"three series and no more: the two scrapes added none")
}

// The database pool is reported as the database reads it at the scrape, not when the server was
// built: NewServer registers the pool families over the database it is handed (#400 decision 5).
func TestNewServer_ReportsTheDatabasePoolAtEveryScrape(t *testing.T) {
	s := newMetricsTestServer(t)

	assert.Equal(t, []string{
		"goiabada_db_connections{state=\"idle\"} 5",
		"goiabada_db_connections{state=\"in_use\"} 3",
		"goiabada_db_connections_closed_total{reason=\"max_idle\"} 2",
		"goiabada_db_connections_closed_total{reason=\"max_idle_time\"} 4",
		"goiabada_db_connections_closed_total{reason=\"max_lifetime\"} 6",
		"goiabada_db_max_open_connections 20",
		"goiabada_db_wait_count_total 11",
		"goiabada_db_wait_duration_seconds_total 1.5",
	}, samplesOf(scrape(t, s), "goiabada_db_"))
}

// samplesOf answers the sample lines of a scrape whose names start with prefix.
func samplesOf(exposition, prefix string) []string {
	var out []string
	for _, line := range strings.Split(exposition, "\n") {
		if strings.HasPrefix(line, prefix) {
			out = append(out, line)
		}
	}
	return out
}

// The auth server's registry is held to the metrics catalog on the docs' Monitoring page, in both
// directions (#400 decision 4).
func TestMetricsCatalog_TheAuthServerRegistryIsTheDocumentedOne(t *testing.T) {
	s := newMetricsTestServer(t)

	guard.AssertMetricsCatalog(t, "site/src/content/docs/deploy/monitoring.mdx",
		"auth server", s.metrics.Families())
}
