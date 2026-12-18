package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/afterresponse"
	"github.com/leodip/goiabada/authserver/internal/cleanup"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/shutdownbudget"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The lifecycle Start runs once its listeners are built: serve until the process is told to stop or
// a listener fails, then drain every listener and only then stop the worker (#426, #390 R16). Start
// itself cannot be driven to that point here, since its servers listen on the configured ports, so
// these cases hand serveAndDrain the same newHTTPServer on an ephemeral port.

// heldHandler answers only once release is closed, and says when a request has reached it and when
// it has written its answer.
type heldHandler struct {
	entered  chan struct{}
	release  chan struct{}
	answered atomic.Bool
}

func newHeldHandler() *heldHandler {
	return &heldHandler{entered: make(chan struct{}), release: make(chan struct{})}
}

func (h *heldHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	close(h.entered)
	<-h.release
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("the held response"))
	h.answered.Store(true)
}

// servedOnLoopback is the listener Start builds, served on an ephemeral loopback port.
func servedOnLoopback(t *testing.T, handler http.Handler) listener {
	t.Helper()

	return servedOnLoopbackAs(t, newHTTPServer("127.0.0.1", 0, handler))
}

// servedOnLoopbackAs is servedOnLoopback for a listener built by a constructor of its own, such as
// the HTTP listener's, with its address moved to an ephemeral port on 127.0.0.1.
func servedOnLoopbackAs(t *testing.T, srv *http.Server) listener {
	t.Helper()

	ln, err := net.Listen("tcp", srv.Addr)
	require.NoError(t, err)
	srv.Addr = ln.Addr().String()
	t.Cleanup(func() { _ = srv.Close() })

	return listener{server: srv, serve: func() error { return srv.Serve(ln) }}
}

type clientResult struct {
	status int
	body   string
	err    error
}

// requestInBackground sends one GET and delivers what came back.
func requestInBackground(addr string) <-chan clientResult {
	result := make(chan clientResult, 1)
	go func() {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get("http://" + addr + "/")
		if err != nil {
			result <- clientResult{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		result <- clientResult{status: resp.StatusCode, body: string(body), err: err}
	}()
	return result
}

func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func messages(records []logtest.CapturedRecord) []string {
	var got []string
	for _, record := range records {
		got = append(got, record.Message)
	}
	return got
}

func assertNoErrorRecord(t *testing.T, records []logtest.CapturedRecord) {
	t.Helper()
	for _, record := range records {
		assert.Less(t, record.Level, slog.LevelError,
			"%q is an Error record: main writes the one record for what Start returns", record.Message)
	}
}

// A cancellation, which is what SIGTERM becomes in main, waits for the request in flight: its client
// gets the whole answer, the function returns nil only after that, and the worker stops only after
// the drain. Before #426 the console cut such a request off, and the auth server's drain lived in a
// method nothing could reach without the configured ports.
func TestServeAndDrain_CancellationWaitsForTheHeldRequest(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	held := newHeldHandler()
	release := sync.OnceFunc(func() { close(held.release) })
	defer release()
	served := servedOnLoopback(t, held)

	// The second listener must stop accepting requests even while the first is still answering.
	second := servedOnLoopback(t, http.NotFoundHandler())
	stopped := make(chan struct{})
	serve := second.serve
	second.serve = func() error {
		defer close(stopped)
		return serve()
	}

	// The first call is the one recorded, so a stop moved ahead of the drain is not hidden by a
	// second, correctly placed one.
	var workerStops int
	var recordsWhenTheWorkerStopped []string
	var answeredWhenTheWorkerStopped bool
	afterDrain := func() bool {
		workerStops++
		if workerStops == 1 {
			recordsWhenTheWorkerStopped = messages(logs.Records())
			answeredWhenTheWorkerStopped = held.answered.Load()
		}
		return true
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan error, 1)
	var drained bool
	go func() {
		var err error
		drained, err = serveAndDrain(ctx, []listener{served, second}, shutdownbudget.AuthServerListenerDrain, afterDrain)
		returned <- err
	}()

	response := requestInBackground(served.server.Addr)
	waitFor(t, held.entered, "the request to reach the handler")

	cancel()
	waitFor(t, stopped, "the second listener to stop accepting requests while the first drains")

	select {
	case err := <-returned:
		t.Fatalf("serveAndDrain returned (%v) while a request was still in flight", err)
	case <-time.After(200 * time.Millisecond):
	}

	release()

	got := waitFor(t, response, "the held response")
	require.NoError(t, got.err, "the request in flight must be answered, not cut off")
	assert.Equal(t, http.StatusOK, got.status)
	assert.Equal(t, "the held response", got.body)

	require.NoError(t, waitFor(t, returned, "serveAndDrain to return"),
		"a cancellation is a clean stop, and http.ErrServerClosed from the drained listener is not a failure")
	assert.True(t, drained, "every request finished and the background work stopped, so the database may close")

	assert.Equal(t, 1, workerStops, "the worker is stopped once")
	assert.True(t, answeredWhenTheWorkerStopped, "the worker must stop only after the listeners have drained")
	assert.Equal(t, []string{"shutdown signal received", "listeners drained"}, recordsWhenTheWorkerStopped,
		"the worker stops between the drain and the end of the shutdown")

	records := logs.Records()
	assert.Equal(t, []string{"shutdown signal received", "listeners drained", "shutdown complete"}, messages(records))
	assertNoErrorRecord(t, records)
}

// A request still running when the shutdown timeout ends is not drained: Shutdown returns at its
// deadline and leaves the handler running, so serveAndDrain says so, and main leaves the database
// open for the process exit rather than close the pool under that handler (#542 review). The
// background work still stops, and the shutdown is still said complete.
func TestServeAndDrain_ARequestOutlivingTheTimeoutIsNotDrained(t *testing.T) {
	logtest.CaptureSlog(t)

	held := newHeldHandler()
	served := servedOnLoopback(t, held)
	defer close(held.release)

	ctx, cancel := context.WithCancel(context.Background())
	var afterDrainRan atomic.Bool
	type result struct {
		drained bool
		err     error
	}
	returned := make(chan result, 1)
	go func() {
		drained, err := serveAndDrain(ctx, []listener{served}, 100*time.Millisecond,
			func() bool { afterDrainRan.Store(true); return true })
		returned <- result{drained, err}
	}()

	_ = requestInBackground(served.server.Addr)
	waitFor(t, held.entered, "the request to reach the handler")
	cancel()

	got := waitFor(t, returned, "serveAndDrain to return at the shutdown timeout")
	require.NoError(t, got.err, "a timed-out drain is reported as not drained, not as a listener failure")
	assert.False(t, got.drained, "a handler still running may still use the database")
	assert.True(t, afterDrainRan.Load(), "the background work is stopped all the same")
}

// Background work that outlives its own timeouts is not drained either: afterDrain says so, and
// serveAndDrain passes it on with every listener drained.
func TestServeAndDrain_BackgroundWorkOutlivingItsTimeoutIsNotDrained(t *testing.T) {
	logtest.CaptureSlog(t)

	served := servedOnLoopback(t, newHeldHandler())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	drained, err := serveAndDrain(ctx, []listener{served}, shutdownbudget.AuthServerListenerDrain, func() bool { return false })

	require.NoError(t, err)
	assert.False(t, drained, "a job or a sweep still running may still use the database")
}

// A listener that fails is no reason to cut off what the other one is answering: the function drains
// the healthy listener, stops the worker, and only then returns the failure. The failure is returned
// rather than logged, and is never http.ErrServerClosed, which the healthy listener's serve call
// returns once it is drained.
func TestServeAndDrain_AFailedListenerDrainsTheOtherFirst(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	held := newHeldHandler()
	healthy := servedOnLoopback(t, held)

	errBind := errors.New("the address is already in use")
	fail := make(chan struct{})
	failing := listener{
		server: newHTTPServer("127.0.0.1", 0, nil),
		serve: func() error {
			<-fail
			return errBind
		},
	}

	var workerStops atomic.Int32
	returned := make(chan error, 1)
	go func() {
		_, err := serveAndDrain(context.Background(), []listener{healthy, failing}, shutdownbudget.AuthServerListenerDrain,
			func() bool { workerStops.Add(1); return true })
		returned <- err
	}()

	response := requestInBackground(healthy.server.Addr)
	waitFor(t, held.entered, "the request to reach the handler")

	close(fail)

	select {
	case err := <-returned:
		t.Fatalf("serveAndDrain returned (%v) while the other listener was still answering", err)
	case <-time.After(200 * time.Millisecond):
	}

	close(held.release)

	got := waitFor(t, response, "the held response")
	require.NoError(t, got.err, "the healthy listener's request must be answered, not cut off")
	assert.Equal(t, http.StatusOK, got.status)

	err := waitFor(t, returned, "serveAndDrain to return")
	require.Error(t, err)
	require.ErrorIs(t, err, errBind, "the listener's own failure is what main reports")
	require.NotErrorIs(t, err, http.ErrServerClosed, "a drained listener is not a failure")
	assert.Contains(t, err.Error(), "127.0.0.1:0", "the failure names the listener it came from")
	assert.Equal(t, int32(1), workerStops.Load(), "the worker stops, once, on the failure path too")

	records := logs.Records()
	assert.Equal(t, []string{"listeners drained", "shutdown complete"}, messages(records),
		"no signal arrived, so none is recorded")
	assertNoErrorRecord(t, records)
}

// With no listener configured Start refuses before it starts the worker or builds a route, and says
// so as a returned error, which main logs once before it exits (#426, #390 R16). The Server here has
// no router and no worker, so reaching either would panic rather than return.
func TestStart_WithNoListenerRefusesBeforeStartingAnything(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	cfg := &config.Config{}
	cfg.AuthServer.ListenHostHTTPS, cfg.AuthServer.ListenHostHTTP = "", ""

	s := &Server{cfg: cfg}
	drained, err := s.Start(context.Background())

	require.Error(t, err)
	assert.True(t, drained, "nothing started, so nothing is using the database")
	assert.Contains(t, err.Error(), "no listener is enabled")
	assert.Contains(t, err.Error(), "auth server", "the refusal names the binary it stops")
	assertNoErrorRecord(t, logs.Records())
}

// Shutdown waits for the work a request handed off to finish after its response, once the
// listeners have drained, so a graceful stop loses no forgot-password record or mail (#404
// decision 8). The job here is released only after stopBackgroundWork has been seen to wait.
func TestStopBackgroundWork_WaitsForTheJobsInFlight(t *testing.T) {
	s := &Server{jobs: afterresponse.New(metrics.NewRegistry()), worker: cleanup.New(nil, metrics.NewRegistry())}

	release := make(chan struct{})
	var finished atomic.Bool
	s.jobs.Go(context.Background(), afterresponse.ClassRecovery, func(context.Context) {
		<-release
		finished.Store(true)
	})

	stopped := make(chan struct{})
	var done bool
	go func() {
		done = s.stopBackgroundWork()
		close(stopped)
	}()

	select {
	case <-stopped:
		t.Fatal("the shutdown did not wait for the job in flight")
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	waitFor(t, stopped, "the shutdown to finish once the job did")
	assert.True(t, finished.Load(), "the job ran to its end before the shutdown finished")
	assert.True(t, done, "the job finished and the worker had nothing running, so the database may close")
}
