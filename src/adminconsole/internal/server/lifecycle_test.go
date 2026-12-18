package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/config"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The admin console's copy of the auth server's lifecycle cases, over its own copy of serveAndDrain
// (#426, #390 section B). Before #426 the console had none of this: each server was local to the
// goroutine serving it, nothing could shut one down, and SIGTERM cut off every request in flight.
// Start's servers listen on the configured ports, so these cases hand serveAndDrain the same
// newHTTPServer on an ephemeral port.

// heldHandler answers only once release is closed, and says when a request has reached it.
type heldHandler struct {
	entered chan struct{}
	release chan struct{}
}

func newHeldHandler() *heldHandler {
	return &heldHandler{entered: make(chan struct{}), release: make(chan struct{})}
}

func (h *heldHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	close(h.entered)
	<-h.release
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("the held response"))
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
// gets the whole answer, and the function returns nil only after that.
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- serveAndDrain(ctx, []listener{served, second}) }()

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

	records := logs.Records()
	assert.Equal(t, []string{"shutdown signal received", "listeners drained", "shutdown complete"}, messages(records))
	assertNoErrorRecord(t, records)
}

// A listener that fails is no reason to cut off what the other one is answering: the function drains
// the healthy listener and only then returns the failure, returned rather than logged, and never
// http.ErrServerClosed, which the healthy listener's serve call returns once it is drained. The
// console's old loop exited on the first result from either listener, that one included.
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

	returned := make(chan error, 1)
	go func() { returned <- serveAndDrain(context.Background(), []listener{healthy, failing}) }()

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

	records := logs.Records()
	assert.Equal(t, []string{"listeners drained", "shutdown complete"}, messages(records),
		"no signal arrived, so none is recorded")
	assertNoErrorRecord(t, records)
}

// With no listener configured Start refuses before it builds a route, and says so as a returned
// error, which main logs once before it exits; the console's Start used to exit the process itself
// (#426, #390 section B). The Server here has no router, so reaching one would panic rather than
// return.
func TestStart_WithNoListenerRefusesBeforeStartingAnything(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	// Both ports are set, so it is the empty hosts that disable the two listeners.
	s := &Server{cfg: &config.Config{AdminConsole: config.AdminConsoleConfig{
		ListenPortHTTPS: 9444,
		ListenPortHTTP:  9091,
	}}}
	err := s.Start(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no listener is enabled")
	assert.Contains(t, err.Error(), "admin console", "the refusal names the binary it stops")
	assertNoErrorRecord(t, logs.Records())
}
