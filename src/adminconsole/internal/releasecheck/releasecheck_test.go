package releasecheck_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/releasecheck"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func waitForDuration(t *testing.T, waited <-chan time.Duration, done <-chan struct{}) time.Duration {
	t.Helper()
	select {
	case d := <-waited:
		return d
	case <-done:
		t.Fatal("Run exited before waiting for the next check")
		return 0
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the next scheduled wait")
		return 0
	}
}

// TestChecker_WhetherACheckRuns verifies that the checker makes no request when switched off or
// when the running build is not a release version under decision 6's grammar, and does make a
// request when switched on with a valid release or prerelease version.
func TestChecker_WhetherACheckRuns(t *testing.T) {
	t.Parallel()

	t.Run("switched off makes no request", func(t *testing.T) {
		t.Parallel()

		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.13.0"}`))
		}))
		defer srv.Close()

		checker := releasecheck.NewWithOptions("1.12.0", false, releasecheck.Options{
			URL:        srv.URL,
			HTTPClient: srv.Client(),
			Wait:       func(_ context.Context, _ time.Duration) bool { return false },
		})

		checker.Run(context.Background())

		assert.Equal(t, int32(0), hits.Load())
		got, ok := checker.AvailableRelease()
		assert.False(t, ok)
		assert.Empty(t, got)
	})

	nonReleaseVersions := []string{
		"",
		"development",
		"e2e-1a2b3c4d",
		"v1.12.0",
		"1.12",
		"1.12.0.1",
		"01.12.0",
		"1.02.0",
		"1.12.00",
		"1.12.0+build.1",
		"1.12.0-rc.1+build.1",
		"1.14.0-rc..1",
		"1.14.0-",
		"1.14.0-.1",
		"1.14.0-1.",
		"1.14.0-01",
		"1.14.0-rc.01",
		"1.14.0-rc_1",
	}
	for _, version := range nonReleaseVersions {
		t.Run("non-release version "+version+" makes no request", func(t *testing.T) {
			t.Parallel()

			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"tag_name":"v1.13.0"}`))
			}))
			defer srv.Close()

			checker := releasecheck.NewWithOptions(version, true, releasecheck.Options{
				URL:        srv.URL,
				HTTPClient: srv.Client(),
				Wait:       func(_ context.Context, _ time.Duration) bool { return false },
			})

			checker.Run(context.Background())

			assert.Equal(t, int32(0), hits.Load())
			got, ok := checker.AvailableRelease()
			assert.False(t, ok)
			assert.Empty(t, got)
		})
	}

	validRunningVersions := []struct {
		running string
		tag     string
		want    string
	}{
		{running: "1.12.0", tag: "v1.13.0", want: "1.13.0"},
		{running: "1.14.0-rc.1", tag: "v1.14.0", want: "1.14.0"},
		{running: "1.14.0-0", tag: "v1.14.0", want: "1.14.0"},
		{running: "1.14.0-0a", tag: "v1.14.0", want: "1.14.0"},
	}
	for _, tc := range validRunningVersions {
		t.Run("enabled release version "+tc.running+" checks once", func(t *testing.T) {
			t.Parallel()

			var (
				hits     atomic.Int32
				gotReq   *http.Request
				reqMutex sync.Mutex
			)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				reqMutex.Lock()
				gotReq = r.Clone(context.Background())
				reqMutex.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, `{"tag_name":%q}`, tc.tag)
			}))
			defer srv.Close()

			checker := releasecheck.NewWithOptions(tc.running, true, releasecheck.Options{
				URL:        srv.URL,
				HTTPClient: srv.Client(),
				Wait:       func(_ context.Context, _ time.Duration) bool { return false },
			})

			checker.Run(context.Background())

			assert.Equal(t, int32(1), hits.Load())
			got, ok := checker.AvailableRelease()
			assert.True(t, ok)
			assert.Equal(t, tc.want, got)

			reqMutex.Lock()
			defer reqMutex.Unlock()
			require.NotNil(t, gotReq)
			assert.Equal(t, http.MethodGet, gotReq.Method)
			assert.Empty(t, gotReq.URL.RawQuery)
			assert.NotContains(t, gotReq.Header.Get("User-Agent"), tc.running,
				"request must not carry the installed version")
		})
	}
}

// TestChecker_AcceptsAndRefusesAnswers verifies what the checker learns from a valid 200 JSON
// answer, and that every refused answer leaves the previous good answer untouched.
func TestChecker_AcceptsAndRefusesAnswers(t *testing.T) {
	t.Parallel()

	// Seed a checker with a good answer (v1.13.0), then feed one refused response and assert the
	// previous good answer (1.13.0) stays intact.
	runAfterGoodAnswer := func(t *testing.T, badHandler http.HandlerFunc) {
		t.Helper()

		var call atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if call.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"tag_name":"v1.13.0"}`))
				return
			}
			badHandler(w, r)
		}))
		defer srv.Close()

		var waits atomic.Int32
		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL,
			HTTPClient: srv.Client(),
			Wait: func(_ context.Context, d time.Duration) bool {
				n := waits.Add(1)
				if n == 1 {
					assert.Equal(t, 24*time.Hour, d)
					return true
				}
				assert.Equal(t, 1*time.Hour, d, "a refused answer must schedule the 1-hour retry interval")
				return false
			},
		})
		checker.Run(context.Background())

		assert.Equal(t, int32(2), call.Load())
		got, ok := checker.AvailableRelease()
		assert.True(t, ok, "a refused answer must keep the last good answer")
		assert.Equal(t, "1.13.0", got)
	}

	t.Run("accepts 200 with valid tag_name and replaces on later success", func(t *testing.T) {
		t.Parallel()

		responses := []string{
			`{"tag_name":"v1.13.0","html_url":"https://evil.example/release"}`,
			`{"tag_name":"v1.14.0"}`,
			`{"tag_name":"v1.12.0"}`,
		}
		var call atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			idx := int(call.Add(1)) - 1
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(responses[idx]))
		}))
		defer srv.Close()

		step := make(chan struct{})
		waited := make(chan time.Duration, 1)
		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL,
			HTTPClient: srv.Client(),
			Wait: func(ctx context.Context, d time.Duration) bool {
				waited <- d
				select {
				case <-step:
					return true
				case <-ctx.Done():
					return false
				}
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			checker.Run(ctx)
		}()

		assert.Equal(t, 24*time.Hour, waitForDuration(t, waited, done))
		got, ok := checker.AvailableRelease()
		assert.True(t, ok)
		assert.Equal(t, "1.13.0", got)

		step <- struct{}{}
		assert.Equal(t, 24*time.Hour, waitForDuration(t, waited, done))
		got, ok = checker.AvailableRelease()
		assert.True(t, ok)
		assert.Equal(t, "1.14.0", got)

		step <- struct{}{}
		assert.Equal(t, 24*time.Hour, waitForDuration(t, waited, done))
		got, ok = checker.AvailableRelease()
		assert.False(t, ok, "a later successful check returning the running version clears the alert")
		assert.Empty(t, got)

		cancel()
		<-done
	})

	t.Run("refuses non-200 status", func(t *testing.T) {
		t.Parallel()

		for _, code := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
			t.Run(http.StatusText(code), func(t *testing.T) {
				t.Parallel()
				runAfterGoodAnswer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(code)
					_, _ = w.Write([]byte(`{"tag_name":"v1.15.0"}`))
				})
			})
		}
	})

	t.Run("refuses non-JSON body", func(t *testing.T) {
		t.Parallel()

		runAfterGoodAnswer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>not json</html>`))
		})
	})

	t.Run("refuses response missing exact tag_name member", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			body string
		}{
			{name: "uppercase TAG_NAME only", body: `{"TAG_NAME":"v1.14.0"}`},
			{name: "mixed case Tag_Name only", body: `{"Tag_Name":"v1.14.0"}`},
			{name: "empty object", body: `{}`},
			{name: "null tag_name", body: `{"tag_name":null}`},
			{name: "non-string tag_name", body: `{"tag_name":123}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				runAfterGoodAnswer(t, func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.body))
				})
			})
		}
	})

	t.Run("ignores differently cased tag_name member when exact tag_name is present", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.13.0","TAG_NAME":"v1.14.0"}`))
		}))
		defer srv.Close()

		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL,
			HTTPClient: srv.Client(),
			Wait:       func(_ context.Context, _ time.Duration) bool { return false },
		})
		checker.Run(context.Background())

		got, ok := checker.AvailableRelease()
		assert.True(t, ok)
		assert.Equal(t, "1.13.0", got)
	})

	badTags := []struct {
		name string
		tag  string
	}{
		{name: "without v", tag: "1.15.0"},
		{name: "uppercase V", tag: "V1.15.0"},
		{name: "shorthand minor only", tag: "v1.15"},
		{name: "four segments", tag: "v1.15.0.1"},
		{name: "leading zero major", tag: "v01.15.0"},
		{name: "leading zero minor", tag: "v1.05.0"},
		{name: "leading zero patch", tag: "v1.15.00"},
		{name: "empty segment", tag: "v1..0"},
		{name: "build metadata", tag: "v1.15.0+build.1"},
		{name: "prerelease suffix", tag: "v1.15.0-rc.1"},
		{name: "markup suffix", tag: "v1.15.0<script>"},
		{name: "surrounding spaces", tag: " v1.15.0 "},
		{name: "empty", tag: ""},
	}
	for _, tc := range badTags {
		t.Run("refuses invalid tag_name "+tc.name, func(t *testing.T) {
			t.Parallel()

			body, err := json.Marshal(map[string]string{"tag_name": tc.tag})
			require.NoError(t, err)
			runAfterGoodAnswer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
			})
		})
	}

	t.Run("accepts body of exactly 1 MiB", func(t *testing.T) {
		t.Parallel()

		const oneMiB = 1 << 20
		prefix := `{"tag_name":"v1.15.0","body":"`
		suffix := `"}`
		padding := strings.Repeat("a", oneMiB-len(prefix)-len(suffix))
		exact := prefix + padding + suffix
		require.Len(t, exact, oneMiB)

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(exact))
		}))
		defer srv.Close()

		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL,
			HTTPClient: srv.Client(),
			Wait:       func(_ context.Context, _ time.Duration) bool { return false },
		})
		checker.Run(context.Background())

		got, ok := checker.AvailableRelease()
		assert.True(t, ok)
		assert.Equal(t, "1.15.0", got)
	})

	t.Run("refuses body over 1 MiB", func(t *testing.T) {
		t.Parallel()

		const oneMiB = 1 << 20
		prefix := `{"tag_name":"v1.15.0","body":"`
		suffix := `"}`
		padding := strings.Repeat("a", oneMiB-len(prefix)-len(suffix)+1)
		oversized := prefix + padding + suffix
		require.Len(t, oversized, oneMiB+1)

		runAfterGoodAnswer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(oversized))
		})
	})

	t.Run("refuses redirect to another host and sends it no request", func(t *testing.T) {
		t.Parallel()

		var otherHits atomic.Int32
		otherHost := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			otherHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.15.0"}`))
		}))
		defer otherHost.Close()

		runAfterGoodAnswer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, otherHost.URL+"/releases/latest", http.StatusFound)
		})

		assert.Equal(t, int32(0), otherHits.Load(), "the other host must receive no request")
	})

	t.Run("refuses redirect downgrading to plain HTTP and sends it no request", func(t *testing.T) {
		t.Parallel()

		var plainHits atomic.Int32
		plainHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			plainHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.15.0"}`))
		}))
		defer plainHost.Close()

		runAfterGoodAnswer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plainHost.URL+"/releases/latest", http.StatusFound)
		})

		assert.Equal(t, int32(0), plainHits.Load(), "a plain-HTTP redirect target must receive no request")
	})

	t.Run("follows a same-host HTTPS redirect", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/latest" {
				http.Redirect(w, r, "/v1.15.0", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.15.0"}`))
		}))
		defer srv.Close()

		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL + "/latest",
			HTTPClient: srv.Client(),
			Wait:       func(_ context.Context, _ time.Duration) bool { return false },
		})
		checker.Run(context.Background())

		got, ok := checker.AvailableRelease()
		assert.True(t, ok)
		assert.Equal(t, "1.15.0", got)
	})

	t.Run("bounds each request with the 10-second production deadline", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.13.0"}`))
		}))
		defer srv.Close()

		var (
			deadline    time.Time
			hasDeadline bool
		)
		baseTransport := srv.Client().Transport
		client := &http.Client{
			Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				deadline, hasDeadline = req.Context().Deadline()
				return baseTransport.RoundTrip(req)
			}),
		}

		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL,
			HTTPClient: client,
			Wait:       func(_ context.Context, _ time.Duration) bool { return false },
		})

		before := time.Now()
		checker.Run(context.Background())
		after := time.Now()

		require.True(t, hasDeadline, "production request context must carry a deadline")
		assert.False(t, deadline.Before(before.Add(10*time.Second)), "deadline %v is earlier than 10s after start %v", deadline, before)
		assert.False(t, deadline.After(after.Add(10*time.Second)), "deadline %v is later than 10s after end %v", deadline, after)
	})

	t.Run("refuses an answer slower than the timeout", func(t *testing.T) {
		t.Parallel()

		stalled := make(chan struct{})
		var call atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if call.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"tag_name":"v1.13.0"}`))
				return
			}
			close(stalled)
			<-r.Context().Done()
		}))
		defer srv.Close()

		var (
			timeoutCalls atomic.Int32
			waits        atomic.Int32
		)
		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        srv.URL + "/latest",
			HTTPClient: srv.Client(),
			WithTimeout: func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
				assert.Equal(t, 10*time.Second, d, "each check must request the 10-second timeout")
				reqCtx, cancelCause := context.WithCancelCause(ctx)
				if timeoutCalls.Add(1) == 2 {
					go func() {
						select {
						case <-stalled:
							cancelCause(context.DeadlineExceeded)
						case <-reqCtx.Done():
						}
					}()
				}
				return reqCtx, func() { cancelCause(nil) }
			},
			Wait: func(_ context.Context, d time.Duration) bool {
				if waits.Add(1) == 1 {
					assert.Equal(t, 24*time.Hour, d)
					return true
				}
				assert.Equal(t, 1*time.Hour, d, "a timed-out answer must schedule the 1-hour retry interval")
				return false
			},
		})
		checker.Run(context.Background())

		assert.Equal(t, int32(2), call.Load())
		got, ok := checker.AvailableRelease()
		assert.True(t, ok, "a timed-out answer must keep the last good answer")
		assert.Equal(t, "1.13.0", got)
	})

	t.Run("refuses a plain HTTP endpoint without sending a request", func(t *testing.T) {
		t.Parallel()

		var hits atomic.Int32
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"tag_name":"v1.15.0"}`))
		}))
		defer plain.Close()

		checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
			URL:        plain.URL,
			HTTPClient: plain.Client(),
			Wait:       func(_ context.Context, _ time.Duration) bool { return false },
		})
		checker.Run(context.Background())

		assert.Equal(t, int32(0), hits.Load())
		got, ok := checker.AvailableRelease()
		assert.False(t, ok)
		assert.Empty(t, got)
	})
}

func TestIsNewer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		running string
		latest  string
		want    bool
	}{
		{name: "newer minor", running: "1.12.0", latest: "1.13.0", want: true},
		{name: "numeric not string order", running: "1.9.0", latest: "1.10.0", want: true},
		{name: "older major with longer minor and patch is not newer", running: "10.0.0", latest: "9.10.10", want: false},
		{name: "newer patch", running: "1.13.0", latest: "1.13.1", want: true},
		{name: "newer major", running: "1.13.0", latest: "2.0.0", want: true},
		{name: "equal is not newer", running: "1.13.0", latest: "1.13.0", want: false},
		{name: "older latest is not newer", running: "1.14.0", latest: "1.13.0", want: false},
		{name: "prerelease running vs matching stable latest", running: "1.14.0-rc.1", latest: "1.14.0", want: true},
		{name: "prerelease running vs older stable latest", running: "1.14.0-rc.1", latest: "1.13.9", want: false},
		{name: "prerelease running vs newer stable latest", running: "1.14.0-rc.1", latest: "1.15.0", want: true},
		{name: "prerelease latest is refused", running: "1.12.0", latest: "1.13.0-rc.1", want: false},
		{name: "v-prefixed latest is refused", running: "1.12.0", latest: "v1.13.0", want: false},
		{name: "non-release running is false", running: "development", latest: "1.13.0", want: false},
		{name: "leading zero running is false", running: "01.12.0", latest: "1.13.0", want: false},
		{name: "leading zero latest is false", running: "1.12.0", latest: "01.13.0", want: false},
		{name: "build metadata running is false", running: "1.12.0+build.1", latest: "1.13.0", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, releasecheck.IsNewer(tc.running, tc.latest))
		})
	}
}

// TestChecker_ScheduleAndLog verifies the schedule (at start, 24h after success, 1h after failure),
// that failures keep the last good answer, that only the first failure in a row writes Warn and
// subsequent ones write Debug until a success resets the run, and that cancelling ctx stops Run.
// Serial because logtest.CaptureSlog intercepts the process-wide slog default.
func TestChecker_ScheduleAndLog(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	// Sequence of server responses:
	// 1: 200 v1.13.0 -> success (wait 24h, available=1.13.0, no log)
	// 2: 500         -> failure 1 in run (wait 1h, available=1.13.0, Warn with error)
	// 3: 500         -> failure 2 in run (wait 1h, available=1.13.0, Debug with error)
	// 4: 500         -> failure 3 in run (wait 1h, available=1.13.0, Debug with error)
	// 5: 200 v1.14.0 -> success (wait 24h, available=1.14.0, resets failure run)
	// 6: 500         -> failure 1 in new run (wait 1h, available=1.14.0, Warn with error)
	type reply struct {
		status int
		body   string
	}
	replies := []reply{
		{http.StatusOK, `{"tag_name":"v1.13.0"}`},
		{http.StatusInternalServerError, `boom 1`},
		{http.StatusInternalServerError, `boom 2`},
		{http.StatusInternalServerError, `boom 3`},
		{http.StatusOK, `{"tag_name":"v1.14.0"}`},
		{http.StatusInternalServerError, `boom 4`},
	}

	var call atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(call.Add(1)) - 1
		r := replies[idx]
		w.WriteHeader(r.status)
		_, _ = w.Write([]byte(r.body))
	}))
	defer srv.Close()

	waited := make(chan time.Duration, 1)
	advance := make(chan struct{})
	checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
		URL:        srv.URL,
		HTTPClient: srv.Client(),
		Wait: func(ctx context.Context, d time.Duration) bool {
			waited <- d
			select {
			case <-advance:
				return true
			case <-ctx.Done():
				return false
			}
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		checker.Run(ctx)
	}()

	// Step 1: initial check ran immediately and succeeded -> 24h wait, available 1.13.0, no logs.
	assert.Equal(t, 24*time.Hour, waitForDuration(t, waited, done))
	got, ok := checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.13.0", got)
	assert.Empty(t, logs.Records())

	// Step 2: first failure -> 1h wait, keeps 1.13.0, 1 Warn record.
	advance <- struct{}{}
	assert.Equal(t, 1*time.Hour, waitForDuration(t, waited, done))
	got, ok = checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.13.0", got)

	// Step 3: second consecutive failure -> 1h wait, keeps 1.13.0, Debug record.
	advance <- struct{}{}
	assert.Equal(t, 1*time.Hour, waitForDuration(t, waited, done))
	got, ok = checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.13.0", got)

	// Step 4: third consecutive failure -> 1h wait, keeps 1.13.0, Debug record.
	advance <- struct{}{}
	assert.Equal(t, 1*time.Hour, waitForDuration(t, waited, done))
	got, ok = checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.13.0", got)

	// Step 5: success -> 24h wait, updates to 1.14.0, ends failure run.
	advance <- struct{}{}
	assert.Equal(t, 24*time.Hour, waitForDuration(t, waited, done))
	got, ok = checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.14.0", got)

	// Step 6: first failure after success -> 1h wait, keeps 1.14.0, Warn record again.
	advance <- struct{}{}
	assert.Equal(t, 1*time.Hour, waitForDuration(t, waited, done))
	got, ok = checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.14.0", got)

	// Shutdown stops Run cleanly without another request or log record.
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
	assert.Equal(t, int32(6), call.Load())

	records := logs.Records()
	require.Len(t, records, 4)
	wantLevels := []slog.Level{slog.LevelWarn, slog.LevelDebug, slog.LevelDebug, slog.LevelWarn}
	for i, wantLevel := range wantLevels {
		assert.Equal(t, wantLevel, records[i].Level, "record %d level", i)
		assert.Equal(t, "unable to check for a newer goiabada release", records[i].Message, "record %d message", i)
		loggedErr, hasErr := records[i].Attrs["error"].(error)
		assert.True(t, hasErr && loggedErr != nil, "record %d must carry an error attribute", i)
	}
}

// TestChecker_ShutdownCancelsInFlightRequest verifies that cancelling ctx while a check is in
// flight stops Run promptly without logging a spurious Warn record.
func TestChecker_ShutdownCancelsInFlightRequest(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	started := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()

	checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
		URL:        srv.URL,
		HTTPClient: srv.Client(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		checker.Run(ctx)
	}()

	select {
	case <-started:
	case <-done:
		t.Fatal("Run exited before starting a request")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for request to start")
	}
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after context cancellation during in-flight request")
	}

	assert.Empty(t, logs.Records(), "shutdown cancellation should not write a failure warning")
}

// TestChecker_RejectedTagLogsReasonWithoutValue verifies that an invalid tag_name is rejected
// without leaking the unchecked tag value into Warn or Debug log records (#1050 decision 1).
func TestChecker_RejectedTagLogsReasonWithoutValue(t *testing.T) {
	logs := logtest.CaptureSlog(t)

	replies := []string{
		`{"tag_name":"v1.13.0"}`,
		`{"tag_name":"not a release"}`,
		`{"tag_name":"rejected-probe-value-98765"}`,
	}
	var call atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(call.Add(1)) - 1
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(replies[idx]))
	}))
	defer srv.Close()

	var waits atomic.Int32
	checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
		URL:        srv.URL,
		HTTPClient: srv.Client(),
		Wait: func(_ context.Context, d time.Duration) bool {
			n := waits.Add(1)
			if n == 1 {
				assert.Equal(t, 24*time.Hour, d)
				return true
			}
			assert.Equal(t, 1*time.Hour, d)
			return n < 3
		},
	})
	checker.Run(context.Background())

	got, ok := checker.AvailableRelease()
	assert.True(t, ok, "invalid tag_name must keep the last good answer")
	assert.Equal(t, "1.13.0", got)

	records := logs.Records()
	require.Len(t, records, 2)
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Equal(t, slog.LevelDebug, records[1].Level)
	for i, forbidden := range []string{"not a release", "rejected-probe-value-98765"} {
		assert.Equal(t, "unable to check for a newer goiabada release", records[i].Message)
		loggedErr, hasErr := records[i].Attrs["error"].(error)
		require.True(t, hasErr && loggedErr != nil, "record %d must carry an error attribute", i)
		assert.Contains(t, loggedErr.Error(), "tag_name", "record %d should explain why the reply was rejected", i)
		assert.NotContains(t, loggedErr.Error(), forbidden, "record %d must not include the rejected tag value", i)
	}
}

// TestChecker_ConcurrentReadsDuringUpdates exercises AvailableRelease concurrently with Run under
// the race detector.
func TestChecker_ConcurrentReadsDuringUpdates(t *testing.T) {
	t.Parallel()

	var call atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := call.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"tag_name":"v1.%d.0"}`, 12+n)
	}))
	defer srv.Close()

	var waits atomic.Int32
	checker := releasecheck.NewWithOptions("1.12.0", true, releasecheck.Options{
		URL:        srv.URL,
		HTTPClient: srv.Client(),
		Wait: func(_ context.Context, _ time.Duration) bool {
			return waits.Add(1) < 20
		},
	})

	var readers sync.WaitGroup
	stopReaders := make(chan struct{})
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					_, _ = checker.AvailableRelease()
				}
			}
		}()
	}

	checker.Run(context.Background())
	close(stopReaders)
	readers.Wait()

	got, ok := checker.AvailableRelease()
	assert.True(t, ok)
	assert.Equal(t, "1.32.0", got)
}
