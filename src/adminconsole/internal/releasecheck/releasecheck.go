// Package releasecheck checks GitHub in the background for the latest stable Goiabada release
// and keeps the last validated answer in memory for the admin console (#1050).
package releasecheck

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/leodip/goiabada/core/boundedread"
	"github.com/leodip/goiabada/core/errs"
)

const (
	// DefaultURL is the GitHub API endpoint the admin console queries for the latest stable release.
	DefaultURL = "https://api.github.com/repos/leodip/goiabada/releases/latest"

	// DefaultTimeout bounds each outbound request to GitHub, matching the console's usual outbound
	// timeout.
	DefaultTimeout = 10 * time.Second

	// successInterval is how long the checker waits after a successful check.
	successInterval = 24 * time.Hour

	// failureInterval is how long the checker waits after a failed check.
	failureInterval = 1 * time.Hour

	// maxResponseBytes caps the release response body at 1 MiB, matching the console's usual
	// outbound response bound.
	maxResponseBytes = 1 << 20

	// maxRedirects matches Go's default redirect cap for same-host HTTPS redirects.
	maxRedirects = 10

	// userAgent identifies the application to GitHub's API without sending any version, instance
	// identifier or administrator data.
	userAgent = "goiabada"
)

// Options configures a Checker for tests (stand-in HTTPS server, request deadline and controlled
// waits).
type Options struct {
	URL         string
	HTTPClient  *http.Client
	Wait        func(ctx context.Context, d time.Duration) bool
	WithTimeout func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)
}

// Checker polls GitHub in the background for the latest stable Goiabada release and holds the last
// successful answer in memory.
type Checker struct {
	runningVersion string
	runningValid   bool
	enabled        bool

	endpoint    string
	httpClient  *http.Client
	wait        func(ctx context.Context, d time.Duration) bool
	withTimeout func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc)

	mu     sync.RWMutex
	latest string
}

// New creates a Checker for runningVersion with the production defaults: GitHub's latest-release
// endpoint over Go's default transport (which honors HTTPS_PROXY and NO_PROXY with Go's default
// TLS settings), bounded to 10 seconds and 1 MiB.
func New(runningVersion string, enabled bool) *Checker {
	return NewWithOptions(runningVersion, enabled, Options{})
}

// NewWithOptions creates a Checker with caller-supplied options.
func NewWithOptions(runningVersion string, enabled bool, opts Options) *Checker {
	endpoint := opts.URL
	if endpoint == "" {
		endpoint = DefaultURL
	}
	wait := opts.Wait
	if wait == nil {
		wait = waitWithTimer
	}
	withTimeout := opts.WithTimeout
	if withTimeout == nil {
		withTimeout = context.WithTimeout
	}

	var expectedHost string
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Host != "" {
		expectedHost = canonicalHTTPSHost(parsed)
	}

	// Copy any caller-supplied client so its transport (such as httptest.NewTLSServer's) is kept
	// while the checker always owns the timeout and redirect restriction. With no client supplied,
	// Transport stays nil, which uses http.DefaultTransport (default TLS settings and HTTPS_PROXY).
	var client http.Client
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
	}
	client.Timeout = DefaultTimeout
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errs.Errorf("stopped after %d redirects", maxRedirects)
		}
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return errs.Errorf("refused non-https redirect to %s", req.URL.Host)
		}
		if expectedHost == "" || canonicalHTTPSHost(req.URL) != expectedHost {
			return errs.Errorf("refused redirect to another host %s", req.URL.Host)
		}
		return nil
	}

	_, runningValid := parseRunningVersion(runningVersion)

	return &Checker{
		runningVersion: runningVersion,
		runningValid:   runningValid,
		enabled:        enabled,
		endpoint:       endpoint,
		httpClient:     &client,
		wait:           wait,
		withTimeout:    withTimeout,
	}
}

// Run performs the initial check and repeats on schedule (24 hours after a success, 1 hour after a
// failure) until ctx is cancelled. When switched off or when the running build is not a release
// version, Run makes no request and returns immediately.
func (c *Checker) Run(ctx context.Context) {
	if !c.enabled || !c.runningValid {
		return
	}

	inFailureRun := false
	for {
		if ctx.Err() != nil {
			return
		}

		version, err := c.checkOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !inFailureRun {
				slog.WarnContext(ctx, "unable to check for a newer goiabada release", "error", err)
				inFailureRun = true
			} else {
				slog.DebugContext(ctx, "unable to check for a newer goiabada release", "error", err)
			}
			if !c.wait(ctx, failureInterval) {
				return
			}
			continue
		}

		inFailureRun = false
		c.mu.Lock()
		c.latest = version
		c.mu.Unlock()

		if !c.wait(ctx, successInterval) {
			return
		}
	}
}

// AvailableRelease returns the latest stable release version learned from the last successful check
// when it is newer than the running console version, or ("", false) otherwise.
func (c *Checker) AvailableRelease() (string, bool) {
	if c == nil || !c.enabled || !c.runningValid {
		return "", false
	}
	c.mu.RLock()
	latest := c.latest
	c.mu.RUnlock()

	if latest == "" || !IsNewer(c.runningVersion, latest) {
		return "", false
	}
	return latest, true
}

// RunningVersion returns the version string the checker compares releases against.
func (c *Checker) RunningVersion() string {
	if c == nil {
		return ""
	}
	return c.runningVersion
}

func (c *Checker) checkOnce(ctx context.Context) (string, error) {
	parsed, err := url.Parse(c.endpoint)
	if err != nil {
		return "", errs.Wrap(err, "invalid release check URL")
	}
	if !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" {
		return "", errs.Errorf("release check URL must use https with a host, got %q", c.endpoint)
	}

	reqCtx, cancel := c.withTimeout(ctx, DefaultTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return "", errs.Wrap(err, "unable to build release check request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", errs.Wrap(err, "unable to reach the release endpoint")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", errs.Errorf("release endpoint answered with status %d", resp.StatusCode)
	}

	body, err := boundedread.Read(resp.Body, maxResponseBytes)
	if err != nil {
		return "", err
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", errs.Wrap(err, "unable to decode release response")
	}

	rawTag, ok := payload["tag_name"]
	if !ok {
		return "", errs.New("release endpoint response missing tag_name")
	}
	var tagName string
	if err := json.Unmarshal(rawTag, &tagName); err != nil {
		return "", errs.New("release endpoint returned invalid tag_name")
	}

	version, ok := parseReleaseTag(tagName)
	if !ok {
		return "", errs.New("release endpoint returned invalid tag_name")
	}
	return version, nil
}

// canonicalHTTPSHost normalizes an HTTPS URL's host and port so default port 443 compares equal
// whether spelled explicitly or omitted.
func canonicalHTTPSHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port)
}

func waitWithTimer(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
