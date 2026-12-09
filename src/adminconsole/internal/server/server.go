package server

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/leodip/goiabada/core/brandkit"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hostport"
	"github.com/leodip/goiabada/core/sessionstore"

	"log/slog"

	"github.com/leodip/goiabada/adminconsole/internal/config"
	"github.com/leodip/goiabada/adminconsole/internal/handlers"
	"github.com/leodip/goiabada/adminconsole/internal/middleware"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/publicsettings"
	"github.com/leodip/goiabada/adminconsole/internal/releasecheck"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/httpmw"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/routing"
)

type Server struct {
	router *routing.Router
	// The concrete store rather than sessionstore.Store: routes.go hands it to the sign-in
	// callback, whose port names Regenerate, which is what proves at compile time that the
	// store this console runs rotates the session identifier at sign-in (#431).
	sessionStore  *sessionstore.ServerSideStore
	settingsCache *publicsettings.Cache

	// Parsed by main, which refuses to start on a malformed entry (#425), so the real-IP
	// middleware takes ranges and has no error path of its own.
	trustedProxies []*net.IPNet

	staticFS   fs.FS
	templateFS fs.FS

	// The configuration main loaded, read here and in the route table, which hands each handler
	// the values it uses as it builds it (#441).
	cfg *config.Config

	// Built once by main, which hands the token client to the session token source as well, so
	// every grant the console makes goes through one client with one token URL; the JWKS fetch
	// shares the HTTP client (#441).
	authServerHTTPClient *http.Client
	tokenClient          *oauthclient.TokenClient
	// The root pool main built from GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE appended to the system
	// roots, which the admin API client the route table builds verifies the auth server's
	// certificate against. nil is the system roots alone (#525).
	rootCAs *x509.CertPool

	// The families this console exposes on its metrics listener (#400 decision 6). main creates the
	// registry, because the clients it builds before the server, the session backend's, the token
	// client's and the settings cache's, register and record on it; NewServer adds the build stamp
	// and the runtime gauges, and initMiddleware the HTTP requests. upstream is the recorder main
	// registered, which the route table hands the admin API client and the JWKS fetch.
	metrics  *metrics.Registry
	upstream *upstreammetrics.Recorder

	// The HTTP metrics' middleware initMiddleware mounts on the router, kept so the redirect-only HTTP
	// listener counts into the same two families rather than registering them again (#715).
	httpMetrics func(http.Handler) http.Handler

	// Background check of GitHub's latest stable release, started with the console and stopped at
	// shutdown (#1050). nil in tests that do not run a release check.
	releaseChecker *releasecheck.Checker

	// Clock for response timestamps such as static file Expires headers; defaults to time.Now.
	now func() time.Time
}

func (s *Server) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func NewServer(router *routing.Router, sessionStore *sessionstore.ServerSideStore, settingsCache *publicsettings.Cache,
	trustedProxies []*net.IPNet, cfg *config.Config, authServerHTTPClient *http.Client,
	rootCAs *x509.CertPool, tokenClient *oauthclient.TokenClient, registry *metrics.Registry,
	upstream *upstreammetrics.Recorder, releaseChecker *releasecheck.Checker) *Server {

	s := Server{
		router:        router,
		sessionStore:  sessionStore,
		settingsCache: settingsCache,

		trustedProxies: trustedProxies,

		cfg: cfg,

		authServerHTTPClient: authServerHTTPClient,
		tokenClient:          tokenClient,
		rootCAs:              rootCAs,

		metrics:  registry,
		upstream: upstream,

		releaseChecker: releaseChecker,

		staticFS:   web.StaticFS(),
		templateFS: web.TemplateFS(),
	}
	metrics.RegisterBuildInfo(s.metrics)
	metrics.RegisterRuntime(s.metrics)

	return &s
}

// Start brings up the listeners and blocks until ctx is cancelled or a listener fails, and on both
// drains in-flight requests before returning. It returns nil after a cancellation, and otherwise
// the error, unlogged: main writes the one record for it and owns the exit. The client secret is
// main's to check, before anything is built (#426, #390).
func (s *Server) Start(ctx context.Context) error {
	httpsHost := s.cfg.AdminConsole.ListenHostHTTPS
	httpsPort := s.cfg.AdminConsole.ListenPortHTTPS
	certFile := s.cfg.AdminConsole.CertFile
	keyFile := s.cfg.AdminConsole.KeyFile
	httpHost := s.cfg.AdminConsole.ListenHostHTTP
	httpPort := s.cfg.AdminConsole.ListenPortHTTP
	httpsEnabled, httpEnabled := s.logListenerConfiguration(ctx)

	// The metrics listener is enabled by its own setting rather than by a host and port, since its
	// defaults are both set; it does not count as a listener below, because it answers no client.
	metricsEnabled := s.cfg.AdminConsole.MetricsEnabled
	metricsHost := s.cfg.AdminConsole.ListenHostMetrics
	metricsPort := s.cfg.AdminConsole.ListenPortMetrics

	slog.InfoContext(ctx, "metrics listener configuration",
		"enabled", metricsEnabled,
		"host", metricsHost,
		"port", metricsPort)

	// Refused before anything is built, so a process about to exit builds no routes first.
	if !httpsEnabled && !httpEnabled {
		return errs.New("no listener is enabled, so the admin console cannot start: configure at least one of the http and https listeners")
	}

	s.registerRoutes()

	// The servers are kept rather than left local to the goroutine serving each, which is what lets
	// a cancellation drain them. Before #426 nothing could, and SIGTERM cut off every request in
	// flight.
	var listeners []listener

	if httpsEnabled {
		httpsServer := newHTTPServer(httpsHost, httpsPort, s.router)
		listeners = append(listeners, listener{
			server: httpsServer,
			serve:  func() error { return httpsServer.ListenAndServeTLS(certFile, keyFile) },
		})
		slog.InfoContext(ctx, "starting the https listener", "host", httpsHost, "port", httpsPort)
	}

	if httpEnabled {
		httpServer := s.newHTTPListenerServer(httpHost, httpPort)
		listeners = append(listeners, listener{
			server: httpServer,
			serve:  httpServer.ListenAndServe,
		})
		slog.InfoContext(ctx, "starting the http listener", "host", httpHost, "port", httpPort)
	}

	// Built by the same constructor, so it carries the same bounds, and drained with the others, so
	// a scrape in flight at shutdown is answered. A port it cannot bind stops the console as theirs
	// does (#400 decision 3).
	if metricsEnabled {
		metricsServer := newHTTPServer(metricsHost, metricsPort, metricsHandler(s.metrics))
		listeners = append(listeners, listener{
			server: metricsServer,
			serve:  metricsServer.ListenAndServe,
		})
		slog.InfoContext(ctx, "starting the metrics listener", "host", metricsHost, "port", metricsPort)
	}

	// Start the background release check with the console and stop it on shutdown or listener
	// failure (#1050 decision 3). Cancelling checkCtx aborts any in-flight request or wait.
	if s.releaseChecker != nil {
		checkCtx, stopReleaseCheck := context.WithCancel(ctx)
		releaseDone := make(chan struct{})
		go func() {
			defer close(releaseDone)
			s.releaseChecker.Run(checkCtx)
		}()
		defer func() {
			stopReleaseCheck()
			<-releaseDone
		}()
	}

	return serveAndDrain(ctx, listeners)
}

// logListenerConfiguration writes the start's records about the HTTPS and HTTP listeners, and
// reports which of the two the configuration enables.
func (s *Server) logListenerConfiguration(ctx context.Context) (httpsEnabled, httpEnabled bool) {
	httpsHost := s.cfg.AdminConsole.ListenHostHTTPS
	httpsPort := s.cfg.AdminConsole.ListenPortHTTPS
	certFile := s.cfg.AdminConsole.CertFile
	keyFile := s.cfg.AdminConsole.KeyFile
	httpsEnabled = httpsHost != "" && httpsPort > 0 && certFile != "" && keyFile != ""

	// One record per listener where five and three lines used to be. A reader
	// checking why HTTPS is off had to join "https enabled: false" to four
	// separate lines to see which of the four settings was the empty one (#320).
	slog.InfoContext(ctx, "https listener configuration",
		"enabled", httpsEnabled,
		"host", httpsHost,
		"port", httpsPort,
		"cert_file", certFile,
		"key_file", keyFile)

	httpHost := s.cfg.AdminConsole.ListenHostHTTP
	httpPort := s.cfg.AdminConsole.ListenPortHTTP
	httpEnabled = httpHost != "" && httpPort > 0

	if httpEnabled {
		// What the listener does, while it is on: an operator reading a redirect loop at start finds
		// it here (#715 decision 11).
		mode := "serves"
		if s.httpListenerRedirects() {
			mode = "redirects"
		}
		slog.InfoContext(ctx, "http listener configuration",
			"enabled", httpEnabled,
			"host", httpHost,
			"port", httpPort,
			"mode", mode)
	} else {
		slog.InfoContext(ctx, "http listener configuration",
			"enabled", httpEnabled,
			"host", httpHost,
			"port", httpPort)
	}

	if httpEnabled && !httpsEnabled {
		logPlainHTTP(s.cfg.AdminConsole.BaseURL, s.cfg.AdminConsole.TrustProxyHeaders)
	}

	// The HTTPS listener on, under a base URL whose scheme says otherwise, is a deployment whose
	// cookies are not Secure and which sends no HSTS, whichever listener a browser reaches (#715
	// decision 5).
	if httpsEnabled && !s.cfg.AdminConsole.IsCookieSecure() {
		slog.WarnContext(ctx, "the admin console's HTTPS listener serves a deployment whose base URL is http, so its cookies aren't Secure and it sends no HSTS")
	}

	return httpsEnabled, httpEnabled
}

// httpListenerRedirects reports whether the HTTP listener only redirects: the base URL is https and
// the proxy headers are untrusted, so nothing says a proxy that ends TLS stands in front of the
// listener, and a client reaching it reaches it directly over plain HTTP (#715 decisions 1 and 2).
// With trust on, the browser's side of the connection is the proxy's HTTPS, and the listener serves.
func (s *Server) httpListenerRedirects() bool {
	return s.cfg.AdminConsole.IsCookieSecure() && !s.cfg.AdminConsole.TrustProxyHeaders
}

// httpListenerHandler is the handler Start gives the HTTP listener: the router, unless the listener
// only redirects. Call it after registerRoutes, whose root chain the redirecting handler shares the
// HTTP metrics of.
func (s *Server) httpListenerHandler() http.Handler {
	if !s.httpListenerRedirects() {
		return s.router
	}
	return s.redirectingRouter()
}

// newHTTPListenerServer builds the HTTP listener Start serves, unstarted, with the handler
// httpListenerHandler chooses. A redirect-only listener also turns off net/http's own answer to a
// server-wide OPTIONS (target "*"), which reaches the client before the handler does, so it would
// carry no redirect, no baseline header, no log record and no metric sample (#715 decisions 3, 9
// and 10); the handler redirects it instead. A serving listener keeps net/http's answer, as before.
func (s *Server) newHTTPListenerServer(host string, port int) *http.Server {
	srv := newHTTPServer(host, port, s.httpListenerHandler())
	srv.DisableGeneralOptionsHandler = s.httpListenerRedirects()
	return srv
}

// redirectingRouter is the redirect-only HTTP listener's handler, the auth server's copied rather
// than shared because each binary owns its listener. GET and HEAD /health are answered as the router
// answers them, so a health check pointed at the listener keeps working; every other request, of any
// method and on any path, is a 301 to the base URL's origin with the request's own path and query
// (#715 decision 3, RFC 6797 section 7.2).
//
// It runs the router's root middleware that applies to an answer that is never a page: the request
// id, the security headers with HSTS off (RFC 6797 section 7.2 forbids it over plain HTTP, and
// decision 9 keeps the baseline headers on every answer), the real IP with the proxy headers
// untrusted, as they are in this mode, the request log, the HTTP metrics and the panic recovery. No
// slash strip, body limit, CSRF check, settings or session: nothing here reads a body, a session, the
// auth server or a path beyond the one it copies, and nothing sets a cookie.
func (s *Server) redirectingRouter() *routing.Router {
	redirect := httpsRedirect(s.cfg.AdminConsole.BaseURL)

	r := routing.New()
	r.Use(requestid.Middleware)
	r.Use(httpmw.SecurityHeaders(false, s.assetOrigins()...))
	r.Use(httpmw.RealIP(false, s.trustedProxies))
	r.Use(httpmw.RequestLogger(s.cfg.AdminConsole.LogHTTPRequests))
	r.Use(s.httpMetrics)
	r.Use(httpmw.Recoverer)

	// Counted under /health, as the router counts it, through the route of the same name.
	getAndHead(r, "/health", handlers.HandleHealthCheckGet())
	// Every other method of /health, which the router would answer 405, and every path no route
	// matches, the non-canonical ones such as "//host/x" included.
	r.Handle("/health", redirect)
	r.NotFound(redirect.ServeHTTP)
	return r
}

// httpsRedirect answers every request with a 301 to baseURL's scheme, host and port followed by the
// request's path and query, counted under the route value https_redirect. The origin comes from the
// base URL alone, never from the Host field or the request target's authority, which the client
// chooses: either would make the listener an open redirect (#715 decision 3). The base URL's own
// path is not added. The answer is net/http's: Location, and for GET and HEAD its short hypertext
// note (RFC 9110 section 15.4.2).
func httpsRedirect(baseURL string) http.Handler {
	origin := httpsOrigin(baseURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metrics.NameRoute(r, metrics.RouteHTTPSRedirect)
		target := r.URL.EscapedPath()
		// No path, as in an absolute-form target naming only an authority, or no path at all, as the
		// asterisk of a server-wide OPTIONS (RFC 9110 section 9.3.7): the root, so the target is
		// always the origin followed by a rooted path.
		if !strings.HasPrefix(target, "/") {
			target = "/"
		}
		if r.URL.ForceQuery || r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		//nolint:gosec // G710: the configured base URL's origin, never the Host or the target's authority, then the request's own path and query
		http.Redirect(w, r, origin+target, http.StatusMovedPermanently)
	})
}

// httpsOrigin is an https base URL's origin: https://, then its host and port as configured, with
// no path, query or fragment.
func httpsOrigin(baseURL string) string {
	authority := strings.TrimSpace(baseURL)[len("https://"):]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	// Userinfo has no place in a redirect target; it is dropped as url.URL.Host drops it.
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	return "https://" + authority
}

// assetOrigins is what the console's Content-Security-Policy admits beside 'self' to style-src,
// img-src and font-src: the auth server's public origin, its base URL's scheme, host and port
// without the path (#816 decision 5). A browser loads from it the brand's two stylesheets, its logo,
// favicon, background and uploaded font, the client logos and the user pictures, which the console's
// pages name by that base URL; the console's own requests to the auth server go to its internal
// base URL, which no browser is sent to. A base URL with no scheme or host admits nothing.
func (s *Server) assetOrigins() []string {
	base, err := url.Parse(strings.TrimSpace(s.cfg.AuthServer.BaseURL))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil
	}
	return []string{(&url.URL{Scheme: base.Scheme, Host: base.Host}).String()}
}

// metricsHandler is the metrics listener's whole handler, the auth server's copied rather than
// shared because each binary owns its listener: a mux of its own answering GET /metrics with reg's
// exposition and 404 for every other path. It is never Go's default mux, on which the
// net/http/pprof and expvar packages would register /debug/pprof/ and /debug/vars, were either
// linked (rule 7 refuses both in every shipped binary, #462), and nothing on it passes through the
// main router's chain, so a scrape is neither logged by the request logger nor counted in the HTTP
// metrics (#400 decision 3).
func metricsHandler(reg *metrics.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", reg.Handler())
	return mux
}

// listener is one of Start's servers and the call that serves it, which is ListenAndServe or
// ListenAndServeTLS in Start and Serve on an ephemeral listener in a test.
type listener struct {
	server *http.Server
	serve  func() error
}

// getAndHead registers handler for GET and for HEAD on pattern. RFC 9110 section 9.1 has a
// general-purpose server support both, and section 9.3.2 has a HEAD answered as the GET would be,
// with the same header fields and no content, which is what net/http does by itself: its
// ResponseWriter discards what a handler writes for a HEAD request, and http.FileServer and
// http.Redirect answer HEAD on their own. It is for the read-only resources a cache, a monitor or a
// link checker may probe, and only those; every page stays GET-only, so a HEAD there is 405 with
// Allow naming GET. The auth server registers its own the same way.
func getAndHead(r *routing.Router, pattern string, handler http.HandlerFunc) {
	r.Get(pattern, handler)
	r.Head(pattern, handler)
}

// registerRoutes mounts everything this server answers on s.router: the root chain, the
// application branch and the static branch, in that order, the static branch answering a directory
// with the application's signed-in not-found page. Both branches are registered on s.router;
// only the application branch carries the middleware initMiddleware returns, which is what keeps a
// stylesheet from costing a session load, and here that load is an HTTP call to the auth server
// (see initMiddleware).
func (s *Server) registerRoutes() {
	app := s.initMiddleware()

	s.serveStaticFiles(s.initRoutes(app))

	// Browsers auto-probe /favicon.ico at the site root regardless of the
	// <link rel="icon"> tags; point it at the real asset under /static.
	getAndHead(s.router, "/favicon.ico", http.RedirectHandler("/static/favicon/favicon.ico", http.StatusMovedPermanently).ServeHTTP)

	// Beside the static branch rather than on the application branch, so the probes' endpoint
	// passes through none of the settings cache and the session load, each a call to the auth server, and answers whenever the process is up
	// (see handlers.HandleHealthCheckGet, #390).
	getAndHead(s.router, "/health", handlers.HandleHealthCheckGet())
}

// serveAndDrain is the auth server's, copied rather than shared because each binary owns its
// listener, and without the afterDrain hook, since the console holds no database and its release
// check stops with Start's context. It serves every listener
// until ctx ends or one of them fails, and on both paths drains them all before it returns: a
// listener failing is no reason to cut off the requests the other one is answering.
//
// It returns nil after a cancellation with no failure, and otherwise every failure, joined, each
// naming its address. http.ErrServerClosed is what a drained listener's serve call returns, so it is
// never a failure; the console's loop used to report it as one. It writes no record of the failure:
// main writes the one record for whatever Start returns (#426).
func serveAndDrain(ctx context.Context, listeners []listener) error {
	// Buffered for every listener, so a serve goroutine never blocks on a send nobody receives.
	failures := make(chan error, len(listeners))
	var serving sync.WaitGroup

	for _, l := range listeners {
		serving.Add(1)
		go func() {
			defer serving.Done()
			if err := l.serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failures <- errs.Wrapf(err, "the listener on %s", l.server.Addr)
			}
		}()
	}

	var failed []error
	select {
	case err := <-failures:
		failed = append(failed, err)
	case <-ctx.Done():
		slog.InfoContext(ctx, "shutdown signal received")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), httpShutdownTimeout)
	defer cancel()

	for _, l := range listeners {
		if err := l.server.Shutdown(shutdownCtx); err != nil {
			slog.ErrorContext(ctx, "unable to shut down a listener", "address", l.server.Addr, "error", err)
		}
	}
	slog.InfoContext(ctx, "listeners drained")

	// Every serve call has returned once its server is shut down, so this is short. It is what lets
	// a second listener's failure, arriving while the first was being handled, join the result.
	serving.Wait()
	close(failures)
	for err := range failures {
		failed = append(failed, err)
	}

	slog.InfoContext(ctx, "shutdown complete")

	return errs.Join(failed...)
}

// httpShutdownTimeout bounds how long in-flight requests get to finish. The auth server's value: a
// console request in flight is waiting on auth server calls deadlined at 10s each (apiclient's
// generalAPITimeout), and 15s lets the one under way finish. The three calls that send mail wait
// up to 50s (apiclient's mailSendingAPITimeout), and a user's export up to five minutes, so a
// shutdown can cut one of them short.
const httpShutdownTimeout = 15 * time.Second

// newHTTPServer builds one of Start's listeners, unstarted. The address comes from hostport.Join,
// so an IPv6 host such as `::1` listens, where a Sprintf'd `host:port` stopped the console at
// start with "too many colons in address" (#424). `0.0.0.0`, the default, needs no IPv6 spelling
// to reach IPv6 clients: with network "tcp" Go listens on both families from it. It is the only
// place this binary builds an http.Server, so every listener gets the bounds below (#426).
func newHTTPServer(host string, port int, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              hostport.Join(host, port),
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// The listener's bounds, copied from the auth server's rather than shared: each binary owns its
// listener. net/http's zero for each is no bound at all (1 MB for the header block), so a client
// that opens a connection and stops sending held it for ever (#426). Each value is a constant
// rather than a setting: every one has wide headroom over what a legitimate request needs.
const (
	// readHeaderTimeout closes a connection that never finishes its header block. Being the smallest
	// non-zero timeout, it is also the TLS handshake's deadline, so a client that never says hello
	// is dropped at the same point.
	readHeaderTimeout = 10 * time.Second

	// readTimeout bounds the whole request, header and body. net/http starts it as it begins reading
	// the request: on a new connection once any TLS handshake is done, on a kept-alive one once the
	// next request's first bytes have arrived. The console's upload form refuses a source image over
	// 3 MB and sends a 512x512 crop (image-upload.js), so 60s leaves this far above any upload the
	// console's own pages send.
	readTimeout = 60 * time.Second

	// writeTimeout must outlast the body read plus the slowest handler, because a handler that runs
	// past it leaves the client with no response at all, not an error. net/http starts it when the
	// header block has been read. One console page chains several auth server calls, each deadlined
	// at 10s (apiclient's generalAPITimeout), but for the three that make the auth server send
	// mail, deadlined at 50s (apiclient's mailSendingAPITimeout) so a slow relay's failure comes
	// back as its message. A user's export, which can take minutes to reach the browser, lifts its
	// own write deadline to five minutes (#781 decision 5). It is never shorter than readTimeout,
	// or a body the read deadline admits would lose its response.
	writeTimeout = 60 * time.Second

	// idleTimeout closes a kept-alive connection that sends no next request.
	idleTimeout = 120 * time.Second

	// maxHeaderBytes bounds the request line and header fields. The console's own requests are
	// short: its session cookie is an identifier (#266) and its largest query is a search term.
	// It matches the auth server's 64 KiB. net/http adds 4096 bytes of slack and answers 431
	// itself above that, before any handler runs.
	maxHeaderBytes = 64 << 10
)

// initMiddleware mounts the chain and returns the router the application's own routes
// belong on.
//
// Two branches, and the split is the point (#266). Everything mounted on s.router below
// applies to every request this server answers, a stylesheet included: the request id, the
// security headers, the real client IP, the panic recovery, the request log, the slash
// strip and the CSRF origin check. What the returned router adds is the part a file server
// has no use for and cannot use: the settings cache, the cookie reset, the session load and
// the locale resolution.
//
// The cost that split removes is larger here than on the auth server. An admin console page
// references nine to eleven same-origin assets, and this module's session now lives on the
// far side of an HTTP call to the auth server, so unexempted a single page view would cost
// ten calls across the wire and a database read at the other end of each, on the module that
// was kept database-free precisely so it would stay light.
//
// It keeps cookies off cached answers too. httpmw.CookieReset deletes what the chunked cookie
// store left in the browser with a Set-Cookie on the answer, and a static file is answered with
// a lifetime a shared cache may keep (serveStaticFiles), so mounted on the root, the deletion
// could ride on a stylesheet a cache keeps and replays to other visitors.
//
// The router refuses Use after a route has been registered on the same router, and With freezes
// the parent's chain, so this is a restructure rather than a reorder: every root Use happens
// here, before the branch, and both branches register their routes afterwards.
func (s *Server) initMiddleware() *routing.Router {

	slog.Info("initializing middleware")

	// CORS - Admin console doesn't need dynamic CORS from database
	// The CORS middleware is primarily for the auth server's OAuth endpoints

	// Request ID: the X-Request-Id the request arrived with, or one minted as chi minted them
	// (#462 decision 6), on the context of every record, audit event and error page below.
	s.router.Use(requestid.Middleware)

	// Security headers (before Recoverer so 500 responses carry them too), the policy admitting the
	// auth server's origin for the stylesheets, images and fonts the pages load from it.
	s.router.Use(httpmw.SecurityHeaders(s.cfg.AdminConsole.IsCookieSecure(), s.assetOrigins()...))

	// Real IP: resolve the client IP into r.RemoteAddr from the socket peer and
	// (when trusted) the forwarded headers, so all downstream consumers (session/
	// audit IP, request logger) share one trustworthy value.
	s.router.Use(httpmw.RealIP(
		s.cfg.AdminConsole.TrustProxyHeaders,
		s.trustedProxies,
	))

	// HTTP request logging, mounted ABOVE Recoverer. Replaces chi's middleware.Logger, which
	// wrote the raw request target to stdout, query string and all, so any credential a client
	// put in a query string landed in the log in full (#159). The redaction lives in the
	// middleware.
	//
	// Mounted unconditionally: httpmw.RequestLogger returns the next handler untouched
	// when the flag is off, so the chain has one shape either way.
	//
	// It sits above Recoverer rather than below it so that a panicking request is recorded
	// as the 500 the client actually received. Below, the logger's wrapped writer never saw
	// a status, because Recoverer's WriteHeader(500) went to the writer above it, and the
	// record said status=0 for every panic: the one request an operator most needs to find
	// was the one indistinguishable from a handler that wrote nothing. The trade, accepted
	// with #203: a panic inside the logger itself is no longer caught, so it drops the
	// connection instead of answering 500. The logger is bounded formatting over values it
	// has already clipped, and a panic in it would be a bug to fix rather than to absorb.
	//
	// It stays above StripTrailingSlash, which edits r.URL.Path in place, and renders the target
	// before calling the next handler, so its record carries the path the client sent.
	logHTTPRequests := s.cfg.AdminConsole.LogHTTPRequests
	slog.Info("http request logging configured", "enabled", logHTTPRequests)
	s.router.Use(httpmw.RequestLogger(logHTTPRequests))

	// HTTP metrics: every request this router answers, by route, method and status. Beside the
	// request logger and for the same reason, above Recoverer, so a panicking request is counted as
	// the 500 its client received (#400). The route label's set is this router's own table, read
	// once at the first request, by which time registerRoutes has registered every route.
	s.httpMetrics = metrics.HTTPRequests(s.metrics, s.router)
	s.router.Use(s.httpMetrics)

	// Recoverer, beneath the request logger so the 500 it writes reaches that logger's
	// wrapped writer and lands in the record (#203). It writes the panic's one ERROR record, with
	// the request id and the stack, through the process's log handler (#462).
	s.router.Use(httpmw.Recoverer)

	// One trailing slash stripped before routing, from r.URL.Path itself, so the router, the
	// lookups below and the handlers all read the stripped path (#462).
	s.router.Use(httpmw.StripTrailingSlash)

	// Request-body limits, one per route from bodyLimitPolicy (#426). After StripTrailingSlash,
	// because the lookup resolves the route by the path it stripped, and before anything else
	// at the root, so no body is read without a bound.
	s.router.Use(httpmw.BodyLimit(s.router, bodyLimitPolicy()))

	// CSRF
	// Note: CSRF runs before the locale middleware below, so there is no localizer on the
	// context when a request is rejected. httpmw.CSRF resolves a tentative one of its own
	// through i18n.ResolveRequestLocale, so the rejection is localized without moving the
	// origin check down onto the application branch, where a route registered outside that
	// branch would escape it.
	//
	// httpmw.SkipCSRF marks the endpoints that are cross-origin by protocol, and httpmw.CSRF
	// refuses every other state-changing cross-origin request outright, trusting no origin but this
	// deployment's own (#155). httpmw.CSRF takes no configuration; httpmw.SkipCSRF takes this
	// server's own exemption policy, which until #385 was a table in core naming both binaries'
	// routes, so each exempted the other's.
	s.router.Use(httpmw.SkipCSRF(csrfPolicy()))
	s.router.Use(httpmw.CSRF())

	// Everything below is on the application branch, not the root.

	app := s.router.With(s.applicationChain()...)

	slog.Info("finished initializing middleware")

	return app
}

// applicationChain is the application branch's own middleware, beneath the root's: what a page
// needs and a file does not. initMiddleware mounts it on the branch, and the static branch puts it
// in front of the 404 page it answers a directory with, the one request there that needs it.
func (s *Server) applicationChain() []func(http.Handler) http.Handler {
	return []func(http.Handler) http.Handler{
		// Global locale middleware: resolves a tentative localizer from
		// ?ui_locales, Accept-Language, or English. Adminconsole has no
		// AuthContext concept (identity comes from the session later in the
		// chain), so authHelper is nil. The signed-in user's page language,
		// which wins over all three, is applied per route in routes.go inside
		// baseAuth/accountAuth/adminAuth, right after SessionHandler, and in
		// front of the not-found page wherever it answers.
		//
		// It goes first so that everything below it can answer a request in the
		// caller's language. It used to go last, which left both of
		// middleware.SettingsCache's refusals unable to reach a localizer: an
		// administrator whose browser asks for pt-BR was told in English that
		// their auth server needs upgrading. Nothing here depends on that
		// ordering being the other way round: i18n.resolveLocale reads
		// ?ui_locales, an optional UI-locales reader (nil in this module), and
		// Accept-Language, and touches no settings, no session and no database.
		// The authserver's copy of this chain does resolve locale last because
		// its reader needs the session to be decoded first.
		i18n.Locale(nil),

		// Adds settings to the request context (fetched from cache, not database)
		middleware.SettingsCache(s.settingsCache, render.New(s.templateFS, s.staticFS)),

		// Deletes whatever the chunked cookie store left in this browser, and loads the browser
		// session once for the rest of the chain
		httpmw.CookieReset(s.sessionStore, builtin.AdminConsoleSessionName),
	}
}

// csrfPolicy is the admin console's CSRF exemption policy: the endpoints this binary serves that
// are cross-origin by protocol design, so the origin check cannot apply to them. Everything else it
// mounts is a cookie-authenticated page, which is exactly what CSRF defends, so the list is short.
//
// Two entries where the auth server has seven, because this binary mounts three of the eleven
// routes the shared table in core used to name: /auth/callback, /auth/logout and /static/. The
// other eight were the auth server's, and exempting a route that does not exist here was never
// deliberate (#385).
//
// That narrowing is this change's one observable difference, and it is a narrowing rather than a
// break. For every route this server mounts, nothing changes. For a path it does not mount,
// /auth/token say, a cross-origin unsafe-method request used to pass the origin check on the shared
// exemption and reach chi for a 404 or a 405, and is now refused 403 by the origin check instead.
// Safe methods are untouched, because http.CrossOriginProtection.Check only applies to unsafe ones,
// and a 403 tells a cross-origin prober less about this deployment's route table than the 404 did.
//
// /auth/logout is likewise absent. The console's own sign-out answers a POST since #411, which
// the origin check guards like every other unsafe method here, and nothing about it is
// cross-origin by protocol design; its GET renders the confirmation page and changes nothing. The
// auth server's conditional entry is for its RP-initiated logout, a GET another origin navigates
// to by OIDC design, and would exempt nothing here.
func csrfPolicy() httpmw.CSRFPolicy {
	return httpmw.CSRFPolicy{
		// Matched EXACTLY, so a future sibling route is NOT silently exempted: it keeps full CSRF
		// protection until it is deliberately added here.
		ExactPaths: []string{
			// The admin console's OAuth callback: a cross-site form_post carrying the auth code
			// (POST), protected by the OAuth `state` parameter rather than by the origin check.
			"/auth/callback",
		},

		// Whole subtrees where prefix inheritance is intentional, unlike the exact path above.
		Prefixes: []string{
			// Static assets, served with safe methods (GET/HEAD) only, which the origin check
			// never applies to anyway; listed for clarity.
			"/static/",
		},

		// No conditional entries. This server has no endpoint whose exemption depends on the
		// request rather than only on its path; the auth server's /auth/logout predicate is the
		// only one in the tree.
	}
}

const (
	// defaultBodyLimit bounds every request body the table below does not name: /auth/callback,
	// the one form a caller reaches without a console session, and anything no route matches. The
	// callback's form_post carries a code and a state, a few hundred bytes (#426).
	defaultBodyLimit = 64 << 10

	// pageBodyLimit bounds the signed-in pages under /admin and /account: their forms, and the
	// JSON lists some of them send, which the console forwards to an auth server API that is
	// itself bounded at 1 MiB (#426).
	pageBodyLimit = 1 << 20

	// uploadBodyLimit bounds the three image uploads. The console's upload page refuses a source
	// file over 3 MB and sends a 512x512 crop of it (maxSize in web/static/image-upload.js), and
	// 64 KiB above that covers the multipart framing. It is not the auth server's
	// GOIABADA_PROFILE_PICTURE_MAX_SIZE_BYTES, which this binary does not read: a deployment that
	// raises that setting still uploads through this page, which stops at 3 MB (#426).
	uploadBodyLimit = 3<<20 + 64<<10

	// brandAssetMultipartAllowance is what a brand asset's upload may carry beyond its kind's byte
	// limit: the multipart framing around the file, as uploadBodyLimit allows the three image uploads.
	brandAssetMultipartAllowance = 64 << 10
)

// bodyLimitPolicy is the admin console's request-body table (#426): how many bytes each route may
// read, looked up by httpmw.BodyLimit at the root. A route missing from it gets
// defaultBodyLimit, the smallest limit here, so an omission is a refused request rather than an
// unbounded read.
func bodyLimitPolicy() httpmw.BodyLimitPolicy {
	return httpmw.BodyLimitPolicy{
		Default: defaultBodyLimit,

		Prefixes: map[string]int64{
			"/admin/":   pageBodyLimit,
			"/account/": pageBodyLimit,
		},

		Routes: map[string]int64{
			"POST /account/picture":               uploadBodyLimit,
			"POST /admin/clients/{clientId}/logo": uploadBodyLimit,
			"POST /admin/users/{userId}/picture":  uploadBodyLimit,

			// A brand asset's upload, at its kind's byte limit, which the admin API holds the file to
			// (#813 decision 3). A file over it is refused here or there with the same sentence.
			"POST /admin/settings/branding/assets/logo":       brandkit.LogoMaxBytes + brandAssetMultipartAllowance,
			"POST /admin/settings/branding/assets/favicon":    brandkit.FaviconMaxBytes + brandAssetMultipartAllowance,
			"POST /admin/settings/branding/assets/background": brandkit.BackgroundMaxBytes + brandAssetMultipartAllowance,
			"POST /admin/settings/branding/assets/font":       brandkit.FontMaxBytes + brandAssetMultipartAllowance,
		},
	}
}

// staticPrefix is where the static files are served, and what is stripped from a request's path to
// name the file.
const staticPrefix = "/static"

const (
	// staticCurrentCache is the answer to a request naming a static file by its current
	// fingerprint, as the pages link it: the URL changes whenever the file does, so a browser may
	// keep it for a year without asking again (#810 decision 7).
	staticCurrentCache    = "public, max-age=31536000, immutable"
	staticCurrentLifetime = 365 * 24 * time.Hour
	// staticOtherCache is the answer to any other request, a stale fingerprint, a malformed one or
	// none: the current file, kept five minutes, so a URL never holds for a year what it does not
	// name.
	staticOtherCache    = "public, max-age=300"
	staticOtherLifetime = 5 * time.Minute
)

// serveStaticFiles serves the embedded static files under /static/. They are mounted nowhere else,
// so neither the path nor the file system is a parameter.
//
// A file requested by its current fingerprint, as the pages link it, is kept for a year and
// immutable; any other request, the favicons' among them, for five minutes. A file's fingerprint
// is read once and kept (staticFingerprints), and every request is answered from the static files.
//
// A directory is the 404 page, /static/ itself included, where Go's file server answered one with
// a listing of its files (#462 decision 7). /static has no route, so it is the router's 404 page
// too: it redirected to /static/, which looped for ever once its trailing slash was stripped back to
// /static. notFound is that page as initRoutes answers an unmatched path with it, behind the
// session and the signed-in user's page language (#631 decision 7), and it is drawn behind the
// application chain, which it reads its settings and language from, so a directory costs what an
// unmatched path costs; a file still costs neither.
func (s *Server) serveStaticFiles(notFound http.Handler) {
	files := http.StripPrefix(staticPrefix, http.FileServer(http.FS(s.staticFS)))
	fingerprints := newStaticFingerprints(s.staticFS)
	directory := notFound
	chain := s.applicationChain()
	for i := len(chain) - 1; i >= 0; i-- {
		directory = chain[i](directory)
	}

	getAndHead(s.router, staticPrefix+"/*", func(w http.ResponseWriter, r *http.Request) {
		if s.isStaticDirectory(r.URL.Path) {
			directory.ServeHTTP(w, r)
			return
		}

		cacheControl, lifetime := staticOtherCache, staticOtherLifetime
		if requested := r.URL.Query()["v"]; len(requested) == 1 {
			if current, ok := fingerprints.fingerprint(r.URL.Path); ok && current == requested[0] {
				cacheControl, lifetime = staticCurrentCache, staticCurrentLifetime
			}
		}
		w.Header().Set("Cache-Control", cacheControl)
		w.Header().Set("Expires", s.currentTime().UTC().Add(lifetime).Format(http.TimeFormat))
		w.Header().Set("Vary", "Accept-Encoding")

		files.ServeHTTP(w, r)
	})
}

// isStaticDirectory reports whether urlPath, under /static, names a directory of the static files,
// the root among them. The name is read as http.FileServer reads it, so the two agree on what is
// opened; a name that is not there is no directory, and the file server answers its 404.
func (s *Server) isStaticDirectory(urlPath string) bool {
	name := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(urlPath, staticPrefix)), "/")
	if name == "" {
		return true
	}
	info, err := fs.Stat(s.staticFS, name)
	return err == nil && info.IsDir()
}

// logPlainHTTP reports a deployment listening on HTTP with no HTTPS listener. Behind a proxy
// that says so, an https base URL with the forwarded headers trusted, as every configuration the
// setup wizard writes for a proxy sets, that is the deployment working as intended, and the record
// is Info: as a Warn it greeted every healthy install behind a proxy with a warning (#542).
// With an https base URL and trust off, the listener only redirects, so the console serves nothing
// at all; the Warn names both ways out, the second being what a proxy that ends TLS and left trust
// off, looping on the redirect, needs (#715 decision 11). Otherwise nothing says a proxy ends TLS
// in front of the server, and it stays the Warn #320 decision 6 collapsed from an eleven-line
// banner. The other server's copy is the same records about itself: each names the server it is
// about, and neither module imports the other.
func logPlainHTTP(baseURL string, trustProxyHeaders bool) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(baseURL)), "https://") {
		if trustProxyHeaders {
			slog.Info("the admin console is listening on HTTP behind a reverse proxy that terminates HTTPS")
			return
		}
		slog.Warn("the admin console's HTTP listener only redirects to its https base URL, and its HTTPS listener is off",
			"remedy", "configure the HTTPS listener, or, behind a reverse proxy that terminates HTTPS, turn on GOIABADA_ADMINCONSOLE_TRUST_PROXY_HEADERS")
		return
	}
	slog.Warn("the admin console is listening on HTTP with no TLS, which is insecure outside development unless a reverse proxy in front of it terminates HTTPS",
		"remedy", "configure the HTTPS listener, or make sure the reverse proxy handles HTTPS")
}
