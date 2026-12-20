package middleware

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/ratelimit"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/metrics"
)

// authContextGetter reads the same ceremony as the step boundary (ceremony.RequestedID).
// Its user keys second-step attempts, including the OTP budget.
//
// The limiter's three ports are unexported, like every other port in this module: the handler
// helper, the renderer and the audit logger satisfy them structurally, and nothing outside this
// package needs to name them (#386, #433).
type authContextGetter interface {
	GetAuthContext(r *http.Request) (*ceremony.AuthContext, error)
}

// errorRenderer renders an HTML error page: the refusal page a trip answers with, and the 500 page
// a credential tier whose shared count could not be read answers with (#394). The middleware
// declares only the shape it needs rather than depending on the handler helper that satisfies it.
type errorRenderer interface {
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
		data map[string]interface{}) error
	InternalServerError(w http.ResponseWriter, r *http.Request, err error)
}

// auditEventLogger records a security event. The middleware declares only the shape it needs
// rather than depending on the audit implementation that satisfies it. The context is first and
// carries the request's id, so the trip this audits joins the warning beside it and the request's
// own log line; the shape is kept identical to handlers.AuditLogger, which the same concrete
// logger satisfies (#328).
type auditEventLogger interface {
	Log(ctx context.Context, auditEvent string, details map[string]interface{})
}

// credentialCounter is the database the five credential tiers count in on PostgreSQL, MySQL and SQL
// Server, which every replica shares; ratelimit.NewSharedFailureLimiter records why those tiers and
// no others. The server hands nil on SQLite, and the tiers then count in this process (#394).
type credentialCounter interface {
	ReserveRateLimitHit(ctx context.Context, keyHash string, current, previous, expiresAt time.Time,
		admit func(curr, prev int) bool) (bool, error)
	RefundRateLimitHit(ctx context.Context, tx *sql.Tx, keyHash string, windowStart time.Time) error
}

// rejectClass is the shape a rejected caller can parse. A browser gets the error page it
// would get from any other refusal; an OAuth2 or RFC 7591 client gets the JSON error
// object it is already parsing at that endpoint; a caller of the account or admin API gets
// that API's own error envelope. Answering every route in plain text, which is what a limiter
// that knows only the status code can do, breaks both machine callers (#219).
type rejectClass int

const (
	rejectBrowser rejectClass = iota
	rejectOAuth
	rejectAPI
)

// tier is the HTTP half of one rate-limit bucket: everything a rejection has to say about
// it. The counting half is ratelimit's, and sits beside this in requestTier or failureTier.
//
// The pairing is the point. A counter answers only "over budget or not", so a rejection
// written from inside one learns neither which limiter tripped nor which bucket; the audit
// event needs both while the log line needs the name. Keeping them together here is what
// lets the refusal path have them.
//
// The reject class is deliberately NOT here, and it used to be. A bucket can serve two
// routes whose callers parse different things: accountTiers is shared by the browser
// password form and the ROPC grant, so a class held on the tier would answer the token
// endpoint with an HTML error page. The shape of a refusal belongs to the caller being
// refused, so every refusal names it (#219).
type tier struct {
	name string
	// countedBy is what the tier counts by, the one thing RateLimiter.bucket derives its key from.
	countedBy countedBy
	// keyField is the slog attribute the bucket key is logged under, empty when the key
	// names a person. The request logger in this package establishes that identifiers are
	// kept out of logs by allowlist rather than by denylist, and email is deliberately not
	// on that list, so the account tiers log their limiter name and nothing else. The
	// identifier is carried by the audit event instead, which is the surface built to hold
	// one (#219), and a typed address only as its digest (#522 decision 10).
	keyField string
	// auditGate bounds the audit writes to exactly one event per key per window. It is taken
	// from the tier's limiter, so it rolls at the same instant the limiter does and its First
	// answers true once per key per that window; that first call is the report. Per limiter
	// rather than one shared gate: windows here are 1, 5 and 15 minutes, and a single shared
	// duration would either under-report the short windows by up to 15x or over-report the
	// long ones.
	auditGate *ratelimit.Gate
	// window is what Retry-After carries. Kept here because a failures-only tier refuses
	// without consulting a request limiter at all, so nothing else on that path knows the
	// window (#219).
	window time.Duration
}

// countedBy is what a tier counts by: the one thing its bucket key is derived from, declared where
// the tier is built (#522 decision 11). Every Limit method obtains its keys through
// RateLimiter.bucket, which reads nothing but this, so a tier cannot be declared as one kind and
// counted as another.
//
// The zero value is no kind: a tier built without one has no bucket, and the first request through
// it says so.
type countedBy int

const (
	// countedByIP is the client's address block, as clientIPRateLimitKey draws it.
	countedByIP countedBy = iota + 1
	// countedByAccount is the account a form names: its email, or on the password grant its
	// username, through ratelimit.AccountKey.
	countedByAccount
	// countedByIPAndAccount is an account as seen from one client block, as
	// accountNetworkRateLimitKey draws it.
	countedByIPAndAccount
	// countedBySigningInUser is the user of the sign-in ceremony the request names, whom the
	// ceremony has already authenticated with a password.
	countedBySigningInUser
	// countedBySignIn counts the typed identifier until the ceremony has
	// identified a user. One method may be offered at both levels.
	countedBySignIn
	// countedByTokenUser is the subject of the access token the API authentication middleware
	// validated.
	countedByTokenUser
)

// readsTheClientAddress reports whether a tier counts by the client's address: an IP address alone,
// or an account as seen from one client block. GOIABADA_AUTHSERVER_RATELIMITER_ENABLED governs these
// and nothing else. They are only as good as the address Goiabada sees, which behind a proxy whose
// headers are not trusted, or on Kubernetes under the Cluster traffic policy, is the proxy's or the
// node's, and an edge layer that sees the real one can do their work instead; so they stay off by
// default, as #219 recorded.
//
// Every other tier applies whatever the switch says. A tier counting a user something has already
// authenticated, the signing-in user past the password or an access token's subject, can be spent by
// no stranger (#542). A tier counting an email anyone can type, the account-wide password tier and the
// per-address mail tiers, bounds what only Goiabada can see, whether a password was wrong, or what it
// alone sends: off, a default install had no bound on guessing one account's password, which RFC 6749
// section 4.3.2 makes a MUST for the password grant, nor on the reset mails and registration notices
// one address could be sent (#503 decision 1).
func (k countedBy) readsTheClientAddress() bool {
	return k == countedByIP || k == countedByIPAndAccount
}

func (k countedBy) String() string {
	switch k {
	case countedByIP:
		return "IP address"
	case countedByAccount:
		return "account"
	case countedByIPAndAccount:
		return "IP address and account"
	case countedBySigningInUser:
		return "signing-in user"
	case countedBySignIn:
		return "sign-in name or signing-in user"
	case countedByTokenUser:
		return "access token's user"
	}
	return "no kind (" + strconv.Itoa(int(k)) + ")"
}

// perEmailMaxKeysPerWindow caps the distinct email addresses forgot_pwd_email and
// register_email track in one 5-minute window on each auth server instance (#950
// decisions 3 and 4).
const perEmailMaxKeysPerWindow = 100_000

// requestTier is a tier every request spends, admitted or refused by Check before the
// handler runs.
type requestTier struct {
	tier
	limiter *ratelimit.Limiter
	limit   int
	// fullAuditGate bounds rate_limit_exceeded events with reason limiter_full to at most
	// one per limiter per window on this instance, synchronized with limiter's window and
	// phase. Kept apart from auditGate so a flood past the cap remembers nothing per
	// refused address (#950 decision 5).
	fullAuditGate *ratelimit.Gate
}

// capKeys returns a copy of t bounded to at most maxKeys distinct keys per window in its
// in-process store, with both audit gates anchored to the capped limiter's phase (#950
// decisions 3 to 5).
func capKeys(t *requestTier, maxKeys int) *requestTier {
	limiter := ratelimit.NewCapped(t.limit, t.window, maxKeys)
	return &requestTier{
		tier: tier{
			name:      t.name,
			countedBy: t.countedBy,
			keyField:  t.keyField,
			auditGate: limiter.Gate(),
			window:    t.window,
		},
		limiter:       limiter,
		limit:         t.limit,
		fullAuditGate: limiter.Gate(),
	}
}

// newTier builds the limiter and takes its gates from it, which is the only way they share
// a phase: a limiter anchors its windows at its own construction instant, so a gate built
// independently would roll at a different one and the guarantee above would weaken to at most
// two events per window length in the worst phase (#276).
//
// No X-RateLimit-* header is written anywhere. They used to ride every response including
// successful ones, so any caller could read the exact budget, how much of it was left and
// whether the limiter was switched on at all without tripping anything; and on a two-tier
// limiter the second write overwrote the first, so /auth/pwd reported the per-email budget as
// though it were the per-IP one (#219). Retry-After is written by reject and stays, because
// RFC 6585 Section 4 names it as what a 429 MAY carry.
func newTier(name string, counted countedBy, keyField string, limit int, window time.Duration) *requestTier {
	limiter := ratelimit.New(limit, window)
	return &requestTier{
		tier: tier{
			name:      name,
			countedBy: counted,
			keyField:  keyField,
			auditGate: limiter.Gate(),
			window:    window,
		},
		limiter:       limiter,
		limit:         limit,
		fullAuditGate: limiter.Gate(),
	}
}

// failureTier is a tier only a failed credential check can spend: ratelimit.FailureLimiter,
// which holds the locking argument that makes reserving before the check and charging after
// it safe, under the name and gate a rejection reports.
type failureTier struct {
	tier
	limiter *ratelimit.FailureLimiter
}

// newFailureTier builds a failures-only tier, its gate taken from the limiter for newTier's
// reason. NewRateLimiter builds every one through one of two builders, and each fixes what this
// takes:
//
//   - failure, for a tier counted by an account or a user, passes no keyField and the database
//     store. Such a tier is keyed on an identifier that names a person, which is exactly the case
//     tier.keyField must be empty for, so the empty value is passed once there rather than at each
//     call site (#219). It counts in store under its own name when there is one, which is every
//     server engine, and in this process when store is nil, which is SQLite (#394 decision 2). The
//     shared limiter's gate follows its epoch-aligned windows, and stays per process: at most one
//     audit event per key, per window, per replica.
//   - failureInProcess, for the two password tiers counted by an IP address alone, passes the key
//     field the address is logged under and no store, so they count in this process on every
//     engine, as they did when they counted every request: a flood past the limit is refused
//     before it reaches the database, and holding a limit across replicas stays the account
//     tiers' job (#564 decision 3).
func newFailureTier(name string, counted countedBy, keyField string, limit int, window time.Duration,
	store credentialCounter) *failureTier {

	limiter := ratelimit.NewFailureLimiter(limit, window)
	if store != nil {
		limiter = ratelimit.NewSharedFailureLimiter(store, name, limit, window)
	}
	return &failureTier{
		tier: tier{
			name:      name,
			countedBy: counted,
			keyField:  keyField,
			auditGate: limiter.Gate(),
			window:    window,
		},
		limiter: limiter,
	}
}

// accountTiers is the two-tier account limit a password check passes through, the
// ratelimit.AccountLimiter that counts it beside the two tiers a refusal reports against.
// Shared by the browser password form and the ROPC grant, because both are the same event,
// a password guessed against one account.
type accountTiers struct {
	limiter  *ratelimit.AccountLimiter
	tight    *failureTier
	backstop *failureTier
}

func newAccountTiers(tight, backstop *failureTier) *accountTiers {
	return &accountTiers{
		limiter:  ratelimit.NewAccountLimiter(tight.limiter, backstop.limiter),
		tight:    tight,
		backstop: backstop,
	}
}

// reserveAccount claims a slot on both of a's tiers, or on neither, each keyed through what it
// counts by, with account the identifier the route names the account by. It returns the tier that refused and
// the key it refused, so the caller can report the trip and answer with that tier's window;
// a nil tier and a nil error mean the request may proceed and the reservation is owed a
// release. An error is a count that could not be read, which holds nothing and which the
// caller answers as a fault, never as a trip: the limiter fails closed (#276, #394 decision 4).
//
// With the switch off the tight tier, counted by the client's block as well as the account, does not
// apply, and the account-wide tier is reserved alone (#503 decision 2). Applied by default, it would
// collapse to an email-only 10 per 15 minutes wherever Goiabada does not see the client's address,
// making a stranger's lockout of an account ten times cheaper on exactly the deployments that have not
// configured addresses, while the hundred an hour bounds guessing with nothing configured.
func (m *RateLimiter) reserveAccount(r *http.Request, a *accountTiers, account string) (heldReservation, *tier, string, error) {
	// An account kind always has a bucket: the identifier may be empty, never absent.
	return m.reserveAccountKey(r, a, ratelimit.AccountKey(account))
}

func (m *RateLimiter) reserveAccountKey(r *http.Request, a *accountTiers, backstopKey string) (heldReservation, *tier, string, error) {
	if !m.applies(&a.tight.tier) {
		held, err := a.backstop.limiter.Reserve(r.Context(), backstopKey)
		if err != nil {
			return nil, nil, "", err
		}
		if held == nil {
			return nil, &a.backstop.tier, backstopKey, nil
		}
		return held, nil, "", nil
	}
	tightKey := accountNetworkRateLimitKey(r, backstopKey)
	reservation, refusal, err := a.limiter.Reserve(r.Context(), tightKey, backstopKey)
	if err != nil {
		return nil, nil, "", err
	}
	switch refusal {
	case ratelimit.RefusedTight:
		return nil, &a.tight.tier, tightKey, nil
	case ratelimit.RefusedBackstop:
		return nil, &a.backstop.tier, backstopKey, nil
	default:
		return reservation, nil, "", nil
	}
}

// reservePassword claims every slot a password check holds, or none: the per-address tier's
// first, keyed addressKey, when the switch is on, then a's through reserveAccount, with account
// the identifier the route names the account by. It answers as reserveAccount does,
// the refusing tier among the three. An account tier's refusal, or a count it could not read,
// hands the address slot back uncharged, for ratelimit.AccountLimiter's reason: a slot in flight
// never decays, so a stranded one would shrink the address's budget until the process restarted.
//
// The address tier counts failures only, like the account tiers, so a shared address signing
// people in spends nothing, and the one verdict the handler records charges or drops all of them
// together (#564 decision 2).
func (m *RateLimiter) reservePassword(r *http.Request, address *failureTier, addressKey string,
	a *accountTiers, account string) (heldReservation, *tier, string, error) {

	var held heldReservations
	if m.applies(&address.tier) {
		reservation, err := address.limiter.Reserve(r.Context(), addressKey)
		if err != nil {
			return nil, nil, "", err
		}
		if reservation == nil {
			return nil, &address.tier, addressKey, nil
		}
		held = append(held, reservation)
	}

	accountHeld, t, key, err := m.reserveAccount(r, a, account)
	if err != nil || t != nil {
		if releaseErr := held.Release(r.Context(), false); releaseErr != nil {
			err = errs.Join(err, releaseErr)
		}
		return nil, t, key, err
	}
	return append(held, accountHeld), nil, "", nil
}

// heldReservation is a credential check's slot on either limiter shape: one failures-only
// tier's, or the account limiter's two.
type heldReservation interface {
	Release(ctx context.Context, failed bool) error
}

// heldReservations is the slots one password check holds on several tiers, released together
// from its one verdict. Every one is released whatever the others answer, and the errors are
// joined.
type heldReservations []heldReservation

func (h heldReservations) Release(ctx context.Context, failed bool) error {
	var releaseErrs []error
	for _, reservation := range h {
		releaseErrs = append(releaseErrs, reservation.Release(ctx, failed))
	}
	return errs.Join(releaseErrs...)
}

// releaseCredentialReservation charges or drops what a credential check reserved, once the
// handler has said whether the credential was wrong.
func releaseCredentialReservation(ctx context.Context, reservation heldReservation, failed bool) {
	if err := reservation.Release(ctx, failed); err != nil {
		slog.ErrorContext(ctx, "unable to release a credential rate limit reservation", "error", err)
	}
}

// withCredentialReservation puts a failures-only tier's reservation on the request, through
// reqctx like every other request-scoped value (#439).
func withCredentialReservation(r *http.Request, res *reqctx.CredentialReservation) *http.Request {
	return r.WithContext(reqctx.WithCredentialReservation(r.Context(), res))
}

// RecordCredentialFailure marks this request's credential check as failed, so the
// reservation the limiter is holding is charged rather than dropped when the handler
// returns.
//
// A no-op when no reservation was placed, which is a route with no failures-only tier, a
// request with no subject to key one on, and a handler invoked outside its middleware. A method rather than a
// function so a handler can take it as a one-method dependency, the way it takes its audit
// logger.
func (m *RateLimiter) RecordCredentialFailure(r *http.Request) {
	if res, ok := reqctx.CredentialReservationFrom(r.Context()); ok {
		res.MarkFailed()
	}
}

type RateLimiter struct {
	ceremonyStore authContextGetter
	renderer      errorRenderer
	// jsonWriter is the token endpoint's own error writer, which LimitROPC answers a form that does
	// not parse through, so its refusal and the handler's read the same on the wire.
	jsonWriter  jsonErrorWriter
	auditLogger auditEventLogger
	// enabled is GOIABADA_AUTHSERVER_RATELIMITER_ENABLED, which turns on the tiers counted by the
	// client's address and governs nothing else (countedBy.readsTheClientAddress, applies).
	enabled bool
	// pwdAccount is shared with the ROPC grant: both are a password guessed against one
	// account, so one budget covers them.
	pwdAccount *accountTiers
	pwdIP      *failureTier
	// pwdIPRequests is the per-address ceiling on every password check, successful ones included,
	// beside pwdIP's budget of failures. ropcIPRequests is its twin on the password grant.
	pwdIPRequests  *requestTier
	methodFailures map[string]*failureTier
	// emailVerification bounds guessing at the account's own email verification code.
	emailVerification *failureTier
	// emailVerificationSend bounds the verification mail an account can have sent.
	emailVerificationSend *requestTier
	// accountEmailChange bounds the email changes an account can ask for.
	accountEmailChange *requestTier
	// accountCredentialChange bounds the password, sign-in username and two-factor changes,
	// optional email removals and recovery code changes an account can make, together: each
	// sends the user a notice.
	accountCredentialChange *requestTier
	// accountPassword bounds guessing at the account's own password, across all account API
	// routes that verify it. They share a tier because they check one secret.
	accountPassword *failureTier
	// accountExport bounds the downloads of their own data an account can make.
	accountExport  *requestTier
	activate       *requestTier
	register       *requestTier
	registerEmail  *requestTier
	resetPwd       *requestTier
	forgotPwd      *requestTier
	resetSubjects  *ratelimit.Limiter
	forgotPwdIP    *requestTier
	dcr            *requestTier
	ropcIP         *failureTier // RFC 6749 §4.3.2 MUST protect against brute force
	ropcIPRequests *requestTier
	// authorize is the admission tier on /auth/authorize, whose GET writes a browser-session
	// row and whose POST parks a request, on every request that passes its first validation
	// (#504).
	authorize *requestTier
	// logout is the per-address tier on POST /auth/logout, which parks a request row on every
	// hinted POST whose hint passes validation (#948 decision 5).
	logout *requestTier
	// accountLaunch is the per-address admission tier on POST and GET /account/launch/{card},
	// bounding parked_requests and browser-session writes per client block (#1276).
	accountLaunch *requestTier

	// refusals counts every refusal by the tier that refused it, on the metrics listener (#400
	// decision 5). Every refusal, where the audit event is one per key per window: a rate is what an
	// alert on a credential-stuffing spike reads.
	refusals *metrics.Counter
}

func NewRateLimiter(ceremonyStore authContextGetter, renderer errorRenderer, jsonWriter jsonErrorWriter,
	auditLogger auditEventLogger, enabled bool, credentialCounts credentialCounter, reg *metrics.Registry) *RateLimiter {

	return newRateLimiter(ceremonyStore, renderer, jsonWriter, auditLogger, enabled, credentialCounts, reg, signinmethods.Default())
}

func newRateLimiter(ceremonyStore authContextGetter, renderer errorRenderer, jsonWriter jsonErrorWriter,
	auditLogger auditEventLogger, enabled bool, credentialCounts credentialCounter, reg *metrics.Registry, methods *signinmethods.Registry) *RateLimiter {

	// Every tier is built through one of these three, which is what makes the limiter label's set
	// every tier's name: a tier built any other way would be counted as other. newFailureTier says
	// what failure and failureInProcess each fix.
	var tierNames []string
	request := func(name string, counted countedBy, keyField string, limit int, window time.Duration) *requestTier {
		tierNames = append(tierNames, name)
		return newTier(name, counted, keyField, limit, window)
	}
	failure := func(name string, counted countedBy, limit int, window time.Duration) *failureTier {
		tierNames = append(tierNames, name)
		return newFailureTier(name, counted, "", limit, window, credentialCounts)
	}
	failureInProcess := func(name string, counted countedBy, keyField string, limit int, window time.Duration) *failureTier {
		tierNames = append(tierNames, name)
		return newFailureTier(name, counted, keyField, limit, window, nil)
	}

	pwdMethod, _ := methods.Method(signinmethods.IDPassword)
	pwd := pwdMethod.Flow.Credential
	methodFailures := map[string]*failureTier{}
	registered := methods.Methods()
	for _, method := range registered {
		limits := method.Flow.Credential
		if limits == nil || method.ID() == signinmethods.IDPassword || method.Flow.FallbackOf != "" {
			continue
		}
		counted := countedBySignIn
		if !method.AllowsLevel(signinmethods.Level1) {
			counted = countedBySigningInUser
		}
		tier := limits.Failure
		methodFailures[method.ID()] = failure(tier.Name, counted, tier.Limit, tier.Window)
	}
	for _, method := range registered {
		if method.Flow.FallbackOf != "" && method.Flow.Credential != nil {
			methodFailures[method.ID()] = methodFailures[method.Flow.FallbackOf]
		}
	}
	m := &RateLimiter{
		ceremonyStore: ceremonyStore,
		renderer:      renderer,
		jsonWriter:    jsonWriter,
		auditLogger:   auditLogger,
		enabled:       enabled,
		// per-account password failures, in two tiers. 10 per 15 minutes against one
		// account from one client block is room for a user working through the passwords
		// they might have used before reaching for recovery, and it is 22x tighter than
		// the 15 requests a minute it replaces; it reads the client's address, so it applies
		// only with the switch on (#503 decision 2). The 100 per hour behind it is the
		// account-wide ceiling RFC 6749 §4.3.2 makes a MUST, and applies whatever the switch
		// says (#503 decision 1). 100 is the figure NIST SP 800-63B §3.2.2 uses for failed
		// attempts against one account, applied here as a sliding rate rather than the
		// consecutive count that section specifies. The rate's price is a lockout: a stranger
		// who knows an email can block its password sign-in for up to an hour with 100 wrong
		// passwords, the right password included, since this is consulted before the password
		// is compared (#89, #503 decision 3). #489 decided the difference from NIST: the
		// password keeps the rate, because disabling it at 100 failures would let anyone who
		// knows an email deny its sign-in indefinitely, the indefinite half of #89. That is a
		// deliberate departure from the section, which has no exception for a rate. The consecutive
		// count that section does require exists for the OTP, which a stranger cannot reach
		// without the password: otpcredential.VerifyStored advances it on every code it
		// refuses and disables the authenticator at 100 until a new one is set up. Both tiers
		// count failures only, so a user who signs in spends nothing (#219).
		pwdAccount: newAccountTiers(
			failure(pwd.Network.Name, countedByIPAndAccount, pwd.Network.Limit, pwd.Network.Window),
			failure(pwd.Failure.Name, countedByAccount, pwd.Failure.Limit, pwd.Failure.Window),
		),
		// per-IP password failures: stops one host spraying wrong passwords across many
		// accounts. Failures only, so an office, a school or a carrier-grade NAT signing many
		// people in from one address spends nothing, where counting every request refused the
		// 31st person in a minute and everyone behind them; a check that names no account it
		// can find counts, as on the account tiers. Counted in the process on every engine
		// (#564 decisions 2 and 3).
		pwdIP: failureInProcess(pwd.IP.Name, countedByIP, "ip", pwd.IP.Limit, pwd.IP.Window),
		// per-IP password checks, every request counted, successful ones and a disabled account's
		// right password included. pwdIP's budget of failures leaves the checks a correct password
		// passes unbounded, and each costs a bcrypt, an audit row and a session write: one account
		// anyone can register, looped from one address, kept that work going with nothing in its way
		// but the 30 checks in flight at once the address tier admits. 120 a minute is four times the
		// 30 every request used to spend, which a few hundred people signing in at once from one
		// office stay under, and bcrypt at two a second is a fraction of one core (#564).
		pwdIPRequests: request("pwd_ip_requests", countedByIP, "ip", 120, 1*time.Minute),
		// per-user OTP failures. 5 per 15 minutes is 480 guesses a day against the 14,400
		// the 10 a minute it replaces allowed, which takes the chance of a hit over a
		// month from 72.6% to 4.2% against an attacker who already holds the password.
		// Five rather than three because the same limiter covers enrollment, where
		// pointing the wrong entry in an authenticator app at the form burns codes, and a
		// resubmitted code is refused as a replay and so counts as a failure too (#219).
		methodFailures: methodFailures,
		// per-subject email verification failures. The code is four letters plus four
		// digits, 26^4 x 10^4, so 5 failures per 15 minutes puts a hit on the far side of a
		// human lifetime. It needs a bound at all because the chain in front of it is short:
		// PUT /api/v1/account/email stores any well-formed address as pending and mails it a
		// code, so guessing the code from there buys email_verified: true on an address the
		// attacker does not control. That change needs the account password too (#404), which
		// shortens the chain without removing it. Failures only, so a user reading the code
		// out of their inbox spends nothing (#219).
		emailVerification: failure("email_verification", countedByTokenUser, 5, 15*time.Minute),
		// per-subject: verification mails sent, every request counted. The send mails a code to
		// whatever address the account is verifying (its pending address or current address), so
		// what this bounds is one account mailing addresses it does not own. The handler's own
		// cooldown, one code per its five minute lifetime, holds whatever this switch says and
		// allows 12 an hour; this is 5, which is room for a user whose first code went to spam
		// or expired before a slow inbox delivered it (#404).
		emailVerificationSend: request("email_verification_send", countedByTokenUser, "", 5, 60*time.Minute),
		// per-subject: email change requests, every request counted, the taken, the free and the
		// refused alike. Past the password the change stores the address as pending and mails a
		// verification code to it at once, whatever the resend cooldown (#947 decision 7), so
		// what this bounds is one account mailing addresses it does not own: a right password
		// spends nothing on account_password, and with self-registration on an account is one
		// form away. 5 an hour is the send's figure, room for a typo and a change of mind, and
		// caps one account at 120 change requests a day on each replica: the count is held in
		// the process, as every request tier's is, and a restart starts it again (#683).
		accountEmailChange: request("account_email_change", countedByTokenUser, "", 5, 60*time.Minute),
		// per-subject: the password change, sign-in username change, optional email removal,
		// two-factor change and recovery code changes, one shared bucket, every request
		// counted, the refused ones included (#724
		// decision 3). Each sends the user a notice after the response, and nothing else bounds
		// how often an account holding its own password succeeds at them: removing an
		// authenticator resets its used-code marker, so set-up and removal cycle without limit,
		// and every notice is a job in the security_notice class, whose 64 in flight one account
		// could fill and so get a victim's notice dropped. They share a bucket so
		// taking turns between the routes buys no more notices. 10 an hour is the email change's
		// 5 doubled: room for a password change, an authenticator set up after a mistyped code or
		// two, and a new set of codes in one sitting, and it holds one account to 240 notices a
		// day on each replica.
		accountCredentialChange: request("account_credential_change", countedByTokenUser, "", 10, 60*time.Minute),
		// per-subject account password failures, one bucket for the routes that check
		// that password: PUT /api/v1/account/password, PUT /api/v1/account/username,
		// PUT /api/v1/account/otp, PUT /api/v1/account/email, DELETE /api/v1/account/email,
		// POST and DELETE /api/v1/account/recovery-codes and POST /api/v1/account/deletion (#404).
		// All verify the same secret, so separate
		// buckets would hand an attacker more guesses by alternating between them.
		//
		// Five rather than the ten the sign-in gate allows because the consequences are
		// asymmetric. A lockout here costs a signed-in user a 15 minute wait on a change they
		// can retry, where a lockout at sign-in denies access outright, and the payoff is
		// higher: the password is the only credential guarding the removal of the account's
		// second factor, since the disable branch takes no OTP code at all. Failures only, so
		// a user changing their password successfully spends nothing (#113, #219).
		accountPassword: failure("account_password", countedByTokenUser, 5, 15*time.Minute),
		// per-subject: downloads of the account's own data, every request counted (#782 decision
		// 5). Each reads everything about the account, every audit row in the retention period and
		// every refresh token among it, and builds the file in memory; the step-up check in front
		// bounds a burst in time, not in number. 5 an hour is the email change's figure: room to
		// retry a download that failed partway, and one account held to 120 such reads a day on each
		// replica. Mounted after the client check and the step-up check, so a request either refuses
		// spends nothing.
		accountExport: request("account_export", countedByTokenUser, "", 5, 60*time.Minute),
		// per-IP: 10 activation operations per 5 minutes, at the three requests an activation
		// now costs (the link's GET, the clean GET that renders the password form, and its
		// POST), shared by both methods. resetPwd's budget for the same chain (#112, #207
		// decision 9)
		activate: request("activate", countedByIP, "ip", 30, 5*time.Minute),
		// per-IP: self-registration, 20 per 5 minutes. It bounds what is only harmful across
		// distinct addresses: the pre_registrations rows and the mail registration with
		// verification sends to any address given to it, and, without verification, the
		// account-existence oracle the form answers. That oracle is closed with verification,
		// which answers every address alike, and cannot be closed without it, where the account
		// is usable at once (#219, #207 decision 3); this slows it to 240 addresses an hour per
		// client block.
		register: request("register", countedByIP, "ip", 20, 5*time.Minute),
		// per-email: self-registration, at forgot-password's per-address budget, whatever the
		// switch says, since it is counted by an email (#503 decision 1). With
		// verification a registration for an address that has a verified, enabled account mails
		// it a notice, so without this tier one host could mail any account holder 20 notices
		// every 5 minutes, and many hosts without bound. It used to be argued unneeded, when a
		// second submission for an address stopped at "already registered" before any mail; the
		// notice ended that (#207 decision 5). Capped at 100,000 distinct addresses per window
		// so a flood of made-up addresses cannot grow process memory without bound (#950
		// decisions 3 and 4).
		registerEmail: capKeys(request("register_email", countedByAccount, "", 5, 5*time.Minute), perEmailMaxKeysPerWindow),
		// per-IP: 10 reset operations per 5 minutes, at the three requests a reset now
		// costs (the link's GET, the clean GET, the clean POST). Half of what
		// forgotPwdIP allows, which is the only other endpoint with an IP tier (#112)
		resetPwd: request("reset_pwd", countedByIP, "ip", 30, 5*time.Minute),
		// per-email: mail-bomb protection, whatever the switch says (#503 decision 1). Capped
		// at 100,000 distinct addresses per window so a flood of made-up addresses cannot grow
		// process memory without bound (#950 decisions 3 and 4).
		resetSubjects: ratelimit.NewCapped(5, 5*time.Minute, perEmailMaxKeysPerWindow),
		forgotPwd:     capKeys(request("forgot_pwd_email", countedByAccount, "", 5, 5*time.Minute), perEmailMaxKeysPerWindow),
		// per-IP: resource DoS protection
		forgotPwdIP: request("forgot_pwd_ip", countedByIP, "ip", 20, 5*time.Minute),
		// RFC 7591 §3 DoS protection
		dcr: request("dcr", countedByIP, "ip", 10, 1*time.Minute),
		// per-IP password failures: stops one host spraying passwords across many accounts
		// through the password grant, exactly as pwdIP does for the browser form, at the same
		// budget and counting failures only too, so a machine-driven integration
		// authenticating from one address spends nothing (#564 decision 2). Its account half
		// is pwdAccount above, shared rather than mirrored: the composite
		// ropc_<clientId>_<username>_<ip> key this replaces gave every client and every
		// source address a fresh budget against one account, so the per-account ceiling RFC
		// 6749 §4.3.2 makes a MUST did not exist at all (#107, #219).
		ropcIP: failureInProcess("ropc_ip", countedByIP, "ip", 30, 1*time.Minute),
		// per-IP password grants, every request counted, as pwdIPRequests counts the sign-in form's
		// and for its reason: the grant runs the same bcrypt on a correct password (#564).
		ropcIPRequests: request("ropc_ip_requests", countedByIP, "ip", 120, 1*time.Minute),
		// per-IP: the admission tier on /auth/authorize, GET and POST together. The GET saves a
		// browser session and the POST parks the request on every call that passes its first
		// validation, so an unauthenticated holder of one public client_id and its registered
		// redirect URI, both visible in any sign-in link, could otherwise write rows as fast as
		// it could send requests and drop the cookie (#504). Every request counts, refused ones
		// included, and those that write nothing too: an SSO hop over a stored session and a
		// silent renew. A sign-in reaches the endpoint once, or twice when its client posts, and
		// an SSO hop or a silent renew once each, so 120 a minute is two a second sustained from
		// one client block: an office of people signing in, moving between clients and renewing
		// in the same minute, where one browser never comes near it.
		// Off by default with every tier that reads the client's address (#219); PreAuthLifetime
		// and the reaper bound how long a row lives, never how many arrive.
		authorize: request("authorize", countedByIP, "ip", 120, time.Minute),
		// per-IP: POST /auth/logout, every POST that reaches the route counted, with a hint or
		// without and whatever becomes of the hint (#948 decision 5). A hinted POST whose hint
		// passes validation writes a parked_requests row, which any account holder can drive with
		// their own ID token, so this bounds row writes per client block in each process while the
		// switch is on, as authorize does for /auth/authorize (#504). Kept apart from authorize so
		// a burst of sign-outs cannot spend sign-ins' budget or report under authorize's name. A
		// cross-site POST without a hint is refused 403 by the CSRF origin check ahead of the
		// route and is not counted; GET /auth/logout is not limited.
		logout: request("logout", countedByIP, "ip", 120, time.Minute),
		// per-IP: POST and GET /account/launch/{card}, every request counted, matching logout's
		// budget so account-card launch writes are bounded per client block while the rate limiter
		// switch is on (#1276).
		accountLaunch: request("account_launch", countedByIP, "ip", 120, time.Minute),
	}
	m.refusals = reg.Counter("goiabada_rate_limit_refusals_total",
		"Requests the rate limiter refused, by the limiter that refused them.",
		metrics.Enum("limiter", tierNames...))
	// Every tier's series exists at zero from the first scrape. A labelled series appears only when
	// it is first recorded, and increase() reads nothing over a window in which a series first
	// appears, so without these a tier's first burst of refusals would raise no alert even on a pod
	// scraped since it started.
	for _, name := range tierNames {
		m.refusals.Add(0, name)
	}
	return m
}

// tripped charges one request against the tier's bucket and, when that trips the budget
// or hits a capped tier's per-window entry cap, reports the refusal and writes the
// rejection. It returns true when the caller must stop.
//
// Check is check-and-charge under the limiter's own lock, so two concurrent requests on one
// key cannot both read a budget with one left and both spend it. VerdictAllowed means the
// request is within budget, which is the case where this function has nothing to do; the
// refusal is everything below.
//
// details carries the identifier the audit event records on a per-key budget refusal, which
// is the one this limiter's neighbours in the audit log already carry for the same event:
// the digest of the typed address for the address tiers, the user id for the OTP tier, the
// client block for IP tiers. A limiter-full refusal reports per limiter instead and ignores
// details (#950 decision 5).
func (m *RateLimiter) tripped(w http.ResponseWriter, r *http.Request, t *requestTier, key string,
	class rejectClass, details map[string]interface{}) bool {

	switch t.limiter.Check(key) {
	case ratelimit.VerdictAllowed:
		return false
	case ratelimit.VerdictLimiterFull:
		m.refuseLimiterFull(w, r, t, class)
		return true
	default:
		m.refuse(w, r, &t.tier, key, class, details)
		return true
	}
}

// refuseLimiterFull answers a refusal at a capped tier's per-window entry cap, reporting
// per limiter rather than per address and writing the tier's usual 429 and Retry-After
// through reject (#950 decision 5).
func (m *RateLimiter) refuseLimiterFull(w http.ResponseWriter, r *http.Request, t *requestTier, class rejectClass) {
	m.reportLimiterFull(r.Context(), t)
	m.reject(w, r, t.window, class)
}

// reportLimiterFull records a refusal at a capped tier's entry cap: counts in
// goiabada_rate_limit_refusals_total, logs the "rate limit reached" warning with
// reason limiter_full on every refusal, and writes rate_limit_exceeded with limiter and
// reason limiter_full (and no identifier_digest or ip) at most once per limiter per window on
// this instance, remembering nothing per refused address (#950 decision 5).
func (m *RateLimiter) reportLimiterFull(ctx context.Context, t *requestTier) {
	m.refusals.Inc(t.name)
	slog.WarnContext(ctx, "rate limit reached", "limiter", t.name, "reason", audit.RateLimitExceededLimiterFull)

	if m.auditLogger == nil {
		return
	}
	if !t.fullAuditGate.First(t.name) {
		return
	}
	m.auditLogger.Log(ctx, audit.EventRateLimitExceeded, map[string]interface{}{
		"limiter": t.name,
		"reason":  audit.RateLimitExceededLimiterFull,
	})
}

// refuse reports a per-key budget trip (from tripped for every-request tiers, or from a
// failures-only tier's own gate) and delegates writing the 429 response and Retry-After
// header to reject.
//
// class comes from the caller rather than from the tier because one bucket can serve two
// routes: pwdAccount is shared by the browser password form and the ROPC grant, and each has
// to answer in the shape its own caller parses.
func (m *RateLimiter) refuse(w http.ResponseWriter, r *http.Request, t *tier, key string,
	class rejectClass, details map[string]interface{}) {

	m.reportTrip(r.Context(), t, key, details)
	m.reject(w, r, t.window, class)
}

// reportTrip writes the two records a rejection leaves: a warning line every time, and an
// audit event exactly once per key per window.
//
// Warn rather than Error because a limiter doing its job is an expected event, and an auth
// server whose error log fills with them has no error log left.
// The context is a parameter rather than something this reaches for because a trip is a request
// event: the installed handler reads the request id off it, so the warning below joins the
// request log line for the request that was refused. Without it the operator has a rate-limit
// warning and no way to tell which request produced it (#320 decision 2).
func (m *RateLimiter) reportTrip(ctx context.Context, t *tier, key string,
	details map[string]interface{}) {

	m.refusals.Inc(t.name)

	attrs := []any{"limiter", t.name}
	if t.keyField != "" {
		attrs = append(attrs, t.keyField, key)
	}
	slog.WarnContext(ctx, "rate limit reached", attrs...)

	if m.auditLogger == nil {
		return
	}
	// First is read-and-record in one call: true means this key has not been reported in
	// this window yet, and that first call is the report. The gate shares the limiter's
	// window and phase, so "this window" is the one the trip happened in.
	if !t.auditGate.First(t.name + "|" + key) {
		return
	}
	if details == nil {
		details = map[string]interface{}{}
	}
	details["limiter"] = t.name
	m.auditLogger.Log(ctx, audit.EventRateLimitExceeded, details)
}

// fault answers a credential check whose count could not be read: the 500 the route already gives
// a fault, in the shape its caller parses, through the writer every other 500 there goes through,
// which writes the one Error record and puts the request id in the body. err names the shared tier
// that failed and why.
//
// Not a trip, so none of what refuse writes: no Retry-After, no "rate limit reached" warning and no
// audit event. A 429 would send a client into a backoff loop and fill the audit log with false
// trips through a database outage, and the audit write would fail with the database anyway. The
// credential is never checked, since the request stops here (#276, #394 decision 4).
func (m *RateLimiter) fault(w http.ResponseWriter, r *http.Request, class rejectClass, err error) {
	switch class {
	case rejectOAuth:
		// RFC 6749 section 5.2's server_error, as the token endpoint answers every other fault.
		m.jsonWriter.JSONError(w, r, err)
	case rejectAPI:
		apiresponse.WriteInternalServerError(w, r, err)
	default:
		m.renderer.InternalServerError(w, r, err)
	}
}

// reject writes every 429 refusal response: the Retry-After header RFC 6585 Section 4
// names, Cache-Control: no-store, and the status and body in the shape the route's caller
// parses. Every refusal path — every-request budget trips, capped-tier capacity refusals,
// and failures-only trips — writes its response here, so no path can omit Retry-After
// (#219, #950).
func (m *RateLimiter) reject(w http.ResponseWriter, r *http.Request, window time.Duration, class rejectClass) {
	w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
	// RFC 6585 Section 4's "Responses with the 429 status code MUST NOT be stored by a
	// cache" binds caches rather than this origin. Saying it in the response is free and
	// makes the intent explicit to an intermediary that ignores the status code.
	w.Header().Set("Cache-Control", "no-store")

	if class == rejectOAuth {
		// RFC 6749 Section 5.2 puts the token error parameters in "the "application/json"
		// media type", and RFC 7591 Section 3.2.2 requires a registration error with
		// "content type application/json". Go writes no header for a hand-encoded body, so
		// without this the response would be JSON labelled text/plain.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusTooManyRequests)
		// invalid_request because RFC 6749 Section 5.2 makes error "REQUIRED. A single
		// ASCII error code from the following", a closed list extended only through the
		// IANA registry, and it permits a status other than 400. slow_down is the
		// registry's only token-endpoint entry about request rate and it means "the
		// authorization request is still pending and polling should continue" (RFC 8628
		// Section 3.5), which would tell a conformant client to keep polling a rejected
		// request (#219).
		//
		// The 429 is committed before the body is encoded, so a failed write has nothing left to
		// answer, and it is recorded at Debug, as the other committed responses record theirs.
		if err := json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_request",
			"error_description": "Too many requests. Please wait and try again later.",
		}); err != nil {
			slog.DebugContext(r.Context(), "unable to write the rate limit response", "error", err)
		}
		return
	}

	if class == rejectAPI {
		apiresponse.WriteError(w, "Too many requests. Please wait and try again later.",
			"TOO_MANY_REQUESTS", http.StatusTooManyRequests)
		return
	}

	bind := map[string]interface{}{
		"title":       i18n.T(r.Context(), "auth_error.rate_limited.title"),
		"error":       i18n.T(r.Context(), "auth_error.rate_limited.message"),
		"_httpStatus": http.StatusTooManyRequests,
	}
	if err := m.renderer.RenderTemplate(w, r, "/layouts/no_menu_layout.html", "/auth_error.html", bind); err != nil {
		slog.ErrorContext(r.Context(), "unable to render the rate limiter rejection page",
			"error", err)
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
	}
}

// LimitPwd rate limits the sign-in form's password check: per client block with the switch on, on
// every check and on failures, and per account always, in the tiers reservePassword reserves.
func (m *RateLimiter) LimitPwd(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Per-IP ceiling first, which stops a single host spraying wrong passwords across many
		// distinct accounts, then the per-account limit, which bounds guessing against a single
		// account in the two tiers ratelimit.AccountLimiter documents, or the account-wide one
		// alone with the switch off. Only a wrong password spends any of them, so people signing
		// in normally are never refused by them however often they do, from however few
		// addresses. The key is drawn whether or not the per-IP tier applies, because a refusal
		// by the account tiers records the client's address beside the address typed.
		//
		// In front of them all, the per-IP ceiling every check spends, right password or wrong,
		// which is what bounds the work one address holding a correct password can drive.
		if m.trippedCeiling(w, r, m.pwdIPRequests, rejectBrowser) {
			return
		}
		ipKey, ipAudited, _ := m.bucket(r, &m.pwdIP.tier, "")
		held, t, key, err := m.reservePassword(r, m.pwdIP, ipKey, m.pwdAccount, r.PostFormValue("email"))
		if err != nil {
			m.fault(w, r, rejectBrowser, err)
			return
		}
		if t == &m.pwdIP.tier {
			m.refuse(w, r, t, key, rejectBrowser, ipAudited)
			return
		}
		if t != nil {
			m.refuse(w, r, t, key, rejectBrowser, map[string]interface{}{
				"identifier_digest": typedAddressDigest(signinmethods.NormalizeSignInIdentifier(r.PostFormValue("email"))),
				"ip":                ipKey,
			})
			return
		}

		// The handler converts this reservation by calling RecordCredentialFailure; the
		// defer charges it or drops it. A closure rather than a bare defer call, since the
		// verdict is not known until the handler has returned.
		m.checkPassword(w, r, held, next)
	})
}

// trippedCeiling charges one request against an every-request tier in front of a password check,
// when the tier applies, and reports whether it refused the request, having written the refusal.
func (m *RateLimiter) trippedCeiling(w http.ResponseWriter, r *http.Request, t *requestTier, class rejectClass) bool {
	if !m.applies(&t.tier) {
		return false
	}
	key, audited, _ := m.bucket(r, &t.tier, "")
	return m.tripped(w, r, t, key, class, audited)
}

// applies reports whether a tier limits this server: every tier when the switch is on, and a tier
// that does not count by the client's address always (countedBy.readsTheClientAddress).
func (m *RateLimiter) applies(t *tier) bool {
	return m.enabled || !t.countedBy.readsTheClientAddress()
}

// limitFailuresPerSubject writes the body of a limiter only a failed credential check can
// spend, keyed on the subject its tier counts by, refusing in the shape class names. LimitOTP,
// LimitEmailVerification and LimitAccountPassword are this over their own tier (#439).
//
// A request with no subject passes through to the handler. No subject means no bucket to key,
// and each of the three handlers answers that request before reaching the credential: a
// missing auth context the way every step of the auth flow does, a missing token or subject
// with the API's 500. The bearer middleware ahead of the account routes refuses a client's
// request with no token or subject, so only a route mounted without it could pass one on, and
// the account handlers treat that as the wiring fault it is (#522 decision 4). So the skipped
// limit costs nothing, where returning here instead would write no response at all, which
// net/http turns into a blank 200 (#114).
//
// The reservation is taken before the handler runs and charged or dropped after it, which is
// what ratelimit.FailureLimiter's in-flight count makes safe under concurrency; the handler
// converts it by calling RecordCredentialFailure. A closure rather than a bare defer call,
// since the verdict is not known until the handler has returned.
func (m *RateLimiter) limitFailuresPerSubject(next http.Handler, t *failureTier, class rejectClass) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.applies(&t.tier) {
			next.ServeHTTP(w, r)
			return
		}

		key, audited, ok := m.bucket(r, &t.tier, "")
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		held, err := t.limiter.Reserve(r.Context(), key)
		if err != nil {
			m.fault(w, r, class, err)
			return
		}
		if held == nil {
			m.refuse(w, r, &t.tier, key, class, audited)
			return
		}

		if t.countedBy == countedBySignIn {
			m.checkCredential(w, r, held, next, func(key string) (heldReservation, *tier, string, error) {
				slot, err := t.limiter.Reserve(r.Context(), key)
				if err != nil {
					return nil, nil, "", err
				}
				if slot == nil {
					return nil, &t.tier, key, nil
				}
				return slot, nil, "", nil
			})
			return
		}
		reservation := &reqctx.CredentialReservation{}
		r = withCredentialReservation(r, reservation)
		defer func() {
			releaseCredentialReservation(r.Context(), held, reservation.Failed())
		}()

		next.ServeHTTP(w, r)
	})
}

// LimitMethod binds a registered credential check to its failure budget.
// Password retains its composite account, network and password-grant reservations.
func (m *RateLimiter) LimitMethod(id string) func(http.Handler) http.Handler {
	if id == signinmethods.IDPassword {
		return m.LimitPwd
	}
	t := m.methodFailures[id]
	if t == nil {
		panic("missing sign-in failure tier for " + id)
	}
	return func(next http.Handler) http.Handler { return m.limitFailuresPerSubject(next, t, rejectBrowser) }
}

// LimitOTP rate limits the OTP check, on the user of the sign-in ceremony the submitted form names:
// the user the ceremony has already authenticated with a password. Single tier, unlike the
// password gate: reaching the OTP form at all requires having already passed the password, so a
// third party cannot spend this budget without already holding the account's password.
//
// The ceremony is read through the store's one rule for which ceremony a request names
// (ceremony.RequestedID), the rule the step boundary loads the step's ceremony by, so the budget a
// submission spends belongs to the user whose code the step checks (#246). Reading the form here
// leaves it parsed for the handler.
//
// No readable auth context, or a form naming a ceremony the browser does not hold, means no user to
// key a bucket on, and the handler rejects that request before reaching the OTP secret or the
// database.
func (m *RateLimiter) LimitOTP(next http.Handler) http.Handler {
	return m.LimitMethod(signinmethods.IDOTP)(next)
}

// LimitEmailVerification rate limits the account's own email verification check, on the
// subject of the access token presented.
//
// The endpoint had no bound at all and no failure counter, while comparing a code an
// attacker can request against an address they chose: PUT /api/v1/account/email stores any
// well-formed address as pending and mails it a code, so what a guessed code buys is
// a verified claim on somebody else's address (#219, #947).
//
// The subject rather than the client IP because the budget has to follow the account being
// attacked rather than the host attacking it, and reaching this route at all requires a
// valid access token for that account. A request with no readable token passes through to
// the handler, which answers it 500 before touching the code, so the skipped limit costs
// nothing: LimitOTP's rule from #114, unchanged.
func (m *RateLimiter) LimitEmailVerification(next http.Handler) http.Handler {
	return m.limitFailuresPerSubject(next, m.emailVerification, rejectAPI)
}

// LimitEmailVerificationSend rate limits the account's own verification mail, on the subject of
// the access token presented. Every request counts, as on forgot-password's per-email tier: there
// is no credential here to fail, and the harm is the mail itself.
//
// The subject rather than the address the mail goes to because the account chooses that address:
// a per-address key would bucket the caller's own choice of recipient and bound nothing, the
// reason LimitRegister gives for keying on the client block. A request with no readable token
// passes through to the handler, which answers it 500 before sending anything.
func (m *RateLimiter) LimitEmailVerificationSend(next http.Handler) http.Handler {
	return m.limitRequests(next, m.emailVerificationSend, rejectAPI)
}

// LimitAccountEmailChange rate limits the account's own email change, on the subject of the
// access token presented. Every request counts, whatever the address and whether the password was
// right: past the password the change mails a verification code to whatever address the user asks
// for, whatever the resend cooldown (#947 decision 7), so a failures-only bound, which
// LimitAccountPassword is, leaves an account holder free to mail as many addresses as they like.
// Mounted before LimitAccountPassword, so a request this refuses never reaches the password check.
//
// The subject for LimitEmailVerificationSend's reason: the account chooses the address, so a
// per-address key would bound nothing. A request with no readable token passes through to the
// handler, which answers it 500 before touching the address.
func (m *RateLimiter) LimitAccountEmailChange(next http.Handler) http.Handler {
	return m.limitRequests(next, m.accountEmailChange, rejectAPI)
}

// LimitAccountCredentialChange rate limits the account's own credential changes, on the subject of
// the access token presented: PUT /api/v1/account/password, PUT /api/v1/account/username,
// DELETE /api/v1/account/email, PUT /api/v1/account/otp and POST and DELETE
// /api/v1/account/recovery-codes, one tier over the six, which is what makes the bucket
// shared. Every request counts, whatever the password and whether it lands, since each change
// that lands sends the user a notice and a failures-only bound, which LimitAccountPassword is,
// leaves one holding the right password free to make as many as they like (#724 decision 3).
// Mounted before LimitAccountPassword, so a request that tier refuses is still counted here, and
// a request this refuses never reaches the password check.
//
// The subject for LimitEmailVerification's reason: the budget follows the account the notices go
// to. A request with no readable token passes through to the handler, which answers it 500
// before changing anything.
func (m *RateLimiter) LimitAccountCredentialChange(next http.Handler) http.Handler {
	return m.limitRequests(next, m.accountCredentialChange, rejectAPI)
}

// LimitAccountExport rate limits the account's own data download, GET /api/v1/account/export, on
// the subject of the access token presented (#782 decision 5). Every request counts: there is no
// credential to fail, and the cost is the read and the file built in memory. Mounted after
// RequireAdminConsoleClient and RequireRecentAuthentication, so another client's token and a user
// sent to sign in again spend nothing. A request with no readable token passes through to the
// handler, which answers it 500 before reading anything.
func (m *RateLimiter) LimitAccountExport(next http.Handler) http.Handler {
	return m.limitRequests(next, m.accountExport, rejectAPI)
}

// LimitAccountPassword rate limits the account's own password check, on the subject of the
// access token presented. One middleware over eight routes — PUT /api/v1/account/password,
// PUT /api/v1/account/username, PUT /api/v1/account/otp, PUT /api/v1/account/email (#404),
// DELETE /api/v1/account/email, POST and DELETE /api/v1/account/recovery-codes (#257) and
// POST /api/v1/account/deletion — which is what makes the bucket shared: the sharing is a property
// of there being one tier rather than of handlers agreeing on a key.
//
// The OTP disable branch takes no OTP code. The password alone guards removal of the
// authenticator, so guessing it there is enough to strip 2FA
// (#113, #219).
//
// The OTP code on the enable branch is deliberately outside this bound. Only the admin console's
// own client reaches the enable, and its token is the one handed the seed the code is verified
// against, at GET /api/v1/account/otp/enrollment, so guessing the code gains nothing that asking
// for it would not, and only the password check spends the budget (#247, #943 decision 2).
//
// The subject rather than the client IP, for LimitEmailVerification's reason: the budget has
// to follow the account being attacked, and reaching any of them needs a valid access token
// for that account. A request with no readable token passes through to the handler, which
// answers it 500 before touching the password.
func (m *RateLimiter) LimitAccountPassword(next http.Handler) http.Handler {
	return m.limitFailuresPerSubject(next, m.accountPassword, rejectAPI)
}

// LimitAccountCardCredentialChange shares the exact account_credential_change bucket with the
// Account API for authserver browser account-card POSTs, answering HTML 429 and failing closed
// with 500 when the account-card access guard did not set a subject (#1276).
func (m *RateLimiter) LimitAccountCardCredentialChange(next http.Handler) http.Handler {
	return m.limitAccountCardRequests(next, m.accountCredentialChange)
}

// LimitAccountCardEmailChange shares the exact account_email_change bucket with the Account API
// for authserver browser account-card POSTs (#1276).
func (m *RateLimiter) LimitAccountCardEmailChange(next http.Handler) http.Handler {
	return m.limitAccountCardRequests(next, m.accountEmailChange)
}

// LimitAccountCardEmailVerificationSend shares the exact email_verification_send bucket with the
// Account API for authserver browser account-card POSTs (#1276).
func (m *RateLimiter) LimitAccountCardEmailVerificationSend(next http.Handler) http.Handler {
	return m.limitAccountCardRequests(next, m.emailVerificationSend)
}

// LimitAccountCardExport shares the exact account_export bucket with the Account API for
// authserver browser account-card POSTs (#1276).
func (m *RateLimiter) LimitAccountCardExport(next http.Handler) http.Handler {
	return m.limitAccountCardRequests(next, m.accountExport)
}

// LimitAccountCardEmailVerification shares the exact email_verification failure bucket with the
// Account API for authserver browser account-card POSTs, attaching a CredentialReservation so
// wrong codes spend the shared budget and answering HTML 429 when tripped (#1276).
func (m *RateLimiter) LimitAccountCardEmailVerification(next http.Handler) http.Handler {
	return m.limitAccountCardFailures(next, m.emailVerification)
}

func (m *RateLimiter) limitAccountCardRequests(next http.Handler, t *requestTier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject, ok := reqctx.AccountCardSubjectFrom(r.Context())
		if !ok || strings.TrimSpace(subject) == "" {
			m.fault(w, r, rejectBrowser, errs.Errorf("account card rate limiter %s reached without account card subject", t.name))
			return
		}
		if !m.applies(&t.tier) {
			next.ServeHTTP(w, r)
			return
		}
		if m.tripped(w, r, t, subject, rejectBrowser, map[string]interface{}{"logged_in_user": subject}) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *RateLimiter) limitAccountCardFailures(next http.Handler, t *failureTier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject, ok := reqctx.AccountCardSubjectFrom(r.Context())
		if !ok || strings.TrimSpace(subject) == "" {
			m.fault(w, r, rejectBrowser, errs.Errorf("account card rate limiter %s reached without account card subject", t.name))
			return
		}
		if !m.applies(&t.tier) {
			next.ServeHTTP(w, r)
			return
		}
		held, err := t.limiter.Reserve(r.Context(), subject)
		if err != nil {
			m.fault(w, r, rejectBrowser, err)
			return
		}
		if held == nil {
			m.refuse(w, r, &t.tier, subject, rejectBrowser, map[string]interface{}{"logged_in_user": subject})
			return
		}
		reservation := &reqctx.CredentialReservation{}
		r = withCredentialReservation(r, reservation)
		defer func() {
			releaseCredentialReservation(r.Context(), held, reservation.Failed())
		}()
		next.ServeHTTP(w, r)
	})
}

// tokenSubjectRateLimitKey buckets by the account a bearer token names. It reads the subject
// through reqctx.ValidatedSubject, the one reading the session check and the account handlers
// use too, so the limiter and the handler cannot disagree about whose budget is being spent.
//
// false means no bucket can be derived, which is a request that has no business reaching a
// credential check anyway.
func tokenSubjectRateLimitKey(r *http.Request) (string, bool) {
	return reqctx.ValidatedSubject(r.Context())
}

// limitRequests writes the body of a limiter every request spends, keyed on what its one tier
// counts by and refusing in the shape class names. LimitActivate, LimitResetPwd, LimitDCR,
// LimitAuthorize and LimitLogout are this over a tier counted by the client block, and
// LimitEmailVerificationSend, LimitAccountEmailChange, LimitAccountCredentialChange and
// LimitAccountExport over one counted by the token's user
// (#439). LimitRegister was too, until it gained a per-address tier (#207).
//
// A request with no subject of the tier's kind passes through to the handler, which answers it
// itself, for limitFailuresPerSubject's reason; a client block is never absent.
func (m *RateLimiter) limitRequests(next http.Handler, t *requestTier, class rejectClass) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !m.applies(&t.tier) {
			next.ServeHTTP(w, r)
			return
		}

		key, audited, ok := m.bucket(r, &t.tier, "")
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		if m.tripped(w, r, t, key, class, audited) {
			return
		}

		next.ServeHTTP(w, r)
	})
}

// LimitActivate rate limits the account activation endpoint, on the client IP.
//
// It used to key on ?email=, which the activation link no longer carries: the link holds the
// verification code alone, and the step after it runs on a URL with no query at all (#112).
// Left as it was, every request would key on the empty string and the whole deployment would
// share one bucket, which would stop anyone activating an account once a handful of people
// had.
//
// The threat model moved with it, as it did for LimitResetPwd. The code is the sole
// credential at 193 bits of entropy, so blind guessing is infeasible; what is left to bound is
// one host driving unauthenticated account creation, which an IP key does.
//
// One tier covers the GET and the POST that creates the account, as one covers both reset
// methods, so the chain is bounded as a whole (#207 decision 9).
func (m *RateLimiter) LimitActivate(next http.Handler) http.Handler {
	return m.limitRequests(next, m.activate, rejectBrowser)
}

// LimitRegister rate limits self-registration, on the client IP and on the submitted address.
//
// The endpoint had no limiter at all, while being unauthenticated and enabled by default. The IP
// tier is the one that bounds what is spread across distinct addresses: probing which of them
// already have an account, sending mail to each, and writing a pre_registrations row for each new
// one. A per-address key alone would bucket the attacker's own choice of victim and bound none of
// it (#219). The per-address tier beside it bounds the one harm aimed at a single address, the
// notice a registration with verification mails an existing account (#207 decision 5), at the
// budget forgot-password gives the reset mail it sends that same account.
//
// The POST alone is limited. The GET renders a static form and reaches no probe, no mail and no
// row, so limiting it would only refuse the page to a household behind one address.
func (m *RateLimiter) LimitRegister(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.applies(&m.register.tier) {
			ipKey, ipAudited, _ := m.bucket(r, &m.register.tier, "")
			if m.tripped(w, r, m.register, ipKey, rejectBrowser, ipAudited) {
				return
			}
		}

		// Normalized as the handler normalizes the address it looks up, so every spelling it
		// treats as one address spends one budget. Applies whatever the switch says.
		identifier := r.PostFormValue("email")
		if settings, ok := reqctx.SettingsFrom(r.Context()); ok && settings.Identity().Mode == "username" && settings.Identity().Collection != "required" {
			identifier = r.PostFormValue("username")
		}
		emailKey, _, _ := m.bucket(r, &m.registerEmail.tier, identifier)
		if m.applies(&m.registerEmail.tier) && m.tripped(w, r, m.registerEmail, emailKey, rejectBrowser, map[string]interface{}{
			"identifier_digest": typedAddressDigest(signinmethods.NormalizeSignInIdentifier(identifier)),
		}) {
			return
		}

		next.ServeHTTP(w, r)
	})
}

// LimitResetPwd rate limits the password reset endpoint, on the client IP.
//
// It used to key on ?email=, which the reset link no longer carries: the link holds the
// verification code alone, and the two steps after it run on a URL with no query at all
// (#112). Left as it was, every request would key on the empty string and the whole
// deployment would share one bucket, which is a denial of service on password reset.
//
// The threat model moved with it. The code is now the sole credential at 193 bits of
// entropy, so blind guessing is infeasible and the per-account tier was never what bounded
// it; what is left to bound is one host driving unauthenticated work, which an IP key does.
// Matches the pwdIpLimiter and forgotPwdIpLimiter precedent.
func (m *RateLimiter) LimitResetPwd(next http.Handler) http.Handler {
	return m.limitRequests(next, m.resetPwd, rejectBrowser)
}

// LimitForgotPwd rate limits the forgot-password POST, which for a real user
// triggers a DB write, template render and SMTP send. It bounds both a single
// address (mail-bombing), whatever the switch says, and a single source IP (resource DoS /
// spraying many addresses) with the switch on.
func (m *RateLimiter) LimitForgotPwd(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Per-IP ceiling: stops one host from mail-bombing many addresses.
		if m.applies(&m.forgotPwdIP.tier) {
			ipKey, ipAudited, _ := m.bucket(r, &m.forgotPwdIP.tier, "")
			if m.tripped(w, r, m.forgotPwdIP, ipKey, rejectBrowser, ipAudited) {
				return
			}
		}

		// Per-email limit: prevents mail-bombing a specific address.
		emailKey, _, _ := m.bucket(r, &m.forgotPwd.tier, r.PostFormValue("email"))
		if m.applies(&m.forgotPwd.tier) && m.tripped(w, r, m.forgotPwd, emailKey, rejectBrowser, map[string]interface{}{
			"identifier_digest": typedAddressDigest(signinmethods.NormalizeSignInIdentifier(r.PostFormValue("email"))),
		}) {
			return
		}

		ctx := reqctx.WithResetAllowance(r.Context(), func(subject string) bool {
			return m.resetSubjects.Check(subject) == ratelimit.VerdictAllowed
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// LimitDCR rate limits Dynamic Client Registration requests (RFC 7591 §3)
//
// It follows the switch like every other limit counted by the client's address, and that switch is
// off by default:
// #219 left it so because many deployments already limit at Cloudflare, a WAF or a reverse proxy,
// which does it better, and recorded that so it is not re-litigated. A limit of its own that ran
// whenever registration is on would, behind a proxy without trusted forwarding headers, be ten
// registrations a minute for the whole deployment, and would need a setting of its own to turn off.
// Each registration is bounded whatever the switch says, by the redirect URI count and length and
// by the request body limit (#219, #426, #428).
func (m *RateLimiter) LimitDCR(next http.Handler) http.Handler {
	return m.limitRequests(next, m.dcr, rejectOAuth)
}

// LimitAuthorize rate limits the authorization endpoint's admission, in front of the writes it
// makes before it knows who is asking: the browser-session row a GET that passes its first
// validation saves, and the parked-request row a POST parks (#504). One tier over both methods,
// as LimitActivate covers both of its, so an address's budget bounds what the two routes write
// together, and a request refused for its parameters spends it too: what this bounds is the row
// every request this tier admits may cost, which is decided before the request costs anything.
//
// It follows the switch like every tier counted by the client's address, and for LimitDCR's
// reason: an edge layer that sees the real address bounds the flood better. Off, the endpoint
// stays as #219 left it, bounded only by PreAuthLifetime and the reaper, which bound how long
// a row lives rather than how many arrive.
func (m *RateLimiter) LimitAuthorize(next http.Handler) http.Handler {
	return m.limitRequests(next, m.authorize, rejectBrowser)
}

// LimitLogout rate limits POST /auth/logout, counting every POST that reaches the route, with a
// hint or without and whatever becomes of the hint (#948 decision 5). A hinted POST whose hint
// passes validation parks a row in parked_requests, so this bounds those writes per client block in
// each process while the rate limiter switch is on, separate from LimitAuthorize so sign-outs and
// sign-ins do not share a budget. A cross-site POST without a hint is refused 403 by the CSRF
// origin check ahead of the route and never reaches this middleware; GET /auth/logout is not
// limited.
func (m *RateLimiter) LimitLogout(next http.Handler) http.Handler {
	return m.limitRequests(next, m.logout, rejectBrowser)
}

// LimitAccountLaunch rate limits POST and GET /account/launch/{card} per client block while the
// rate limiter switch is on, bounding parked_requests and browser-session writes (#1276).
func (m *RateLimiter) LimitAccountLaunch(next http.Handler) http.Handler {
	return m.limitRequests(next, m.accountLaunch, rejectBrowser)
}

// bucket is the bucket r spends on t: its key, derived from what t counts by and from nothing
// else, and the identity that key stands for as a refusal's audit event records it; or false when
// r carries no subject of t's kind, which only the two user kinds can lack.
//
// The key and the recorded identity differ where the audit log already names the identity
// another way: the signing-in user's bucket is user_<id> while the event records the user id
// itself, under the name its neighbours give it, and the token's user is recorded as
// logged_in_user, the name the account API's own events give the caller. Each is a fresh map, since
// a refusal adds the limiter's name to the map it is given.
//
// account is the identifier the route names an account by, as it was typed: the email on the
// sign-in, registration and forgot-password forms, the username on the password grant. Only the
// two account kinds read it, and they record nothing of it here: an address typed into a form is
// audited as its digest, normalized as that route's own lookup normalizes it, which only the route
// knows (#522 decision 10).
//
// A tier declaring no kind panics, which the recoverer answers 500: keying it on anything would be
// counting by something nobody declared, and answering no bucket would let every request through
// it unlimited.
func (m *RateLimiter) bucket(r *http.Request, t *tier, account string) (string, map[string]interface{}, bool) {
	switch t.countedBy {
	case countedByIP:
		// The client IP is trustworthy here (resolved by httpmw.RealIP).
		key := clientIPRateLimitKey(r)
		return key, map[string]interface{}{"ip": key}, true
	case countedByAccount:
		return ratelimit.AccountKey(account), nil, true
	case countedByIPAndAccount:
		return accountNetworkRateLimitKey(r, ratelimit.AccountKey(account)), nil, true
	case countedBySigningInUser, countedBySignIn:
		authContext, err := m.ceremonyStore.GetAuthContext(r)
		if err != nil {
			return "", nil, false
		}
		if t.countedBy == countedBySignIn && authContext.UserID == 0 {
			name := signinmethods.NormalizeSignInIdentifier(r.PostFormValue("email"))
			var details map[string]any
			if name != "" {
				details = map[string]any{"identifier_digest": typedAddressDigest(name)}
			}
			// A username like user_42 cannot spend another user's second-step budget.
			return "name_" + ratelimit.AccountKey(name), details, true
		}
		return fmt.Sprintf("user_%d", authContext.UserID), map[string]interface{}{"user_id": authContext.UserID}, true
	case countedByTokenUser:
		key, ok := tokenSubjectRateLimitKey(r)
		if !ok {
			return "", nil, false
		}
		return key, map[string]interface{}{"logged_in_user": key}, true
	}
	panic(fmt.Sprintf("the rate limit tier %s declares no key kind", t.name))
}

// typedAddressDigest is how a trip records an address typed into an unauthenticated form, or named
// by the password grant: its SHA-256 hex and never the address itself, as the handlers behind
// those routes record it (#522 decision 10). normalized is the address as that route's own lookup
// normalizes it, which each caller spells out, so a trip's row and the handler's rows for one
// address carry one digest. It is not the bucket key: ratelimit.AccountKey digests only an
// oversized identifier, and the key is never what is audited.
func typedAddressDigest(normalized string) string {
	return hashutil.HashString(normalized)
}

// clientIPRateLimitKey buckets a request by the block its client controls: the address
// itself for IPv4, the /64 for IPv6. A host with SLAAC normally owns a whole /64, so
// keying on the full address hands one client 2^64 buckets, which voids every per-IP
// tier (measured: 200 of 200 requests allowed against a 30/min budget, #219).
//
// Separate from ClientIP, not folded into it, because that function also
// feeds the audit sinks and the recorded addresses, which need the address an administrator
// can act on rather than the block it sits in.
//
// httpmw.RealIP guarantees the input is a real IP: it stops the X-Forwarded-For walk
// at any entry that is not an IP address (with or without a port, and with no IPv6 zone),
// ignores an X-Real-IP that fails the same check, and net/http guarantees RemoteAddr is
// host:port. That matters because CanonicalizeIP
// returns anything that is not an IP unchanged, "" included, which would put every such
// request in one global bucket.
//
// Two keys differ from what the retired library produced (#276). An IPv4-mapped address is
// unmapped first, so a dual-stack proxy reporting ::ffff:203.0.113.7 spends the same bucket
// as one reporting 203.0.113.7, where before every such client shared one bucket with
// loopback and with each other. And a zone is dropped, so fe80::1%eth0 keys as its /64
// rather than getting a bucket of its own; that is reachable only for a direct link-local
// peer, since httpmw.RealIP stops the walk at a zoned entry in a forwarded header.
func clientIPRateLimitKey(r *http.Request) string {
	return ratelimit.CanonicalizeIP(ClientIP(r))
}

// accountNetworkRateLimitKey buckets by an account as seen from one client block, which is
// the tight half of the password gate: an attacker in another network spends their own
// bucket instead of the owner's.
//
// The network goes first because it cannot contain the separator, so the first '|' is
// unambiguous however exotic the address is. Account-first would let a local part carrying
// '|' collide with a different (network, account) pair (#219).
//
// identifier is expected to have been through ratelimit.AccountKey already, so the two tiers
// of the gate name the same account.
func accountNetworkRateLimitKey(r *http.Request, identifier string) string {
	return clientIPRateLimitKey(r) + "|" + identifier
}

// LimitROPC rate limits Resource Owner Password Credentials requests.
// RFC 6749 Section 4.3.2 MUST: "the authorization server MUST protect the endpoint
// against brute force attacks (e.g., using rate-limitation or generating alerts)."
// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks.
//
// The same four tiers the browser password form carries, and the account pair is literally
// the same pair of buckets rather than a copy of its budget: a password guessed against one
// account is one event wherever it arrives, so an attacker cannot get a second allowance by
// moving from the form to the grant. It also means the ceiling holds when a deployment turns
// only one of the two paths off.
//
// What it replaces is a key of ropc_<clientId>_<username>_<ip>. Folding the client id into a
// per-account budget meant an attacker escaped the ceiling by naming a second client, and
// folding in the address meant they escaped it by moving host, so the per-account ceiling
// RFC 6749 Section 4.3.2 makes a MUST did not exist at all (#107, #219).
//
// With the switch off the two per-IP tiers and the per-network half of the account pair are off, and the
// account-wide tier still applies: the MUST does not wait for the switch (#503 decision 1). So the
// form is parsed here either way.
func (m *RateLimiter) LimitROPC(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only apply to grant_type=password requests. The form is parsed here first, so a form that
		// does not parse is answered here, as the token endpoint answers it. It cannot be forwarded:
		// net/http keeps the pairs that did parse and answers the handler's own ParseForm with nil, so
		// the handler would act on part of the request. A password grant beside one malformed pair
		// then reached the password check with neither tier below consulted, and a parameter whose
		// second copy was malformed passed as sent once (#228, #437).
		if err := r.ParseForm(); err != nil {
			m.jsonWriter.JSONError(w, r, protocolvalidation.UnparseableRequest())
			return
		}

		// The other grants carry no resource-owner password, so this limiter has nothing to
		// bound on them and counting them would throttle every token refresh a busy client
		// makes.
		if oidc.GrantType(r.PostFormValue("grant_type")) != oidc.GrantTypePassword {
			next.ServeHTTP(w, r)
			return
		}

		// Per-IP ceiling first, which stops a single host spraying passwords across many
		// distinct accounts, then the per-account limit, in the two tiers
		// ratelimit.AccountLimiter documents. Only a wrong credential spends any of them, so a
		// machine-driven integration authenticating one account over and over is never refused
		// by them. client_id is deliberately absent from the keys: a ceiling an attacker escapes
		// by registering a second client is not a ceiling. The per-IP key is drawn either way,
		// for LimitPwd's reason. The per-IP ceiling on every grant goes first, as on the form.
		if m.trippedCeiling(w, r, m.ropcIPRequests, rejectOAuth) {
			return
		}
		ipKey, ipAudited, _ := m.bucket(r, &m.ropcIP.tier, "")
		held, t, key, err := m.reservePassword(r, m.ropcIP, ipKey, m.pwdAccount, r.PostFormValue("username"))
		if err != nil {
			m.fault(w, r, rejectOAuth, err)
			return
		}
		if t == &m.ropcIP.tier {
			m.refuse(w, r, t, key, rejectOAuth, ipAudited)
			return
		}
		if t != nil {
			m.refuse(w, r, t, key, rejectOAuth, map[string]interface{}{
				"identifier_digest": typedAddressDigest(signinmethods.NormalizeSignInIdentifier(r.PostFormValue("username"))),
				"ip":                ipKey,
			})
			return
		}

		// HandleTokenPost converts this reservation by calling RecordCredentialFailure, and
		// only where the validator refused a wrong guess (a wrong password, an address with no
		// account, an account with no password yet), never a refusal after a right password
		// (#908). The defer charges it or drops it.
		m.checkPassword(w, r, held, next)
	})
}

// ReserveCredentialSubject connects the credential resolver to the request's
// reservation without importing HTTP or request context types into authflow.
func ReserveCredentialSubject(ctx context.Context, subject string) (bool, error) {
	res, ok := reqctx.CredentialReservationFrom(ctx)
	if !ok || res.ReserveSubject == nil {
		return false, errs.New("missing credential reservation")
	}
	return res.ReserveSubject(subject)
}

func (m *RateLimiter) checkPassword(w http.ResponseWriter, r *http.Request, typed heldReservation, next http.Handler) {
	m.checkCredential(w, r, typed, next, func(key string) (heldReservation, *tier, string, error) {
		return m.reserveAccountKey(r, m.pwdAccount, key)
	})
}

// Mixed-mode lookup reserves the same budget under the account's stable
// subject. Only the typed name can cause a visible rate-limit response.
func (m *RateLimiter) checkCredential(w http.ResponseWriter, r *http.Request, typed heldReservation, next http.Handler,
	reserve func(string) (heldReservation, *tier, string, error)) {
	var shared heldReservation
	res := &reqctx.CredentialReservation{}
	res.ReserveSubject = func(subject string) (bool, error) {
		if shared != nil {
			return false, errs.New("duplicate credential reservation")
		}
		slot, t, key, err := reserve(ratelimit.SubjectKey(subject))
		if err != nil {
			return false, err
		}
		if t != nil {
			m.reportTrip(r.Context(), t, key, nil)
			return false, nil
		}
		shared = slot
		return true, nil
	}
	defer func() {
		if shared != nil {
			releaseCredentialReservation(r.Context(), shared, res.Failed())
		}
		releaseCredentialReservation(r.Context(), typed, res.Failed())
	}()
	next.ServeHTTP(w, withCredentialReservation(r, res))
}
