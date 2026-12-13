package handlers

import (
	"context"
	"database/sql"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
)

type rememberedBrowserCleanupDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// rememberedBrowserCookieName is the one exact cookie name accepted and emitted for remembered
// browsers. Unlike the device cookie, it never falls back to a bare name on plain HTTP: the
// __Host- prefix requires Secure, Path=/, and no Domain attribute (RFC 6265bis section 4.1.3.2,
// MDN cookie prefixes), and public HTTP deployments neither read, set, nor clear it (#1169
// decision 2).
const rememberedBrowserCookieName = "__Host-authserver_remembered"

// RememberedBrowserCookie is the HTTP wire adapter for the remembered-browser cookie (#1169
// decision 2). secure comes from AuthServerConfig.IsCookieSecure (the configured public HTTPS
// boundary, including trusted TLS termination behind a reverse proxy). On plain public HTTP
// (secure == false), Read, Issue and Clear all do nothing regardless of forwarding headers or
// request TLS fields.
type RememberedBrowserCookie struct {
	secure bool
	now    func() time.Time
}

// NewRememberedBrowserCookie builds the cookie adapter for a deployment whose public base URL is
// https when secure is true.
func NewRememberedBrowserCookie(secure bool) *RememberedBrowserCookie {
	return &RememberedBrowserCookie{
		secure: secure,
		now:    time.Now,
	}
}

// WithClock returns a copy of the adapter using now as its clock (defaulting to time.Now when nil).
func (c *RememberedBrowserCookie) WithClock(now func() time.Time) *RememberedBrowserCookie {
	if c == nil {
		return nil
	}
	clock := now
	if clock == nil {
		clock = time.Now
	}
	return &RememberedBrowserCookie{
		secure: c.secure,
		now:    clock,
	}
}

func (c *RememberedBrowserCookie) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

// Read scans every Cookie header field on r for exactly one case-sensitive occurrence of
// __Host-authserver_remembered holding 64 unquoted lowercase hex characters (RFC 6265 section
// 4.2.2). Unrelated names are ignored, while malformed attempts at the same name are counted so a
// malformed duplicate beside a valid value in either order is refused. Go's net/http cookie
// helpers are not used because r.Cookie returns the first match and readCookies strips quotes and
// silently drops pairs with invalid octets.
//
// Read takes no ResponseWriter and never writes, mints, or clears a cookie. Interpretation of a
// syntactically valid token against stored entries belongs to storage.
func (c *RememberedBrowserCookie) Read(r *http.Request) (rememberedbrowser.Secret, bool) {
	if c == nil || !c.secure || r == nil {
		return rememberedbrowser.Secret{}, false
	}

	var (
		attempts int
		found    rememberedbrowser.Secret
		foundOK  bool
	)
	for _, field := range r.Header.Values("Cookie") {
		for part := range strings.SplitSeq(field, ";") {
			// RFC 6265 section 4.2.1 places OWS after ';' between cookie-pairs. Trailing space on
			// the value is intentionally not trimmed so padded values are rejected.
			trimmedLeft := strings.TrimLeft(part, " \t")
			if trimmedLeft == "" {
				continue
			}
			rawName, rawValue, hasEq := strings.Cut(trimmedLeft, "=")
			if strings.TrimRight(rawName, " \t") != rememberedBrowserCookieName {
				continue
			}
			attempts++
			if !hasEq || rawName != rememberedBrowserCookieName {
				continue
			}
			if secret, ok := rememberedbrowser.ParseSecret(rawValue); ok {
				found = secret
				foundOK = true
			}
		}
	}
	if attempts != 1 || !foundOK {
		return rememberedbrowser.Secret{}, false
	}
	return found, true
}

// Issue writes Set-Cookie once for issued when configured for public HTTPS and at least one full
// second remains before the committed deadline. Max-Age is the whole seconds remaining to that
// deadline (truncated down so the browser never keeps the cookie past it), with Path=/, Secure,
// HttpOnly, SameSite=Lax, and no Domain. Public HTTP, a zero or already-consumed candidate, or
// less than one second remaining emits nothing and discards the transient candidate.
func (c *RememberedBrowserCookie) Issue(w http.ResponseWriter, issued rememberedbrowser.IssuedCookie) bool {
	if issued.IsZero() {
		return false
	}
	if c == nil || !c.secure || w == nil {
		issued.Discard()
		return false
	}
	value, expiresAt, ok := issued.TakeForHeader()
	if !ok {
		return false
	}
	remaining := expiresAt.Sub(c.currentTime())
	if remaining < time.Second {
		return false
	}
	maxAge := int(min(int64(remaining/time.Second), math.MaxInt32))
	http.SetCookie(w, &http.Cookie{
		Name:     rememberedBrowserCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	return true
}

// Clear explicitly removes __Host-authserver_remembered on configured HTTPS deployments by sending
// an empty value with matching scope and flags and an explicit past Expires, omitting Max-Age
// (RFC 6265 sections 4.1.1-4.1.2). On plain public HTTP it emits nothing. Callers invoke Clear
// only on an explicit clear action, never automatically on a miss, foreign input, or logout.
func (c *RememberedBrowserCookie) Clear(w http.ResponseWriter) bool {
	if c == nil || !c.secure || w == nil {
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name:     rememberedBrowserCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	return true
}

// PublishOptIn completes the post-commit publication step for a remembered-browser opt-in at the
// HTTP response boundary (#1169 decision 6).
//
// Callers invoke PublishOptIn only after the binding transaction has committed (never on rollback,
// failed commit, or uncertain commit, where callers instead discard the candidate without emitting
// a cookie). When result.Created, signInOK, and browserSaveErr == nil all hold, PublishOptIn emits
// the single Set-Cookie header once via Issue. Otherwise it discards any unconsumed transient
// candidate so the unissued secret stays inaccessible, emits no cookie header, and — when
// result.Created is true (a known post-commit browser save or sign-in failure) — runs best-effort
// cleanup of exactly that unissued row via db without touching previously committed removals or
// other entries.
func (c *RememberedBrowserCookie) PublishOptIn(ctx context.Context, w http.ResponseWriter,
	db rememberedBrowserCleanupDatabase, userID int64, result rememberedbrowser.OptInResult,
	signInOK bool, browserSaveErr error) (bool, error) {

	if !result.Created {
		result.Discard()
		return false, nil
	}
	if signInOK && browserSaveErr == nil {
		return c.Issue(w, result.Issued), nil
	}

	result.Discard()
	if db == nil || result.Entry == nil || userID <= 0 {
		return false, nil
	}
	_, cleanupErr := rememberedbrowser.CleanupUnissuedEntry(ctx, db, userID, result.Entry.ManagementID)
	return false, cleanupErr
}
