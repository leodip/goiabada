// Package parkedrequest holds a request between the POST that received it and the GET it is
// answered with: two operations, Park, which a POST to /auth/authorize, /auth/logout or
// /account/launch/{card} calls, and Consume, which the GET carrying ?request_handle=<handle> calls (#246, #437, #948).
//
// A cross-site POST arrives without the browser's SameSite=Lax session cookie, so the POST cannot
// see whose browser it is and must not touch the browser's own session. The POST therefore parks
// the request here under its endpoint and answers with a 303 redirect to a GET. When the POST was
// a top-level form submission, that redirected GET is a top-level safe navigation and carries the
// cookie (a cross-site script or embedded frame still arrives without it); either way, the GET
// consumes the request for its own endpoint and runs from what the row held. A handle parked by
// one endpoint is never found or consumed by another.
//
// It is an application service in the shape #387 gave the others: it takes no http.ResponseWriter,
// *http.Request, template data or status code, and it imports no handler package. Which
// parameters are parked, and what a refused handle looks like on the page, are the caller's.
package parkedrequest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"log/slog"
	"net/url"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
)

// Endpoint names which endpoint parked a request. A handle is usable only at the endpoint that
// issued it (#948 decision 2).
type Endpoint string

const (
	// EndpointAuthorize is the OAuth2/OIDC authorization endpoint (/auth/authorize).
	EndpointAuthorize Endpoint = "authorize"

	// EndpointLogout is the RP-Initiated Logout endpoint (/auth/logout).
	EndpointLogout Endpoint = "logout"

	// EndpointAccountLaunch is the authserver-hosted account-card launch endpoint (/account/...).
	EndpointAccountLaunch Endpoint = "account_launch"

	// HandleParameter is the query parameter the redirect to the GET carries the handle in.
	HandleParameter = "request_handle"

	// Lifetime is how long a parked request can be consumed. It is what a person takes to follow a
	// redirect their browser made for them, with room for a slow connection, and no longer: a row
	// that outlives its use is a row that can be consumed by anyone holding the handle.
	Lifetime = 5 * time.Minute

	// handleBytes is the handle's entropy: 256 bits from crypto/rand, so a handle cannot be guessed
	// and a digest of it is enough to look the row up by.
	handleBytes = 32
)

// Parking is what parking a request needs: the one INSERT.
//
// Exported, unlike the per-file ports #386 left in the handler packages, because it is this
// package's own port and callers' ports embed it to hand the capability on (#387).
type Parking interface {
	CreateParkedRequest(ctx context.Context, tx *sql.Tx, parkedRequest *record.ParkedRequest) error
}

// Consuming is what consuming a request needs: the read, the claim, and the transaction the pair
// runs in. Apart from Parking because the POST that parks a request never consumes one and the GET
// that consumes it never parks.
type Consuming interface {
	GetParkedRequestByEndpointAndHandleHash(ctx context.Context, tx *sql.Tx, endpoint, handleHash string, now time.Time) (*record.ParkedRequest, error)
	ClaimParkedRequest(ctx context.Context, tx *sql.Tx, parkedRequestID int64) (bool, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// IsWellFormedHandle reports whether handle has the shape Park issues: handleBytes of randomness
// in the URL-safe base64 alphabet, unpadded. Consume refuses anything else without reading a row,
// so a handle a person mistyped, a truncated link, or an oversized value costs the database
// nothing.
func IsWellFormedHandle(handle string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(handle)
	return err == nil && len(decoded) == handleBytes
}

// Park stores form for endpoint under a new one-time handle and returns the handle. Only the
// handle's digest is stored, so a reader of the table cannot consume a request.
//
// The row is one INSERT, atomic on its own, so no transaction is opened.
func Park(ctx context.Context, db Parking, endpoint Endpoint, form url.Values) (string, error) {
	if endpoint == "" {
		return "", errs.New("unable to park a request without an endpoint")
	}

	raw := make([]byte, handleBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", errs.Wrap(err, "unable to generate a parked request handle")
	}
	handle := base64.RawURLEncoding.EncodeToString(raw)

	err := db.CreateParkedRequest(ctx, nil, &record.ParkedRequest{
		Endpoint:    string(endpoint),
		HandleHash:  hashutil.HashString(handle),
		RequestForm: form.Encode(),
		ExpiresAt:   time.Now().UTC().Add(Lifetime),
	})
	if err != nil {
		return "", errs.Wrap(err, "unable to park the request")
	}
	return handle, nil
}

// Consume takes the request parked for endpoint under handle and returns what it held, or reports
// false when there is none to take: the handle is malformed, unknown, issued by another endpoint,
// expired, or already consumed. The caller answers all of them the same way, so the answer says
// nothing about which it was.
//
// It is a one-winner claim. The row is read for endpoint, compared with the endpoint and the
// handle's digest in Go, and then deleted by id, and only the call whose DELETE removed the row
// returns what it held. Where a competing consumer waits depends on the engine: on SQL Server the
// read takes the row with WITH (UPDLOCK, ROWLOCK) for the transaction, so losers wait at the read
// and find nothing once the winner commits (#890); on MySQL and PostgreSQL both consumers may read
// the row and the loser waits at the DELETE, finding nothing to remove and reporting false; on
// SQLite the single connection queues transactions sequentially. Without that, two overlapping
// GETs of one link could both run the endpoint.
//
// The read and the delete run in one RunInTransaction, so SQL Server's read lock lasts through the
// delete and any deadlock victim's body is rerun from the read, starting from what the database
// holds now.
func Consume(ctx context.Context, db Consuming, endpoint Endpoint, handle string) (url.Values, bool, error) {
	if endpoint == "" {
		return nil, false, errs.New("unable to consume a parked request without an endpoint")
	}
	if !IsWellFormedHandle(handle) {
		return nil, false, nil
	}
	handleHash := hashutil.HashString(handle)

	var parked *record.ParkedRequest
	err := db.RunInTransaction(ctx, func(tx *sql.Tx) error {
		// Cleared on entry: the body is rerun after a deadlock, and what a first attempt found
		// never committed.
		parked = nil

		found, err := db.GetParkedRequestByEndpointAndHandleHash(ctx, tx, string(endpoint), handleHash, time.Now().UTC())
		if err != nil {
			return errs.Wrap(err, "unable to read the parked request")
		}
		if found == nil {
			return nil
		}

		claimed, err := db.ClaimParkedRequest(ctx, tx, found.ID)
		if err != nil {
			return errs.Wrap(err, "unable to claim the parked request")
		}
		if claimed {
			parked = found
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if parked == nil {
		return nil, false, nil
	}

	form, err := url.ParseQuery(parked.RequestForm)
	if err != nil {
		// Park wrote what Encode produced, which ParseQuery reads back, so a row that does not parse
		// was changed outside this package. It is consumed already and is refused like any handle
		// with nothing behind it, rather than answered with a 500 the browser would repeat.
		slog.WarnContext(ctx, "unable to parse a parked request, refusing its handle", "endpoint", string(endpoint), "error", err)
		return nil, false, nil
	}
	return form, true, nil
}
