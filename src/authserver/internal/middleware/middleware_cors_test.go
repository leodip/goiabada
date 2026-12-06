package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// The gated paths consult WebOriginExists and nothing else. GetAllWebOrigins read every row in the
// table on every CORS-checked request, with no cache; the method here is an index lookup on the
// UNIQUE (origin, client_id) migration 000034 adds. A strict mock is what pins which method runs:
// the assertion below fails if the middleware goes back to scanning, and datamocks.NewDatabase(t)
// fails the test on any call that was not registered (#250).
func TestCORS_ConsultsWebOriginExistsAndNotAScan(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("WebOriginExists", mock.Anything, mock.Anything, "http://allowed.com").Return(true, nil).Once()

	handler := CORS(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("OPTIONS", "/userinfo", nil)
	req.Header.Set("Origin", "http://allowed.com")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	db.AssertExpectations(t)
	db.AssertNotCalled(t, "GetAllWebOrigins", mock.Anything, mock.Anything)
}

// An unreadable list is not an empty one, and it is not a permissive one either. A database error
// answering true here would let script on any origin read a token or userinfo response, so the
// only safe answer is false. Nothing else in this file covers this path (#250).
func TestCORS_ADatabaseErrorFailsClosed(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("WebOriginExists", mock.Anything, mock.Anything, "http://allowed.com").
		Return(false, errors.New("the database is unreachable")).Once()

	handler := CORS(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("OPTIONS", "/auth/token", nil)
	req.Header.Set("Origin", "http://allowed.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Empty(t, rr.Result().Header.Get("Access-Control-Allow-Origin"))
	db.AssertExpectations(t)
}

// Seam 4 of #386 for the CORS middleware, stage 7.
//
// CORS is the one consumer in this batch whose port is reached from a middleware rather
// than a handler, and the one where dropping the request's context would be worse than slow: the
// preflight decision is made inside corsOriginAllowed, which has the request in scope and nothing
// else, so a WebOriginExists issued on context.Background() would keep answering for a browser
// that has already gone away.
//
// the request id is on this request's context and on no other, so a middleware that passed
// context.Background() matches nothing and the strict mock reports an unexpected call.

const corsPropagatedRequestID = "goiabada/req-cors-propagation-1"

func corsRequestCarryingID(path, origin string) *http.Request {
	req := httptest.NewRequest("OPTIONS", path, nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", "GET")
	return req.WithContext(requestid.NewContext(req.Context(), corsPropagatedRequestID))
}

func theCORSRequestsContext() interface{} {
	return mock.MatchedBy(func(ctx context.Context) bool {
		return requestid.FromContext(ctx) == corsPropagatedRequestID
	})
}

// The accept arm: the origin lookup on a gated path is issued on behalf of the preflight that
// asked for it.
func TestCORS_ChecksTheOriginUnderTheRequestsContext(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("WebOriginExists", theCORSRequestsContext(), mock.Anything, "http://allowed.com").
		Return(true, nil).Once()

	handler := CORS(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, corsRequestCarryingID("/userinfo", "http://allowed.com"))

	assert.Equal(t, "http://allowed.com", rr.Header().Get("Access-Control-Allow-Origin"))
	db.AssertExpectations(t)
}

// The reject arm: the discovery URL is allowed by the path alone, so the origin port is never
// reached and there is no context to get wrong. It is the arm that stops the accept arm passing
// on a middleware that consults the database unconditionally.
func TestCORS_AnUngatedPathReachesNoOriginPort(t *testing.T) {
	db := datamocks.NewDatabase(t)

	handler := CORS(db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, corsRequestCarryingID("/.well-known/openid-configuration", "http://anywhere.com"))

	assert.Equal(t, "http://anywhere.com", rr.Header().Get("Access-Control-Allow-Origin"))
	db.AssertNotCalled(t, "WebOriginExists", mock.Anything, mock.Anything, mock.Anything)
}
