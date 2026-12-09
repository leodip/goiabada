package middleware

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// signInUser is the sign-in a page belongs to, as the page-language middleware reads it: its user
// once it has verified the password or adopted a session, else zero.
type signInUser int64

func (u signInUser) SignInUserID(*http.Request) int64 { return int64(u) }

// When the page-language middleware cannot read the known user, it stops the page: 500 in
// text/plain naming the request, the cause in the log and not in the response, and the page itself
// never reached. The user is read through either identity source, the sign-in's and the browser
// session's.
func TestPageLanguage_ADatabaseFailureStopsThePage(t *testing.T) {
	cases := []struct {
		name   string
		signIn signInUser
	}{
		{"the sign-in's user read fails", 7},
		{"the session's user read fails", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			db := datamocks.NewDatabase(t)
			cause := errors.New("the database is unavailable")
			db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).Return(nil, cause).Once()

			req := httptest.NewRequest(http.MethodGet, "/auth/consent", nil)
			req = req.WithContext(requestid.NewContext(reqctx.WithSessionUserID(reqctx.WithSessionIdentifier(req.Context(), "the-session"), 7), "req-lang-1"))
			reached := false
			rr := httptest.NewRecorder()
			PageLanguage(tc.signIn, db)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			})).ServeHTTP(rr, req)

			assert.False(t, reached, "the page is not drawn")
			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, "text/plain; charset=utf-8", rr.Header().Get("Content-Type"))
			assert.Equal(t, "fatal failure in page language middleware. For additional information, refer to the server logs. Request ID: req-lang-1\n", rr.Body.String())
			assert.NotContains(t, rr.Body.String(), cause.Error(), "the cause stays out of the response")

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelError, records[0].Level)
			assert.Equal(t, "unable to read the page language", records[0].Message)
			assert.Contains(t, fmt.Sprint(records[0].Attrs["error"]), cause.Error(), "the cause is logged")
		})
	}
}

// The browser session's user is the one the session identifier middleware put on the context when
// it read the session, so a page reads the session once and the user once, and draws in the user's
// page language. The mock fails the test on any other read.
func TestPageLanguage_TheSessionsUserComesOffTheContext(t *testing.T) {
	db := datamocks.NewDatabase(t)
	db.On("GetUserByID", mock.Anything, mock.Anything, int64(7)).
		Return(&record.User{ID: 7, PageLanguage: "pt-BR"}, nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/auth/consent", nil)
	req = req.WithContext(reqctx.WithSessionUserID(reqctx.WithSessionIdentifier(req.Context(), "the-session"), 7))
	var language string
	PageLanguage(signInUser(0), db)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		language = i18n.CatalogTag(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, "pt-BR", language)
}

// A browser with no signed-in session and no sign-in in progress has no known user, and nothing is
// read.
func TestPageLanguage_NoKnownUserReadsNothing(t *testing.T) {
	db := datamocks.NewDatabase(t)

	req := httptest.NewRequest(http.MethodGet, "/auth/consent", nil)
	var language string
	PageLanguage(signInUser(0), db)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		language = i18n.CatalogTag(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, "en", language, "the request's own language, here none")
}
