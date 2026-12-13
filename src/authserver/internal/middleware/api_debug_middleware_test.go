package middleware

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The debug middleware only runs when GOIABADA_AUTHSERVER_DEBUG_API_REQUESTS is
// on, which is why it had no coverage. It is worth testing anyway: it wraps the
// response writer on every API request when enabled, and it is the one place that
// deliberately logs request and response bodies, so it must not log credentials.

// -----------------------------------------------------------------------------
// The responseWriter wrapper
// -----------------------------------------------------------------------------

func TestDebugResponseWriter_WriteHeaderRecordsAndForwards(t *testing.T) {
	recorder := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: recorder, statusCode: http.StatusOK, body: &bytes.Buffer{}}

	rw.WriteHeader(http.StatusTeapot)

	assert.Equal(t, http.StatusTeapot, rw.statusCode, "the status must be recorded for logging")
	assert.Equal(t, http.StatusTeapot, recorder.Code, "and forwarded to the real writer")
}

func TestDebugResponseWriter_WriteTeesToBufferAndForwards(t *testing.T) {
	recorder := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: recorder, statusCode: http.StatusOK, body: &bytes.Buffer{}}

	n, err := rw.Write([]byte(`{"hello":"world"}`))

	require.NoError(t, err)
	assert.Equal(t, len(`{"hello":"world"}`), n, "the byte count must come from the real writer")
	assert.Equal(t, `{"hello":"world"}`, rw.body.String(), "the body must be captured for logging")
	assert.Equal(t, `{"hello":"world"}`, recorder.Body.String(), "and still reach the client")
}

func TestDebugResponseWriter_MultipleWritesAccumulate(t *testing.T) {
	recorder := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: recorder, statusCode: http.StatusOK, body: &bytes.Buffer{}}

	_, err := rw.Write([]byte("first "))
	require.NoError(t, err)
	_, err = rw.Write([]byte("second"))
	require.NoError(t, err)

	assert.Equal(t, "first second", rw.body.String())
	assert.Equal(t, "first second", recorder.Body.String())
}

// deadlineWriter is a writer that, like a connection's, takes a write deadline.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineWriter) SetWriteDeadline(deadline time.Time) error {
	d.deadlines = append(d.deadlines, deadline)
	return nil
}

// A handler behind the wrapper reaches the connection's write deadline through
// http.ResponseController, so the user export lifts its deadline with debugging on as with it
// off (#781 decision 5).
func TestDebugResponseWriter_AWriteDeadlineReachesTheWriterBeneath(t *testing.T) {
	writer := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	deadline := time.Date(2026, 11, 5, 9, 35, 0, 0, time.UTC)
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, http.NewResponseController(w).SetWriteDeadline(deadline))
		w.WriteHeader(http.StatusOK)
	}))

	handler.ServeHTTP(writer, httptest.NewRequest("GET", "/api/v1/admin/users/42/export", nil))

	assert.Equal(t, []time.Time{deadline}, writer.deadlines)
}

// -----------------------------------------------------------------------------
// The middleware
// -----------------------------------------------------------------------------

// passThrough is a comparable handler, so a test can ask whether the middleware handed back
// the very handler it was given.
type passThrough struct{ serve http.HandlerFunc }

func (p *passThrough) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.serve(w, r) }

// Off, the middleware is not in the chain at all: it returns the handler it wraps, so no
// request pays for a switch that is off, and nothing it does can reach a request (#434).
func TestAPIDebug_DisabledReturnsTheHandlerItWraps(t *testing.T) {
	next := &passThrough{serve: func(w http.ResponseWriter, r *http.Request) {}}

	assert.Same(t, next, APIDebug(false)(next))
}

func TestAPIDebug_EnabledWrapsAndPreservesTheResponse(t *testing.T) {
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, wrapped := w.(*responseWriter)
		assert.True(t, wrapped, "the response writer must be wrapped when debugging is on")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"result":"ok"}`))
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest("GET", "/api/v1/admin/users", nil))

	assert.Equal(t, http.StatusAccepted, recorder.Code, "wrapping must not change the status")
	assert.Equal(t, `{"result":"ok"}`, recorder.Body.String(), "wrapping must not change the body")
}

// The middleware drains the request body to log it, so it has to put it back or
// the handler downstream would read nothing.
func TestAPIDebug_RequestBodyIsStillReadableDownstream(t *testing.T) {
	var seen string
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := new(bytes.Buffer)
		_, err := buf.ReadFrom(r.Body)
		assert.NoError(t, err)
		seen = buf.String()
	}))

	body := `{"email":"user@example.com"}`
	req := httptest.NewRequest("PUT", "/api/v1/account/email", strings.NewReader(body))
	handler.ServeHTTP(httptest.NewRecorder(), req)

	assert.Equal(t, body, seen, "the request body must be restored after being read for logging")
}

func TestAPIDebug_EnabledWithNoRequestBody(t *testing.T) {
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest("GET", "/api/v1/admin/users", nil))

	assert.Equal(t, http.StatusNoContent, recorder.Code)
}

// -----------------------------------------------------------------------------
// Bodies larger than the log will ever show (#426)
//
// Nothing above maxLoggedBody is logged, so the middleware reads and keeps no more
// than maxLoggedBody+1 bytes of either body: one byte past the cap is what tells it a
// body is too large. The handler and the client still see every byte.
// -----------------------------------------------------------------------------

// countingBody counts what is read from it and whether it was closed.
type countingBody struct {
	io.Reader
	read   int
	closed bool
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}

func (b *countingBody) Close() error {
	b.closed = true
	return nil
}

// oversizedBody is three times the cap, ending in a sentinel, so a handler that
// receives only a prefix is visibly missing its end.
func oversizedBody() string {
	return strings.Repeat("x", 3*maxLoggedBody) + "TAIL-SENTINEL"
}

// debugRecord runs one request through the middleware and returns the one record it
// wrote, with what the handler read and the error its read ended in.
func debugRecord(t *testing.T, req *http.Request, respond func(w http.ResponseWriter)) (logtest.CapturedRecord, string, error) {
	t.Helper()
	logged := logtest.CaptureSlog(t)

	var read []byte
	var readErr error
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read, readErr = io.ReadAll(r.Body)
		if respond != nil {
			respond(w)
		}
	}))
	handler.ServeHTTP(httptest.NewRecorder(), req)

	records := logged.Records()
	require.Len(t, records, 1)
	return records[0], string(read), readErr
}

func TestAPIDebug_AnOversizedRequestBodyReachesTheHandlerWhole(t *testing.T) {
	body := oversizedBody()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/profile", strings.NewReader(body))

	record, read, err := debugRecord(t, req, nil)

	require.NoError(t, err)
	assert.Equal(t, body, read, "the prefix the middleware read and the rest it did not, in order")
	assert.Equal(t, fmt.Sprintf("%d bytes, not logged (larger than %d bytes)", len(body), maxLoggedBody),
		record.Attrs["request_body"], "a declared length is the whole body's size")
	assert.NotContains(t, fmt.Sprint(record.Attrs), "TAIL-SENTINEL")
}

func TestAPIDebug_AnOversizedChunkedRequestBodyIsSaidToBeLargerThanTheCap(t *testing.T) {
	body := oversizedBody()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/profile", strings.NewReader(body))
	// What a chunked request looks like to a handler: no declared length.
	req.ContentLength = -1

	record, read, err := debugRecord(t, req, nil)

	require.NoError(t, err)
	assert.Equal(t, body, read)
	assert.Equal(t, fmt.Sprintf("more than %d bytes, not logged (larger than %d bytes)", maxLoggedBody, maxLoggedBody),
		record.Attrs["request_body"], "with no declared length the middleware knows only that it passed the cap")
}

// The middleware must not buffer a body it will not log: before the handler reads
// anything, exactly one byte past the cap has left the connection.
func TestAPIDebug_ReadsNoMoreThanOneBytePastTheCapBeforeTheHandler(t *testing.T) {
	source := &countingBody{Reader: strings.NewReader(oversizedBody())}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/profile", nil)
	req.Body = source

	readBeforeHandler := -1
	var closeErr error
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		readBeforeHandler = source.read
		closeErr = r.Body.Close()
	}))
	handler.ServeHTTP(httptest.NewRecorder(), req)

	require.NoError(t, closeErr)
	assert.Equal(t, maxLoggedBody+1, readBeforeHandler)
	assert.True(t, source.closed, "closing the body the handler holds closes the original")
}

// A limit outside the middleware makes the read fail. The handler must see that failure
// where the body ends, and not a prefix handed over as though it were the whole body,
// whether the limit falls inside the prefix the middleware reads or after it.
func TestAPIDebug_AReadErrorReachesTheHandler(t *testing.T) {
	for _, limit := range []int64{1000, maxLoggedBody + 1000} {
		t.Run(fmt.Sprintf("limit %d", limit), func(t *testing.T) {
			body := oversizedBody()
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/profile", nil)
			req.Body = http.MaxBytesReader(recorder, io.NopCloser(strings.NewReader(body)), limit)

			record, read, err := debugRecord(t, req, nil)

			var tooLarge *http.MaxBytesError
			require.ErrorAs(t, err, &tooLarge, "the limit's own error, not a clean end of body")
			assert.Equal(t, body[:limit], read, "every byte the limit allowed, then the error")
			if limit <= maxLoggedBody {
				assert.Equal(t, fmt.Sprintf("%d bytes read, not logged (unable to read the whole body: %v)", limit, tooLarge),
					record.Attrs["request_body"], "a cut body is never logged as though it were whole")
			}
		})
	}
}

// A body the limit cut short can still be valid JSON on its own. It is not logged,
// because what was read is not what was sent.
func TestAPIDebug_DoesNotLogACutBodyThatParses(t *testing.T) {
	body := `{"givenName":"CUT-SENTINEL"}` + strings.Repeat(" ", 100)
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/profile", nil)
	req.Body = http.MaxBytesReader(recorder, io.NopCloser(strings.NewReader(body)), 50)

	record, _, err := debugRecord(t, req, nil)

	require.Error(t, err)
	assert.NotContains(t, record.Attrs["request_body"], "CUT-SENTINEL")
	assert.Contains(t, record.Attrs["request_body"], "50 bytes read, not logged")
}

func TestAPIDebug_AnOversizedResponseReachesTheClientWhole(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	chunk := strings.Repeat("y", 100_000)
	const writes = 6

	var capture *responseWriter
	handler := APIDebug(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture = w.(*responseWriter)
		for range writes {
			_, _ = w.Write([]byte(chunk))
		}
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/admin/audit-logs", nil))

	assert.Equal(t, strings.Repeat(chunk, writes), recorder.Body.String(), "the client receives every byte")
	assert.Equal(t, maxLoggedBody+1, capture.body.Len(), "the log keeps one byte past what it can show")

	records := logged.Records()
	require.Len(t, records, 1)
	assert.Equal(t, fmt.Sprintf("%d bytes, not logged (larger than %d bytes)", writes*len(chunk), maxLoggedBody),
		records[0].Attrs["response_body"], "the count is every byte written, not what was kept")
}

// The capture stops at one byte past the cap whichever write crosses it, and counts
// what the real writer took.
func TestDebugResponseWriter_CapturesAtMostOneBytePastTheCap(t *testing.T) {
	recorder := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: recorder, statusCode: http.StatusOK, body: &bytes.Buffer{}}

	first := strings.Repeat("a", maxLoggedBody-10)
	second := strings.Repeat("b", 20)
	third := "c"

	for _, write := range []string{first, second, third} {
		n, err := rw.Write([]byte(write))
		require.NoError(t, err)
		require.Equal(t, len(write), n)
	}

	assert.Equal(t, first+second[:11], rw.body.String(), "the write that crosses the cap is cut at one byte past it")
	assert.Equal(t, int64(len(first)+len(second)+len(third)), rw.size)
	assert.Equal(t, first+second+third, recorder.Body.String())
}

// -----------------------------------------------------------------------------
// debugLog
//
// This is the function that writes bodies to the log, so the case that matters is
// the Authorization header: it must be reduced to a placeholder and never logged
// verbatim.
// -----------------------------------------------------------------------------

func TestDebugLog_DoesNotLogTheAuthorizationHeaderVerbatim(t *testing.T) {
	testCases := []struct {
		name       string
		authHeader string
		secret     string
		wantInLog  string
	}{
		{
			name:       "bearer token is reduced to a placeholder",
			authHeader: "Bearer eyJhbGciOiJSUzI1NiJ9.SENTINEL-token-value.signature",
			secret:     "SENTINEL-token-value",
			wantInLog:  "Bearer [redacted]",
		},
		{
			name:       "basic credentials are reduced to a placeholder",
			authHeader: "Basic U0VOVElORUwtY2xpZW50OnNlY3JldA==",
			secret:     "U0VOVElORUwtY2xpZW50OnNlY3JldA==",
			wantInLog:  "[redacted] (unknown type)",
		},
		{
			name:       "an unknown scheme is reduced to a placeholder",
			authHeader: "Mystery SENTINEL-opaque-credential",
			secret:     "SENTINEL-opaque-credential",
			wantInLog:  "[redacted] (unknown type)",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logged := logtest.CaptureSlog(t)

			req := httptest.NewRequest("POST", "/api/v1/admin/users", nil)
			req.Header.Set("Authorization", tc.authHeader)

			debugLog("POST", "/api/v1/admin/users", wholeBody([]byte(`{"a":1}`)),
				http.StatusOK, wholeBody([]byte(`{"b":2}`)), 5*time.Millisecond, req)

			assert.NotContains(t, logged.Text(), tc.secret,
				"the credential must never be written to the log")
			assert.Contains(t, logged.Text(), tc.wantInLog)
		})
	}
}

// With no Authorization header the placeholder is "None", so an absent credential
// is distinguishable from a redacted one.
func TestDebugLog_ReportsAnAbsentAuthorizationHeader(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	req := httptest.NewRequest("GET", "/api/v1/admin/users", nil)
	debugLog("GET", "/api/v1/admin/users", capturedBody{}, http.StatusOK, capturedBody{}, time.Millisecond, req)

	records := logged.Records()
	require.Len(t, records, 1)
	assert.Equal(t, "None", records[0].Attrs["authorization"],
		"an absent credential must stay distinguishable from a redacted one")
}

// -----------------------------------------------------------------------------
// The record's shape
//
// One record per exchange, in place of the six this used to write (#320 decision
// 9). Six meant a reader joined them by adjacency, which is wrong the moment two
// requests are in flight, and five of them carried a [DEBUG API] prefix instead
// of a key.
// -----------------------------------------------------------------------------

func TestDebugLog_WritesOneRecordCarryingTheWholeExchange(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	req := httptest.NewRequest("POST", "/api/v1/admin/users", nil)
	req.Header.Set("Authorization", "Bearer a-token")
	debugLog("POST", "/api/v1/admin/users?page=2", wholeBody([]byte(`{"a":1}`)),
		http.StatusCreated, wholeBody([]byte(`{"b":2}`)), 7*time.Millisecond, req)

	records := logged.Records()
	require.Len(t, records, 1, "one exchange, one record")

	assert.Equal(t, slog.LevelInfo, records[0].Level)
	assert.Equal(t, "api exchange", records[0].Message)
	assert.Equal(t, "POST", records[0].Attrs["method"])
	assert.Equal(t, "/api/v1/admin/users?page=2", records[0].Attrs["target"])
	assert.Equal(t, "Bearer "+redactedValue, records[0].Attrs["authorization"])
	// int64 because that is what slog stores an int as, and what a JSON collector reads.
	assert.Equal(t, int64(http.StatusCreated), records[0].Attrs["status"])
	assert.Equal(t, 7*time.Millisecond, records[0].Attrs["duration"])
	assert.Contains(t, records[0].Attrs["request_body"], `"a": 1`)
	assert.Contains(t, records[0].Attrs["response_body"], `"b": 2`)
}

// The method is client-chosen and this middleware is mounted ahead of
// authentication, so one unauthenticated request could otherwise write a
// request-line-sized method into the log. It goes through the same bound the
// request logger applies to the same value (#159).
func TestDebugLog_BoundsAnOversizedMethod(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	method := strings.Repeat("M", 900000)
	req := httptest.NewRequest("GET", "/api/v1/admin/users", nil)
	debugLog(method, "/api/v1/admin/users", capturedBody{}, http.StatusOK, capturedBody{}, time.Millisecond, req)

	records := logged.Records()
	require.Len(t, records, 1)

	written, ok := records[0].Attrs["method"].(string)
	require.True(t, ok)
	prefix := strings.Repeat("M", logging.MaxLoggedField)
	require.True(t, strings.HasPrefix(written, prefix), "the retained prefix is the first MaxLoggedField bytes")
	marker := strings.TrimPrefix(written, prefix)
	assert.NotContains(t, marker, "M", "nothing of the method past the retained prefix")
	assert.Contains(t, marker, strconv.Itoa(logging.MaxLoggedField), "the marker gives the limit")
	assert.Contains(t, marker, strconv.Itoa(len(method)), "the marker gives the true byte count")
	assert.Less(t, len(marker), 64, "a marker, and nothing more")
}

// The request id is on the record because the handler puts it there, not because
// this call site names it, which is what decision 2 bought. debugLog is the only
// API-surface writer reached through a *Context variant, so it is where that is
// worth pinning at this seam.
func TestDebugLog_CarriesTheRequestIDFromTheContext(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	req := httptest.NewRequest("GET", "/api/v1/admin/users", nil)
	req = req.WithContext(requestid.NewContext(req.Context(), "req-abc"))
	debugLog("GET", "/api/v1/admin/users", capturedBody{}, http.StatusOK, capturedBody{}, time.Millisecond, req)

	records := logged.Records()
	require.Len(t, records, 1)
	assert.Equal(t, "req-abc", records[0].Attrs["request_id"],
		"the installed handler injects it from the context, so no call site writes it")
}

// -----------------------------------------------------------------------------
// Redaction
//
// Everything below observes the redactor through debugLog and the captured slog
// output, which is the behaviour an operator sees. slog's text handler quotes the
// whole message, so a JSON body arrives with its newlines as the two characters
// \n and its quotes as \", which is why these assertions are written against
// unquoted fragments and sentinels rather than against quoted JSON.
// -----------------------------------------------------------------------------

// logRequestBody runs debugLog over one request body and returns what was logged.
func logRequestBody(t *testing.T, body string) string {
	t.Helper()
	logged := logtest.CaptureSlog(t)
	req := httptest.NewRequest("POST", "/api/v1/admin/users", nil)
	debugLog("POST", "/api/v1/admin/users", wholeBody([]byte(body)),
		http.StatusOK, capturedBody{}, time.Millisecond, req)
	return logged.Text()
}

// nestedBody builds a body of `depth` nested objects with leaf at the bottom, so
// the deepest container sits at exactly `depth`.
func nestedBody(depth int, leaf string) string {
	return strings.Repeat(`{"a":`, depth) + `"` + leaf + `"` + strings.Repeat(`}`, depth)
}

// sizedBody builds a valid JSON body of exactly `size` bytes carrying the sentinel.
func sizedBody(size int, sentinel string) string {
	const prefix, suffix = `{"note":"`, `"}`
	padding := size - len(prefix) - len(suffix) - len(sentinel)
	if padding < 0 {
		panic("sizedBody: size too small for the sentinel")
	}
	return prefix + sentinel + strings.Repeat("x", padding) + suffix
}

// Every key in the vocabulary, one body per key. The redacted rows assert three
// things rather than one: the value is gone, the key is still there, and the
// placeholder is the agreed spelling. A table asserting absence only would pass
// with the entry deleted outright, or with a different placeholder, and both are
// things this change deliberately does not do.
//
// The hasSmtpPassword, otpEnabled, includeInIdToken and similar rows expect
// [redacted] although their real values are harmless booleans and integers. That
// is the accepted cost of the substring net catching credential fields nobody
// remembered to name, not a bug: none of those values is one anyone debugs with,
// and every one is visible in the admin UI.
func TestDebugLog_RedactsSensitiveKeysInBodies(t *testing.T) {
	testCases := []struct {
		key          string
		wantRedacted bool
	}{
		// The named set: every key that carries a credential on this surface.
		{"password", true},
		{"currentPassword", true},
		{"newPassword", true},
		{"otpCode", true},
		{"secretKey", true},
		{"base64Image", true},
		{"smtpPassword", true},
		{"clientSecret", true},
		{"client_secret", true},
		{"verificationCode", true},
		{"logoutUrl", true},
		{"recoveryCodes", true},
		{"recoveryCode", true},
		{"rememberedBrowsers", true},

		// Caught by the substring net, and harmless: the accepted over-redaction.
		{"passwordPolicy", true},
		{"setPasswordType", true},
		{"hasSmtpPassword", true},
		{"turnstileSecretKey", true},
		{"hasTurnstileSecretKey", true},
		{"clearTurnstileSecretKey", true},
		{"otpEnabled", true},
		{"resourceOwnerPasswordCredentialsEnabled", true},
		{"includeInIdToken", true},
		{"includeInAccessToken", true},
		{"includeOpenIDConnectClaimsInIdToken", true},
		{"includeOpenIDConnectClaimsInAccessToken", true},
		{"tokenExpirationInSeconds", true},
		{"refreshTokenOfflineIdleTimeoutInSeconds", true},
		{"refreshTokenOfflineMaxLifetimeInSeconds", true},
		{"token_endpoint_auth_method", true},
		{"client_secret_expires_at", true},

		// Ordinary fields, which are the reason the log exists at all.
		{"email", false},
		{"givenName", false},
		{"id", false},
		{"enabled", false},
		{"turnstileSiteKey", false},
		{"allowRememberedBrowser", false},
		{"rememberBrowserEnabled", false},
	}

	for _, tc := range testCases {
		t.Run(tc.key, func(t *testing.T) {
			output := logRequestBody(t, `{"`+tc.key+`":"SENTINEL"}`)

			if tc.wantRedacted {
				assert.NotContains(t, output, "SENTINEL",
					"the value of %q must never reach the log", tc.key)
				assert.Contains(t, output, tc.key,
					"the key must stay, so the log still shows what the request carried")
				assert.Contains(t, output, "[redacted]",
					"the value must be replaced by the agreed placeholder")
			} else {
				assert.Contains(t, output, "SENTINEL",
					"%q carries no credential and must still be logged", tc.key)
			}
		})
	}
}

// encoding/json matches struct tags with EqualFold semantics, so a handler accepts
// {"PASSWORD": ...} and even {"paſſword": ...} into its Password field. A matcher
// that missed either spelling would be a bypass: the handler would honour the
// request and the log would carry the credential in the clear.
func TestDebugLog_RedactsSensitiveKeysInAnyCase(t *testing.T) {
	spellings := []string{
		"PASSWORD", "PassWord", "SECRETKEY", "otpcode",
		"paſſword", "ſecretKey",
	}

	for _, spelling := range spellings {
		t.Run(spelling, func(t *testing.T) {
			output := logRequestBody(t, `{"`+spelling+`":"SENTINEL"}`)

			assert.NotContains(t, output, "SENTINEL",
				"%q is a spelling the handler accepts, so it must be redacted", spelling)
			assert.Contains(t, output, "[redacted]")
		})
	}
}

// foldKey has to agree with the standard library's notion of case equality exactly,
// because that is what decides which spellings the handler accepts. Lowercasing does
// not: it disagrees on the long-s rows below.
func TestFoldKey_MatchesEqualFold(t *testing.T) {
	spellings := []string{
		"password", "PASSWORD", "PassWord", "Password",
		"paſſword", "pasſword",
		"passwords", "passwordPolicy", "secretKey", "", "PASSWORd",
	}

	for _, spelling := range spellings {
		t.Run(spelling, func(t *testing.T) {
			assert.Equal(t,
				strings.EqualFold(spelling, "password"),
				foldKey(spelling) == foldKey("password"),
				"foldKey must classify %q the way encoding/json does", spelling)
		})
	}
}

// Credentials are not always at the top level: clientSecret arrives nested under
// client, and a body can be a bare array. Each case carries its own sentinel so a
// branch cannot be implemented wrongly and stay green on another case's evidence.
func TestDebugLog_RedactsThroughNestedStructures(t *testing.T) {
	t.Run("nested object", func(t *testing.T) {
		output := logRequestBody(t, `{"client":{"clientSecret":"NESTED-SENTINEL"}}`)

		assert.NotContains(t, output, "NESTED-SENTINEL")
		assert.Contains(t, output, "clientSecret")
		assert.Contains(t, output, "[redacted]")
	})

	t.Run("top level array", func(t *testing.T) {
		output := logRequestBody(t, `[{"password":"ARRAY-SENTINEL"}]`)

		assert.NotContains(t, output, "ARRAY-SENTINEL")
		assert.Contains(t, output, "password")
		assert.Contains(t, output, "[redacted]")
	})

	t.Run("array mixing sensitive and safe keys", func(t *testing.T) {
		output := logRequestBody(t,
			`[{"password":"MIXED-SECRET"},{"email":"MIXED-SAFE"}]`)

		assert.NotContains(t, output, "MIXED-SECRET")
		assert.Contains(t, output, "MIXED-SAFE", "the safe element must survive")
		assert.Contains(t, output, "[redacted]")
	})

	// A sensitive key whose value is an object is replaced whole rather than walked
	// into, so nothing it contained survives either.
	t.Run("object valued secret is replaced whole", func(t *testing.T) {
		output := logRequestBody(t, `{"password":{"safe":"OBJECT-SENTINEL"}}`)

		assert.NotContains(t, output, "OBJECT-SENTINEL")
		assert.NotContains(t, output, "safe",
			"the whole value goes, including keys nested inside it")
		assert.Contains(t, output, "password")
		assert.Contains(t, output, "[redacted]")
	})

	t.Run("bare scalar body", func(t *testing.T) {
		output := logRequestBody(t, `"SCALAR-SENTINEL"`)

		assert.Contains(t, output, "SCALAR-SENTINEL",
			"a scalar carries no key to judge, so it passes through")
	})
}

// PUT /api/v1/account/otp's enable answers with the new authenticator's recovery codes, each a
// second factor that signs in once. Nothing about the name says credential to the substring net,
// which is why it is in the named set: remove that entry and this case is the one that fails
// (#257 decision 8).
func TestDebugLog_RedactsTheRecoveryCodesInAResponse(t *testing.T) {
	logged := logtest.CaptureSlog(t)
	req := httptest.NewRequest("PUT", "/api/v1/account/otp", nil)
	debugLog("PUT", "/api/v1/account/otp", capturedBody{}, http.StatusOK,
		wholeBody([]byte(`{"user":{"id":7},"recoveryCodes":["7kq2-m9xh-4trw-b3np-j6vd-egac","CODE-SENTINEL"]}`)),
		time.Millisecond, req)
	output := logged.Text()

	assert.NotContains(t, output, "7kq2-m9xh-4trw-b3np-j6vd-egac", "a recovery code must not be logged")
	assert.NotContains(t, output, "CODE-SENTINEL")
	assert.Contains(t, output, "recoveryCodes")
	assert.Contains(t, output, "[redacted]")
}

// A body that cannot be parsed, is too large, or is nested too deeply is replaced by
// a placeholder. There is no path that writes the bytes out anyway: the placeholder
// says how many there were and why they are not shown, and nothing else.
func TestDebugLog_RefusesBodiesItCannotSafelyLog(t *testing.T) {
	testCases := []struct {
		name       string
		body       string
		sentinel   string
		wantReason string
	}{
		{
			name:       "not json",
			body:       `garbage NOT-JSON-SENTINEL`,
			sentinel:   "NOT-JSON-SENTINEL",
			wantReason: "invalid character",
		},
		{
			name:       "trailing content after a valid value",
			body:       `{"a":1} TRAILING-SENTINEL`,
			sentinel:   "TRAILING-SENTINEL",
			wantReason: "trailing content",
		},
		{
			name:       "concatenated objects",
			body:       `{"a":1}{"b":"CONCAT-SENTINEL"}`,
			sentinel:   "CONCAT-SENTINEL",
			wantReason: "trailing content",
		},
		// An unmatched closing delimiter is the trailing content that does not look
		// like trailing content. json.Decoder.More answers "is there another element
		// in the container I am inside", so at the top level it reports no-more-input
		// for a stray ] or }, and a body ending in one was logged as valid JSON.
		{
			name:       "unmatched closing bracket",
			body:       `{"a":"BRACKET-SENTINEL"}]`,
			sentinel:   "BRACKET-SENTINEL",
			wantReason: "trailing content",
		},
		{
			name:       "unmatched closing brace",
			body:       `{"a":"BRACE-SENTINEL"}}`,
			sentinel:   "BRACE-SENTINEL",
			wantReason: "trailing content",
		},
		{
			name:       "whitespace before an unmatched closing bracket",
			body:       `{"a":"SPACED-BRACKET-SENTINEL"} ]`,
			sentinel:   "SPACED-BRACKET-SENTINEL",
			wantReason: "trailing content",
		},
		{
			name:       "newline before an unmatched closing brace",
			body:       "{\"a\":\"NEWLINE-BRACE-SENTINEL\"}\n}",
			sentinel:   "NEWLINE-BRACE-SENTINEL",
			wantReason: "trailing content",
		},
		{
			name:       "one byte over the size limit",
			body:       sizedBody(maxLoggedBody+1, "SIZE-SENTINEL"),
			sentinel:   "SIZE-SENTINEL",
			wantReason: "larger than",
		},
		{
			name:       "one level deeper than the depth limit",
			body:       nestedBody(maxLoggedDepth+1, "DEPTH-SENTINEL"),
			sentinel:   "DEPTH-SENTINEL",
			wantReason: "nested deeper than",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			output := logRequestBody(t, tc.body)

			assert.NotContains(t, output, tc.sentinel,
				"no fragment of a refused body may be logged")
			assert.Contains(t, output, fmt.Sprintf("%d bytes", len(tc.body)),
				"the operator needs to know a body was there and how big it was")
			assert.Contains(t, output, tc.wantReason,
				"and why it was not logged, or the placeholder says nothing useful")
		})
	}
}

// The other side of the refusals, which have the opposite oracle and so are separate
// cases: a body sitting exactly on a bound is logged, and an absent body produces no
// body line at all rather than a placeholder.
func TestDebugLog_LogsBodiesOnTheAcceptedSideOfEveryBound(t *testing.T) {
	t.Run("empty body writes an empty attribute rather than a refusal", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)
		req := httptest.NewRequest("POST", "/api/v1/admin/users", nil)
		debugLog("POST", "/api/v1/admin/users", capturedBody{}, http.StatusOK, capturedBody{}, time.Millisecond, req)

		records := logged.Records()
		require.Len(t, records, 1)
		// json.Decoder answers io.EOF for zero bytes, so the unguarded path would write
		// "0 bytes, not logged (EOF)" here and a bodyless request would read like a body
		// that could not be shown.
		assert.Contains(t, records[0].Attrs, "request_body")
		assert.Empty(t, records[0].Attrs["request_body"],
			"a bodyless request must stay distinguishable from a refused body")
	})

	t.Run("exactly the size limit", func(t *testing.T) {
		output := logRequestBody(t, sizedBody(maxLoggedBody, "AT-SIZE-SENTINEL"))

		assert.Contains(t, output, "AT-SIZE-SENTINEL",
			"the bound is exclusive, so a body of exactly this size is logged")
	})

	t.Run("exactly the depth limit", func(t *testing.T) {
		output := logRequestBody(t, nestedBody(maxLoggedDepth, "AT-DEPTH-SENTINEL"))

		assert.Contains(t, output, "AT-DEPTH-SENTINEL",
			"the deepest container may sit at exactly the limit")
	})

	// Depth is only counted through what actually gets logged. A sensitive value is
	// replaced whole and never traversed, so however deep it is, it costs the encoder
	// nothing and the body is still worth logging. Refusing here would throw away a
	// readable body over a subtree that was going to be one word.
	t.Run("a sensitive value may nest deeper than the depth limit", func(t *testing.T) {
		body := `{"password":` + nestedBody(maxLoggedDepth+8, "DEEP-SECRET-SENTINEL") + `}`

		output := logRequestBody(t, body)

		assert.NotContains(t, output, "DEEP-SECRET-SENTINEL",
			"the secret is still redacted, whatever it is wrapped in")
		assert.NotContains(t, output, "nested deeper than",
			"an untraversed subtree cannot make the body too expensive to log")
		assert.Contains(t, output, redactedValue)
		assert.Contains(t, output, "password")
	})

	// The other side of the unmatched-delimiter refusals. Requiring the second decode
	// to end in io.EOF must not start refusing the trailing whitespace that every
	// json.Encoder writes, or every body a Go client sends stops being logged.
	t.Run("trailing whitespace after a complete value", func(t *testing.T) {
		output := logRequestBody(t, "{\"a\":\"TRAILING-WS-SENTINEL\"}\n  ")

		assert.Contains(t, output, "TRAILING-WS-SENTINEL",
			"whitespace after the value is not trailing content")
	})
}

// Three ways the encoder can quietly corrupt a body that is otherwise redacted
// correctly. All three pass silently with the wrong encoder settings, so they are
// cases rather than assumptions.
func TestDebugLog_LogsBodiesFaithfully(t *testing.T) {
	t.Run("large integers keep their value", func(t *testing.T) {
		output := logRequestBody(t, `{"maxLifetime":9223372036854775807}`)

		assert.Contains(t, output, "9223372036854775807",
			"a float64 round trip would log 9223372036854776000, which is not the value sent")
	})

	t.Run("ampersands are not HTML escaped", func(t *testing.T) {
		output := logRequestBody(t, `{"websiteUrl":"https://c.test/a?x=1&y=2"}`)

		assert.Contains(t, output, "&")
		assert.NotContains(t, output, "u0026",
			"HTML escaping would make the logged URL differ from the one sent")
	})

	t.Run("nested objects are indented", func(t *testing.T) {
		output := logRequestBody(t, `{"outer":{"inner":1}}`)

		// slog quotes the message, so a newline arrives as the two characters \n
		// and the second indentation level as the four spaces after it.
		assert.Contains(t, output, `\n    \"inner\"`,
			"the body is pretty printed, which is the point of logging it")
	})
}

// -----------------------------------------------------------------------------
// The middleware, end to end
//
// Everything above drives debugLog directly, which cannot show that the middleware
// hands it the bytes it buffered and teed: the call site could pass the raw bodies
// to anything and every case above would still pass. The two cases below run real
// src/core/api payloads, built from a real TOTP seed, through the middleware mounted
// the way routes.go mounts it, and assert on what an operator would find in the log.
//
// The handlers here are the tests' own. The production handler cannot be called from
// this package because handlers/apihandlers imports this one, and reaching it would
// need a mock database, a settings context value and a validated token. What is real
// is what carries the credential: the response and request types, the seed and QR
// derived from a real otp.KeyGenerator key, a live TOTP code, and the same
// json.NewEncoder(w).Encode(resp) the endpoint writes its body with.
// -----------------------------------------------------------------------------

// debugAPIRouter mounts handler behind APIDebug on the router, with the
// middleware as the first r.Use under /api/v1/account, which is how routes.go builds
// the account API, with debug logging on.
func debugAPIRouter(t *testing.T, method, pattern string, handler http.HandlerFunc) *routing.Router {
	t.Helper()
	router := routing.New()
	router.Route("/api/v1/account", func(r *routing.Router) {
		r.Use(APIDebug(true))
		r.Method(method, pattern, handler)
	})
	return router
}

// GET /api/v1/account/otp/enrollment returns the TOTP seed twice: once as secretKey
// and once inside base64Image, which is a QR of the otpauth:// URL the seed is in.
// Both must be gone from the log, and the client must still receive exactly what the
// handler wrote.
func TestAPIDebug_DoesNotLogARealOTPEnrollmentResponse(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	generator := otp.KeyGenerator{}
	keyURL, err := generator.GenerateKeyURL("seam2@example.com", "Goiabada")
	require.NoError(t, err)
	base64Image, err := otp.RenderQRCodeImage(keyURL)
	require.NoError(t, err)
	secretKey, err := otp.SecretFromKeyURL(keyURL)
	require.NoError(t, err)

	// What the handler wrote, captured as it writes it, so the comparison below is
	// against the real bytes rather than against a second encode of the same struct.
	var written bytes.Buffer
	router := debugAPIRouter(t, http.MethodGet, "/otp/enrollment", func(w http.ResponseWriter, r *http.Request) {
		resp := api.AccountOTPEnrollmentResponse{Base64Image: base64Image, SecretKey: secretKey}
		w.Header().Set("Content-Type", "application/json")
		err := json.NewEncoder(io.MultiWriter(w, &written)).Encode(resp)
		assert.NoError(t, err)
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/account/otp/enrollment", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.NotEmpty(t, written.Bytes(),
		"the handler must have run, or the comparison below holds between two empty slices")
	assert.Equal(t, written.Bytes(), recorder.Body.Bytes(),
		"buffering the response for the log must not change a byte of what the client receives")

	output := logged.Text()
	assert.NotContains(t, output, secretKey,
		"the TOTP seed must not reach the log")
	// Asserted on a prefix rather than the whole string: a bug that logged only the
	// first part of the image would pass a whole-string check and still publish the
	// seed to anyone who reassembled it.
	assert.NotContains(t, output, base64Image[:64],
		"nor the QR code, which is the same seed in another form")

	// Absence alone would also hold with the whole response body dropped, which is not
	// what this change does: the shape of the body stays readable.
	assert.Contains(t, output, "secretKey")
	assert.Contains(t, output, "base64Image")
	assert.Contains(t, output, redactedValue)
}

// PUT /api/v1/account/otp carries three credentials up: the account password, a live
// TOTP code and the seed it was generated from. None may reach the log, and all three
// must still reach the handler, which is the half that makes the middleware safe to
// mount in front of a real endpoint rather than merely quiet.
func TestAPIDebug_DoesNotLogARealOTPUpdateRequest(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	generator := otp.KeyGenerator{}
	keyURL, err := generator.GenerateKeyURL("seam2@example.com", "Goiabada")
	require.NoError(t, err)
	secretKey, err := otp.SecretFromKeyURL(keyURL)
	require.NoError(t, err)

	otpCode := otptest.Code(t, secretKey, time.Now())

	sent := api.UpdateAccountOTPRequest{
		Enabled:  true,
		Password: "SENTINEL-account-password",
		OTPCode:  otpCode,
	}
	// secretKey is put on the wire by hand rather than through the struct, which no longer
	// carries it: PUT /api/v1/account/otp now enrolls the seed the server issued and refuses a
	// request naming one (#247). What this middleware owes is unchanged and matters slightly
	// more for it, since a caller that has not upgraded still sends the field and its body still
	// reaches the debug log on the way to the 400.
	body, err := json.Marshal(map[string]interface{}{
		"enabled":   sent.Enabled,
		"password":  sent.Password,
		"otpCode":   sent.OTPCode,
		"secretKey": secretKey,
	})
	require.NoError(t, err)

	router := debugAPIRouter(t, http.MethodPut, "/otp", func(w http.ResponseWriter, r *http.Request) {
		var received api.UpdateAccountOTPRequest
		err := json.NewDecoder(r.Body).Decode(&received)
		assert.NoError(t, err)
		assert.Equal(t, sent, received,
			"the handler must receive the credentials intact after the middleware read the body to log it")
		// And the field the struct no longer models must still have arrived on the wire, or
		// the redaction assertions below would be asserting about a body that never carried
		// it.
		var raw map[string]json.RawMessage
		assert.NoError(t, json.Unmarshal(body, &raw))
		assert.Contains(t, raw, "secretKey")

		w.Header().Set("Content-Type", "application/json")
		_, err = w.Write([]byte(`{"otpEnabled":true}`))
		assert.NoError(t, err)
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodPut, "/api/v1/account/otp", bytes.NewReader(body)))

	assert.Equal(t, http.StatusOK, recorder.Code)

	output := logged.Text()
	assert.NotContains(t, output, "SENTINEL-account-password",
		"the account password must not reach the log")
	assert.NotContains(t, output, otpCode,
		"nor a live OTP code, which is usable until its step expires")
	assert.NotContains(t, output, secretKey,
		"nor the seed, which is usable indefinitely")

	// The request body's one harmless field, asserted with its value and its opening
	// quote. A bare "enabled" would also match the response's otpEnabled key, which
	// the substring net redacts, so the case would pass with the request body dropped.
	assert.Contains(t, output, `\"enabled\": true`,
		"an ordinary field must survive, or the entry is worth nothing to debug with")
	assert.Contains(t, output, "password")
	assert.Contains(t, output, "otpCode")
	assert.Contains(t, output, "secretKey")
	assert.Contains(t, output, redactedValue)
}

// POST /api/v1/account/deletion carries the password and a recovery code. A refused deletion
// spends no code, so a logged one would still sign in beside the password. The body is the
// request struct's own marshalling, so a renamed tag fails here.
func TestAPIDebug_DoesNotLogARealAccountDeletionRequest(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	sent := api.DeleteAccountRequest{
		Password:     "SENTINEL-account-password",
		RecoveryCode: "7KQ2-M9XH-4TRW-B3NP-J6VD-EGAC",
	}
	body, err := json.Marshal(sent)
	require.NoError(t, err)

	router := debugAPIRouter(t, http.MethodPost, "/deletion", func(w http.ResponseWriter, r *http.Request) {
		var received api.DeleteAccountRequest
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&received))
		assert.Equal(t, sent, received,
			"the handler must receive the credentials intact after the middleware read the body to log it")
		w.WriteHeader(http.StatusBadRequest)
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/account/deletion", bytes.NewReader(body)))
	require.Equal(t, http.StatusBadRequest, recorder.Code)

	output := logged.Text()
	assert.NotContains(t, output, "SENTINEL-account-password", "the account password must not reach the log")
	assert.NotContains(t, output, sent.RecoveryCode, "nor the recovery code, which a refused deletion leaves unspent")
	assert.Contains(t, output, "recoveryCode")
	assert.Contains(t, output, redactedValue)
}

// -----------------------------------------------------------------------------
// The request URL line
//
// #145 redacted the bodies at this seam and left the URL line alone: it passed
// r.URL.String(), query string and all. That is the same defect under a second
// flag, so the target now goes through the auth server's own request-log
// redactor (#159).
//
// Two cases, one accept and one reject, thin on purpose: the exhaustive table
// belongs to RequestTargetForLog in src/core/logging, which owns the rule.
//
// Both drive APIDebug rather than calling debugLog directly, and that
// is load-bearing. debugLog takes the URL as a string parameter, so a test
// calling it passes whatever string it likes and would still pass with the call
// site handing over r.URL.String(). The change under test is the call site.
// -----------------------------------------------------------------------------

func TestAPIDebug_KeepsTheAssessedSafeQueryParameters(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	router := debugAPIRouter(t, http.MethodGet, "/users", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/account/users?page=2&size=10", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)
	// page and size are two of the names the redactor keeps, and they are
	// what an operator reads off this surface, so the change must not have cost
	// the debug log its pagination.
	assert.Contains(t, logged.Text(), "/api/v1/account/users?page=2&size=10")
}

// The reject. `query` is the admin API's free-text user search, so it carries
// whatever was typed into the box, an email address here. The gate that rejects
// it is the allowlist miss: `query` is not one of the names the redactor keeps.
//
// The page=2 beside it is what makes the absence attributable. A line that was
// never written, or a request that never reached the middleware, would satisfy
// "the search string is absent" perfectly.
func TestAPIDebug_DoesNotLogAUserSearchStringFromTheQuery(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	router := debugAPIRouter(t, http.MethodGet, "/users", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
		"/api/v1/account/users?page=2&query=alice%40example.com", nil))

	assert.Equal(t, http.StatusOK, recorder.Code)

	output := logged.Text()
	assert.Contains(t, output, "page=2", "the line must have been written at all")
	assert.Contains(t, output, "query="+redactedValue)
	assert.NotContains(t, output, "alice@example.com",
		"a user search string must not reach the log")
	assert.NotContains(t, output, "alice%40example.com",
		"nor in the form it arrived in, which a redactor working on the decoded value would miss")
}

// -----------------------------------------------------------------------------
// Remembered-browser endpoints and personal-data exports
//
// Remembered-browser management operations omit request and response payloads in
// APIDebug and mask item segments in the logged target, while preserving route,
// method, status, diagnostic metadata and the actual HTTP messages. Exports stay
// debuggable with their rememberedBrowsers array replaced by [redacted].
// -----------------------------------------------------------------------------

func TestAPIDebug_OmitsRememberedBrowserPayloadsAndMasksItemTargets(t *testing.T) {
	const (
		validID        = "0123456789abcdef0123456789abcdef"
		cookieSentinel = "COOKIE-SENTINEL-RAW-TOKEN"
		reqSentinel    = "REQ-BODY-SENTINEL-SECRET"
		respSentinel   = "RESP-BODY-BROWSER-SENTINEL"
		osSentinel     = "RESP-BODY-OS-SENTINEL"
	)

	testCases := []struct {
		name           string
		groupPrefix    string
		routePattern   string
		method         string
		target         string
		wantLogTarget  string
		requestBody    string
		responseStatus int
		responseBody   string
		pathSentinel   string
	}{
		{
			name:           "account list omits payloads and keeps safe target",
			groupPrefix:    "/api/v1/account",
			routePattern:   "/remembered-browsers",
			method:         http.MethodGet,
			target:         "/api/v1/account/remembered-browsers",
			wantLogTarget:  "/api/v1/account/remembered-browsers",
			responseStatus: http.StatusOK,
			responseBody:   `{"rememberedBrowsers":[{"managementId":"` + validID + `","browserName":"` + respSentinel + `","browserOS":"` + osSentinel + `"}]}`,
		},
		{
			name:           "account delete valid item masks id and omits payloads",
			groupPrefix:    "/api/v1/account",
			routePattern:   "/remembered-browsers/{managementId}",
			method:         http.MethodDelete,
			target:         "/api/v1/account/remembered-browsers/" + validID,
			wantLogTarget:  "/api/v1/account/remembered-browsers/[redacted]",
			requestBody:    `{"cookie":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
			pathSentinel:   validID,
		},
		{
			name:           "account delete malformed escaped item masks segment and omits payloads",
			groupPrefix:    "/api/v1/account",
			routePattern:   "/remembered-browsers/{managementId}",
			method:         http.MethodDelete,
			target:         "/api/v1/account/remembered-browsers/cookie%2F" + cookieSentinel + "%0d%0a",
			wantLogTarget:  "/api/v1/account/remembered-browsers/[redacted]",
			requestBody:    `not-json ` + reqSentinel,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
			pathSentinel:   cookieSentinel,
		},
		{
			name:           "account forget-all keeps route and omits payloads",
			groupPrefix:    "/api/v1/account",
			routePattern:   "/remembered-browsers/forget-all",
			method:         http.MethodPost,
			target:         "/api/v1/account/remembered-browsers/forget-all",
			wantLogTarget:  "/api/v1/account/remembered-browsers/forget-all",
			requestBody:    `{"unexpected":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
		},
		{
			name:           "account percent-encoded prefix still masks item and omits payloads",
			groupPrefix:    "/api/v1/account",
			routePattern:   "/remembered-browsers/{managementId}",
			method:         http.MethodDelete,
			target:         "/api/v1/account/remembered%2Dbrowsers/PREFIX-COOKIE-SENTINEL",
			wantLogTarget:  "/api/v1/account/remembered%2Dbrowsers/[redacted]",
			requestBody:    `{"unexpected":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
			pathSentinel:   "PREFIX-COOKIE-SENTINEL",
		},
		{
			name:           "admin list omits payloads and keeps user id in target",
			groupPrefix:    "/api/v1/admin",
			routePattern:   "/users/{id}/remembered-browsers",
			method:         http.MethodGet,
			target:         "/api/v1/admin/users/42/remembered-browsers",
			wantLogTarget:  "/api/v1/admin/users/42/remembered-browsers",
			responseStatus: http.StatusOK,
			responseBody:   `{"rememberedBrowsers":[{"managementId":"` + validID + `","browserName":"` + respSentinel + `","browserOS":"` + osSentinel + `"}]}`,
		},
		{
			name:           "admin delete valid item masks id and omits payloads",
			groupPrefix:    "/api/v1/admin",
			routePattern:   "/users/{id}/remembered-browsers/{managementId}",
			method:         http.MethodDelete,
			target:         "/api/v1/admin/users/42/remembered-browsers/" + validID,
			wantLogTarget:  "/api/v1/admin/users/42/remembered-browsers/[redacted]",
			requestBody:    `{"cookie":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
			pathSentinel:   validID,
		},
		{
			name:           "admin delete malformed escaped item masks segment and omits payloads",
			groupPrefix:    "/api/v1/admin",
			routePattern:   "/users/{id}/remembered-browsers/{managementId}",
			method:         http.MethodDelete,
			target:         "/api/v1/admin/users/42/remembered-browsers/digest%2F" + cookieSentinel,
			wantLogTarget:  "/api/v1/admin/users/42/remembered-browsers/[redacted]",
			requestBody:    `{"cookie":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
			pathSentinel:   cookieSentinel,
		},
		{
			name:           "admin forget-all keeps route and omits payloads",
			groupPrefix:    "/api/v1/admin",
			routePattern:   "/users/{id}/remembered-browsers/forget-all",
			method:         http.MethodPost,
			target:         "/api/v1/admin/users/42/remembered-browsers/forget-all",
			wantLogTarget:  "/api/v1/admin/users/42/remembered-browsers/forget-all",
			requestBody:    `{"unexpected":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
		},
		{
			name:           "admin percent-encoded prefix still masks item and omits payloads",
			groupPrefix:    "/api/v1/admin",
			routePattern:   "/users/{id}/remembered-browsers/{managementId}",
			method:         http.MethodDelete,
			target:         "/api/v1/admin/users/42/remembered%2Dbrowsers/ADMIN-PREFIX-SENTINEL",
			wantLogTarget:  "/api/v1/admin/users/42/remembered%2Dbrowsers/[redacted]",
			requestBody:    `{"unexpected":"` + reqSentinel + `"}`,
			responseStatus: http.StatusOK,
			responseBody:   `{"success":true,"detail":"` + respSentinel + `"}`,
			pathSentinel:   "ADMIN-PREFIX-SENTINEL",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logged := logtest.CaptureSlog(t)

			var handlerSawBody string
			router := routing.New()
			router.Route(tc.groupPrefix, func(r *routing.Router) {
				r.Use(APIDebug(true))
				r.Method(tc.method, tc.routePattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					bodyBytes, err := io.ReadAll(r.Body)
					assert.NoError(t, err)
					handlerSawBody = string(bodyBytes)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.responseStatus)
					_, err = w.Write([]byte(tc.responseBody))
					assert.NoError(t, err)
				}))
			})

			var reqBodyReader io.Reader
			if tc.requestBody != "" {
				reqBodyReader = strings.NewReader(tc.requestBody)
			}
			req := httptest.NewRequest(tc.method, tc.target, reqBodyReader)
			req = req.WithContext(requestid.NewContext(req.Context(), "req-rb-1"))
			req.Header.Set("Authorization", "Bearer SECRET-BEARER-TOKEN")
			req.Header.Set("Cookie", "goiabada_remember="+cookieSentinel)

			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			assert.Equal(t, tc.responseStatus, recorder.Code)
			assert.Equal(t, tc.responseBody, recorder.Body.String(),
				"the client must still receive the exact response body")
			assert.Equal(t, tc.requestBody, handlerSawBody,
				"the handler must still receive the exact request body")

			records := logged.Records()
			require.Len(t, records, 1)
			rec := records[0]
			assert.Equal(t, "api exchange", rec.Message)
			assert.Equal(t, tc.method, rec.Attrs["method"])
			assert.Equal(t, tc.wantLogTarget, rec.Attrs["target"])
			assert.Equal(t, "Bearer "+redactedValue, rec.Attrs["authorization"])
			assert.Equal(t, int64(tc.responseStatus), rec.Attrs["status"])
			assert.Equal(t, "req-rb-1", rec.Attrs["request_id"])
			assert.Equal(t, "not logged (remembered-browser payload omitted)", rec.Attrs["request_body"])
			assert.Equal(t, "not logged (remembered-browser payload omitted)", rec.Attrs["response_body"])

			output := logged.Text()
			for _, forbidden := range []string{
				validID,
				cookieSentinel,
				reqSentinel,
				respSentinel,
				osSentinel,
				"SECRET-BEARER-TOKEN",
				tc.pathSentinel,
			} {
				if forbidden != "" {
					assert.NotContains(t, output, forbidden,
						"sensitive value %q must never appear in the API debug log", forbidden)
				}
			}
		})
	}
}

func TestAPIDebug_SuppressesRememberedBrowsersInExports(t *testing.T) {
	testCases := []struct {
		name         string
		groupPrefix  string
		routePattern string
		target       string
		responseBody string
		forbidden    []string
	}{
		{
			name:         "account export suppresses populated rememberedBrowsers array",
			groupPrefix:  "/api/v1/account",
			routePattern: "/export",
			target:       "/api/v1/account/export",
			responseBody: `{"formatVersion":1,"issuer":"https://auth.example.com","user":{"email":"export-user@example.com"},"rememberedBrowsers":[{"browserName":"EXPORT-BROWSER-SENTINEL","browserOS":"EXPORT-OS-SENTINEL","createdAt":"2026-12-01T10:00:00Z","lastUsedAt":null,"expiresAt":"2026-12-31T10:00:00Z"}]}`,
			forbidden:    []string{"EXPORT-BROWSER-SENTINEL", "EXPORT-OS-SENTINEL", "2026-12-01T10:00:00Z", "2026-12-31T10:00:00Z"},
		},
		{
			name:         "admin user export suppresses populated rememberedBrowsers array",
			groupPrefix:  "/api/v1/admin",
			routePattern: "/users/{id}/export",
			target:       "/api/v1/admin/users/42/export",
			responseBody: `{"formatVersion":1,"issuer":"https://auth.example.com","user":{"email":"export-user@example.com"},"rememberedBrowsers":[{"browserName":"ADMIN-EXPORT-BROWSER","browserOS":"ADMIN-EXPORT-OS","createdAt":"2026-12-02T10:00:00Z","lastUsedAt":"2026-12-03T10:00:00Z","expiresAt":"2026-12-30T10:00:00Z"}]}`,
			forbidden:    []string{"ADMIN-EXPORT-BROWSER", "ADMIN-EXPORT-OS", "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z", "2026-12-30T10:00:00Z"},
		},
		{
			name:         "account export redacts empty rememberedBrowsers array too",
			groupPrefix:  "/api/v1/account",
			routePattern: "/export",
			target:       "/api/v1/account/export",
			responseBody: `{"formatVersion":1,"issuer":"https://auth.example.com","user":{"email":"export-user@example.com"},"rememberedBrowsers":[]}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logged := logtest.CaptureSlog(t)

			router := routing.New()
			router.Route(tc.groupPrefix, func(r *routing.Router) {
				r.Use(APIDebug(true))
				r.Get(tc.routePattern, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, err := w.Write([]byte(tc.responseBody))
					assert.NoError(t, err)
				})
			})

			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Header.Set("Cookie", "goiabada_remember=EXPORT-COOKIE-SENTINEL")
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			assert.Equal(t, http.StatusOK, recorder.Code)
			assert.Equal(t, tc.responseBody, recorder.Body.String(),
				"the client must still receive the complete export document")

			records := logged.Records()
			require.Len(t, records, 1)
			rec := records[0]
			assert.Equal(t, tc.target, rec.Attrs["target"])
			assert.Equal(t, int64(http.StatusOK), rec.Attrs["status"])

			respBody, ok := rec.Attrs["response_body"].(string)
			require.True(t, ok)
			assert.Contains(t, respBody, `"formatVersion": 1`, "unrelated export fields remain debuggable")
			assert.Contains(t, respBody, `"email": "export-user@example.com"`)
			assert.Contains(t, respBody, `"rememberedBrowsers": "[redacted]"`)
			assert.NotContains(t, respBody, `"rememberedBrowsers": []`)

			output := logged.Text()
			assert.NotContains(t, output, "EXPORT-COOKIE-SENTINEL")
			for _, forbidden := range tc.forbidden {
				assert.NotContains(t, output, forbidden)
			}
		})
	}
}

func TestAPIDebug_KeepsUnrelatedRememberBrowserSettingsPayloads(t *testing.T) {
	logged := logtest.CaptureSlog(t)

	router := routing.New()
	router.Route("/api/v1/admin", func(r *routing.Router) {
		r.Use(APIDebug(true))
		r.Put("/settings/remember-browser", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, err := w.Write([]byte(`{"enabled":true,"maxLifetimeInSeconds":2592000}`))
			assert.NoError(t, err)
		})
	})

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/remember-browser",
		strings.NewReader(`{"enabled":true,"maxLifetimeInSeconds":2592000}`))
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)

	assert.Equal(t, http.StatusOK, recorder.Code)
	records := logged.Records()
	require.Len(t, records, 1)
	assert.Contains(t, records[0].Attrs["request_body"], `"maxLifetimeInSeconds": 2592000`)
	assert.Contains(t, records[0].Attrs["response_body"], `"enabled": true`)
}
