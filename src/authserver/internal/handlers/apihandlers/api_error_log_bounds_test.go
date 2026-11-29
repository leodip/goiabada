package apihandlers

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The 500 records on this surface carry the caller's own filter values, and those values come off
// the query string, so they are as long and as arbitrary as the client cares to make them. Every
// one of them goes on the record through logging.FieldForLog, which escapes then clips, and this
// file is what holds them to it: a listing endpoint whose database fails is the one path where a
// request's query string reaches the log verbatim, and #159 bounded every other client-chosen
// scalar attribute precisely so that could not happen.
//
// Folded into #328 at the final review gate: the request-id filter this change added was bounded
// from the start, and the audit_event and query values beside it on the same records were not, so
// one record read half bounded and half not. Nothing here changes what an ordinary request logs.
//
// The user search's records carried their search text the same way until #913 took it off them,
// so the cases at the end of this file hold its absence rather than its bound.

// A value long enough to be clipped, whose first bytes carry a line break: raw on a record it ends
// the line and starts one the reader cannot tell from a record the server wrote.
const (
	forgedLine  = "user_login\nlevel=INFO msg=\"nothing happened\""
	padTo4096   = 4096
	requestIDOf = "req-error-log-bounds"
)

// oversized returns prefix padded out to 4096 bytes, and the exact string FieldForLog must turn it
// into: the escaped first 128 bytes, then the marker naming the limit and the true escaped length.
// Written out here rather than computed through FieldForLog, so the assertion fails if the bound is
// removed instead of following it.
func oversized(t *testing.T, prefix string) (raw, want string) {
	t.Helper()
	raw = prefix + strings.Repeat("z", padTo4096-len(prefix))
	require.Len(t, raw, padTo4096)

	escaped := strings.ReplaceAll(prefix, "\n", "%0A")
	escaped += strings.Repeat("z", padTo4096-len(prefix))
	// One escaped byte costs three, so the true count the marker quotes is the raw length plus two
	// for each byte that had to be escaped.
	total := padTo4096 + 2*strings.Count(prefix, "\n")
	want = escaped[:128] + "[truncated, 128 of " + strconv.Itoa(total) + " bytes]"
	return raw, want
}

func errorLogRequest(t *testing.T, target string, query url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, target+"?"+query.Encode(), nil)
	return r.WithContext(requestid.NewContext(r.Context(), requestIDOf))
}

// oneErrorRecord asserts that exactly one ERROR record was written and returns its attributes.
func oneErrorRecord(t *testing.T, capture *logtest.SlogCapture) map[string]any {
	t.Helper()
	records := capture.Records()
	require.Len(t, records, 1, "one 500 writes one record")
	assert.Equal(t, "internal server error", records[0].Message)
	return records[0].Attrs
}

// TestHandleAuditLogsGet_ErrorRecordBoundsBothFilters covers the endpoint this change gave the
// request-id filter: when the query fails, both filter values reach the record clipped and escaped,
// and neither reaches it whole.
func TestHandleAuditLogsGet_ErrorRecordBoundsBothFilters(t *testing.T) {
	rawEvent, wantEvent := oversized(t, forgedLine)
	rawRequestID, wantRequestID := oversized(t, "abc\ndef")

	database := datamocks.NewDatabase(t)
	database.On("GetAuditLogsPaginated", mock.Anything, mock.Anything, 1, 20, record.AuditLogFilter{AuditEvent: rawEvent, RequestID: rawRequestID}).
		Return([]record.AuditLog(nil), 0, errs.New("engine is down"))

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()

	HandleAuditLogsGet(database).ServeHTTP(rr, errorLogRequest(t, "/api/v1/admin/audit-logs",
		url.Values{"auditEvent": {rawEvent}, "requestId": {rawRequestID}}))

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	attrs := oneErrorRecord(t, capture)

	assert.Equal(t, wantEvent, attrs["audit_event"],
		"the filter the caller sent, clipped at 128 bytes with its line break escaped")
	assert.Equal(t, wantRequestID, attrs["filter_request_id"],
		"filter_request_id is the caller's value; request_id is the handler's own")
	assert.Equal(t, requestIDOf, attrs["request_id"],
		"the handler's own id is injected from the context and is not the filter")

	// The two halves of the bound, stated as the reader of the log sees them.
	line := capture.Text()
	assert.NotContains(t, line, rawEvent, "the 4096-byte value never reaches the record whole")
	assert.NotContains(t, line, forgedLine, "nor does the line break it carried")
	database.AssertExpectations(t)
}

// TestErrorRecordFiltersOfOrdinaryLengthAreUnchanged is the other half: the bound is invisible to
// every value an operator actually sends, so the record still shows the filter they used.
func TestErrorRecordFiltersOfOrdinaryLengthAreUnchanged(t *testing.T) {
	const event = "user_login"
	const filterID = "goiabada/abc123-7"

	database := datamocks.NewDatabase(t)
	database.On("GetAuditLogsPaginated", mock.Anything, mock.Anything, 1, 20, record.AuditLogFilter{AuditEvent: event, RequestID: filterID}).
		Return([]record.AuditLog(nil), 0, errs.New("engine is down"))

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()

	HandleAuditLogsGet(database).ServeHTTP(rr, errorLogRequest(t, "/api/v1/admin/audit-logs",
		url.Values{"auditEvent": {event}, "requestId": {filterID}}))

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	attrs := oneErrorRecord(t, capture)

	assert.Equal(t, event, attrs["audit_event"], "nothing to escape and nothing to clip")
	assert.Equal(t, filterID, attrs["filter_request_id"])
	database.AssertExpectations(t)
}

// The user search is the other endpoint whose 500s were reached with a client-chosen filter, and
// that filter is what an administrator typed to find a person: a name or an email address. Its
// records carried it as query, clipped, and a log line names a person by user_id, never by what
// identifies them (#779), so none of its five records carries it any more (#913 decision 1). The
// search's own record says only whether a search text was sent, because a search with one runs a
// different statement from a search without; the four that fail after the search succeeded say
// nothing about it. All five carry the page.

// searchTexts are what an administrator types, and the long value with a line break the cases above
// use, whose clipped and escaped form is what these records wrote before #913.
var searchTexts = []struct {
	name, raw string
}{
	{"an email address", "ana.souza@example.com"},
	{"a name", "Ana Souza"},
	{"a long value with a line break", forgedLine + strings.Repeat("z", padTo4096-len(forgedLine))},
}

// clippedForgedLine is the start of the form FieldForLog gave forgedLine on these records, as the
// text handler prints it, written out so the old attribute cannot come back unnoticed.
const clippedForgedLine = "user_login%0Alevel=INFO msg="

// searchPage is the page every case asks for: not the default, so a record whose page reads it
// reads the request rather than the handler's fallback.
const searchPage = 3

// userSearchErrorRecord asserts the one ERROR record a failed user search writes, with the
// attributes every one of the five carries, and that nothing on it, any attribute or the line as
// the reader of the log sees it, holds the search text.
func userSearchErrorRecord(t *testing.T, capture *logtest.SlogCapture, operation, searchText string) map[string]any {
	t.Helper()
	records := capture.Records()
	require.Len(t, records, 1, "one 500 writes one record")
	assert.Equal(t, slog.LevelError, records[0].Level)
	attrs := oneErrorRecord(t, capture)

	logged, isError := attrs["error"].(error)
	require.True(t, isError, "the error attribute carries the error value itself")
	assert.Contains(t, logged.Error(), operation, "the record says which step failed")
	assert.Equal(t, requestIDOf, attrs["request_id"])
	assert.Equal(t, int64(searchPage), attrs["page"], "the page the request asked for")
	assert.NotContains(t, attrs, "query", "the search text is never an attribute")

	line := capture.Text()
	if strings.TrimSpace(searchText) != "" {
		assert.NotContains(t, line, searchText, "the record never holds what was typed")
		for key, value := range attrs {
			assert.NotContains(t, fmt.Sprint(value), searchText, "attribute %s holds the search text", key)
		}
	}
	assert.NotContains(t, line, clippedForgedLine, "nor its clipped form")
	return attrs
}

func userSearchRequest(t *testing.T, searchText string, extra url.Values) *http.Request {
	t.Helper()
	query := url.Values{"query": {searchText}, "page": {strconv.Itoa(searchPage)}}
	for key, values := range extra {
		query[key] = values
	}
	return errorLogRequest(t, "/api/v1/admin/users/search", query)
}

// searchThatSucceeds lets the search itself pass with one user, which is what carries a case past
// the first error record and into an annotation branch.
func searchThatSucceeds(database *datamocks.Database, searchText string) {
	database.On("SearchUsersPaginated", mock.Anything, mock.Anything, searchText, searchPage, 10).
		Return([]record.User{{ID: 42}}, 1, nil)
}

// TestHandleUsersSearchGet_ErrorRecordSaysWhetherASearchTextWasSent covers the search failing: the
// record carries query_present in place of the text, true exactly when the text as it arrived is
// not empty, the test that picks the statement the search runs, so spaces alone count as sent.
func TestHandleUsersSearchGet_ErrorRecordSaysWhetherASearchTextWasSent(t *testing.T) {
	cases := []struct {
		name        string
		query       url.Values
		searchText  string
		wantPresent bool
	}{
		{"no query parameter", url.Values{}, "", false},
		{"an empty query parameter", url.Values{"query": {""}}, "", false},
		{"spaces only", url.Values{"query": {"   "}}, "   ", true},
	}
	for _, text := range searchTexts {
		cases = append(cases, struct {
			name        string
			query       url.Values
			searchText  string
			wantPresent bool
		}{text.name, url.Values{"query": {text.raw}}, text.raw, true})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			database.On("SearchUsersPaginated", mock.Anything, mock.Anything, tc.searchText, searchPage, 10).
				Return([]record.User(nil), 0, errs.New("engine is down"))

			capture := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()

			tc.query.Set("page", strconv.Itoa(searchPage))
			HandleUsersSearchGet(database).ServeHTTP(rr, errorLogRequest(t, "/api/v1/admin/users/search", tc.query))

			require.Equal(t, http.StatusInternalServerError, rr.Code)
			attrs := userSearchErrorRecord(t, capture, "failed to search users", tc.searchText)
			assert.Equal(t, tc.wantPresent, attrs["query_present"])
			database.AssertExpectations(t)
		})
	}
}

// The four records past the search: by then it has succeeded, so whether a text was sent explains
// nothing, and they carry neither the text nor the flag.

func TestHandleUsersSearchGet_ErrorRecordWithoutTheSearchTextWhenTheGroupLookupFails(t *testing.T) {
	for _, text := range searchTexts {
		t.Run(text.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			searchThatSucceeds(database, text.raw)
			database.On("GetGroupByID", mock.Anything, mock.Anything, int64(7)).
				Return(nil, errs.New("engine is down"))

			capture := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()

			HandleUsersSearchGet(database).ServeHTTP(rr, userSearchRequest(t, text.raw,
				url.Values{"annotateGroupMembership": {"7"}}))

			require.Equal(t, http.StatusInternalServerError, rr.Code)
			attrs := userSearchErrorRecord(t, capture, "failed to get group by ID", text.raw)
			assert.Equal(t, int64(7), attrs["group_id"])
			assert.NotContains(t, attrs, "query_present")
			database.AssertExpectations(t)
		})
	}
}

func TestHandleUsersSearchGet_ErrorRecordWithoutTheSearchTextWhenLoadingGroupsFails(t *testing.T) {
	for _, text := range searchTexts {
		t.Run(text.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			searchThatSucceeds(database, text.raw)
			database.On("GetGroupByID", mock.Anything, mock.Anything, int64(7)).Return(&record.Group{ID: 7}, nil)
			database.On("UsersLoadGroups", mock.Anything, mock.Anything, mock.Anything).
				Return(errs.New("engine is down"))

			capture := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()

			HandleUsersSearchGet(database).ServeHTTP(rr, userSearchRequest(t, text.raw,
				url.Values{"annotateGroupMembership": {"7"}}))

			require.Equal(t, http.StatusInternalServerError, rr.Code)
			attrs := userSearchErrorRecord(t, capture, "failed to load user groups", text.raw)
			assert.Equal(t, int64(1), attrs["user_count"],
				"the one user the search returned; slog widens every integer, so the count reads int64")
			assert.NotContains(t, attrs, "query_present")
			database.AssertExpectations(t)
		})
	}
}

func TestHandleUsersSearchGet_ErrorRecordWithoutTheSearchTextWhenThePermissionLookupFails(t *testing.T) {
	for _, text := range searchTexts {
		t.Run(text.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			searchThatSucceeds(database, text.raw)
			database.On("GetPermissionByID", mock.Anything, mock.Anything, int64(9)).
				Return(nil, errs.New("engine is down"))

			capture := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()

			HandleUsersSearchGet(database).ServeHTTP(rr, userSearchRequest(t, text.raw,
				url.Values{"annotatePermissionId": {"9"}}))

			require.Equal(t, http.StatusInternalServerError, rr.Code)
			attrs := userSearchErrorRecord(t, capture, "failed to get permission by ID", text.raw)
			assert.Equal(t, int64(9), attrs["permission_id"])
			assert.NotContains(t, attrs, "query_present")
			database.AssertExpectations(t)
		})
	}
}

func TestHandleUsersSearchGet_ErrorRecordWithoutTheSearchTextWhenLoadingPermissionsFails(t *testing.T) {
	for _, text := range searchTexts {
		t.Run(text.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			searchThatSucceeds(database, text.raw)
			database.On("GetPermissionByID", mock.Anything, mock.Anything, int64(9)).Return(&record.Permission{ID: 9}, nil)
			database.On("UsersLoadPermissions", mock.Anything, mock.Anything, mock.Anything).
				Return(errs.New("engine is down"))

			capture := logtest.CaptureSlog(t)
			rr := httptest.NewRecorder()

			HandleUsersSearchGet(database).ServeHTTP(rr, userSearchRequest(t, text.raw,
				url.Values{"annotatePermissionId": {"9"}}))

			require.Equal(t, http.StatusInternalServerError, rr.Code)
			attrs := userSearchErrorRecord(t, capture, "failed to load user permissions", text.raw)
			assert.Equal(t, int64(1), attrs["user_count"])
			assert.NotContains(t, attrs, "query_present")
			database.AssertExpectations(t)
		})
	}
}
