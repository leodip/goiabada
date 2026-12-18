package apiclient

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/leodip/goiabada/adminconsole/internal/noredirect"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/boundedread"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/shutdownbudget"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Seam 3 for the executor itself (#386).
//
// The 106 wire rows next door own what each method says about itself. This file owns what the
// executor does with it: the ceiling, the deadline, the cancellation and the decode. Every case
// drives a real method rather than the unexported executor, so what is asserted is what a handler
// would see.

// settingsGeneralBodyOf returns a valid SettingsGeneralResponse whose encoding is exactly size
// bytes, by padding the one field the case reads.
func settingsGeneralBodyOf(t *testing.T, size int) string {
	t.Helper()

	const envelope = `{"appName":""}`
	require.Greater(t, size, len(envelope), "the body cannot be shorter than its own envelope")

	return `{"appName":"` + strings.Repeat("a", size-len(envelope)) + `"}`
}

func TestExecutor_ABodyExactlyAtTheCeilingIsAccepted(t *testing.T) {
	body := settingsGeneralBodyOf(t, maxAPIResponseBytes)
	require.Len(t, body, maxAPIResponseBytes)

	client, _ := charServer(t, http.StatusOK, body)

	got, err := client.GetSettingsGeneral(context.Background(), charAccessToken)
	require.NoError(t, err, "the ceiling is inclusive: a body of exactly that many bytes is answered")
	assert.Len(t, got.AppName, maxAPIResponseBytes-len(`{"appName":""}`))
}

// Decision 4: the answer is refused rather than cut, so the overrun is its own classified failure
// and no prefix reaches a decoder. It also must not arrive looking like the auth server's own
// refusal (*APIError), because the console routes on *APIError and would otherwise show the
// administrator a status the auth server never sent. One byte is the whole difference, which is
// why the case above exists beside this one.
func TestExecutor_ABodyOneByteOverTheCeilingIsRefusedAndNeverDecoded(t *testing.T) {
	body := settingsGeneralBodyOf(t, maxAPIResponseBytes+1)
	require.Len(t, body, maxAPIResponseBytes+1)

	client, _ := charServer(t, http.StatusOK, body)

	got, err := client.GetSettingsGeneral(context.Background(), charAccessToken)
	require.Error(t, err)
	assert.Nil(t, got, "nothing decoded out of an oversized answer")
	require.ErrorIs(t, err, boundedread.ErrResponseTooLarge,
		"an overrun is its own failure, not a parse failure: got %v", err)

	var apiErr *APIError
	assert.NotErrorAs(t, err, &apiErr, "it falls through to the console's generic 500")
}

// An oversized *failure* body is refused on the same terms: parseAPIError never sees a prefix
// either, so a 500 with a megabyte of text behind it cannot become a plausible-looking error.
func TestExecutor_AnOversizedFailureBodyIsRefusedBeforeClassification(t *testing.T) {
	client, _ := charServer(t, http.StatusInternalServerError,
		settingsGeneralBodyOf(t, maxAPIResponseBytes+1))

	_, err := client.GetSettingsGeneral(context.Background(), charAccessToken)
	require.Error(t, err)
	assert.ErrorIs(t, err, boundedread.ErrResponseTooLarge)
}

func TestExecutor_MalformedJSONOnASuccessStatusIsADecodeFailure(t *testing.T) {
	client, _ := charServer(t, http.StatusOK, `{"appName":`)

	got, err := client.GetSettingsGeneral(context.Background(), charAccessToken)
	require.Error(t, err)
	assert.Nil(t, got)

	var apiErr *APIError
	assert.NotErrorAs(t, err, &apiErr, "a 200 that will not parse is not the auth server's refusal")
	assert.NotErrorIs(t, err, boundedread.ErrResponseTooLarge)
}

// The request's cancellation reaches the transport. This is the whole point of carrying a context
// down from the handler: an administrator who navigates away must not leave a goroutine waiting on
// an auth server that has stopped answering.
func TestExecutor_ACancelledRequestContextStopsTheCall(t *testing.T) {
	released := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-released
	}))
	t.Cleanup(func() {
		close(released)
		server.Close()
	})

	client := NewAuthServerClient(server.URL, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := client.GetSettingsGeneral(ctx, charAccessToken)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled, "got %v", err)
}

func TestExecutor_ARequestDeadlineStopsACallTheAuthServerNeverAnswers(t *testing.T) {
	released := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-released
	}))
	t.Cleanup(func() {
		close(released)
		server.Close()
	})

	client := NewAuthServerClient(server.URL, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	started := time.Now()
	_, err := client.GetSettingsGeneral(ctx, charAccessToken)
	require.Error(t, err)

	require.ErrorIs(t, err, context.DeadlineExceeded, "got %v", err)
	assert.Less(t, time.Since(started), 5*time.Second, "the call returned on its deadline")
}

// client/no-timeout closed. The general client was a bare &http.Client{}, with no deadline of any
// kind, so a request the auth server accepted and then stopped answering held an admin console
// handler goroutine for as long as the connection stayed open.
//
// The deadline is read off rather than waited out: the case above already shows that a deadline
// of this kind cuts a request the server never answers, and proving the same thing again at the
// real value would cost the suite ten seconds of sleeping on every run, forever. The executor sets
// it on each call rather than on the client (#718 decision 8); the mail-sending calls' longer one
// and the 10 seconds every other call keeps are held by the two cases below.
func TestNewAuthServerClient_CarriesADeadline(t *testing.T) {
	assert.Equal(t, 10*time.Second, apiRequest{method: "GET"}.deadline(),
		"every request this client makes is bounded, by decision 6's value, matching the three request-path clients already in the tree")
}

// #718 decision 8, #947 decision 7. The five calls that make the auth server send mail during the
// request wait 50 seconds: the test email, the test email template, creating a user with a setup
// email, sending an email verification code, and updating an account email. Every other call keeps
// the console's 10 seconds.
//
// Each call's deadline is read from r.Context().Deadline() at the transport rather than waited out:
// TestExecutor_ARequestDeadlineStopsACallTheAuthServerNeverAnswers already proves the transport
// honors context deadlines.
func TestExecutor_TheCallsThatSendMailOutlastTenSeconds(t *testing.T) {
	cases := []struct {
		name      string
		call      func(ctx context.Context, client *AuthServerClient) error
		sendsMail bool
	}{
		{
			name: "the test email",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.SendTestEmail(ctx, charAccessToken, &api.SendTestEmailRequest{To: "jane@example.com"})
				return err
			},
			sendsMail: true,
		},
		{
			name: "the test of an email template",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.SendTestEmailTemplate(ctx, charAccessToken, "welcome", "en",
					&api.SendTestEmailTemplateRequest{To: "jane@example.com"})
				return err
			},
			sendsMail: true,
		},
		{
			name: "previewing an email template",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.PreviewEmailTemplate(ctx, charAccessToken, "welcome", "en", &api.PreviewEmailTemplateRequest{})
				return err
			},
		},
		{
			name: "creating a user with a setup email",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.CreateUserAdmin(ctx, charAccessToken, &api.CreateUserAdminRequest{
					Email:           "new@example.com",
					SetPasswordType: api.SetPasswordTypeEmail,
				})
				return err
			},
			sendsMail: true,
		},
		{
			name: "sending an email verification code",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.SendAccountEmailVerification(ctx, charAccessToken)
				return err
			},
			sendsMail: true,
		},
		{
			name: "requesting a self-service email change",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.UpdateAccountEmail(ctx, charAccessToken, &api.UpdateAccountEmailRequest{
					Email:           "new@example.com",
					CurrentPassword: "a-long-enough-password",
				})
				return err
			},
			sendsMail: true,
		},
		{
			name: "creating a user with a password",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.CreateUserAdmin(ctx, charAccessToken, &api.CreateUserAdminRequest{
					Email:           "new@example.com",
					SetPasswordType: api.SetPasswordTypeNow,
					Password:        "a-long-enough-password",
				})
				return err
			},
		},
		{
			name: "creating a user without a password type",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.CreateUserAdmin(ctx, charAccessToken, &api.CreateUserAdminRequest{
					Email:    "new@example.com",
					Password: "a-long-enough-password",
				})
				return err
			},
		},
		{
			name: "saving the email settings",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.UpdateSettingsEmail(ctx, charAccessToken, &api.UpdateSettingsEmailRequest{})
				return err
			},
		},
		{
			name: "verifying the email address",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.VerifyAccountEmail(ctx, charAccessToken, &api.VerifyAccountEmailRequest{})
				return err
			},
		},
		{
			name: "reading the general settings",
			call: func(ctx context.Context, client *AuthServerClient) error {
				_, err := client.GetSettingsGeneral(ctx, charAccessToken)
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := NewAuthServerClient("http://auth.example.com", nil, nil)
			var deadline time.Time
			var hasDeadline bool
			client.httpClient = &http.Client{
				Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
					deadline, hasDeadline = r.Context().Deadline()
					statusCode := http.StatusOK
					body := `{}`
					if r.URL.Path == "/api/v1/admin/users/create" {
						statusCode = http.StatusCreated
						body = `{"user":{"id":7,"email":"new@example.com"}}`
					}
					return &http.Response{
						StatusCode: statusCode,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(body)),
						Request:    r,
					}, nil
				}),
			}

			started := time.Now()
			err := tc.call(context.Background(), client)

			require.NoError(t, err)
			require.True(t, hasDeadline, "the call carries a deadline")
			wantTimeout := 10 * time.Second
			if tc.sendsMail {
				wantTimeout = 50 * time.Second
			}
			assert.WithinDuration(t, started.Add(wantTimeout), deadline, 2*time.Second)
		})
	}
}

// The long deadline is read off rather than waited out, as TestNewAuthServerClient_CarriesADeadline
// reads the general one: the case above shows the mail-sending calls take it, and sleeping 50
// seconds on every run would show nothing more.
func TestExecutor_TheMailSendingDeadlineIsFiftySeconds(t *testing.T) {
	assert.Equal(t, 50*time.Second, mailSendingAPITimeout,
		"decision 8's value: longer than the sender's 40 seconds, shorter than the console's 60-second write timeout")
	assert.GreaterOrEqual(t, shutdownbudget.AdminConsoleListenerDrain, mailSendingAPITimeout,
		"the shutdown drain must cover an in-flight mail call")
}

// Every call the executor makes is recorded under the admin_api target, whatever method made it,
// by the status the auth server answered, a refusal included, as a scrape reports it (#400
// decision 6). No method or path is a label, so two methods share one series.
func TestExecutor_RecordsEveryCallUnderTheAdminAPITarget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/account/profile" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error_code":"FORBIDDEN","error_description":"no"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	reg := metrics.NewRegistry()
	client := NewAuthServerClient(server.URL, nil, upstreammetrics.Register(reg))

	_, err := client.GetSettingsGeneral(context.Background(), charAccessToken)
	require.NoError(t, err)
	_, err = client.GetAccountOTPEnrollment(context.Background(), charAccessToken)
	require.NoError(t, err)
	_, err = client.GetAccountProfile(context.Background(), charAccessToken)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)

	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	exposition := rec.Body.String()
	assert.Contains(t, exposition, `goiabada_upstream_requests_total{target="admin_api",status="200"} 2`+"\n")
	assert.Contains(t, exposition, `goiabada_upstream_requests_total{target="admin_api",status="403"} 1`+"\n")
	assert.Contains(t, exposition, `goiabada_upstream_request_duration_seconds_count{target="admin_api"} 3`+"\n")
}

// The executor refuses a redirect from the auth server, whichever of the five net/http follows,
// and sends nothing to its target (#715 decision 13): the call fails naming the target's origin
// and the internal URL setting, and the redirect is recorded under the status it arrived with.
func TestExecutor_RefusesARedirect(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var followed int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/admin/settings/general" {
					followed++
					_, _ = w.Write([]byte(`{}`))
					return
				}
				w.Header().Set("Location", "https://auth.example.com:8443/path-marker?query-marker=1")
				w.WriteHeader(status)
			}))
			defer server.Close()
			reg := metrics.NewRegistry()
			client := NewAuthServerClient(server.URL, nil, upstreammetrics.Register(reg))

			settings, err := client.GetSettingsGeneral(context.Background(), charAccessToken)

			require.Error(t, err)
			assert.Nil(t, settings)
			var refused *noredirect.Error
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, "https://auth.example.com:8443", refused.Origin)
			assert.Contains(t, err.Error(), "https://auth.example.com:8443")
			assert.Contains(t, err.Error(), "GOIABADA_AUTHSERVER_INTERNALBASEURL")
			assert.NotContains(t, err.Error(), "path-marker")
			assert.NotContains(t, err.Error(), "query-marker")
			assert.Zero(t, followed)

			rec := httptest.NewRecorder()
			reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			assert.Contains(t, rec.Body.String(),
				`goiabada_upstream_requests_total{target="admin_api",status="`+strconv.Itoa(status)+`"} 1`+"\n")
		})
	}
}

// The error a console call to the auth server's API returns when it got no answer, as the console's
// 500 logs it (#913 decisions 2 and 4). The search text an administrator typed reaches the call's
// URL, and the standard library's error for a failed call quotes that URL whole, so the error is
// where the text would enter the log. Every case asserts on the whole record the 500 writes, the
// error's message, its stack and every error in its chain, never on the outer message alone.

// searchTexts are what an administrator really types into a user search: an address and a name.
var searchTexts = []string{"ana.souza@example.com", "Ana Souza"}

// errTransportDown is the transport's own failure, which the code matching on a call's cause must
// still find with errors.Is.
var errTransportDown = errors.New("dial tcp 192.0.2.10:9090: connect: connection refused")

// loggedAsTheConsoles500 writes err to a captured record exactly as render.InternalServerError
// does, and returns the record's text. slog's text handler formats an error with %+v, so the text
// holds the error's stack as well as its message.
func loggedAsTheConsoles500(t *testing.T, err error) string {
	t.Helper()
	capture := logtest.CaptureSlog(t)
	slog.ErrorContext(context.Background(), "internal server error", "error", errs.WithStack(err))
	return capture.Text()
}

// assertHoldsNoSearchText asserts that neither the logged record nor any error in err's chain holds
// searchText, the text the case sent: whole, in either of its URL encodings, or any of its words,
// in any case.
func assertHoldsNoSearchText(t *testing.T, record string, err error, searchText string) {
	t.Helper()
	require.NotEmpty(t, searchText, "a case without search text asserts only assertChainHoldsNoURLError")
	forms := append([]string{
		searchText,
		url.QueryEscape(searchText),
		url.PathEscape(searchText),
	}, wordsOf(searchText)...)

	lowered := strings.ToLower(record)
	for _, form := range forms {
		assert.NotContains(t, lowered, strings.ToLower(form), "the record holds the search text or a word of it")
		for _, link := range chainOf(err) {
			assert.NotContains(t, strings.ToLower(link.Error()), strings.ToLower(form),
				"an error in the chain holds the search text or a word of it")
		}
	}
}

// wordsOf returns the words of a search text that identify the person: for an address, those of
// the part before the @, since its domain may be the auth server's own; and only words of four
// letters or more, since a shorter one can occur in any record by chance.
func wordsOf(searchText string) []string {
	person, _, _ := strings.Cut(searchText, "@")
	var words []string
	for _, word := range strings.FieldsFunc(person, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if len(word) >= 4 {
			words = append(words, word)
		}
	}
	return words
}

// assertChainHoldsNoURLError asserts that no error in err's chain is a *url.Error, the standard
// library's error for a failed call, whose text quotes the whole URL.
func assertChainHoldsNoURLError(t *testing.T, err error) {
	t.Helper()
	for _, link := range chainOf(err) {
		var stdlib *url.Error
		if errors.As(link, &stdlib) {
			t.Errorf("the chain carries the standard library's *url.Error, whose text quotes the URL: %q", stdlib.Error())
		}
	}
}

// chainOf walks err's whole tree, every Unwrap() error and Unwrap() []error, and returns each node.
func chainOf(err error) []error {
	var nodes []error
	var walk func(error)
	walk = func(e error) {
		for e != nil {
			nodes = append(nodes, e)
			switch u := e.(type) { //nolint:errorlint // the walk visits each node itself
			case interface{ Unwrap() error }:
				e = u.Unwrap()
			case interface{ Unwrap() []error }:
				for _, child := range u.Unwrap() {
					walk(child)
				}
				return
			default:
				return
			}
		}
	}
	walk(err)
	return nodes
}

// clientOverFailingTransport returns a client whose every call fails at the transport with
// errTransportDown, so no answer arrives, behind the redirect refusal the real client carries.
func clientOverFailingTransport(t *testing.T) *AuthServerClient {
	t.Helper()
	client := NewAuthServerClient("http://auth.example.com", nil, nil)
	client.httpClient = noredirect.Client(&http.Client{
		Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
			return nil, errTransportDown
		}),
	})
	return client
}

// userSearchCall is one of the three console pages' searches, run with page 3 and size 10.
type userSearchCall struct {
	name string
	// target is the call's address, path and query as the record must render it: the values of
	// page and size kept, every other value [redacted], the names sorted.
	target string
	call   func(ctx context.Context, client *AuthServerClient, searchText string) error
}

var userSearchCalls = []userSearchCall{
	{
		name:   "the users list",
		target: "http://auth.example.com/api/v1/admin/users/search?page=3&query=[redacted]&size=10",
		call: func(ctx context.Context, client *AuthServerClient, searchText string) error {
			_, _, err := client.SearchUsersPaginated(ctx, charAccessToken, searchText, 3, 10)
			return err
		},
	},
	{
		name:   "a group's add members search",
		target: "http://auth.example.com/api/v1/admin/users/search?annotateGroupMembership=[redacted]&page=3&query=[redacted]&size=10",
		call: func(ctx context.Context, client *AuthServerClient, searchText string) error {
			_, _, err := client.SearchUsersWithGroupAnnotation(ctx, charAccessToken, searchText, 7, 3, 10)
			return err
		},
	},
	{
		name:   "a permission's users search",
		target: "http://auth.example.com/api/v1/admin/users/search?annotatePermissionId=[redacted]&page=3&query=[redacted]&size=10",
		call: func(ctx context.Context, client *AuthServerClient, searchText string) error {
			_, _, err := client.SearchUsersWithPermissionAnnotation(ctx, charAccessToken, 9, searchText, 3, 10)
			return err
		},
	},
}

func TestExecutor_AFailedSearchCallLogsItsQueryRedacted(t *testing.T) {
	for _, search := range userSearchCalls {
		for _, searchText := range searchTexts {
			t.Run(search.name+"/"+searchText, func(t *testing.T) {
				err := search.call(context.Background(), clientOverFailingTransport(t), searchText)
				require.Error(t, err)

				require.ErrorIs(t, err, errTransportDown, "the transport's own failure is still the cause")

				record := loggedAsTheConsoles500(t, err)
				assertHoldsNoSearchText(t, record, err, searchText)
				assertChainHoldsNoURLError(t, err)
				assert.Contains(t, record, "failed to make request")
				assert.Contains(t, record, "GET "+search.target, "the method, the address, the path and the query by the request record's rule")
				assert.Contains(t, record, "connection refused", "the cause")
			})
		}
	}
}

// An auth server that accepted the connection and stopped answering: the deadline the call carries
// passes. The search text is only in the URL, and the cause is still a passed deadline.
func TestExecutor_ASearchCallWhoseDeadlinePassesLogsItsQueryRedacted(t *testing.T) {
	released := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-released
	}))
	t.Cleanup(func() {
		close(released)
		server.Close()
	})
	client := NewAuthServerClient(server.URL, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, _, err := client.SearchUsersPaginated(ctx, charAccessToken, "ana.souza@example.com", 3, 10)
	require.Error(t, err)

	require.ErrorIs(t, err, context.DeadlineExceeded, "got %v", err)
	record := loggedAsTheConsoles500(t, err)
	assertHoldsNoSearchText(t, record, err, "ana.souza@example.com")
	assertChainHoldsNoURLError(t, err)
	assert.Contains(t, record, "GET "+server.URL+"/api/v1/admin/users/search?page=3&query=[redacted]&size=10")
	assert.Contains(t, record, "context deadline exceeded")
}

// An administrator who navigates away cancels the call. The cause is still a cancellation.
func TestExecutor_ACancelledSearchCallLogsItsQueryRedacted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := NewAuthServerClient("http://auth.example.com", nil, nil).
		SearchUsersPaginated(ctx, charAccessToken, "Ana Souza", 3, 10)
	require.Error(t, err)

	require.ErrorIs(t, err, context.Canceled, "got %v", err)
	record := loggedAsTheConsoles500(t, err)
	assertHoldsNoSearchText(t, record, err, "Ana Souza")
	assertChainHoldsNoURLError(t, err)
	assert.Contains(t, record, "GET http://auth.example.com/api/v1/admin/users/search?page=3&query=[redacted]&size=10")
}

// A redirect the console refuses is a call that got no answer it reads. The code that matches on
// the refusal still finds it.
func TestExecutor_ARefusedRedirectOfASearchCallLogsItsQueryRedacted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://auth.example.com:8443/elsewhere")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(server.Close)
	client := NewAuthServerClient(server.URL, nil, nil)

	_, _, err := client.SearchUsersWithPermissionAnnotation(context.Background(), charAccessToken, 9, "ana.souza@example.com", 3, 10)
	require.Error(t, err)

	var refused *noredirect.Error
	require.ErrorAs(t, err, &refused, "the refusal is still matched")
	assert.Equal(t, http.StatusFound, refused.StatusCode)
	record := loggedAsTheConsoles500(t, err)
	assertHoldsNoSearchText(t, record, err, "ana.souza@example.com")
	assertChainHoldsNoURLError(t, err)
	assert.Contains(t, record, "GET "+server.URL+"/api/v1/admin/users/search?annotatePermissionId=[redacted]&page=3&query=[redacted]&size=10")
	assert.Contains(t, record, "GOIABADA_AUTHSERVER_INTERNALBASEURL", "the refusal's own sentence is the cause")
}

// The pass-through path, a user's export, fails the same way. Its query is empty, so its address
// and path are logged as they are, and the chain holds no *url.Error.
func TestExecutor_AFailedPassThroughCallLogsItsTargetWithoutTheStandardLibrarysError(t *testing.T) {
	_, err := clientOverFailingTransport(t).GetUserExport(context.Background(), charAccessToken, 42)
	require.Error(t, err)

	require.ErrorIs(t, err, errTransportDown, "the transport's own failure is still the cause")
	record := loggedAsTheConsoles500(t, err)
	assertChainHoldsNoURLError(t, err)
	assert.Contains(t, record, "failed to make request: GET http://auth.example.com/api/v1/admin/users/42/export: ")
	assert.Contains(t, record, "connection refused")
}

func TestExecutor_APassThroughCallWhoseDeadlinePassesIsStillADeadline(t *testing.T) {
	released := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-released
	}))
	t.Cleanup(func() {
		close(released)
		server.Close()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, err := NewAuthServerClient(server.URL, nil, nil).GetUserExport(ctx, charAccessToken, 42)
	require.Error(t, err)

	require.ErrorIs(t, err, context.DeadlineExceeded, "got %v", err)
	record := loggedAsTheConsoles500(t, err)
	assertChainHoldsNoURLError(t, err)
	assert.Contains(t, record, "GET "+server.URL+"/api/v1/admin/users/42/export: ")
}

// unparsableBaseURL is an auth server address with a typo, which does not parse as a URL: the
// bracket of an IPv6 host never closes.
const unparsableBaseURL = "http://[fd00::a1b2:9091"

// A request that cannot be built, because the configured address does not parse, logs what failed,
// the method and the parse's cause, and no part of the URL's text: neither the address, nor the
// path, nor the query (#913 decision 4).
func TestExecutor_ACallThatCannotBeBuiltLogsNoneOfItsURL(t *testing.T) {
	type unbuildable struct {
		name string
		// searchText is the text the call sends, and empty for a call that sends none.
		searchText string
		call       func(client *AuthServerClient, searchText string) error
	}
	calls := []unbuildable{
		{"the users list", "ana.souza@example.com", func(client *AuthServerClient, searchText string) error {
			_, _, err := client.SearchUsersPaginated(context.Background(), charAccessToken, searchText, 3, 10)
			return err
		}},
		{"a group's add members search", "Ana Souza", func(client *AuthServerClient, searchText string) error {
			_, _, err := client.SearchUsersWithGroupAnnotation(context.Background(), charAccessToken, searchText, 7, 3, 10)
			return err
		}},
		{"a permission's users search", "ana.souza@example.com", func(client *AuthServerClient, searchText string) error {
			_, _, err := client.SearchUsersWithPermissionAnnotation(context.Background(), charAccessToken, 9, searchText, 3, 10)
			return err
		}},
		{"a user's export, passed through", "", func(client *AuthServerClient, _ string) error {
			_, err := client.GetUserExport(context.Background(), charAccessToken, 42)
			return err
		}},
	}

	for _, unbuilt := range calls {
		t.Run(unbuilt.name, func(t *testing.T) {
			err := unbuilt.call(NewAuthServerClient(unparsableBaseURL, nil, nil), unbuilt.searchText)
			require.Error(t, err)

			record := loggedAsTheConsoles500(t, err)
			if unbuilt.searchText != "" {
				assertHoldsNoSearchText(t, record, err, unbuilt.searchText)
			}
			assertChainHoldsNoURLError(t, err)
			assert.Contains(t, record, "failed to create request: GET: missing ']' in host",
				"what failed, the method and the parse's cause")
			for _, part := range []string{"fd00", "a1b2", "9091", "api/v1", "users/search", "/export", "page=", "query=", "size=", "annotate"} {
				assert.NotContains(t, record, part, "the record holds part of the URL's text")
				for _, link := range chainOf(err) {
					assert.NotContains(t, link.Error(), part, "an error in the chain holds part of the URL's text")
				}
			}
		})
	}
}
