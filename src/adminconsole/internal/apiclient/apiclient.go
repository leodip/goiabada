// Package apiclient is the admin console's client of the auth server's admin and account APIs.
// AuthServerClient has one method per endpoint the console calls, each stating its verb, target,
// body and the success it accepts, and every one takes the path executor.go declares once: the
// administrator's bearer token on the request, the client's deadline on the call, the answer read
// under one size ceiling, and a status the method does not accept answered as an APIError; a
// user's export alone is passed through unread, for the browser to save. There is
// no interface over the client: each handler declares an unexported port naming the methods it
// calls, so a fake missing one fails to compile.
//
// executor.go and this file aside, each file is named for the resource its methods call, and the
// wire characterization table holds every method to the request it sends and the answer it reads.
// The console's session backend, its client-credentials token source and its public settings
// client are sessionbackend's, oauthclient's and publicsettings' (#441).
package apiclient

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/noredirect"
	"github.com/leodip/goiabada/adminconsole/internal/upstreammetrics"
	"github.com/leodip/goiabada/core/api"
)

type AuthServerClient struct {
	baseURL    string
	httpClient *http.Client
	// onRequest is set only by tests (wire_characterization_test.go) to observe the apiRequest each
	// method passes to the executor, including the Admin API abilities it declares (#1127).
	onRequest func(apiRequest)
}

// APIError mirrors the flat ErrorResponse envelope returned by the
// admin/account API. Code and Message are populated from the wire's
// error_code and error_description fields respectively. Consumers route
// on StatusCode (4xx vs 5xx) rather than on an in-body category.
type APIError struct {
	Code        string // "error_code" — stable identifier (UPPER_SNAKE for legacy, dotted lowercase for catalog-keyed)
	Message     string // "error_description" — the sentence for people to read, localized when Code is a catalog key
	Field       string // "error_field" — a JSON Pointer to the member of the request body refused, "" when the answer names none
	StatusCode  int
	UserCount   *int // "userCount" — set on 409 ROLE_HOLDERS_CHANGED; nil when absent
	GroupCount  *int // "groupCount" — set on 409 ROLE_HOLDERS_CHANGED; nil when absent
	ClientCount *int // "clientCount" — set on 409 ROLE_HOLDERS_CHANGED; nil when absent
}

func (e *APIError) Error() string {
	return e.Message
}

func parseAPIError(resp *http.Response, body []byte) *APIError {
	// Try to parse as JSON error response
	var errorResp api.ErrorResponse
	if err := json.Unmarshal(body, &errorResp); err == nil && (errorResp.ErrorCode != "" || errorResp.ErrorDescription != "") {
		return &APIError{
			Code:        errorResp.ErrorCode,
			Message:     errorResp.ErrorDescription,
			Field:       errorResp.ErrorField,
			StatusCode:  resp.StatusCode,
			UserCount:   errorResp.UserCount,
			GroupCount:  errorResp.GroupCount,
			ClientCount: errorResp.ClientCount,
		}
	}

	// Fall back to plain text error (for backward compatibility)
	return &APIError{
		Code:       "UNKNOWN_ERROR",
		Message:    string(body),
		StatusCode: resp.StatusCode,
	}
}

// NewAuthServerClient builds the client, every call its executor makes recorded by upstream under
// the admin_api target, one target for all of its methods (#400 decision 6). rootCAs is the pool
// it verifies the auth server's certificate against, nil for the system roots alone; the routes
// hand it the pool main built, so an https internal URL a private CA signed verifies once the
// operator names the CA through GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE (#525).
func NewAuthServerClient(authServerBaseURL string, rootCAs *x509.CertPool, upstream *upstreammetrics.Recorder) *AuthServerClient {
	// The transport is the default one carrying the configured roots, so the file's authorities
	// are trusted beside the system roots rather than in their place (#525). The client carries no
	// timeout of its own: the executor gives each call its deadline, ten seconds for all but the
	// three that send mail (#718 decision 8) and a user's export (#781 decision 5).
	client := &http.Client{}
	if rootCAs != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: rootCAs}
		client.Transport = transport
	}
	return &AuthServerClient{
		baseURL:    authServerBaseURL,
		httpClient: noredirect.Client(upstream.Client(upstreammetrics.AdminAPI, client)),
	}
}
