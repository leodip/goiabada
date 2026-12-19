package urlmatch

import (
	"net/url"
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/errs"
)

// ResponseParam is one parameter this server writes into a client's redirect or return URI:
// an authorization response field (code, state, error, access_token), a post-logout state,
// or an account-card return status/state.
type ResponseParam struct {
	Name  string
	Value string
}

// EncodeResponseParams renders params as an "application/x-www-form-urlencoded" field list,
// in the order given, and returns "" for an empty slice.
func EncodeResponseParams(params []ResponseParam) string {
	fields := make([]string, 0, len(params))
	for _, param := range params {
		fields = append(fields, url.QueryEscape(param.Name)+"="+url.QueryEscape(param.Value))
	}
	return strings.Join(fields, "&")
}

// WriteResponseParams returns redirectURI with params written into its query component:
// every field the client registered is preserved byte for byte and in order, except those
// params replaces or reservedNames claims, and the params are appended escaped (#109, #146, #1275).
//
// reservedNames are names the response owns whether or not it emits them. Authorization emitters
// pass AuthorizationResponseParamNames(); post-logout and account-card return builders pass nil,
// so registered query fields survive unless the response actually replaces them.
func WriteResponseParams(redirectURI string, params []ResponseParam, reservedNames []string) (string, error) {
	redirURL, err := url.Parse(redirectURI)
	if err != nil {
		return "", errs.Wrap(err, "unable to parse redirect URI")
	}

	fields := make([]string, 0, 4+len(params))
	if redirURL.RawQuery != "" {
		for _, field := range strings.Split(redirURL.RawQuery, "&") {
			name := field
			if i := strings.IndexByte(field, '='); i >= 0 {
				name = field[:i]
			}
			if decoded, err := url.QueryUnescape(name); err == nil &&
				(isResponseParamName(decoded, params) || slices.Contains(reservedNames, decoded)) {
				continue
			}
			fields = append(fields, field)
		}
	}

	if len(params) > 0 {
		fields = append(fields, EncodeResponseParams(params))
	}

	redirURL.RawQuery = strings.Join(fields, "&")
	if len(fields) > 0 && redirURL.RawQuery == "" {
		redirURL.ForceQuery = true
	}
	return redirURL.String(), nil
}

func isResponseParamName(name string, params []ResponseParam) bool {
	for _, param := range params {
		if param.Name == name {
			return true
		}
	}
	return false
}

// IsLocalAccountPath reports whether rawPath is a clean local /account path on authserver
// (relative to the server root, no scheme, host, userinfo, protocol-relative //, or CR/LF).
func IsLocalAccountPath(rawPath string) bool {
	if rawPath == "" || strings.ContainsAny(rawPath, "\r\n") {
		return false
	}
	u, err := url.Parse(rawPath)
	if err != nil {
		return false
	}
	if u.Scheme != "" || u.Host != "" || u.User != nil {
		return false
	}
	if strings.HasPrefix(u.Path, "//") {
		return false
	}
	return u.Path == "/account" || strings.HasPrefix(u.Path, "/account/")
}
