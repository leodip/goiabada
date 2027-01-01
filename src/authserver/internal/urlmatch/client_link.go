package urlmatch

import (
	"net/url"

	"github.com/leodip/goiabada/core/rfc3986"
)

// ParseClientLink returns nil unless raw is an HTTP(S) link with a host and
// without user information (RFC 9110 sections 4.2.1–4.2.4). A client website
// or document link can include a fragment. Registration also checks the
// returned scheme and hostname against the client's redirect URIs.
func ParseClientLink(raw string) *url.URL {
	if !rfc3986.IsURI(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil
	}
	return u
}
