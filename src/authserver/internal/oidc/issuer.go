package oidc

import (
	"errors"
	"strings"

	"github.com/leodip/goiabada/core/baseurl"
)

// IssuerIsAcceptable is the issuer rule, the one the general settings save applies to a changed
// issuer and the start applies to the stored one (#576 decisions 3 and 4, #713 decisions 2, 3 and
// 13). It applies the shared base-URL rule (RFC 3986 absolute URI accepted by Go's URL parser,
// http or https scheme in any case, non-empty host, no user info, query or fragment) without the
// trailing-slash refusal, and then requires the scheme to be https or the issuer to equal baseURL
// exactly.
//
// Equality with baseURL relaxes only the scheme: discovery is fetched under the base URL, which
// RFC 8414 section 3.3 requires the issuer to equal, and a new install seeds it as the issuer,
// http on a deployment with no TLS. A query, fragment, user info or non-URI is refused even when
// issuer equals baseURL, whereas a trailing slash stays accepted on an https issuer (RFC 8414
// section 3.1, OpenID Connect Discovery 1.0 section 4.1).
func IssuerIsAcceptable(issuer, baseURL string) bool {
	if err := baseurl.Check(issuer); err != nil && !errors.Is(err, baseurl.ErrTrailingSlash) {
		return false
	}
	if issuer == baseURL {
		return true
	}
	scheme, _, _ := strings.Cut(issuer, ":")
	return strings.EqualFold(scheme, "https")
}
