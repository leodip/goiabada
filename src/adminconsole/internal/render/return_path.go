package render

import (
	"net/http"
	"net/url"
	"strings"
)

// ReturnToParam is the query parameter and form field name carrying the console return path across
// /unauthorized, /auth/sign-in-again, and /auth/session-ended (#1127 decisions 19 and 20).
const ReturnToParam = "return_to"

// MaxReturnPathLen bounds a console return path (path and query), matching the sign-in redirect
// bound in middleware.JWT so a carried path always fits in the sealed handshake cookie (#620).
const MaxReturnPathLen = 512

// UnauthorizedPath is the console's access-denied page route.
const UnauthorizedPath = "/unauthorized"

// SafeReturnPath validates raw as a bounded relative path (and optional query) inside the console.
// It rejects empty strings, values over MaxReturnPathLen, external or protocol-relative URLs,
// backslashes, fragments, control characters, non-canonical dot or empty segments, and console
// auth/unauthorized routes that would loop or repeat a sign-out. Returns raw when accepted, or "".
func SafeReturnPath(raw string) string {
	if raw == "" || len(raw) > MaxReturnPathLen {
		return ""
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b == 0x7f || b == '\\' || b == '#' {
			return ""
		}
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return ""
	}
	if u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return ""
	}
	if !hasCanonicalPathSegments(u.Path) || !hasCanonicalPathSegments(u.EscapedPath()) {
		return ""
	}
	if isDisallowedReturnPath(u.Path) {
		return ""
	}
	return raw
}

// hasCanonicalPathSegments reports whether path starts with / and contains no ".", "..", or empty
// interior segments (one trailing slash on a non-root path is permitted).
func hasCanonicalPathSegments(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return false
	}
	if path == "/" {
		return true
	}
	segments := strings.Split(path[1:], "/")
	for i, seg := range segments {
		if seg == "." || seg == ".." || (seg == "" && i != len(segments)-1) {
			return false
		}
	}
	return true
}

func isDisallowedReturnPath(path string) bool {
	return path == UnauthorizedPath ||
		strings.HasPrefix(path, UnauthorizedPath+"/") ||
		path == "/auth" ||
		strings.HasPrefix(path, "/auth/")
}

// ReturnPathFromRequest extracts the console page path for r: the request's own path and query on
// GET/HEAD, or on a non-GET submission the same-origin Referer page when present and valid, falling
// back to the request's own path and query.
func ReturnPathFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if ref := r.Referer(); ref != "" && r.Host != "" {
			if u, err := url.Parse(ref); err == nil &&
				(u.Scheme == "http" || u.Scheme == "https") &&
				u.User == nil &&
				strings.EqualFold(u.Host, r.Host) {
				if safe := SafeReturnPath(u.RequestURI()); safe != "" {
					return safe
				}
			}
		}
	}
	if r.URL == nil {
		return ""
	}
	return SafeReturnPath(r.URL.RequestURI())
}

// UnauthorizedURL returns /unauthorized, carrying returnTo as a query parameter when it is a valid
// bounded console return path.
func UnauthorizedURL(returnTo string) string {
	safe := SafeReturnPath(returnTo)
	if safe == "" {
		return UnauthorizedPath
	}
	return UnauthorizedPath + "?" + url.Values{ReturnToParam: {safe}}.Encode()
}

// SessionEndedURL returns /auth/session-ended, carrying returnTo as a query parameter when it is a
// valid bounded console return path.
func SessionEndedURL(returnTo string) string {
	safe := SafeReturnPath(returnTo)
	if safe == "" {
		return sessionEndedPath
	}
	return sessionEndedPath + "?" + url.Values{ReturnToParam: {safe}}.Encode()
}

// signedInAgainQuery is the exact query string appended to a canonical local GET step-up return
// path so the landing page draws localized retry guidance and a GET handler can stop repeated
// automatic redirects (#1171 decision 5).
const signedInAgainQuery = "?" + SignedInAgainParam + "=1"

// SafeStepUpReturnPath validates raw as a server-selected canonical local GET destination for a
// step-up return (#1171 decision 5). It rejects everything SafeReturnPath rejects, any query
// string, any percent-encoded ambiguity, non-root trailing slashes, confirmation or submission-only
// paths, and any path whose "?signed_in_again=1" form exceeds MaxReturnPathLen (512 bytes).
func SafeStepUpReturnPath(raw string) string {
	if SafeReturnPath(raw) == "" {
		return ""
	}
	if strings.Contains(raw, "?") || strings.Contains(raw, "%") {
		return ""
	}
	if raw != "/" && strings.HasSuffix(raw, "/") {
		return ""
	}
	if isDisallowedStepUpReturnPath(raw) {
		return ""
	}
	if len(raw)+len(signedInAgainQuery) > MaxReturnPathLen {
		return ""
	}
	return raw
}

// SafeStepUpReturnTarget validates raw as a step-up callback redirect target: either a canonical
// local GET path accepted by SafeStepUpReturnPath or that path carrying "?signed_in_again=1" alone.
func SafeStepUpReturnTarget(raw string) string {
	if raw == "" || len(raw) > MaxReturnPathLen {
		return ""
	}
	path := strings.TrimSuffix(raw, signedInAgainQuery)
	if SafeStepUpReturnPath(path) == "" {
		return ""
	}
	return raw
}

// Script-only GET routes cannot receive a browser after verification.
func adminScriptGET(path string) bool {
	return path == "/admin/get-permissions" || path == "/admin/clients/generate-new-secret" ||
		(strings.HasPrefix(path, "/admin/clients/") && strings.HasSuffix(path, "/holdings")) ||
		strings.HasSuffix(path, "/search") || strings.Contains(path, "/users-with-permission/search/")
}

// isDisallowedStepUpReturnPath rejects console confirmation and submission-only routes that must
// never be sealed as step-up GET return targets.
func isDisallowedStepUpReturnPath(path string) bool {
	if adminScriptGET(path) {
		return true
	}
	switch path {
	case "/account/deleted",
		"/account/email-cancel-pending",
		"/account/email-send-verification",
		"/admin/settings/new-user-defaults",
		"/admin/settings/branding/palette-check",
		"/admin/resources/validate-permission":
		return true
	}
	if strings.HasPrefix(path, "/admin/settings/branding/assets/") {
		return true
	}
	if strings.Contains(path, "/remove/") || strings.Contains(path, "/groups-with-permission/add/") {
		return true
	}
	if _, rest, ok := strings.Cut(path, "/users-with-permission/add/"); ok && strings.Contains(rest, "/") {
		return true
	}
	for _, suffix := range []string{
		"/authentication/secret",
		"/confirm",
		"/export",
		"/rotate",
		"/revoke",
		"/send-test",
		"/remembered-browsers/forget",
		"/remembered-browsers/forget-all",
		"/user-sessions/delete",
		"/publish",
		"/retire",
		"/restore",
		"/reset",
		"/make-default",
		"/preview",
		"/preview-frame",
	} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}
