package handlers

import (
	"net/http"
)

// methodNotAllowedRenderer is the narrow rendering port HandleMethodNotAllowed depends on.
type methodNotAllowedRenderer interface {
	MethodNotAllowed(w http.ResponseWriter, r *http.Request, allow string)
}

// HandleMethodNotAllowed is the router's opt-in fallback for a GET on a POST-only console address
// (#1153). It delegates to Renderer.MethodNotAllowed so the card is buffered before Allow or 405
// is written, keeping a pre-commitment render failure a clean 500 without a stale Allow.
func HandleMethodNotAllowed(
	httpHelper methodNotAllowedRenderer,
) func(w http.ResponseWriter, r *http.Request, allow string) {
	return func(w http.ResponseWriter, r *http.Request, allow string) {
		httpHelper.MethodNotAllowed(w, r, allow)
	}
}
