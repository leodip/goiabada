// Package apihandlers serves the auth server's three JSON APIs: the admin API under
// /api/v1/admin, which the admin console calls, the account self-service API under
// /api/v1/account, which a signed-in user's own token reaches, and the browser sessions API under
// /api/v1/sessions, which the admin console stores its sessions through. The bearer token scopes each
// route requires are declared in routes.go, not here. Every handler answers JSON through the
// writers in api_common.go and never renders a page. The collaborators the handlers take are the
// ports in interfaces.go, and each handler's database port is declared beside the function
// taking it.
package apihandlers
