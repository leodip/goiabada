// Package adminclienthandlers serves the admin pages for OAuth clients, under /admin/clients: the
// list, a new client, and each client's settings, authentication, OAuth2 flows, redirect URIs,
// sign-out redirect URIs, account return URIs, back-channel logout, web origins, tokens,
// permissions, groups, roles, introspection resources, legal documents, user sessions, logo and
// deletion. Every page reads and
// writes through the auth server's admin API with the signed-in administrator's token, gated by
// each route's declared abilities and each record's callerCan (#1127).
//
// A handler answers a page or JSON, never both, and passes an admin API failure to render's
// classifiers. A save replacing a list, the redirect URIs, sign-out redirect URIs, web origins and
// permissions, sends the list as the page loaded it, so the API refuses it when another save got
// there first (#428). HTTPHelper is declared here rather than imported from the parent handlers
// package, and each handler names the API methods it calls in an unexported port beside it (#386,
// #440).
package adminclienthandlers
