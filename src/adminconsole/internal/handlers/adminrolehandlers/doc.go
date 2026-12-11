// Package adminrolehandlers serves the admin pages for roles, under /admin/roles: the list, a new
// role, and each role's details and deletion. Every page reads and writes through the auth server's
// admin API with the administrator's token, which carries the authserver:manage permission the
// routes require.
//
// A handler answers a page or JSON, never both, and passes an admin API failure to render's
// classifiers. HTTPHelper is declared here rather than imported from the parent handlers package,
// and each handler names the API methods it calls in an unexported port beside it (#386, #440).
package adminrolehandlers
