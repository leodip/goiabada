// Package accounthandlers serves the admin console's sign-out confirmation and form-post binding
// (/auth/logout) and the single-card account launcher (/auth/account/{card}) that sends a
// signed-in administrator to the auth server's own account screens and returns them to the console
// (#1277).
//
// HTTPHelper is declared here rather than imported from the parent handlers package, and each
// handler names the API methods it calls in an unexported port beside it (#386, #440).
package accounthandlers
