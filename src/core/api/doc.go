// Package api is the wire contract of the auth server's admin, account and public settings APIs:
// the request and response bodies the auth server reads and writes and the admin console sends
// and decodes, and the few values both sides must spell alike. It is declarations and nothing
// else; the mapping from a persistence model to a response is the auth server's, in
// internal/apimapping, and nothing here imports a model (#350).
//
// One file per resource, each declaring that resource's requests beside its responses (#441):
// account (the self-service API), pictures (a user's profile picture and a client's logo),
// sessions (the user sessions an administrator lists, and the browser session endpoint the admin
// console keeps its own sessions behind), errors (the envelopes every resource answers with), and
// one file per admin resource.
package api
