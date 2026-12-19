// Package accountops holds the shared plain-value domain operations for
// self-service account management.
//
// Both the Account API handlers (internal/handlers/apihandlers) and browser
// account cards call these operations with plain Go values and narrow ports so
// security invariants — input validation, identifier policy checks, row locks,
// last-administrator guards, session revocation, Level 2 credential generation
// advances, back-channel logout collection, audit events, post-commit security
// email notices, and credential failure lockouts — stay in one place and cannot
// drift between HTTP surfaces.
//
// Every operation in this package is free of net/http and internal/reqctx
// (enforced by depguard in .golangci.yml).
//
// Post-commit side-effect rule: operations must NEVER call AccountNotifier,
// AuditLogger, or LogoutTokenSender inside a RunInTransaction body. A deadlock
// or conflict retry reruns the body, so calling a buffering notifier or logger
// inside a transaction would duplicate or leak rolled-back side effects. Assign
// outputs on each attempt and emit notices, audits, and logout tokens only
// after RunInTransaction returns nil.
package accountops
