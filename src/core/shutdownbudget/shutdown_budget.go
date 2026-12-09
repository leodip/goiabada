// Package shutdownbudget holds the stop bounds of both servers, the headroom deployments add over
// them, and the shared grace period computed from them, so the auth server, the admin console and
// the setup wizard read the same values instead of restating them across modules (#1092). It is a
// package of its own, importing nothing beyond the standard library, for core/adminpassword's
// reason: the setup wizard links whatever its home imports. depguard in .golangci.yml (list
// shutdownbudget) holds it to that (#500).
package shutdownbudget

import "time"

const (
	// AuthServerListenerDrain bounds how long in-flight requests get to finish when the auth server
	// drains its listeners on shutdown.
	AuthServerListenerDrain = 15 * time.Second

	// AuthServerHandedOffWork bounds how long the work auth server handlers handed off to run after
	// their responses (such as a forgot-password request's code, record and mail) gets to finish
	// once the listeners have drained (#404 decision 8).
	AuthServerHandedOffWork = 15 * time.Second

	// AuthServerCleanupWorker bounds the wait for the auth server's background cleanup worker.
	// Cancelling reaches the statement, since every data.Database call takes the worker's context
	// (#386), so this is no longer the only thing bounding a cleanup delete — it is the ceiling for
	// the case where the driver does something else with the cancellation than stop.
	AuthServerCleanupWorker = 20 * time.Second

	// AuthServerBudget is the longest a clean auth server stop can take once the signal arrives:
	// the listeners' drain, then the wait for handed-off work, then the cleanup worker's stop.
	AuthServerBudget = AuthServerListenerDrain + AuthServerHandedOffWork + AuthServerCleanupWorker

	// AdminConsoleListenerDrain bounds how long in-flight requests get to finish when the admin
	// console drains its listeners on shutdown. A console request in flight is waiting on auth
	// server calls deadlined at 10s each (apiclient's generalAPITimeout), and 15s lets the one
	// under way finish. The three calls that send mail wait up to 50s (apiclient's
	// mailSendingAPITimeout), and a user's export up to five minutes, so a shutdown can cut one of
	// them short.
	AdminConsoleListenerDrain = 15 * time.Second

	// Headroom is what deployments add over the longest server stop budget for signal delivery,
	// final log records and process exit.
	Headroom = 10 * time.Second
)

// GracePeriod is the stop grace period both servers share in generated deployments: the longer of
// AuthServerBudget and AdminConsoleListenerDrain, plus Headroom (60s today). A grace period is a
// ceiling, not a wait, so the shorter-stopping server exits as soon as its own drain finishes.
// Either server can determine the shared period, and raising a server's stop bounds raises it
// whenever the increase raises that maximum, rather than eating Headroom.
func GracePeriod() time.Duration {
	return max(AuthServerBudget, AdminConsoleListenerDrain) + Headroom
}
