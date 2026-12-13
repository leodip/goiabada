//go:build !production

package rememberbrowser

// EnabledGate returns an open composition gate for isolated tests and the isolated HTTPS
// integration fixture until #1173 lifts the release gate (#1172 decision 1). Excluded from
// production builds.
func EnabledGate() Gate {
	return Gate{enabled: true}
}
