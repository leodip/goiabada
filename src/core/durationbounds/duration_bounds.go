// Package durationbounds holds the inclusive per-field duration bounds in seconds shared by the
// auth server's Admin API validation and the admin console's conversion, hints and refusals (#1204
// decision 2). It is a package of its own rather than part of core/api, which holds only the wire
// DTOs matched against openapi.yaml.
package durationbounds

// Bounds is the inclusive range in seconds accepted for one duration setting field.
type Bounds struct {
	MinSeconds int
	MaxSeconds int
}

// Sessions holds the inclusive bounds in seconds for every duration field of
// /api/v1/admin/settings/sessions.
type Sessions struct {
	UserSessionIdleTimeoutInSeconds  Bounds
	UserSessionMaxLifetimeInSeconds  Bounds
	KeepSignedInIdleTimeoutInSeconds Bounds
	KeepSignedInMaxLifetimeInSeconds Bounds
}

// Tokens holds the inclusive bounds in seconds for every duration field of
// /api/v1/admin/settings/tokens and /api/v1/admin/clients/{id}/tokens.
type Tokens struct {
	TokenExpirationInSeconds                Bounds
	RefreshTokenOfflineIdleTimeoutInSeconds Bounds
	RefreshTokenOfflineMaxLifetimeInSeconds Bounds
}

// Set groups every session and token duration field's inclusive bounds in seconds into one shared
// definition (#1204 decision 2).
type Set struct {
	SettingsSessions Sessions
	SettingsTokens   Tokens
	ClientTokens     Tokens
}

const (
	// Global durations require at least 1 second; client token overrides accept 0 to inherit the
	// global setting. The 160,000,000-second ceiling is retained across all ten fields (#967,
	// #1204 decision 2).
	globalDurationMinSeconds  = 1
	clientDurationMinSeconds  = 0
	defaultDurationMaxSeconds = 160000000

	// Per-field upper bounds in seconds. Changing one constant updates auth server validation and
	// admin console preview/conversion together (#1204 decision 2, #967).
	sessionIdleTimeoutMaxSeconds             = defaultDurationMaxSeconds
	sessionMaxLifetimeMaxSeconds             = defaultDurationMaxSeconds
	keepSignedInIdleTimeoutMaxSeconds        = defaultDurationMaxSeconds
	keepSignedInMaxLifetimeMaxSeconds        = defaultDurationMaxSeconds
	tokenExpirationMaxSeconds                = defaultDurationMaxSeconds
	refreshTokenOfflineIdleTimeoutMaxSeconds = defaultDurationMaxSeconds
	refreshTokenOfflineMaxLifetimeMaxSeconds = defaultDurationMaxSeconds
)

// All returns the inclusive duration bounds in seconds shared by the Admin API's validation and
// the admin console's preview and conversion (#1204 decision 2).
func All() Set {
	return Set{
		SettingsSessions: Sessions{
			UserSessionIdleTimeoutInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: sessionIdleTimeoutMaxSeconds,
			},
			UserSessionMaxLifetimeInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: sessionMaxLifetimeMaxSeconds,
			},
			KeepSignedInIdleTimeoutInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: keepSignedInIdleTimeoutMaxSeconds,
			},
			KeepSignedInMaxLifetimeInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: keepSignedInMaxLifetimeMaxSeconds,
			},
		},
		SettingsTokens: Tokens{
			TokenExpirationInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: tokenExpirationMaxSeconds,
			},
			RefreshTokenOfflineIdleTimeoutInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineIdleTimeoutMaxSeconds,
			},
			RefreshTokenOfflineMaxLifetimeInSeconds: Bounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineMaxLifetimeMaxSeconds,
			},
		},
		ClientTokens: Tokens{
			TokenExpirationInSeconds: Bounds{
				MinSeconds: clientDurationMinSeconds,
				MaxSeconds: tokenExpirationMaxSeconds,
			},
			RefreshTokenOfflineIdleTimeoutInSeconds: Bounds{
				MinSeconds: clientDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineIdleTimeoutMaxSeconds,
			},
			RefreshTokenOfflineMaxLifetimeInSeconds: Bounds{
				MinSeconds: clientDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineMaxLifetimeMaxSeconds,
			},
		},
	}
}
