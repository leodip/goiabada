package api

// DurationBounds is the inclusive range in seconds accepted for one duration setting field.
type DurationBounds struct {
	MinSeconds int
	MaxSeconds int
}

// SessionsDurationBounds holds the inclusive bounds in seconds for every duration field of
// /api/v1/admin/settings/sessions.
type SessionsDurationBounds struct {
	UserSessionIdleTimeoutInSeconds  DurationBounds
	UserSessionMaxLifetimeInSeconds  DurationBounds
	KeepSignedInIdleTimeoutInSeconds DurationBounds
	KeepSignedInMaxLifetimeInSeconds DurationBounds
}

// TokensDurationBounds holds the inclusive bounds in seconds for every duration field of
// /api/v1/admin/settings/tokens and /api/v1/admin/clients/{id}/tokens.
type TokensDurationBounds struct {
	TokenExpirationInSeconds                DurationBounds
	RefreshTokenOfflineIdleTimeoutInSeconds DurationBounds
	RefreshTokenOfflineMaxLifetimeInSeconds DurationBounds
}

// DurationBoundsSet groups every session and token duration field's inclusive bounds in seconds
// into one shared API definition (#1204 decision 2).
type DurationBoundsSet struct {
	SettingsSessions SessionsDurationBounds
	SettingsTokens   TokensDurationBounds
	ClientTokens     TokensDurationBounds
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

// AllDurationBounds returns the inclusive duration bounds in seconds shared by the Admin API's
// validation and the admin console's preview and conversion (#1204 decision 2).
func AllDurationBounds() DurationBoundsSet {
	return DurationBoundsSet{
		SettingsSessions: SessionsDurationBounds{
			UserSessionIdleTimeoutInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: sessionIdleTimeoutMaxSeconds,
			},
			UserSessionMaxLifetimeInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: sessionMaxLifetimeMaxSeconds,
			},
			KeepSignedInIdleTimeoutInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: keepSignedInIdleTimeoutMaxSeconds,
			},
			KeepSignedInMaxLifetimeInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: keepSignedInMaxLifetimeMaxSeconds,
			},
		},
		SettingsTokens: TokensDurationBounds{
			TokenExpirationInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: tokenExpirationMaxSeconds,
			},
			RefreshTokenOfflineIdleTimeoutInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineIdleTimeoutMaxSeconds,
			},
			RefreshTokenOfflineMaxLifetimeInSeconds: DurationBounds{
				MinSeconds: globalDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineMaxLifetimeMaxSeconds,
			},
		},
		ClientTokens: TokensDurationBounds{
			TokenExpirationInSeconds: DurationBounds{
				MinSeconds: clientDurationMinSeconds,
				MaxSeconds: tokenExpirationMaxSeconds,
			},
			RefreshTokenOfflineIdleTimeoutInSeconds: DurationBounds{
				MinSeconds: clientDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineIdleTimeoutMaxSeconds,
			},
			RefreshTokenOfflineMaxLifetimeInSeconds: DurationBounds{
				MinSeconds: clientDurationMinSeconds,
				MaxSeconds: refreshTokenOfflineMaxLifetimeMaxSeconds,
			},
		},
	}
}
