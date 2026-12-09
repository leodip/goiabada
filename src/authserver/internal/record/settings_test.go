package record

import "testing"

func TestSettings_UserSessionLifetimes(t *testing.T) {
	t.Parallel()

	// Distinct regular values so swapping idle timeout and maximum lifetime fails every row.
	const (
		regularIdle = 1800
		regularMax  = 43200
	)

	session := &UserSession{ID: 1, SessionIdentifier: "session-1"}

	tests := []struct {
		name     string
		settings *Settings
		session  *UserSession
		wantIdle int
		wantMax  int
	}{
		{
			name: "always mode with session returns regular pair",
			settings: &Settings{
				KeepSignedIn:                    KeepSignedInAlways,
				UserSessionIdleTimeoutInSeconds: regularIdle,
				UserSessionMaxLifetimeInSeconds: regularMax,
			},
			session:  session,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name: "ask mode with session returns regular pair",
			settings: &Settings{
				KeepSignedIn:                    KeepSignedInAsk,
				UserSessionIdleTimeoutInSeconds: regularIdle,
				UserSessionMaxLifetimeInSeconds: regularMax,
			},
			session:  session,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name: "never mode with session returns regular pair",
			settings: &Settings{
				KeepSignedIn:                    KeepSignedInNever,
				UserSessionIdleTimeoutInSeconds: regularIdle,
				UserSessionMaxLifetimeInSeconds: regularMax,
			},
			session:  session,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name: "nil session returns regular pair",
			settings: &Settings{
				KeepSignedIn:                    KeepSignedInAsk,
				UserSessionIdleTimeoutInSeconds: regularIdle,
				UserSessionMaxLifetimeInSeconds: regularMax,
			},
			session:  nil,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "nil settings returns zeros",
			settings: nil,
			session:  session,
			wantIdle: 0,
			wantMax:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotIdle, gotMax := tt.settings.UserSessionLifetimes(tt.session)
			if gotIdle != tt.wantIdle || gotMax != tt.wantMax {
				t.Errorf("Settings.UserSessionLifetimes() = (%d, %d), want (%d, %d)",
					gotIdle, gotMax, tt.wantIdle, tt.wantMax)
			}
		})
	}
}
