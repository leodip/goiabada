package record

import "testing"

func TestSettings_UserSessionLifetimes(t *testing.T) {
	t.Parallel()

	// Distinct regular and kept values so swapping idle timeout and maximum lifetime, or swapping
	// regular and kept pairs, fails every row.
	const (
		regularIdle = 1800
		regularMax  = 43200
		keptIdle    = 604800
		keptMax     = 2592000
	)

	untickedSession := &UserSession{ID: 1, SessionIdentifier: "session-unticked", KeepSignedIn: false}
	tickedSession := &UserSession{ID: 2, SessionIdentifier: "session-ticked", KeepSignedIn: true}

	settingsFor := func(mode KeepSignedIn) *Settings {
		return &Settings{
			KeepSignedIn:                     mode,
			UserSessionIdleTimeoutInSeconds:  regularIdle,
			UserSessionMaxLifetimeInSeconds:  regularMax,
			KeepSignedInIdleTimeoutInSeconds: keptIdle,
			KeepSignedInMaxLifetimeInSeconds: keptMax,
		}
	}

	tests := []struct {
		name     string
		settings *Settings
		session  *UserSession
		wantIdle int
		wantMax  int
	}{
		{
			name:     "always mode with unticked session returns regular pair",
			settings: settingsFor(KeepSignedInAlways),
			session:  untickedSession,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "always mode with ticked session returns regular pair",
			settings: settingsFor(KeepSignedInAlways),
			session:  tickedSession,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "ask mode with unticked session returns regular pair",
			settings: settingsFor(KeepSignedInAsk),
			session:  untickedSession,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "ask mode with ticked session returns kept pair",
			settings: settingsFor(KeepSignedInAsk),
			session:  tickedSession,
			wantIdle: keptIdle,
			wantMax:  keptMax,
		},
		{
			name:     "never mode with unticked session returns regular pair",
			settings: settingsFor(KeepSignedInNever),
			session:  untickedSession,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "never mode with ticked session returns regular pair",
			settings: settingsFor(KeepSignedInNever),
			session:  tickedSession,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "ask mode with nil session returns regular pair",
			settings: settingsFor(KeepSignedInAsk),
			session:  nil,
			wantIdle: regularIdle,
			wantMax:  regularMax,
		},
		{
			name:     "nil settings with unticked session returns zeros",
			settings: nil,
			session:  untickedSession,
			wantIdle: 0,
			wantMax:  0,
		},
		{
			name:     "nil settings with ticked session returns zeros",
			settings: nil,
			session:  tickedSession,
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
