package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAllDurationBounds_PerFieldRangesMatchPolicy(t *testing.T) {
	got := AllDurationBounds()

	want := DurationBoundsSet{
		SettingsSessions: SessionsDurationBounds{
			UserSessionIdleTimeoutInSeconds:  DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
			UserSessionMaxLifetimeInSeconds:  DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
			KeepSignedInIdleTimeoutInSeconds: DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
			KeepSignedInMaxLifetimeInSeconds: DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
		},
		SettingsTokens: TokensDurationBounds{
			TokenExpirationInSeconds:                DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
			RefreshTokenOfflineIdleTimeoutInSeconds: DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
			RefreshTokenOfflineMaxLifetimeInSeconds: DurationBounds{MinSeconds: 1, MaxSeconds: 160000000},
		},
		ClientTokens: TokensDurationBounds{
			TokenExpirationInSeconds:                DurationBounds{MinSeconds: 0, MaxSeconds: 160000000},
			RefreshTokenOfflineIdleTimeoutInSeconds: DurationBounds{MinSeconds: 0, MaxSeconds: 160000000},
			RefreshTokenOfflineMaxLifetimeInSeconds: DurationBounds{MinSeconds: 0, MaxSeconds: 160000000},
		},
	}

	assert.Equal(t, want, got)
}
