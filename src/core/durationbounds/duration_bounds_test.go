package durationbounds

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAll_PerFieldRangesMatchPolicy(t *testing.T) {
	got := All()

	want := Set{
		SettingsSessions: Sessions{
			UserSessionIdleTimeoutInSeconds:  Bounds{MinSeconds: 1, MaxSeconds: 160000000},
			UserSessionMaxLifetimeInSeconds:  Bounds{MinSeconds: 1, MaxSeconds: 160000000},
			KeepSignedInIdleTimeoutInSeconds: Bounds{MinSeconds: 1, MaxSeconds: 160000000},
			KeepSignedInMaxLifetimeInSeconds: Bounds{MinSeconds: 1, MaxSeconds: 160000000},
		},
		SettingsTokens: Tokens{
			TokenExpirationInSeconds:                Bounds{MinSeconds: 1, MaxSeconds: 160000000},
			RefreshTokenOfflineIdleTimeoutInSeconds: Bounds{MinSeconds: 1, MaxSeconds: 160000000},
			RefreshTokenOfflineMaxLifetimeInSeconds: Bounds{MinSeconds: 1, MaxSeconds: 160000000},
		},
		ClientTokens: Tokens{
			TokenExpirationInSeconds:                Bounds{MinSeconds: 0, MaxSeconds: 160000000},
			RefreshTokenOfflineIdleTimeoutInSeconds: Bounds{MinSeconds: 0, MaxSeconds: 160000000},
			RefreshTokenOfflineMaxLifetimeInSeconds: Bounds{MinSeconds: 0, MaxSeconds: 160000000},
		},
	}

	assert.Equal(t, want, got)
}
