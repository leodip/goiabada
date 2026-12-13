package apimapping

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToRememberedBrowserResponses_WireJSONAndSafety(t *testing.T) {
	t.Parallel()

	brt := time.FixedZone("BRT", -3*60*60)
	created := time.Date(2026, time.September, 16, 7, 0, 0, 123_456_000, brt) // 10:00:00.123456Z
	lastUsed := time.Date(2026, time.September, 17, 11, 30, 0, 0, time.UTC)
	expires := time.Date(2026, time.October, 16, 10, 0, 0, 123_456_000, time.UTC)

	entries := []rememberedbrowser.ActiveEntry{
		{
			ManagementID: "0123456789abcdef0123456789abcdef",
			BrowserName:  "Chrome 131",
			BrowserOS:    "macOS",
			CreatedAt:    created,
			LastUsedAt:   &lastUsed,
			ExpiresAt:    expires,
		},
		{
			ManagementID: "fedcba9876543210fedcba9876543210",
			BrowserName:  "Firefox 132",
			BrowserOS:    "Linux",
			CreatedAt:    time.Date(2026, time.September, 15, 8, 0, 0, 0, time.UTC),
			LastUsedAt:   nil,
			ExpiresAt:    time.Date(2026, time.October, 15, 8, 0, 0, 0, time.UTC),
		},
	}

	mapped := ToRememberedBrowserResponses(entries)
	require.Len(t, mapped, 2)

	// Mutating the source LastUsedAt must not affect the mapped DTO.
	lastUsed = lastUsed.Add(24 * time.Hour)
	require.NotNil(t, mapped[0].LastUsedAt)
	assert.Equal(t, time.Date(2026, time.September, 17, 11, 30, 0, 0, time.UTC), *mapped[0].LastUsedAt)
	assert.Equal(t, time.UTC, mapped[0].CreatedAt.Location())
	assert.Equal(t, time.UTC, mapped[0].LastUsedAt.Location())
	assert.Equal(t, time.UTC, mapped[0].ExpiresAt.Location())

	raw, err := json.Marshal(api.GetRememberedBrowsersResponse{RememberedBrowsers: mapped})
	require.NoError(t, err)
	assert.Equal(t,
		`{"rememberedBrowsers":[`+
			`{"managementId":"0123456789abcdef0123456789abcdef","browserName":"Chrome 131","browserOS":"macOS",`+
			`"createdAt":"2026-09-16T10:00:00.123456Z","lastUsedAt":"2026-09-17T11:30:00Z","expiresAt":"2026-10-16T10:00:00.123456Z"},`+
			`{"managementId":"fedcba9876543210fedcba9876543210","browserName":"Firefox 132","browserOS":"Linux",`+
			`"createdAt":"2026-09-15T08:00:00Z","lastUsedAt":null,"expiresAt":"2026-10-15T08:00:00Z"}`+
			`]}`,
		string(raw),
	)

	// Nil or empty input always marshals as [] rather than null.
	emptyRaw, err := json.Marshal(api.GetRememberedBrowsersResponse{
		RememberedBrowsers: ToRememberedBrowserResponses(nil),
	})
	require.NoError(t, err)
	assert.Equal(t, `{"rememberedBrowsers":[]}`, string(emptyRaw))
}

func TestToUserExportRememberedBrowserResponses_FiveFieldsOnlyAndSafety(t *testing.T) {
	t.Parallel()

	brt := time.FixedZone("BRT", -3*60*60)
	created := time.Date(2026, time.September, 16, 7, 0, 0, 123_456_000, brt) // 10:00:00.123456Z
	lastUsed := time.Date(2026, time.September, 17, 8, 30, 0, 0, brt)         // 11:30:00Z
	expires := time.Date(2026, time.October, 16, 7, 0, 0, 123_456_000, brt)   // 10:00:00.123456Z

	entries := []rememberedbrowser.ActiveEntry{
		{
			ManagementID: "0123456789abcdef0123456789abcdef",
			BrowserName:  "Chrome 131",
			BrowserOS:    "macOS",
			CreatedAt:    created,
			LastUsedAt:   &lastUsed,
			ExpiresAt:    expires,
		},
		{
			ManagementID: "fedcba9876543210fedcba9876543210",
			BrowserName:  "Firefox 132",
			BrowserOS:    "Linux",
			CreatedAt:    time.Date(2026, time.September, 15, 8, 0, 0, 0, time.UTC),
			LastUsedAt:   nil,
			ExpiresAt:    time.Date(2026, time.October, 15, 8, 0, 0, 0, time.UTC),
		},
	}

	mapped := ToUserExportRememberedBrowserResponses(entries)
	require.Len(t, mapped, 2)

	// Mutating the source LastUsedAt must not affect the mapped export DTO.
	lastUsed = lastUsed.Add(24 * time.Hour)
	require.NotNil(t, mapped[0].LastUsedAt)
	assert.Equal(t, time.Date(2026, time.September, 17, 11, 30, 0, 0, time.UTC), *mapped[0].LastUsedAt)
	assert.Equal(t, time.UTC, mapped[0].CreatedAt.Location())
	assert.Equal(t, time.UTC, mapped[0].LastUsedAt.Location())
	assert.Equal(t, time.UTC, mapped[0].ExpiresAt.Location())

	raw, err := json.Marshal(mapped)
	require.NoError(t, err)
	assert.Equal(t,
		`[`+
			`{"browserName":"Chrome 131","browserOS":"macOS",`+
			`"createdAt":"2026-09-16T10:00:00.123456Z","lastUsedAt":"2026-09-17T11:30:00Z","expiresAt":"2026-10-16T10:00:00.123456Z"},`+
			`{"browserName":"Firefox 132","browserOS":"Linux",`+
			`"createdAt":"2026-09-15T08:00:00Z","lastUsedAt":null,"expiresAt":"2026-10-15T08:00:00Z"}`+
			`]`,
		string(raw),
	)
	assert.NotContains(t, string(raw), "managementId")
	assert.NotContains(t, string(raw), "0123456789abcdef0123456789abcdef")
	assert.NotContains(t, string(raw), "fedcba9876543210fedcba9876543210")

	emptyRaw, err := json.Marshal(ToUserExportRememberedBrowserResponses(nil))
	require.NoError(t, err)
	assert.Equal(t, `[]`, string(emptyRaw))
}
