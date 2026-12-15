package authflow

import (
	"context"
	"log/slog"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
)

func TestGetClientDisplayInfo(t *testing.T) {
	t.Run("ShowDisplayName true with DisplayName set - should use DisplayName", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			DisplayName:      "My Awesome App",
			ShowDisplayName:  true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "My Awesome App", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowDisplayName true but DisplayName empty - should fallback to ClientIdentifier", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			DisplayName:      "",
			ShowDisplayName:  true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowDisplayName false - should fallback to ClientIdentifier", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			DisplayName:      "My Awesome App",
			ShowDisplayName:  false,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowLogo true and client has logo - should set HasLogo and LogoURL", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			ShowLogo:         true,
		}

		database.On("ClientHasLogo", mock.Anything, mock.Anything, int64(1)).Return(true, nil)

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.True(t, info.HasLogo)
		assert.Equal(t, "/client/logo/my-client", info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowLogo true but client does not have logo - should not set HasLogo", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			ShowLogo:         true,
		}

		database.On("ClientHasLogo", mock.Anything, mock.Anything, int64(1)).Return(false, nil)

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowLogo false - should not call ClientHasLogo", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			ShowLogo:         false,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowDescription true with Description set - should include Description", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			Description:      "This is a great app",
			ShowDescription:  true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Equal(t, "This is a great app", info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowDescription true but Description empty - should not include Description", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			Description:      "",
			ShowDescription:  true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowDescription false - should not include Description", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			Description:      "This is a great app",
			ShowDescription:  false,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowWebsiteURL true with WebsiteURL set - should include WebsiteURL", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			WebsiteURL:       "https://example.com",
			ShowWebsiteURL:   true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Equal(t, "https://example.com", info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowWebsiteURL true but WebsiteURL empty - should not include WebsiteURL", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			WebsiteURL:       "",
			ShowWebsiteURL:   true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("ShowWebsiteURL false - should not include WebsiteURL", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			WebsiteURL:       "https://example.com",
			ShowWebsiteURL:   false,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("All fields enabled and populated - should include all", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			DisplayName:      "My Awesome App",
			Description:      "This is a great app",
			WebsiteURL:       "https://example.com",
			ShowLogo:         true,
			ShowDisplayName:  true,
			ShowDescription:  true,
			ShowWebsiteURL:   true,
		}

		database.On("ClientHasLogo", mock.Anything, mock.Anything, int64(1)).Return(true, nil)

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "My Awesome App", info.ClientName)
		assert.True(t, info.HasLogo)
		assert.Equal(t, "/client/logo/my-client", info.LogoURL)
		assert.Equal(t, "This is a great app", info.Description)
		assert.Equal(t, "https://example.com", info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("All fields disabled - should still show ClientIdentifier", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			DisplayName:      "My Awesome App",
			Description:      "This is a great app",
			WebsiteURL:       "https://example.com",
			ShowLogo:         false,
			ShowDisplayName:  false,
			ShowDescription:  false,
			ShowWebsiteURL:   false,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		database.AssertExpectations(t)
	})

	t.Run("CreatedViaDCR with a Description - getClientDisplayInfo is unaffected by the column", func(t *testing.T) {
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "dcr_a3f9e1b2",
			Description:      "\n\nPayroll\r\nPortal\rApp\n\n",
			CreatedViaDCR:    true,
		}

		info := getClientDisplayInfo(context.Background(), database, client)

		// The password and OTP screens read this function and must keep showing the identifier,
		// so the unverified marking is confined to the consent screen (#108).
		assert.Equal(t, "dcr_a3f9e1b2", info.ClientName)
		assert.Empty(t, info.Description)

		database.AssertExpectations(t)
	})

	t.Run("ShowDescription true preserves multiline description verbatim while ShowDescription false hides it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		const multiline = "Line 1\n\nLine 2\r\nLine 3\rLine 4"

		visible := getClientDisplayInfo(context.Background(), database, &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			Description:      multiline,
			ShowDescription:  true,
		})
		assert.Equal(t, multiline, visible.Description)

		hidden := getClientDisplayInfo(context.Background(), database, &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			Description:      multiline,
			ShowDescription:  false,
		})
		assert.Empty(t, hidden.Description)

		database.AssertExpectations(t)
	})

	t.Run("ClientHasLogo returns error - should default to false and log warning", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		database := datamocks.NewDatabase(t)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "my-client",
			ShowLogo:         true,
		}

		database.On("ClientHasLogo", mock.Anything, mock.Anything, int64(1)).Return(false, assert.AnError)

		info := getClientDisplayInfo(context.Background(), database, client)

		assert.True(t, info.ShowSection)
		assert.Equal(t, "my-client", info.ClientName)
		assert.False(t, info.HasLogo)
		assert.Empty(t, info.LogoURL)
		assert.Empty(t, info.Description)
		assert.Empty(t, info.WebsiteURL)

		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, slog.LevelWarn, records[0].Level)
		assert.Equal(t, "unable to check whether the client has a logo, defaulting to false", records[0].Message)
		assert.Equal(t, "my-client", records[0].Attrs["client_identifier"])
		assert.Equal(t, assert.AnError, records[0].Attrs["error"])

		database.AssertExpectations(t)
	})
}
