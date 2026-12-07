package integration

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/require"
)

func TestConsent_ClientDisplay_AllEnabled(t *testing.T) {
	// Create client with all display settings enabled
	client := createClientWithDisplaySettings(t, ClientDisplaySettings{
		ClientIdentifier: "test-app-" + fake.LetterN(8),
		DisplayName:      "My Awesome Application",
		Description:      "The best app for testing OAuth flows",
		WebsiteURL:       "https://example.com",
		ShowLogo:         true,
		ShowDisplayName:  true,
		ShowDescription:  true,
		ShowWebsiteURL:   true,
		UploadLogo:       true,
		ConsentRequired:  true,
		DefaultACRLevel:  record.ACRLevel1,
	})

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}
	err := database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	// Create user
	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	err = database.CreateUser(context.Background(), nil, user)
	require.NoError(t, err)

	// Navigate to consent screen
	httpClient := createHTTPClient(t)
	resp := navigateToConsentScreen(t, httpClient, client, user, password, redirectURI.URI)
	defer func() { _ = resp.Body.Close() }()

	// Parse HTML
	doc := parseHTMLResponse(t, resp)

	// Assert all elements are visible on consent screen
	assertClientNameInHTML(t, doc, "My Awesome Application")
	assertClientLogoInHTML(t, doc, client.ClientIdentifier, true)
	assertClientDescriptionInHTML(t, doc, "The best app for testing OAuth flows", true)
	assertClientWebsiteURLInHTML(t, doc, "https://example.com", true)
}

func TestConsent_ClientDisplay_AllDisabled(t *testing.T) {
	// Create client with all display settings disabled
	clientID := "test-app-" + fake.LetterN(8)
	client := createClientWithDisplaySettings(t, ClientDisplaySettings{
		ClientIdentifier: clientID,
		DisplayName:      "My Awesome Application",
		Description:      "The best app for testing OAuth flows",
		WebsiteURL:       "https://example.com",
		ShowLogo:         false,
		ShowDisplayName:  false,
		ShowDescription:  false,
		ShowWebsiteURL:   false,
		UploadLogo:       true, // Logo exists but hidden
		ConsentRequired:  true,
		DefaultACRLevel:  record.ACRLevel1,
	})

	redirectURI := &record.RedirectURI{
		ClientID: client.ID,
		URI:      fake.URL(),
	}
	err := database.CreateRedirectURI(context.Background(), nil, redirectURI)
	require.NoError(t, err)

	// Create user
	password := fake.Password(8)
	passwordHashed := hashTestPassword(t, password)

	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		PasswordHash: passwordHashed,
	}
	err = database.CreateUser(context.Background(), nil, user)
	require.NoError(t, err)

	// Navigate to consent screen
	httpClient := createHTTPClient(t)
	resp := navigateToConsentScreen(t, httpClient, client, user, password, redirectURI.URI)
	defer func() { _ = resp.Body.Close() }()

	// Parse HTML
	doc := parseHTMLResponse(t, resp)

	// Only client identifier should be visible
	assertClientNameInHTML(t, doc, clientID)
	assertClientLogoInHTML(t, doc, client.ClientIdentifier, false)
	assertClientDescriptionInHTML(t, doc, "The best app for testing OAuth flows", false)
	assertClientWebsiteURLInHTML(t, doc, "https://example.com", false)
}
