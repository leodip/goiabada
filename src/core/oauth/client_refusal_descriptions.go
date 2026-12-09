package oauth

import "fmt"

// Token endpoint refusal descriptions shared by the auth server, which writes them, and the admin
// console, which reads them at startup to tell why its own client was refused (#1033 decision 6).
// Keeping them in one place means a wording change on the token endpoint cannot silently break the
// console's start-up diagnosis.
const (
	// WrongClientSecretDescription is the invalid_client description when a confidential client's
	// presented secret does not match the stored one.
	WrongClientSecretDescription = "Client authentication failed. Please review your client_secret."

	// ClientDisabledDescription is the invalid_client description when the client is disabled.
	ClientDisabledDescription = "Client is disabled."

	// ClientDoesNotExistDescription is the invalid_client description when no client holds the
	// presented client_id.
	ClientDoesNotExistDescription = "Client does not exist."

	// PublicClientSecretNotRequiredDescription is the invalid_request description when a public
	// client presents a client_secret.
	PublicClientSecretNotRequiredDescription = "This client is configured as public, which means a client_secret is not required. To proceed, please remove the client_secret from your request."
)

// ScopeNotGrantedDescription is the invalid_scope description when a client credentials request
// asks for a scope that exists on its resource but is not granted to the client.
func ScopeNotGrantedDescription(scope string) string {
	return fmt.Sprintf("Permission to access scope '%s' is not granted to the client.", scope)
}
