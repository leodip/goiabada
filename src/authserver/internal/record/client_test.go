package record

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/core/builtin"
)

func TestIsPKCERequired_ClientOverrideTrue(t *testing.T) {
	pkceRequired := true
	client := &Client{
		PKCERequired: &pkceRequired,
	}

	// Client override should take precedence over global setting
	if got := client.IsPKCERequired(false); got != true {
		t.Errorf("IsPKCERequired(false) = %v, want true (client override)", got)
	}
	if got := client.IsPKCERequired(true); got != true {
		t.Errorf("IsPKCERequired(true) = %v, want true (client override)", got)
	}
}

func TestIsPKCERequired_ClientOverrideFalse(t *testing.T) {
	pkceRequired := false
	client := &Client{
		PKCERequired: &pkceRequired,
	}

	// Client override should take precedence over global setting
	if got := client.IsPKCERequired(true); got != false {
		t.Errorf("IsPKCERequired(true) = %v, want false (client override)", got)
	}
	if got := client.IsPKCERequired(false); got != false {
		t.Errorf("IsPKCERequired(false) = %v, want false (client override)", got)
	}
}

func TestIsPKCERequired_ClientNilUsesGlobalTrue(t *testing.T) {
	client := &Client{
		PKCERequired: nil, // No client-level override
	}

	// Should use global setting
	if got := client.IsPKCERequired(true); got != true {
		t.Errorf("IsPKCERequired(true) = %v, want true (global setting)", got)
	}
}

func TestIsPKCERequired_ClientNilUsesGlobalFalse(t *testing.T) {
	client := &Client{
		PKCERequired: nil, // No client-level override
	}

	// Should use global setting
	if got := client.IsPKCERequired(false); got != false {
		t.Errorf("IsPKCERequired(false) = %v, want false (global setting)", got)
	}
}

func TestIsPKCERequired_PublicClientAlwaysTrue(t *testing.T) {
	pkceRequired := false

	// The public arm has to beat both of the two ways PKCE can be off: an explicit false
	// override on the client, and a nil override under a global setting that is off. Neither is
	// reachable through a supported writer now, since every one of them normalizes a public
	// client to an explicit true and migration 000033 repaired the existing rows. Both are
	// asserted because this method is what holds for a row none of those writers produced.
	overridden := &Client{
		IsPublic:     true,
		PKCERequired: &pkceRequired,
	}
	if got := overridden.IsPKCERequired(false); got != true {
		t.Errorf("IsPKCERequired(false) = %v, want true (public beats an explicit false override)", got)
	}
	if got := overridden.IsPKCERequired(true); got != true {
		t.Errorf("IsPKCERequired(true) = %v, want true (public beats an explicit false override)", got)
	}

	inherited := &Client{
		IsPublic:     true,
		PKCERequired: nil,
	}
	if got := inherited.IsPKCERequired(false); got != true {
		t.Errorf("IsPKCERequired(false) = %v, want true (public beats a false global setting)", got)
	}
	if got := inherited.IsPKCERequired(true); got != true {
		t.Errorf("IsPKCERequired(true) = %v, want true (public beats a false global setting)", got)
	}
}

// TestApplyPublicClientInvariants owns the rule every writer of a client applies (#245, #428): a
// public client leaves with client credentials off and PKCE an explicit true from every starting
// state, and a confidential client leaves exactly as it arrived, its PKCE pointer included.
func TestApplyPublicClientInvariants(t *testing.T) {
	type pkceState struct {
		name  string
		value *bool
	}
	pkceStates := func() []pkceState {
		off, on := false, true
		return []pkceState{{"pkce nil", nil}, {"pkce false", &off}, {"pkce true", &on}}
	}

	for _, isPublic := range []bool{true, false} {
		for _, clientCredentials := range []bool{true, false} {
			for _, pkce := range pkceStates() {
				mode := "confidential"
				if isPublic {
					mode = "public"
				}
				name := fmt.Sprintf("%s, client credentials %v, %s", mode, clientCredentials, pkce.name)
				t.Run(name, func(t *testing.T) {
					client := &Client{
						IsPublic:                 isPublic,
						ClientCredentialsEnabled: clientCredentials,
						PKCERequired:             pkce.value,
					}

					client.ApplyPublicClientInvariants()

					if client.IsPublic != isPublic {
						t.Fatalf("IsPublic changed from %v to %v; the rule reads the mode and never writes it", isPublic, client.IsPublic)
					}
					if !isPublic {
						if client.ClientCredentialsEnabled != clientCredentials {
							t.Errorf("a confidential client's ClientCredentialsEnabled changed from %v to %v", clientCredentials, client.ClientCredentialsEnabled)
						}
						if client.PKCERequired != pkce.value {
							t.Errorf("a confidential client's PKCERequired was replaced; it must be left exactly as it arrived")
						}
						return
					}
					if client.ClientCredentialsEnabled {
						t.Error("a public client left with client credentials enabled")
					}
					if client.PKCERequired == nil || !*client.PKCERequired {
						t.Errorf("a public client left with PKCERequired %v, want an explicit true", describePKCE(client.PKCERequired))
					}
				})
			}
		}
	}
}

func describePKCE(p *bool) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprintf("%v", *p)
}

func TestIsSystemLevelClient(t *testing.T) {
	tests := []struct {
		name             string
		clientIdentifier string
		expected         bool
	}{
		{"AdminConsoleClient", builtin.AdminConsoleClientIdentifier, true},
		{"NonSystemClient", "regular-client", false},
		{"EmptyIdentifier", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &Client{ClientIdentifier: tt.clientIdentifier}
			if got := client.IsSystemLevelClient(); got != tt.expected {
				t.Errorf("IsSystemLevelClient() = %v, want %v", got, tt.expected)
			}
		})
	}
}

// Tests for IsImplicitGrantEnabled

func TestIsImplicitGrantEnabled_ClientOverrideTrue(t *testing.T) {
	implicitGrantEnabled := true
	client := &Client{
		ImplicitGrantEnabled: &implicitGrantEnabled,
	}

	// Client override should take precedence over global setting
	if got := client.IsImplicitGrantEnabled(false); got != true {
		t.Errorf("IsImplicitGrantEnabled(false) = %v, want true (client override)", got)
	}
	if got := client.IsImplicitGrantEnabled(true); got != true {
		t.Errorf("IsImplicitGrantEnabled(true) = %v, want true (client override)", got)
	}
}

func TestIsImplicitGrantEnabled_ClientOverrideFalse(t *testing.T) {
	implicitGrantEnabled := false
	client := &Client{
		ImplicitGrantEnabled: &implicitGrantEnabled,
	}

	// Client override should take precedence over global setting
	if got := client.IsImplicitGrantEnabled(true); got != false {
		t.Errorf("IsImplicitGrantEnabled(true) = %v, want false (client override)", got)
	}
	if got := client.IsImplicitGrantEnabled(false); got != false {
		t.Errorf("IsImplicitGrantEnabled(false) = %v, want false (client override)", got)
	}
}

func TestIsImplicitGrantEnabled_ClientNilUsesGlobalTrue(t *testing.T) {
	client := &Client{
		ImplicitGrantEnabled: nil, // No client-level override
	}

	// Should use global setting
	if got := client.IsImplicitGrantEnabled(true); got != true {
		t.Errorf("IsImplicitGrantEnabled(true) = %v, want true (global setting)", got)
	}
}

func TestIsImplicitGrantEnabled_ClientNilUsesGlobalFalse(t *testing.T) {
	client := &Client{
		ImplicitGrantEnabled: nil, // No client-level override
	}

	// Should use global setting
	if got := client.IsImplicitGrantEnabled(false); got != false {
		t.Errorf("IsImplicitGrantEnabled(false) = %v, want false (global setting)", got)
	}
}

// Tests for IsResourceOwnerPasswordCredentialsEnabled (ROPC)

func TestIsResourceOwnerPasswordCredentialsEnabled_ClientOverrideTrue(t *testing.T) {
	ropcEnabled := true
	client := &Client{
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	// Client override should take precedence over global setting
	if got := client.IsResourceOwnerPasswordCredentialsEnabled(false); got != true {
		t.Errorf("IsResourceOwnerPasswordCredentialsEnabled(false) = %v, want true (client override)", got)
	}
	if got := client.IsResourceOwnerPasswordCredentialsEnabled(true); got != true {
		t.Errorf("IsResourceOwnerPasswordCredentialsEnabled(true) = %v, want true (client override)", got)
	}
}

func TestIsResourceOwnerPasswordCredentialsEnabled_ClientOverrideFalse(t *testing.T) {
	ropcEnabled := false
	client := &Client{
		ResourceOwnerPasswordCredentialsEnabled: &ropcEnabled,
	}

	// Client override should take precedence over global setting
	if got := client.IsResourceOwnerPasswordCredentialsEnabled(true); got != false {
		t.Errorf("IsResourceOwnerPasswordCredentialsEnabled(true) = %v, want false (client override)", got)
	}
	if got := client.IsResourceOwnerPasswordCredentialsEnabled(false); got != false {
		t.Errorf("IsResourceOwnerPasswordCredentialsEnabled(false) = %v, want false (client override)", got)
	}
}

func TestIsResourceOwnerPasswordCredentialsEnabled_ClientNilUsesGlobalTrue(t *testing.T) {
	client := &Client{
		ResourceOwnerPasswordCredentialsEnabled: nil, // No client-level override
	}

	// Should use global setting
	if got := client.IsResourceOwnerPasswordCredentialsEnabled(true); got != true {
		t.Errorf("IsResourceOwnerPasswordCredentialsEnabled(true) = %v, want true (global setting)", got)
	}
}

func TestIsResourceOwnerPasswordCredentialsEnabled_ClientNilUsesGlobalFalse(t *testing.T) {
	client := &Client{
		ResourceOwnerPasswordCredentialsEnabled: nil, // No client-level override
	}

	// Should use global setting
	if got := client.IsResourceOwnerPasswordCredentialsEnabled(false); got != false {
		t.Errorf("IsResourceOwnerPasswordCredentialsEnabled(false) = %v, want false (global setting)", got)
	}
}

// TestMayRequestAdministrativeScopes holds the allowance's rule to the admin console's client, or
// the stored yes (#499 decision 5). The admin console's client is allowed whatever its row says,
// so a hand-edited row cannot lock administrators out of the admin console; every other client is
// allowed only by its stored value, and a near miss of the built-in identifier is another client.
func TestMayRequestAdministrativeScopes(t *testing.T) {
	cases := []struct {
		identifier string
		stored     bool
		want       bool
	}{
		{"admin-console-client", true, true},
		{"admin-console-client", false, true},
		{"my-reporting-tool", true, true},
		{"my-reporting-tool", false, false},
		{"Admin-Console-Client", false, false},
		{"admin-console-client-2", false, false},
		{"admin-console-client ", false, false},
		{"", false, false},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%q stored %v", c.identifier, c.stored), func(t *testing.T) {
			client := &Client{ClientIdentifier: c.identifier, AdministrativeScopesAllowed: c.stored}
			if got := client.MayRequestAdministrativeScopes(); got != c.want {
				t.Errorf("MayRequestAdministrativeScopes() = %v, want %v", got, c.want)
			}
		})
	}
}

// TestIsTrustedFirstParty holds the rule that an ordinary client is Trusted First-Party only when
// its stored flag is set, and the built-in admin-console-client is never Trusted First-Party even
// if a hand-edited row has TrustedFirstParty set (#1278).
func TestIsTrustedFirstParty(t *testing.T) {
	cases := []struct {
		identifier string
		stored     bool
		want       bool
	}{
		{"first-party-app", true, true},
		{"first-party-app", false, false},
		{builtin.AdminConsoleClientIdentifier, true, false},
		{builtin.AdminConsoleClientIdentifier, false, false},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%q stored %v", c.identifier, c.stored), func(t *testing.T) {
			client := &Client{ClientIdentifier: c.identifier, TrustedFirstParty: c.stored}
			assert.Equal(t, c.want, client.IsTrustedFirstParty())
		})
	}
}

// TestClient_NameForUsers owns the whole precedence rule for the name a user is shown for a client.
// Every case varies exactly one field from the base case below, so a case that fails names the
// field that broke it.
//
// The base case is a self-registered client carrying the name it asserted at registration, which
// is the situation the rule exists for: the client picked that string itself, so it is shown as a
// claim rather than as something this server vouched for (#108).
func TestClient_NameForUsers(t *testing.T) {
	base := func() *Client {
		return &Client{
			ClientIdentifier: "dcr_a3f9e1b2",
			Description:      "Payroll Portal",
			CreatedViaDCR:    true,
		}
	}

	tests := []struct {
		name           string
		mutate         func(c *Client)
		wantName       string
		wantUnverified bool
		why            string
	}{
		{
			name:           "self-registered with a self-asserted name",
			mutate:         func(c *Client) {},
			wantName:       "Payroll Portal",
			wantUnverified: true,
			why:            "the base case: the client named itself, so the name is a claim",
		},
		{
			name:           "self-registered with no name asserted",
			mutate:         func(c *Client) { c.Description = "" },
			wantName:       "dcr_a3f9e1b2",
			wantUnverified: false,
			why: "there is nothing attacker-supplied on the page, so there is nothing to mark " +
				"as unverified",
		},
		{
			name:           "a description on a client that did not register itself",
			mutate:         func(c *Client) { c.CreatedViaDCR = false },
			wantName:       "dcr_a3f9e1b2",
			wantUnverified: false,
			why: "keep this: it fails if the marking is driven by Description rather than by the " +
				"column, which is the whole reason the column exists. An administrator can name a " +
				"client dcr_anything, so the identifier is not a substitute",
		},
		{
			name: "an administrator display name on a self-registered client",
			mutate: func(c *Client) {
				c.ShowDisplayName = true
				c.DisplayName = "Acme Payroll"
			},
			wantName:       "Acme Payroll",
			wantUnverified: false,
			why: "a human reviewed the client and named it, so the name is no longer self-asserted " +
				"and the notice drops with it",
		},
		{
			name: "display name enabled but empty on a self-registered client",
			mutate: func(c *Client) {
				c.ShowDisplayName = true
				c.DisplayName = ""
			},
			wantName:       "Payroll Portal",
			wantUnverified: true,
			why:            "an empty display name does not consume the precedence",
		},
		{
			name: "a display name that is not shown on a self-registered client",
			mutate: func(c *Client) {
				c.ShowDisplayName = false
				c.DisplayName = "Acme Payroll"
			},
			wantName:       "Payroll Portal",
			wantUnverified: true,
			why:            "the visibility toggle gates the administrator's name, not the field alone",
		},
		{
			name: "show description enabled on a self-registered client",
			mutate: func(c *Client) {
				c.ShowDescription = true
			},
			wantName:       "Payroll Portal",
			wantUnverified: true,
			why: "the name does not read ShowDescription. DescriptionForUsers suppresses the " +
				"separate description line instead, so the same string is not printed twice",
		},
		{
			name: "an ordinary client with nothing configured",
			mutate: func(c *Client) {
				c.CreatedViaDCR = false
				c.Description = ""
				c.ClientIdentifier = "my-client"
			},
			wantName:       "my-client",
			wantUnverified: false,
			why:            "today's behaviour, unchanged, and nothing on the page to warn about",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := base()
			tt.mutate(client)

			name, unverified := client.NameForUsers()

			assert.Equal(t, tt.wantName, name, tt.why)
			assert.Equal(t, tt.wantUnverified, unverified, tt.why)
		})
	}
}

// TestClient_DescriptionForUsers holds the description line to the two things that suppress it:
// an administrator who did not choose to show it, and a name that already is the description.
func TestClient_DescriptionForUsers(t *testing.T) {
	tests := []struct {
		name   string
		client Client
		want   string
	}{
		{"shown", Client{ClientIdentifier: "my-client", Description: "Orders and invoices", ShowDescription: true}, "Orders and invoices"},
		{"not shown", Client{ClientIdentifier: "my-client", Description: "Team notes"}, ""},
		{"shown but empty", Client{ClientIdentifier: "my-client", ShowDescription: true}, ""},
		{"shown, and the unverified name already", Client{ClientIdentifier: "dcr_a3f9e1b2", Description: "Payroll Portal",
			CreatedViaDCR: true, ShowDescription: true}, ""},
		{"shown beside an administrator's name for a self-registered client", Client{ClientIdentifier: "dcr_a3f9e1b2",
			Description: "Payroll Portal", CreatedViaDCR: true, ShowDescription: true, ShowDisplayName: true,
			DisplayName: "Acme Payroll"}, "Payroll Portal"},
		{"multiline with mixed breaks shown", Client{ClientIdentifier: "my-client",
			Description: "Line 1\n\nLine 2\r\nLine 3\rLine 4", ShowDescription: true},
			"Line 1\n\nLine 2\r\nLine 3\rLine 4"},
		{"multiline with outer blank lines hidden when unverified self-registered name", Client{
			ClientIdentifier: "dcr_a3f9e1b2", Description: "\n\nSelf\r\nRegistered\rApp\n\n",
			CreatedViaDCR: true, ShowDescription: true}, ""},
		{"multiline with outer blank lines shown beside admin display name on self-registered client", Client{
			ClientIdentifier: "dcr_a3f9e1b2", Description: "\n\nSelf\r\nRegistered\rApp\n\n",
			CreatedViaDCR: true, ShowDescription: true, ShowDisplayName: true, DisplayName: "Acme Payroll"},
			"\n\nSelf\r\nRegistered\rApp\n\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.client.DescriptionForUsers())
		})
	}
}

// TestClient_IsRefreshIssuingFlowEnabled holds a refresh token to the switch of the flow that minted
// it (#250): the password grant's, resolved against the global setting, for one it issued, and the
// authorization code flow's otherwise, whatever the other switch says.
func TestClient_IsRefreshIssuingFlowEnabled(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name   string
		client Client
		isROPC bool
		global bool
		want   bool
	}{
		{"a code flow token, the code flow on", Client{AuthorizationCodeEnabled: true, ResourceOwnerPasswordCredentialsEnabled: &off}, false, false, true},
		{"a code flow token, the code flow off", Client{ResourceOwnerPasswordCredentialsEnabled: &on}, false, true, false},
		{"a password grant token, inheriting a global on", Client{}, true, true, true},
		{"a password grant token, inheriting a global off", Client{AuthorizationCodeEnabled: true}, true, false, false},
		{"a password grant token, switched on for the client", Client{ResourceOwnerPasswordCredentialsEnabled: &on}, true, false, true},
		{"a password grant token, switched off for the client", Client{AuthorizationCodeEnabled: true, ResourceOwnerPasswordCredentialsEnabled: &off}, true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.client.IsRefreshIssuingFlowEnabled(tt.isROPC, tt.global))
		})
	}
}

// TestRemembersConsent holds the one rule every place a stored consent may stand in for the
// consent screen asks (#711 decisions 1, 2 and 4): a confidential client always remembers a
// user's earlier approval, whatever its row holds, and a public client only when an administrator
// turned Remember consent on for it.
func TestRemembersConsent(t *testing.T) {
	cases := []struct {
		isPublic bool
		stored   bool
		want     bool
	}{
		{isPublic: false, stored: true, want: true},
		{isPublic: false, stored: false, want: true},
		{isPublic: true, stored: true, want: true},
		{isPublic: true, stored: false, want: false},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("public %v, stored %v", c.isPublic, c.stored), func(t *testing.T) {
			client := &Client{IsPublic: c.isPublic, RememberConsent: c.stored}
			if got := client.RemembersConsent(); got != c.want {
				t.Errorf("RemembersConsent() = %v, want %v", got, c.want)
			}
		})
	}
}

// TestClient_HasBrowserSignIn holds the one definition of whether a client has a browser sign-in
// (#909 decision 3): its authorization code flow is on, or its implicit flow is on by its own
// setting or the global one. Other flows and registered redirect URIs do not change the answer.
func TestClient_HasBrowserSignIn(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name           string
		client         Client
		globalImplicit bool
		want           bool
	}{
		{
			name:           "both flows off, implicit inherits global off",
			client:         Client{AuthorizationCodeEnabled: false, ImplicitGrantEnabled: nil},
			globalImplicit: false,
			want:           false,
		},
		{
			name:           "auth code off, implicit inherits global on",
			client:         Client{AuthorizationCodeEnabled: false, ImplicitGrantEnabled: nil},
			globalImplicit: true,
			want:           true,
		},
		{
			name:           "auth code off, implicit explicitly off, global off",
			client:         Client{AuthorizationCodeEnabled: false, ImplicitGrantEnabled: &off},
			globalImplicit: false,
			want:           false,
		},
		{
			name:           "auth code off, implicit explicitly off overrides global on",
			client:         Client{AuthorizationCodeEnabled: false, ImplicitGrantEnabled: &off},
			globalImplicit: true,
			want:           false,
		},
		{
			name:           "auth code off, implicit explicitly on overrides global off",
			client:         Client{AuthorizationCodeEnabled: false, ImplicitGrantEnabled: &on},
			globalImplicit: false,
			want:           true,
		},
		{
			name:           "auth code off, implicit explicitly on, global on",
			client:         Client{AuthorizationCodeEnabled: false, ImplicitGrantEnabled: &on},
			globalImplicit: true,
			want:           true,
		},
		{
			name:           "auth code on, implicit inherits global off",
			client:         Client{AuthorizationCodeEnabled: true, ImplicitGrantEnabled: nil},
			globalImplicit: false,
			want:           true,
		},
		{
			name:           "auth code on, implicit inherits global on",
			client:         Client{AuthorizationCodeEnabled: true, ImplicitGrantEnabled: nil},
			globalImplicit: true,
			want:           true,
		},
		{
			name:           "auth code on, implicit explicitly off, global off",
			client:         Client{AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &off},
			globalImplicit: false,
			want:           true,
		},
		{
			name:           "auth code on, implicit explicitly off, global on",
			client:         Client{AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &off},
			globalImplicit: true,
			want:           true,
		},
		{
			name:           "auth code on, implicit explicitly on, global off",
			client:         Client{AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &on},
			globalImplicit: false,
			want:           true,
		},
		{
			name:           "auth code on, implicit explicitly on, global on",
			client:         Client{AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &on},
			globalImplicit: true,
			want:           true,
		},
		{
			name: "non-browser flows and a redirect URI do not grant a browser sign-in",
			client: Client{
				AuthorizationCodeEnabled:                false,
				ImplicitGrantEnabled:                    &off,
				ClientCredentialsEnabled:                true,
				ResourceOwnerPasswordCredentialsEnabled: &on,
				RedirectURIs:                            []RedirectURI{{URI: "https://app.example/callback"}},
			},
			globalImplicit: true,
			want:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.client.HasBrowserSignIn(tt.globalImplicit))
		})
	}
}

// TestClient_OfflineIdleTimeoutInSeconds holds the one rule for a client's effective offline
// refresh token idle timeout (#911): the client's own value wins when above 0, and 0 (or below)
// uses the global setting. The client's maximum lifetime field does not affect the idle timeout.
func TestClient_OfflineIdleTimeoutInSeconds(t *testing.T) {
	tests := []struct {
		name   string
		client Client
		global int
		want   int
	}{
		{
			name:   "client override shorter than global wins",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 604800, RefreshTokenOfflineMaxLifetimeInSeconds: 0},
			global: 2592000,
			want:   604800,
		},
		{
			name:   "client override longer than global wins",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 5184000, RefreshTokenOfflineMaxLifetimeInSeconds: 31536000},
			global: 2592000,
			want:   5184000,
		},
		{
			name:   "client override of 1 second wins over global",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 1},
			global: 2592000,
			want:   1,
		},
		{
			name:   "client zero inherits global setting",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 0, RefreshTokenOfflineMaxLifetimeInSeconds: 86400},
			global: 2592000,
			want:   2592000,
		},
		{
			name:   "client negative value falls back to global setting",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: -1},
			global: 2592000,
			want:   2592000,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.client.OfflineIdleTimeoutInSeconds(tt.global))
		})
	}
}

// TestClient_OfflineMaxLifetimeInSeconds holds the one rule for a client's effective offline
// refresh token maximum lifetime (#911): the client's own value wins when above 0, and 0 (or below)
// uses the global setting. The client's idle timeout field does not affect the maximum lifetime.
func TestClient_OfflineMaxLifetimeInSeconds(t *testing.T) {
	tests := []struct {
		name   string
		client Client
		global int
		want   int
	}{
		{
			name:   "client override shorter than global wins",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 0, RefreshTokenOfflineMaxLifetimeInSeconds: 86400},
			global: 31536000,
			want:   86400,
		},
		{
			name:   "client override longer than global wins",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 604800, RefreshTokenOfflineMaxLifetimeInSeconds: 63072000},
			global: 31536000,
			want:   63072000,
		},
		{
			name:   "client override of 1 second wins over global",
			client: Client{RefreshTokenOfflineMaxLifetimeInSeconds: 1},
			global: 31536000,
			want:   1,
		},
		{
			name:   "client zero inherits global setting",
			client: Client{RefreshTokenOfflineIdleTimeoutInSeconds: 604800, RefreshTokenOfflineMaxLifetimeInSeconds: 0},
			global: 31536000,
			want:   31536000,
		},
		{
			name:   "client negative value falls back to global setting",
			client: Client{RefreshTokenOfflineMaxLifetimeInSeconds: -1},
			global: 31536000,
			want:   31536000,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.client.OfflineMaxLifetimeInSeconds(tt.global))
		})
	}
}
