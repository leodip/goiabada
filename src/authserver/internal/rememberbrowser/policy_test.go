package rememberbrowser

import (
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var fixedNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func baseSettings() *record.Settings {
	return &record.Settings{
		RememberBrowserEnabled:           true,
		RememberBrowserLifetimeDays:      30,
		SignInMethodsLevel1:              `["pwd"]`,
		SignInMethodsLevel2:              `["otp"]`,
		UserSessionIdleTimeoutInSeconds:  3600,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedIn:                     record.KeepSignedInAsk,
		KeepSignedInIdleTimeoutInSeconds: 7 * 86400,
		KeepSignedInMaxLifetimeInSeconds: 30 * 86400,
	}
}

func baseClient() *record.Client {
	return &record.Client{
		ID:                       10,
		ClientIdentifier:         "app-client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
}

func baseAdminConsoleClient() *record.Client {
	return &record.Client{
		ID:                       1,
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
}

func baseUser() *record.User {
	return &record.User{
		ID:                     42,
		Enabled:                true,
		Subject:                "user-sub-42",
		OTPEnabled:             true,
		OTPSecretEncrypted:     []byte("sealed-totp-secret"),
		OTPConsecutiveFailures: 0,
		AuthStateGeneration:    5,
		Level2Generation:       3,
	}
}

func baseAdminUser() *record.User {
	u := baseUser()
	u.Permissions = []record.Permission{
		{PermissionIdentifier: builtin.ManagePermissionIdentifier},
	}
	return u
}

func baseAuthorizedRequest(client *record.Client) ceremony.Request {
	req := ceremony.Request{
		CeremonyID:             "ceremony-1",
		ClientID:               client.ClientIdentifier,
		RedirectURI:            "https://rp.example/cb",
		ResponseType:           "code",
		ResponseMode:           "query",
		RequestedScope:         "openid profile",
		RememberBrowserMaxDays: 30,
	}
	req.SetTargetACRLevel(client.DefaultACRLevel)
	return req
}

func baseOfferInput() EvaluationInput {
	settings := baseSettings()
	client := baseClient()
	user := baseUser()
	req := baseAuthorizedRequest(client)
	ac := ceremony.NewAuthContext(req)
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, fixedNow.Add(-5*time.Minute))
	ac.AuthState = ceremony.AuthStateLevel2OTP

	return EvaluationInput{
		Purpose:      PurposeOffer,
		Now:          fixedNow,
		CookieSecure: true,
		Settings:     settings,
		Client:       client,
		AuthContext:  ac,
		User:         user,
		Methods:      DefaultMethodAcceptance(),
	}
}

func baseCreateInput() EvaluationInput {
	in := baseOfferInput()
	in.Purpose = PurposeCreate
	in.OptIn = true
	in.SecondFactorProof = SecondFactorProofEnrolledTOTP
	in.SecondFactorVerifiedAt = fixedNow.Add(-1 * time.Minute)
	return in
}

func baseNewSkipInput() EvaluationInput {
	settings := baseSettings()
	client := baseClient()
	user := baseUser()
	req := baseAuthorizedRequest(client)
	ac := ceremony.NewAuthContext(req)
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, fixedNow.Add(-2*time.Minute))
	ac.AuthState = ceremony.AuthStateRequiresLevel2

	return EvaluationInput{
		Purpose:      PurposeNewSkip,
		Now:          fixedNow,
		CookieSecure: true,
		Settings:     settings,
		Client:       client,
		AuthContext:  ac,
		User:         user,
		Methods:      DefaultMethodAcceptance(),
		Entry: EntryEvidence{
			Present: true,
			Valid:   true,
			UserID:  user.ID,
		},
	}
}

func baseReuseSession(user *record.User) *record.UserSession {
	return &record.UserSession{
		ID:                  99,
		SessionIdentifier:   "sess-99",
		UserID:              user.ID,
		Started:             fixedNow.Add(-2 * time.Hour),
		LastAccessed:        fixedNow.Add(-5 * time.Minute),
		AuthTime:            fixedNow.Add(-2 * time.Hour),
		Level1AuthTime:      fixedNow.Add(-2 * time.Hour),
		ACRLevel:            record.ACRLevel2Optional,
		AuthMethods:         oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
}

func baseReuseInput() EvaluationInput {
	settings := baseSettings()
	client := baseClient()
	user := baseUser()
	session := baseReuseSession(user)
	req := baseAuthorizedRequest(client)
	ac := ceremony.NewAuthContext(req)
	ac.AdoptSession(session)
	ac.AuthState = ceremony.AuthStateLevel1ExistingSession

	return EvaluationInput{
		Purpose:      PurposeReuse,
		Now:          fixedNow,
		CookieSecure: true,
		Settings:     settings,
		Client:       client,
		AuthContext:  ac,
		User:         user,
		Session:      session,
		Methods:      DefaultMethodAcceptance(),
		Entry: EntryEvidence{
			Present:               true,
			Valid:                 true,
			UserID:                user.ID,
			MatchesSessionBinding: true,
		},
	}
}

func baseIssueBoundSkipInput() EvaluationInput {
	settings := baseSettings()
	client := baseClient()
	user := baseUser()
	req := baseAuthorizedRequest(client)
	// Password verified 45 minutes ago (beyond the 30-minute pre-bind cap) while the bound
	// session and remembered-browser entry remain valid through legal acceptance or consent.
	pwdAt := fixedNow.Add(-45 * time.Minute)
	session := &record.UserSession{
		ID:                            101,
		SessionIdentifier:             "sess-bound-101",
		UserID:                        user.ID,
		Started:                       pwdAt,
		LastAccessed:                  fixedNow.Add(-2 * time.Minute),
		AuthTime:                      pwdAt,
		Level1AuthTime:                pwdAt,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Valid: true},
	}

	ac := ceremony.NewAuthContext(req)
	ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdAt)
	ac.ACRLevel = record.ACRLevel2Optional
	ac.AuthMethods = session.AuthMethods
	ac.AuthenticatedAt = &pwdAt
	ac.RememberBrowserSpent = true
	bound, ok := ac.NewRememberBrowserBoundSkip(session)
	if !ok {
		panic("baseIssueBoundSkipInput failed to construct bound skip snapshot")
	}
	ac.RememberBrowserBoundSkip = bound
	ac.AuthState = ceremony.AuthStateReadyToIssueCode

	return EvaluationInput{
		Purpose:      PurposeIssueBoundSkip,
		Now:          fixedNow,
		CookieSecure: true,
		Settings:     settings,
		Client:       client,
		AuthContext:  ac,
		User:         user,
		Session:      session,
		Methods:      DefaultMethodAcceptance(),
		Entry: EntryEvidence{
			Present:               true,
			Valid:                 true,
			UserID:                user.ID,
			MatchesSessionBinding: true,
		},
	}
}

func TestFreezeMaxDays(t *testing.T) {
	t.Parallel()

	baseInput := func() AuthorizationCeilingInput {
		settings := baseSettings()
		client := baseClient()
		req := baseAuthorizedRequest(client)
		req.RememberBrowserMaxDays = 0
		return AuthorizationCeilingInput{
			CookieSecure: true,
			Settings:     settings,
			Client:       client,
			Request:      req,
			Methods:      DefaultMethodAcceptance(),
		}
	}

	testCases := []struct {
		name   string
		mutate func(*AuthorizationCeilingInput)
		want   Decision
	}{
		{
			name: "eligible optional authorization code request freezes configured lifetime",
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "lower boundary 1 day",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.RememberBrowserLifetimeDays = 1
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 1},
		},
		{
			name: "upper boundary 90 days",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.RememberBrowserLifetimeDays = 90
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 90},
		},
		{
			name: "admin console client allowed when opted in",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client = baseAdminConsoleClient()
				in.Request = baseAuthorizedRequest(in.Client)
				in.Request.RememberBrowserMaxDays = 0
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "code flow without openid scope still eligible",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.RequestedScope = "api:read"
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "code flow with fragment response_mode still eligible",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseMode = "fragment"
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "code flow with form_post response_mode still eligible",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseMode = "form_post"
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "prompt=consent alone allowed",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.Prompt = "consent"
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "prompt=none freezes positive ceiling so silent reuse can succeed",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.Prompt = "none"
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "deployment methods without password at level 1 deny ceiling",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.SignInMethodsLevel1 = `[]`
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "deployment methods without TOTP at level 2 deny ceiling",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.SignInMethodsLevel2 = `[]`
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "malformed stored level 1 sign-in methods deny ceiling",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.SignInMethodsLevel1 = `{bad`
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "invalid extra entry ignored when valid password and TOTP remain usable",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.SignInMethodsLevel1 = `["unknown","pwd"]`
				in.Settings.SignInMethodsLevel2 = `["otp","recovery_code"]`
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "synthetic registry with password and TOTP alongside other methods allows ceiling",
			mutate: func(in *AuthorizationCeilingInput) {
				reg := syntheticRememberBrowserRegistry(t, false)
				in.Registry = reg
				in.Settings.SignInMethodsLevel1 = `["passkey","pwd"]`
				in.Settings.SignInMethodsLevel2 = `["webauthn","otp"]`
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "synthetic registry accepting only passkey at level 1 denies ceiling",
			mutate: func(in *AuthorizationCeilingInput) {
				reg := syntheticRememberBrowserRegistry(t, false)
				in.Registry = reg
				in.Settings.SignInMethodsLevel1 = `["passkey"]`
				in.Settings.SignInMethodsLevel2 = `["otp"]`
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "synthetic registry accepting only webauthn at level 2 denies ceiling",
			mutate: func(in *AuthorizationCeilingInput) {
				reg := syntheticRememberBrowserRegistry(t, false)
				in.Registry = reg
				in.Settings.SignInMethodsLevel1 = `["pwd"]`
				in.Settings.SignInMethodsLevel2 = `["webauthn"]`
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "synthetic TOTP needing email delivery denied when SMTP is off",
			mutate: func(in *AuthorizationCeilingInput) {
				reg := syntheticRememberBrowserRegistry(t, true)
				in.Registry = reg
				in.Settings.SMTPEnabled = false
				in.Settings.SignInMethodsLevel1 = `["pwd"]`
				in.Settings.SignInMethodsLevel2 = `["otp","webauthn"]`
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "synthetic TOTP needing email delivery allowed when SMTP is on",
			mutate: func(in *AuthorizationCeilingInput) {
				reg := syntheticRememberBrowserRegistry(t, true)
				in.Registry = reg
				in.Settings.SMTPEnabled = true
				in.Settings.SignInMethodsLevel1 = `["pwd"]`
				in.Settings.SignInMethodsLevel2 = `["otp","webauthn"]`
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "acr_values level1 raised to optional client floor adds no veto",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:goiabada:level1"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "acr_values unknown URN ignored and adds no veto",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:example:custom"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "acr_values malformed list treated as absent adds no veto",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "  urn:goiabada:level2_optional  "
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "HTTP deployment (CookieSecure=false) denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.CookieSecure = false
			},
			want: Decision{Allowed: false, Reason: ReasonInsecureTransport, LifetimeDays: 0},
		},
		{
			name: "nil settings denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings = nil
			},
			want: Decision{Allowed: false, Reason: ReasonDeploymentDisabled, LifetimeDays: 0},
		},
		{
			name: "global switch disabled denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.RememberBrowserEnabled = false
			},
			want: Decision{Allowed: false, Reason: ReasonDeploymentDisabled, LifetimeDays: 0},
		},
		{
			name: "stored lifetime 0 denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.RememberBrowserLifetimeDays = 0
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidLifetime, LifetimeDays: 0},
		},
		{
			name: "stored lifetime negative denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.RememberBrowserLifetimeDays = -7
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidLifetime, LifetimeDays: 0},
		},
		{
			name: "stored lifetime 91 denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Settings.RememberBrowserLifetimeDays = 91
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidLifetime, LifetimeDays: 0},
		},
		{
			name: "nil client denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client = nil
			},
			want: Decision{Allowed: false, Reason: ReasonClientDisabled, LifetimeDays: 0},
		},
		{
			name: "disabled client denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client.Enabled = false
			},
			want: Decision{Allowed: false, Reason: ReasonClientDisabled, LifetimeDays: 0},
		},
		{
			name: "client identifier mismatch denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ClientID = "other-client"
			},
			want: Decision{Allowed: false, Reason: ReasonClientMismatch, LifetimeDays: 0},
		},
		{
			name: "authorization code flow disabled denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client.AuthorizationCodeEnabled = false
			},
			want: Decision{Allowed: false, Reason: ReasonAuthorizationCodeDisabled, LifetimeDays: 0},
		},
		{
			name: "client allowRememberedBrowser false denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client.AllowRememberedBrowser = false
			},
			want: Decision{Allowed: false, Reason: ReasonClientDisallowed, LifetimeDays: 0},
		},
		{
			name: "deployment password disallowed denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Methods.DeploymentAcceptsPassword = false
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "deployment TOTP disallowed denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Methods.DeploymentAcceptsTOTP = false
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "client password disallowed denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Methods.ClientAcceptsPassword = false
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "client TOTP disallowed denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Methods.ClientAcceptsTOTP = false
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "forced step-up denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.ForcedStepUp = true
			},
			want: Decision{Allowed: false, Reason: ReasonForcedStepUp, LifetimeDays: 0},
		},
		{
			name: "deferred error denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ParkDeferredError("invalid_scope", "bad scope")
			},
			want: Decision{Allowed: false, Reason: ReasonDeferredError, LifetimeDays: 0},
		},
		{
			name: "implicit token response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "token"
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "implicit id_token response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "id_token"
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "implicit id_token token response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "id_token token"
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "hybrid code id_token response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "code id_token"
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "unrecognised code foo response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "code foo"
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "repeated code code response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "code code"
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "trailing space in response_type denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ResponseType = "code "
			},
			want: Decision{Allowed: false, Reason: ReasonResponseTypeNotCodeOnly, LifetimeDays: 0},
		},
		{
			name: "missing target snapshot denies without falling back",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.TargetACRLevel = ""
			},
			want: Decision{Allowed: false, Reason: ReasonTargetSnapshotInvalid, LifetimeDays: 0},
		},
		{
			name: "invalid target snapshot denies without falling back",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.TargetACRLevel = "urn:example:unknown"
			},
			want: Decision{Allowed: false, Reason: ReasonTargetSnapshotInvalid, LifetimeDays: 0},
		},
		{
			name: "level1 client default and target denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client.DefaultACRLevel = record.ACRLevel1
				in.Request.SetTargetACRLevel(record.ACRLevel1)
			},
			want: Decision{Allowed: false, Reason: ReasonTargetNotOptional, LifetimeDays: 0},
		},
		{
			name: "mandatory client default and target denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client.DefaultACRLevel = record.ACRLevel2Mandatory
				in.Request.SetTargetACRLevel(record.ACRLevel2Mandatory)
			},
			want: Decision{Allowed: false, Reason: ReasonTargetNotOptional, LifetimeDays: 0},
		},
		{
			name: "level1 client default with acr_values level2_optional denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Client.DefaultACRLevel = record.ACRLevel1
				in.Request.ACRValuesFromAuthorizeRequest = "urn:goiabada:level2_optional"
				in.Request.SetTargetACRLevel(record.ACRLevel1)
			},
			want: Decision{Allowed: false, Reason: ReasonClientDefaultNotOptional, LifetimeDays: 0},
		},
		{
			name: "level2_optional client default with acr_values level2_mandatory denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:goiabada:level2_mandatory"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: false, Reason: ReasonTargetNotOptional, LifetimeDays: 0},
		},
		{
			name: "explicit level2_optional in acr_values vetoes",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:goiabada:level2_optional"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: false, Reason: ReasonExplicitLevel2Requested, LifetimeDays: 0},
		},
		{
			name: "explicit level2_optional after level1 vetoes",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:goiabada:level1 urn:goiabada:level2_optional"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: false, Reason: ReasonExplicitLevel2Requested, LifetimeDays: 0},
		},
		{
			name: "explicit level2_mandatory after level1 vetoes",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:goiabada:level1 urn:goiabada:level2_mandatory"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: false, Reason: ReasonExplicitLevel2Requested, LifetimeDays: 0},
		},
		{
			name: "explicit level2_optional after unknown URN vetoes",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.ACRValuesFromAuthorizeRequest = "urn:example:unknown urn:goiabada:level2_optional"
				in.Request.SetTargetACRLevel(in.Client.DefaultACRLevel)
			},
			want: Decision{Allowed: false, Reason: ReasonExplicitLevel2Requested, LifetimeDays: 0},
		},
		{
			name: "prompt=login denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.Prompt = "login"
			},
			want: Decision{Allowed: false, Reason: ReasonPromptLogin, LifetimeDays: 0},
		},
		{
			name: "prompt=login consent denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.Prompt = "login consent"
			},
			want: Decision{Allowed: false, Reason: ReasonPromptLogin, LifetimeDays: 0},
		},
		{
			name: "prompt=consent login denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.Prompt = "consent login"
			},
			want: Decision{Allowed: false, Reason: ReasonPromptLogin, LifetimeDays: 0},
		},
		{
			name: "max_age=0 denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.MaxAge = "0"
			},
			want: Decision{Allowed: false, Reason: ReasonMaxAgeRequested, LifetimeDays: 0},
		},
		{
			name: "max_age=300 denies",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.MaxAge = "300"
			},
			want: Decision{Allowed: false, Reason: ReasonMaxAgeRequested, LifetimeDays: 0},
		},
		{
			name: "malformed non-empty max_age fails closed",
			mutate: func(in *AuthorizationCeilingInput) {
				in.Request.MaxAge = "not-a-number"
			},
			want: Decision{Allowed: false, Reason: ReasonMaxAgeRequested, LifetimeDays: 0},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := baseInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			got := FreezeMaxDays(in)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestEvaluate_PositiveAndCrossCuttingRules(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		build        func() EvaluationInput
		precondition func(t *testing.T, in EvaluationInput)
		want         Decision
	}{
		// Positive cases across all four purposes, ordinary and administrator users, so an
		// always-deny rule fails.
		{
			name:  "Offer allowed for ordinary user",
			build: baseOfferInput,
			want:  Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "Offer allowed for administrator user on opted-in admin console",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User = baseAdminUser()
				in.Client = baseAdminConsoleClient()
				req := baseAuthorizedRequest(in.Client)
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name:  "Create allowed for ordinary user",
			build: baseCreateInput,
			want:  Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "Create allowed for administrator user",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.User = baseAdminUser()
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name:  "NewSkip allowed for ordinary user without OptIn",
			build: baseNewSkipInput,
			want:  Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "NewSkip allowed for administrator user at level1_password_completed",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.User = baseAdminUser()
				in.AuthContext.AuthState = ceremony.AuthStateLevel1Completed
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name:  "Reuse allowed for ordinary user",
			build: baseReuseInput,
			want:  Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "Reuse allowed for administrator user under prompt=none before AdoptSession",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.User = baseAdminUser()
				in.Session = baseReuseSession(in.User)
				req := baseAuthorizedRequest(in.Client)
				req.Prompt = "none"
				in.AuthContext = ceremony.NewAuthContext(req)
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "Offer allowed at exact 30-minute password proof boundary",
			build: func() EvaluationInput {
				in := baseOfferInput()
				atLimit := fixedNow.Add(-ceremony.Level1ProofMaxAge)
				in.AuthContext.Level1VerifiedAt = &atLimit
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "Create allowed when TOTP verified at exact password timestamp",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.SecondFactorVerifiedAt = *in.AuthContext.Level1VerifiedAt
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "Offer allowed with prompt=consent",
			build: func() EvaluationInput {
				in := baseOfferInput()
				req := in.AuthContext.Request()
				req.Prompt = "consent"
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		},
		{
			name: "Reuse allowed when session is kept under KeepSignedInAsk within kept lifetimes",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.KeepSignedIn = true
				in.Session.Started = fixedNow.Add(-10 * 24 * time.Hour)
				in.Session.LastAccessed = fixedNow.Add(-2 * 24 * time.Hour)
				in.Session.AuthTime = in.Session.Started
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "Reuse allowed when adopted auth_time differs below microsecond precision",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthTime = in.Session.AuthTime.Add(500 * time.Nanosecond)
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},

		// In-flight changes in both directions (decision 6).
		{
			name: "in-flight shortening caps Offer duration to current lifetime",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.Settings.RememberBrowserLifetimeDays = 14
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 14},
		},
		{
			name: "in-flight shortening caps Create duration to current lifetime",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.Settings.RememberBrowserLifetimeDays = 7
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 7},
		},
		{
			name: "in-flight lengthening cannot exceed frozen ceiling on Offer",
			build: func() EvaluationInput {
				in := baseOfferInput()
				req := in.AuthContext.Request()
				req.RememberBrowserMaxDays = 14
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				in.Settings.RememberBrowserLifetimeDays = 60
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 14},
		},
		{
			name: "in-flight lengthening cannot exceed frozen ceiling on Create",
			build: func() EvaluationInput {
				in := baseCreateInput()
				req := in.AuthContext.Request()
				req.RememberBrowserMaxDays = 10
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				in.Settings.RememberBrowserLifetimeDays = 90
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 10},
		},
		{
			name: "in-flight enable cannot open a request frozen at 0 (Offer)",
			build: func() EvaluationInput {
				in := baseOfferInput()
				req := in.AuthContext.Request()
				req.RememberBrowserMaxDays = 0
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonNotAllowedAtAuthorization, LifetimeDays: 0},
		},
		{
			name: "in-flight enable cannot open a request frozen at 0 (Reuse)",
			build: func() EvaluationInput {
				in := baseReuseInput()
				req := in.AuthContext.Request()
				req.RememberBrowserMaxDays = 0
				ac := ceremony.NewAuthContext(req)
				ac.AdoptSession(in.Session)
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonNotAllowedAtAuthorization, LifetimeDays: 0},
		},
		{
			name: "corrupted frozen ceiling above 90 denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				req := in.AuthContext.Request()
				req.RememberBrowserMaxDays = 91
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidFrozenMaxDays, LifetimeDays: 0},
		},
		{
			name: "corrupted negative frozen ceiling denies",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				req := in.AuthContext.Request()
				req.RememberBrowserMaxDays = -5
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-2*time.Minute))
				ac.AuthState = ceremony.AuthStateRequiresLevel2
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonNotAllowedAtAuthorization, LifetimeDays: 0},
		},
		{
			name: "in-flight global disable suppresses an eligible request",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.Settings.RememberBrowserEnabled = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonDeploymentDisabled, LifetimeDays: 0},
		},
		{
			name: "in-flight client opt-out suppresses an eligible request",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Client.AllowRememberedBrowser = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonClientDisallowed, LifetimeDays: 0},
		},
		{
			name: "in-flight client default raised to mandatory suppresses exception without retargeting ceremony",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.Client.DefaultACRLevel = record.ACRLevel2Mandatory
				return in
			},
			precondition: func(t *testing.T, in EvaluationInput) {
				require.Equal(t, record.ACRLevel2Optional, in.AuthContext.GetTargetACRLevel(in.Client.DefaultACRLevel),
					"ceremony keeps its frozen target ACR (#240)")
			},
			want: Decision{Allowed: false, Reason: ReasonClientDefaultNotOptional, LifetimeDays: 0},
		},
		{
			name: "in-flight client default lowered to level1 suppresses exception without retargeting ceremony",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.Client.DefaultACRLevel = record.ACRLevel1
				return in
			},
			precondition: func(t *testing.T, in EvaluationInput) {
				require.Equal(t, record.ACRLevel2Optional, in.AuthContext.GetTargetACRLevel(in.Client.DefaultACRLevel))
			},
			want: Decision{Allowed: false, Reason: ReasonClientDefaultNotOptional, LifetimeDays: 0},
		},
		{
			name: "missing target snapshot denies even when GetTargetACRLevel falls back to optional",
			build: func() EvaluationInput {
				in := baseOfferInput()
				req := in.AuthContext.Request()
				req.TargetACRLevel = ""
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			precondition: func(t *testing.T, in EvaluationInput) {
				require.Equal(t, record.ACRLevel2Optional, in.AuthContext.GetTargetACRLevel(in.Client.DefaultACRLevel))
			},
			want: Decision{Allowed: false, Reason: ReasonTargetSnapshotInvalid, LifetimeDays: 0},
		},
		{
			name: "invalid target snapshot denies even when GetTargetACRLevel falls back to optional",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				req := in.AuthContext.Request()
				req.TargetACRLevel = "urn:goiabada:removed_level"
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-2*time.Minute))
				ac.AuthState = ceremony.AuthStateRequiresLevel2
				in.AuthContext = ac
				return in
			},
			precondition: func(t *testing.T, in EvaluationInput) {
				require.Equal(t, record.ACRLevel2Optional, in.AuthContext.GetTargetACRLevel(in.Client.DefaultACRLevel))
			},
			want: Decision{Allowed: false, Reason: ReasonTargetSnapshotInvalid, LifetimeDays: 0},
		},

		// Purpose and invocation validation.
		{
			name: "zero purpose denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.Purpose = Purpose(0)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonUnknownPurpose, LifetimeDays: 0},
		},
		{
			name: "unknown positive purpose denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.Purpose = Purpose(99)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonUnknownPurpose, LifetimeDays: 0},
		},
		{
			name: "zero time denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.Now = time.Time{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonMissingTime, LifetimeDays: 0},
		},
		{
			name: "nil AuthContext denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonMissingAuthContext, LifetimeDays: 0},
		},

		// prompt=none rules (decision 7): only Reuse is allowed.
		{
			name: "prompt=none denies Offer",
			build: func() EvaluationInput {
				in := baseOfferInput()
				req := in.AuthContext.Request()
				req.Prompt = "none"
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPromptNone, LifetimeDays: 0},
		},
		{
			name: "prompt=none denies Create",
			build: func() EvaluationInput {
				in := baseCreateInput()
				req := in.AuthContext.Request()
				req.Prompt = "none"
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-5*time.Minute))
				ac.AuthState = ceremony.AuthStateLevel2OTP
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPromptNone, LifetimeDays: 0},
		},
		{
			name: "prompt=none denies NewSkip",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				req := in.AuthContext.Request()
				req.Prompt = "none"
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, fixedNow.Add(-2*time.Minute))
				ac.AuthState = ceremony.AuthStateRequiresLevel2
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPromptNone, LifetimeDays: 0},
		},

		// Account and usable enrolled TOTP checks (decision 8).
		{
			name: "nil user denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonUserMissing, LifetimeDays: 0},
		},
		{
			name: "disabled user denies",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.User.Enabled = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonUserDisabled, LifetimeDays: 0},
		},
		{
			name: "id_token_hint subject mismatch denies",
			build: func() EvaluationInput {
				in := baseReuseInput()
				req := in.AuthContext.Request()
				req.IDTokenHintSub = "someone-else"
				ac := ceremony.NewAuthContext(req)
				ac.AdoptSession(in.Session)
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonIDTokenHintMismatch, LifetimeDays: 0},
		},
		{
			name: "OTP not enabled denies (leaves ordinary optional password-only sign-in in charge)",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User.OTPEnabled = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPNotEnabled, LifetimeDays: 0},
		},
		{
			name: "absent OTP secret denies even when OTPEnabled is true",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.User.OTPSecretEncrypted = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPSecretMissing, LifetimeDays: 0},
		},
		{
			name: "enabled-but-locked OTP authenticator denies via OTPAuthenticatorDisabled",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
				return in
			},
			precondition: func(t *testing.T, in EvaluationInput) {
				require.True(t, in.User.OTPAuthenticatorDisabled())
			},
			want: Decision{Allowed: false, Reason: ReasonOTPAuthenticatorDisabled, LifetimeDays: 0},
		},
		{
			name: "OTP setup required flag denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.OTPSetupRequired = true
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPSetupRequired, LifetimeDays: 0},
		},
		{
			name: "ceremony carrying pending enrollment OTPKeyURL denies",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.OTPKeyURL = "otpauth://totp/goiabada:ada@example.com?secret=JBSWY3DPEHPK3PXP"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPSetupRequired, LifetimeDays: 0},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := tc.build()
			if tc.precondition != nil {
				tc.precondition(t, in)
			}
			got := Evaluate(in)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestEvaluate_PurposeSpecificEvidence(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		build func() EvaluationInput
		want  Decision
	}{
		// Offer proof checks.
		{
			name: "Offer denied outside level2_otp code prompt",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.AuthState = ceremony.AuthStateRequiresLevel2
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidAuthState, LifetimeDays: 0},
		},
		{
			name: "Offer denied on SSO-only step-up even when AMR contains pwd",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.Level1AuthCompleted = false
				in.AuthContext.AuthMethods = oidc.AuthMethodPassword.String()
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},
		{
			name: "Offer denied when ceremony user mismatches",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonUserMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when password proof expired past 30 minutes",
			build: func() EvaluationInput {
				in := baseOfferInput()
				expired := fixedNow.Add(-ceremony.Level1ProofMaxAge - time.Second)
				in.AuthContext.Level1VerifiedAt = &expired
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordProofExpired, LifetimeDays: 0},
		},
		{
			name: "Offer denied when PasswordVerifiedAt is missing",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.Level1VerifiedAt = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordProofExpired, LifetimeDays: 0},
		},
		{
			name: "Offer denied when AuthStateGeneration moved",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User.AuthStateGeneration++
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when Level2Generation moved",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User.Level2Generation++
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when Level2Generation is nil",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.Level2Generation = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when Level1AuthStateGeneration is nil (legacy attempt)",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.Level1AuthStateGeneration = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when Level1Level2Generation is nil (legacy attempt)",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.Level1Level2Generation = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when Level1Level2Generation moved even if level 2 Level2Generation was updated",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.User.Level2Generation++
				updated := in.User.Level2Generation
				in.AuthContext.Level2Generation = &updated
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when Level1Level2Generation moved even if level 2 Level2Generation was updated",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.User.Level2Generation++
				updated := in.User.Level2Generation
				in.AuthContext.Level2Generation = &updated
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Create denied when Level1AuthStateGeneration is nil (legacy attempt)",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.AuthContext.Level1AuthStateGeneration = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Offer denied when ceremony carries prior skip marker",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.AuthMethods = "pwd " + oidc.AMRRememberedBrowser
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPreviousSkipNotEligible, LifetimeDays: 0},
		},
		{
			name: "Offer denied when fresh level-1 proof is not password",
			build: func() EvaluationInput {
				in := baseOfferInput()
				in.AuthContext.Restart()
				in.AuthContext.RecordLevel1Verified("passkey", in.User, fixedNow.Add(-5*time.Minute))
				in.AuthContext.AuthState = ceremony.AuthStateLevel2OTP
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},

		// Create proof and opt-in checks.
		{
			name: "Create denied when OptIn is false (default)",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonNotOptedIn, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn when wrong or replayed TOTP code (SecondFactorProofNone) even with otp in AMR",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.SecondFactorProof = SecondFactorProofNone
				in.AuthContext.AuthMethods = "pwd otp"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonTOTPNotVerified, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn during enrollment",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.SecondFactorProof = SecondFactorProofEnrollment
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEnrollmentNotEligible, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn when recovery code used",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.SecondFactorProof = SecondFactorProofRecoveryCode
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonRecoveryCodeNotEligible, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn when ceremony AMR names recovery_code",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.AuthContext.AuthMethods = "pwd recovery_code"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonRecoveryCodeNotEligible, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn after previous skip",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.SecondFactorProof = SecondFactorProofPreviousSkip
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPreviousSkipNotEligible, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn on SSO-only step-up",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.AuthContext.Level1AuthCompleted = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},
		{
			name: "Create denied when fresh level-1 proof is not password",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.AuthContext.Restart()
				in.AuthContext.RecordLevel1Verified("passkey", in.User, fixedNow.Add(-5*time.Minute))
				in.AuthContext.AuthState = ceremony.AuthStateLevel2OTP
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},
		{
			name: "Create denied when SecondFactorVerifiedAt is before PasswordVerifiedAt",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.SecondFactorVerifiedAt = in.AuthContext.Level1VerifiedAt.Add(-time.Second)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonTOTPNotAfterPassword, LifetimeDays: 0},
		},
		{
			name: "Create denied when SecondFactorVerifiedAt is zero",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.SecondFactorVerifiedAt = time.Time{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonTOTPNotAfterPassword, LifetimeDays: 0},
		},
		{
			name: "Create denied on forged OptIn when policy is disabled",
			build: func() EvaluationInput {
				in := baseCreateInput()
				in.OptIn = true
				in.Settings.RememberBrowserEnabled = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonDeploymentDisabled, LifetimeDays: 0},
		},

		// NewSkip proof and entry checks.
		{
			name: "NewSkip denied when cookie alone without password (requires_level_1)",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.AuthContext.Restart()
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidAuthState, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when trying to upgrade a level1 SSO session",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.AuthContext.Level1AuthCompleted = false
				in.AuthContext.AuthState = ceremony.AuthStateLevel1ExistingSession
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidAuthState, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when Level1AuthCompleted is false at requires_level_2",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.AuthContext.Level1AuthCompleted = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when fresh level-1 proof is not password",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.AuthContext.Restart()
				in.AuthContext.RecordLevel1Verified("passkey", in.User, fixedNow.Add(-2*time.Minute))
				in.AuthContext.AuthState = ceremony.AuthStateRequiresLevel2
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when password proof expired",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				expired := fixedNow.Add(-ceremony.Level1ProofMaxAge - time.Second)
				in.AuthContext.Level1VerifiedAt = &expired
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordProofExpired, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when entry is missing",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.Entry = EntryEvidence{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryMissing, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when entry is invalid or expired",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.Entry.Valid = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryInvalid, LifetimeDays: 0},
		},
		{
			name: "NewSkip denied when entry belongs to another user",
			build: func() EvaluationInput {
				in := baseNewSkipInput()
				in.Entry.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryUserMismatch, LifetimeDays: 0},
		},

		// Reuse session, generation, marker, entry, and binding checks.
		{
			name: "Reuse denied when attempt verified a fresh password",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.AuthContext.Level1AuthCompleted = true
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonFreshPasswordAttempt, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session is nil",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionMissing, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session belongs to foreign user",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionForeignOwner, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted ceremony user mismatches session owner",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.AuthContext.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionForeignOwner, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session idle timeout elapsed",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.LastAccessed = fixedNow.Add(-2 * time.Hour)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionInvalid, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session max lifetime elapsed",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.Started = fixedNow.Add(-25 * time.Hour)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionInvalid, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session AuthTime is zero",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthTime = time.Time{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionInvalid, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session AuthStateGeneration moved",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthStateGeneration--
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session Level2Generation moved",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.Level2Generation--
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted ceremony AuthStateGeneration moved",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.AuthContext.AuthStateGeneration--
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted ceremony Level2EvidenceGeneration is nil",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.AuthContext.Level2EvidenceGeneration = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for level1 session (cannot upgrade level1 session)",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.ACRLevel = record.ACRLevel1
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotOptional, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for level2_mandatory session (ordinary policy handles stronger sessions)",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.ACRLevel = record.ACRLevel2Mandatory
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotOptional, LifetimeDays: 0},
		},
		{
			name: "Reuse allowed for exact canonical pwd remembered_browser session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for genuine pwd+otp session (ordinary policy handles it)",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd otp"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for pwd-only session without remembered_browser marker",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for remembered_browser alone without pwd",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = oidc.AMRRememberedBrowser
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for reversed remembered_browser pwd session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "remembered_browser pwd"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for duplicate pwd in session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd pwd remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for trailing duplicate pwd in session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd remembered_browser pwd"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for duplicate remembered_browser in session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd remembered_browser remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for mixed pwd+otp+remembered_browser session",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd otp " + oidc.AMRRememberedBrowser
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for mixed pwd+recovery_code+remembered_browser session",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd recovery_code remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for tab-separated session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd\t" + oidc.AMRRememberedBrowser
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for double-spaced session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd  remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for leading space in session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = " pwd remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for trailing space in session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "pwd remembered_browser "
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for wrong-case session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = "PWD remembered_browser"
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied for empty session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthMethods = ""
				in.AuthContext.AdoptSession(in.Session)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session auth_time moved after adoption",
			build: func() EvaluationInput {
				in := baseReuseInput()
				newer := fixedNow.Add(-1 * time.Minute)
				in.Session.AuthTime = newer
				in.Session.Level1AuthTime = newer
				in.Session.LastAccessed = newer
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted auth_time differs by exact microsecond",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Session.AuthTime = in.Session.AuthTime.Add(time.Microsecond)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when ceremony adopted level1 pwd snapshot before session became optional",
			build: func() EvaluationInput {
				in := baseReuseInput()
				earlier := *in.Session
				earlier.ACRLevel = record.ACRLevel1
				earlier.AuthMethods = oidc.AuthMethodPassword.String()
				in.AuthContext.AdoptSession(&earlier)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when ceremony adopted unmarked optional session methods",
			build: func() EvaluationInput {
				in := baseReuseInput()
				earlier := *in.Session
				earlier.AuthMethods = oidc.AuthMethodPassword.String()
				in.AuthContext.AdoptSession(&earlier)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted ceremony is missing AdoptedSessionAuthTime",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.AuthContext.AdoptedSessionAuthTime = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted ceremony has zero AdoptedSessionAuthTime",
			build: func() EvaluationInput {
				in := baseReuseInput()
				zero := time.Time{}
				in.AuthContext.AdoptedSessionAuthTime = &zero
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when entry is missing",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Entry = EntryEvidence{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryMissing, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when entry is invalid",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Entry.Valid = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryInvalid, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when entry belongs to foreign user",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Entry.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryUserMismatch, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when session binding does not match",
			build: func() EvaluationInput {
				in := baseReuseInput()
				in.Entry.MatchesSessionBinding = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionBindingMismatch, LifetimeDays: 0},
		},
		{
			name: "Reuse denied when adopted ceremony AuthenticatedAt differs from session AuthTime",
			build: func() EvaluationInput {
				in := baseReuseInput()
				drifted := in.Session.AuthTime.Add(time.Microsecond)
				in.AuthContext.AuthenticatedAt = &drifted
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAdoptedSessionStale, LifetimeDays: 0},
		},
		{
			name: "Reuse still rejects fresh password attempts even when bound skip snapshot is present",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Purpose = PurposeReuse
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonFreshPasswordAttempt, LifetimeDays: 0},
		},
		{
			name:  "IssueBoundSkip allowed beyond 30-minute pre-bind password cap while session and entry remain valid",
			build: baseIssueBoundSkipInput,
			want:  Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip allows sub-microsecond timestamp precision match (#538)",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.AuthTime = in.Session.AuthTime.Add(500 * time.Nanosecond)
				in.Session.Level1AuthTime = in.Session.Level1AuthTime.Add(500 * time.Nanosecond)
				return in
			},
			want: Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied on non-ready_to_issue_code state",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.AuthState = ceremony.AuthStateRequiresConsent
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonInvalidAuthState, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied for prompt=none",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				req := in.AuthContext.Request()
				req.Prompt = "none"
				ac := ceremony.NewAuthContext(req)
				ac.RecordLevel1Verified(signinmethods.IDPassword, in.User, *in.AuthContext.Level1VerifiedAt)
				ac.ACRLevel = record.ACRLevel2Optional
				ac.AuthMethods = in.Session.AuthMethods
				ac.AuthenticatedAt = in.AuthContext.AuthenticatedAt
				ac.RememberBrowserSpent = true
				ac.RememberBrowserBoundSkip = in.AuthContext.RememberBrowserBoundSkip
				ac.AuthState = ceremony.AuthStateReadyToIssueCode
				in.AuthContext = ac
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPromptNone, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when Level1AuthCompleted is false (adopted SSO must use PurposeReuse)",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.Level1AuthCompleted = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonPasswordNotVerifiedInAttempt, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when bound snapshot is missing",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.RememberBrowserBoundSkip = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMissing, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when ceremony user mismatches user",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonUserMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when session is missing",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionMissing, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when session belongs to foreign user",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.UserID = 999
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionForeignOwner, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when session is expired",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.LastAccessed = fixedNow.Add(-2 * time.Hour)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionInvalid, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when auth state generation moved",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.User.AuthStateGeneration++
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when password auth state generation is missing",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.Level1AuthStateGeneration = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonAuthStateGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when OTP config generation moved",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.User.Level2Generation++
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when password OTP config generation is missing",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.Level1Level2Generation = nil
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonOTPConfigGenerationMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when live session was lowered to level 1",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.ACRLevel = record.ACRLevel1
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotOptional, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when live session methods are no longer canonical remembered_browser",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.AuthMethods = "pwd otp"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied for double-spaced live session methods",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.AuthMethods = "pwd  remembered_browser"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied for tab-delimited live session methods",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.AuthMethods = "pwd\tremembered_browser"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied for reversed live session methods",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.AuthMethods = "remembered_browser pwd"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionNotMarkedRememberedBrowser, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when destination client disallows remembered browser",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Client.AllowRememberedBrowser = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonClientDisallowed, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when method acceptance is missing",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Methods = MethodAcceptance{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when bind permission was not spent",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.AuthContext.RememberBrowserSpent = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when unspent pending skip remains beside bound snapshot",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				ref, _ := ceremony.NewOpaqueSkipReference(map[string]any{"management_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
				in.AuthContext.RememberBrowserSkip = &ceremony.RememberBrowserSkip{AttemptID: "att-1", Reference: ref}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when session identifier differs from bound snapshot",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.SessionIdentifier = "sess-other"
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when session management ID association differs from bound snapshot",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.RememberedBrowserManagementID = sql.NullString{String: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Valid: true}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when live session auth_time moved by exact microsecond",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.AuthTime = in.Session.AuthTime.Add(time.Microsecond)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when live session password_auth_time moved by exact microsecond",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Session.Level1AuthTime = in.Session.Level1AuthTime.Add(time.Microsecond)
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonBoundSkipMismatch, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when entry is missing",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Entry = EntryEvidence{}
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonEntryMissing, LifetimeDays: 0},
		},
		{
			name: "IssueBoundSkip denied when session binding does not match entry",
			build: func() EvaluationInput {
				in := baseIssueBoundSkipInput()
				in.Entry.MatchesSessionBinding = false
				return in
			},
			want: Decision{Allowed: false, Reason: ReasonSessionBindingMismatch, LifetimeDays: 0},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Evaluate(tc.build())
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPurposeAndReason_String(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "offer", PurposeOffer.String())
	assert.Equal(t, "create", PurposeCreate.String())
	assert.Equal(t, "new_skip", PurposeNewSkip.String())
	assert.Equal(t, "reuse", PurposeReuse.String())
	assert.Equal(t, "issue_bound_skip", PurposeIssueBoundSkip.String())
	assert.Empty(t, Purpose(0).String())
	assert.Empty(t, Purpose(99).String())

	assert.Equal(t, "unspecified", ReasonUnspecified.String())
	assert.Equal(t, "allowed", ReasonAllowed.String())
	seen := map[string]Reason{}
	for r := ReasonAllowed; r <= ReasonSessionBindingMismatch; r++ {
		label := r.String()
		require.NotEmpty(t, label)
		require.NotEqual(t, "unspecified", label, "reason %d missing String() case", r)
		prev, dup := seen[label]
		require.Falsef(t, dup, "duplicate reason label %q for %d and %d", label, prev, r)
		seen[label] = r
	}
}

func TestTrustedInputs_DefaultAndCompose(t *testing.T) {
	t.Parallel()

	var zero TrustedInputs
	assert.False(t, zero.CookieSecure)
	assert.False(t, zero.Methods.AllowsPasswordAndTOTP())
	assert.False(t, zero.ForcedStepUp)

	httpsInputs := DefaultTrustedInputs(true)
	assert.True(t, httpsInputs.CookieSecure)
	assert.Equal(t, DefaultMethodAcceptance(), httpsInputs.Methods)
	assert.False(t, httpsInputs.ForcedStepUp)

	httpInputs := DefaultTrustedInputs(false)
	assert.False(t, httpInputs.CookieSecure)
	assert.Equal(t, DefaultMethodAcceptance(), httpInputs.Methods)
	assert.False(t, httpInputs.ForcedStepUp)

	t.Run("MethodAcceptance.Compose lets either side veto each flag", func(t *testing.T) {
		t.Parallel()
		all := DefaultMethodAcceptance()
		assert.Equal(t, all, all.Compose(all))

		vetoes := []struct {
			name   string
			mutate func(*MethodAcceptance)
		}{
			{"deployment password", func(m *MethodAcceptance) { m.DeploymentAcceptsPassword = false }},
			{"deployment TOTP", func(m *MethodAcceptance) { m.DeploymentAcceptsTOTP = false }},
			{"client password", func(m *MethodAcceptance) { m.ClientAcceptsPassword = false }},
			{"client TOTP", func(m *MethodAcceptance) { m.ClientAcceptsTOTP = false }},
		}
		for _, tc := range vetoes {
			restricted := DefaultMethodAcceptance()
			tc.mutate(&restricted)
			assert.False(t, all.Compose(restricted).AllowsPasswordAndTOTP(), "right veto: %s", tc.name)
			assert.False(t, restricted.Compose(all).AllowsPasswordAndTOTP(), "left veto: %s", tc.name)
		}
	})

	t.Run("TrustedInputs.Compose lets either side veto transport, methods, or forced step-up", func(t *testing.T) {
		t.Parallel()
		base := DefaultTrustedInputs(true)
		assert.Equal(t, base, base.Compose(base))

		insecure := DefaultTrustedInputs(false)
		assert.False(t, base.Compose(insecure).CookieSecure)
		assert.False(t, insecure.Compose(base).CookieSecure)

		forced := DefaultTrustedInputs(true)
		forced.ForcedStepUp = true
		assert.True(t, base.Compose(forced).ForcedStepUp)
		assert.True(t, forced.Compose(base).ForcedStepUp)

		noTOTP := DefaultTrustedInputs(true)
		noTOTP.Methods.ClientAcceptsTOTP = false
		assert.False(t, base.Compose(noTOTP).Methods.AllowsPasswordAndTOTP())
		assert.False(t, noTOTP.Compose(base).Methods.AllowsPasswordAndTOTP())
	})

	t.Run("MethodAcceptanceFromRegistry aligns defaults with registry without broadening TOTP eligibility", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, MethodAcceptance{}, MethodAcceptanceFromRegistry(nil))
		assert.False(t, MethodAcceptanceFromRegistry(nil).AllowsPasswordAndTOTP())
		assert.Equal(t, DefaultMethodAcceptance(), MethodAcceptanceFromRegistry(signinmethods.Default()))
		assert.True(t, MethodAcceptanceFromRegistry(signinmethods.Default()).AllowsPasswordAndTOTP())

		pwdMethod := signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDPassword,
				FactorKinds: signinmethods.FactorKnowledge,
				AMRValues:   []string{"pwd"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
				Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
			},
		}
		otpMethod := signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDOTP,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"otp"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		}
		smsMethod := signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "sms_otp",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"sms"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil },
				Step:               signinmethods.Step{State: "level2_sms", Path: "/auth/sms"},
			},
		}
		passkeyMethod := signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:                    "passkey",
				FactorKinds:           signinmethods.FactorPossession | signinmethods.FactorInherence,
				StandaloneMultiFactor: true,
				AMRValues:             []string{"hwk"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil },
				Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		}

		// Another level-2 method without TOTP must not satisfy TOTP acceptance.
		noTOTPReg, err := signinmethods.NewRegistry(pwdMethod, smsMethod)
		require.NoError(t, err)
		noTOTPAcc := MethodAcceptanceFromRegistry(noTOTPReg)
		assert.True(t, noTOTPAcc.DeploymentAcceptsPassword)
		assert.True(t, noTOTPAcc.ClientAcceptsPassword)
		assert.False(t, noTOTPAcc.DeploymentAcceptsTOTP)
		assert.False(t, noTOTPAcc.ClientAcceptsTOTP)
		assert.False(t, noTOTPAcc.AllowsPasswordAndTOTP())

		// Verify FreezeMaxDays refuses with ReasonMethodsNotAccepted when registry omits TOTP.
		settings := baseSettings()
		client := baseClient()
		req := baseAuthorizedRequest(client)
		req.RememberBrowserMaxDays = 0
		assert.Equal(t, Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
			FreezeMaxDays(AuthorizationCeilingInput{
				CookieSecure: true,
				Settings:     settings,
				Client:       client,
				Request:      req,
				Methods:      noTOTPAcc,
			}))

		// Registered TOTP omitted from the default level-2 policy must not be accepted.
		otpExcludedReg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{"sms_otp"}},
			pwdMethod, otpMethod, smsMethod,
		)
		require.NoError(t, err)
		assert.False(t, MethodAcceptanceFromRegistry(otpExcludedReg).AllowsPasswordAndTOTP())

		// Another level-1 method without password must not satisfy password acceptance.
		noPwdReg, err := signinmethods.NewRegistry(passkeyMethod, otpMethod)
		require.NoError(t, err)
		noPwdAcc := MethodAcceptanceFromRegistry(noPwdReg)
		assert.False(t, noPwdAcc.DeploymentAcceptsPassword)
		assert.False(t, noPwdAcc.ClientAcceptsPassword)
		assert.True(t, noPwdAcc.DeploymentAcceptsTOTP)
		assert.True(t, noPwdAcc.ClientAcceptsTOTP)
		assert.False(t, noPwdAcc.AllowsPasswordAndTOTP())

		// Additional methods alongside password + TOTP preserve password + TOTP acceptance.
		withExtraReg, err := signinmethods.NewRegistry(pwdMethod, otpMethod, smsMethod)
		require.NoError(t, err)
		assert.True(t, MethodAcceptanceFromRegistry(withExtraReg).AllowsPasswordAndTOTP())
	})
}

func TestSignInPolicy_TrustedInputsAndRestrictions(t *testing.T) {
	t.Parallel()

	settings := baseSettings()
	client := baseClient()
	req := baseAuthorizedRequest(client)
	req.RememberBrowserMaxDays = 0

	var zeroPolicy SignInPolicy
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonInsecureTransport, LifetimeDays: 0},
		zeroPolicy.FreezeMaxDays(settings, client, req))
	for _, in := range []EvaluationInput{baseOfferInput(), baseCreateInput(), baseNewSkipInput(), baseReuseInput(), baseIssueBoundSkipInput()} {
		assert.Equal(t, Decision{Allowed: false, Reason: ReasonInsecureTransport, LifetimeDays: 0},
			zeroPolicy.Evaluate(in),
			"zero-value SignInPolicy must fail closed for %s", in.Purpose)
	}

	httpPolicy := NewSignInPolicy(DefaultTrustedInputs(false))
	assert.Equal(t, DefaultTrustedInputs(false), httpPolicy.TrustedInputs())
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonInsecureTransport, LifetimeDays: 0},
		httpPolicy.FreezeMaxDays(settings, client, req))
	for _, in := range []EvaluationInput{baseOfferInput(), baseCreateInput(), baseNewSkipInput(), baseReuseInput(), baseIssueBoundSkipInput()} {
		assert.Equal(t, Decision{Allowed: false, Reason: ReasonInsecureTransport, LifetimeDays: 0},
			httpPolicy.Evaluate(in),
			"plain-HTTP SignInPolicy must deny %s", in.Purpose)
	}

	httpsPolicy := NewSignInPolicy(DefaultTrustedInputs(true))
	assert.Equal(t, DefaultTrustedInputs(true), httpsPolicy.TrustedInputs())
	assert.Equal(t, Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30},
		httpsPolicy.FreezeMaxDays(settings, client, req))

	// Callers using SignInPolicy.Evaluate rely on the policy's single source of trusted inputs
	// rather than setting CookieSecure and Methods per call site.
	for _, tc := range []struct {
		in   EvaluationInput
		want Decision
	}{
		{baseOfferInput(), Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30}},
		{baseCreateInput(), Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 30}},
		{baseNewSkipInput(), Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0}},
		{baseReuseInput(), Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0}},
		{baseIssueBoundSkipInput(), Decision{Allowed: true, Reason: ReasonAllowed, LifetimeDays: 0}},
	} {
		stripped := tc.in
		stripped.CookieSecure = false
		stripped.Methods = MethodAcceptance{}
		assert.Equal(t, tc.want, httpsPolicy.Evaluate(stripped),
			"HTTPS SignInPolicy must supply trusted inputs for %s", tc.in.Purpose)
	}

	// A per-call ForcedStepUp veto still overrides default ForcedStepUp=false.
	forcedCall := baseOfferInput()
	forcedCall.ForcedStepUp = true
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonForcedStepUp, LifetimeDays: 0},
		httpsPolicy.Evaluate(forcedCall))

	// Composed restrictions veto both FreezeMaxDays and Evaluate, and cannot widen HTTP to HTTPS.
	noClientTOTP := DefaultTrustedInputs(true)
	noClientTOTP.Methods.ClientAcceptsTOTP = false
	restricted := httpsPolicy.WithRestrictions(noClientTOTP)
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		restricted.FreezeMaxDays(settings, client, req))
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
		restricted.Evaluate(baseOfferInput()))

	forcedRestriction := DefaultTrustedInputs(true)
	forcedRestriction.ForcedStepUp = true
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonForcedStepUp, LifetimeDays: 0},
		httpsPolicy.WithRestrictions(forcedRestriction).FreezeMaxDays(settings, client, req))
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonForcedStepUp, LifetimeDays: 0},
		httpsPolicy.WithRestrictions(forcedRestriction).Evaluate(baseReuseInput()))

	stillHTTP := httpPolicy.WithRestrictions(DefaultTrustedInputs(true))
	assert.False(t, stillHTTP.TrustedInputs().CookieSecure, "WithRestrictions must never widen HTTP to HTTPS")
	assert.Equal(t, Decision{Allowed: false, Reason: ReasonInsecureTransport, LifetimeDays: 0},
		stillHTTP.Evaluate(baseOfferInput()))

	// Deployment sign-in method settings veto FreezeMaxDays and all five purposes when password at
	// level 1 or TOTP at level 2 is not accepted (#1110 decision 1).
	for _, tc := range []struct {
		name   string
		mutate func(*record.Settings)
	}{
		{
			name:   "level 1 missing password",
			mutate: func(s *record.Settings) { s.SignInMethodsLevel1 = `[]` },
		},
		{
			name:   "level 2 missing TOTP",
			mutate: func(s *record.Settings) { s.SignInMethodsLevel2 = `[]` },
		},
	} {
		t.Run("deployment methods "+tc.name, func(t *testing.T) {
			deniedSettings := baseSettings()
			tc.mutate(deniedSettings)
			assert.Equal(t, Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
				httpsPolicy.FreezeMaxDays(deniedSettings, client, req))

			for _, in := range []EvaluationInput{baseOfferInput(), baseCreateInput(), baseNewSkipInput(), baseReuseInput(), baseIssueBoundSkipInput()} {
				in.Settings = deniedSettings
				assert.Equal(t, Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
					httpsPolicy.Evaluate(in),
					"deployment methods (%s) must veto %s", tc.name, in.Purpose)
			}
		})
	}

	// Synthetic multi-method registry: switching either level away from pwd or otp vetoes ceiling
	// and all five purposes even when the other level and an alternative method remain usable,
	// while keeping pwd and otp alongside other methods remains allowed.
	t.Run("synthetic registry deployment methods across all five purposes", func(t *testing.T) {
		reg := syntheticRememberBrowserRegistry(t, false)
		synPolicy := httpsPolicy.WithRegistry(reg)

		for _, tc := range []struct {
			name        string
			l1          string
			l2          string
			wantAllowed bool
		}{
			{name: "pwd and otp reordered with alternatives", l1: `["passkey","pwd"]`, l2: `["webauthn","otp"]`, wantAllowed: true},
			{name: "passkey only at level 1", l1: `["passkey"]`, l2: `["otp"]`, wantAllowed: false},
			{name: "webauthn only at level 2", l1: `["pwd"]`, l2: `["webauthn"]`, wantAllowed: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := baseSettings()
				s.SignInMethodsLevel1 = tc.l1
				s.SignInMethodsLevel2 = tc.l2

				assert.Equal(t, tc.wantAllowed, DeploymentMethodsAcceptRememberedBrowser(reg, s))

				freeze := synPolicy.FreezeMaxDays(s, client, req)
				assert.Equal(t, tc.wantAllowed, freeze.Allowed)
				if !tc.wantAllowed {
					assert.Equal(t, ReasonMethodsNotAccepted, freeze.Reason)
					assert.Equal(t, 0, freeze.LifetimeDays)
				} else {
					assert.Equal(t, 30, freeze.LifetimeDays)
				}

				for _, in := range []EvaluationInput{baseOfferInput(), baseCreateInput(), baseNewSkipInput(), baseReuseInput(), baseIssueBoundSkipInput()} {
					in.Settings = s
					dec := synPolicy.Evaluate(in)
					assert.Equal(t, tc.wantAllowed, dec.Allowed, "purpose %s", in.Purpose)
					if !tc.wantAllowed {
						assert.Equal(t, ReasonMethodsNotAccepted, dec.Reason, "purpose %s", in.Purpose)
						assert.Equal(t, 0, dec.LifetimeDays, "purpose %s", in.Purpose)
					}
				}
			})
		}

		// WithDeploymentPolicy composes as a restriction that can only narrow eligibility.
		passkeyOnly := baseSettings()
		passkeyOnly.SignInMethodsLevel1 = `["passkey"]`
		narrowed := synPolicy.WithDeploymentPolicy(passkeyOnly)
		assert.Equal(t, Decision{Allowed: false, Reason: ReasonMethodsNotAccepted, LifetimeDays: 0},
			narrowed.FreezeMaxDays(settings, client, req),
			"WithDeploymentPolicy veto must persist even when a later call passes default settings")
		assert.False(t, httpPolicy.WithRegistry(reg).WithDeploymentPolicy(settings).TrustedInputs().CookieSecure,
			"WithDeploymentPolicy must never widen HTTP to HTTPS")

		// DeploymentMethodsAcceptRememberedBrowser fails closed on nil settings and defaults nil registry.
		assert.False(t, DeploymentMethodsAcceptRememberedBrowser(reg, nil))
		assert.True(t, DeploymentMethodsAcceptRememberedBrowser(nil, settings))
	})
}

func syntheticRememberBrowserRegistry(t *testing.T, otpNeedsEmailDelivery bool) *signinmethods.Registry {
	t.Helper()
	pwd, ok := signinmethods.Default().Method(signinmethods.IDPassword)
	require.True(t, ok)
	otp, ok := signinmethods.Default().Method(signinmethods.IDOTP)
	require.True(t, ok)
	if otpNeedsEmailDelivery {
		otp.Flow.Needs.EmailDelivery = true
	}
	passkey := signinmethods.Method{
		Protocol: signinmethods.Protocol{
			ID:          "passkey",
			FactorKinds: signinmethods.FactorPossession | signinmethods.FactorInherence,
			AMRValues:   []string{"hwk"},
		},
		Flow: signinmethods.Flow{
			AllowedLevels:      signinmethods.Level1,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil },
			Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
		},
	}
	webauthn := signinmethods.Method{
		Protocol: signinmethods.Protocol{
			ID:          "webauthn",
			FactorKinds: signinmethods.FactorPossession,
			AMRValues:   []string{"hwk"},
		},
		Flow: signinmethods.Flow{
			AllowedLevels:      signinmethods.Level2,
			RequiresEnrollment: true,
			Held:               func(u *record.User) bool { return u != nil },
			Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
		},
	}
	reg, err := signinmethods.NewRegistryWithDefaults(
		signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
		pwd, otp, passkey, webauthn,
	)
	require.NoError(t, err)
	return reg
}

func TestAdminVerificationOnlyBlocksRememberingTheConsoleAtEntry(t *testing.T) {
	assert.False(t, AdminEntryVerificationBlocksRememberedBrowser(nil, baseAdminConsoleClient()))
	assert.False(t, AdminEntryVerificationBlocksRememberedBrowser(&record.Settings{AdminVerification: record.AdminVerifyAtEntry}, nil))

	for _, policy := range []string{record.AdminTrust, record.AdminSelective, record.AdminVerifyAtEntry} {
		for _, client := range []*record.Client{baseAdminConsoleClient(), baseClient()} {
			settings := baseSettings()
			settings.AdminVerification = policy
			req := baseAuthorizedRequest(client)
			req.RememberBrowserMaxDays = 0
			decision := FreezeMaxDays(AuthorizationCeilingInput{CookieSecure: true, Settings: settings, Client: client, Request: req, Methods: DefaultMethodAcceptance()})
			wantAllowed := policy != record.AdminVerifyAtEntry || client.ClientIdentifier != baseAdminConsoleClient().ClientIdentifier
			assert.Equal(t, wantAllowed, decision.Allowed, "%s %s: %v", policy, client.ClientIdentifier, decision)
			assert.Equal(t, !wantAllowed, AdminEntryVerificationBlocksRememberedBrowser(settings, client), "%s %s", policy, client.ClientIdentifier)
			assert.Equal(t, !wantAllowed, PolicyBlocksRememberedBrowser(nil, settings, client), "%s %s", policy, client.ClientIdentifier)
		}
	}
}

func TestClientExclusionsBlockRememberedBrowser(t *testing.T) {
	for _, build := range []func() EvaluationInput{baseOfferInput, baseCreateInput, baseNewSkipInput, baseReuseInput, baseIssueBoundSkipInput} {
		in := build()
		require.True(t, Evaluate(in).Allowed, in.Purpose)
		for _, raw := range []string{`["pwd"]`, `["otp"]`} {
			in.Client.DisabledSignInMethods = raw
			assert.Equal(t, ReasonMethodsNotAccepted, Evaluate(in).Reason, "%v, %s", in.Purpose, raw)
			assert.True(t, PolicyBlocksRememberedBrowser(signinmethods.Default(), in.Settings, in.Client))
		}
	}
}
