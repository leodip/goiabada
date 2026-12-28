package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/clientsecret"
	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/rfc3986"
	"github.com/leodip/goiabada/core/securerandom"
)

// clientsDatabase is what the client endpoints need: the client row, its redirect URIs, sign-out
// redirect URIs and web origins, the resource row an identifier may not name (#151), and the
// transaction that changes them together.
//
// It embeds the revocation port because making a confidential client public revokes the grants it
// held while it still had to authenticate, and a change of its identifier revokes them too, and
// what the administrative policy reads to judge whether the client is an administrator.
type clientsDatabase interface {
	GetSettingsByIDForShare(context.Context, *sql.Tx, int64) (*record.Settings, error)
	GetUserByIDForUpdate(context.Context, *sql.Tx, int64) (*record.User, error)
	revocation.Database
	clientTargetPolicyDatabase

	AcquireClientRow(ctx context.Context, tx *sql.Tx, clientID int64) error
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadPostLogoutRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadWebOrigins(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error
	CreateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreatePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURI *record.PostLogoutRedirectURI) error
	CreateRedirectURI(ctx context.Context, tx *sql.Tx, redirectURI *record.RedirectURI) error
	CreateWebOrigin(ctx context.Context, tx *sql.Tx, webOrigin *record.WebOrigin) error
	DeleteAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURIID int64) error
	DeleteClient(ctx context.Context, tx *sql.Tx, clientID int64) error
	DeleteClientIntrospectionResourcesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) error
	DeletePostLogoutRedirectURI(ctx context.Context, tx *sql.Tx, postLogoutRedirectURIID int64) error
	DeleteRedirectURI(ctx context.Context, tx *sql.Tx, redirectURIID int64) error
	DeleteWebOrigin(ctx context.Context, tx *sql.Tx, webOriginID int64) error
	GetAdminConsoleSecretRotationByClientID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.AdminConsoleSecretRotation, error)
	GetAllClients(ctx context.Context, tx *sql.Tx) ([]record.Client, error)
	GetClientIntrospectionResourcesByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientIntrospectionResource, error)
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	SetClientAdministrativeScopesAllowed(ctx context.Context, tx *sql.Tx, clientID int64, allowed bool) error
	SetClientTrustedFirstParty(ctx context.Context, tx *sql.Tx, clientID int64, trusted bool) error
	SetClientPublic(ctx context.Context, tx *sql.Tx, clientID int64) (bool, error)
	SetClientRememberConsent(ctx context.Context, tx *sql.Tx, clientID int64, remember bool) error
	SetClientBackchannelLogout(ctx context.Context, tx *sql.Tx, clientID int64, uri string, sessionRequired bool) error
	SetClientDPoPBoundAccessTokens(ctx context.Context, tx *sql.Tx, clientID int64, required bool) error
	SetClientIdentifier(ctx context.Context, tx *sql.Tx, clientID int64, clientIdentifier string) (bool, error)
	UpdateClient(ctx context.Context, tx *sql.Tx, client *record.Client) error
}

// errClientSettingsChanged is returned from HandleClientUpdatePut's transaction when any field
// of the locked client row differs from the caller's expectedSettings (#1202 decision 6).
var errClientSettingsChanged = errors.New("client settings changed")

// clientSettingsSave carries the validated inputs of a general-settings save (PUT /clients/{id}).
//
// identifier is the client identifier as submitted. Its one writer after creation is
// SetClientIdentifier, and this save is its one caller, so the other saves cannot write back an
// identifier renamed since (#710 decision 4). identifierValidator holds a different identifier to
// the identifier format.
//
// rememberConsent is the save's optional Remember consent, nil to leave the stored value alone.
// defaultACRLevel is nil when blank or omitted, leaving the stored level untouched.
// allowRememberedBrowser is nil when omitted or null, leaving the stored preference untouched.
// expected, when non-nil (always set by HandleClientUpdatePut), is compared byte-for-byte against
// the locked row after the target ceiling and locked defaultACRLevel applicability checks and
// before any identifier validation, grant revocation, or write (#1202 decision 6).
type clientSettingsSave struct {
	registry               *signinmethods.Registry
	disabledMethods        *string
	checkMethods           bool
	actorID                int64
	actorSubject           string
	identifier             string
	identifierValidator    *inputvalidation.IdentifierValidator
	description            string
	websiteURL             string
	privacyPolicyURL       string
	termsOfServiceURL      string
	displayName            string
	enabled                bool
	consentRequired        bool
	rememberConsent        *bool
	showLogo               bool
	showDisplayName        bool
	showDescription        bool
	showWebsiteURL         bool
	defaultACRLevel        *record.ACRLevel
	allowRememberedBrowser *bool
	expected               *api.ExpectedClientSettings
}

func clientMatchesExpectedSettings(current *record.Client, expected api.ExpectedClientSettings) bool {
	disabled, _ := signinmethods.DisabledMethods(current)
	return slices.Equal(disabled, expected.DisabledSignInMethods) && current.ClientIdentifier == expected.ClientIdentifier &&
		current.Description == expected.Description &&
		current.WebsiteURL == expected.WebsiteURL &&
		current.PrivacyPolicyURL == expected.PrivacyPolicyURL &&
		current.TermsOfServiceURL == expected.TermsOfServiceURL &&
		current.DisplayName == expected.DisplayName &&
		current.Enabled == expected.Enabled &&
		current.ConsentRequired == expected.ConsentRequired &&
		current.RememberConsent == expected.RememberConsent &&
		current.ShowLogo == expected.ShowLogo &&
		current.ShowDisplayName == expected.ShowDisplayName &&
		current.ShowDescription == expected.ShowDescription &&
		current.ShowWebsiteURL == expected.ShowWebsiteURL &&
		string(current.DefaultACRLevel) == expected.DefaultACRLevel &&
		current.AllowRememberedBrowser == expected.AllowRememberedBrowser &&
		current.IsPublic == expected.IsPublic &&
		current.AuthorizationCodeEnabled == expected.AuthorizationCodeEnabled
}

// A successful save must match this entire baseline under the client row lock
// (clientMatchesExpectedSettings). An omitted optional field keeps its value.
func (s *clientSettingsSave) changesPolicy() bool {
	e := s.expected
	return s.checkMethods || s.identifier != e.ClientIdentifier || s.enabled != e.Enabled ||
		s.consentRequired != e.ConsentRequired ||
		(s.rememberConsent != nil && (*s.rememberConsent || !e.IsPublic) != e.RememberConsent) ||
		(s.defaultACRLevel != nil && string(*s.defaultACRLevel) != e.DefaultACRLevel) ||
		(s.allowRememberedBrowser != nil && *s.allowRememberedBrowser != e.AllowRememberedBrowser)
}

func (s *clientSettingsSave) apply(target *record.Client) {
	if s.disabledMethods != nil {
		target.DisabledSignInMethods = *s.disabledMethods
	}
	target.Description = resolveUpdatedDescription(target.Description, s.description)
	target.WebsiteURL = s.websiteURL
	target.PrivacyPolicyURL = s.privacyPolicyURL
	target.TermsOfServiceURL = s.termsOfServiceURL
	target.DisplayName = resolveUpdatedDescription(target.DisplayName, s.displayName)
	target.Enabled = s.enabled
	target.ConsentRequired = s.consentRequired
	target.ShowLogo = s.showLogo
	target.ShowDisplayName = s.showDisplayName
	target.ShowDescription = s.showDescription
	target.ShowWebsiteURL = s.showWebsiteURL
	if s.defaultACRLevel != nil {
		target.DefaultACRLevel = *s.defaultACRLevel
	}
	if s.allowRememberedBrowser != nil {
		target.AllowRememberedBrowser = *s.allowRememberedBrowser
	}
}

// clientOAuth2FlowsSave carries the validated inputs of an OAuth2-flows save
// (PUT /clients/{id}/oauth2-flows).
type clientOAuth2FlowsSave struct {
	authorizationCodeEnabled                bool
	clientCredentialsEnabled                bool
	pkceRequired                            *bool
	implicitGrantEnabled                    *bool
	resourceOwnerPasswordCredentialsEnabled *bool
}

func (f *clientOAuth2FlowsSave) apply(target *record.Client) {
	target.AuthorizationCodeEnabled = f.authorizationCodeEnabled
	target.ClientCredentialsEnabled = f.clientCredentialsEnabled
	target.PKCERequired = cloneBoolPtr(f.pkceRequired)
	target.ImplicitGrantEnabled = cloneBoolPtr(f.implicitGrantEnabled)
	target.ResourceOwnerPasswordCredentialsEnabled = cloneBoolPtr(f.resourceOwnerPasswordCredentialsEnabled)
}

// clientTokensSave carries the validated inputs of a token-settings save
// (PUT /clients/{id}/tokens).
type clientTokensSave struct {
	tokenExpirationInSeconds                int
	refreshTokenOfflineIdleTimeoutInSeconds int
	refreshTokenOfflineMaxLifetimeInSeconds int
	includeOpenIDConnectClaimsInAccessToken string
	includeOpenIDConnectClaimsInIDToken     string
}

func (t *clientTokensSave) apply(target *record.Client) {
	target.TokenExpirationInSeconds = t.tokenExpirationInSeconds
	target.RefreshTokenOfflineIdleTimeoutInSeconds = t.refreshTokenOfflineIdleTimeoutInSeconds
	target.RefreshTokenOfflineMaxLifetimeInSeconds = t.refreshTokenOfflineMaxLifetimeInSeconds
	target.IncludeOpenIDConnectClaimsInAccessToken = t.includeOpenIDConnectClaimsInAccessToken
	target.IncludeOpenIDConnectClaimsInIDToken = t.includeOpenIDConnectClaimsInIDToken
}

// clientAuthenticationSave carries the validated inputs of an authentication save
// (PUT /clients/{id}/authentication).
type clientAuthenticationSave struct {
	isPublic              bool
	clientSecretEncrypted []byte
}

func (a *clientAuthenticationSave) apply(target *record.Client) {
	target.IsPublic = a.isPublic
	target.ClientSecretEncrypted = bytes.Clone(a.clientSecretEncrypted)
}

// clientSectionSave carries the immutable validated inputs of one non-authentication client
// section save: general settings, OAuth2 flows, or token settings. Each transaction attempt builds
// its own mutable copy from the client row locked in that attempt and applies only section onto it,
// so concurrent edits in other sections survive and a rolled-back attempt never contaminates a retry.
type clientSectionSave struct {
	settings *clientSettingsSave
	flows    *clientOAuth2FlowsSave
	tokens   *clientTokensSave
}

func (s clientSectionSave) apply(target *record.Client) {
	if s.settings != nil {
		s.settings.apply(target)
	}
	if s.flows != nil {
		s.flows.apply(target)
	}
	if s.tokens != nil {
		s.tokens.apply(target)
	}
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneClient(src *record.Client) *record.Client {
	cp := *src
	cp.ClientSecretEncrypted = bytes.Clone(src.ClientSecretEncrypted)
	cp.PKCERequired = cloneBoolPtr(src.PKCERequired)
	cp.ImplicitGrantEnabled = cloneBoolPtr(src.ImplicitGrantEnabled)
	cp.ResourceOwnerPasswordCredentialsEnabled = cloneBoolPtr(src.ResourceOwnerPasswordCredentialsEnabled)
	if src.Permissions != nil {
		cp.Permissions = append([]record.Permission(nil), src.Permissions...)
	}
	if src.RedirectURIs != nil {
		cp.RedirectURIs = append([]record.RedirectURI(nil), src.RedirectURIs...)
	}
	if src.PostLogoutRedirectURIs != nil {
		cp.PostLogoutRedirectURIs = append([]record.PostLogoutRedirectURI(nil), src.PostLogoutRedirectURIs...)
	}
	if src.WebOrigins != nil {
		cp.WebOrigins = append([]record.WebOrigin(nil), src.WebOrigins...)
	}
	return &cp
}

// updateClientNotOwningAuthenticationMode writes a client through one of the three non-authentication
// section endpoints (general settings, OAuth2 flows, token settings). UpdateClient writes every
// mutable column, so each attempt acquires the client row, re-reads it under that lock, clones the
// locked row, and applies only section's validated inputs onto it before writing (#245, #1157).
//
// That closes two classes of lost updates at once:
//   - Security-bearing authentication mode and secret: a save that loaded the client while public
//     cannot restore public mode or erase a secret set meanwhile, and a save that loaded it while
//     confidential cannot leave a newly public client with client credentials on or PKCE optional.
//   - Independent section edits: a save of one section preserves newer committed edits in the other
//     sections (and the admin console's lockout-protected switches, #1033 decision 1) and returns
//     the locked row's full state, including dont-update columns such as brand_id and DPoP.
//
// THE ACQUISITION IS NOT DECORATION, and taking it out reopens the window rather than merely
// slowing it down. A re-read is not atomic with the write that follows it: another transaction
// can commit in the gap between them, and this write then carries the value read before that
// commit. On mysql and postgres the re-read does not even wait for an in-flight writer, so the
// window is that writer's whole transaction rather than the gap between two statements; SQL
// Server's shared locks narrow it and do not close it. AcquireClientRow takes the row first, so
// the re-read happens under this transaction's own lock and nothing can get between it and the
// write. Measured on all four engines during #245's final review: a writer that re-read without
// first acquiring the row restored public mode over a concurrent confidential flip (#245).
//
// Client.ApplyPublicClientInvariants runs on every attempt after section.apply and before the write
// so a public client always stores client_credentials_enabled false and pkce_required true (#245).
//
// Main general-settings saves (PUT /clients/{id}) compare all 18 expectedSettings fields
// byte-for-byte against the locked row (after the locked defaultACRLevel applicability check and
// before identifier validation, rename revocation, or writes) and return errClientSettingsChanged
// on mismatch (#1202 decision 6). Two concurrent saves of OAuth2 flows or token settings still
// last-write-wins for the fields that section owns.
//
// settings is the settings save's own writes, nil for every other caller. A submitted nonblank
// defaultACRLevel is rechecked against the locked row's AuthorizationCodeEnabled before any rename
// or write, refusing with handler.client.default_acr_not_applicable if authorization code was
// switched off meanwhile (#1157 decision 4); an omitted or whitespace-only level keeps the locked
// row's level. Its identifier is decided against the locked row, never against the copy loaded at
// the top of the request (#710 decision 4): one that differs from the locked row's is held to the
// format, uniqueness and resource-name checks on this transaction, and refused with nothing written
// when one fails; one that equals the locked row's byte for byte is not checked, keeping a
// self-registered client's 40-character identifier editable (#108 decision 17) and a row naming a
// resource from before #151 editable. Then SetClientIdentifier writes it only when it differs, and
// a write that changed the identifier revokes the client's grants in the same transaction.
//
// The settings save's Remember consent is nil for a save without it, which leaves the locked value
// alone. A supplied value is decided against the mode the locked row holds and the mode the request
// originally loaded (#711 decisions 4 and 5): a confidential client is stored on whatever was sent;
// a public one takes the value only when the request also loaded it public.
//
// loaded is never mutated; only its ID and original IsPublic mode are read before the transaction,
// and each attempt clones the locked row, applies section onto it, and returns the committed
// attempt's client on success.
//
// Every caller (including authserver:manage) takes AcquireManagePermissionRow ahead of
// AcquireClientRow on every attempt, returning errClientNotFound if the row disappeared; callers
// below authserver:manage pass recheckTargetCeiling true to re-check the client target ceiling
// against the locked row before any defaultACRLevel check, identifier validation or writes
// (#1135 decisions 2, 3 and 5).
func updateClientNotOwningAuthenticationMode(ctx context.Context, database clientsDatabase, loaded *record.Client,
	section clientSectionSave, recheckTargetCeiling bool) (*record.Client, error) {
	result, err := saveClientNotOwningAuthenticationMode(ctx, database, loaded, section, true, recheckTargetCeiling)
	if err != nil {
		return nil, err
	}
	return result.client, nil
}

// clientSaveResult is the committed outcome of a non-authentication client section save: the
// written client record, whether a settings save changed the identifier (and so revoked grants),
// what that revocation revoked, and the locked row's allow_remembered_browser before the settings
// save applied its changes, which the handler audits after commit.
type clientSaveResult struct {
	client                    *record.Client
	renamed                   bool
	oldAllowRememberedBrowser bool
	revocation                revocation.ClientGrantResult
}

// clientAuthenticationResult is the committed outcome of an authentication save: the written
// client record, whether a public save actually transitioned the client from confidential to
// public, and what that revocation revoked.
type clientAuthenticationResult struct {
	client       *record.Client
	becamePublic bool
	revocation   revocation.ClientGrantResult
}

// saveClientNotOwningAuthenticationMode is updateClientNotOwningAuthenticationMode answering the
// committed client and what the identifier's write came to, for the settings save, which records
// the rename's revocation.
//
// A change of the identifier revokes the client's grants, in the transaction that writes it, by the
// sweep the switch to public uses, under ReasonClientIdentifierChanged (#710 decision 5). A refresh
// token names its client by row, so no check of the token can tell its client was renamed: a grant
// refreshed afterwards would be given an ID token whose aud is not the one its sign-in got, which
// OpenID Connect Core 1.0 section 12.2 forbids. What decides it is SetClientIdentifier's answer under
// the row's lock, never a comparison with the copy the request loaded, as the switch to public is
// decided by SetClientPublic's (#245): a rename another save committed meanwhile leaves this save's
// identifier already in the row, which is no change and revokes nothing. revocation.RevokeClientGrantsTx
// opens the transaction, so the rename and its sweep commit together or not at all.
func saveClientNotOwningAuthenticationMode(ctx context.Context, database clientsDatabase, loaded *record.Client,
	section clientSectionSave, lockManage, recheckTargetCeiling bool) (clientSaveResult, error) {
	// Taken before the transaction: each attempt builds from the row locked in that attempt and
	// decides Remember consent against the mode the request originally loaded.
	clientID := loaded.ID
	loadedPublic := loaded.IsPublic

	// Opened through RunInTransaction, so a deadlock reruns the lock acquisition, the re-read,
	// any target-ceiling recheck and the write together (#301, #1135). Safe to rerun: each attempt
	// clones the row locked in that attempt, applies immutable section inputs and
	// ApplyPublicClientInvariants, and publishes its result only on completion. The settings save's
	// transaction is opened through revocation.RevokeClientGrantsTx, which also reruns it once
	// after a unique violation: a family record lost to a containment, or an identifier another
	// client took between this save's check and its write, which the rerun's check then refuses as
	// in use.
	if section.settings == nil {
		var saved *record.Client
		err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			saved = nil
			attempt, _, _, writeErr := writeClientNotOwningAuthenticationMode(ctx, database, tx, clientID, section, loadedPublic, lockManage, recheckTargetCeiling)
			if writeErr != nil {
				return writeErr
			}
			saved = attempt
			return nil
		})
		if err != nil {
			return clientSaveResult{}, err
		}
		return clientSaveResult{client: saved}, nil
	}

	var saved *record.Client
	var renamed bool
	var oldAllowRememberedBrowser bool
	revokeResult, err := revocation.RevokeClientGrantsTx(ctx, database, clientID, revocation.ReasonClientIdentifierChanged,
		func(tx *sql.Tx) (bool, error) {
			saved = nil
			renamed = false
			oldAllowRememberedBrowser = false
			attempt, attemptRenamed, attemptOldAllowRememberedBrowser, writeErr := writeClientNotOwningAuthenticationMode(ctx, database, tx, clientID, section, loadedPublic, lockManage, recheckTargetCeiling)
			if writeErr != nil {
				return false, writeErr
			}
			saved = attempt
			renamed = attemptRenamed
			oldAllowRememberedBrowser = attemptOldAllowRememberedBrowser
			return attemptRenamed, nil
		})
	if err != nil {
		return clientSaveResult{}, err
	}
	return clientSaveResult{
		client:                    saved,
		renamed:                   renamed,
		oldAllowRememberedBrowser: oldAllowRememberedBrowser,
		revocation:                revokeResult,
	}, nil
}

// writeClientNotOwningAuthenticationMode is the body of updateClientNotOwningAuthenticationMode's
// transaction, on tx. It locks the client row, builds a fresh attempt client from that locked row
// and section's validated inputs, and returns it along with whether the settings save's identifier
// write changed the identifier (false for every other save) and the locked row's
// allow_remembered_browser before section.apply ran. When lockManage is true, it takes
// AcquireManagePermissionRow ahead of AcquireClientRow; when recheckTargetCeiling is true, it
// re-checks the client target ceiling against the locked row (#1116 decision 15, #1135 decisions
// 2 and 3).
func writeClientNotOwningAuthenticationMode(ctx context.Context, database clientsDatabase, tx *sql.Tx,
	clientID int64, section clientSectionSave, loadedPublic, lockManage, recheckTargetCeiling bool) (*record.Client, bool, bool, error) {
	if lockManage {
		if _, err := database.AcquireManagePermissionRow(ctx, tx); err != nil {
			return nil, false, false, errs.Wrap(err, "unable to take the administrators' lock")
		}
	}
	// Exclusion changes share the settings lock with deployment replacements.
	// Take all locking reads before the ordinary client read on MySQL.
	var deployment *record.Settings
	var actor *record.User
	if s := section.settings; s != nil && s.checkMethods {
		var err error
		if s.actorID > 0 {
			actor, err = database.GetUserByIDForUpdate(ctx, tx, s.actorID)
			if err != nil {
				return nil, false, false, err
			}
			if err = checkSignInMethodsActor(actor, s.actorSubject); err != nil {
				return nil, false, false, err
			}
		}
		deployment, err = database.GetSettingsByIDForShare(ctx, tx, 1)
		if err != nil {
			return nil, false, false, err
		}
		if deployment == nil {
			return nil, false, false, reqctx.ErrNoSettings
		}
	}
	if err := database.AcquireClientRow(ctx, tx, clientID); err != nil {
		return nil, false, false, err
	}

	current, err := database.GetClientByID(ctx, tx, clientID)
	if err != nil {
		return nil, false, false, err
	}
	if current == nil {
		return nil, false, false, errClientNotFound
	}
	if recheckTargetCeiling {
		if err = checkClientTargetCeilingTx(ctx, database, tx, current); err != nil {
			return nil, false, false, err
		}
	}

	settings := section.settings
	if settings != nil && settings.defaultACRLevel != nil && !current.AuthorizationCodeEnabled {
		return nil, false, false, i18n.NewLocalizedError(i18n.ErrCodeClientDefaultACRNotApplicable, nil)
	}
	if settings != nil && settings.expected != nil && !clientMatchesExpectedSettings(current, *settings.expected) {
		return nil, false, false, errClientSettingsChanged
	}
	if settings != nil && settings.identifier != current.ClientIdentifier {
		if err = checkClientIdentifierChange(ctx, database, tx, settings.identifierValidator, settings.identifier, clientID); err != nil {
			return nil, false, false, err
		}
	}

	oldAllowRememberedBrowser := current.AllowRememberedBrowser
	attempt := cloneClient(current)
	section.apply(attempt)
	attempt.ApplyPublicClientInvariants()

	if deployment != nil {
		registry := settings.registry
		policy := registry.ParsePolicy(deployment).Usable
		if level := registry.BlockedLevel(policy.ForClient(attempt), deployment); level != 0 {
			return nil, false, false, clientMethodRefusal(attempt, level, "disabledSignInMethods")
		}
		if attempt.IsSystemLevelClient() && actor != nil {
			if accessErr := registry.ValidateAdminSignInAccess(policy, deployment, actor, attempt); accessErr != nil {
				return nil, false, false, accessErr
			}
		}
	}

	// The settings save's narrow writes go ahead of the whole-row save. Each sets updated_at, and
	// the whole-row save's is the one the answer carries, so it is the last to set it and the row
	// holds the timestamp the save answers.
	renamed := false
	if settings != nil {
		// The write decides, under the row's lock, whether the identifier changes, and so whether
		// the client's grants are revoked; either way the row now holds the one submitted.
		renamed, err = database.SetClientIdentifier(ctx, tx, attempt.ID, settings.identifier)
		if err != nil {
			return nil, false, false, err
		}
		attempt.ClientIdentifier = settings.identifier

		rememberLoadedPublic := loadedPublic
		if settings.expected != nil {
			rememberLoadedPublic = settings.expected.IsPublic
		}
		if err = writeSettingsRememberConsent(ctx, database, tx, attempt, settings, current.IsPublic, rememberLoadedPublic); err != nil {
			return nil, false, false, err
		}
	}

	if err = database.UpdateClient(ctx, tx, attempt); err != nil {
		return nil, false, false, err
	}
	return attempt, renamed, oldAllowRememberedBrowser, nil
}

// saveClientAuthentication runs the authentication save transaction (public or confidential) from
// immutable validated inputs, cloning the client row locked in each attempt and publishing only
// the committing attempt's result so concurrent edits in other sections survive and a rolled-back
// attempt leaks neither fields nor transition flags into a retry (#1157).
func saveClientAuthentication(ctx context.Context, database clientsDatabase, clientID int64,
	auth clientAuthenticationSave, recheckCeiling bool) (clientAuthenticationResult, error) {
	if auth.isPublic {
		var saved *record.Client
		var becamePublic bool
		result, err := revocation.RevokeClientGrantsTx(ctx, database, clientID, revocation.ReasonClientBecamePublic, func(tx *sql.Tx) (bool, error) {
			saved = nil
			becamePublic = false
			if recheckCeiling {
				if _, lockErr := database.AcquireManagePermissionRow(ctx, tx); lockErr != nil {
					return false, errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
				if acquireErr := database.AcquireClientRow(ctx, tx, clientID); acquireErr != nil {
					return false, acquireErr
				}
				locked, readErr := database.GetClientByID(ctx, tx, clientID)
				if readErr != nil {
					return false, readErr
				}
				if locked == nil {
					return false, errs.New("client no longer exists")
				}
				if ceilingErr := checkClientTargetCeilingTx(ctx, database, tx, locked); ceilingErr != nil {
					return false, ceilingErr
				}
			}
			attemptBecamePublic, err := database.SetClientPublic(ctx, tx, clientID)
			if err != nil {
				return false, err
			}
			// A public client never introspects, so its introspection resources go in the
			// same transaction, under the row SetClientPublic took: a save adding to the list
			// reads the client under that row, so none can leave a public client holding one
			// (#676 decision 14). Run on every save to public, as the list of a client already
			// public is empty, and clearing an empty list writes nothing.
			if err := database.DeleteClientIntrospectionResourcesByClientID(ctx, tx, clientID); err != nil {
				return false, err
			}
			// Read the locked row after SetClientPublic and before UpdateClient. SetClientPublic
			// acquired the row and turned Remember consent off and cleared token_endpoint_auth_method
			// only if it actually made the client public (#708 decision 5, #711 decision 5). Cloning
			// this locked row preserves those transition results together with newer settings,
			// non-overridden flows, tokens, client_identifier and other dont-update columns (#710
			// decision 4, #1157).
			current, readErr := database.GetClientByID(ctx, tx, clientID)
			if readErr != nil {
				return false, readErr
			}
			if current == nil {
				return false, errs.New("client no longer exists")
			}
			attempt := cloneClient(current)
			auth.apply(attempt)
			// Client credentials off and PKCE required, from the one definition every writer
			// that can persist those two columns shares (#245).
			attempt.ApplyPublicClientInvariants()
			if err := database.UpdateClient(ctx, tx, attempt); err != nil {
				return false, err
			}
			saved = attempt
			becamePublic = attemptBecamePublic
			return attemptBecamePublic, nil
		})
		if err != nil {
			return clientAuthenticationResult{}, err
		}
		return clientAuthenticationResult{
			client:       saved,
			becamePublic: becamePublic,
			revocation:   result,
		}, nil
	}

	// A confidential client always remembers consent, so the switch to confidential, and
	// a confidential save, writes Remember consent on. In the transaction that writes the
	// mode, because UpdateClient leaves the column out: written apart, a switch to public
	// committed between the two would be left with Remember consent on (#711 decision 4).
	// SetClientRememberConsent runs before UpdateClient so UpdateClient is the last write
	// setting updated_at; the reply carries the timestamp supplied to that final write, with
	// storage subject to database precision (#1157 decision 6).
	//
	// For callers below authserver:manage, AcquireManagePermissionRow comes ahead of
	// AcquireClientRow and the credentials ceiling is re-checked against the locked row
	// (#1116 decision 15). AcquireClientRow takes the row lock before any ordinary read so
	// MySQL snapshots stay unfixed until the row is held; cloning that locked row preserves
	// newer settings, flows, tokens and dont-update columns such as TokenEndpointAuthMethod
	// and ClientIdentifier (#708 decision 5, #710 decision 4, #1157). Safe to rerun after a
	// deadlock: the acquisition, re-read and fixed-value writes rerun together on a fresh
	// attempt copy.
	var saved *record.Client
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		saved = nil
		if recheckCeiling {
			if _, lockErr := database.AcquireManagePermissionRow(ctx, tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
		}
		if err := database.AcquireClientRow(ctx, tx, clientID); err != nil {
			return err
		}
		current, err := database.GetClientByID(ctx, tx, clientID)
		if err != nil {
			return err
		}
		if current == nil {
			return errs.New("client no longer exists")
		}
		if recheckCeiling {
			if ceilingErr := checkClientCredentialsCeilingTx(ctx, database, tx, current); ceilingErr != nil {
				return ceilingErr
			}
		}
		attempt := cloneClient(current)
		auth.apply(attempt)
		attempt.ApplyPublicClientInvariants()
		if err := database.SetClientRememberConsent(ctx, tx, attempt.ID, true); err != nil {
			return err
		}
		attempt.RememberConsent = true
		if err := database.UpdateClient(ctx, tx, attempt); err != nil {
			return err
		}
		saved = attempt
		return nil
	})
	if err != nil {
		return clientAuthenticationResult{}, err
	}
	return clientAuthenticationResult{client: saved}, nil
}

// writeSettingsRememberConsent writes the settings save's Remember consent, decided against the
// mode the row holds under the lock and the mode the request loaded, and leaves it alone for a save
// without it.
func writeSettingsRememberConsent(ctx context.Context, database clientsDatabase, tx *sql.Tx,
	client *record.Client, settings *clientSettingsSave, rowPublic, loadedPublic bool) error {
	if settings.rememberConsent == nil {
		return nil
	}
	var remember bool
	switch {
	case !rowPublic:
		remember = true
	case loadedPublic:
		remember = *settings.rememberConsent
	default:
		return nil
	}
	if err := database.SetClientRememberConsent(ctx, tx, client.ID, remember); err != nil {
		return err
	}
	client.RememberConsent = remember
	return nil
}

// checkClientIdentifierChange holds an identifier the client is being renamed to to the identifier
// format, refuses one another client holds, and one a resource holds (#151), reading on tx. A
// refusal is the *i18n.LocalizedError the save answers; a failed lookup is an error, never read as
// "no clash".
func checkClientIdentifierChange(ctx context.Context, database clientsDatabase, tx *sql.Tx,
	validator *inputvalidation.IdentifierValidator, identifier string, clientID int64) error {

	if err := validator.Validate(identifier, true); err != nil {
		return err
	}

	existingClient, err := database.GetClientByClientIdentifier(ctx, tx, identifier)
	if err != nil {
		return errs.Wrap(err, "database error checking client existence by identifier for update")
	}
	if existingClient != nil && existingClient.ID != clientID {
		return i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierInUse, nil)
	}

	clashingResource, err := database.GetResourceByResourceIdentifier(ctx, tx, identifier)
	if err != nil {
		return errs.Wrap(err, "database error checking resource by client identifier for update")
	}
	if clashingResource != nil {
		return i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierNamesResource, nil)
	}
	return nil
}

// HandleClientsGet - GET /api/v1/admin/clients
func HandleClientsGet(
	database clientsDatabase,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		clients, err := database.GetAllClients(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all clients"))
			return
		}

		// Load the redirect URIs, sign-out redirect URIs and web origins of each client
		for i := range clients {
			err = database.ClientLoadRedirectURIs(r.Context(), nil, &clients[i])
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs"), "client_id", clients[i].ID)
				return
			}

			err = database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, &clients[i])
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs"), "client_id", clients[i].ID)
				return
			}

			err = database.ClientLoadAccountReturnURIs(r.Context(), nil, &clients[i])
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs"), "client_id", clients[i].ID)
				return
			}

			err = database.ClientLoadWebOrigins(r.Context(), nil, &clients[i])
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins"), "client_id", clients[i].ID)
				return
			}
		}

		clientResponses := apimapping.ToClientResponses(r.Context(), clients)

		response := api.GetClientsResponse{
			Clients: clientResponses,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleClientGet - GET /api/v1/admin/clients/{id}
//
// The client's secret is not in this response: it is read from HandleClientSecretGet, which
// admin-read cannot reach and which records the read (#402 decision 8, #403).
func HandleClientGet(
	database clientsDatabase,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID"), "client_id", id)
			return
		}

		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Load the redirect URIs, sign-out redirect URIs and web origins
		err = database.ClientLoadRedirectURIs(r.Context(), nil, client)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs"), "client_id", client.ID)
			return
		}

		err = database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs"), "client_id", client.ID)
			return
		}

		err = database.ClientLoadAccountReturnURIs(r.Context(), nil, client)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs"), "client_id", client.ID)
			return
		}

		err = database.ClientLoadWebOrigins(r.Context(), nil, client)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins"), "client_id", client.ID)
			return
		}

		// Do not include permissions in this endpoint for consistency with users/groups

		clientResponse := apimapping.ToClientResponse(r.Context(), client)
		if client.IsSystemLevelClient() {
			rotation, rotErr := database.GetAdminConsoleSecretRotationByClientID(r.Context(), nil, client.ID)
			if rotErr != nil {
				writeInternalServerError(w, r, errs.Wrap(rotErr, "database error getting admin console secret rotation status"), "client_id", client.ID)
				return
			}
			clientResponse.SecretRotation = apimapping.ToClientSecretRotationStatusResponse(rotation)
		}

		callerCan, err := clientCallerCan(r, database, client)
		if err != nil {
			writeInternalServerError(w, r, err, "client_id", client.ID)
			return
		}

		response := api.GetClientResponse{
			Client:         *clientResponse,
			GlobalSettings: apimapping.ToClientGlobalSettingsResponse(settings, client),
			CallerCan:      callerCan,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleClientSecretGet - GET /api/v1/admin/clients/{id}/secret
//
// The one route that answers a client's secret, decrypted, and only to manage-clients or manage:
// admin-read, which reads every client, reaches no credential. A read that discloses a secret is
// recorded as viewed_client_secret; a client holding none is answered an empty one and records
// nothing, since nothing was disclosed (#402 decision 8, #403).
func HandleClientSecretGet(
	database clientsDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage reads an administrator client's secret, which is signing in as it
		// (#402 decisions 1 and 8), a Trusted First-Party client's secret (#1278), or the secret of a
		// client listed for the authserver resource's tokens (#676 decision 14).
		if !clientCredentialsCeilingAllows(w, r, database, auditLogger, client) {
			return
		}

		response := api.GetClientSecretResponse{}
		if client.ClientSecretEncrypted != nil {
			response.ClientSecret, err = dataCipher.Decrypt(client.ClientSecretEncrypted)
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "unable to decrypt client secret"), "client_id", client.ID)
				return
			}
			auditLogger.Log(r.Context(), audit.EventViewedClientSecret, map[string]interface{}{
				"client_id":         client.ID,
				"client_identifier": client.ClientIdentifier,
				"logged_in_user":    callerSubject(r),
			})
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleClientDelete - DELETE /api/v1/admin/clients/{id}
func HandleClientDelete(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for deletion"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if client.IsSystemLevelClient() {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientSystemLevelDeleteNotAllowed, nil))
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Every
		// deletion takes the administrators' lock ahead of the client row so cascading
		// clients_roles removals serialize with role holder counts and reach; callers below
		// authserver:manage also re-check the target ceiling under it (#1116 decision 15).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if acquireErr := database.AcquireClientRow(r.Context(), tx, client.ID); acquireErr != nil {
					return acquireErr
				}
				current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
				if readErr != nil {
					return readErr
				}
				if current != nil {
					if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
						return ceilingErr
					}
				}
			}
			return database.DeleteClient(r.Context(), tx, client.ID)
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error deleting client"), "client_id", client.ID, "client_identifier", client.ClientIdentifier)
			return
		}

		auditLogger.Log(r.Context(), audit.EventDeletedClient, map[string]interface{}{
			"client_id":         client.ID,
			"client_identifier": client.ClientIdentifier,
			"logged_in_user":    callerSubject(r),
		})

		resp := api.SuccessResponse{Success: true}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleClientCreatePost - POST /api/v1/admin/clients
func HandleClientCreatePost(
	database clientsDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		var req api.CreateClientRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate client identifier present
		if strings.TrimSpace(req.ClientIdentifier) == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierRequired, nil))
			return
		}

		// Validate description length
		const maxLengthDescription = 100
		if inputvalidation.TextLength(req.Description) > maxLengthDescription {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
			return
		}

		if err := accountvalidation.ValidateNoAngleBrackets(req.Description, i18n.ErrCodeDescriptionAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate display name
		trimmedDisplayName := strings.TrimSpace(req.DisplayName)
		const maxLengthDisplayName = 100
		if inputvalidation.TextLength(trimmedDisplayName) > maxLengthDisplayName {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDisplayNameTooLong, map[string]any{"max": maxLengthDisplayName}))
			return
		}

		if err := accountvalidation.ValidateNoAngleBrackets(trimmedDisplayName, i18n.ErrCodeDisplayNameAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate identifier format
		if err := identifierValidator.Validate(req.ClientIdentifier, true); err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Check uniqueness
		existingClient, err := database.GetClientByClientIdentifier(r.Context(), nil, req.ClientIdentifier)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking client existence by identifier"), "client_identifier", req.ClientIdentifier)
			return
		}
		if existingClient != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierInUse, nil))
			return
		}

		// A client identifier may not name a resource either. The two namespaces are separate
		// tables with separate uniqueness checks, and a string held by both makes an access
		// token's aud resolvable as a client, which is how a session-bound access token passed
		// every ID-token-hint check in #109's logout (#151). Under concurrency the check is
		// advisory: no index spans the two tables, so this create and a resource create naming
		// the same string, overlapping, can both commit; the startup warning reports such a pair.
		clashingResource, err := database.GetResourceByResourceIdentifier(r.Context(), nil, req.ClientIdentifier)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking resource by client identifier"), "client_identifier", req.ClientIdentifier)
			return
		}
		if clashingResource != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierNamesResource, nil))
			return
		}

		// Generate and encrypt client secret
		clientSecret := securerandom.String(60)
		clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "failed to encrypt client secret"))
			return
		}

		// Admin client creation defaults to allowing remembered browsers, even when the preference
		// is dormant because authorization code flow is off, unless the caller explicitly sends
		// false (#1168 decisions 2 and 4).
		allowRememberedBrowser := true
		if req.AllowRememberedBrowser != nil {
			allowRememberedBrowser = *req.AllowRememberedBrowser
		}

		// Create client model mimicking current implementation defaults
		client := &record.Client{
			ClientIdentifier:      strings.TrimSpace(req.ClientIdentifier),
			Description:           strings.TrimSpace(req.Description),
			DisplayName:           trimmedDisplayName,
			ShowDisplayName:       trimmedDisplayName != "",
			ClientSecretEncrypted: clientSecretEncrypted,
			IsPublic:              false,
			ConsentRequired:       false,
			// The create request makes a confidential client, and a confidential client always
			// remembers consent (#711 decision 4).
			RememberConsent:                         true,
			AllowRememberedBrowser:                  allowRememberedBrowser,
			Enabled:                                 true,
			DefaultACRLevel:                         record.ACRLevel2Optional,
			AuthorizationCodeEnabled:                req.AuthorizationCodeEnabled,
			ClientCredentialsEnabled:                req.ClientCredentialsEnabled,
			IncludeOpenIDConnectClaimsInAccessToken: record.ThreeStateSettingDefault.String(),
			IncludeOpenIDConnectClaimsInIDToken:     record.ThreeStateSettingDefault.String(),
		}

		if err := database.CreateClient(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error creating client"))
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventCreatedClient, map[string]interface{}{
			"client_id":                client.ID,
			"client_identifier":        client.ClientIdentifier,
			"allow_remembered_browser": client.AllowRememberedBrowser,
			"logged_in_user":           callerSubject(r),
		})

		// Load related fields for response consistency (fail if these operations fail)
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after create"), "client_id", client.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after create"), "client_id", client.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after create"), "client_id", client.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after create"), "client_id", client.ID)
			return
		}

		resp := api.CreateClientResponse{
			Client: *apimapping.ToClientResponse(r.Context(), client),
		}

		writeJSON(w, r, http.StatusCreated, resp)
	}
}

// HandleClientUpdatePut - PUT /api/v1/admin/clients/{id}
func HandleClientUpdatePut(database clientsDatabase, identifierValidator *inputvalidation.IdentifierValidator, auditLogger AuditLogger) http.HandlerFunc {
	return handleClientUpdatePutWithRegistry(database, identifierValidator, auditLogger, signinmethods.Default())
}

func handleClientUpdatePutWithRegistry(
	database clientsDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
	registry *signinmethods.Registry,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Shadow ExpectedSettings with json.RawMessage so malformed or wrong-typed expectedSettings
		// values surface as 400 VALIDATION_ERROR from parseExpectedClientSettings instead of
		// INVALID_REQUEST_BODY (#1202 decision 6).
		var rawReq struct {
			api.UpdateClientSettingsRequest
			ExpectedSettings json.RawMessage `json:"expectedSettings"`
		}
		rootObj, err := decodeStrictJSONBody(r, &rawReq)
		if err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		updateReq := rawReq.UpdateClientSettingsRequest

		expected, fieldErr := parseExpectedClientSettings(rootObj, updateReq.DisabledSignInMethods != nil)
		if fieldErr != nil {
			writeExpectedFieldError(w, fieldErr)
			return
		}

		// Validate client identifier
		if strings.TrimSpace(updateReq.ClientIdentifier) == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierRequired, nil))
			return
		}

		// Validate description length
		const maxLengthDescription = 100
		if inputvalidation.TextLength(updateReq.Description) > maxLengthDescription {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
			return
		}

		if err := accountvalidation.ValidateNoAngleBrackets(updateReq.Description, i18n.ErrCodeDescriptionAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Prepare the new identifier value
		trimmedClientIdentifier := strings.TrimSpace(updateReq.ClientIdentifier)

		// The two clients whose identifier may not change are refused for that reason before the new
		// identifier's format and uniqueness are checked: a rename that can never succeed is not
		// answered as though another identifier might (#522).
		//
		// System-level client protection: block identifier changes
		if client.IsSystemLevelClient() && trimmedClientIdentifier != client.ClientIdentifier {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientSystemLevelIdentifierFixed, nil))
			return
		}

		// Self-registered client protection: block identifier changes too. Until the created_via_dcr
		// column existed, the dcr_ identifier prefix was the only record that a client had
		// registered itself, so renaming one here erased that fact permanently: migration 000029
		// backfills from the prefix, and a client renamed before the upgrade is left unmarked, with
		// consent off, still issuing codes with no consent screen. The column makes new renames
		// harmless to the backfill, and blocking the rename keeps the prefix and the column saying
		// the same thing for anything that still reads a client identifier, a log line or an
		// operator's eye included (#108, decision 16).
		//
		// It blocks the rename and nothing else. Every other setting on a self-registered client
		// stays editable, Consent required above all: unticking it for one reviewed client is the
		// escape hatch this whole change rests on, so a guard that refused the update outright
		// would take away the remedy along with the risk.
		if client.CreatedViaDCR && trimmedClientIdentifier != client.ClientIdentifier {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientSelfRegisteredIdentifierFixed, nil))
			return
		}

		// The identifier's format, uniqueness and resource-name checks are not made here, against the
		// copy just loaded, but in the save's transaction, against the row as read under its lock,
		// and only when the identifier submitted differs from the row's: see
		// updateClientNotOwningAuthenticationMode (#710 decision 4).
		//
		// Skipping them for an unchanged identifier is load bearing rather than an optimisation. A
		// client that registered itself is given "dcr_" plus a UUID, which is 40 characters, and
		// IdentifierValidator.Validate caps an identifier at 38: re-checking an unchanged value
		// therefore rejected every update to every self-registered client, whatever the request was
		// trying to change. That made the escape hatch this change depends on unusable, since
		// turning consent off for one reviewed client is done on the same form (#108, decision 17).
		//
		// Compared byte for byte against what is stored, deliberately, rather than against the
		// trimmed value. "  same-identifier  " has always been refused as an invalid format and
		// still is; only a request submitting exactly what is already there skips the checks, which
		// makes the skip provably safe: an identifier that is already stored passed the same checks,
		// and the write leaves the bytes that are already in the row. The uniqueness query excludes
		// the client itself, so an unchanged identifier could only ever match its own row; and the
		// resource-name check, skipped with it, keeps a row that already holds a collision, from
		// before that check existed, editable everywhere else on this form (#151).

		// ACR level validation depending on AuthorizationCodeEnabled. Also rechecked under the
		// client row lock in writeClientNotOwningAuthenticationMode in case authorization code is
		// switched off before the save opens its transaction (#1157 decision 4).
		if !client.AuthorizationCodeEnabled && strings.TrimSpace(updateReq.DefaultACRLevel) != "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDefaultACRNotApplicable, nil))
			return
		}

		// The three optional URLs take one rule: a valid http or https link with a host, without
		// user information, at most 256 characters. The privacy policy and terms of service URLs are
		// linked from the consent screen whenever set, and an administrator's are not held to the
		// redirect URIs' hosts as a registration's are (#622 decision 12).
		websiteURL, refusal := validateOptionalClientURL(updateReq.WebsiteURL, expected.WebsiteURL, clientWebsiteURLRefusals)
		if refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}
		privacyPolicyURL, refusal := validateOptionalClientURL(updateReq.PrivacyPolicyURL, expected.PrivacyPolicyURL, clientPrivacyPolicyURLRefusals)
		if refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}
		termsOfServiceURL, refusal := validateOptionalClientURL(updateReq.TermsOfServiceURL, expected.TermsOfServiceURL, clientTermsOfServiceURLRefusals)
		if refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}

		description := updateReq.Description
		displayName := updateReq.DisplayName

		// Validate display name against the value that will be stored: unchanged values matching
		// expectedSettings.displayName stay verbatim (including outer whitespace and exact line
		// endings), while genuine edits are trimmed (#1202 decisions 1 and 10).
		displayNameToValidate := strings.TrimSpace(displayName)
		if displayName == expected.DisplayName {
			displayNameToValidate = displayName
		}

		// Validate display name length
		const maxLengthDisplayName = 100
		if inputvalidation.TextLength(displayNameToValidate) > maxLengthDisplayName {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDisplayNameTooLong, map[string]any{"max": maxLengthDisplayName}))
			return
		}

		if err := accountvalidation.ValidateNoAngleBrackets(displayNameToValidate, i18n.ErrCodeDisplayNameAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}

		var defaultACRLevel *record.ACRLevel
		if client.AuthorizationCodeEnabled && strings.TrimSpace(updateReq.DefaultACRLevel) != "" {
			acrLevel, err := record.ACRLevelFromString(updateReq.DefaultACRLevel)
			if err != nil {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientDefaultACRInvalid, nil))
				return
			}
			defaultACRLevel = &acrLevel
		}

		// The admin console's own client cannot be disabled (#1033 decision 1). Answered after
		// this endpoint's own 400s and 404 and before the target ceiling.
		if client.IsSystemLevelClient() && !updateReq.Enabled {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientAdminConsoleDisableNotAllowed, nil))
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2 and 3).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		settings := &clientSettingsSave{
			registry:               registry,
			identifier:             updateReq.ClientIdentifier,
			identifierValidator:    identifierValidator,
			description:            description,
			websiteURL:             websiteURL,
			privacyPolicyURL:       privacyPolicyURL,
			termsOfServiceURL:      termsOfServiceURL,
			displayName:            displayName,
			enabled:                updateReq.Enabled,
			consentRequired:        updateReq.ConsentRequired,
			rememberConsent:        cloneBoolPtr(updateReq.RememberConsent),
			showLogo:               updateReq.ShowLogo,
			showDisplayName:        updateReq.ShowDisplayName,
			showDescription:        updateReq.ShowDescription,
			showWebsiteURL:         updateReq.ShowWebsiteURL,
			defaultACRLevel:        defaultACRLevel,
			allowRememberedBrowser: cloneBoolPtr(updateReq.AllowRememberedBrowser),
			expected:               &expected,
		}
		if ids := updateReq.DisabledSignInMethods; ids != nil {
			if !registry.ValidExclusions(*ids) {
				writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeClientInvalidMethods, nil), "disabledSignInMethods"))
				return
			}
			encoded, encErr := signinmethods.EncodeLevelMethods(*ids)
			if encErr != nil {
				writeInternalServerError(w, r, encErr)
				return
			}
			settings.disabledMethods = &encoded
			settings.checkMethods = !slices.Equal(expected.DisabledSignInMethods, *ids)
		}
		if client.IsSystemLevelClient() && (settings.checkMethods || (defaultACRLevel != nil && string(*defaultACRLevel) != expected.DefaultACRLevel)) {
			settings.checkMethods = true
			var ok bool
			settings.actorID, settings.actorSubject, ok = signInMethodsActor(w, r)
			if !ok {
				return
			}
		}
		if settings.changesPolicy() && middleware.AdminVerificationDue(r, time.Now()) {
			middleware.ChallengeAdminVerification(w, r)
			return
		}
		saveResult, saveErr := saveClientNotOwningAuthenticationMode(r.Context(), database, client, clientSectionSave{settings: settings}, true, !holdsManage)
		if handleAdministratorChangeRefused(w, r, auditLogger, saveErr) {
			return
		}
		if errors.Is(saveErr, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(saveErr, errClientSettingsChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.ClientSettingsChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if saveErr != nil {
			if refuseSignInMethodsActor(w, r, saveErr) {
				return
			}
			var accessErr *signinmethods.AdminAccessError
			if errors.As(saveErr, &accessErr) {
				field := "disabledSignInMethods"
				if updateReq.DisabledSignInMethods == nil || slices.Equal(*updateReq.DisabledSignInMethods, expected.DisabledSignInMethods) {
					field = "defaultAcrLevel"
				}
				writeValidationError(w, r, signInMethodsAdminAccessRefusal(accessErr, field))
				return
			}
			var refusal *i18n.LocalizedError
			if errors.As(saveErr, &refusal) {
				writeValidationError(w, r, saveErr)
				return
			}
			writeInternalServerError(w, r, errs.Wrap(saveErr, "database error updating client"), "client_id", client.ID, "client_identifier", client.ClientIdentifier)
			return
		}
		saved := saveResult.client

		// The write's transaction has committed: it is recorded now, before the reads building the
		// answer, whose failure answers 500 but does not undo the change. A rename revoked the
		// client's grants in that transaction, and is recorded so for every rename, also one that
		// found nothing to revoke (#710 decision 5).
		if saveResult.renamed {
			revocation.LogRevokedClientGrants(r.Context(), auditLogger, saved.ID,
				revocation.ReasonClientIdentifierChanged, callerSubject(r), saveResult.revocation)
		}
		oldPolicy := map[string]any{"allow_remembered_browser": saveResult.oldAllowRememberedBrowser}
		newPolicy := map[string]any{"allow_remembered_browser": saved.AllowRememberedBrowser}
		if ids := updateReq.DisabledSignInMethods; ids != nil && !slices.Equal(*ids, expected.DisabledSignInMethods) {
			oldPolicy["disabled_sign_in_methods"] = expected.DisabledSignInMethods
			newPolicy["disabled_sign_in_methods"] = *ids
		}
		auditLogger.Log(r.Context(), audit.EventUpdatedClientSettings, map[string]interface{}{
			"client_id":      saved.ID,
			"logged_in_user": callerSubject(r),
			"old":            oldPolicy,
			"new":            newPolicy,
		})

		// Load related fields for response consistency
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after update"), "client_id", saved.ID)
			return
		}

		response := api.UpdateClientResponse{
			Client: *apimapping.ToClientResponse(r.Context(), saved),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleClientAuthenticationPut - PUT /api/v1/admin/clients/{id}/authentication
// Changes client's public/confidential mode and client secret.
func HandleClientAuthenticationPut(
	database clientsDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for authentication update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateClientAuthenticationRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		authSave := clientAuthenticationSave{isPublic: req.IsPublic}
		if req.IsPublic {
			// The admin console's own client cannot be made public (#1033 decision 1). Answered
			// after this endpoint's own 400s and 404 and before the credentials ceiling.
			if client.IsSystemLevelClient() {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientAuthenticationAdminConsolePublicNotAllowed, nil))
				return
			}
		} else {
			// Direct replacement of the admin console's own client secret is blocked; operators
			// must use the staged rotation procedure (#1033).
			if client.IsSystemLevelClient() {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientAuthenticationAdminConsoleSecretRotationRequired, nil))
				return
			}
			// Confidential: require strong secret
			if validateErr := clientsecret.ValidateSecret(req.ClientSecret); validateErr != nil {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientSecretInvalid, nil))
				return
			}

			enc, encryptErr := dataCipher.Encrypt(req.ClientSecret)
			if encryptErr != nil {
				writeInternalServerError(w, r, errs.Wrap(encryptErr, "failed to encrypt client secret"), "client_id", client.ID)
				return
			}
			authSave.clientSecretEncrypted = enc
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1), or sets the
		// secret of a client listed for the authserver resource's tokens (#676 decision 14). Making
		// such a client public clears that list, which the ceiling reads off the client as written.
		// Re-checked inside the transaction under the administrators' lock (#1116 decision 15).
		ceilingClient := *client
		ceilingClient.IsPublic = authSave.isPublic
		if !clientCredentialsCeilingAllows(w, r, database, auditLogger, &ceilingClient) {
			return
		}
		holdsManage := callerHoldsManage(r)

		// The confidential-to-public transition is the one that REMOVES the requirement for the
		// client to authenticate, so it is the one that revokes: every grant this client holds
		// was issued on the understanding that redeeming it took a secret, and after this write
		// nothing is presented at all. The reverse transition closes a window rather than opening
		// one, and rotating a confidential client's secret leaves the requirement in place;
		// revoking on either would sign real users out to protect against nothing (#245).
		//
		// The client write and the revocation share one transaction so the secret cannot be
		// destroyed while the grants it was protecting survive. The audit event is emitted after
		// the commit, because a logged revocation that then rolled back would be a false record.
		//
		// WHICH TRANSITION THIS IS, IS DECIDED BY THE WRITE ITSELF, not by comparing against a
		// copy of the client. The two are not the same row: a concurrent request can make this
		// client confidential and issue it a grant between any read and the write that follows
		// it, and a classification taken from the stale side then reads "already public", skips
		// the revocation, and commits a public client holding grants that were issued while a
		// secret was required. SetClientPublic answers it with the statements that perform the
		// change, which is the only way the answer and the change cannot disagree (#245, final
		// review finding 1, decision 17).
		authResult, err := saveClientAuthentication(r.Context(), database, client.ID, authSave, !holdsManage)
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client authentication"), "client_id", client.ID)
			return
		}
		saved := authResult.client

		// Only a write that really performed the transition gets the event. A save of an
		// already-public client revoked nothing and must not claim to.
		if authResult.becamePublic {
			revocation.LogRevokedClientGrants(r.Context(), auditLogger, saved.ID,
				revocation.ReasonClientBecamePublic, callerSubject(r), authResult.revocation)
		}

		// Either branch has committed its write by here: it is recorded now, before the reads
		// building the answer, whose failure answers 500 but does not undo the change.
		auditLogger.Log(r.Context(), audit.EventUpdatedClientAuthentication, map[string]interface{}{
			"client_id":      saved.ID,
			"logged_in_user": callerSubject(r),
		})

		// Load related fields for response consistency
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after auth update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after auth update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after auth update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after auth update"), "client_id", saved.ID)
			return
		}

		resp := api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), saved)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleClientAdministrativeScopesPut - PUT /api/v1/admin/clients/{id}/administrative-scopes
//
// Switches whether the client may request the administrative authserver scopes on a user's behalf,
// and answers the client as it now is. The route admits the clients scopes, and the handler reserves
// the switch to authserver:manage, either way and on any client, because an allowed client is an
// administrator client (#499 decisions 4 and 5).
//
// The admin console's client is always allowed, whatever its row holds, so switching it off is
// refused 400, as renaming it is, rather than stored as a value the server would not apply. The
// request's own 400s and 404 are answered before the ceiling, and the switch is recorded as
// updated_client_administrative_scopes as soon as it is written, before the reads answering it can
// fail (#499 decision 9).
func HandleClientAdministrativeScopesPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for administrative scopes update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateClientAdministrativeScopesRequest
		if err = json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		// Absent or null is refused rather than read as false: a body that says nothing must not
		// switch the allowance off.
		if req.Allowed == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientAdministrativeScopesAllowedRequired, nil))
			return
		}
		allowed := *req.Allowed

		if client.IsSystemLevelClient() && !allowed {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientAdministrativeScopesConsoleAlwaysAllowed, nil))
			return
		}

		// Only authserver:manage switches the allowance (#499 decision 4).
		if !allowanceCeilingAllows(w, r, auditLogger, client) {
			return
		}

		// Runs inside a transaction whose first statement takes the administrators' lock so a
		// concurrent write re-reading whether this client is an administrator sees the switch
		// (#1116 decision 15).
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			return database.SetClientAdministrativeScopesAllowed(r.Context(), tx, client.ID, allowed)
		})
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client administrative scopes allowance"), "client_id", client.ID)
			return
		}

		// The transaction has committed: it is recorded now, before the reads building the answer,
		// whose failure answers 500 but does not undo the switch.
		auditLogger.Log(r.Context(), audit.EventUpdatedClientAdministrativeScopes, map[string]interface{}{
			"client_id":         client.ID,
			"client_identifier": client.ClientIdentifier,
			"allowed":           allowed,
			"logged_in_user":    callerSubject(r),
		})

		// The answer is the row as stored, read back after the write.
		client, err = database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client after administrative scopes update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err = database.ClientLoadRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after administrative scopes update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after administrative scopes update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadAccountReturnURIs(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after administrative scopes update"), "client_id", client.ID)
			return
		}
		if err = database.ClientLoadWebOrigins(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after administrative scopes update"), "client_id", client.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), client)})
	}
}

// HandleClientOAuth2FlowsPut - PUT /api/v1/admin/clients/{id}/oauth2-flows
// Updates which OAuth2 flows are enabled for the client.
func HandleClientOAuth2FlowsPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for oauth2 flows update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateClientOAuth2FlowsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The admin console's own client requires both the authorization code flow and the client
		// credentials flow (#1033 decision 1). Answered after this endpoint's own 400s and 404 and
		// before the target ceiling.
		if client.IsSystemLevelClient() && !req.AuthorizationCodeEnabled {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientOAuth2FlowsAdminConsoleAuthorizationCodeRequired, nil))
			return
		}
		if client.IsSystemLevelClient() && !req.ClientCredentialsEnabled {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientOAuth2FlowsAdminConsoleClientCredentialsRequired, nil))
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1116 decision 15).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		flows := &clientOAuth2FlowsSave{
			authorizationCodeEnabled:                req.AuthorizationCodeEnabled,
			clientCredentialsEnabled:                req.ClientCredentialsEnabled,
			pkceRequired:                            cloneBoolPtr(req.PKCERequired),
			implicitGrantEnabled:                    cloneBoolPtr(req.ImplicitGrantEnabled),
			resourceOwnerPasswordCredentialsEnabled: cloneBoolPtr(req.ResourceOwnerPasswordCredentialsEnabled),
		}

		// The two public-client rules are applied by the writer below, inside the write's
		// transaction and against the is_public the row really carries. They cannot run out
		// here: this endpoint reloads the client at the top of the request, and a client that
		// became public in between would have its two rules skipped and be saved with client
		// credentials on and PKCE off, which is the state this whole change exists to make
		// unreachable (#245, final review finding 1).
		saveResult, txErr := saveClientNotOwningAuthenticationMode(r.Context(), database, client, clientSectionSave{flows: flows}, !holdsManage, !holdsManage)
		if handleAdministratorChangeRefused(w, r, auditLogger, txErr) {
			return
		}
		if txErr != nil {
			writeInternalServerError(w, r, errs.Wrap(txErr, "database error updating client OAuth2 flows"), "client_id", client.ID)
			return
		}
		saved := saveResult.client

		// The write's transaction has committed: it is recorded now, before the reads building the
		// answer, whose failure answers 500 but does not undo the change.
		auditLogger.Log(r.Context(), audit.EventUpdatedClientOAuth2Flows, map[string]interface{}{
			"client_id":      saved.ID,
			"logged_in_user": callerSubject(r),
		})

		// Load related fields for response consistency
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after oauth2 flows update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after oauth2 flows update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after oauth2 flows update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after oauth2 flows update"), "client_id", saved.ID)
			return
		}

		resp := api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), saved)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleClientRedirectURIsPut - PUT /api/v1/admin/clients/{id}/redirect-uris
// Replaces the full set of redirect URIs for the client, in one transaction, from a request
// validated and bounded before anything is written, and returns the updated client.
func HandleClientRedirectURIsPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for redirect URIs update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// A redirect URI belongs to whichever redirect-based flow the client uses, and implicit
		// is one of them. RFC 6749 section 3.1.2.2 makes registration a MUST for a confidential
		// client using the implicit grant, and RFC 9700 section 4.1.2 notes that control of the
		// redirect URI matters more for implicit rather than less, since the response carries the
		// access token in the fragment. Gating on the authorization code flow alone left an
		// administrator of an implicit-only client unable to add, rotate or urgently remove the
		// one setting that makes it work, without first enabling a flow the client does not use
		// (#250).
		//
		// Authorization code and implicit (the two flows HasBrowserSignIn checks) are the complete
		// enumeration of redirect-based flows here: protocolvalidation.ResponseTypeInfo.IsImplicitFlow
		// treats any response type containing "code" as not implicit, so nothing outside the pair
		// can produce a redirect.
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if !client.HasBrowserSignIn(settings.ImplicitFlowEnabled) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientRedirectURIsNoRedirectFlow, nil))
			return
		}

		var req api.UpdateClientRedirectURIsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The list as the caller loaded it, required so that no save can silently undo another's
		// change: absent or null decodes to nil and is refused, [] decodes to an empty non-nil
		// slice and means the caller read an empty list (#428).
		if req.ExpectedRedirectURIs == nil {
			writeJSONError(w, "expectedRedirectURIs is required: send the redirect URIs as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		expected := expectedURIList(req.ExpectedRedirectURIs)

		normalized, carriedBackPass, refusal := normalizeURIList(req.RedirectURIs, req.ExpectedRedirectURIs, urlmatch.RedirectURIListRedirect, redirectURIRefusals)
		if refusal != nil {
			writeValidationError(w, r, refusal)
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-5).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		redirectURITrimmedKey := func(ru record.RedirectURI) string { return strings.TrimSpace(ru.URI) }
		redirectURIExactKey := func(ru record.RedirectURI) string { return ru.URI }
		redirectURIID := func(ru record.RedirectURI) int64 { return ru.ID }

		// One transaction, so a failure part way through commits nothing and the 500 is true: an
		// administrator removing a compromised callback and adding its replacement ends with both
		// changes or neither. Written autocommitted, as this was, a failed insert left the
		// removals committed under the error (#264).
		//
		// Takes AcquireManagePermissionRow first on every attempt for every caller, serializing
		// concurrent saves so an otherwise permitted save whose expected list differs on reread
		// returns 409 CONCURRENT_UPDATE. Reloads the client under that lock (returning 404 without
		// audit if it disappeared) and re-checks the client target ceiling for callers below
		// authserver:manage ahead of reading the stored list (#1135 decisions 2-5). replaceSet still
		// deletes every extra copy of a wanted key, repairing any legacy duplicate rows (#428).
		// Opened through RunInTransaction, so a deadlock victim is rerun whole (#301). The body is
		// safe to rerun: it reads the stored rows on the transaction and recomputes its plan on
		// every attempt, and writes nothing to the response (#428).
		var savedClient *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedClient = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client for redirect URIs update")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			if loadErr := database.ClientLoadRedirectURIs(r.Context(), tx, current); loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client redirect URIs before update")
			}
			if !sameSet(current.RedirectURIs, redirectURITrimmedKey, expected) || !allStoredExact(current.RedirectURIs, redirectURIExactKey, carriedBackPass) {
				return errListChanged
			}

			insert, remove := replaceSet(current.RedirectURIs, redirectURIExactKey, redirectURIID, normalized)
			for _, rid := range remove {
				if deleteErr := database.DeleteRedirectURI(r.Context(), tx, rid); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting redirect URI %d", rid)
				}
			}
			for _, uri := range insert {
				if createErr := database.CreateRedirectURI(r.Context(), tx, &record.RedirectURI{ClientID: current.ID, URI: uri}); createErr != nil {
					return errs.Wrap(createErr, "database error creating redirect URI")
				}
			}
			savedClient = current
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "client_id", client.ID)
			return
		}

		// Audit, once the save has committed.
		auditLogger.Log(r.Context(), audit.EventUpdatedRedirectURIs, map[string]interface{}{
			"client_id":      savedClient.ID,
			"logged_in_user": callerSubject(r),
		})

		// Reload related fields for response consistency
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after redirect URIs update"), "client_id", savedClient.ID)
			return
		}

		resp := api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), savedClient)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleClientWebOriginsPut - PUT /api/v1/admin/clients/{id}/web-origins
// Replaces the full set of web origins for the client, in one transaction. Each value is
// canonicalized to the exact string a browser sends in an Origin header, or refused, so a stored
// origin is always one CORS can match.
func HandleClientWebOriginsPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for web origins update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// There is deliberately no flow gate here, and the Redirect URIs endpoint next door
		// deliberately has one. The criterion for needing a web origin is "this client's app is
		// JavaScript running in a browser", which no flow flag expresses: an ROPC client calling
		// /auth/token from the browser needs one and enables no redirect-based flow at all.
		// Gating this on the authorization code flow, as it was, refused a legitimate
		// configuration the rest of the server permits, and a registered origin is inert until
		// middleware.CORS reads it, so the gate protected nothing. Restoring consistency with the
		// page next door reintroduces this bug (#250).

		var req api.UpdateClientWebOriginsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The list as the caller loaded it, required as it is for redirect URIs: absent or null
		// decodes to nil and is refused, [] means the caller read an empty list (#428).
		if req.ExpectedWebOrigins == nil {
			writeJSONError(w, "expectedWebOrigins is required: send the web origins as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Validate list and entries: non-empty, canonical origin, within the column, no duplicates.
		//
		// urlmatch.CanonicalOrigin is what makes a saved value one CORS can ever match.
		// middleware.CORS compares the stored string to the browser's Origin header byte for
		// byte, and the validation this replaced accepted anything url.ParseRequestURI parsed
		// with an http or https scheme, then stored it verbatim in lower case. Six of ten
		// realistic inputs were accepted and permanently dead, including
		// "https://app.example.com/", which is what copying a URL out of a browser bar
		// produces: 200, the value in the list, and CORS failing with nothing explaining why.
		// Deduplication runs on the canonical form for the same reason, so "https://a.com" and
		// "https://a.com/" collide in one request rather than both being stored (#250).
		seen := make(map[string]struct{})
		normalized := make([]string, 0, len(req.WebOrigins))
		for _, raw := range req.WebOrigins {
			val := strings.TrimSpace(raw)
			if val == "" {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientWebOriginEmpty, nil))
				return
			}
			origin, ok := urlmatch.CanonicalOrigin(val)
			if !ok {
				if urlmatch.OmitURIInRefusal(val) {
					writeValidationError(w, r, &codedRefusal{
						code:    i18n.ErrCodeClientWebOriginInvalid,
						message: i18n.NewLocalizedError(errcode.ClientWebOriginInvalidNoURI, nil),
					})
				} else {
					writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientWebOriginInvalid, map[string]any{"origin": val}))
				}
				return
			}
			// The column's width, record.WebOriginMaxBytes; its comment says why the bound is
			// here rather than in CanonicalOrigin. Omit the origin whenever the submitted
			// (trimmed) text contains "@", because CanonicalOrigin has already dropped anything
			// after the host (#1034 decision 5).
			if len(origin) > record.WebOriginMaxBytes {
				if urlmatch.OmitURIInRefusal(val) {
					writeValidationError(w, r, &codedRefusal{
						code:    i18n.ErrCodeClientWebOriginTooLong,
						message: i18n.NewLocalizedError(errcode.ClientWebOriginTooLongNoURI, map[string]any{"length": len(origin), "max": record.WebOriginMaxBytes}),
					})
				} else {
					writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientWebOriginTooLong, map[string]any{"length": len(origin), "max": record.WebOriginMaxBytes, "origin": origin}))
				}
				return
			}
			if _, exists := seen[origin]; exists {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientWebOriginsDuplicate, nil))
				return
			}
			seen[origin] = struct{}{}
			normalized = append(normalized, origin)
		}

		// The loaded list is compared in the form the rows are stored in, so each value is
		// canonicalized as a wanted one is; one that does not canonicalize can match no stored
		// row and is refused rather than read as an outdated list (#428).
		expected := make([]string, 0, len(req.ExpectedWebOrigins))
		for _, raw := range req.ExpectedWebOrigins {
			val := strings.TrimSpace(raw)
			origin, ok := urlmatch.CanonicalOrigin(val)
			if !ok {
				if urlmatch.OmitURIInRefusal(val) {
					writeValidationError(w, r, &codedRefusal{
						code:    i18n.ErrCodeClientWebOriginsExpectedInvalid,
						message: i18n.NewLocalizedError(errcode.ClientWebOriginsExpectedInvalidNoURI, nil),
					})
				} else {
					writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientWebOriginsExpectedInvalid, map[string]any{"origin": raw}))
				}
				return
			}
			expected = append(expected, origin)
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-5).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		// The stored value is already canonical, migration 000034 having repaired the rows
		// written before this endpoint canonicalized, so it is keyed as it stands (#250).
		webOriginKey := func(wo record.WebOrigin) string { return wo.Origin }
		webOriginID := func(wo record.WebOrigin) int64 { return wo.ID }

		// One transaction, so a failure part way through commits nothing and the 500 is true: an
		// administrator removing a compromised origin and adding its replacement ends with both
		// changes or neither (#250).
		//
		// Takes AcquireManagePermissionRow first on every attempt for every caller, serializing
		// concurrent saves so an otherwise permitted save whose expected list differs on reread
		// returns 409 CONCURRENT_UPDATE. Reloads the client under that lock (returning 404 without
		// audit if it disappeared) and re-checks the client target ceiling for callers below
		// authserver:manage ahead of reading the stored list (#1135 decisions 2-5). web_origins also
		// carries a unique key on (origin, client_id); any data.ErrUniqueViolation is mapped to 409
		// CONCURRENT_UPDATE by writeListSaveFailure. Opened through RunInTransaction, so a deadlock
		// victim is rerun whole (#301). The body is safe to rerun: it reads the stored rows on the
		// transaction and recomputes its plan on every attempt, and writes nothing to the response
		// (#428).
		var savedClient *record.Client
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedClient = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client for web origins update")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			if loadErr := database.ClientLoadWebOrigins(r.Context(), tx, current); loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client web origins before update")
			}
			if !sameSet(current.WebOrigins, webOriginKey, expected) {
				return errListChanged
			}

			insert, remove := replaceSet(current.WebOrigins, webOriginKey, webOriginID, normalized)
			for _, wid := range remove {
				if deleteErr := database.DeleteWebOrigin(r.Context(), tx, wid); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting web origin %d", wid)
				}
			}
			for _, origin := range insert {
				if createErr := database.CreateWebOrigin(r.Context(), tx, &record.WebOrigin{ClientID: current.ID, Origin: origin}); createErr != nil {
					return errs.Wrapf(createErr, "database error creating web origin %s", origin)
				}
			}
			savedClient = current
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "client_id", client.ID)
			return
		}

		// Audit, once the save has committed.
		auditLogger.Log(r.Context(), audit.EventUpdatedWebOrigins, map[string]interface{}{
			"client_id":      savedClient.ID,
			"logged_in_user": callerSubject(r),
		})

		// Reload related fields for response consistency
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after web origins update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after web origins update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after web origins update"), "client_id", savedClient.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, savedClient); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after update"), "client_id", savedClient.ID)
			return
		}

		resp := api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), savedClient)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleClientTokensPut - PUT /api/v1/admin/clients/{id}/tokens
// Updates token-related settings for a client.
func HandleClientTokensPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for tokens update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		var req api.UpdateClientTokensRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate numbers against the shared client token duration bounds (#1204 decision 2).
		bounds := durationbounds.All().ClientTokens
		if req.TokenExpirationInSeconds < bounds.TokenExpirationInSeconds.MinSeconds || req.TokenExpirationInSeconds > bounds.TokenExpirationInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTokensTokenExpirationOutOfRange, map[string]any{"max": bounds.TokenExpirationInSeconds.MaxSeconds}))
			return
		}
		if req.RefreshTokenOfflineIdleTimeoutInSeconds < bounds.RefreshTokenOfflineIdleTimeoutInSeconds.MinSeconds || req.RefreshTokenOfflineIdleTimeoutInSeconds > bounds.RefreshTokenOfflineIdleTimeoutInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTokensOfflineIdleTimeoutOutOfRange, map[string]any{"max": bounds.RefreshTokenOfflineIdleTimeoutInSeconds.MaxSeconds}))
			return
		}
		if req.RefreshTokenOfflineMaxLifetimeInSeconds < bounds.RefreshTokenOfflineMaxLifetimeInSeconds.MinSeconds || req.RefreshTokenOfflineMaxLifetimeInSeconds > bounds.RefreshTokenOfflineMaxLifetimeInSeconds.MaxSeconds {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTokensOfflineMaxLifetimeOutOfRange, map[string]any{"max": bounds.RefreshTokenOfflineMaxLifetimeInSeconds.MaxSeconds}))
			return
		}
		// Only an idle timeout the client sets itself (above 0) is compared against the maximum
		// lifetime the client ends up with: its own when above 0, or the global setting otherwise
		// (#911 decisions 1 and 2). An inherited idle timeout (0) is never refused; issuance caps
		// token expiry at the maximum lifetime.
		if req.RefreshTokenOfflineIdleTimeoutInSeconds > 0 {
			submitted := record.Client{
				RefreshTokenOfflineMaxLifetimeInSeconds: req.RefreshTokenOfflineMaxLifetimeInSeconds,
			}
			effectiveMaxLifetime := submitted.OfflineMaxLifetimeInSeconds(settings.RefreshTokenOfflineMaxLifetimeInSeconds)
			if req.RefreshTokenOfflineIdleTimeoutInSeconds > effectiveMaxLifetime {
				if req.RefreshTokenOfflineMaxLifetimeInSeconds > 0 {
					writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime, nil))
				} else {
					writeValidationError(w, r, i18n.NewLocalizedError(
						i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveGlobalMaxLifetime,
						map[string]any{"max": effectiveMaxLifetime},
					))
				}
				return
			}
		}

		// Validate three-state settings. The parsed values are what the columns are written from
		// below, rather than a second independent trim of the same request field: a string that
		// parsed is one of the three the type declares, so String() gives back exactly what was
		// trimmed, and the stored value can no longer drift from the value that was validated
		// (#385).
		includeClaimsInAccessToken, err := record.ThreeStateSettingFromString(strings.TrimSpace(req.IncludeOpenIDConnectClaimsInAccessToken))
		if err != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTokensIncludeClaimsInAccessTokenInvalid, nil))
			return
		}
		includeClaimsInIDToken, err := record.ThreeStateSettingFromString(strings.TrimSpace(req.IncludeOpenIDConnectClaimsInIDToken))
		if err != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientTokensIncludeClaimsInIDTokenInvalid, nil))
			return
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2 and 3).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		tokens := &clientTokensSave{
			tokenExpirationInSeconds:                req.TokenExpirationInSeconds,
			refreshTokenOfflineIdleTimeoutInSeconds: req.RefreshTokenOfflineIdleTimeoutInSeconds,
			refreshTokenOfflineMaxLifetimeInSeconds: req.RefreshTokenOfflineMaxLifetimeInSeconds,
			includeOpenIDConnectClaimsInAccessToken: includeClaimsInAccessToken.String(),
			includeOpenIDConnectClaimsInIDToken:     includeClaimsInIDToken.String(),
		}

		saved, err := updateClientNotOwningAuthenticationMode(r.Context(), database, client, clientSectionSave{tokens: tokens}, !holdsManage)
		if err != nil {
			if handleAdministratorChangeRefused(w, r, auditLogger, err) {
				return
			}
			if errors.Is(err, errClientNotFound) {
				writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client tokens"), "client_id", client.ID)
			return
		}

		// The write's transaction has committed: it is recorded now, before the reads building the
		// answer, whose failure answers 500 but does not undo the change.
		auditLogger.Log(r.Context(), audit.EventUpdatedClientTokens, map[string]interface{}{
			"client_id":      saved.ID,
			"logged_in_user": callerSubject(r),
		})

		// Reload related fields for response consistency
		if err := database.ClientLoadRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after tokens update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after tokens update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after tokens update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after tokens update"), "client_id", saved.ID)
			return
		}

		resp := api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), saved)}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// clientURLRefusals names the refusals of one of a client's optional URLs, so each answers with its
// own field's catalog key, which the console reads the field off (#617).
type clientURLRefusals struct {
	tooLong, invalid, schemeInvalid string
}

var (
	clientWebsiteURLRefusals = clientURLRefusals{i18n.ErrCodeClientWebsiteURLTooLong,
		i18n.ErrCodeClientWebsiteURLInvalid, i18n.ErrCodeClientWebsiteURLSchemeInvalid}
	clientPrivacyPolicyURLRefusals = clientURLRefusals{i18n.ErrCodeClientPrivacyPolicyURLTooLong,
		i18n.ErrCodeClientPrivacyPolicyURLInvalid, i18n.ErrCodeClientPrivacyPolicyURLSchemeInvalid}
	clientTermsOfServiceURLRefusals = clientURLRefusals{i18n.ErrCodeClientTermsOfServiceURLTooLong,
		i18n.ErrCodeClientTermsOfServiceURLInvalid, i18n.ErrCodeClientTermsOfServiceURLSchemeInvalid}
)

// clientURLMaxLength is the bound of a client's website, privacy policy and terms of service URLs,
// in inputvalidation.TextLength's characters: their columns' width.
const clientURLMaxLength = 256

// validateOptionalClientURL trims one of a client's optional URLs and returns it, empty when none
// was sent. A non-empty value is a valid http or https link of at most clientURLMaxLength
// characters, with a host, without user information and with an optional fragment. An unchanged
// stored value stays compatible byte for byte, including its outer whitespace: it has already
// passed this endpoint's older checks and can be saved back while other settings change, with its
// new-rule problems reported on reads.
func validateOptionalClientURL(value, expected string, refusals clientURLRefusals) (string, error) {
	if value == expected {
		return value, nil
	}
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", nil
	}
	if inputvalidation.TextLength(trimmed) > clientURLMaxLength {
		return "", i18n.NewLocalizedError(refusals.tooLong, map[string]any{"max": clientURLMaxLength})
	}
	if !rfc3986.IsHTTPLink(trimmed) {
		if parsed, err := url.ParseRequestURI(trimmed); err == nil && parsed.Scheme != "http" && parsed.Scheme != "https" {
			return "", i18n.NewLocalizedError(refusals.schemeInvalid, nil)
		}
		return "", i18n.NewLocalizedError(refusals.invalid, nil)
	}
	return trimmed, nil
}
