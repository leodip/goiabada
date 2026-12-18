package protocolvalidation

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

// ClientCredentialsGrant is a validated client credentials request: the authenticated client and
// the scope it is granted, which is every permission it holds when the request named none.
type ClientCredentialsGrant struct {
	Client *record.Client
	Scope  string
}

func (*ClientCredentialsGrant) GrantType() oidc.GrantType { return oidc.GrantTypeClientCredentials }

// validateClientCredentialsGrant validates a client credentials request (RFC 6749 section 4.4.2)
// for a client ValidateTokenRequest has already found, authenticated and held to its DPoP
// requirement, so the switch below is answered only to the authenticated client (#905).
func (val *TokenValidator) validateClientCredentialsGrant(ctx context.Context, client *record.Client,
	input *ValidateTokenRequestInput) (*ClientCredentialsGrant, error) {
	if !client.ClientCredentialsEnabled {
		return nil, oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
			"The client associated with the provided client_id does not support client credentials flow.",
			http.StatusBadRequest)
	}

	if client.IsPublic {
		return nil, oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
			"A public client is not eligible for the client credentials flow. Please review the client configuration.",
			http.StatusBadRequest)
	}

	heldScopes, err := val.database.GetClientPermissionScopes(ctx, nil, client.ID)
	if err != nil {
		return nil, err
	}

	if len(input.Scope) == 0 {
		// RFC 6749 section 3.3 says a request that omits scope is processed with a pre-defined
		// default or failed as invalid_scope. The default is every permission the client holds
		// (direct grants, direct roles, and groups' own grants and roles), so a client holding
		// none has nothing to grant.
		if len(heldScopes) == 0 {
			detail := oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				"The client holds no permissions, so a request without a scope has nothing to grant.",
				http.StatusBadRequest)
			return nil, tokenScopeRefusal(detail, client.ID, 0)
		}
		return &ClientCredentialsGrant{
			Client: client,
			Scope:  strings.Join(heldScopes, " "),
		}, nil
	}

	if err := val.validateClientCredentialsScopes(ctx, input.Scope, heldScopes); err != nil {
		return nil, tokenScopeRefusal(err, client.ID, 0)
	}

	return &ClientCredentialsGrant{
		Client: client,
		Scope:  input.Scope,
	}, nil
}

func (val *TokenValidator) validateClientCredentialsScopes(ctx context.Context, scope string, heldScopes []string) error {
	held := make(map[string]struct{}, len(heldScopes))
	for _, s := range heldScopes {
		held[s] = struct{}{}
	}

	for _, scopeStr := range oidc.SplitScope(scope) {

		// The request is well formed; it is the scope this grant can't serve, which RFC 6749
		// section 5.2 names invalid_scope, as every other refusal here does. It was
		// invalid_request, the code for a malformed request.
		if oidc.IsClaimScope(scopeStr) || oidc.IsOfflineAccessScope(scopeStr) {
			return oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Id token scopes (such as '%v') are not supported in the client credentials flow. Please use scopes in the format 'resource:permission' (e.g., 'backendA:read'). Multiple scopes can be specified, separated by spaces.", scopeStr),
				http.StatusBadRequest)
		}

		// A scope in the client's held set (direct grants, direct roles, and groups' own grants
		// and roles) exists and is granted: accept it without resolving the resource or permission
		// rows (#906, #1116 decision 8, #1120 decision 3).
		if _, ok := held[scopeStr]; ok {
			continue
		}

		// Resolve only a scope the client does not hold so its refusal keeps the exact wording
		// (malformed, unknown resource, unknown permission, or not granted).
		resolution, err := permissions.ResolveScope(ctx, val.database, scopeStr)
		if err != nil {
			return err
		}

		switch resolution.Outcome {
		case permissions.ScopeMalformed:
			return oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Invalid scope format: '%v'. Scopes must adhere to the resource-identifier:permission-identifier format. For instance: backend-service:create-product.", scopeStr),
				http.StatusBadRequest)
		case permissions.ScopeResourceUnknown:
			return oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Invalid scope: '%v'. Could not find a resource with identifier '%v'.", scopeStr, resolution.ResourceIdentifier),
				http.StatusBadRequest)
		case permissions.ScopePermissionUnknown:
			return oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Scope '%v' is not recognized. The resource identified by '%v' doesn't grant the '%v' permission.", scopeStr, resolution.ResourceIdentifier, resolution.PermissionIdentifier),
				http.StatusBadRequest)
		}

		return oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
			oauth.ScopeNotGrantedDescription(scopeStr),
			http.StatusBadRequest)
	}
	return nil
}
