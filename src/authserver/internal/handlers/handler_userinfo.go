package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/userclaims"
	"github.com/leodip/goiabada/core/errs"
)

// userinfoDatabase is what the userinfo endpoint needs: the caller's user row and the claims
// hanging off it.
type userinfoDatabase interface {
	GetGroupRolesByGroupIDs(ctx context.Context, tx *sql.Tx, groupIDs []int64) ([]record.GroupRole, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	GetRolesByIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.Role, error)
	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
	GetUserRolesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserRole, error)
	GroupsLoadAttributes(ctx context.Context, tx *sql.Tx, groups []record.Group) error
	UserHasProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
	UserLoadAttributes(ctx context.Context, tx *sql.Tx, user *record.User) error
	UserLoadGroups(ctx context.Context, tx *sql.Tx, user *record.User) error
}

func HandleUserInfoGetPost(
	jsonWriter JSONWriter,
	database userinfoDatabase,
	auditLogger AuditLogger,
	baseURL string,
	adminConsoleBaseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		if !ok {
			jsonWriter.JSONError(w, r, errs.New("unable to get validated token from context"))
			return
		}

		sub := jwtToken.StringClaim("sub")
		if len(sub) == 0 {
			jsonWriter.JSONError(w, r, errs.New("unable to get the sub claim from the access token"))
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, sub)
		if err != nil {
			jsonWriter.JSONError(w, r, err)
			return
		}

		if user == nil {
			// 401 invalid_token rather than 500. RFC 6750 section 3.1: a token that is
			// "invalid for other reasons" SHOULD be answered with 401 invalid_token, and a
			// token naming a subject that no longer has a row is exactly that. OIDC Core
			// 5.3.3 sends this endpoint's error responses through RFC 6750. 500 was
			// permitted but told the client to retry a request that can only fail again,
			// where 401 tells it to obtain a new token, which is the whole point of the
			// distinction (#279 decision 14).
			jsonWriter.JSONError(w, r, invalidTokenRefusal(r.Context(), "The user could not be found."))
			return
		}

		if !user.Enabled {
			auditLogger.Log(r.Context(), audit.EventUserDisabled, map[string]interface{}{
				"user_id": user.ID,
			})

			// 401 invalid_token, for the reason the not-found branch above gives: the
			// token is no longer valid for this account and the client's remedy is a new
			// one, not a retry (#279 decision 14).
			jsonWriter.JSONError(w, r, invalidTokenRefusal(r.Context(), "The user account is disabled."))
			return
		}

		// The same split JWTToken.HasScope performs internally, done once: a missing or
		// non-string scope claim yields one empty element, which matches nothing, exactly as
		// HasScope answers false for everything in that case.
		scopes := strings.Split(jwtToken.StringClaim("scope"), " ")

		roles, err := userclaims.LoadGroupsAttributesAndRoles(r.Context(), database, nil, user, scopes)
		if err != nil {
			jsonWriter.JSONError(w, r, err)
			return
		}

		claims := make(jwt.MapClaims)
		claims["sub"] = user.Subject

		// The fields after the port are this endpoint's side of the two divergences userclaims
		// keeps as inputs: the two base URLs are this handler's parameters, which routes.go
		// supplies from the loaded configuration (#434), and are injected in issuance too, and
		// every filter site reads the ID token's include flag (#387 decision 5). updated_at was
		// a third until it turned out to be a defect rather than a difference: it now rides with
		// the profile scope at every site, which is what this endpoint already did.
		//
		// Client visibility for roles uses only the validated client id recorded by
		// RequireValidSession (#1119 decision 4); unknown identity (0) never discloses a
		// restricted role.
		clientID, _ := reqctx.ValidatedClientIDFrom(r.Context())
		mapper := userclaims.Mapper{
			Database:            database,
			BaseURL:             baseURL,
			AdminConsoleBaseURL: adminConsoleBaseURL,
			Inclusion:           userclaims.InclusionIDToken,
		}
		mapper.AddOpenIDConnectClaims(r.Context(), nil, claims, user, scopes)
		mapper.AddGroupClaims(claims, user, scopes)
		mapper.AddAttributeClaims(claims, user, scopes)
		mapper.AddRoleClaims(claims, roles, clientID, scopes)

		jsonWriter.EncodeJSON(w, r, claims)
	}
}

// invalidTokenRefusal is the handler's own 401 invalid_token, challenged exactly as the bearer
// guards in front of it challenge theirs: through middleware.UnauthorizedChallenge, so the realm,
// the conformed description and both schemes, the error in the one the token was presented with,
// are on every challenge this endpoint writes (#435, #42 decision 10).
func invalidTokenRefusal(ctx context.Context, description string) error {
	return protocolvalidation.NewErrorDetailWithHTTPStatusAndWWWAuthenticate(
		"invalid_token", description, http.StatusUnauthorized,
		middleware.UnauthorizedChallenge(ctx, "invalid_token", description))
}
