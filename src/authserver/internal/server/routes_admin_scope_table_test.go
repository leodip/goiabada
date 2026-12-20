package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// adminRouteScopeExpectation records the independent gate expectation for one Admin API route:
//   - alone: which of the eighteen built-in authserver scopes open the route alone;
//   - pairs: which pairs of the sixteen Admin API scopes open it when neither opens it alone;
//   - allEleven: whether one token carrying all eleven narrow administrative scopes opens it.
//
// Values come from the specification tables, never from core/abilities.
type adminRouteScopeExpectation struct {
	route     string
	alone     []string
	pairs     [][]string
	allEleven bool
}

const (
	scopeTableManageAccount        = "authserver:manage-account"
	scopeTableManage               = "authserver:manage"
	scopeTableAdminRead            = "authserver:admin-read"
	scopeTableManageUsers          = "authserver:manage-users"
	scopeTableManageClients        = "authserver:manage-clients"
	scopeTableManageSettings       = "authserver:manage-settings"
	scopeTableBrowserSessions      = "authserver:browser-sessions"
	scopeTableReadUsers            = "authserver:read-users"
	scopeTableReadClients          = "authserver:read-clients"
	scopeTableReadSettings         = "authserver:read-settings"
	scopeTableReadAuditLog         = "authserver:read-audit-log"
	scopeTableSupportUsers         = "authserver:support-users"
	scopeTableGrantPermissions     = "authserver:grant-permissions"
	scopeTableManageBranding       = "authserver:manage-branding"
	scopeTableManageLegalDocuments = "authserver:manage-legal-documents"
	scopeTableManageResources      = "authserver:manage-resources"
	scopeTableManageKeys           = "authserver:manage-keys"
	scopeTableManageRoles          = "authserver:manage-roles"
)

var (
	scopeTableAllEighteen = []string{
		scopeTableManageAccount,
		scopeTableManage,
		scopeTableAdminRead,
		scopeTableManageUsers,
		scopeTableManageClients,
		scopeTableManageSettings,
		scopeTableBrowserSessions,
		scopeTableReadUsers,
		scopeTableReadClients,
		scopeTableReadSettings,
		scopeTableReadAuditLog,
		scopeTableSupportUsers,
		scopeTableGrantPermissions,
		scopeTableManageBranding,
		scopeTableManageLegalDocuments,
		scopeTableManageResources,
		scopeTableManageKeys,
		scopeTableManageRoles,
	}

	scopeTableAllSixteen = []string{
		scopeTableManage,
		scopeTableAdminRead,
		scopeTableManageUsers,
		scopeTableManageClients,
		scopeTableManageSettings,
		scopeTableReadUsers,
		scopeTableReadClients,
		scopeTableReadSettings,
		scopeTableReadAuditLog,
		scopeTableSupportUsers,
		scopeTableGrantPermissions,
		scopeTableManageBranding,
		scopeTableManageLegalDocuments,
		scopeTableManageResources,
		scopeTableManageKeys,
		scopeTableManageRoles,
	}

	scopeTableElevenNarrow = []string{
		scopeTableReadUsers,
		scopeTableReadClients,
		scopeTableReadSettings,
		scopeTableReadAuditLog,
		scopeTableSupportUsers,
		scopeTableGrantPermissions,
		scopeTableManageBranding,
		scopeTableManageLegalDocuments,
		scopeTableManageResources,
		scopeTableManageKeys,
		scopeTableManageRoles,
	}

	scopeTableParamPattern = regexp.MustCompile(`\{[^}]+\}`)
)

// expectedAdminRouteScopes is the committed gate table for every route under /api/v1/admin,
// recorded first on the pre-abilities router so slice 1 proves no route's gate changed and later
// slices show each grant change directly in the diff.
var expectedAdminRouteScopes = []adminRouteScopeExpectation{
	// User management
	{
		route:     "GET /api/v1/admin/users/search",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/users/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/users/{id}/enabled",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/users/{id}/profile",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/users/{id}/address",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/users/{id}/email",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "POST /api/v1/admin/users/{id}/email/verification-code",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/users/{id}/phone",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route:     "PUT /api/v1/admin/users/{id}/password",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/users/{id}/otp",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/users/{id}/profile-picture",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/users/{id}/recovery-codes",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/users/{id}/recovery-codes",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/users/{id}/profile-picture",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/users/{id}/profile-picture",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "POST /api/v1/admin/users/create",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/users/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "GET /api/v1/admin/users/{id}/export",
		alone: []string{scopeTableAdminRead, scopeTableManage},
		pairs: [][]string{
			{scopeTableManageUsers, scopeTableManageSettings},
			{scopeTableManageUsers, scopeTableReadAuditLog},
			{scopeTableReadUsers, scopeTableManageSettings},
			{scopeTableReadUsers, scopeTableReadAuditLog},
		},
		allEleven: true,
	},

	// User attributes
	{
		route:     "GET /api/v1/admin/users/{id}/attributes",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/user-attributes/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/user-attributes",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/user-attributes/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/user-attributes/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},

	// User sessions
	{
		route:     "GET /api/v1/admin/users/{id}/sessions",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/user-sessions/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/user-sessions/{id}",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},

	// User remembered browsers
	{
		route:     "GET /api/v1/admin/users/{id}/remembered-browsers",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/users/{id}/remembered-browsers/{managementId}",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/users/{id}/remembered-browsers/forget-all",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableSupportUsers},
		allEleven: true,
	},

	// User consents
	{
		route:     "GET /api/v1/admin/users/{id}/consents",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},
	{
		route: "DELETE /api/v1/admin/user-consents/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},

	// User connected clients
	{
		route:     "GET /api/v1/admin/users/{id}/connected-clients",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},
	{
		route: "DELETE /api/v1/admin/users/{id}/connected-clients/{clientId}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},

	// User legal document acceptances
	{
		route:     "GET /api/v1/admin/users/{id}/legal-document-acceptances",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},

	// Group management
	{
		route:     "GET /api/v1/admin/groups",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/groups",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/groups/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/groups/{id}/holdings",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManageClients, scopeTableManage, scopeTableReadUsers, scopeTableReadClients, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/groups/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/groups/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/groups/{id}/members",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/groups/{id}/members",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/groups/{id}/members/{userId}",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/groups/{id}/client-members",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/groups/{id}/client-members",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/groups/{id}/client-members/{clientId}",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/users/{id}/groups",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/users/{id}/groups",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/groups",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/groups",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/groups/search",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},

	// Group attributes
	{
		route:     "GET /api/v1/admin/groups/{id}/attributes",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/group-attributes",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/group-attributes/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/group-attributes/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/group-attributes/{id}",
		alone: []string{scopeTableManageUsers, scopeTableManage},
	},

	// User and group permissions
	{
		route:     "GET /api/v1/admin/users/{id}/permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/users/{id}/effective-permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/users/{id}/permissions",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/groups/{id}/permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/groups/{id}/permissions",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},

	// Users and roles with a permission
	{
		route:     "GET /api/v1/admin/permissions/{permissionId}/users",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/permissions/{id}/roles",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManageClients, scopeTableManage, scopeTableReadUsers, scopeTableReadClients, scopeTableGrantPermissions, scopeTableManageRoles},
		allEleven: true,
	},
	{
		route: "GET /api/v1/admin/permissions/{id}/holders",
		alone: []string{scopeTableAdminRead, scopeTableManage},
		pairs: [][]string{
			{scopeTableManageSettings, scopeTableManageUsers},
			{scopeTableManageSettings, scopeTableReadUsers},
			{scopeTableManageSettings, scopeTableGrantPermissions},
			{scopeTableManageSettings, scopeTableManageClients},
			{scopeTableManageSettings, scopeTableReadClients},
			{scopeTableReadSettings, scopeTableManageUsers},
			{scopeTableReadSettings, scopeTableReadUsers},
			{scopeTableReadSettings, scopeTableGrantPermissions},
			{scopeTableReadSettings, scopeTableManageClients},
			{scopeTableReadSettings, scopeTableReadClients},
			{scopeTableManageResources, scopeTableManageUsers},
			{scopeTableManageResources, scopeTableReadUsers},
			{scopeTableManageResources, scopeTableGrantPermissions},
			{scopeTableManageResources, scopeTableManageClients},
			{scopeTableManageResources, scopeTableReadClients},
		},
		allEleven: true,
	},

	// Role management
	{
		route:     "GET /api/v1/admin/roles",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManageClients, scopeTableManage, scopeTableReadUsers, scopeTableReadClients, scopeTableGrantPermissions, scopeTableManageRoles},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/roles",
		alone: []string{scopeTableManage, scopeTableManageRoles},
		pairs: [][]string{
			{scopeTableManageUsers, scopeTableManageClients},
		},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/roles/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManageClients, scopeTableManage, scopeTableReadUsers, scopeTableReadClients, scopeTableGrantPermissions, scopeTableManageRoles},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/roles/{id}",
		alone: []string{scopeTableManage, scopeTableManageRoles},
		pairs: [][]string{
			{scopeTableManageUsers, scopeTableManageClients},
		},
		allEleven: true,
	},
	{
		route: "DELETE /api/v1/admin/roles/{id}",
		alone: []string{scopeTableManage, scopeTableManageRoles},
		pairs: [][]string{
			{scopeTableManageUsers, scopeTableManageClients},
		},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/roles/{id}/permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManageClients, scopeTableManage, scopeTableReadUsers, scopeTableReadClients, scopeTableGrantPermissions, scopeTableManageRoles},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/roles/{id}/permissions",
		alone: []string{scopeTableManage, scopeTableManageRoles},
		pairs: [][]string{
			{scopeTableManageUsers, scopeTableManageClients},
		},
		allEleven: true,
	},
	{
		route: "GET /api/v1/admin/roles/{id}/reach",
		alone: []string{scopeTableManage},
	},
	{
		route: "GET /api/v1/admin/roles/{id}/holders",
		alone: []string{
			scopeTableAdminRead,
			scopeTableManageUsers,
			scopeTableManageClients,
			scopeTableManage,
			scopeTableReadUsers,
			scopeTableReadClients,
			scopeTableGrantPermissions,
		},
		allEleven: true,
	},

	// Role assignments
	{
		route:     "GET /api/v1/admin/users/{id}/roles",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/users/{id}/roles",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/groups/{id}/roles",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/groups/{id}/roles",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/roles",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/roles",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/roles/{id}/users",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/roles/{id}/users",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/roles/{id}/users/{userId}",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/roles/{id}/groups",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/roles/{id}/groups",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/roles/{id}/groups/{groupId}",
		alone:     []string{scopeTableManageUsers, scopeTableManage, scopeTableGrantPermissions},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/roles/{id}/clients",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/roles/{id}/clients",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/roles/{id}/clients/{clientId}",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},

	// Resources
	{
		route:     "GET /api/v1/admin/resources",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageResources},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/resources",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageResources},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/resources/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageResources},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/resources/{id}",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageResources},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/resources/{id}",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageResources},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/resources/{resourceId}/permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageResources},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/resources/{resourceId}/permissions",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageResources},
		allEleven: true,
	},

	// Legal documents
	{
		route:     "GET /api/v1/admin/legal-documents",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/legal-documents",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/legal-documents/preview",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/legal-documents/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/legal-documents/{id}",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/legal-documents/{id}/draft",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/legal-documents/{id}/publish",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/legal-documents/{id}/retire",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/legal-documents/{id}/restore",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/legal-documents/{id}/apps",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageLegalDocuments},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/legal-documents/{id}/versions/{version}",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageLegalDocuments},
		allEleven: true,
	},

	// Client management
	{
		route:     "GET /api/v1/admin/clients",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/clients/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "GET /api/v1/admin/clients/{id}/secret",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/sessions",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/clients",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/authentication",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/oauth2-flows",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/redirect-uris",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/account-return-uris",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/backchannel-logout",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/dpop",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/brand",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/web-origins",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/tokens",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/effective-permissions",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/permissions",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/introspection-resources",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/introspection-resources",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/legal-documents",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/administrative-scopes",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "PUT /api/v1/admin/clients/{id}/trusted-first-party",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/clients/{id}",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/clients/{id}/logo",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableManage, scopeTableReadClients},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/clients/{id}/logo",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/clients/{id}/logo",
		alone: []string{scopeTableManageClients, scopeTableManage},
	},

	// Settings - General
	{
		route:     "GET /api/v1/admin/settings/general",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/general",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/settings/new-user-defaults",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/new-user-defaults",
		alone: []string{scopeTableManage},
		pairs: [][]string{
			{scopeTableManageSettings, scopeTableManageUsers},
			{scopeTableManageSettings, scopeTableGrantPermissions},
		},
	},

	// Settings - Email and templates
	{
		route:     "GET /api/v1/admin/settings/email",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/email",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},
	{
		route: "POST /api/v1/admin/settings/email/send-test",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},
	{
		route:     "GET /api/v1/admin/email-templates",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/email-templates/{email}",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/email-templates/{email}/{language}",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},
	{
		route: "DELETE /api/v1/admin/email-templates/{email}/{language}",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},
	{
		route:     "POST /api/v1/admin/email-templates/{email}/{language}/preview",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "POST /api/v1/admin/email-templates/{email}/{language}/send-test",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Settings - Turnstile
	{
		route:     "GET /api/v1/admin/settings/turnstile",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/turnstile",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Settings - Sessions
	{
		route:     "GET /api/v1/admin/settings/sessions",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/sessions",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Settings - Remember browser
	{
		route:     "GET /api/v1/admin/settings/remember-browser",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/remember-browser",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Settings - Sign-in identifier
	{
		route:     "GET /api/v1/admin/settings/sign-in-identifier",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/sign-in-identifier",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Settings - Sign-in methods
	{
		route:     "GET /api/v1/admin/settings/sign-in-methods",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/sign-in-methods",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Brands and brand assets
	{
		route:     "GET /api/v1/admin/brands",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/brands",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/brands/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "PUT /api/v1/admin/brands/{id}",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/brands/{id}",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/brands/{id}/make-default",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/brand-themes",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/brand-assets/logo",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/brand-assets/favicon",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/brand-assets/background",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/brand-assets/font",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageBranding},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/brand-assets/{id}",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageBranding},
		allEleven: true,
	},

	// Settings - Tokens
	{
		route:     "GET /api/v1/admin/settings/tokens",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/tokens",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Settings - Keys
	{
		route:     "GET /api/v1/admin/settings/keys",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableManageKeys},
		allEleven: true,
	},
	{
		route:     "POST /api/v1/admin/settings/keys/rotate",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageKeys},
		allEleven: true,
	},
	{
		route:     "DELETE /api/v1/admin/settings/keys/{id}",
		alone:     []string{scopeTableManageSettings, scopeTableManage, scopeTableManageKeys},
		allEleven: true,
	},

	// Settings - Audit Logs
	{
		route:     "GET /api/v1/admin/settings/audit-logs",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadSettings, scopeTableReadAuditLog},
		allEleven: true,
	},
	{
		route: "PUT /api/v1/admin/settings/audit-logs",
		alone: []string{scopeTableManageSettings, scopeTableManage},
	},

	// Audit Logs Viewer
	{
		route:     "GET /api/v1/admin/audit-logs",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadAuditLog},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/audit-logs/event-types",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableManage, scopeTableReadAuditLog},
		allEleven: true,
	},

	// Reference data
	{
		route:     "GET /api/v1/admin/phone-countries",
		alone:     scopeTableAllSixteen,
		allEleven: true,
	},

	// Names-only lookups
	{
		route:     "GET /api/v1/admin/lookups/resources",
		alone:     []string{scopeTableManageUsers, scopeTableGrantPermissions, scopeTableManageClients, scopeTableManageRoles, scopeTableManage},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/lookups/resources/{id}/permissions",
		alone:     []string{scopeTableManageUsers, scopeTableGrantPermissions, scopeTableManageClients, scopeTableManageRoles, scopeTableManage},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/lookups/clients",
		alone:     []string{scopeTableAdminRead, scopeTableManageSettings, scopeTableReadSettings, scopeTableManageLegalDocuments, scopeTableManageClients, scopeTableReadClients, scopeTableManageRoles, scopeTableManage},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/lookups/brands",
		alone:     []string{scopeTableAdminRead, scopeTableManageClients, scopeTableReadClients, scopeTableManage},
		allEleven: true,
	},
	{
		route:     "GET /api/v1/admin/lookups/groups",
		alone:     []string{scopeTableAdminRead, scopeTableManageUsers, scopeTableManageClients, scopeTableManage, scopeTableReadUsers, scopeTableGrantPermissions},
		allEleven: true,
	},
}

// adminGateStubDB answers only the database reads the Admin API middleware chain makes
// (settings, signing keys, client credentials token liveness), avoiding testify/mock reflection
// overhead across the route-by-scope matrix and panicking immediately if any real handler runs.
type adminGateStubDB struct {
	data.Database
	settings *record.Settings
	keyPair  record.KeyPair
	client   *record.Client
	scopes   []string
}

func (d *adminGateStubDB) PoolStats() sql.DBStats { return testPoolStats }
func (d *adminGateStubDB) GetSettingsByID(_ context.Context, _ *sql.Tx, _ int64) (*record.Settings, error) {
	return d.settings, nil
}
func (d *adminGateStubDB) GetCurrentSigningKey(_ context.Context, _ *sql.Tx) (*record.KeyPair, error) {
	kp := d.keyPair
	return &kp, nil
}
func (d *adminGateStubDB) GetAllSigningKeys(_ context.Context, _ *sql.Tx) ([]record.KeyPair, error) {
	return []record.KeyPair{d.keyPair}, nil
}
func (d *adminGateStubDB) IsAccessTokenRevoked(_ context.Context, _ *sql.Tx, _ string) (bool, error) {
	return false, nil
}
func (d *adminGateStubDB) GetClientByClientIdentifier(_ context.Context, _ *sql.Tx, _ string) (*record.Client, error) {
	return d.client, nil
}
func (d *adminGateStubDB) GetClientPermissionScopes(_ context.Context, _ *sql.Tx, _ int64) ([]string, error) {
	return d.scopes, nil
}
func (d *adminGateStubDB) GetPermissionRenamesByOldIdentifiers(_ context.Context, _ *sql.Tx, _ []string) ([]record.PermissionRename, error) {
	return nil, nil
}

func canonicalScopePair(a, b string) [2]string {
	if a > b {
		return [2]string{b, a}
	}
	return [2]string{a, b}
}

// TestAdminRoutes_ScopeTable walks every /api/v1/admin route on the real router, wraps each
// route's real middleware chain around a 200 OK stub, and checks every route's gate decision
// against expectedAdminRouteScopes for:
//   - no bearer token (401 ACCESS_TOKEN_REQUIRED with challenges carrying no error parameter);
//   - each of the eighteen built-in authserver scopes alone;
//   - every pair of the sixteen Admin API scopes;
//   - one token carrying all eleven narrow administrative scopes together.
func TestAdminRoutes_ScopeTable(t *testing.T) {
	// Keep the eighteen built-in scope list synchronized with core/builtin so a new built-in
	// permission cannot go untested here.
	builtInPerms := builtin.AuthServerPermissionIdentifiers()
	wantBuiltInScopes := make([]string, len(builtInPerms))
	for i, p := range builtInPerms {
		wantBuiltInScopes[i] = builtin.AuthServerResourceIdentifier + ":" + p
	}
	require.ElementsMatch(t, wantBuiltInScopes, scopeTableAllEighteen,
		"scopeTableAllEighteen must list every built-in authserver permission")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})

	mintClientToken := func(scopes []string) string {
		now := time.Now().UTC()
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss":       "http://localhost:9090",
			"sub":       "scope-table-client",
			"client_id": "scope-table-client",
			"aud":       builtin.AuthServerResourceIdentifier,
			"typ":       "Bearer",
			"jti":       "jti-" + strings.Join(scopes, "-"),
			"iat":       now.Unix(),
			"exp":       now.Add(time.Hour).Unix(),
			"scope":     strings.Join(scopes, " "),
		})
		token.Header["typ"] = "at+jwt"
		token.Header["kid"] = "k-scope-table"
		signed, signErr := token.SignedString(key)
		require.NoError(t, signErr)
		return signed
	}

	db := &adminGateStubDB{
		settings: &record.Settings{
			ID:      1,
			AppName: "Goiabada",
			Issuer:  "http://localhost:9090",
		},
		keyPair: record.KeyPair{
			ID:            1,
			KeyIdentifier: "k-scope-table",
			State:         record.KeyStateCurrent.String(),
			PublicKeyPEM:  pubPEM,
		},
		client: &record.Client{
			ID:                       88,
			ClientIdentifier:         "scope-table-client",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
		},
		scopes: scopeTableAllEighteen,
	}

	cfg := &config.Config{}
	cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes
	s := NewServer(routing.New(), db, newTestSessionStore(), nil, nil, cfg, testTokenProofs(t))
	s.registerRoutes()

	type walkedAdminRoute struct {
		key     string
		method  string
		path    string
		chained http.Handler
	}
	okStub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	var walked []walkedAdminRoute
	walkedByKey := make(map[string]walkedAdminRoute)
	err = s.router.Walk(func(method string, route string, _ http.Handler, middlewares ...func(http.Handler) http.Handler) error {
		if route != adminAPIGroupRoute && !strings.HasPrefix(route, adminAPISubtreeStart) {
			return nil
		}
		var h http.Handler = okStub
		for i := len(middlewares) - 1; i >= 0; i-- {
			h = middlewares[i](h)
		}
		wr := walkedAdminRoute{
			key:     method + " " + route,
			method:  method,
			path:    scopeTableParamPattern.ReplaceAllString(route, "1"),
			chained: h,
		}
		walked = append(walked, wr)
		walkedByKey[wr.key] = wr
		return nil
	})
	require.NoError(t, err)

	expectedByKey := make(map[string]adminRouteScopeExpectation, len(expectedAdminRouteScopes))
	for _, exp := range expectedAdminRouteScopes {
		_, dup := expectedByKey[exp.route]
		require.False(t, dup, "duplicate route %q in expectedAdminRouteScopes", exp.route)
		expectedByKey[exp.route] = exp
	}

	var walkedKeys, expectedKeys []string
	for _, wr := range walked {
		walkedKeys = append(walkedKeys, wr.key)
	}
	for _, exp := range expectedAdminRouteScopes {
		expectedKeys = append(expectedKeys, exp.route)
	}
	require.ElementsMatch(t, expectedKeys, walkedKeys,
		"expectedAdminRouteScopes must cover every /api/v1/admin route on the real router")

	// Mint each token once across the entire matrix.
	singleTokens := make(map[string]string, len(scopeTableAllEighteen))
	for _, sc := range scopeTableAllEighteen {
		singleTokens[sc] = mintClientToken([]string{sc})
	}
	type pairToken struct {
		a, b  string
		pair  [2]string
		token string
	}
	pairTokens := make([]pairToken, 0, len(scopeTableAllSixteen)*(len(scopeTableAllSixteen)-1)/2)
	for i := 0; i < len(scopeTableAllSixteen); i++ {
		for j := i + 1; j < len(scopeTableAllSixteen); j++ {
			a, b := scopeTableAllSixteen[i], scopeTableAllSixteen[j]
			pairTokens = append(pairTokens, pairToken{
				a:     a,
				b:     b,
				pair:  canonicalScopePair(a, b),
				token: mintClientToken([]string{a, b}),
			})
		}
	}
	allElevenToken := mintClientToken(scopeTableElevenNarrow)

	checkGate := func(t *testing.T, wr walkedAdminRoute, label, token string, wantAllowed bool) {
		t.Helper()
		req := httptest.NewRequest(wr.method, wr.path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		wr.chained.ServeHTTP(rr, req)

		if wantAllowed {
			assert.Equal(t, http.StatusOK, rr.Code, "%s with %s must be admitted: %s", wr.key, label, rr.Body.String())
			return
		}
		if !assert.Equal(t, http.StatusForbidden, rr.Code, "%s with %s must be refused 403: %s", wr.key, label, rr.Body.String()) {
			return
		}
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp), "%s with %s", wr.key, label)
		assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode, "%s with %s", wr.key, label)
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`, "%s with %s", wr.key, label)
	}

	for _, exp := range expectedAdminRouteScopes {
		wr := walkedByKey[exp.route]
		t.Run(exp.route, func(t *testing.T) {
			t.Parallel()

			// 1. No bearer token: 401 ACCESS_TOKEN_REQUIRED with challenges carrying no error parameter.
			noTokenReq := httptest.NewRequest(wr.method, wr.path, nil)
			noTokenRR := httptest.NewRecorder()
			wr.chained.ServeHTTP(noTokenRR, noTokenReq)
			require.Equal(t, http.StatusUnauthorized, noTokenRR.Code, "%s without token: %s", wr.key, noTokenRR.Body.String())
			var noTokenResp api.ErrorResponse
			require.NoError(t, json.Unmarshal(noTokenRR.Body.Bytes(), &noTokenResp))
			assert.Equal(t, "ACCESS_TOKEN_REQUIRED", noTokenResp.ErrorCode)
			assert.Equal(t, "Access token required.", noTokenResp.ErrorDescription)
			wwwAuth := noTokenRR.Header().Get("WWW-Authenticate")
			assert.Contains(t, wwwAuth, `Bearer realm="goiabada"`)
			assert.Contains(t, wwwAuth, `DPoP realm="goiabada"`)
			assert.NotContains(t, wwwAuth, "error=")

			aloneSet := make(map[string]bool, len(exp.alone))
			for _, sc := range exp.alone {
				require.True(t, slices.Contains(scopeTableAllEighteen, sc), "unknown scope %q in alone for %s", sc, exp.route)
				aloneSet[sc] = true
			}
			pairSet := make(map[[2]string]bool, len(exp.pairs))
			for _, p := range exp.pairs {
				require.Len(t, p, 2, "pair for %s must hold two scopes", exp.route)
				require.True(t, slices.Contains(scopeTableAllSixteen, p[0]), "unknown scope %q in pair for %s", p[0], exp.route)
				require.True(t, slices.Contains(scopeTableAllSixteen, p[1]), "unknown scope %q in pair for %s", p[1], exp.route)
				require.False(t, aloneSet[p[0]] || aloneSet[p[1]],
					"pair %v for %s names a scope that already opens the route alone", p, exp.route)
				pairSet[canonicalScopePair(p[0], p[1])] = true
			}

			// 2. Every one of the eighteen built-in authserver scopes alone.
			for _, sc := range scopeTableAllEighteen {
				checkGate(t, wr, sc, singleTokens[sc], aloneSet[sc])
			}

			// 3. Every pair of the sixteen Admin API scopes.
			for _, pt := range pairTokens {
				wantAllowed := aloneSet[pt.a] || aloneSet[pt.b] || pairSet[pt.pair]
				checkGate(t, wr, pt.a+"+"+pt.b, pt.token, wantAllowed)
			}

			// 4. One token carrying all eleven narrow administrative scopes together.
			checkGate(t, wr, "all eleven narrow scopes", allElevenToken, exp.allEleven)
		})
	}
}
