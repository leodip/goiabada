package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Holds every Admin API operation in web/openapi.yaml to stating its ability's scopes as one
// fixed-form final paragraph derived from core/abilities, and holds GET /api/v1/admin/users/search
// to naming users.access.read's scopes for its annotation parameters (#1131 decision 8, assumption 9).

type adminRouteAbility struct {
	method, path, key string
	ability           abilities.Ability
	hasAbility        bool
}

func walkAdminRouteAbilities(router *routing.Router) []adminRouteAbility {
	var routes []adminRouteAbility
	_ = router.Walk(func(method, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route != adminAPIGroupRoute && !strings.HasPrefix(route, adminAPISubtreeStart) {
			return nil
		}
		m := strings.ToLower(method)
		entry := adminRouteAbility{
			method: m,
			path:   route,
			key:    routeKey(m, route),
		}
		if wrapped, ok := handler.(adminRouteHandler); ok && abilities.IsValid(wrapped.ability) {
			entry.ability = wrapped.ability
			entry.hasAbility = true
		}
		routes = append(routes, entry)
		return nil
	})
	return routes
}

func formatScopeSet(scopes []string) string {
	switch len(scopes) {
	case 0:
		return ""
	case 1:
		return "`" + scopes[0] + "`"
	case 2:
		return "both `" + scopes[0] + "` and `" + scopes[1] + "`"
	default:
		quoted := make([]string, len(scopes))
		for i, s := range scopes {
			quoted[i] = "`" + s + "`"
		}
		return "all of " + strings.Join(quoted[:len(quoted)-1], ", ") + ", and " + quoted[len(quoted)-1]
	}
}

func formatScopeAlternatives(scopeSets [][]string) string {
	alts := make([]string, len(scopeSets))
	for i, set := range scopeSets {
		alts[i] = formatScopeSet(set)
	}
	switch len(alts) {
	case 0:
		return ""
	case 1:
		return alts[0]
	case 2:
		return alts[0] + " or " + alts[1]
	default:
		return strings.Join(alts[:len(alts)-1], ", ") + ", or " + alts[len(alts)-1]
	}
}

func abilityScopeSentence(ability abilities.Ability) string {
	return "Requires a token with " + formatScopeAlternatives(abilities.ScopeSets(ability)) + "."
}

func lastParagraphNormalized(description string) string {
	trimmed := strings.TrimSpace(description)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "\n\n")
	return strings.Join(strings.Fields(parts[len(parts)-1]), " ")
}

func adminScopeSentenceFindings(routes []adminRouteAbility, ops []specOperation) ([]string, int) {
	byKey := make(map[string]specOperation, len(ops))
	for _, op := range ops {
		byKey[op.key] = op
	}
	var findings []string
	checked := 0
	for _, r := range routes {
		label := strings.ToUpper(r.method) + " " + r.path
		if !r.hasAbility {
			findings = append(findings, fmt.Sprintf("%s has no valid ability on the router", label))
			continue
		}
		op, ok := byKey[r.key]
		if !ok {
			findings = append(findings, fmt.Sprintf("%s is missing from openapi.yaml", label))
			continue
		}
		checked++
		want := abilityScopeSentence(r.ability)
		got := lastParagraphNormalized(yamlString(yamlMapField(&op.node, "description")))
		if got != want {
			findings = append(findings, fmt.Sprintf("%s (%s): final paragraph of description is %q, want %q", label, op.operationID, got, want))
		}
	}
	slices.Sort(findings)
	return findings, checked
}

func TestOpenAPI_AdminOperationsStateTheirAbilityScopes(t *testing.T) {
	routes := walkAdminRouteAbilities(newRoutingTestServer(t, newRoutingDatabase(t)).router)
	f, n := adminScopeSentenceFindings(routes, specOperations(specDocument(t)))
	assertOpenAPIFindings(t, "Admin API operations", n, adminAbilityRouteFloor, f)
}

func TestOpenAPI_UserSearchStatesAnnotationScopes(t *testing.T) {
	doc := specDocument(t)
	var found bool
	for _, op := range specOperations(doc) {
		if op.method == "get" && op.path == "/api/v1/admin/users/search" {
			found = true
			normalized := strings.Join(strings.Fields(yamlString(yamlMapField(&op.node, "description"))), " ")
			wantScopes := formatScopeAlternatives(abilities.ScopeSets(abilities.UsersAccessRead))
			assert.Contains(t, normalized, "annotateGroupMembership")
			assert.Contains(t, normalized, "annotatePermissionId")
			assert.Contains(t, normalized, wantScopes)
			assert.Contains(t, normalized, "403 `INSUFFICIENT_SCOPE`")
			assert.Contains(t, normalized, "ahead of the 400")
			break
		}
	}
	require.True(t, found, "GET /api/v1/admin/users/search must be present in openapi.yaml")
}

func TestOpenAPI_AbilityScopeSentenceFormat(t *testing.T) {
	t.Parallel()
	assert.Equal(t,
		"Requires a token with `authserver:manage`.",
		abilityScopeSentence(abilities.RolesReachRead),
	)
	assert.Equal(t,
		"Requires a token with `authserver:manage-users` or `authserver:manage`.",
		abilityScopeSentence(abilities.UsersWrite),
	)
	assert.Equal(t,
		"Requires a token with `authserver:manage`, both `authserver:manage-users` and `authserver:manage-clients`, or `authserver:manage-roles`.",
		abilityScopeSentence(abilities.RolesWrite),
	)
	assert.Equal(t,
		"Requires a token with `authserver:admin-read`, `authserver:manage`, both `authserver:manage-users` and `authserver:manage-settings`, both `authserver:manage-users` and `authserver:read-audit-log`, both `authserver:read-users` and `authserver:manage-settings`, or both `authserver:read-users` and `authserver:read-audit-log`.",
		abilityScopeSentence(abilities.UsersExport),
	)
	assert.Equal(t,
		"all of `a`, `b`, and `c`",
		formatScopeSet([]string{"a", "b", "c"}),
	)
}

func TestOpenAPI_AdminScopeSentenceFinder(t *testing.T) {
	t.Parallel()
	routes := []adminRouteAbility{
		{
			method:     "get",
			path:       "/api/v1/admin/roles/{id}/reach",
			key:        routeKey("get", "/api/v1/admin/roles/{id}/reach"),
			ability:    abilities.RolesReachRead,
			hasAbility: true,
		},
	}
	runSpecFinderCases(t, []specFinderCase{
		{
			name: "matching wrapped final paragraph passes",
			spec: "paths:\n  /api/v1/admin/roles/{id}/reach:\n    get:\n      operationId: getRoleReach\n      description: |\n        Read a role's reach.\n\n        Requires a token\n        with `authserver:manage`.\n",
		},
		{
			name:     "missing scope sentence fails",
			spec:     "paths:\n  /api/v1/admin/roles/{id}/reach:\n    get:\n      operationId: getRoleReach\n      description: Read a role's reach.\n",
			wantFind: "GET /api/v1/admin/roles/{id}/reach (getRoleReach): final paragraph of description is",
		},
		{
			name:     "wrong scope in final paragraph fails",
			spec:     "paths:\n  /api/v1/admin/roles/{id}/reach:\n    get:\n      operationId: getRoleReach\n      description: |\n        Read a role's reach.\n\n        Requires a token with `authserver:admin-read`.\n",
			wantFind: "want \"Requires a token with `authserver:manage`.\"",
		},
		{
			name:     "trailing prose after scope sentence fails",
			spec:     "paths:\n  /api/v1/admin/roles/{id}/reach:\n    get:\n      operationId: getRoleReach\n      description: |\n        Read a role's reach.\n\n        Requires a token with `authserver:manage`. Extra note.\n",
			wantFind: "Extra note.",
		},
		{
			name:     "missing description fails",
			spec:     "paths:\n  /api/v1/admin/roles/{id}/reach:\n    get:\n      operationId: getRoleReach\n",
			wantFind: `final paragraph of description is ""`,
		},
	}, func(doc *openAPIDocument) ([]string, int) {
		return adminScopeSentenceFindings(routes, specOperations(doc))
	})

	t.Run("route without valid ability fails", func(t *testing.T) {
		t.Parallel()
		f, n := adminScopeSentenceFindings(
			[]adminRouteAbility{{method: "get", path: "/api/v1/admin/x", key: routeKey("get", "/api/v1/admin/x")}},
			nil,
		)
		assert.Equal(t, 0, n)
		require.Len(t, f, 1)
		assert.Contains(t, f[0], "GET /api/v1/admin/x has no valid ability on the router")
	})
}
