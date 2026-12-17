package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	adminAPIGroupRoute   = "/api/v1/admin"
	adminAPISubtreeStart = "/api/v1/admin/"

	// adminWriteRouteFloor is below the admin API's write route count so ordinary removals do not
	// churn it while a broken prefix or empty walk stops loudly instead of passing vacuously.
	adminWriteRouteFloor = 50
)

type adminRouteGap struct {
	route  string
	reason string
}

// findUnclassifiedAdminRoutes walks router over the admin API namespace (/api/v1/admin and every
// route under /api/v1/admin/, excluding siblings such as /api/v1/administrators) and reports every
// admin write route (any method other than GET, HEAD or OPTIONS, including all-methods "*") with
// no ceiling classification, and every classified admin route whose declaration is empty or
// malformed.
func findUnclassifiedAdminRoutes(router *routing.Router) (found []adminRouteGap, adminRoutes, adminWrites int, err error) {
	err = router.Walk(func(method string, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route != adminAPIGroupRoute && !strings.HasPrefix(route, adminAPISubtreeStart) {
			return nil
		}
		adminRoutes++
		write := method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
		if write {
			adminWrites++
		}
		key := method + " " + route
		wrapped, ok := handler.(adminRouteHandler)
		if !ok || !wrapped.hasCeilings {
			if write {
				found = append(found, adminRouteGap{
					route:  key,
					reason: "admin write route has no ceiling classification; register it through adminRoutes.route and declare withCeilings(...) or noCeiling(...)",
				})
			}
			return nil
		}
		if reason := validateAdminRouteCeilings(wrapped.class); reason != "" {
			found = append(found, adminRouteGap{route: key, reason: reason})
		}
		return nil
	})
	return found, adminRoutes, adminWrites, err
}

// validateAdminRouteCeilings reports why a route's ceiling declaration is invalid, or "" when valid.
func validateAdminRouteCeilings(class adminRouteCeilings) string {
	hasCeilings := len(class.ceilings) > 0
	hasOutside := strings.TrimSpace(class.outside) != ""
	hasStepUpExempt := strings.TrimSpace(class.stepUpExempt) != ""
	switch {
	case !hasCeilings && !hasOutside:
		return "classification names neither ceilings nor why the route needs none"
	case hasCeilings && hasOutside:
		return "classification names both ceilings and why the route needs none"
	case hasCeilings && hasStepUpExempt:
		return "classification exempts a ceiling-guarded route from step-up"
	}
	for _, ceiling := range class.ceilings {
		switch ceiling {
		case ceilingGrant, ceilingTarget, ceilingSettings, ceilingBackchannelLogoutURI, ceilingBrandContent:
		default:
			return fmt.Sprintf("classification names %q, which is no ceiling", ceiling)
		}
	}
	return ""
}

// assertAdminRouteCeilingsDeclared is the reporting half of the admin route ceiling guard.
func assertAdminRouteCeilingsDeclared(r guard.Reporter, router *routing.Router, minWrites int) {
	r.Helper()

	found, adminRoutes, adminWrites, err := findUnclassifiedAdminRoutes(router)
	if err != nil {
		r.Fatalf("walking the router for admin routes: %v", err)
	}
	if adminRoutes == 0 {
		r.Fatalf("walked no %s route", adminAPIGroupRoute)
	}
	if adminWrites < minWrites {
		r.Fatalf("walked %d %s write route(s), below floor %d", adminWrites, adminAPIGroupRoute, minWrites)
	}
	if len(found) > 0 {
		lines := make([]string, 0, len(found))
		for _, gap := range found {
			lines = append(lines, gap.route+": "+gap.reason)
		}
		r.Errorf("%d admin route(s) without a valid ceiling classification:\n\t%s\n\n"+
			"Only an authserver:manage token creates an administrator, changes one, or changes what reaches "+
			"one, and each handler applies that by calling a ceiling (#402). Register every admin write route, "+
			"and any admin read whose handler applies a ceiling, through adminRoutes.route with withCeilings(...) "+
			"or noCeiling(why).",
			len(found), strings.Join(lines, "\n\t"))
	}
}

func TestAdminRoutes_EveryWriteRouteDeclaresItsCeiling(t *testing.T) {
	s := newRoutingTestServer(t, newRoutingDatabase(t))
	assertAdminRouteCeilingsDeclared(t, s.router, adminWriteRouteFloor)
}

func TestAdminRoutes_CeilingGuard_PassesClassifiedRouter(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}
	bearer := middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{})
	called := false
	r := routing.New()
	r.Route("/api/v1/admin", func(sub *routing.Router) {
		admin := adminRoutes{router: sub, bearer: bearer}
		admin.read("/users/{id}", abilities.UsersFind, noop)
		sub.Head("/users/{id}", noop)
		sub.Options("/users/{id}", noop)
		admin.route(http.MethodGet, "/clients/{id}/secret", abilities.ClientsSecret, withCeilings(ceilingTarget), noop)
		admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget), func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusNoContent)
		})
		admin.route(http.MethodPut, "/users/{id}/permissions", abilities.UsersAccessWrite, withCeilings(ceilingGrant, ceilingTarget), noop)
		admin.route(http.MethodPost, "/users/create", abilities.UsersWrite, noCeiling("creates a user, who is never an administrator"), noop)
		admin.route(http.MethodPost, "/", abilities.UsersWrite, noCeiling("admin group root action outside every ceiling"), noop)
		admin.route("*", "/catchall", abilities.FullAdministrator, noCeiling("all-methods route outside every ceiling"), noop)
	})
	// Sibling prefix and non-admin API routes are outside /api/v1/admin and need no classification.
	r.Post("/api/v1/administrators", noop)
	r.Put("/api/v1/account/profile", noop)

	found, adminRoutesCount, adminWrites, err := findUnclassifiedAdminRoutes(r)
	require.NoError(t, err)
	assert.Empty(t, found, "classified router must produce no gaps")
	assert.Equal(t, 9, adminRoutesCount)
	assert.Equal(t, 5, adminWrites)

	report := guard.Run(func(rep guard.Reporter) { assertAdminRouteCeilingsDeclared(rep, r, 1) })
	assert.False(t, report.Stopped, "classified router must not stop: %s", report.Fatal)
	assert.Empty(t, report.Errors, "classified router must pass")

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/enabled", nil)
	req = req.WithContext(reqctx.WithBearerToken(reqctx.WithSettings(req.Context(), &record.Settings{AdminVerification: record.AdminTrust}), oauth.JWTToken{
		Claims: map[string]any{"scope": "authserver:manage"},
	}))
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	assert.True(t, called, "adminRoutes.route must still dispatch to the wrapped handler")
	assert.Equal(t, http.StatusNoContent, rr.Code)
}

func TestAdminRoutes_CeilingGuard_FailsOnUnclassifiedOrInvalidRoutes(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}
	bearer := middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{})

	tests := []struct {
		name, wantRoute, wantReason string
		register                    func(*routing.Router)
	}{
		{"unclassified write under admin subtree", "POST /api/v1/admin/users/create", "admin write route has no ceiling classification", func(a *routing.Router) { a.Post("/users/create", noop) }},
		{"unclassified write at admin group root", "POST /api/v1/admin", "admin write route has no ceiling classification", func(a *routing.Router) { a.Post("/", noop) }},
		{"unclassified all-methods route", "* /api/v1/admin/anything", "admin write route has no ceiling classification", func(a *routing.Router) { a.HandleFunc("/anything", noop) }},
		{"empty classification on write route", "PUT /api/v1/admin/users/{id}/enabled", "classification names neither ceilings nor why the route needs none", func(a *routing.Router) {
			admin := adminRoutes{router: a, bearer: bearer}
			admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, adminRouteCeilings{}, noop)
		}},
		{"blank noCeiling reason", "POST /api/v1/admin/users/create", "classification names neither ceilings nor why the route needs none", func(a *routing.Router) {
			admin := adminRoutes{router: a, bearer: bearer}
			admin.route(http.MethodPost, "/users/create", abilities.UsersWrite, noCeiling("   "), noop)
		}},
		{"empty classification on classified read route", "GET /api/v1/admin/clients/{id}/secret", "classification names neither ceilings nor why the route needs none", func(a *routing.Router) {
			admin := adminRoutes{router: a, bearer: bearer}
			admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget), noop)
			admin.route(http.MethodGet, "/clients/{id}/secret", abilities.ClientsSecret, withCeilings(), noop)
		}},
		{"classification naming both ceilings and reason", "PUT /api/v1/admin/users/{id}/enabled", "classification names both ceilings and why the route needs none", func(a *routing.Router) {
			admin := adminRoutes{router: a, bearer: bearer}
			admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, adminRouteCeilings{ceilings: []adminCeiling{ceilingTarget}, outside: "and a reason"}, noop)
		}},
		{"classification naming unknown ceiling", "PUT /api/v1/admin/users/{id}/enabled", `classification names "everything", which is no ceiling`, func(a *routing.Router) {
			admin := adminRoutes{router: a, bearer: bearer}
			admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget, "everything"), noop)
		}},
		{"classification exempting a ceiling-guarded route from step-up", "PUT /api/v1/admin/users/{id}/enabled", "classification exempts a ceiling-guarded route from step-up", func(a *routing.Router) {
			admin := adminRoutes{router: a, bearer: bearer}
			admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget).withoutStepUp("not a pure preview"), noop)
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := routing.New()
			r.Route("/api/v1/admin", tc.register)

			found, _, _, err := findUnclassifiedAdminRoutes(r)
			require.NoError(t, err)
			require.Len(t, found, 1)
			assert.Equal(t, tc.wantRoute, found[0].route)
			assert.Contains(t, found[0].reason, tc.wantReason)

			report := guard.Run(func(rep guard.Reporter) { assertAdminRouteCeilingsDeclared(rep, r, 1) })
			assert.False(t, report.Stopped, "finding case must report via Errorf, not stop: %s", report.Fatal)
			require.Len(t, report.Errors, 1)
			assert.Contains(t, report.Errors[0], "1 admin route(s)")
			assert.Contains(t, report.Errors[0], tc.wantRoute+": "+tc.wantReason)
		})
	}
}

func TestAdminRoutes_CeilingGuard_StopsWhenWalkReachesTooFewRoutes(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}
	bearer := middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{})

	tests := []struct {
		name                             string
		build                            func() *routing.Router
		minWrites, wantAdmin, wantWrites int
		wantFatal                        string
	}{
		{"empty router", routing.New, 1, 0, 0, "walked no /api/v1/admin route"},
		{"sibling prefix and non-admin routes only", func() *routing.Router {
			r := routing.New()
			r.Post("/api/v1/administrators", noop)
			r.Put("/api/v1/account/profile", noop)
			return r
		}, 1, 0, 0, "walked no /api/v1/admin route"},
		{"below write floor", func() *routing.Router {
			r := routing.New()
			r.Route("/api/v1/admin", func(sub *routing.Router) {
				admin := adminRoutes{router: sub, bearer: bearer}
				admin.read("/users/{id}", abilities.UsersFind, noop)
				admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget), noop)
			})
			return r
		}, 2, 2, 1, "walked 1 /api/v1/admin write route(s), below floor 2"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := tc.build()
			found, adminRoutesCount, adminWrites, err := findUnclassifiedAdminRoutes(r)
			require.NoError(t, err)
			assert.Empty(t, found)
			assert.Equal(t, tc.wantAdmin, adminRoutesCount)
			assert.Equal(t, tc.wantWrites, adminWrites)

			report := guard.Run(func(rep guard.Reporter) { assertAdminRouteCeilingsDeclared(rep, r, tc.minWrites) })
			require.True(t, report.Stopped, "walk below floor must stop rather than pass")
			assert.Contains(t, report.Fatal, tc.wantFatal)
		})
	}
}

func TestAdminRoutes_SignInMethodsPutDeclaresNoCeiling(t *testing.T) {
	s := newRoutingTestServer(t, newRoutingDatabase(t))
	var found bool
	var wrapped adminRouteHandler
	err := s.router.Walk(func(method, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodPut && route == "/api/v1/admin/settings/sign-in-methods" {
			found = true
			var ok bool
			wrapped, ok = handler.(adminRouteHandler)
			require.True(t, ok, "PUT /api/v1/admin/settings/sign-in-methods must wrap adminRouteHandler")
		}
		return nil
	})
	require.NoError(t, err)
	require.True(t, found, "PUT /api/v1/admin/settings/sign-in-methods must be registered")
	assert.Equal(t, abilities.SettingsWrite, wrapped.ability)
	assert.True(t, wrapped.hasCeilings)
	assert.Empty(t, wrapped.class.ceilings)
	assert.Equal(t, "changes posture and gives the caller no authority it lacks (#402 decision 7)", wrapped.class.outside)
}
