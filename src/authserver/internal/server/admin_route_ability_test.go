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

// adminAbilityRouteFloor is below the Admin API's total route count so ordinary removals do not
// churn it while a broken prefix or empty walk stops loudly instead of passing vacuously.
const adminAbilityRouteFloor = 90

// findAdminRoutesWithoutAbility walks router over the Admin API namespace (/api/v1/admin and every
// route under /api/v1/admin/, excluding siblings such as /api/v1/administrators) and reports every
// admin route, read or write, registered without a declared ability from core/abilities.
func findAdminRoutesWithoutAbility(router *routing.Router) (found []adminRouteGap, adminRoutesCount int, err error) {
	err = router.Walk(func(method string, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route != adminAPIGroupRoute && !strings.HasPrefix(route, adminAPISubtreeStart) {
			return nil
		}
		adminRoutesCount++
		key := method + " " + route
		wrapped, ok := handler.(adminRouteHandler)
		if !ok {
			found = append(found, adminRouteGap{
				route:  key,
				reason: "admin route has no ability; register it through adminRoutes.read or adminRoutes.route",
			})
			return nil
		}
		if wrapped.ability == "" {
			found = append(found, adminRouteGap{
				route:  key,
				reason: "admin route declares an empty ability",
			})
			return nil
		}
		if !abilities.IsValid(wrapped.ability) {
			found = append(found, adminRouteGap{
				route:  key,
				reason: fmt.Sprintf("admin route names %q, which is not a declared ability", wrapped.ability),
			})
		}
		return nil
	})
	return found, adminRoutesCount, err
}

// assertAdminRouteAbilitiesDeclared is the reporting half of the admin route ability guard.
func assertAdminRouteAbilitiesDeclared(r guard.Reporter, router *routing.Router, minRoutes int) {
	r.Helper()

	found, adminRoutesCount, err := findAdminRoutesWithoutAbility(router)
	if err != nil {
		r.Fatalf("walking the router for admin routes: %v", err)
	}
	if adminRoutesCount == 0 {
		r.Fatalf("walked no %s route", adminAPIGroupRoute)
	}
	if adminRoutesCount < minRoutes {
		r.Fatalf("walked %d %s route(s), below floor %d", adminRoutesCount, adminAPIGroupRoute, minRoutes)
	}
	if len(found) > 0 {
		lines := make([]string, 0, len(found))
		for _, gap := range found {
			lines = append(lines, gap.route+": "+gap.reason)
		}
		r.Errorf("%d admin route(s) without a valid ability:\n\t%s\n\n"+
			"Every /api/v1/admin route, read or write, must register under a declared ability from "+
			"core/abilities so its scope gate comes from the single abilities table (#1131).",
			len(found), strings.Join(lines, "\n\t"))
	}
}

func TestAdminRoutes_EveryRouteDeclaresItsAbility(t *testing.T) {
	s := newRoutingTestServer(t, newRoutingDatabase(t))
	assertAdminRouteAbilitiesDeclared(t, s.router, adminAbilityRouteFloor)
}

func TestAdminRoutes_AbilityGuard_PassesValidRouter(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}
	bearer := middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{})
	called := false

	r := routing.New()
	r.Route("/api/v1/admin", func(sub *routing.Router) {
		admin := adminRoutes{router: sub, bearer: bearer}
		admin.read("/users/{id}", abilities.UsersFind, func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusNoContent)
		})
		admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget), noop)
		admin.route(http.MethodPost, "/", abilities.UsersWrite, noCeiling("admin group root action"), noop)
		admin.route("*", "/catchall", abilities.FullAdministrator, noCeiling("all-methods test route"), noop)
	})
	// Sibling prefix and non-admin API routes are outside /api/v1/admin and need no ability.
	r.Get("/api/v1/administrators", noop)
	r.Put("/api/v1/account/profile", noop)

	found, adminRoutesCount, err := findAdminRoutesWithoutAbility(r)
	require.NoError(t, err)
	assert.Empty(t, found, "valid router must produce no gaps")
	assert.Equal(t, 4, adminRoutesCount)

	report := guard.Run(func(rep guard.Reporter) { assertAdminRouteAbilitiesDeclared(rep, r, 1) })
	assert.False(t, report.Stopped, "valid router must not stop: %s", report.Fatal)
	assert.Empty(t, report.Errors, "valid router must pass")

	// Verify adminRoutes both dispatches to the wrapped handler and enforces the ability gate.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/1", nil)
	req = req.WithContext(reqctx.WithBearerToken(reqctx.WithSettings(req.Context(), &record.Settings{AdminVerification: record.AdminTrust}), oauth.JWTToken{
		Claims: map[string]any{"scope": "authserver:manage"},
	}))
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	assert.True(t, called, "adminRoutes must dispatch to the wrapped handler when scope satisfies ability")
	assert.Equal(t, http.StatusNoContent, rr.Code)
}

func TestAdminRoutes_AbilityGuard_FailsOnUnregisteredOrInvalidRoutes(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}

	tests := []struct {
		name, wantRoute, wantReason string
		register                    func(*routing.Router)
	}{
		{
			name:       "unregistered read route under admin subtree",
			wantRoute:  "GET /api/v1/admin/users/{id}",
			wantReason: "admin route has no ability",
			register:   func(a *routing.Router) { a.Get("/users/{id}", noop) },
		},
		{
			name:       "unregistered write route under admin subtree",
			wantRoute:  "POST /api/v1/admin/users/create",
			wantReason: "admin route has no ability",
			register:   func(a *routing.Router) { a.Post("/users/create", noop) },
		},
		{
			name:       "unregistered route at admin group root",
			wantRoute:  "GET /api/v1/admin",
			wantReason: "admin route has no ability",
			register:   func(a *routing.Router) { a.Get("/", noop) },
		},
		{
			name:       "unregistered all-methods route",
			wantRoute:  "* /api/v1/admin/anything",
			wantReason: "admin route has no ability",
			register:   func(a *routing.Router) { a.HandleFunc("/anything", noop) },
		},
		{
			name:       "empty ability on wrapped route",
			wantRoute:  "GET /api/v1/admin/users/{id}",
			wantReason: "admin route declares an empty ability",
			register: func(a *routing.Router) {
				a.Method(http.MethodGet, "/users/{id}", adminRouteHandler{Handler: http.HandlerFunc(noop)})
			},
		},
		{
			name:       "unknown ability on wrapped route",
			wantRoute:  "PUT /api/v1/admin/users/{id}/enabled",
			wantReason: `admin route names "made.up", which is not a declared ability`,
			register: func(a *routing.Router) {
				a.Method(http.MethodPut, "/users/{id}/enabled", adminRouteHandler{
					Handler: http.HandlerFunc(noop),
					ability: abilities.Ability("made.up"),
				})
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := routing.New()
			r.Route("/api/v1/admin", tc.register)

			found, _, err := findAdminRoutesWithoutAbility(r)
			require.NoError(t, err)
			require.Len(t, found, 1)
			assert.Equal(t, tc.wantRoute, found[0].route)
			assert.Contains(t, found[0].reason, tc.wantReason)

			report := guard.Run(func(rep guard.Reporter) { assertAdminRouteAbilitiesDeclared(rep, r, 1) })
			assert.False(t, report.Stopped, "finding case must report via Errorf, not stop: %s", report.Fatal)
			require.Len(t, report.Errors, 1)
			assert.Contains(t, report.Errors[0], "1 admin route(s)")
			assert.Contains(t, report.Errors[0], tc.wantRoute+": "+tc.wantReason)
		})
	}
}

func TestAdminRoutes_AbilityGuard_StopsWhenWalkReachesTooFewRoutes(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}
	bearer := middleware.NewBearerTokenForAPI(nil, middleware.ResourceProofs{})

	tests := []struct {
		name               string
		build              func() *routing.Router
		minRoutes, wantCnt int
		wantFatal          string
	}{
		{
			name:      "empty router",
			build:     routing.New,
			minRoutes: 1,
			wantCnt:   0,
			wantFatal: "walked no /api/v1/admin route",
		},
		{
			name: "sibling prefix and non-admin routes only",
			build: func() *routing.Router {
				r := routing.New()
				r.Get("/api/v1/administrators", noop)
				r.Put("/api/v1/account/profile", noop)
				return r
			},
			minRoutes: 1,
			wantCnt:   0,
			wantFatal: "walked no /api/v1/admin route",
		},
		{
			name: "below route floor",
			build: func() *routing.Router {
				r := routing.New()
				r.Route("/api/v1/admin", func(sub *routing.Router) {
					admin := adminRoutes{router: sub, bearer: bearer}
					admin.read("/users/{id}", abilities.UsersFind, noop)
				})
				return r
			},
			minRoutes: 2,
			wantCnt:   1,
			wantFatal: "walked 1 /api/v1/admin route(s), below floor 2",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := tc.build()
			found, cnt, err := findAdminRoutesWithoutAbility(r)
			require.NoError(t, err)
			assert.Empty(t, found)
			assert.Equal(t, tc.wantCnt, cnt)

			report := guard.Run(func(rep guard.Reporter) { assertAdminRouteAbilitiesDeclared(rep, r, tc.minRoutes) })
			require.True(t, report.Stopped, "walk below floor must stop rather than pass")
			assert.Contains(t, report.Fatal, tc.wantFatal)
		})
	}
}
