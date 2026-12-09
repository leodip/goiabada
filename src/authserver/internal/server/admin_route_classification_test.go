package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/guard"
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
		classified, ok := handler.(classifiedAdminHandler)
		if !ok {
			if write {
				found = append(found, adminRouteGap{
					route:  key,
					reason: "admin write route has no ceiling classification; register it with registerAdminRoute and declare withCeilings(...) or noCeiling(...)",
				})
			}
			return nil
		}
		if reason := validateAdminRouteCeilings(classified.class); reason != "" {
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
	switch {
	case !hasCeilings && !hasOutside:
		return "classification names neither ceilings nor why the route needs none"
	case hasCeilings && hasOutside:
		return "classification names both ceilings and why the route needs none"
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
			"and any admin read whose handler applies a ceiling, through registerAdminRoute with withCeilings(...) "+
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
	called := false
	r := routing.New()
	r.Route("/api/v1/admin", func(admin *routing.Router) {
		admin.Get("/users/{id}", noop)
		admin.Head("/users/{id}", noop)
		admin.Options("/users/{id}", noop)
		registerAdminRoute(admin, http.MethodGet, "/clients/{id}/secret", withCeilings(ceilingTarget), noop)
		registerAdminRoute(admin, http.MethodPut, "/users/{id}/enabled", withCeilings(ceilingTarget), func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusNoContent)
		})
		registerAdminRoute(admin, http.MethodPut, "/users/{id}/permissions", withCeilings(ceilingGrant, ceilingTarget), noop)
		registerAdminRoute(admin, http.MethodPost, "/users/create", noCeiling("creates a user, who is never an administrator"), noop)
		registerAdminRoute(admin, http.MethodPost, "/", noCeiling("admin group root action outside every ceiling"), noop)
		registerAdminRoute(admin, "*", "/catchall", noCeiling("all-methods route outside every ceiling"), noop)
	})
	// Sibling prefix and non-admin API routes are outside /api/v1/admin and need no classification.
	r.Post("/api/v1/administrators", noop)
	r.Put("/api/v1/account/profile", noop)

	report := guard.Run(func(rep guard.Reporter) { assertAdminRouteCeilingsDeclared(rep, r, 1) })
	assert.False(t, report.Stopped, "classified router must not stop: %s", report.Fatal)
	assert.Empty(t, report.Errors, "classified router must pass")

	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/1/enabled", nil))
	assert.True(t, called, "registerAdminRoute must still dispatch to the wrapped handler")
	assert.Equal(t, http.StatusNoContent, rr.Code)
}

func TestAdminRoutes_CeilingGuard_FailsOnUnclassifiedOrInvalidRoutes(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}

	tests := []struct {
		name     string
		register func(admin *routing.Router)
		want     string
	}{
		{
			name:     "unclassified write under admin subtree",
			register: func(admin *routing.Router) { admin.Post("/users/create", noop) },
			want:     "POST /api/v1/admin/users/create: admin write route has no ceiling classification",
		},
		{
			name:     "unclassified write at admin group root",
			register: func(admin *routing.Router) { admin.Post("/", noop) },
			want:     "POST /api/v1/admin: admin write route has no ceiling classification",
		},
		{
			name:     "unclassified all-methods route",
			register: func(admin *routing.Router) { admin.HandleFunc("/anything", noop) },
			want:     "* /api/v1/admin/anything: admin write route has no ceiling classification",
		},
		{
			name: "empty classification on write route",
			register: func(admin *routing.Router) {
				registerAdminRoute(admin, http.MethodPut, "/users/{id}/enabled", adminRouteCeilings{}, noop)
			},
			want: "PUT /api/v1/admin/users/{id}/enabled: classification names neither ceilings nor why the route needs none",
		},
		{
			name: "blank noCeiling reason",
			register: func(admin *routing.Router) {
				registerAdminRoute(admin, http.MethodPost, "/users/create", noCeiling("   "), noop)
			},
			want: "POST /api/v1/admin/users/create: classification names neither ceilings nor why the route needs none",
		},
		{
			name: "empty classification on classified read route",
			register: func(admin *routing.Router) {
				registerAdminRoute(admin, http.MethodPut, "/users/{id}/enabled", withCeilings(ceilingTarget), noop)
				registerAdminRoute(admin, http.MethodGet, "/clients/{id}/secret", withCeilings(), noop)
			},
			want: "GET /api/v1/admin/clients/{id}/secret: classification names neither ceilings nor why the route needs none",
		},
		{
			name: "classification naming both ceilings and reason",
			register: func(admin *routing.Router) {
				registerAdminRoute(admin, http.MethodPut, "/users/{id}/enabled", adminRouteCeilings{
					ceilings: []adminCeiling{ceilingTarget}, outside: "and a reason",
				}, noop)
			},
			want: "PUT /api/v1/admin/users/{id}/enabled: classification names both ceilings and why the route needs none",
		},
		{
			name: "classification naming unknown ceiling",
			register: func(admin *routing.Router) {
				registerAdminRoute(admin, http.MethodPut, "/users/{id}/enabled", withCeilings(ceilingTarget, "everything"), noop)
			},
			want: `PUT /api/v1/admin/users/{id}/enabled: classification names "everything", which is no ceiling`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := routing.New()
			r.Route("/api/v1/admin", tc.register)

			report := guard.Run(func(rep guard.Reporter) { assertAdminRouteCeilingsDeclared(rep, r, 1) })
			assert.False(t, report.Stopped, "finding case must report via Errorf, not stop: %s", report.Fatal)
			require.Len(t, report.Errors, 1)
			assert.Contains(t, report.Errors[0], "1 admin route(s)")
			assert.Contains(t, report.Errors[0], tc.want)
		})
	}
}

func TestAdminRoutes_CeilingGuard_StopsWhenWalkReachesTooFewRoutes(t *testing.T) {
	t.Parallel()
	noop := func(http.ResponseWriter, *http.Request) {}

	tests := []struct {
		name      string
		build     func() *routing.Router
		minWrites int
		wantFatal string
	}{
		{
			name:      "empty router",
			build:     routing.New,
			minWrites: 1,
			wantFatal: "walked no /api/v1/admin route",
		},
		{
			name: "sibling prefix and non-admin routes only",
			build: func() *routing.Router {
				r := routing.New()
				r.Post("/api/v1/administrators", noop)
				r.Put("/api/v1/account/profile", noop)
				return r
			},
			minWrites: 1,
			wantFatal: "walked no /api/v1/admin route",
		},
		{
			name: "below write floor",
			build: func() *routing.Router {
				r := routing.New()
				r.Route("/api/v1/admin", func(admin *routing.Router) {
					admin.Get("/users/{id}", noop)
					registerAdminRoute(admin, http.MethodPut, "/users/{id}/enabled", withCeilings(ceilingTarget), noop)
				})
				return r
			},
			minWrites: 2,
			wantFatal: "walked 1 /api/v1/admin write route(s), below floor 2",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report := guard.Run(func(rep guard.Reporter) {
				assertAdminRouteCeilingsDeclared(rep, tc.build(), tc.minWrites)
			})
			require.True(t, report.Stopped, "walk below floor must stop rather than pass")
			assert.Contains(t, report.Fatal, tc.wantFatal)
		})
	}
}
