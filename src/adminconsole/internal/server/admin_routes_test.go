package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every route under /admin declares its required abilities through adminRoutes so no admin route
// can be mounted without an ability gate, and every entry in render.AdminMenuPaths has a GET route
// backing it.
func TestAdminRoutes_EveryAdminRouteDeclaresAbilities(t *testing.T) {
	s, _ := newRoutingTestServer(t)
	assertEveryAdminRouteDeclaresAbilities(t, s.router, render.AdminMenuPaths)
}

func assertEveryAdminRouteDeclaresAbilities(r guard.Reporter, router *routing.Router, requiredMenuGETs []string) {
	r.Helper()

	visited := 0
	seenGETs := map[string]bool{}
	err := router.Walk(func(method string, route string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route != "/admin" && !strings.HasPrefix(route, "/admin/") {
			return nil
		}
		visited++
		if method == http.MethodGet {
			seenGETs[route] = true
		}
		wrapped, ok := handler.(adminRouteHandler)
		if !ok {
			r.Errorf("%s %s is mounted under /admin without an ability declaration; register it through admin.require(...)", method, route)
			return nil
		}
		if wrapped.decl.landing {
			if method != http.MethodGet || route != "/admin" {
				r.Errorf("%s %s uses the landing declaration, which belongs only to GET /admin", method, route)
			}
			return nil
		}
		if len(wrapped.decl.Needs) == 0 {
			r.Errorf("%s %s declared no abilities in Needs", method, route)
		}
		for _, ab := range wrapped.decl.Needs {
			if !abilities.IsValid(ab) {
				r.Errorf("%s %s declared unknown ability %q in Needs", method, route, ab)
			}
		}
		for _, ab := range wrapped.decl.Uses {
			if !abilities.IsValid(ab) {
				r.Errorf("%s %s declared unknown ability %q in Uses", method, route, ab)
			}
		}
		return nil
	})
	if err != nil {
		r.Fatalf("walking router: %v", err)
	}
	if visited == 0 {
		r.Fatalf("found no routes under /admin; the router walk is no longer reaching the admin route table")
	}
	for _, menuPath := range requiredMenuGETs {
		if !seenGETs[menuPath] {
			r.Errorf("admin menu entry %s has no registered GET route", menuPath)
		}
	}
}

func TestAdminRoutes_DeclarationGuardRule(t *testing.T) {
	noop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	t.Run("passes when every /admin route is declared", func(t *testing.T) {
		router := routing.New()
		router.Get("/", noop)
		router.Route("/admin", func(r *routing.Router) {
			r.Method(http.MethodGet, "/", adminRouteHandler{decl: adminRouteDeclaration{landing: true}, next: noop})
			r.Method(http.MethodGet, "/clients", adminRouteHandler{decl: needs(abilities.ClientsRead).uses(abilities.LookupBrands), next: noop})
		})

		report := guard.Run(func(r guard.Reporter) {
			assertEveryAdminRouteDeclaresAbilities(r, router, []string{"/admin/clients"})
		})
		assert.False(t, report.Failed(), report.Text())
	})

	t.Run("fails on an undeclared /admin route or missing menu entry", func(t *testing.T) {
		router := routing.New()
		router.Route("/admin", func(r *routing.Router) {
			r.Get("/unwrapped", noop)
			r.Method(http.MethodPost, "/empty", adminRouteHandler{decl: adminRouteDeclaration{}, next: noop})
		})

		report := guard.Run(func(r guard.Reporter) {
			assertEveryAdminRouteDeclaresAbilities(r, router, []string{"/admin/clients"})
		})
		require.True(t, report.Failed())
		assert.False(t, report.Stopped)
		require.Len(t, report.Errors, 3, report.Text())
		assert.Contains(t, report.Errors[0], "GET /admin/unwrapped is mounted under /admin without an ability declaration")
		assert.Contains(t, report.Errors[1], "POST /admin/empty declared no abilities in Needs")
		assert.Contains(t, report.Errors[2], "admin menu entry /admin/clients has no registered GET route")
	})

	t.Run("is fatal when the walk finds no /admin routes", func(t *testing.T) {
		router := routing.New()
		router.Get("/", noop)

		report := guard.Run(func(r guard.Reporter) {
			assertEveryAdminRouteDeclaresAbilities(r, router, nil)
		})
		require.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "found no routes under /admin")
	})
}
