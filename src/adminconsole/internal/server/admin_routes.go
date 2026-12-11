package server

import (
	"net/http"
	"slices"

	"github.com/leodip/goiabada/adminconsole/internal/middleware"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/routing"
)

// adminRouteDeclaration names the abilities an admin route requires to open (Needs) and any
// additional abilities its handler may exercise on the Admin API (Uses).
type adminRouteDeclaration struct {
	Needs   []abilities.Ability
	Uses    []abilities.Ability
	landing bool
}

func needs(a ...abilities.Ability) adminRouteDeclaration {
	return adminRouteDeclaration{Needs: slices.Clone(a)}
}

func (d adminRouteDeclaration) uses(a ...abilities.Ability) adminRouteDeclaration {
	d.Uses = append(slices.Clone(d.Uses), a...)
	return d
}

// allowedAbilities returns every ability declared in Needs or Uses.
func (d adminRouteDeclaration) allowedAbilities() map[abilities.Ability]bool {
	allowed := make(map[abilities.Ability]bool, len(d.Needs)+len(d.Uses))
	for _, a := range d.Needs {
		allowed[a] = true
	}
	for _, a := range d.Uses {
		allowed[a] = true
	}
	return allowed
}

// isUnmigratedFullAdmin reports whether d is an interim full-administrator-only declaration.
// Removed once every admin route names its real abilities.
func (d adminRouteDeclaration) isUnmigratedFullAdmin() bool {
	return len(d.Needs) == 1 && d.Needs[0] == abilities.FullAdministrator && len(d.Uses) == 0
}

// adminRouteHandler wraps an admin route handler beside its declaration so router walks and
// route guards can verify every admin route is declared.
type adminRouteHandler struct {
	decl adminRouteDeclaration
	next http.Handler
}

func (h adminRouteHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.next.ServeHTTP(w, r)
}

type adminRoutes struct {
	router        *routing.Router
	middlewareJWT *middleware.JWT
	pageAccess    *render.PageAccess
}

type declaredAdminRoute struct {
	parent *adminRoutes
	decl   adminRouteDeclaration
}

func (a *adminRoutes) require(decl adminRouteDeclaration) declaredAdminRoute {
	return declaredAdminRoute{parent: a, decl: decl}
}

func (d declaredAdminRoute) register(method, pattern string, handler http.HandlerFunc) {
	if len(d.decl.Needs) == 0 {
		panic("server: admin route " + method + " " + pattern + " declared no abilities")
	}
	for _, ab := range d.decl.Needs {
		if !abilities.IsValid(ab) {
			panic("server: admin route " + method + " " + pattern + " declared unknown ability " + string(ab))
		}
	}
	for _, ab := range d.decl.Uses {
		if !abilities.IsValid(ab) {
			panic("server: admin route " + method + " " + pattern + " declared unknown optional ability " + string(ab))
		}
	}
	if method == http.MethodGet {
		d.parent.pageAccess.Register("/admin"+pattern, d.decl.Needs)
	}
	d.parent.router.With(d.parent.middlewareJWT.RequiresAbilities(d.decl.Needs...)).
		Method(method, pattern, adminRouteHandler{decl: d.decl, next: handler})
}

func (d declaredAdminRoute) Get(pattern string, handler http.HandlerFunc) {
	d.register(http.MethodGet, pattern, handler)
}

func (d declaredAdminRoute) Post(pattern string, handler http.HandlerFunc) {
	d.register(http.MethodPost, pattern, handler)
}

func (d declaredAdminRoute) Delete(pattern string, handler http.HandlerFunc) {
	d.register(http.MethodDelete, pattern, handler)
}

// landing mounts GET /admin, which opens for any signed-in session that can open at least one
// admin menu page and redirects it to the first open page in menu order.
func (a *adminRoutes) landing(baseURL string) {
	decl := adminRouteDeclaration{landing: true}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			http.Redirect(w, r, baseURL+render.UnauthorizedURL(render.ReturnPathFromRequest(r)), http.StatusFound)
			return
		}
		dest, ok := a.pageAccess.LandingPath(jwtInfo.Abilities())
		if !ok {
			http.Redirect(w, r, baseURL+render.UnauthorizedURL(render.ReturnPathFromRequest(r)), http.StatusFound)
			return
		}
		http.Redirect(w, r, baseURL+dest, http.StatusFound)
	})
	a.router.With(a.middlewareJWT.RequiresAccess(a.pageAccess.CanOpenAdmin)).
		Method(http.MethodGet, "/", adminRouteHandler{decl: decl, next: handler})
}
