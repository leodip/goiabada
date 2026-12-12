//go:build !race

package apiclient

import (
	"context"
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/pkgload"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminAPIAbilities_ConsoleClientMatchesAuthServerRoutes holds every Admin API request the
// console sends to abilities that grant the auth server's own on the route it lands on. The console
// offers a page from the abilities in adminMethodAbilities, and the auth server answers each admin
// route under the ability routes.go registers it with (#1131). The two tables are written by hand in
// two modules, so a route moved to another ability leaves the console offering a page whose requests
// the auth server refuses, and no unit test on either side sees it.
//
// The requests are the ones the console sends, recorded from wireCharacterization, and each is
// routed through core/routing as the auth server routes it, over the route table read from routes.go
// through core/pkgload. A request is covered when every scope combination that grants all its
// abilities also grants the route's: the console may ask for more than the route needs, as
// SearchUsersWithGroupAnnotation does, never less.
func TestAdminAPIAbilities_ConsoleClientMatchesAuthServerRoutes(t *testing.T) {
	assertConsoleRequestsReachTheirRoutes(t, filepath.Join(guard.SourceRoot(t), "authserver"),
		"github.com/leodip/goiabada/authserver/internal/server", recordAdminRequests(t))
}

// sentRequest is one Admin API request a console method sent.
type sentRequest struct {
	name      string
	method    string
	url       string
	abilities []abilities.Ability
}

// adminRouteDecl is one admin route as routes.go registers it, its pattern below adminAPIPrefix.
type adminRouteDecl struct {
	method, pattern string
	ability         abilities.Ability
}

type adminRouteFinding struct {
	file    string
	line    int
	message string
}

// adminAPIPrefix is where routes.go mounts the admin routes.
const adminAPIPrefix = "/api/v1/admin"

func recordAdminRequests(t *testing.T) []sentRequest {
	t.Helper()

	var sent []sentRequest
	for _, tc := range wireCharacterization() {
		status := tc.successStatus
		if tc.anySuccess2xx {
			status = http.StatusOK
		}
		client, _ := charServer(t, status, tc.reply)
		client.onRequest = func(r apiRequest) {
			if target, err := url.Parse(r.url); err == nil && strings.HasPrefix(target.Path, adminAPIPrefix+"/") {
				sent = append(sent, sentRequest{name: tc.name, method: r.method, url: r.url, abilities: r.abilities})
			}
		}
		_, err := tc.call(context.Background(), client)
		require.NoError(t, err, tc.name)
	}
	return sent
}

// assertConsoleRequestsReachTheirRoutes is the reporting half: it routes each of sent through the
// admin routes serverPkgPath registers and reports a request no route answers, or one whose
// abilities do not grant its route's.
func assertConsoleRequestsReachTheirRoutes(r guard.Reporter, modRoot, serverPkgPath string, sent []sentRequest) {
	r.Helper()

	routes, unreadable, err := findAuthServerAdminRoutes(modRoot, serverPkgPath)
	if err != nil {
		r.Fatalf("%v", err)
	}
	if len(routes)+len(unreadable) == 0 {
		r.Fatalf("found no admin route registrations in %s; the walk no longer reaches the route table", serverPkgPath)
	}
	if len(sent) == 0 {
		r.Fatalf("recorded no Admin API request; no console method was checked against the route table")
	}
	for _, f := range unreadable {
		r.Errorf("%s:%d: %s", f.file, f.line, f.message)
	}

	router := routing.New()
	router.Route(adminAPIPrefix, func(admin *routing.Router) {
		for _, route := range routes {
			admin.Method(route.method, route.pattern, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Ability", string(route.ability))
				w.Header().Set("Route", route.method+" "+adminAPIPrefix+route.pattern)
			}))
		}
	})
	for _, s := range sent {
		target, err := url.Parse(s.url)
		if err != nil {
			r.Errorf("%s sends %s, which does not parse: %v", s.name, s.url, err)
			continue
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(s.method, target.RequestURI(), nil))
		ability := abilities.Ability(w.Header().Get("Ability"))
		switch {
		case ability == "":
			r.Errorf("%s sends %s %s, which no admin route of the auth server answers", s.name, s.method, target.Path)
		case !grantsAbility(s.abilities, ability):
			r.Errorf("%s sends %s %s with %v, which does not grant %s, the ability the auth server answers %s under; "+
				"name an ability that grants it in adminMethodAbilities and on the method's apiRequest",
				s.name, s.method, target.Path, s.abilities, ability, w.Header().Get("Route"))
		}
	}
}

// grantsAbility reports whether every scope combination that grants all of held, one scope set from
// each, also grants want. An empty or unknown held grants nothing.
func grantsAbility(held []abilities.Ability, want abilities.Ability) bool {
	combinations := [][]string{nil}
	for _, a := range held {
		sets := abilities.ScopeSets(a)
		if len(sets) == 0 {
			return false
		}
		var next [][]string
		for _, combination := range combinations {
			for _, set := range sets {
				next = append(next, append(slices.Clone(combination), set...))
			}
		}
		combinations = next
	}
	if len(held) == 0 {
		return false
	}
	for _, combination := range combinations {
		if !abilities.SatisfiedBy(want, func(scope string) bool { return slices.Contains(combination, scope) }) {
			return false
		}
	}
	return true
}

// findAuthServerAdminRoutes reads every admin route serverPkgPath registers through its adminRoutes
// type: read and readWith for a GET, and route for the method its argument names. It reads each
// argument by its parameter's name, and the method, pattern and ability must be constants. Any other
// adminRoutes method called outside adminRoutes' own, or an argument that is not a constant, is a
// form it cannot read and is reported, so a registration it misread never passes.
func findAuthServerAdminRoutes(modRoot, serverPkgPath string) ([]adminRouteDecl, []adminRouteFinding, error) {
	pkgs, err := pkgload.Load(modRoot, pkgload.Build{})
	if err != nil {
		return nil, nil, errs.Wrapf(err, "loading %s", modRoot)
	}
	i := -1
	for j, candidate := range pkgs {
		if candidate.PkgPath == serverPkgPath {
			i = j
		}
	}
	if i < 0 {
		return nil, nil, errs.Errorf("package %s not found under %s", serverPkgPath, modRoot)
	}
	p := pkgs[i]

	isAdminRoutes := func(fn *types.Func) bool {
		recv := fn.Type().(*types.Signature).Recv()
		if recv == nil {
			return false
		}
		t := recv.Type()
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		named, ok := t.(*types.Named)
		return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == serverPkgPath && named.Obj().Name() == "adminRoutes"
	}

	var routes []adminRouteDecl
	var unreadable []adminRouteFinding
	for _, file := range p.Syntax {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// adminRoutes' own methods pass their parameters on to register.
			if self, ok := p.TypesInfo.Defs[fn.Name].(*types.Func); ok && isAdminRoutes(self) {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				callee, ok := p.TypesInfo.Uses[sel.Sel].(*types.Func)
				if !ok || !isAdminRoutes(callee) {
					return true
				}
				route, problem := readAdminRoute(p.TypesInfo, callee, call)
				if problem != "" {
					pos := pkgload.Position(p, call.Pos())
					unreadable = append(unreadable, adminRouteFinding{file: pos.Filename, line: pos.Line, message: problem})
					return true
				}
				routes = append(routes, route)
				return true
			})
		}
	}
	return routes, unreadable, nil
}

// readAdminRoute reads one call of an adminRoutes method, or says why it cannot.
func readAdminRoute(info *types.Info, callee *types.Func, call *ast.CallExpr) (adminRouteDecl, string) {
	const write = "register an admin route with admin.read, admin.readWith or admin.route, " +
		"its method, pattern and ability as constants"
	params := callee.Type().(*types.Signature).Params()
	argument := func(name string) (string, bool) {
		for i := range params.Len() {
			if params.At(i).Name() != name || i >= len(call.Args) {
				continue
			}
			tv := info.Types[call.Args[i]]
			if tv.Value == nil || tv.Value.Kind() != constant.String {
				return "", false
			}
			return constant.StringVal(tv.Value), true
		}
		return "", false
	}

	var route adminRouteDecl
	methodRead := true
	switch callee.Name() {
	case "read", "readWith":
		route.method = http.MethodGet
	case "route":
		route.method, methodRead = argument("method")
	default:
		return route, fmt.Sprintf("calls adminRoutes.%s, which this guard cannot read; %s", callee.Name(), write)
	}
	pattern, patternRead := argument("pattern")
	ability, abilityRead := argument("ability")
	if !methodRead || !patternRead || !abilityRead {
		return route, fmt.Sprintf("calls adminRoutes.%s with a method, pattern or ability that is not a constant; %s",
			callee.Name(), write)
	}
	route.pattern, route.ability = pattern, abilities.Ability(ability)
	return route, ""
}

func TestAdminAPIAbilities_GuardRule(t *testing.T) {
	writeServer := func(t *testing.T, routesBody string) string {
		t.Helper()
		root := t.TempDir()
		write := func(rel, content string) {
			path := filepath.Join(root, filepath.FromSlash(rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		}
		write("mod/go.mod", "module example.test/mod\n")
		write("mod/server/routes.go", `package server

import "net/http"

type Ability string

const usersFind Ability = "users.find"

type adminRoutes struct{}

func (a adminRoutes) read(pattern string, ability Ability, handler http.HandlerFunc) {
	a.register(http.MethodGet, pattern, ability)
}
func (a adminRoutes) readWith(pattern string, ability Ability, extra func(http.Handler) http.Handler, handler http.HandlerFunc) {
	a.register(http.MethodGet, pattern, ability)
}
func (a adminRoutes) route(method, pattern string, ability Ability, handler http.HandlerFunc) {
	a.register(method, pattern, ability)
}
func (a adminRoutes) register(method, pattern string, ability Ability) {}

func initRoutes(dynamic string) {
	admin := adminRoutes{}
	_, _ = admin, dynamic
`+routesBody+"\n}\n")
		require.NoError(t, pkgload.MakeLoadable(root))
		return filepath.Join(root, "mod")
	}
	const tableBody = `
	admin.read("/users/{id}", usersFind, nil)
	admin.readWith("/users/search", "users.find", nil, nil)
	alias := admin
	alias.route(http.MethodPut, "/users/{id}/enabled", "users.support", nil)
`
	check := func(modRoot string, sent ...sentRequest) guard.Report {
		return guard.Run(func(r guard.Reporter) {
			assertConsoleRequestsReachTheirRoutes(r, modRoot, "example.test/mod/server", sent)
		})
	}
	send := func(method, path string, held ...abilities.Ability) sentRequest {
		return sentRequest{name: "Method", method: method, url: "http://auth.test" + adminAPIPrefix + path, abilities: held}
	}

	t.Run("passes when each request asks for its route's ability or more", func(t *testing.T) {
		report := check(writeServer(t, tableBody),
			send(http.MethodGet, "/users/7", abilities.UsersFind),
			send(http.MethodGet, "/users/search?q=a", abilities.UsersFind, abilities.UsersAccessRead),
			send(http.MethodPut, "/users/7/enabled", abilities.UsersSupport),
			send(http.MethodGet, "/users/7", abilities.FullAdministrator))
		assert.False(t, report.Failed(), report.Text())
	})

	t.Run("fails on a request whose abilities do not grant its route's, or that no route answers", func(t *testing.T) {
		report := check(writeServer(t, tableBody),
			send(http.MethodGet, "/users/7", abilities.ClientsRead),
			send(http.MethodPut, "/users/7/enabled"),
			send(http.MethodDelete, "/users/7", abilities.UsersFind))
		require.True(t, report.Failed())
		assert.False(t, report.Stopped)
		require.Len(t, report.Errors, 3, report.Text())
		assert.Contains(t, report.Errors[0], "sends GET /api/v1/admin/users/7 with [clients.read], which does not grant users.find, "+
			"the ability the auth server answers GET /api/v1/admin/users/{id} under")
		assert.Contains(t, report.Errors[1], "does not grant users.support")
		assert.Contains(t, report.Errors[2], "sends DELETE /api/v1/admin/users/7, which no admin route of the auth server answers")
	})

	t.Run("reports a registration it cannot read", func(t *testing.T) {
		report := check(writeServer(t, tableBody+`
	admin.read(dynamic, usersFind, nil)
	admin.register(http.MethodPost, "/users", usersFind)
`), send(http.MethodGet, "/users/7", abilities.UsersFind))
		require.True(t, report.Failed())
		require.Len(t, report.Errors, 2, report.Text())
		assert.Contains(t, report.Errors[0], "routes.go:31: calls adminRoutes.read with a method, pattern or ability that is not a constant")
		assert.Contains(t, report.Errors[1], "routes.go:32: calls adminRoutes.register, which this guard cannot read")
	})

	t.Run("is fatal when no admin route is found", func(t *testing.T) {
		report := check(writeServer(t, ""), send(http.MethodGet, "/users/7", abilities.UsersFind))
		require.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "found no admin route registrations")
	})

	t.Run("is fatal when no request was recorded", func(t *testing.T) {
		report := check(writeServer(t, tableBody))
		require.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "recorded no Admin API request")
	})
}
