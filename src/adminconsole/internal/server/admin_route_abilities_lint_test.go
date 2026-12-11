//go:build !race

package server

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/pkgload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminRoutes_EveryHandlersAPIPortMatchesItsRoutesDeclaration verifies statically that no
// admin handler can reach an Admin API method whose required ability is missing from its route's
// Needs or Uses declaration. Every method on a handler's narrowed apiClient interface must also be
// annotated in apiclient.MethodAbilities.
func TestAdminRoutes_EveryHandlersAPIPortMatchesItsRoutesDeclaration(t *testing.T) {
	modRoot := filepath.Join(guard.SourceRoot(t), "adminconsole")
	assertAdminRouteAPIPorts(
		t,
		modRoot,
		"github.com/leodip/goiabada/adminconsole/internal/server",
		"github.com/leodip/goiabada/adminconsole/internal/apiclient",
		apiclient.MethodAbilities,
	)
}

type adminPortFinding struct {
	file    string
	line    int
	message string
}

func assertAdminRouteAPIPorts(
	r guard.Reporter,
	modRoot string,
	serverPkgPath string,
	apiClientPkgPath string,
	methodAbilities func(string) []abilities.Ability,
) {
	r.Helper()

	findings, visited, err := findAdminRouteAPIPortMismatches(modRoot, serverPkgPath, apiClientPkgPath, methodAbilities)
	if err != nil {
		r.Fatalf("%v", err)
	}
	if visited == 0 {
		r.Fatalf("found no admin route registrations in %s; the walk is no longer reaching initRoutes", serverPkgPath)
	}
	for _, f := range findings {
		r.Errorf("%s:%d: %s", f.file, f.line, f.message)
	}
}

func findAdminRouteAPIPortMismatches(
	modRoot string,
	serverPkgPath string,
	apiClientPkgPath string,
	methodAbilities func(string) []abilities.Ability,
) ([]adminPortFinding, int, error) {
	pkgs, err := pkgload.Load(modRoot, pkgload.Build{})
	if err != nil {
		return nil, 0, errs.Wrapf(err, "loading %s", modRoot)
	}
	idx := -1
	for i, p := range pkgs {
		if p.PkgPath == serverPkgPath {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, 0, errs.Errorf("package %s not found under %s", serverPkgPath, modRoot)
	}
	serverPkg := pkgs[idx]

	var findings []adminPortFinding
	visited := 0

	for _, file := range serverPkg.Syntax {
		localDecls := collectLocalDeclarations(serverPkg.TypesInfo, file)
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Get" && sel.Sel.Name != "Post" && sel.Sel.Name != "Delete") {
				return true
			}
			if !isNamedType(serverPkg.TypesInfo.TypeOf(sel.X), serverPkgPath, "declaredAdminRoute") {
				return true
			}
			visited++
			pos := pkgload.Position(serverPkg, call.Pos())
			method := strings.ToUpper(sel.Sel.Name)
			const supportedForm = `supported form: admin.require(needs(...)).Get("/path", handlers.HandleX(..., apiClient))`

			pattern := "<dynamic>"
			if patternLit, isLit := call.Args[0].(*ast.BasicLit); isLit && patternLit.Kind == token.STRING {
				if unquoted, unquoteErr := strconv.Unquote(patternLit.Value); unquoteErr == nil {
					pattern = unquoted
				}
			}
			routeLabel := method + " /admin" + pattern
			if pattern == "<dynamic>" {
				findings = append(findings, adminPortFinding{
					file:    pos.Filename,
					line:    pos.Line,
					message: routeLabel + ": route pattern must be a string literal (" + supportedForm + ")",
				})
				return true
			}

			reqCall, ok := sel.X.(*ast.CallExpr)
			if !ok || len(reqCall.Args) != 1 {
				findings = append(findings, adminPortFinding{
					file:    pos.Filename,
					line:    pos.Line,
					message: routeLabel + ": admin route declaration must be an inline admin.require(...) call (" + supportedForm + ")",
				})
				return true
			}

			decl, ok := resolveRouteDeclaration(serverPkg.TypesInfo, reqCall.Args[0], localDecls)
			if !ok {
				findings = append(findings, adminPortFinding{
					file:    pos.Filename,
					line:    pos.Line,
					message: routeLabel + ": unable to statically resolve ability declaration (" + supportedForm + ")",
				})
				return true
			}

			handlerCall, ok := call.Args[1].(*ast.CallExpr)
			if !ok {
				findings = append(findings, adminPortFinding{
					file:    pos.Filename,
					line:    pos.Line,
					message: routeLabel + ": handler argument must be an inline factory call (" + supportedForm + ")",
				})
				return true
			}
			sig, ok := serverPkg.TypesInfo.TypeOf(handlerCall.Fun).(*types.Signature)
			if !ok {
				findings = append(findings, adminPortFinding{
					file:    pos.Filename,
					line:    pos.Line,
					message: routeLabel + ": unable to inspect handler factory signature (" + supportedForm + ")",
				})
				return true
			}
			allowed := decl.allowedAbilities()

			for i, arg := range handlerCall.Args {
				if !isPtrToNamedType(serverPkg.TypesInfo.TypeOf(arg), apiClientPkgPath, "AuthServerClient") {
					continue
				}
				if i >= sig.Params().Len() {
					continue
				}
				paramType := sig.Params().At(i).Type()
				iface, ok := paramType.Underlying().(*types.Interface)
				if !ok {
					findings = append(findings, adminPortFinding{
						file:    pos.Filename,
						line:    pos.Line,
						message: routeLabel + ": handler takes concrete apiClient instead of a narrowed interface",
					})
					continue
				}
				for m := range iface.Methods() {
					reqAbilities := methodAbilities(m.Name())
					if len(reqAbilities) == 0 {
						findings = append(findings, adminPortFinding{
							file:    pos.Filename,
							line:    pos.Line,
							message: routeLabel + ": handler port calls " + m.Name() + " which names no Admin API ability in apiclient",
						})
						continue
					}
					for _, ab := range reqAbilities {
						if !allowed[ab] {
							findings = append(findings, adminPortFinding{
								file:    pos.Filename,
								line:    pos.Line,
								message: routeLabel + ": handler port calls " + m.Name() + " requiring ability " + ab.String() + ", which is not in the route's Needs or Uses",
							})
						}
					}
				}
			}
			return true
		})
	}

	return findings, visited, nil
}

func collectLocalDeclarations(info *types.Info, file *ast.File) map[types.Object]ast.Expr {
	locals := map[types.Object]ast.Expr{}
	ast.Inspect(file, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != len(assign.Rhs) {
			return true
		}
		for i, lhs := range assign.Lhs {
			ident, ok := lhs.(*ast.Ident)
			if !ok {
				continue
			}
			if obj := info.ObjectOf(ident); obj != nil {
				locals[obj] = assign.Rhs[i]
			}
		}
		return true
	})
	return locals
}

func resolveRouteDeclaration(info *types.Info, expr ast.Expr, locals map[types.Object]ast.Expr) (adminRouteDeclaration, bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		obj := info.ObjectOf(e)
		rhs, ok := locals[obj]
		if !ok {
			return adminRouteDeclaration{}, false
		}
		return resolveRouteDeclaration(info, rhs, locals)
	case *ast.CallExpr:
		switch fn := e.Fun.(type) {
		case *ast.Ident:
			if fn.Name != "needs" {
				return adminRouteDeclaration{}, false
			}
			abs, ok := extractAbilities(info, e.Args)
			if !ok {
				return adminRouteDeclaration{}, false
			}
			return adminRouteDeclaration{Needs: abs}, true
		case *ast.SelectorExpr:
			if fn.Sel.Name != "uses" {
				return adminRouteDeclaration{}, false
			}
			base, ok := resolveRouteDeclaration(info, fn.X, locals)
			if !ok {
				return adminRouteDeclaration{}, false
			}
			abs, ok := extractAbilities(info, e.Args)
			if !ok {
				return adminRouteDeclaration{}, false
			}
			base.Uses = append(base.Uses, abs...)
			return base, true
		}
	}
	return adminRouteDeclaration{}, false
}

func extractAbilities(info *types.Info, args []ast.Expr) ([]abilities.Ability, bool) {
	out := make([]abilities.Ability, 0, len(args))
	for _, arg := range args {
		tv, ok := info.Types[arg]
		if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
			return nil, false
		}
		out = append(out, abilities.Ability(constant.StringVal(tv.Value)))
	}
	return out, true
}

func isNamedType(t types.Type, pkgPath, name string) bool {
	named, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == pkgPath && obj.Name() == name
}

func isPtrToNamedType(t types.Type, pkgPath, name string) bool {
	ptr, ok := t.(*types.Pointer)
	if !ok {
		return false
	}
	return isNamedType(ptr.Elem(), pkgPath, name)
}

func TestAdminRouteAPIPorts_GuardRule(t *testing.T) {
	writeFixtureModule := func(t *testing.T, routesBody string) string {
		t.Helper()
		root := t.TempDir()
		write := func(rel, content string) {
			path := filepath.Join(root, filepath.FromSlash(rel))
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		}
		write("mod/go.mod", "module example.test/mod\n\ngo 1.24\n")
		write("mod/apiclient/client.go", `package apiclient
type AuthServerClient struct{}
func (*AuthServerClient) AllowedCall() {}
func (*AuthServerClient) OptionalCall() {}
func (*AuthServerClient) UndeclaredCall() {}
`)
		write("mod/handlers/handlers.go", `package handlers
import "net/http"
type okPort interface { AllowedCall(); OptionalCall() }
type badPort interface { AllowedCall(); UndeclaredCall() }
func HandleOK(c okPort) http.HandlerFunc { return func(http.ResponseWriter, *http.Request) { c.AllowedCall() } }
func HandleBad(c badPort) http.HandlerFunc { return func(http.ResponseWriter, *http.Request) { c.UndeclaredCall() } }
`)
		write("mod/server/routes.go", `package server
import (
	"net/http"
	"example.test/mod/apiclient"
	"example.test/mod/handlers"
)
const (
	abRead = "users.find"
	abOpt  = "lookup.permissions"
	abFull = "full-administrator"
)
type decl struct{}
func needs(...string) decl { return decl{} }
func (d decl) uses(...string) decl { return d }
type adminRoutes struct{}
type declaredAdminRoute struct{}
func (*adminRoutes) require(decl) declaredAdminRoute { return declaredAdminRoute{} }
func (declaredAdminRoute) Get(string, http.HandlerFunc) {}
func initRoutes() {
	var admin adminRoutes
	apiClient := &apiclient.AuthServerClient{}
	_ = apiClient
	_ = admin
	_ = handlers.HandleOK
	_ = handlers.HandleBad
	_ = abRead
	_ = abOpt
	_ = abFull
`+routesBody+"\n}\n")
		require.NoError(t, pkgload.MakeLoadable(root))
		return filepath.Join(root, "mod")
	}

	lookup := func(name string) []abilities.Ability {
		switch name {
		case "AllowedCall":
			return []abilities.Ability{abilities.UsersFind}
		case "OptionalCall":
			return []abilities.Ability{abilities.LookupPermissions}
		case "UndeclaredCall":
			return []abilities.Ability{abilities.UsersWrite}
		default:
			return nil
		}
	}

	t.Run("passes when every port method matches Needs or Uses", func(t *testing.T) {
		modRoot := writeFixtureModule(t, `
	admin.require(needs(abRead).uses(abOpt)).Get("/users", handlers.HandleOK(apiClient))
`)
		report := guard.Run(func(r guard.Reporter) {
			assertAdminRouteAPIPorts(r, modRoot, "example.test/mod/server", "example.test/mod/apiclient", lookup)
		})
		assert.False(t, report.Failed(), report.Text())
	})

	t.Run("fails when a route declares only full-administrator instead of the abilities its port calls", func(t *testing.T) {
		modRoot := writeFixtureModule(t, `
	fullAdmin := needs(abFull)
	admin.require(fullAdmin).Get("/legacy", handlers.HandleBad(apiClient))
`)
		report := guard.Run(func(r guard.Reporter) {
			assertAdminRouteAPIPorts(r, modRoot, "example.test/mod/server", "example.test/mod/apiclient", lookup)
		})
		require.True(t, report.Failed())
		assert.False(t, report.Stopped)
		require.Len(t, report.Errors, 2, report.Text())
		assert.Contains(t, report.Errors[0], "GET /admin/legacy: handler port calls AllowedCall requiring ability users.find")
		assert.Contains(t, report.Errors[1], "GET /admin/legacy: handler port calls UndeclaredCall requiring ability users.write")
	})

	t.Run("fails when a handler port calls an undeclared ability", func(t *testing.T) {
		modRoot := writeFixtureModule(t, `
	admin.require(needs(abRead)).Get("/users", handlers.HandleBad(apiClient))
`)
		report := guard.Run(func(r guard.Reporter) {
			assertAdminRouteAPIPorts(r, modRoot, "example.test/mod/server", "example.test/mod/apiclient", lookup)
		})
		require.True(t, report.Failed())
		assert.False(t, report.Stopped)
		require.Len(t, report.Errors, 1, report.Text())
		assert.Contains(t, report.Errors[0], "GET /admin/users: handler port calls UndeclaredCall requiring ability users.write")
	})

	t.Run("reports recognized registration through a local declaredAdminRoute variable", func(t *testing.T) {
		modRoot := writeFixtureModule(t, `
	route := admin.require(needs(abRead))
	route.Get("/users", handlers.HandleBad(apiClient))
`)
		report := guard.Run(func(r guard.Reporter) {
			assertAdminRouteAPIPorts(r, modRoot, "example.test/mod/server", "example.test/mod/apiclient", lookup)
		})
		require.True(t, report.Failed(), "local declaredAdminRoute variable must not be silently skipped")
		assert.False(t, report.Stopped)
		require.Len(t, report.Errors, 1, report.Text())
		assert.Contains(t, report.Errors[0], "GET /admin/users")
		assert.Contains(t, report.Errors[0], "admin.require(needs(...))")
	})

	t.Run("reports recognized registration with a non-inline handler value", func(t *testing.T) {
		modRoot := writeFixtureModule(t, `
	h := handlers.HandleBad(apiClient)
	admin.require(needs(abRead)).Get("/users", h)
`)
		report := guard.Run(func(r guard.Reporter) {
			assertAdminRouteAPIPorts(r, modRoot, "example.test/mod/server", "example.test/mod/apiclient", lookup)
		})
		require.True(t, report.Failed(), "non-inline handler value must not be silently skipped")
		assert.False(t, report.Stopped)
		require.Len(t, report.Errors, 1, report.Text())
		assert.Contains(t, report.Errors[0], "GET /admin/users")
		assert.Contains(t, report.Errors[0], "inline factory call")
	})

	t.Run("is fatal when no admin route is found", func(t *testing.T) {
		modRoot := writeFixtureModule(t, "")
		report := guard.Run(func(r guard.Reporter) {
			assertAdminRouteAPIPorts(r, modRoot, "example.test/mod/server", "example.test/mod/apiclient", lookup)
		})
		require.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "found no admin route registrations")
	})
}
