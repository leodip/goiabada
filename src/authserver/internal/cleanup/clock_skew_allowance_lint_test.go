package cleanup

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/pkgload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The revoked-access-token sweep and every DPoP replay store write share one five-minute
// clock-skew allowance definition, not separate constants of the same value and not a DPoP-owned
// constant borrowed by the revoked-token cleanup (#949 decision 6).
//
// Target calls are identified by go/types method identity against data.Database's
// DeleteExpiredRevokedAccessTokens and RecordDPoPProof contracts (never by selector spelling), and
// every applicable call across the module is checked rather than pinning a fixed call count.

type clockSkewRequiredSite struct {
	pkgSuffix string
	method    string
}

type clockSkewViolation struct {
	file   string
	line   int
	reason string
}

type clockSkewWalk struct {
	violations   []clockSkewViolation
	missingSites []clockSkewRequiredSite
	files        int
	targetsFound bool
	checkedCalls int
}

type clockSkewTarget struct {
	methodName string
	sig        *types.Signature
	argIndex   int
}

var clockSkewRequiredSites = []clockSkewRequiredSite{
	{pkgSuffix: "internal/cleanup", method: "DeleteExpiredRevokedAccessTokens"},
	{pkgSuffix: "internal/handlers", method: "RecordDPoPProof"},
	{pkgSuffix: "internal/middleware", method: "RecordDPoPProof"},
}

func TestWorker_RevokedAccessTokenSweepAndDPoPReplaysShareOneClockSkewDefinition(t *testing.T) {
	assertSharedClockSkewAllowance(t, guard.SourceRoot(t), "authserver",
		"github.com/leodip/goiabada/authserver", clockSkewRequiredSites)
}

func assertSharedClockSkewAllowance(r guard.Reporter, root, scope, modPath string, required []clockSkewRequiredSite) {
	r.Helper()

	walk, err := findClockSkewAllowanceViolations(root, scope, modPath, required)
	if err != nil {
		r.Fatalf("loading %s: %v", scope, err)
	}
	if walk.files == 0 || !walk.targetsFound || walk.checkedCalls == 0 {
		r.Fatalf("clock-skew guard walked no target calls under %s (files=%d targetsFound=%v checkedCalls=%d)",
			scope, walk.files, walk.targetsFound, walk.checkedCalls)
	}
	for _, m := range walk.missingSites {
		r.Errorf("expected at least one %s call in %s/%s; the guard did not reach that site",
			m.method, modPath, m.pkgSuffix)
	}
	for _, v := range walk.violations {
		r.Errorf("%s:%d: %s", v.file, v.line, v.reason)
	}
}

func findClockSkewAllowanceViolations(root, scope, modPath string, required []clockSkewRequiredSite) (clockSkewWalk, error) {
	var walk clockSkewWalk
	modRoot := filepath.Join(root, filepath.FromSlash(scope))

	pkgs, err := pkgload.Load(modRoot, pkgload.Build{})
	if err != nil {
		return clockSkewWalk{}, err
	}

	wantArgs := map[string]int{
		"DeleteExpiredRevokedAccessTokens": 2,
		"RecordDPoPProof":                  3,
	}
	targets := make(map[string]clockSkewTarget, len(wantArgs))
	var durationType types.Type
	dataPkgPath := modPath + "/internal/data"
	for _, p := range pkgs {
		if p.Types != nil {
			for _, imp := range p.Types.Imports() {
				if imp.Path() == "time" && durationType == nil {
					if obj := imp.Scope().Lookup("Duration"); obj != nil {
						durationType = obj.Type()
					}
				}
			}
		}
		if p.PkgPath != dataPkgPath || p.Types == nil {
			continue
		}
		dbObj, ok := p.Types.Scope().Lookup("Database").(*types.TypeName)
		if !ok {
			continue
		}
		iface, ok := dbObj.Type().Underlying().(*types.Interface)
		if !ok {
			continue
		}
		for i := range iface.NumMethods() {
			m := iface.Method(i)
			argIdx, wanted := wantArgs[m.Name()]
			if !wanted {
				continue
			}
			sig, ok := m.Type().(*types.Signature)
			if !ok {
				continue
			}
			targets[m.Name()] = clockSkewTarget{methodName: m.Name(), sig: sig, argIndex: argIdx}
		}
	}
	walk.targetsFound = len(targets) == 2 && durationType != nil

	seenSites := make(map[clockSkewRequiredSite]int, len(required))
	var shared *types.Const
	var sharedRef string

	for _, p := range pkgs {
		for _, f := range p.Syntax {
			walk.files++
			if !walk.targetsFound {
				continue
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				target, argOffset, matched := matchClockSkewCall(call, p.TypesInfo, targets)
				if !matched {
					return true
				}
				walk.checkedCalls++
				relPkg := strings.TrimPrefix(p.PkgPath, modPath+"/")
				seenSites[clockSkewRequiredSite{pkgSuffix: relPkg, method: target.methodName}]++

				at := pkgload.Position(p, call.Pos())
				relFile, relErr := filepath.Rel(root, at.Filename)
				if relErr != nil {
					relFile = at.Filename
				}
				relFile = filepath.ToSlash(relFile)

				argIdx := target.argIndex + argOffset
				if argIdx >= len(call.Args) {
					walk.violations = append(walk.violations, clockSkewViolation{
						file:   relFile,
						line:   at.Line,
						reason: fmt.Sprintf("%s call is missing its timestamp argument", target.methodName),
					})
					return true
				}

				consts := projectDurationConstants(call.Args[argIdx], p.TypesInfo, modPath, durationType)
				if len(consts) != 1 {
					walk.violations = append(walk.violations, clockSkewViolation{
						file: relFile,
						line: at.Line,
						reason: fmt.Sprintf("%s must pass the one shared project time.Duration clock-skew constant, found %d",
							target.methodName, len(consts)),
					})
					return true
				}

				c := consts[0]
				ref := c.Pkg().Path() + "." + c.Name()
				if c.Pkg().Path() == modPath+"/internal/dpop" {
					walk.violations = append(walk.violations, clockSkewViolation{
						file:   relFile,
						line:   at.Line,
						reason: fmt.Sprintf("%s uses %s from internal/dpop; the shared clock-skew allowance must not live in internal/dpop", target.methodName, ref),
					})
				}
				val, exact := constant.Int64Val(c.Val())
				if !exact || time.Duration(val) != 5*time.Minute {
					walk.violations = append(walk.violations, clockSkewViolation{
						file:   relFile,
						line:   at.Line,
						reason: fmt.Sprintf("%s uses %s = %v, want 5m", target.methodName, ref, time.Duration(val)),
					})
				}
				if shared == nil {
					shared = c
					sharedRef = ref
				} else if c != shared && ref != sharedRef {
					walk.violations = append(walk.violations, clockSkewViolation{
						file:   relFile,
						line:   at.Line,
						reason: fmt.Sprintf("%s uses %s, differing from the shared clock-skew constant %s", target.methodName, ref, sharedRef),
					})
				}
				return true
			})
		}
	}

	for _, req := range required {
		if seenSites[req] == 0 {
			walk.missingSites = append(walk.missingSites, req)
		}
	}
	sort.Slice(walk.violations, func(i, j int) bool {
		if walk.violations[i].file != walk.violations[j].file {
			return walk.violations[i].file < walk.violations[j].file
		}
		if walk.violations[i].line != walk.violations[j].line {
			return walk.violations[i].line < walk.violations[j].line
		}
		return walk.violations[i].reason < walk.violations[j].reason
	})
	return walk, nil
}

// matchClockSkewCall resolves a call expression's callee by go/types object and signature identity
// (supporting both method calls and method expressions) against targets.
func matchClockSkewCall(call *ast.CallExpr, info *types.Info, targets map[string]clockSkewTarget) (clockSkewTarget, int, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return clockSkewTarget{}, 0, false
	}
	var fn *types.Func
	argOffset := 0
	if selection, hasSelection := info.Selections[sel]; hasSelection {
		fn, _ = selection.Obj().(*types.Func)
		if selection.Kind() == types.MethodExpr {
			argOffset = 1
		}
	} else {
		fn, _ = info.Uses[sel.Sel].(*types.Func)
	}
	if fn == nil {
		return clockSkewTarget{}, 0, false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return clockSkewTarget{}, 0, false
	}
	target, ok := targets[fn.Name()]
	if !ok || !types.Identical(sig, target.sig) {
		return clockSkewTarget{}, 0, false
	}
	return target, argOffset, true
}

func projectDurationConstants(expr ast.Expr, info *types.Info, modPath string, durationType types.Type) []*types.Const {
	var found []*types.Const
	seen := make(map[*types.Const]bool)
	ast.Inspect(expr, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		c, ok := info.Uses[ident].(*types.Const)
		if !ok || c.Pkg() == nil || seen[c] {
			return true
		}
		if c.Pkg().Path() != modPath && !strings.HasPrefix(c.Pkg().Path(), modPath+"/") {
			return true
		}
		if types.Identical(c.Type(), durationType) {
			seen[c] = true
			found = append(found, c)
		}
		return true
	})
	return found
}

// --- Rule tests (passing, failing and empty-walk fixtures per docs/development/guards.md) ---

const fixtureClockSkewMod = "example.com/clockskewtest"

func buildClockSkewFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	modDir := filepath.Join(root, "authserver")
	writeFixture := func(rel, src string) {
		full := filepath.Join(modDir, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(src), 0o644))
	}
	writeFixture("go.mod", "module "+fixtureClockSkewMod+"\n\ngo 1.24\n")
	for rel, src := range files {
		writeFixture(rel, src)
	}
	require.NoError(t, pkgload.MakeLoadable(modDir))
	return root
}

func baseClockSkewFixtureFiles() map[string]string {
	return map[string]string{
		"internal/data/database.go": `package data

import (
	"context"
	"database/sql"
	"time"
)

type Database interface {
	DeleteExpiredRevokedAccessTokens(ctx context.Context, tx *sql.Tx, now time.Time) error
	RecordDPoPProof(ctx context.Context, tx *sql.Tx, proofHash string, expiresAt time.Time) (bool, error)
}
`,
		"internal/record/clock.go": `package record

import "time"

const InstanceClockSkewAllowance = 5 * time.Minute
`,
		"internal/dpop/clock.go": `package dpop

import "time"

const BadDPoPAllowance = 5 * time.Minute
`,
		"internal/cleanup/worker.go": `package cleanup

import (
	"context"
	"database/sql"
	"time"

	"` + fixtureClockSkewMod + `/internal/record"
)

type db interface {
	DeleteExpiredRevokedAccessTokens(ctx context.Context, tx *sql.Tx, now time.Time) error
}

func Sweep(ctx context.Context, d db) error {
	return d.DeleteExpiredRevokedAccessTokens(ctx, nil, time.Now().UTC().Add(-record.InstanceClockSkewAllowance))
}
`,
		"internal/handlers/dpop.go": `package handlers

import (
	"context"
	"database/sql"
	"time"

	"` + fixtureClockSkewMod + `/internal/record"
)

type store interface {
	RecordDPoPProof(ctx context.Context, tx *sql.Tx, proofHash string, expiresAt time.Time) (bool, error)
}

// unrelated has the same method spelling with a different signature and must be ignored by type identity.
type unrelated struct{}

func (unrelated) RecordDPoPProof(n int) {}

func Record(ctx context.Context, s store, now time.Time) (bool, error) {
	unrelated{}.RecordDPoPProof(42)
	return s.RecordDPoPProof(ctx, nil, "hash", now.Add(record.InstanceClockSkewAllowance))
}

func RecordSecondCall(ctx context.Context, s store, now time.Time) (bool, error) {
	return s.RecordDPoPProof(ctx, nil, "hash-2", now.Add(record.InstanceClockSkewAllowance))
}
`,
		"internal/middleware/dpop.go": `package middleware

import (
	"context"
	"database/sql"
	"time"

	"` + fixtureClockSkewMod + `/internal/record"
)

type store interface {
	RecordDPoPProof(ctx context.Context, tx *sql.Tx, proofHash string, expiresAt time.Time) (bool, error)
}

func Check(ctx context.Context, s store, now time.Time) (bool, error) {
	return s.RecordDPoPProof(ctx, nil, "hash", now.Add(record.InstanceClockSkewAllowance))
}
`,
	}
}

func TestClockSkewGuard_PassingTree(t *testing.T) {
	root := buildClockSkewFixture(t, baseClockSkewFixtureFiles())

	walk, err := findClockSkewAllowanceViolations(root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
	require.NoError(t, err)
	assert.True(t, walk.targetsFound)
	assert.Equal(t, 4, walk.checkedCalls, "both valid calls in handlers plus cleanup and middleware are checked")
	assert.Empty(t, walk.missingSites)
	assert.Empty(t, walk.violations)

	report := guard.Run(func(r guard.Reporter) {
		assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
	})
	assert.False(t, report.Failed(), "passing tree must report no failure: errors=%v fatal=%q", report.Errors, report.Fatal)
}

func TestClockSkewGuard_FailingTrees(t *testing.T) {
	t.Run("separate constant with same value fails", func(t *testing.T) {
		files := baseClockSkewFixtureFiles()
		files["internal/cleanup/worker.go"] = `package cleanup

import (
	"context"
	"database/sql"
	"time"
)

const localAllowance = 5 * time.Minute

type db interface {
	DeleteExpiredRevokedAccessTokens(ctx context.Context, tx *sql.Tx, now time.Time) error
}

func Sweep(ctx context.Context, d db) error {
	return d.DeleteExpiredRevokedAccessTokens(ctx, nil, time.Now().UTC().Add(-localAllowance))
}
`
		root := buildClockSkewFixture(t, files)
		report := guard.Run(func(r guard.Reporter) {
			assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
		})
		assert.NotEmpty(t, report.Errors)
		assert.False(t, report.Stopped)
	})

	t.Run("constant defined in internal/dpop fails", func(t *testing.T) {
		files := baseClockSkewFixtureFiles()
		for _, pkg := range []string{"internal/cleanup/worker.go", "internal/handlers/dpop.go", "internal/middleware/dpop.go"} {
			files[pkg] = strings.ReplaceAll(files[pkg], "/internal/record", "/internal/dpop")
			files[pkg] = strings.ReplaceAll(files[pkg], "record.InstanceClockSkewAllowance", "dpop.BadDPoPAllowance")
		}
		root := buildClockSkewFixture(t, files)
		report := guard.Run(func(r guard.Reporter) {
			assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
		})
		assert.NotEmpty(t, report.Errors)
		assert.False(t, report.Stopped)
	})

	t.Run("literal duration without shared constant fails", func(t *testing.T) {
		files := baseClockSkewFixtureFiles()
		files["internal/middleware/dpop.go"] = `package middleware

import (
	"context"
	"database/sql"
	"time"
)

type store interface {
	RecordDPoPProof(ctx context.Context, tx *sql.Tx, proofHash string, expiresAt time.Time) (bool, error)
}

func Check(ctx context.Context, s store, now time.Time) (bool, error) {
	return s.RecordDPoPProof(ctx, nil, "hash", now.Add(5*time.Minute))
}
`
		root := buildClockSkewFixture(t, files)
		report := guard.Run(func(r guard.Reporter) {
			assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
		})
		assert.NotEmpty(t, report.Errors)
		assert.False(t, report.Stopped)
	})

	t.Run("wrong duration value fails", func(t *testing.T) {
		files := baseClockSkewFixtureFiles()
		files["internal/record/clock.go"] = `package record

import "time"

const InstanceClockSkewAllowance = 10 * time.Minute
`
		root := buildClockSkewFixture(t, files)
		report := guard.Run(func(r guard.Reporter) {
			assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
		})
		assert.NotEmpty(t, report.Errors)
		assert.False(t, report.Stopped)
	})

	t.Run("missing required site fails", func(t *testing.T) {
		files := baseClockSkewFixtureFiles()
		delete(files, "internal/middleware/dpop.go")
		root := buildClockSkewFixture(t, files)
		report := guard.Run(func(r guard.Reporter) {
			assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
		})
		assert.NotEmpty(t, report.Errors)
		assert.False(t, report.Stopped)
	})
}

func TestClockSkewGuard_EmptyWalkFatals(t *testing.T) {
	root := buildClockSkewFixture(t, map[string]string{
		"internal/empty/empty.go": "package empty\n",
	})

	report := guard.Run(func(r guard.Reporter) {
		assertSharedClockSkewAllowance(r, root, "authserver", fixtureClockSkewMod, clockSkewRequiredSites)
	})
	assert.True(t, report.Stopped, "walking a tree with no target definitions or calls must stop via Fatalf")
	assert.NotEmpty(t, report.Fatal)
}
