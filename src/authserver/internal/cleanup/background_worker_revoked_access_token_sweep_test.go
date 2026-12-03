package cleanup

import (
	"context"
	"errors"
	"go/ast"
	"go/constant"
	"go/types"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/pkgload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The jtis of revoked access tokens without a grant are swept by the claimed task once their tokens
// expired more than five minutes ago (#676 decision 1, #949 decision 6). Stored expires_at stays
// the token's own exp, and the five-minute allowance keeps the row while another instance whose
// clock runs behind the sweeper's could still accept the token — the same single definition the
// DPoP replay store keeps for its records.

// The sweep runs after the family sweep and before the code sweep, five minutes behind the run's
// own clock so a token expired by this instance's clock is kept for instances running behind.
func TestWorker_PerformTask_SweepsRevokedAccessTokensFiveMinutesPastExpiry(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	var order []string
	recordStep := func(step string) func(mock.Arguments) {
		return func(mock.Arguments) { order = append(order, step) }
	}
	var sweptAt time.Time
	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).
		Run(recordStep("families")).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			order = append(order, "access tokens")
			sweptAt = args.Get(2).(time.Time)
		}).Return(nil).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(recordStep("codes")).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil).Once()

	before := time.Now().UTC()
	worker.performTask(context.Background())
	after := time.Now().UTC()

	wantEarliest := before.Add(-5 * time.Minute)
	wantLatest := after.Add(-5 * time.Minute)
	assert.Equal(t, []string{"families", "access tokens", "codes"}, order)
	assert.Equal(t, time.UTC, sweptAt.Location(), "the cutoff is read in UTC, as expires_at is written")
	assert.False(t, sweptAt.Before(wantEarliest) || sweptAt.After(wantLatest),
		"the sweep deletes tokens expired more than five minutes before the run (%v to %v), got %v",
		wantEarliest, wantLatest, sweptAt)
	mockDB.AssertExpectations(t)
}

// The revoked-access-token sweep and both DPoP replay store writers share one five-minute
// clock-skew allowance definition, not separate constants of the same value and not a DPoP-owned
// constant borrowed by the revoked-token cleanup (#949 decision 6).
func TestWorker_RevokedAccessTokenSweepAndDPoPReplaysShareOneClockSkewDefinition(t *testing.T) {
	pkgs, err := pkgload.Load(filepath.Join(guard.SourceRoot(t), "authserver"), pkgload.Build{})
	require.NoError(t, err)

	type allowanceSite struct {
		pkgPath    string
		callMethod string
		argIndex   int
	}
	sites := []allowanceSite{
		{
			pkgPath:    "github.com/leodip/goiabada/authserver/internal/cleanup",
			callMethod: "DeleteExpiredRevokedAccessTokens",
			argIndex:   2,
		},
		{
			pkgPath:    "github.com/leodip/goiabada/authserver/internal/handlers",
			callMethod: "RecordDPoPProof",
			argIndex:   3,
		},
		{
			pkgPath:    "github.com/leodip/goiabada/authserver/internal/middleware",
			callMethod: "RecordDPoPProof",
			argIndex:   3,
		},
	}

	var shared *types.Const
	for _, site := range sites {
		var found []*types.Const
		calls := 0
		for _, p := range pkgs {
			if p.PkgPath != site.pkgPath {
				continue
			}
			for _, f := range p.Syntax {
				ast.Inspect(f, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != site.callMethod || len(call.Args) <= site.argIndex {
						return true
					}
					calls++
					ast.Inspect(call.Args[site.argIndex], func(argNode ast.Node) bool {
						ident, ok := argNode.(*ast.Ident)
						if !ok {
							return true
						}
						c, ok := p.TypesInfo.Uses[ident].(*types.Const)
						if !ok || c.Pkg() == nil || !strings.HasPrefix(c.Pkg().Path(), "github.com/leodip/goiabada/") {
							return true
						}
						if c.Type().String() == "time.Duration" {
							found = append(found, c)
						}
						return true
					})
					return true
				})
			}
		}

		require.Equal(t, 1, calls, "expected exactly one %s call in %s", site.callMethod, site.pkgPath)
		require.Len(t, found, 1, "expected %s in %s to reference one project duration constant", site.callMethod, site.pkgPath)

		got := found[0]
		if shared == nil {
			shared = got
		} else {
			assert.Equal(t, shared.Pkg().Path()+"."+shared.Name(), got.Pkg().Path()+"."+got.Name(),
				"%s in %s must use the same constant definition as the other sweep/replay sites",
				site.callMethod, site.pkgPath)
		}
	}

	require.NotNil(t, shared)
	assert.NotEqual(t, "github.com/leodip/goiabada/authserver/internal/dpop", shared.Pkg().Path(),
		"the shared clock-skew allowance must not live in internal/dpop")
	val, exact := constant.Int64Val(shared.Val())
	require.True(t, exact)
	assert.Equal(t, 5*time.Minute, time.Duration(val),
		"the shared clock-skew allowance must be five minutes")
}

// One failing sweep must not stop the next: the access-token step failing still leaves the code
// sweep and the session sweeps to run, and the run is failed.
func TestWorker_PerformTask_ContinuesAfterTheRevokedAccessTokenSweepFails(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).
		Return(errors.New("delete failed")).Once()
	mockDB.On("DeleteCodesWithoutRefreshTokens", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteDeadPreRegistrations", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteUnattachedBrandAssets", mock.Anything, mock.Anything, mock.Anything).Return(0, nil).Once()
	mockDB.On("ClearLapsedPendingEmailChanges", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("GetSettingsByID", mock.Anything, mock.Anything, int64(1)).Return(&record.Settings{
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}, nil).Once()
	mockDB.On("DeleteIdleSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredSessions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

	ranEveryStep, stepFailed := worker.sweep(context.Background())

	assert.True(t, ranEveryStep, "every later step still ran")
	assert.True(t, stepFailed, "and the run is reported failed")
	mockDB.AssertExpectations(t)
}

// A shutdown during the access-token sweep stops the run before the code sweep: the cancellation
// check sits between the two steps, as between every other pair.
func TestWorker_PerformTask_StopsAfterTheRevokedAccessTokenSweepWhenCancelled(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	worker := New(mockDB, metrics.NewRegistry())

	ctx, cancel := context.WithCancel(context.Background())

	mockDB.On("DeleteExpiredRefreshTokens", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteOrphanedRefreshTokenFamilyRevocations", mock.Anything, mock.Anything).Return(nil).Once()
	mockDB.On("DeleteExpiredRevokedAccessTokens", mock.Anything, mock.Anything, mock.Anything).
		Run(func(mock.Arguments) { cancel() }).Return(nil).Once()

	worker.performTask(ctx)

	mockDB.AssertNumberOfCalls(t, "DeleteCodesWithoutRefreshTokens", 0)
	mockDB.AssertNumberOfCalls(t, "GetSettingsByID", 0)
	mockDB.AssertExpectations(t)
}
