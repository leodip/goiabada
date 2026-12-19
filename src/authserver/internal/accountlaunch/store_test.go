package accountlaunch

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/sessionstore"
)

// threadSafeSessionStore is a minimal in-memory ConditionalStore that serializes ChangeAndSave
// so concurrency tests verify atomic single-use consumption under -race.
type threadSafeSessionStore struct {
	mu     sync.Mutex
	values map[string]any
}

func newThreadSafeSessionStore() *threadSafeSessionStore {
	return &threadSafeSessionStore{values: make(map[string]any)}
}

func (s *threadSafeSessionStore) Get(_ *http.Request, name string) (*sessionstore.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]any, len(s.values))
	for k, v := range s.values {
		cp[k] = v
	}
	return &sessionstore.Session{Values: cp}, nil
}

func (s *threadSafeSessionStore) ChangeAndSave(_ *http.Request, _ http.ResponseWriter, _ *sessionstore.Session,
	change func(values map[string]any) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := change(s.values); err != nil {
		return err
	}
	return nil
}

func TestStore_LaunchLifecycleAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ss := newThreadSafeSessionStore()
	store := NewStore(ss, sessionkeys.AuthServerSessionName)
	store.now = func() time.Time { return now }

	req := httptest.NewRequest(http.MethodGet, "/account/password", nil)
	rec := httptest.NewRecorder()

	ids := make([]string, 0, MaxHeldLaunches+2)
	for i := 0; i < MaxHeldLaunches+2; i++ {
		id, err := NewFlowID()
		require.NoError(t, err)
		ids = append(ids, id)
		err = store.SaveLaunch(rec, req, StoredLaunch{
			FlowID:          id,
			ClientID:        "app-1",
			ExpectedSubject: "sub-1",
			ReturnTo:        "https://app.example.com/settings",
			SafeMode:        i%2 == 0,
		})
		require.NoError(t, err)
	}

	// Oldest two evicted by FIFO cap.
	evicted, err := store.GetLaunch(req, ids[0])
	require.NoError(t, err)
	assert.Nil(t, evicted)

	// Newest is present with all fields intact.
	latest, err := store.GetLaunch(req, ids[len(ids)-1])
	require.NoError(t, err)
	require.NotNil(t, latest)
	assert.Equal(t, "app-1", latest.ClientID)
	assert.Equal(t, "sub-1", latest.ExpectedSubject)

	// Delete removes the entry.
	require.NoError(t, store.DeleteLaunch(rec, req, latest.FlowID))
	afterDel, err := store.GetLaunch(req, latest.FlowID)
	require.NoError(t, err)
	assert.Nil(t, afterDel)

	// Remaining entries expire after LaunchLifetime.
	now = now.Add(LaunchLifetime + time.Second)
	expired, err := store.GetLaunch(req, ids[len(ids)-2])
	require.NoError(t, err)
	assert.Nil(t, expired)
}

func TestStore_DeletionProof_SingleUseExpiryAndFlowBinding(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ss := newThreadSafeSessionStore()
	store := NewStore(ss, sessionkeys.AuthServerSessionName)
	store.now = func() time.Time { return now }

	req := httptest.NewRequest(http.MethodPost, "/account/delete", nil)
	rec := httptest.NewRecorder()

	flowA, err := NewFlowID()
	require.NoError(t, err)
	flowB, err := NewFlowID()
	require.NoError(t, err)

	require.NoError(t, store.RecordDeletionProof(rec, req, DeletionProof{
		FlowID:              flowA,
		UserID:              42,
		SessionIdentifier:   "sess-1",
		AuthStateGeneration: 3,
		VerifiedAt:          now,
	}))

	// Valid check on matching flow/session/generation.
	ok, err := store.HasValidDeletionProof(req, flowA, 42, "sess-1", 3, now.Add(4*time.Minute))
	require.NoError(t, err)
	assert.True(t, ok)

	// Wrong flow (another tab), wrong user, wrong session, or bumped generation all fail without consuming.
	for _, tc := range []struct {
		name string
		flow string
		uid  int64
		sid  string
		gen  int64
	}{
		{"other tab flow", flowB, 42, "sess-1", 3},
		{"wrong user", flowA, 99, "sess-1", 3},
		{"wrong session", flowA, 42, "sess-2", 3},
		{"bumped generation", flowA, 42, "sess-1", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			consumed, consumeErr := store.ConsumeDeletionProof(rec, req, tc.flow, tc.uid, tc.sid, tc.gen, now.Add(time.Minute))
			require.NoError(t, consumeErr)
			assert.False(t, consumed)
		})
	}

	// Concurrent confirming POSTs: exactly ONE wins.
	const workers = 8
	var wg sync.WaitGroup
	wins := make(chan bool, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, consumeErr := store.ConsumeDeletionProof(httptest.NewRecorder(), req, flowA, 42, "sess-1", 3, now.Add(2*time.Minute))
			assert.NoError(t, consumeErr)
			wins <- c
		}()
	}
	wg.Wait()
	close(wins)
	winCount := 0
	for w := range wins {
		if w {
			winCount++
		}
	}
	assert.Equal(t, 1, winCount, "single-use deletion proof must be consumed by exactly one concurrent POST")

	// Expired proof (> 5 minutes) cannot be consumed.
	require.NoError(t, store.RecordDeletionProof(rec, req, DeletionProof{
		FlowID:              flowB,
		UserID:              42,
		SessionIdentifier:   "sess-1",
		AuthStateGeneration: 3,
		VerifiedAt:          now,
	}))
	expiredConsumed, err := store.ConsumeDeletionProof(rec, req, flowB, 42, "sess-1", 3, now.Add(DeleteProofLifetime+time.Second))
	require.NoError(t, err)
	assert.False(t, expiredConsumed)
}
