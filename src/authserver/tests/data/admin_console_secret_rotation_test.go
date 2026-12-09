package datatests

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/clientsecretrotation"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testRotationKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func seedIsolatedAdminConsoleClient(t *testing.T, db data.Database, cipher *encryption.DataCipher, initialSecret string) *record.Client {
	t.Helper()
	ctx := context.Background()

	sealed, err := cipher.Encrypt(initialSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Description:              "Admin console client",
		Enabled:                  true,
		IsPublic:                 false,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: true,
		ClientSecretEncrypted:    sealed,
	}
	require.NoError(t, db.CreateClient(ctx, nil, client))
	return client
}

func TestAdminConsoleSecretRotation_FullLifecycleAndSafetyGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := migratedIsolatedDB(t)

	key1 := testRotationKey(0x21)
	cipher, err := encryption.NewDataCipher(key1)
	require.NoError(t, err)

	secretOld := strings.Repeat("a", 64)
	secretNew := strings.Repeat("b", 64)
	secretOther := strings.Repeat("c", 64)

	client := seedIsolatedAdminConsoleClient(t, h.DB, cipher, secretOld)
	aud := &recoveryAuditRecorder{}

	// 1. Prepare stages secretNew.
	prepOut, err := clientsecretrotation.Prepare(ctx, h.DB, aud, cipher, secretNew)
	require.NoError(t, err)
	assert.False(t, prepOut.AlreadyPending)
	require.NotZero(t, prepOut.Rotation.ID)
	assert.Equal(t, []string{audit.EventPreparedAdminConsoleClientSecretRotation}, aud.events)

	// 2. Resuming with the same secret succeeds idempotently and preserves StartedAt and ID.
	resumedOut, err := clientsecretrotation.Prepare(ctx, h.DB, aud, cipher, secretNew)
	require.NoError(t, err)
	assert.True(t, resumedOut.AlreadyPending)
	assert.Equal(t, prepOut.Rotation.ID, resumedOut.Rotation.ID)
	assert.Equal(t, prepOut.Rotation.StartedAt.UTC().Truncate(time.Second), resumedOut.Rotation.StartedAt.UTC().Truncate(time.Second))
	assert.Len(t, aud.events, 1, "idempotent resume writes no duplicate audit event")

	// 3. Starting a second simultaneous rotation with a different secret is refused.
	_, err = clientsecretrotation.Prepare(ctx, h.DB, aud, cipher, secretOther)
	var refusal *clientsecretrotation.RefusedError
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Message, "already pending")

	// 4. Non-sign-in use of staged secret (e.g. client_credentials / refresh_token) is insufficient for Complete.
	now := time.Now().UTC()
	recorded, err := h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prepOut.Rotation.ID, true, false, now)
	require.NoError(t, err)
	assert.True(t, recorded)
	// Same-timestamp repeat write must still report recorded=true (guards MySQL RowsAffected=0 on identical values).
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prepOut.Rotation.ID, true, false, now)
	require.NoError(t, err)
	assert.True(t, recorded, "same-timestamp usage update must still confirm the active rotation row")
	_, err = clientsecretrotation.Complete(ctx, h.DB, aud, cipher)
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Message, "no fresh admin sign-in")

	// 5. Fresh admin sign-in with staged secret enables Complete.
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prepOut.Rotation.ID, true, true, now.Add(time.Second))
	require.NoError(t, err)
	assert.True(t, recorded)
	st, err := clientsecretrotation.Status(ctx, h.DB)
	require.NoError(t, err)
	require.True(t, st.Pending)
	assert.True(t, st.Rotation.CanComplete())

	// 6. If another instance then uses the old secret, Complete is blocked again.
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prepOut.Rotation.ID, false, false, now.Add(2*time.Second))
	require.NoError(t, err)
	assert.True(t, recorded)
	_, err = clientsecretrotation.Complete(ctx, h.DB, aud, cipher)
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Message, "current (old) secret")

	// 7. After all instances switch and another fresh admin sign-in succeeds with staged, Complete succeeds.
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prepOut.Rotation.ID, true, true, now.Add(3*time.Second))
	require.NoError(t, err)
	assert.True(t, recorded)
	_, err = clientsecretrotation.Complete(ctx, h.DB, aud, cipher)
	require.NoError(t, err)

	// Rotation row is gone and active client secret is now secretNew.
	st, err = clientsecretrotation.Status(ctx, h.DB)
	require.NoError(t, err)
	assert.False(t, st.Pending)

	reloaded, err := h.DB.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	activeSecret, err := cipher.Decrypt(reloaded.ClientSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, secretNew, activeSecret)
	assert.Equal(t, []string{
		audit.EventPreparedAdminConsoleClientSecretRotation,
		audit.EventCompletedAdminConsoleClientSecretRotation,
	}, aud.events)

	// 8. A delayed usage/sign-in write carrying R1's rotation ID does not affect a newer rotation R2.
	prep2, err := clientsecretrotation.Prepare(ctx, h.DB, aud, cipher, secretOther)
	require.NoError(t, err)
	require.NotEqual(t, prepOut.Rotation.ID, prep2.Rotation.ID)

	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prepOut.Rotation.ID, true, true, now.Add(4*time.Second))
	require.NoError(t, err)
	assert.False(t, recorded, "stale rotation ID must match zero rows")

	st2, err := clientsecretrotation.Status(ctx, h.DB)
	require.NoError(t, err)
	require.True(t, st2.Pending)
	assert.False(t, st2.Rotation.CanComplete(), "R2 must not be marked verified by a delayed write for R1")
}

func TestAdminConsoleSecretRotation_CancelSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := migratedIsolatedDB(t)

	key1 := testRotationKey(0x31)
	cipher1, err := encryption.NewDataCipher(key1)
	require.NoError(t, err)

	secretOld := strings.Repeat("d", 64)
	secretNew := strings.Repeat("e", 64)
	secretThird := strings.Repeat("f", 64)

	client := seedIsolatedAdminConsoleClient(t, h.DB, cipher1, secretOld)
	aud := &recoveryAuditRecorder{}

	// 1. Cancel immediately when no instance ever used staged secret.
	prep1, err := clientsecretrotation.Prepare(ctx, h.DB, aud, cipher1, secretNew)
	require.NoError(t, err)
	_, err = clientsecretrotation.Cancel(ctx, h.DB, aud)
	require.NoError(t, err)
	st, err := clientsecretrotation.Status(ctx, h.DB)
	require.NoError(t, err)
	assert.False(t, st.Pending)

	// A usage write arriving after Cancel returns recorded=false.
	now := time.Now().UTC()
	recorded, err := h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prep1.Rotation.ID, true, false, now)
	require.NoError(t, err)
	assert.False(t, recorded)

	// 2. Stage again. Once an instance uses staged, Cancel is refused until fresh sign-in with current secret succeeds.
	prep2, err := clientsecretrotation.Prepare(ctx, h.DB, aud, cipher1, secretThird)
	require.NoError(t, err)

	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prep2.Rotation.ID, true, false, now)
	require.NoError(t, err)
	assert.True(t, recorded)
	_, err = clientsecretrotation.Cancel(ctx, h.DB, aud)
	var refusal *clientsecretrotation.RefusedError
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Message, "move every switched admin console instance back to the old secret")

	// Fresh admin sign-in with current secret allows Cancel.
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prep2.Rotation.ID, false, true, now.Add(time.Second))
	require.NoError(t, err)
	assert.True(t, recorded)
	// If another instance still uses staged afterwards, Cancel is refused again.
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prep2.Rotation.ID, true, false, now.Add(2*time.Second))
	require.NoError(t, err)
	assert.True(t, recorded)
	_, err = clientsecretrotation.Cancel(ctx, h.DB, aud)
	require.ErrorAs(t, err, &refusal)
	assert.Contains(t, refusal.Message, "authenticated with the staged secret")

	// After all instances are back on old secret and fresh sign-in succeeds, Cancel succeeds.
	recorded, err = h.DB.RecordAdminConsoleSecretRotationUsage(ctx, nil, prep2.Rotation.ID, false, true, now.Add(3*time.Second))
	require.NoError(t, err)
	assert.True(t, recorded)
	_, err = clientsecretrotation.Cancel(ctx, h.DB, aud)
	require.NoError(t, err)

	st, err = clientsecretrotation.Status(ctx, h.DB)
	require.NoError(t, err)
	assert.False(t, st.Pending)

	// Active secret is still secretOld.
	reloaded, err := h.DB.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	activeSecret, err := cipher1.Decrypt(reloaded.ClientSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, secretOld, activeSecret)
}

func TestAdminConsoleSecretRotation_ReencryptSweep(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := migratedIsolatedDB(t)

	key1 := testRotationKey(0x31)
	key2 := testRotationKey(0x61)
	cipher1, err := encryption.NewDataCipher(key1)
	require.NoError(t, err)
	cipher2, err := encryption.NewDataCipher(key2)
	require.NoError(t, err)

	secretOld := strings.Repeat("d", 64)
	secretStaged := strings.Repeat("f", 64)

	client := seedIsolatedAdminConsoleClient(t, h.DB, cipher1, secretOld)

	aud := &recoveryAuditRecorder{}
	_, err = clientsecretrotation.Prepare(ctx, h.DB, aud, cipher1, secretStaged)
	require.NoError(t, err)

	report, err := h.DB.ReencryptStoredSecrets(ctx, key2, key1, func(s record.StoredSecret) {
		t.Errorf("unexpected unreadable secret %s.%s row %d", s.Table, s.Column, s.ID)
	})
	require.NoError(t, err)
	assert.Zero(t, report.Unreadable)
	assert.Equal(t, 2, report.Reencrypted)

	rotRow, err := h.DB.GetAdminConsoleSecretRotationByClientID(ctx, nil, client.ID)
	require.NoError(t, err)
	require.NotNil(t, rotRow)
	openedStaged, err := cipher2.Decrypt(rotRow.StagedSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, secretStaged, openedStaged)

	reloadedClient, err := h.DB.GetClientByID(ctx, nil, client.ID)
	require.NoError(t, err)
	openedCurrent, err := cipher2.Decrypt(reloadedClient.ClientSecretEncrypted)
	require.NoError(t, err)
	assert.Equal(t, secretOld, openedCurrent)
}
