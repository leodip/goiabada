package signinmethods

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeAccountLookupDB struct {
	user       *record.User
	err        error
	calls      []string
	seenCtx    context.Context
	seenTx     *sql.Tx
	calledOnce bool
}

func (f *fakeAccountLookupDB) GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error) {
	f.calls = append(f.calls, email)
	f.seenCtx = ctx
	f.seenTx = tx
	f.calledOnce = true
	if f.err != nil {
		return nil, f.err
	}
	return f.user, nil
}

func TestNormalizeSignInIdentifier(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "already normalized", input: "bob@example.com", want: "bob@example.com"},
		{name: "mixed case and spaces", input: "  Bob@Example.COM  ", want: "bob@example.com"},
		{name: "tabs and newlines", input: "\t\nAlice.Smith+Tag@Example.ORG\r\n", want: "alice.smith+tag@example.org"},
		{name: "unicode case folding", input: "  JOSÉ@Example.com ", want: "josé@example.com"},
		{name: "empty", input: "", want: ""},
		{name: "whitespace only", input: " \t\n ", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, NormalizeSignInIdentifier(tc.input))
		})
	}
}

func TestEmailAccountResolver_Resolve(t *testing.T) {
	t.Run("normalizes identifier and resolves matching email account", func(t *testing.T) {
		wantUser := &record.User{ID: 42, Email: "bob@example.com", Enabled: true}
		db := &fakeAccountLookupDB{user: wantUser}
		resolver := NewAccountResolver(db)

		type ctxKey struct{}
		ctx := context.WithValue(context.Background(), ctxKey{}, "trace")

		got, err := resolver.ResolveCredential(ctx, identity.Resolve("", ""), " \tBob@Example.COM\n ")

		require.NoError(t, err)
		assert.Same(t, wantUser, got)
		assert.Equal(t, []string{"bob@example.com"}, db.calls)
		assert.Equal(t, ctx, db.seenCtx)
		assert.Nil(t, db.seenTx)
	})

	t.Run("returns nil when no account matches", func(t *testing.T) {
		db := &fakeAccountLookupDB{}
		resolver := NewAccountResolver(db)

		got, err := resolver.ResolveCredential(context.Background(), identity.Resolve("", ""), "Missing@Example.com")

		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, []string{"missing@example.com"}, db.calls)
	})

	t.Run("whitespace-only identifier resolves empty email without short-circuiting", func(t *testing.T) {
		db := &fakeAccountLookupDB{}
		resolver := NewAccountResolver(db)

		got, err := resolver.ResolveCredential(context.Background(), identity.Resolve("", ""), "   ")

		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, db.calledOnce)
		assert.Equal(t, []string{""}, db.calls)
	})

	t.Run("propagates lookup error", func(t *testing.T) {
		dbErr := errors.New("database unavailable")
		db := &fakeAccountLookupDB{err: dbErr}
		resolver := NewAccountResolver(db)

		got, err := resolver.ResolveCredential(context.Background(), identity.Resolve("", ""), "bob@example.com")

		require.ErrorIs(t, err, dbErr)
		assert.Nil(t, got)
	})
}

func TestAccountLabel(t *testing.T) {
	assert.Equal(t, "alice@example.com", AccountLabel(&record.Settings{}, &record.User{ID: 7, Email: "alice@example.com"}))
	assert.Empty(t, AccountLabel(&record.Settings{}, &record.User{ID: 7, Email: ""}))
	assert.Empty(t, AccountLabel(&record.Settings{}, nil))
}

func (f *fakeAccountLookupDB) GetUserByUsername(ctx context.Context, tx *sql.Tx, username string) (*record.User, error) {
	return f.GetUserByEmail(ctx, tx, "username:"+username)
}

func TestResolveIdentifierNamespaces(t *testing.T) {
	ctx := context.Background()
	db := &fakeAccountLookupDB{user: &record.User{Subject: "stable", Username: "Ana23", Email: "ana@example.org"}}
	for _, raw := range []string{"ana@example.org", "Kate", "a", "ana.23"} {
		got, err := Resolve(ctx, db, identity.Resolve(identity.Username, ""), raw)
		require.NoError(t, err)
		assert.Nil(t, got)
	}
	assert.Empty(t, db.calls)
	r := NewAccountResolver(db)
	policy := identity.Resolve(identity.Mixed, "")
	calls := 0
	r.Limit = func(_ context.Context, subject string) (bool, error) {
		calls++
		assert.Equal(t, "stable", subject)
		return calls == 1, nil
	}
	user, err := r.ResolveCredential(ctx, policy, " Ana23 ")
	require.NoError(t, err)
	assert.Same(t, db.user, user)
	user, err = r.ResolveCredential(ctx, policy, "Ana@Example.Org")
	require.NoError(t, err)
	assert.Nil(t, user)
	assert.Equal(t, []string{"username:ana23", "ana@example.org"}, db.calls)
	assert.Equal(t, 2, calls)
}
