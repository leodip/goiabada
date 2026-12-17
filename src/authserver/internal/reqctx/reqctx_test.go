package reqctx

import (
	"context"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

// present reports which of the ten values ctx carries, so a test can say which it expects.
func present(ctx context.Context) map[string]bool {
	_, settings := SettingsFrom(ctx)
	_, sessionIdentifier := SessionIdentifierFrom(ctx)
	_, sessionUserID := SessionUserIDFrom(ctx)
	_, bearer := BearerTokenFrom(ctx)
	_, validated := ValidatedTokenFrom(ctx)
	_, reservation := CredentialReservationFrom(ctx)
	_, actingUserID := ActingUserIDFrom(ctx)
	_, dpopProof := DPoPProofFrom(ctx)
	_, pageClient := PageClientFrom(ctx)
	brandSafeMode := BrandSafeMode(ctx)
	_, validatedClientID := ValidatedClientIDFrom(ctx)
	return map[string]bool{
		"settings":          settings,
		"sessionIdentifier": sessionIdentifier,
		"sessionUserID":     sessionUserID,
		"bearer":            bearer,
		"validated":         validated,
		"reservation":       reservation,
		"actingUserOTP":     ActingUserOTP(ctx),
		"actingUserID":      actingUserID,
		"dpopProof":         dpopProof,
		"pageClient":        pageClient,
		"brandSafeMode":     brandSafeMode,
		"validatedClientID": validatedClientID,
	}
}

func TestReqctx_RoundTrip(t *testing.T) {
	ctx := context.Background()

	t.Run("settings", func(t *testing.T) {
		want := &record.Settings{Issuer: "https://issuer.example"}
		got, ok := SettingsFrom(WithSettings(ctx, want))
		require.True(t, ok)
		assert.Same(t, want, got)
	})

	t.Run("session identifier", func(t *testing.T) {
		got, ok := SessionIdentifierFrom(WithSessionIdentifier(ctx, "session-1"))
		require.True(t, ok)
		assert.Equal(t, "session-1", got)
	})

	t.Run("session user id", func(t *testing.T) {
		got, ok := SessionUserIDFrom(WithSessionUserID(ctx, 7))
		require.True(t, ok)
		assert.Equal(t, int64(7), got)
	})

	t.Run("acting user id", func(t *testing.T) {
		got, ok := ActingUserIDFrom(WithActingUserID(ctx, 42))
		require.True(t, ok)
		assert.Equal(t, int64(42), got)
	})

	t.Run("validated client id", func(t *testing.T) {
		got, ok := ValidatedClientIDFrom(WithValidatedClientID(ctx, 99))
		require.True(t, ok)
		assert.Equal(t, int64(99), got)
	})

	t.Run("bearer token", func(t *testing.T) {
		want := oauth.JWTToken{TokenBase64: "bearer", Claims: jwt.MapClaims{"sub": "user-1"}}
		got, ok := BearerTokenFrom(WithBearerToken(ctx, want))
		require.True(t, ok)
		assert.Equal(t, want, got)
	})

	t.Run("validated token", func(t *testing.T) {
		want := oauth.JWTToken{TokenBase64: "validated", Claims: jwt.MapClaims{"sub": "user-2"}}
		got, ok := ValidatedTokenFrom(WithValidatedToken(ctx, want))
		require.True(t, ok)
		assert.Equal(t, want, got)
	})

	// The same pointer and not a copy: the rate limiter keeps the reservation it wrote and reads
	// the verdict off it after the handler returns, so a mark made through a copy is a failure
	// the limiter never charges.
	t.Run("credential reservation", func(t *testing.T) {
		want := &CredentialReservation{}
		got, ok := CredentialReservationFrom(WithCredentialReservation(ctx, want))
		require.True(t, ok)
		assert.Same(t, want, got)

		got.MarkFailed()
		assert.True(t, want.Failed(), "a mark through the reader is not seen by the writer's reservation")
	})

	t.Run("dpop proof", func(t *testing.T) {
		want := &dpop.Proof{Thumbprint: "jkt", JTI: "jti-1"}
		got, ok := DPoPProofFrom(WithDPoPProof(ctx, want))
		require.True(t, ok)
		assert.Same(t, want, got)
	})
}

// A nil proof is no proof: a request read as sent with the DPoP scheme must carry the one checked.
func TestReqctx_DPoPProofFromRefusesTypedNil(t *testing.T) {
	got, ok := DPoPProofFrom(WithDPoPProof(context.Background(), nil))
	assert.False(t, ok)
	assert.Nil(t, got)
}

// A reservation starts unmarked, so a handler that never reaches its credential check leaves
// the slot to be dropped rather than charged, and a mark stays made.
func TestReqctx_CredentialReservationIsUnmarkedUntilMarked(t *testing.T) {
	res := &CredentialReservation{}
	assert.False(t, res.Failed())

	res.MarkFailed()
	assert.True(t, res.Failed())

	res.MarkFailed()
	assert.True(t, res.Failed())
}

func TestReqctx_EmptyContextHoldsNothing(t *testing.T) {
	for name, ok := range present(context.Background()) {
		assert.False(t, ok, "%s read from an empty context", name)
	}
}

// A nil *record.Settings stored under the key is still a value of the asserted type, so a bare
// checked assertion would answer true and hand the caller a pointer it cannot dereference.
func TestReqctx_SettingsFromRefusesTypedNil(t *testing.T) {
	got, ok := SettingsFrom(WithSettings(context.Background(), nil))
	assert.False(t, ok)
	assert.Nil(t, got)
}

// The reservation is a pointer for the same reason, and a caller that sees true marks it.
func TestReqctx_CredentialReservationFromRefusesTypedNil(t *testing.T) {
	got, ok := CredentialReservationFrom(WithCredentialReservation(context.Background(), nil))
	assert.False(t, ok)
	assert.Nil(t, got)
}

// The two token keys hold the same type, and so do the session's user and the acting user, so a
// writer that used the other's key would still type-check and still read back, from the wrong
// accessor.
func TestReqctx_EachWriterSetsOnlyItsOwnValue(t *testing.T) {
	ctx := context.Background()
	token := oauth.JWTToken{TokenBase64: "t"}

	cases := map[string]context.Context{
		"settings":          WithSettings(ctx, &record.Settings{}),
		"sessionIdentifier": WithSessionIdentifier(ctx, "session-1"),
		"sessionUserID":     WithSessionUserID(ctx, 7),
		"bearer":            WithBearerToken(ctx, token),
		"validated":         WithValidatedToken(ctx, token),
		"reservation":       WithCredentialReservation(ctx, &CredentialReservation{}),
		"actingUserOTP":     WithActingUserOTP(ctx, true),
		"actingUserID":      WithActingUserID(ctx, 7),
		"dpopProof":         WithDPoPProof(ctx, &dpop.Proof{}),
		"pageClient":        WithPageClient(ctx, &PageClient{}),
		"brandSafeMode":     WithBrandSafeMode(ctx),
		"validatedClientID": WithValidatedClientID(ctx, 99),
	}

	for written, writtenCtx := range cases {
		t.Run(written, func(t *testing.T) {
			for name, ok := range present(writtenCtx) {
				assert.Equal(t, name == written, ok, "after writing %s, %s present = %v", written, name, ok)
			}
		})
	}
}

func TestReqctx_ErrNoSettingsMatchesThroughAWrap(t *testing.T) {
	assert.ErrorIs(t, errs.Wrap(ErrNoSettings, "x"), ErrNoSettings)
}

// TestReqctx_SubjectsAreTrimmedAndBlankIsAbsent: ValidatedSubject reads a caller's subject as
// liveness.Subject does, the reading the liveness check looks the user up by, so the per-subject
// rate limiter, the account handlers and the check name the same user for a subject with
// surrounding whitespace.
func TestReqctx_SubjectsAreTrimmedAndBlankIsAbsent(t *testing.T) {
	readers := map[string]struct {
		write func(context.Context, oauth.JWTToken) context.Context
		read  func(context.Context) (string, bool)
	}{
		"validated": {WithValidatedToken, ValidatedSubject},
	}
	for name, r := range readers {
		t.Run(name, func(t *testing.T) {
			subject, ok := r.read(context.Background())
			assert.False(t, ok, "no token, no subject")
			assert.Empty(t, subject)

			for _, sub := range []string{"user-1", " user-1", "user-1\t", "\n user-1 "} {
				subject, ok := r.read(r.write(context.Background(), oauth.JWTToken{Claims: jwt.MapClaims{"sub": sub}}))
				assert.Truef(t, ok, "sub %q", sub)
				assert.Equalf(t, "user-1", subject, "sub %q", sub)
			}

			for _, claims := range []jwt.MapClaims{{}, {"sub": ""}, {"sub": " \t "}, {"sub": 42}} {
				subject, ok := r.read(r.write(context.Background(), oauth.JWTToken{Claims: claims}))
				assert.Falsef(t, ok, "claims %v", claims)
				assert.Emptyf(t, subject, "claims %v", claims)
			}
		})
	}

	t.Run("each reads its own token", func(t *testing.T) {
		ctx := WithBearerToken(context.Background(), oauth.JWTToken{Claims: jwt.MapClaims{"sub": "bearer-user"}})
		_, ok := ValidatedSubject(ctx)
		assert.False(t, ok, "a bearer token alone is not a validated one")
	})
}

// The page client is named and forgotten through the pointer the middleware wrote, so a name given
// by a handler is seen by the renderer drawing the page; a context without one names no client and
// ignores a name.
func TestReqctx_PageClientIsNamedInPlace(t *testing.T) {
	holder := &PageClient{}
	ctx := WithPageClient(context.Background(), holder)
	assert.Empty(t, PageClientIdentifier(ctx))

	NamePageClient(ctx, "app-1")
	assert.Equal(t, "app-1", holder.ClientIdentifier())
	assert.Equal(t, "app-1", PageClientIdentifier(ctx))

	ForgetPageClient(ctx)
	assert.Empty(t, PageClientIdentifier(ctx))

	bare := context.Background()
	NamePageClient(bare, "app-1")
	assert.Empty(t, PageClientIdentifier(bare))

	got, ok := PageClientFrom(WithPageClient(context.Background(), nil))
	assert.False(t, ok)
	assert.Nil(t, got)
}

// Safe mode travels in two places: on the PageClient pointer for a sign-in that asked for it, which
// Forget clears beside the client name, and on the context itself for the operator's switch, which
// stays independent of any PageClient (#816).
func TestReqctx_SafeMode(t *testing.T) {
	holder := &PageClient{}
	ctx := WithPageClient(context.Background(), holder)
	assert.False(t, holder.SafeMode())
	assert.False(t, PageSafeMode(ctx))
	assert.False(t, BrandSafeMode(ctx))

	KeepPageSafeMode(ctx)
	assert.True(t, holder.SafeMode())
	assert.True(t, PageSafeMode(ctx))
	assert.False(t, BrandSafeMode(ctx))

	ForgetPageClient(ctx)
	assert.False(t, holder.SafeMode())
	assert.False(t, PageSafeMode(ctx))

	bare := context.Background()
	KeepPageSafeMode(bare)
	assert.False(t, PageSafeMode(bare))

	safeCtx := WithBrandSafeMode(bare)
	assert.True(t, BrandSafeMode(safeCtx))
	assert.False(t, PageSafeMode(safeCtx))
}
