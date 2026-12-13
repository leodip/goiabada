package rememberedbrowser

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	validSecretHexA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecretHexB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

var canonicalSecretPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestParseSecret_AcceptsCanonicalLowercaseHex(t *testing.T) {
	t.Parallel()

	secretA, ok := ParseSecret(validSecretHexA)
	require.True(t, ok)
	assert.False(t, secretA.IsZero())

	secretA2, ok := ParseSecret(validSecretHexA)
	require.True(t, ok)
	assert.True(t, secretA.Equal(secretA2))

	secretB, ok := ParseSecret(validSecretHexB)
	require.True(t, ok)
	assert.False(t, secretA.Equal(secretB))
	assert.False(t, secretA.Equal(Secret{}))
	assert.False(t, (Secret{}).Equal(Secret{}))
	assert.True(t, (Secret{}).IsZero())
}

func TestParseSecret_RejectsNonCanonicalValues(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"empty":          "",
		"short 63 chars": validSecretHexA[:63],
		"short 62 chars": validSecretHexA[:62],
		"long 65 chars":  validSecretHexA + "0",
		"long 66 chars":  validSecretHexA + "00",
		"all uppercase":  strings.ToUpper(validSecretHexA),
		"one uppercase":  "A" + validSecretHexA[1:],
		"double quoted":  `"` + validSecretHexA + `"`,
		"single quoted":  `'` + validSecretHexA + `'`,
		"leading space":  " " + validSecretHexA,
		"trailing space": validSecretHexA + " ",
		"leading tab":    "\t" + validSecretHexA,
		"trailing tab":   validSecretHexA + "\t",
		"non-hex g":      "g" + validSecretHexA[1:],
		"non-hex z":      "zz" + validSecretHexA[2:],
		"0x prefix":      "0x" + validSecretHexA[2:],
		"hyphen":         "-" + validSecretHexA[1:],
		"null byte":      validSecretHexA[:63] + "\x00",
	}

	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			secret, ok := ParseSecret(raw)
			assert.False(t, ok)
			assert.True(t, secret.IsZero())
		})
	}
}

func TestMintSecret_ProducesIndependentCanonicalSecrets(t *testing.T) {
	t.Parallel()

	first := MintSecret()
	second := MintSecret()

	assert.False(t, first.IsZero())
	assert.False(t, second.IsZero())
	assert.False(t, first.Equal(second))
}

func TestSecret_NeverLeaksThroughFormattingLoggingOrSerialization(t *testing.T) {
	// Serial: logtest.CaptureSlog replaces the process-wide slog logger.
	secret, ok := ParseSecret(validSecretHexA)
	require.True(t, ok)

	type enclosing struct {
		hidden Secret
	}
	wrapped := enclosing{hidden: secret}
	require.False(t, wrapped.hidden.IsZero())

	for _, verb := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
		rendered := fmt.Sprintf(verb, secret)
		if !strings.Contains(rendered, "[redacted]") {
			t.Errorf("verb %s must redact Secret", verb)
		}
		if strings.Contains(rendered, validSecretHexA[:8]) {
			t.Errorf("verb %s must not leak secret prefix", verb)
		}
		if strings.Contains(fmt.Sprintf(verb, wrapped), validSecretHexA[:8]) {
			t.Errorf("wrapped verb %s must not leak secret prefix", verb)
		}
	}

	logs := logtest.CaptureSlog(t)
	slog.InfoContext(context.Background(), "remembered browser check", "secret", secret)
	records := logs.Records()
	if len(records) != 1 {
		t.Fatalf("expected 1 log record, got %d", len(records))
	}
	loggedSecret := fmt.Sprint(records[0].Attrs["secret"])
	if loggedSecret != "[redacted]" {
		t.Error("slog must redact Secret")
	}
	if strings.Contains(loggedSecret, validSecretHexA[:8]) {
		t.Error("slog must not leak secret prefix")
	}

	jsonBytes, err := json.Marshal(secret)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	if len(jsonBytes) != 0 {
		t.Errorf("expected empty json bytes, got %d", len(jsonBytes))
	}

	textBytes, err := secret.MarshalText()
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	if len(textBytes) != 0 {
		t.Errorf("expected empty text bytes, got %d", len(textBytes))
	}

	var gobBuf bytes.Buffer
	err = gob.NewEncoder(&gobBuf).Encode(secret)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	if strings.Contains(gobBuf.String(), validSecretHexA[:8]) {
		t.Error("gob buffer must not leak secret prefix")
	}
}

func TestIssuedCookie_IsTransientSingleUseAndRedacted(t *testing.T) {
	// Serial: logtest.CaptureSlog replaces the process-wide slog logger.
	assert.True(t, MintIssuedCookie(time.Time{}).IsZero())

	var zeroCookie IssuedCookie
	zeroVal, zeroExp, zeroOK := zeroCookie.TakeForHeader()
	assert.False(t, zeroOK)
	if len(zeroVal) != 0 {
		t.Errorf("zero IssuedCookie returned non-empty value of length %d", len(zeroVal))
	}
	assert.True(t, zeroExp.IsZero())
	zeroCookie.Discard()

	deadline := time.Date(2026, 6, 15, 12, 30, 0, 0, time.FixedZone("UTC-3", -3*3600))
	first := MintIssuedCookie(deadline)
	second := MintIssuedCookie(deadline)
	require.False(t, first.IsZero())
	require.False(t, second.IsZero())

	// Formatting, logging, and serialization must redact/refuse before TakeForHeader consumes it,
	// both by value and by pointer, and inside an enclosing struct with an unexported field.
	type enclosing struct {
		hidden IssuedCookie
	}
	wrapped := enclosing{hidden: first}
	require.False(t, wrapped.hidden.IsZero())
	wrappedRendered := fmt.Sprintf("%+v", wrapped)
	for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
		if !strings.Contains(fmt.Sprintf(verb, first), "[redacted]") {
			t.Errorf("verb %s must redact IssuedCookie", verb)
		}
		if !strings.Contains(fmt.Sprintf(verb, &first), "[redacted]") {
			t.Errorf("verb %s must redact *IssuedCookie", verb)
		}
	}

	logs := logtest.CaptureSlog(t)
	slog.InfoContext(context.Background(), "remembered browser candidate", "candidate", first)
	records := logs.Records()
	if len(records) != 1 {
		t.Fatalf("expected 1 log record, got %d", len(records))
	}
	if fmt.Sprint(records[0].Attrs["candidate"]) != "[redacted]" {
		t.Error("slog must redact IssuedCookie")
	}

	jsonBytes, err := json.Marshal(first)
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	if len(jsonBytes) != 0 {
		t.Errorf("expected empty json bytes, got %d", len(jsonBytes))
	}

	textBytes, err := first.MarshalText()
	require.ErrorIs(t, err, ErrSecretNotSerializable)
	if len(textBytes) != 0 {
		t.Errorf("expected empty text bytes, got %d", len(textBytes))
	}

	var gobBuf bytes.Buffer
	err = gob.NewEncoder(&gobBuf).Encode(first)
	require.ErrorIs(t, err, ErrSecretNotSerializable)

	// TakeForHeader yields a canonical value and UTC deadline once, then cannot be reused even
	// through a copy made before consumption.
	copied := first
	val1, exp1, ok := first.TakeForHeader()
	require.True(t, ok)
	assert.True(t, canonicalSecretPattern.MatchString(val1), "minted cookie value must be 64 lowercase hex chars")
	assert.Equal(t, deadline.UTC(), exp1)
	assert.Equal(t, time.UTC, exp1.Location())
	assert.True(t, first.IsZero())
	assert.True(t, copied.IsZero())
	if strings.Contains(wrappedRendered, val1[:8]) {
		t.Error("wrapped IssuedCookie rendering must not leak secret prefix")
	}

	againVal, againExp, againOK := copied.TakeForHeader()
	assert.False(t, againOK)
	if againVal != "" {
		t.Error("consumed candidate returned a non-empty secret value")
	}
	assert.True(t, againExp.IsZero())

	// Second mint is independent.
	val2, _, ok := second.TakeForHeader()
	require.True(t, ok)
	assert.True(t, canonicalSecretPattern.MatchString(val2), "second minted cookie value must be 64 lowercase hex chars")
	if val1 == val2 {
		t.Error("independent creations must mint distinct cookie values")
	}

	// Discard prevents any subsequent TakeForHeader.
	discarded := MintIssuedCookie(deadline)
	require.False(t, discarded.IsZero())
	discarded.Discard()
	assert.True(t, discarded.IsZero())
	dVal, dExp, dOK := discarded.TakeForHeader()
	assert.False(t, dOK)
	if dVal != "" {
		t.Error("discarded candidate returned a non-empty secret value")
	}
	assert.True(t, dExp.IsZero())
}

func TestSecret_DigestComputesCanonicalSHA256OfCookieText(t *testing.T) {
	t.Parallel()

	// Independent SHA-256 of the canonical lowercase hex text validSecretHexA.
	const wantDigestHexA = "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"

	secretA, ok := ParseSecret(validSecretHexA)
	require.True(t, ok)

	digestA := secretA.Digest()
	require.False(t, digestA.IsZero())

	wantDigest, ok := record.ParseRememberedBrowserSecretHash(wantDigestHexA)
	require.True(t, ok)
	assert.True(t, digestA.Equal(wantDigest))
	if digestA.String() != "[redacted]" {
		t.Error("digest String() must redact")
	}

	secretB, ok := ParseSecret(validSecretHexB)
	require.True(t, ok)
	assert.False(t, digestA.Equal(secretB.Digest()))
	assert.True(t, (Secret{}).Digest().IsZero())
}
