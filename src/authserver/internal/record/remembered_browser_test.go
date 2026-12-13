package record

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testRememberedSecretHexA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testRememberedSecretHexB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	// Independent SHA-256 of the ASCII text testRememberedSecretHexA.
	testRememberedDigestHexA = "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e"
	testManagementIDHexA     = "0123456789abcdef0123456789abcdef"
)

func TestIsCanonicalRememberedBrowserManagementID(t *testing.T) {
	t.Parallel()

	assert.True(t, IsCanonicalRememberedBrowserManagementID(testManagementIDHexA))
	assert.True(t, IsCanonicalRememberedBrowserManagementID(strings.Repeat("0", 32)))
	assert.True(t, IsCanonicalRememberedBrowserManagementID(strings.Repeat("f", 32)))

	invalid := map[string]string{
		"empty":          "",
		"short 31":       testManagementIDHexA[:31],
		"long 33":        testManagementIDHexA + "0",
		"uppercase":      strings.ToUpper(testManagementIDHexA),
		"one uppercase":  "A" + testManagementIDHexA[1:],
		"leading space":  " " + testManagementIDHexA,
		"trailing space": testManagementIDHexA + " ",
		"non-hex g":      "g" + testManagementIDHexA[1:],
		"hyphenated":     "01234567-89ab-cdef-0123-456789ab",
	}
	for name, raw := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, IsCanonicalRememberedBrowserManagementID(raw))
		})
	}
}

func TestHashRememberedBrowserSecret_MatchesIndependentSHA256AndRejectsNonCanonical(t *testing.T) {
	t.Parallel()

	digestA, ok := HashRememberedBrowserSecret(testRememberedSecretHexA)
	require.True(t, ok)
	assert.False(t, digestA.IsZero())

	val, err := digestA.Value()
	require.NoError(t, err)
	assert.Equal(t, testRememberedDigestHexA, val)

	parsedA, ok := ParseRememberedBrowserSecretHash(testRememberedDigestHexA)
	require.True(t, ok)
	assert.True(t, digestA.Equal(parsedA))
	assert.Equal(t, digestA, parsedA)

	digestB, ok := HashRememberedBrowserSecret(testRememberedSecretHexB)
	require.True(t, ok)
	assert.False(t, digestA.Equal(digestB))
	assert.False(t, digestA.Equal(RememberedBrowserSecretHash{}))
	assert.False(t, (RememberedBrowserSecretHash{}).Equal(RememberedBrowserSecretHash{}))
	assert.True(t, (RememberedBrowserSecretHash{}).IsZero())

	zeroVal, zeroErr := (RememberedBrowserSecretHash{}).Value()
	require.Error(t, zeroErr)
	assert.Nil(t, zeroVal)

	invalid := []string{
		"",
		testRememberedSecretHexA[:63],
		testRememberedSecretHexA + "0",
		strings.ToUpper(testRememberedSecretHexA),
		testRememberedSecretHexA + " ",
		" " + testRememberedSecretHexA,
		"z" + testRememberedSecretHexA[1:],
	}
	for _, raw := range invalid {
		gotHash, gotOK := HashRememberedBrowserSecret(raw)
		assert.False(t, gotOK)
		assert.True(t, gotHash.IsZero())

		parsed, parsedOK := ParseRememberedBrowserSecretHash(raw)
		assert.False(t, parsedOK)
		assert.True(t, parsed.IsZero())
	}
}

func TestRememberedBrowserSecretHash_NeverLeaksThroughFormattingLoggingOrSerialization(t *testing.T) {
	// Serial: logtest.CaptureSlog replaces the process-wide slog logger.
	digest, ok := HashRememberedBrowserSecret(testRememberedSecretHexA)
	require.True(t, ok)

	type enclosing struct {
		digest RememberedBrowserSecretHash
	}
	wrapped := enclosing{digest: digest}
	require.False(t, wrapped.digest.IsZero())

	for _, verb := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
		rendered := fmt.Sprintf(verb, digest)
		assert.Contains(t, rendered, "[redacted]")
		assert.NotContains(t, rendered, testRememberedDigestHexA[:8])
		assert.NotContains(t, rendered, testRememberedSecretHexA[:8])
		assert.NotContains(t, fmt.Sprintf(verb, wrapped), testRememberedDigestHexA[:8])
	}

	logs := logtest.CaptureSlog(t)
	slog.InfoContext(context.Background(), "remembered browser lookup", "digest", digest)
	records := logs.Records()
	require.Len(t, records, 1)
	assert.Equal(t, "[redacted]", records[0].Attrs["digest"])

	jsonBytes, err := json.Marshal(digest)
	require.ErrorIs(t, err, ErrRememberedBrowserSecretHashNotSerializable)
	assert.Empty(t, jsonBytes)

	textBytes, err := digest.MarshalText()
	require.ErrorIs(t, err, ErrRememberedBrowserSecretHashNotSerializable)
	assert.Empty(t, textBytes)

	var gobBuf bytes.Buffer
	err = gob.NewEncoder(&gobBuf).Encode(digest)
	require.ErrorIs(t, err, ErrRememberedBrowserSecretHashNotSerializable)
}
