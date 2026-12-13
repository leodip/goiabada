package handlers

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// The remembered-browser cookie adapter (#1169 decision 2)
//
// Strict HTTPS-only cookie wire handling for __Host-authserver_remembered:
//   - Configured public HTTPS boundary (IsCookieSecure), ignoring forwarding headers on HTTP
//   - Scans all Cookie header fields for exactly one case-sensitive canonical value
//   - Counts malformed attempts at the same name; ignores unrelated names
//   - Issues newly minted transient secrets once with deadline-bound Max-Age, suppressing < 1s
//   - Explicit clear sends empty value with matching scope/flags and past Expires, omitting Max-Age
// =============================================================================

const (
	rememberedSecretHexA = "a3f1c8e2049b7d651234567890abcdef0123456789abcdef9876543210fedcba"
	rememberedSecretHexB = "5e4d3c2b1a0987654321fedcba09876511223344556677889900aabbccddeeff"
	rememberedCookieWire = "__Host-authserver_remembered"
)

func rawCookieRequest(cookieHeaders ...string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "http://auth.example.com/auth/completed", nil)
	for _, header := range cookieHeaders {
		req.Header.Add("Cookie", header)
	}
	return req
}

func singleSetCookieHeader(t *testing.T, rr *httptest.ResponseRecorder) (string, *http.Cookie) {
	t.Helper()
	rawHeaders := rr.Header().Values("Set-Cookie")
	if len(rawHeaders) != 1 {
		t.Fatalf("expected exactly one Set-Cookie header, got %d", len(rawHeaders))
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected exactly one parsed Set-Cookie, got %d", len(cookies))
	}
	return rawHeaders[0], cookies[0]
}

func assertNoSetCookie(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if n := len(rr.Header().Values("Set-Cookie")); n != 0 {
		t.Errorf("no Set-Cookie header must be emitted, got %d", n)
	}
}

func TestRememberedBrowserCookie_Read_ConfiguredHTTPSBoundary(t *testing.T) {
	t.Parallel()

	wantA, ok := rememberedbrowser.ParseSecret(rememberedSecretHexA)
	require.True(t, ok)

	t.Run("configured HTTPS behind TLS-terminating proxy without TLS or forwarding headers", func(t *testing.T) {
		t.Parallel()

		req := rawCookieRequest(rememberedCookieWire + "=" + rememberedSecretHexA)
		// Plain HTTP backend request from a trusted reverse proxy: no TLS, no forwarded headers.
		req.TLS = nil
		req.URL.Scheme = "http"

		got, accepted := NewRememberedBrowserCookie(true).Read(req)
		require.True(t, accepted)
		assert.True(t, got.Equal(wantA))
	})

	t.Run("configured public HTTP refuses cookie even with spoofed proxy headers and TLS", func(t *testing.T) {
		t.Parallel()

		req := rawCookieRequest(rememberedCookieWire + "=" + rememberedSecretHexA)
		req.URL.Scheme = "https"
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Forwarded", "proto=https;host=auth.example.com")
		req.Header.Set("X-Forwarded-Ssl", "on")
		req.Header.Set("Front-End-Https", "on")
		req.Header.Set("X-Url-Scheme", "https")

		got, accepted := NewRememberedBrowserCookie(false).Read(req)
		assert.False(t, accepted)
		assert.True(t, got.IsZero())
	})
}

func TestRememberedBrowserCookie_Read_NamesAndMixedHeaders(t *testing.T) {
	t.Parallel()

	adapter := NewRememberedBrowserCookie(true)
	wantA, ok := rememberedbrowser.ParseSecret(rememberedSecretHexA)
	require.True(t, ok)

	t.Run("absent, bare, wrong-case and unrelated names are ignored", func(t *testing.T) {
		t.Parallel()

		rejected := map[string][]string{
			"no cookie header":   nil,
			"empty header":       {""},
			"whitespace only":    {"   \t  "},
			"semicolons only":    {"; ;"},
			"bare name":          {"authserver_remembered=" + rememberedSecretHexA},
			"lowercase host":     {"__host-authserver_remembered=" + rememberedSecretHexA},
			"uppercase all":      {"__HOST-AUTHSERVER_REMEMBERED=" + rememberedSecretHexA},
			"mixed case":         {"__Host-Authserver_Remembered=" + rememberedSecretHexA},
			"unrelated cookies":  {"session=abc; __Host-authserver_device=" + rememberedSecretHexA},
			"prefix lookalike":   {"__Host-authserver_remembered_extra=" + rememberedSecretHexA},
			"suffix lookalike":   {"extra__Host-authserver_remembered=" + rememberedSecretHexA},
			"bare and unrelated": {"foo=bar", "authserver_remembered=" + rememberedSecretHexA},
		}

		for name, headers := range rejected {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				got, accepted := adapter.Read(rawCookieRequest(headers...))
				assert.False(t, accepted)
				assert.True(t, got.IsZero())
			})
		}
	})

	t.Run("accepted alongside unrelated cookies in one or several Cookie fields", func(t *testing.T) {
		t.Parallel()

		accepted := map[string][]string{
			"single header": {
				rememberedCookieWire + "=" + rememberedSecretHexA,
			},
			"mixed in one field": {
				"session=abc; " + rememberedCookieWire + "=" + rememberedSecretHexA + "; theme=dark",
			},
			"mixed without space after semicolon": {
				"session=abc;" + rememberedCookieWire + "=" + rememberedSecretHexA + ";theme=dark",
			},
			"mixed with tab after semicolon": {
				"session=abc;\t" + rememberedCookieWire + "=" + rememberedSecretHexA,
			},
			"mixed with malformed unrelated, bare and wrong-case names": {
				`broken; quoted="a b"; authserver_remembered=bad; __host-authserver_remembered=bad; ` +
					rememberedCookieWire + "=" + rememberedSecretHexA + "; __Host-authserver_device=" + rememberedSecretHexB,
			},
			"mixed across multiple Cookie header fields": {
				"session=abc; lang=en",
				rememberedCookieWire + "=" + rememberedSecretHexA,
				"__Host-authserver_device=" + rememberedSecretHexB,
			},
		}

		for name, headers := range accepted {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				got, ok := adapter.Read(rawCookieRequest(headers...))
				require.True(t, ok)
				assert.True(t, got.Equal(wantA))
			})
		}
	})
}

func TestRememberedBrowserCookie_Read_DuplicatesAndMalformedDuplicates(t *testing.T) {
	t.Parallel()

	adapter := NewRememberedBrowserCookie(true)
	validPair := rememberedCookieWire + "=" + rememberedSecretHexA
	otherValidPair := rememberedCookieWire + "=" + rememberedSecretHexB

	cases := map[string][]string{
		"identical valid in one field": {
			validPair + "; " + validPair,
		},
		"distinct valid in one field": {
			validPair + "; " + otherValidPair,
		},
		"identical valid across two fields": {
			validPair,
			validPair,
		},
		"distinct valid across two fields": {
			validPair,
			otherValidPair,
		},
		"malformed short before valid in one field": {
			rememberedCookieWire + "=deadbeef; " + validPair,
		},
		"valid before malformed short in one field": {
			validPair + "; " + rememberedCookieWire + "=deadbeef",
		},
		"malformed with space (dropped by net/http) before valid": {
			rememberedCookieWire + "=bad value; " + validPair,
		},
		"valid before malformed with space (dropped by net/http)": {
			validPair + "; " + rememberedCookieWire + "=bad value",
		},
		"quoted duplicate before valid in one field": {
			rememberedCookieWire + `="` + rememberedSecretHexA + `"; ` + validPair,
		},
		"valid before quoted duplicate in one field": {
			validPair + `; ` + rememberedCookieWire + `="` + rememberedSecretHexA + `"`,
		},
		"empty duplicate before valid in one field": {
			rememberedCookieWire + "=; " + validPair,
		},
		"valid before empty duplicate in one field": {
			validPair + "; " + rememberedCookieWire + "=",
		},
		"missing equals before valid in one field": {
			rememberedCookieWire + "; " + validPair,
		},
		"valid before missing equals in one field": {
			validPair + "; " + rememberedCookieWire,
		},
		"space before equals before valid in one field": {
			rememberedCookieWire + " =" + rememberedSecretHexA + "; " + validPair,
		},
		"valid before space before equals in one field": {
			validPair + "; " + rememberedCookieWire + " =" + rememberedSecretHexA,
		},
		"malformed before valid across separate Cookie fields": {
			rememberedCookieWire + "=not-hex",
			validPair,
		},
		"valid before malformed across separate Cookie fields": {
			validPair,
			rememberedCookieWire + "=not-hex",
		},
		"malformed invalid octet before valid across separate Cookie fields": {
			rememberedCookieWire + "=bad value",
			validPair,
		},
		"valid before malformed invalid octet across separate Cookie fields": {
			validPair,
			rememberedCookieWire + "=bad value",
		},
	}

	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, accepted := adapter.Read(rawCookieRequest(headers...))
			assert.False(t, accepted)
			assert.True(t, got.IsZero())
		})
	}
}

func TestRememberedBrowserCookie_Read_RejectsMalformedValues(t *testing.T) {
	t.Parallel()

	adapter := NewRememberedBrowserCookie(true)

	cases := map[string]string{
		"empty value":          rememberedCookieWire + "=",
		"missing equals":       rememberedCookieWire,
		"double quoted":        rememberedCookieWire + `="` + rememberedSecretHexA + `"`,
		"single quoted":        rememberedCookieWire + `='` + rememberedSecretHexA + `'`,
		"all uppercase":        rememberedCookieWire + "=" + strings.ToUpper(rememberedSecretHexA),
		"mixed case":           rememberedCookieWire + "=A" + rememberedSecretHexA[1:],
		"leading space":        rememberedCookieWire + "= " + rememberedSecretHexA,
		"trailing space":       rememberedCookieWire + "=" + rememberedSecretHexA + " ",
		"trailing before semi": rememberedCookieWire + "=" + rememberedSecretHexA + " ; other=1",
		"leading tab":          rememberedCookieWire + "=\t" + rememberedSecretHexA,
		"trailing tab":         rememberedCookieWire + "=" + rememberedSecretHexA + "\t",
		"space before equals":  rememberedCookieWire + " =" + rememberedSecretHexA,
		"non-hex letters":      rememberedCookieWire + "=zz" + rememberedSecretHexA[2:],
		"non-hex 0x prefix":    rememberedCookieWire + "=0x" + rememberedSecretHexA[2:],
		"non-hex space inside": rememberedCookieWire + "=" + rememberedSecretHexA[:31] + " " + rememberedSecretHexA[32:],
		"short 63 hex chars":   rememberedCookieWire + "=" + rememberedSecretHexA[:63],
		"short 62 hex chars":   rememberedCookieWire + "=" + rememberedSecretHexA[:62],
		"long 65 hex chars":    rememberedCookieWire + "=" + rememberedSecretHexA + "0",
		"long 66 hex chars":    rememberedCookieWire + "=" + rememberedSecretHexA + "00",
		"base64 of 32 bytes":   rememberedCookieWire + "=XwyOKp1LcWPoocD5stPkpZaHeGlaSzwtHg8aKzxNXm8",
		"non-ascii utf8":       rememberedCookieWire + "=" + rememberedSecretHexA[:62] + "é",
	}

	for name, header := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, accepted := adapter.Read(rawCookieRequest(header))
			assert.False(t, accepted)
			assert.True(t, got.IsZero())
		})
	}

	t.Run("nil request", func(t *testing.T) {
		t.Parallel()

		got, accepted := adapter.Read(nil)
		assert.False(t, accepted)
		assert.True(t, got.IsZero())
	})
}

func TestRememberedBrowserCookie_Issue_SetsHostCookieAndDeadlineMaxAge(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("exact name, scope, flags and full 30-day Max-Age", func(t *testing.T) {
		t.Parallel()

		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })
		deadline := baseNow.Add(30 * 24 * time.Hour)
		candidate := rememberedbrowser.MintIssuedCookie(deadline)
		require.False(t, candidate.IsZero())

		rr := httptest.NewRecorder()
		emitted := adapter.Issue(rr, candidate)
		require.True(t, emitted)

		raw, cookie := singleSetCookieHeader(t, rr)
		assert.Equal(t, "__Host-authserver_remembered", cookie.Name)
		assert.True(t, lowerHex64.MatchString(cookie.Value), "issued cookie value must be 64 lowercase hex chars")
		assert.True(t, strings.HasPrefix(raw, "__Host-authserver_remembered="+cookie.Value+";"),
			"cookie value must be unquoted on the wire")
		assert.Equal(t, "/", cookie.Path)
		assert.Empty(t, cookie.Domain, "host-only cookie must omit Domain")
		if strings.Contains(raw, "Domain=") {
			t.Error("Set-Cookie must omit Domain")
		}
		assert.True(t, cookie.Secure)
		assert.True(t, cookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
		assert.Equal(t, 2592000, cookie.MaxAge)
		if !strings.Contains(raw, "Max-Age=2592000") {
			t.Error("Set-Cookie must include Max-Age=2592000")
		}
		assert.True(t, cookie.Expires.IsZero())
		if strings.Contains(raw, "Expires=") {
			t.Error("Set-Cookie must omit Expires")
		}
	})

	t.Run("delayed and boundary Max-Age truncates to whole seconds remaining", func(t *testing.T) {
		t.Parallel()

		cases := map[string]struct {
			remaining  time.Duration
			wantMaxAge int
		}{
			"exactly one second":      {remaining: time.Second, wantMaxAge: 1},
			"one second plus 999ms":   {remaining: time.Second + 999*time.Millisecond, wantMaxAge: 1},
			"30 days delayed by 2.5s": {remaining: 30*24*time.Hour - 2500*time.Millisecond, wantMaxAge: 2591997},
			"30 days delayed by 12s":  {remaining: 30*24*time.Hour - 12*time.Second, wantMaxAge: 2591988},
			"90 full days":            {remaining: 90 * 24 * time.Hour, wantMaxAge: 7776000},
		}

		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })
				candidate := rememberedbrowser.MintIssuedCookie(baseNow.Add(tc.remaining))
				require.False(t, candidate.IsZero())

				rr := httptest.NewRecorder()
				require.True(t, adapter.Issue(rr, candidate))

				_, cookie := singleSetCookieHeader(t, rr)
				assert.Equal(t, tc.wantMaxAge, cookie.MaxAge)
			})
		}
	})

	t.Run("independent newly minted values across creations", func(t *testing.T) {
		t.Parallel()

		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })
		deadline := baseNow.Add(24 * time.Hour)

		rr1 := httptest.NewRecorder()
		require.True(t, adapter.Issue(rr1, rememberedbrowser.MintIssuedCookie(deadline)))
		_, cookie1 := singleSetCookieHeader(t, rr1)

		rr2 := httptest.NewRecorder()
		require.True(t, adapter.Issue(rr2, rememberedbrowser.MintIssuedCookie(deadline)))
		_, cookie2 := singleSetCookieHeader(t, rr2)

		assert.True(t, lowerHex64.MatchString(cookie1.Value), "first issued cookie value must be 64 lowercase hex chars")
		assert.True(t, lowerHex64.MatchString(cookie2.Value), "second issued cookie value must be 64 lowercase hex chars")
		if cookie1.Value == cookie2.Value {
			t.Error("independent creations must mint distinct cookie values")
		}
	})

	t.Run("same transient candidate is sent at most once", func(t *testing.T) {
		t.Parallel()

		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })
		candidate := rememberedbrowser.MintIssuedCookie(baseNow.Add(24 * time.Hour))

		rr1 := httptest.NewRecorder()
		require.True(t, adapter.Issue(rr1, candidate))
		singleSetCookieHeader(t, rr1)

		rr2 := httptest.NewRecorder()
		assert.False(t, adapter.Issue(rr2, candidate))
		assertNoSetCookie(t, rr2)
	})
}

func TestRememberedBrowserCookie_Issue_SuppressesSubsecondAndPublicHTTP(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("less than one second remaining emits nothing and consumes candidate", func(t *testing.T) {
		t.Parallel()

		for name, remaining := range map[string]time.Duration{
			"999ms":       999 * time.Millisecond,
			"999999us":    999999 * time.Microsecond,
			"999999999ns": time.Second - time.Nanosecond,
			"exact zero":  0,
			"1s past":     -time.Second,
			"1h past":     -time.Hour,
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })
				candidate := rememberedbrowser.MintIssuedCookie(baseNow.Add(remaining))

				rr := httptest.NewRecorder()
				assert.False(t, adapter.Issue(rr, candidate))
				assertNoSetCookie(t, rr)

				// Even with an earlier clock, the consumed candidate cannot be emitted later.
				earlier := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow.Add(-2 * time.Hour) })
				rr2 := httptest.NewRecorder()
				assert.False(t, earlier.Issue(rr2, candidate))
				assertNoSetCookie(t, rr2)
			})
		}
	})

	t.Run("public HTTP emits nothing and discards candidate", func(t *testing.T) {
		t.Parallel()

		candidate := rememberedbrowser.MintIssuedCookie(baseNow.Add(30 * 24 * time.Hour))
		httpAdapter := NewRememberedBrowserCookie(false).WithClock(func() time.Time { return baseNow })

		rr := httptest.NewRecorder()
		assert.False(t, httpAdapter.Issue(rr, candidate))
		assertNoSetCookie(t, rr)

		// Discarded candidate cannot later be emitted even through an HTTPS adapter.
		httpsAdapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })
		rr2 := httptest.NewRecorder()
		assert.False(t, httpsAdapter.Issue(rr2, candidate))
		assertNoSetCookie(t, rr2)
	})

	t.Run("zero or discarded candidate emits nothing", func(t *testing.T) {
		t.Parallel()

		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return baseNow })

		rr1 := httptest.NewRecorder()
		assert.False(t, adapter.Issue(rr1, rememberedbrowser.IssuedCookie{}))
		assertNoSetCookie(t, rr1)

		discarded := rememberedbrowser.MintIssuedCookie(baseNow.Add(24 * time.Hour))
		discarded.Discard()
		rr2 := httptest.NewRecorder()
		assert.False(t, adapter.Issue(rr2, discarded))
		assertNoSetCookie(t, rr2)
	})
}

func TestRememberedBrowserCookie_Clear_ExplicitOnlyOnHTTPS(t *testing.T) {
	t.Parallel()

	t.Run("HTTPS writes empty value with matching scope and flags, past Expires, and omits Max-Age", func(t *testing.T) {
		t.Parallel()

		rr := httptest.NewRecorder()
		emitted := NewRememberedBrowserCookie(true).Clear(rr)
		require.True(t, emitted)

		raw, cookie := singleSetCookieHeader(t, rr)
		assert.Equal(t, "__Host-authserver_remembered", cookie.Name)
		if len(cookie.Value) != 0 {
			t.Errorf("cleared cookie must have an empty value, got length %d", len(cookie.Value))
		}
		assert.True(t, strings.HasPrefix(raw, "__Host-authserver_remembered=;"))
		assert.Equal(t, "/", cookie.Path)
		assert.Empty(t, cookie.Domain)
		if strings.Contains(raw, "Domain=") {
			t.Error("cleared Set-Cookie must omit Domain")
		}
		assert.True(t, cookie.Secure)
		assert.True(t, cookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
		assert.Equal(t, time.Unix(0, 0).UTC(), cookie.Expires)
		if !strings.Contains(raw, "Expires=Thu, 01 Jan 1970 00:00:00 GMT") {
			t.Error("cleared Set-Cookie must set past Expires")
		}
		assert.Zero(t, cookie.MaxAge)
		if strings.Contains(raw, "Max-Age") {
			t.Error("cleared Set-Cookie must omit Max-Age")
		}
	})

	t.Run("public HTTP emits nothing", func(t *testing.T) {
		t.Parallel()

		rr := httptest.NewRecorder()
		assert.False(t, NewRememberedBrowserCookie(false).Clear(rr))
		assertNoSetCookie(t, rr)
	})
}

func TestRememberedBrowserCookie_PublishOptIn_ResponseBoundaryAndCompensation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	expiresAt := now.Add(30 * 24 * time.Hour)
	newMgmtID := "0123456789abcdef0123456789abcdef"

	newCommittedResult := func() rememberedbrowser.OptInResult {
		return rememberedbrowser.OptInResult{
			Created: true,
			Entry: &rememberedbrowser.ActiveEntry{
				ManagementID: newMgmtID,
				BrowserName:  "Chrome 131",
				BrowserOS:    "macOS",
				CreatedAt:    now,
				ExpiresAt:    expiresAt,
			},
			Issued: rememberedbrowser.MintIssuedCookie(expiresAt),
		}
	}

	t.Run("successful sign-in and browser save emits one cookie once and runs no cleanup", func(t *testing.T) {
		t.Parallel()
		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		db := datamocks.NewDatabase(t)
		rr := httptest.NewRecorder()
		res := newCommittedResult()

		published, cleanupErr := adapter.PublishOptIn(ctx, rr, db, 42, res, true, nil)
		require.NoError(t, cleanupErr)
		assert.True(t, published)
		assert.True(t, res.Issued.IsZero(), "transient candidate must be consumed once")

		raw, cookie := singleSetCookieHeader(t, rr)
		assert.Equal(t, rememberedCookieWire, cookie.Name)
		assert.Equal(t, "/", cookie.Path)
		assert.Empty(t, cookie.Domain)
		if strings.Contains(raw, "Domain=") {
			t.Error("published Set-Cookie must omit Domain")
		}
		assert.True(t, cookie.Secure)
		assert.True(t, cookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
		assert.Equal(t, 2592000, cookie.MaxAge)
		_, valid := rememberedbrowser.ParseSecret(cookie.Value)
		assert.True(t, valid)

		// Second call with the same already-consumed result must emit nothing.
		rr2 := httptest.NewRecorder()
		publishedAgain, cleanupErr2 := adapter.PublishOptIn(ctx, rr2, db, 42, res, true, nil)
		require.NoError(t, cleanupErr2)
		assert.False(t, publishedAgain)
		assertNoSetCookie(t, rr2)
	})

	t.Run("not created (declined, abandoned, stale, failed or uncertain commit) emits nothing and skips cleanup", func(t *testing.T) {
		t.Parallel()
		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		db := datamocks.NewDatabase(t)
		rr := httptest.NewRecorder()

		// Even if a stray candidate were somehow attached while Created is false, PublishOptIn must
		// discard it, emit nothing, and make no DB call.
		res := rememberedbrowser.OptInResult{
			Created: false,
			Issued:  rememberedbrowser.MintIssuedCookie(expiresAt),
		}
		published, cleanupErr := adapter.PublishOptIn(ctx, rr, db, 42, res, true, nil)
		require.NoError(t, cleanupErr)
		assert.False(t, published)
		assert.True(t, res.Issued.IsZero(), "stray candidate must be discarded")
		assertNoSetCookie(t, rr)
	})

	t.Run("known post-commit browser save failure emits no cookie, discards secret, and cleans up only the new row", func(t *testing.T) {
		t.Parallel()
		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(42), newMgmtID).Return(true, nil).Once()

		rr := httptest.NewRecorder()
		res := newCommittedResult()
		saveErr := errors.New("browser session store write failed")

		published, cleanupErr := adapter.PublishOptIn(ctx, rr, db, 42, res, true, saveErr)
		require.NoError(t, cleanupErr)
		assert.False(t, published)
		assertNoSetCookie(t, rr)
		assert.True(t, res.Issued.IsZero(), "unissued candidate must be discarded so secret stays inaccessible")
		assert.False(t, adapter.Issue(rr, res.Issued), "discarded candidate must never emit later")
		assertNoSetCookie(t, rr)
	})

	t.Run("cleanup failure after browser save failure still emits no cookie and keeps unissued secret inaccessible", func(t *testing.T) {
		t.Parallel()
		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		wantCleanupErr := errors.New("cleanup db unavailable")
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(42)).Return(nil, wantCleanupErr).Once()

		rr := httptest.NewRecorder()
		res := newCommittedResult()

		published, cleanupErr := adapter.PublishOptIn(ctx, rr, db, 42, res, true, errors.New("browser save failed"))
		require.ErrorIs(t, cleanupErr, wantCleanupErr)
		assert.False(t, published)
		assertNoSetCookie(t, rr)
		assert.True(t, res.Issued.IsZero(), "unissued candidate must remain inaccessible even if cleanup fails")
	})

	t.Run("unsuccessful post-commit sign-in emits no cookie, discards secret, and runs best-effort cleanup", func(t *testing.T) {
		t.Parallel()
		adapter := NewRememberedBrowserCookie(true).WithClock(func() time.Time { return now })
		db := datamocks.NewDatabase(t)
		tx := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db, tx)
		db.EXPECT().GetUserByIDForUpdate(ctx, tx, int64(42)).Return(&record.User{ID: 42}, nil).Once()
		db.EXPECT().DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, int64(42), newMgmtID).Return(true, nil).Once()

		rr := httptest.NewRecorder()
		res := newCommittedResult()

		published, cleanupErr := adapter.PublishOptIn(ctx, rr, db, 42, res, false, nil)
		require.NoError(t, cleanupErr)
		assert.False(t, published)
		assertNoSetCookie(t, rr)
		assert.True(t, res.Issued.IsZero())
	})

	t.Run("public HTTP emits no cookie and discards candidate", func(t *testing.T) {
		t.Parallel()
		adapter := NewRememberedBrowserCookie(false).WithClock(func() time.Time { return now })
		db := datamocks.NewDatabase(t)
		rr := httptest.NewRecorder()
		res := newCommittedResult()

		published, cleanupErr := adapter.PublishOptIn(ctx, rr, db, 42, res, true, nil)
		require.NoError(t, cleanupErr)
		assert.False(t, published)
		assertNoSetCookie(t, rr)
		assert.True(t, res.Issued.IsZero())
	})
}
