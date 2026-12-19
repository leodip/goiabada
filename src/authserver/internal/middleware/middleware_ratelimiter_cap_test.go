package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ratelimit"
	"github.com/leodip/goiabada/core/logging/logtest"
)

// TestRateLimiter_OnlyPerEmailRequestTiersAreCapped verifies #950 decisions 3 and 4:
// forgot_pwd_email and register_email hold at most 100,000 entries per window, and no
// other tier built by NewRateLimiter is capped.
func TestRateLimiter_OnlyPerEmailRequestTiersAreCapped(t *testing.T) {
	wantCaps := map[string]int{
		"forgot_pwd_email": 100_000,
		"register_email":   100_000,
	}

	m := newTestMiddleware(nil, true)
	v := reflect.ValueOf(m).Elem()
	rtType := reflect.TypeOf(&requestTier{})
	ftType := reflect.TypeOf(&failureTier{})
	atType := reflect.TypeOf(&accountTiers{})

	seen := map[string]bool{}
	checkRequestTier := func(rt *requestTier) {
		seen[rt.name] = true
		want := wantCaps[rt.name]
		if got := rt.limiter.MaxKeys(); got != want {
			t.Errorf("tier %q MaxKeys() = %d, want %d", rt.name, got, want)
		}
	}

	for i := 0; i < v.NumField(); i++ {
		fv := v.Field(i)
		switch fv.Type() {
		case rtType:
			checkRequestTier((*requestTier)(fv.UnsafePointer()))
		case ftType:
			ft := (*failureTier)(fv.UnsafePointer())
			seen[ft.name] = true
		case atType:
			at := (*accountTiers)(fv.UnsafePointer())
			seen[at.tight.name] = true
			seen[at.backstop.name] = true
		}
	}

	for _, ft := range m.methodFailures {
		seen[ft.name] = true // fallback and primary share one counter
	}
	if len(seen) != 22 {
		t.Fatalf("inspected %d tiers, want 22: %v", len(seen), seen)
	}
	for name := range wantCaps {
		if !seen[name] {
			t.Errorf("capped tier %q was not found on RateLimiter", name)
		}
	}
}

// TestLimitPerEmailForms_CapRefusalAndReporting verifies #950 decisions 3 to 5 at both
// forgot-password and self-registration middleware seams:
//   - Past the cap, uncounted addresses get 429 with Retry-After and Cache-Control: no-store
//     and count nothing, even with the rate-limiter switch off.
//   - Refusals at the cap write at most one rate_limit_exceeded audit event per limiter per
//     window with limiter and reason limiter_full and no identifier_digest or ip.
//   - Every refusal at the cap logs the "rate limit reached" warning with limiter and
//     reason limiter_full and increments goiabada_rate_limit_refusals_total under limiter.
//   - Nothing is remembered per refused address in the per-key audit gate.
//   - An address already counted in the current window keeps its own 5-per-5-minutes budget
//     and, once it exceeds it, is still reported once per window with its identifier_digest and no
//     reason.
func TestLimitPerEmailForms_CapRefusalAndReporting(t *testing.T) {
	// printf '%s' 'known0@example.com' | sha256sum
	const known0Digest = "fcb3e3bd9fff83d8b17247d34c9b4a3936d133cb28c74c398e053f6ec5420a63"

	forms := []struct {
		name    string
		limiter string
		path    string
		wrap    func(*RateLimiter, http.Handler) http.Handler
		tier    func(*RateLimiter) *requestTier
		setTier func(*RateLimiter, *requestTier)
	}{
		{
			name:    "forgot-password",
			limiter: "forgot_pwd_email",
			path:    "/forgot-password",
			wrap:    func(m *RateLimiter, h http.Handler) http.Handler { return m.LimitForgotPwd(h) },
			tier:    func(m *RateLimiter) *requestTier { return m.forgotPwd },
			setTier: func(m *RateLimiter, rt *requestTier) { m.forgotPwd = rt },
		},
		{
			name:    "self-registration",
			limiter: "register_email",
			path:    "/account/register",
			wrap:    func(m *RateLimiter, h http.Handler) http.Handler { return m.LimitRegister(h) },
			tier:    func(m *RateLimiter) *requestTier { return m.registerEmail },
			setTier: func(m *RateLimiter, rt *requestTier) { m.registerEmail = rt },
		},
	}

	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			// Switch off: the per-email tiers apply without GOIABADA_AUTHSERVER_RATELIMITER_ENABLED,
			// which is the exact configuration where one host can flood distinct addresses.
			m, auditLog, reg := newMeteredTestMiddleware(nil, false)
			targetTier := capKeys(form.tier(m), 3)
			form.setTier(m, targetTier)

			logs := logtest.CaptureSlog(t)

			post := func(email string) (*httptest.ResponseRecorder, bool) {
				reached := false
				body := url.Values{"email": {email}}.Encode()
				req := limiterRequest(http.MethodPost, form.path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.RemoteAddr = "198.51.100.10:5000"
				rr := httptest.NewRecorder()
				form.wrap(m, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					reached = true
					w.WriteHeader(http.StatusTeapot)
				})).ServeHTTP(rr, req)
				return rr, reached
			}

			// Fill the 3-entry cap with 3 distinct addresses.
			for i := 0; i < 3; i++ {
				rr, reached := post(fmt.Sprintf("known%d@example.com", i))
				if rr.Code != http.StatusTeapot || !reached {
					t.Fatalf("fill #%d: code=%d reached=%v, want 418 and true", i+1, rr.Code, reached)
				}
			}

			// Flood 10 distinct uncounted addresses past the cap.
			const floodCount = 10
			for i := 0; i < floodCount; i++ {
				rr, reached := post(fmt.Sprintf("flood%d@example.com", i))
				if rr.Code != http.StatusTooManyRequests || reached {
					t.Fatalf("flood #%d: code=%d reached=%v, want 429 and false", i+1, rr.Code, reached)
				}
				if got := rr.Header().Get("Retry-After"); got != "300" {
					t.Errorf("flood #%d Retry-After = %q, want 300", i+1, got)
				}
				if got := rr.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("flood #%d Cache-Control = %q, want no-store", i+1, got)
				}
				if got := rr.Header().Get("Content-Type"); got != "text/html; charset=UTF-8" {
					t.Errorf("flood #%d Content-Type = %q, want text/html; charset=UTF-8", i+1, got)
				}
				assertNoRateLimitHeaders(t, rr, form.limiter+" cap refusal")
			}

			// Exactly one audit event with limiter and reason: limiter_full, and no identifier_digest or ip.
			auditLog.mu.Lock()
			events := append([]auditEvent(nil), auditLog.events...)
			auditLog.mu.Unlock()
			if len(events) != 1 {
				t.Fatalf("got %d audit events for %d cap refusals, want exactly 1: %v", len(events), floodCount, events)
			}
			if events[0].name != audit.EventRateLimitExceeded {
				t.Errorf("audit event name = %q, want %q", events[0].name, audit.EventRateLimitExceeded)
			}
			wantFullAudit := map[string]interface{}{
				"limiter": form.limiter,
				"reason":  "limiter_full",
			}
			if !reflect.DeepEqual(events[0].details, wantFullAudit) {
				t.Errorf("cap refusal audit details = %#v, want %#v", events[0].details, wantFullAudit)
			}
			if events[0].requestID != limiterRequestID {
				t.Errorf("cap refusal audit requestID = %q, want %q", events[0].requestID, limiterRequestID)
			}

			// Every cap refusal logged the warning with limiter and reason: limiter_full.
			fullWarnings := 0
			wantFullWarn := map[string]any{
				"limiter":    form.limiter,
				"reason":     "limiter_full",
				"request_id": limiterRequestID,
			}
			for _, rec := range logs.Records() {
				if rec.Message != "rate limit reached" {
					continue
				}
				fullWarnings++
				if rec.Level != slog.LevelWarn {
					t.Errorf("cap refusal logged at %v, want WARN", rec.Level)
				}
				if !reflect.DeepEqual(rec.Attrs, wantFullWarn) {
					t.Errorf("cap refusal warning attrs = %#v, want %#v", rec.Attrs, wantFullWarn)
				}
			}
			if fullWarnings != floodCount {
				t.Errorf("got %d rate limit reached warnings for %d cap refusals, want %d",
					fullWarnings, floodCount, floodCount)
			}

			// Every cap refusal counted in goiabada_rate_limit_refusals_total.
			wantMetric := everyLimiterAtZeroBut(t, reg, map[string]string{
				form.limiter: fmt.Sprintf("%d", floodCount),
			})
			if got := refusalCounts(t, reg); !reflect.DeepEqual(got, wantMetric) {
				t.Errorf("refusal counts after flood = %v, want %v", got, wantMetric)
			}

			// Nothing is remembered per refused address in the per-key audit gate.
			for _, addr := range []string{"flood0@example.com", "flood5@example.com", "flood9@example.com"} {
				gateKey := form.limiter + "|" + ratelimit.AccountKey(addr)
				if !targetTier.auditGate.First(gateKey) {
					t.Errorf("per-key auditGate remembered cap-refused address %q", addr)
				}
			}

			// An address already counted in the current window keeps its own 5-per-5-minutes
			// budget (1 already spent during fill, 4 more admitted).
			for hit := 2; hit <= 5; hit++ {
				rr, reached := post("known0@example.com")
				if rr.Code != http.StatusTeapot || !reached {
					t.Fatalf("known0 hit #%d at cap: code=%d reached=%v, want 418 and true", hit, rr.Code, reached)
				}
			}

			// Hits 6 and 7 for known0 exceed its own budget: refused with 429 and reported
			// once per window with identifier_digest and no reason, as today.
			for hit := 6; hit <= 7; hit++ {
				rr, reached := post("known0@example.com")
				if rr.Code != http.StatusTooManyRequests || reached {
					t.Fatalf("known0 hit #%d: code=%d reached=%v, want 429 and false", hit, rr.Code, reached)
				}
				if got := rr.Header().Get("Retry-After"); got != "300" {
					t.Errorf("known0 hit #%d Retry-After = %q, want 300", hit, got)
				}
			}

			auditLog.mu.Lock()
			events = append([]auditEvent(nil), auditLog.events...)
			auditLog.mu.Unlock()
			if len(events) != 2 {
				t.Fatalf("got %d total audit events (1 limiter_full + 1 known0), want 2: %v", len(events), events)
			}
			wantPerKeyAudit := map[string]interface{}{
				"limiter":           form.limiter,
				"identifier_digest": known0Digest,
			}
			if !reflect.DeepEqual(events[1].details, wantPerKeyAudit) {
				t.Errorf("known0 audit details = %#v, want %#v", events[1].details, wantPerKeyAudit)
			}

			// Per-key refusals logged without reason, and metric reflects all 12 refusals.
			perKeyWarnings := 0
			wantPerKeyWarn := map[string]any{
				"limiter":    form.limiter,
				"request_id": limiterRequestID,
			}
			for _, rec := range logs.Records() {
				if rec.Message == "rate limit reached" && reflect.DeepEqual(rec.Attrs, wantPerKeyWarn) {
					perKeyWarnings++
				}
			}
			if perKeyWarnings != 2 {
				t.Errorf("got %d per-key rate limit warnings for known0, want 2", perKeyWarnings)
			}

			wantMetricAfter := everyLimiterAtZeroBut(t, reg, map[string]string{
				form.limiter: fmt.Sprintf("%d", floodCount+2),
			})
			if got := refusalCounts(t, reg); !reflect.DeepEqual(got, wantMetricAfter) {
				t.Errorf("refusal counts after known0 = %v, want %v", got, wantMetricAfter)
			}
		})

		t.Run(form.name+" with nil audit logger does not panic at cap", func(t *testing.T) {
			m := newTestMiddleware(nil, false)
			form.setTier(m, capKeys(form.tier(m), 1))

			send := func(email string) int {
				body := url.Values{"email": {email}}.Encode()
				req := limiterRequest(http.MethodPost, form.path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.RemoteAddr = "198.51.100.10:5000"
				rr := httptest.NewRecorder()
				form.wrap(m, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusTeapot)
				})).ServeHTTP(rr, req)
				return rr.Code
			}

			if code := send("known0@example.com"); code != http.StatusTeapot {
				t.Fatalf("fill code = %d, want 418", code)
			}
			if code := send("flood0@example.com"); code != http.StatusTooManyRequests {
				t.Fatalf("cap refusal code = %d, want 429", code)
			}
		})
	}
}
