package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/config"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewServer_RememberBrowserGateIsClosedByDefault proves that normal builds constructed via
// NewServer keep the remembered-browser composition gate closed on both HTTP and HTTPS base URLs,
// denying every live purpose even for saved ceremonies and existing marked sessions while keeping
// authorization ceiling freezing intact (#1172 decisions 1 and 11).
func TestNewServer_RememberBrowserGateIsClosedByDefault(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	settings := &record.Settings{
		RememberBrowserEnabled:           true,
		RememberBrowserLifetimeDays:      30,
		UserSessionIdleTimeoutInSeconds:  3600,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedIn:                     record.KeepSignedInAsk,
		KeepSignedInIdleTimeoutInSeconds: 7 * 86400,
		KeepSignedInMaxLifetimeInSeconds: 30 * 86400,
	}
	client := &record.Client{
		ID:                       10,
		ClientIdentifier:         "app-client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	user := &record.User{
		ID:                  42,
		Enabled:             true,
		Subject:             "user-sub-42",
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("sealed-totp"),
		AuthStateGeneration: 5,
		OTPConfigGeneration: 3,
	}

	for _, tc := range []struct {
		name           string
		baseURL        string
		wantSecure     bool
		wantCeiling    int
		wantCeilReason rememberbrowser.Reason
	}{
		{
			name:           "HTTPS normal build keeps gate closed and retains ceiling",
			baseURL:        "https://auth.example.com",
			wantSecure:     true,
			wantCeiling:    30,
			wantCeilReason: rememberbrowser.ReasonAllowed,
		},
		{
			name:           "HTTP normal build keeps gate closed and freezes zero",
			baseURL:        "http://localhost:9090",
			wantSecure:     false,
			wantCeiling:    0,
			wantCeilReason: rememberbrowser.ReasonInsecureTransport,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := newRoutingDatabase(t)
			cfg := &config.Config{}
			cfg.AuthServer.BaseURL = tc.baseURL
			cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes

			s := NewServer(routing.New(), database, newTestSessionStore(), nil, nil, cfg, testTokenProofs(t))
			policy := s.rememberBrowserPolicy()

			assert.False(t, s.rememberBrowserGate.Enabled(), "NewServer must default to a closed composition gate")
			assert.False(t, policy.Enabled(), "normal build SignInPolicy must have gate closed")
			assert.Equal(t, rememberbrowser.DefaultTrustedInputs(tc.wantSecure), policy.TrustedInputs())

			req := ceremony.Request{
				CeremonyID:     "ceremony-1",
				ClientID:       client.ClientIdentifier,
				RedirectURI:    "https://rp.example/cb",
				ResponseType:   "code",
				ResponseMode:   "query",
				RequestedScope: "openid",
			}
			req.SetTargetACRLevel(record.ACRLevel2Optional)
			ceiling := policy.FreezeMaxDays(settings, client, req)
			assert.Equal(t, tc.wantCeilReason, ceiling.Reason)
			assert.Equal(t, tc.wantCeiling, ceiling.LifetimeDays)

			// Even with a saved positive ceiling on a fresh password ceremony or an existing
			// marked session, a closed gate denies every live purpose.
			savedReq := req
			savedReq.RememberBrowserMaxDays = 30
			offerAC := ceremony.NewAuthContext(savedReq)
			offerAC.RecordPasswordVerified(user, now.Add(-2*time.Minute), nil)
			offerAC.AuthState = ceremony.AuthStateLevel2OTP

			markedSession := &record.UserSession{
				ID:                  77,
				SessionIdentifier:   "marked-sess",
				UserID:              user.ID,
				Started:             now.Add(-time.Hour),
				LastAccessed:        now.Add(-5 * time.Minute),
				AuthTime:            now.Add(-time.Hour),
				PasswordAuthTime:    now.Add(-time.Hour),
				ACRLevel:            record.ACRLevel2Optional,
				AuthMethods:         oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
				AuthStateGeneration: user.AuthStateGeneration,
				OTPConfigGeneration: user.OTPConfigGeneration,
			}
			reuseAC := ceremony.NewAuthContext(savedReq)
			reuseAC.AdoptSession(markedSession)
			reuseAC.AuthState = ceremony.AuthStateLevel1ExistingSession

			for _, in := range []rememberbrowser.EvaluationInput{
				{
					Purpose:     rememberbrowser.PurposeOffer,
					Now:         now,
					Settings:    settings,
					Client:      client,
					AuthContext: offerAC,
					User:        user,
				},
				{
					Purpose:                rememberbrowser.PurposeCreate,
					Now:                    now,
					Settings:               settings,
					Client:                 client,
					AuthContext:            offerAC,
					User:                   user,
					OptIn:                  true,
					SecondFactorProof:      rememberbrowser.SecondFactorProofEnrolledTOTP,
					SecondFactorVerifiedAt: now.Add(-time.Minute),
				},
				{
					Purpose:     rememberbrowser.PurposeReuse,
					Now:         now,
					Settings:    settings,
					Client:      client,
					AuthContext: reuseAC,
					User:        user,
					Session:     markedSession,
					Entry: rememberbrowser.EntryEvidence{
						Present:               true,
						Valid:                 true,
						UserID:                user.ID,
						MatchesSessionBinding: true,
					},
				},
			} {
				got := policy.Evaluate(in)
				assert.Equal(t, rememberbrowser.Decision{
					Allowed:      false,
					Reason:       rememberbrowser.ReasonGateClosed,
					LifetimeDays: 0,
				}, got, "closed server gate must deny %s", in.Purpose)
			}
		})
	}
}

// TestNewTestHandler_WiresRequestedRememberBrowserGate checks that the test-only handler builder
// mounts the full production route table and middleware chain with the caller-selected gate and
// drains background work cleanly (#1172 decision 1).
func TestNewTestHandler_WiresRequestedRememberBrowserGate(t *testing.T) {
	for _, tc := range []struct {
		name string
		gate rememberbrowser.Gate
	}{
		{"closed gate", rememberbrowser.ClosedGate()},
		{"enabled gate", rememberbrowser.EnabledGate()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := newRoutingDatabase(t)
			cfg := &config.Config{}
			cfg.AuthServer.BaseURL = "https://auth.example.com"
			cfg.AuthServer.ProfilePictureMaxSizeBytes = testProfilePictureMaxSizeBytes

			handler, stop := NewTestHandler(database, newTestSessionStore(), nil, cfg, testTokenProofs(t), tc.gate)
			require.NotNil(t, handler)
			require.NotNil(t, stop)
			defer func() { assert.True(t, stop()) }()

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/health", nil))
			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, "healthy", rr.Body.String())
			assert.Equal(t, "max-age=31536000; includeSubDomains", rr.Header().Get("Strict-Transport-Security"),
				"HTTPS test handler must mount the real security-headers middleware")
		})
	}
}
