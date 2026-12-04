package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
)

// otpTestAESKey is a fixed 32-byte AES key used to exercise the encrypted OTP
// secret paths (issue #82). It is testDataCipher's key, so values encrypted with it decrypt
// through the cipher every handler in this package is given.
var otpTestAESKey = []byte("0123456789abcdef0123456789abcdef")

func encryptOTPForTest(t *testing.T, secret string) []byte {
	t.Helper()
	enc, err := encryption.EncryptText(secret, otpTestAESKey)
	if err != nil {
		t.Fatalf("encryptOTPForTest: %v", err)
	}
	return enc
}

// otpEnrolTx is an opaque non-nil transaction, the counterpart of apihandlers' otpDisableTx. The
// enrollment cases register every write against this exact handle, so a write that slipped back to
// the pool would arrive carrying a nil tx and fail as an unexpected call. That is the assertion;
// nothing about *sql.Tx itself is exercised (#242 decision 2).
var otpEnrolTx = &sql.Tx{}

// otpTestKeyURL is the otpauth:// URL for a secret, the form the ceremony carries since the
// seed and its QR code collapsed into one field. The handler parses what it holds and derives
// both from it, so a case cannot stand a placeholder here the way it could when the two were
// stored verbatim (#247).
func otpTestKeyURL(secret string) string {
	return "otpauth://totp/TestApp:test@example.com" +
		"?algorithm=SHA1&digits=6&issuer=TestApp&period=30&secret=" + secret
}

// otpTestMintedSecret is a secret in the server's own shape: minted by the production generator
// and read back off the key URL it writes, as an enrolment derives it. The codes a case sends for
// it come from otptest, a second implementation, so the verifier the handler calls is checked
// against an answer it did not compute (#646 decision 2).
func otpTestMintedSecret(t *testing.T) string {
	t.Helper()
	keyURL, err := otp.NewKeyGenerator().GenerateKeyURL("test@test.com", "TestApp")
	require.NoError(t, err)
	secret, err := otp.SecretFromKeyURL(keyURL)
	require.NoError(t, err)
	return secret
}

// otpTestRenderedQR is the QR code the handler will draw for a key URL. Computed with the same
// function the handler calls rather than pinned to a literal: what the cases below are about is
// that the image on the page comes from the key the ceremony holds, not what a PNG encoder emits.
func otpTestRenderedQR(t *testing.T, keyURL string) string {
	t.Helper()
	image, err := otp.RenderQRCodeImage(keyURL)
	if err != nil {
		t.Fatalf("otpTestRenderedQR: %v", err)
	}
	return image
}

func TestHandleAuthOTPGet(t *testing.T) {
	t.Run("Error when getting GetAuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		otpSecretGenerator := handlersmocks.NewOTPSecretGenerator(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			otpSecretGenerator: otpSecretGenerator,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/otp?ceremony="+testCeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		expectedError := &oauth.ErrorDetail{}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(nil, expectedError)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, expectedError)
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Unexpected AuthState", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		otpSecretGenerator := handlersmocks.NewOTPSecretGenerator(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			otpSecretGenerator: otpSecretGenerator,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/otp?ceremony="+testCeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			CeremonyID: testCeremonyID,
			AuthState:  ceremony.AuthStateReadyToIssueCode,
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		expectAuthStateMismatch(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("OTP enabled user", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		otpSecretGenerator := handlersmocks.NewOTPSecretGenerator(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			otpSecretGenerator: otpSecretGenerator,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/otp?ceremony="+testCeremonyID, nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		// The stale pair is what this case is about as much as the render is: a ceremony that
		// reached /auth/otp before the user enrolled somewhere else carries a seed that is now
		// dead, and HandleAuthOTPPost picks its error template by whether one is present.
		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			OTPKeyURL:           otpTestKeyURL("STALESECRETSTALE"),
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.OTPKeyURL == ""
		})).Return(nil)

		user := &record.User{
			ID:         1,
			Enabled:    true,
			OTPEnabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		pageRenderer.On("RenderTemplate",
			mock.Anything,
			mock.Anything,
			"/layouts/auth_layout.html",
			"/auth_otp.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				if len(bind) != 8 {
					return false
				}
				if err, ok := bind["error"]; !ok || err != nil {
					return false
				}
				// The rendered form has to name THIS ceremony, or every submission of it is
				// refused by HandleAuthOTPPost (#79 seam 4).
				if bind["ceremonyId"] != testCeremonyID {
					return false
				}
				if _, ok := bind["layoutShowClientSection"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientName"]; !ok {
					return false
				}
				if _, ok := bind["layoutHasClientLogo"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientLogoUrl"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientDescription"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientWebsiteUrl"]; !ok {
					return false
				}
				return true
			}),
		).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)

		assert.Empty(t, authContext.OTPKeyURL)
	})

	t.Run("OTP not enabled user", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		otpSecretGenerator := handlersmocks.NewOTPSecretGenerator(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			otpSecretGenerator: otpSecretGenerator,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/otp?ceremony="+testCeremonyID, nil)
		rr := httptest.NewRecorder()

		settings := &record.Settings{
			AppName: "TestApp",
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", req).Return(authContext, nil)
		// A real key URL, because the handler parses what the generator returns: the page's
		// secret and QR code are both derived from it (#247).
		generatedKeyURL := otpTestKeyURL("JBSWY3DPEHPK3PXP")
		wantImage := otpTestRenderedQR(t, generatedKeyURL)

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.OTPKeyURL == generatedKeyURL
		})).Return(nil)

		user := &record.User{
			ID:         1,
			Enabled:    true,
			OTPEnabled: false,
			Email:      "test@example.com",
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		otpSecretGenerator.On("GenerateKeyURL", "test@example.com", "TestApp").Return(generatedKeyURL, nil)

		pageRenderer.On("RenderTemplate",
			mock.Anything,
			mock.Anything,
			"/layouts/auth_layout.html",
			"/auth_otp_enrollment.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				if len(bind) != 10 {
					return false
				}
				if err, ok := bind["error"]; !ok || err != nil {
					return false
				}
				// The enrollment form is bound too: it is a form in the ceremony like any other,
				// and a user enrolling is the one case where nothing else guards the submission.
				if bind["ceremonyId"] != testCeremonyID {
					return false
				}
				if base64Image, ok := bind["base64Image"]; !ok || base64Image != wantImage {
					return false
				}
				if secretKey, ok := bind["secretKey"]; !ok || secretKey != "JBSWY3DPEHPK3PXP" {
					return false
				}
				if _, ok := bind["layoutShowClientSection"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientName"]; !ok {
					return false
				}
				if _, ok := bind["layoutHasClientLogo"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientLogoUrl"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientDescription"]; !ok {
					return false
				}
				if _, ok := bind["layoutClientWebsiteUrl"]; !ok {
					return false
				}
				return true
			}),
		).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		otpSecretGenerator.AssertExpectations(t)

		// The generated key is left on the ceremony, which is what the next GET reads to
		// render the same QR code rather than a fresh one (#242 part 3).
		assert.Equal(t, generatedKeyURL, authContext.OTPKeyURL)
	})

	// The reload. Nothing else in this file pins it, and it is the whole of part 3: with a seed
	// already on the ceremony the generator must not run, because the user has scanned the QR
	// code drawn from the one that is there. otpSecretGenerator carries NO expectation, so a
	// handler that regenerates fails on an unexpected call rather than on an assertion this
	// case could have forgotten to make.
	t.Run("OTP not enabled user, reload renders the secret already on the ceremony", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		otpSecretGenerator := handlersmocks.NewOTPSecretGenerator(t)

		auditLogger := handlersmocks.NewAuditLogger(t)
		handler := buildAuthOTPGet(authOTPGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			otpSecretGenerator: otpSecretGenerator,
			auditLogger:        auditLogger,
		})

		req, _ := http.NewRequest("GET", "/auth/otp?ceremony="+testCeremonyID, nil)
		rr := httptest.NewRecorder()

		settings := &record.Settings{
			AppName: "TestApp",
		}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		firstRenderKeyURL := otpTestKeyURL("FIRSTRENDERSECRET")
		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			OTPKeyURL:           firstRenderKeyURL,
		}
		ceremonyStore.On("GetAuthContext", req).Return(authContext, nil)
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.OTPKeyURL == firstRenderKeyURL
		})).Return(nil)

		user := &record.User{
			ID:         1,
			Enabled:    true,
			OTPEnabled: false,
			Email:      "test@example.com",
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		pageRenderer.On("RenderTemplate",
			mock.Anything,
			mock.Anything,
			"/layouts/auth_layout.html",
			"/auth_otp_enrollment.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["secretKey"] == "FIRSTRENDERSECRET" &&
					bind["base64Image"] == otpTestRenderedQR(t, firstRenderKeyURL)
			}),
		).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		otpSecretGenerator.AssertExpectations(t)

		assert.Equal(t, firstRenderKeyURL, authContext.OTPKeyURL)
	})
}

func TestHandleAuthOTPPost(t *testing.T) {
	t.Run("Error when getting AuthContext", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the gate below is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		expectedError := errors.New("auth context error")
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(nil, expectedError)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == expectedError.Error()
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	// A missing auth context is what someone with an absent or expired session
	// cookie hits, and it is the branch the OTP rate limiter now hands through to
	// rather than answering itself (#114). It must redirect, not error.
	t.Run("No auth context redirects to the profile URL", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the gate below is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(nil, ceremony.ErrNoAuthContext)

		// No InternalServerError expectation is set, so the mock fails this subtest
		// if the handler takes the other branch. Location is asserted against the
		// literal rather than profileURL(), which would move with the function it
		// is meant to check; profileURL is pinned by TestProfileURL. The literal is the
		// admin console base URL the handler was handed, so a handler reading it from
		// anywhere else fails here (#434).
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, "https://admin.test/account/profile", rr.Header().Get("Location"))
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Unexpected AuthState", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the gate below is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:  ceremony.AuthStateReadyToIssueCode,
			CeremonyID: testCeremonyID,
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		expectAuthStateMismatch(t, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	// An OTP prompt left open in another tab, submitted after a second /auth/authorize replaced the
	// ceremony it was rendered for. Every one of these is the mismatch page at 400.
	//
	// The database mock is given NO expectations, which is the assertion that carries this
	// case: the check sits above GetUserByID and therefore above otp.MatchStep and
	// TryConsumeUserOTPStep. A stale submission that reached the claim would burn
	// a step of a passcode the ceremony the user is actually on still needs, so a forgotten tab
	// could make a correct code stop working (#79 decision 5, #111 decision 3).
	t.Run("Stale ceremony", func(t *testing.T) {
		staleCases := []struct {
			name string
			// stored is the id the browser's current auth context holds.
			stored string
			// submitted is what the stale page posts; the empty string means the field is absent.
			submitted string
			// inQuery puts submitted in the URL query instead of the body.
			inQuery   bool
			authState ceremony.AuthState
		}{
			{
				// The defect's own shape: the OTP prompt of the request that was replaced.
				name: "a different ceremony's id", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateLevel2OTP,
			},
			{
				// A hand-built body, or a template that lost the hidden input.
				name: "no ceremony field at all", stored: testCeremonyID,
				submitted: "", authState: ceremony.AuthStateLevel2OTP,
			},
			{
				// The upgrade case: an auth context written before this change carries no id, so
				// the ceremony is refused once and the user starts again.
				name: "an auth context from before the ceremony id existed", stored: "",
				submitted: "", authState: ceremony.AuthStateLevel2OTP,
			},
			{
				// The check runs before the AuthState check, so the replaced ceremony's state
				// produces the 400 mismatch page rather than a 500 naming an internal invariant.
				name: "a replaced ceremony that has moved on", stored: testCeremonyID,
				submitted: "another-ceremony-0123456789abcde",
				authState: ceremony.AuthStateRequiresConsent,
			},
			{
				// The id has to come from the body. Both templates this handler serves post to
				// action="", so reading it with r.FormValue would let /auth/otp?ceremonyId=...
				// supply an id the submission never carried, and a page rendered for no ceremony
				// at all would pass the gate (#79).
				name: "the current id in the query alone", stored: testCeremonyID,
				submitted: testCeremonyID, inQuery: true,
				authState: ceremony.AuthStateLevel2OTP,
			},
		}

		for _, tc := range staleCases {
			t.Run(tc.name, func(t *testing.T) {
				pageRenderer := handlersmocks.NewPageRenderer(t)
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				buildHandler := func(ceremonyStore CeremonyStore) http.Handler {
					return buildAuthOTPPost(authOTPPostDeps{
						pageRenderer:  pageRenderer,
						ceremonyStore: ceremonyStore,
						database:      database,
						auditLogger:   auditLogger,
					})
				}

				form := url.Values{}
				form.Add("otp", "123456")
				target := "/auth/otp"
				if tc.submitted != "" {
					if tc.inQuery {
						target += "?" + url.Values{ceremony.IDField: {tc.submitted}}.Encode()
					} else {
						form.Add(ceremony.IDField, tc.submitted)
					}
				}
				req, _ := http.NewRequest("POST", target, strings.NewReader(form.Encode()))
				req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()

				authContext := &ceremony.AuthContext{
					AuthState:  tc.authState,
					CeremonyID: tc.stored,
					UserID:     1,
					ClientID:   "test-client",
				}
				ceremonyStore, cookies := holdingCeremony(t, authContext)
				req = withCookies(req, cookies)
				expectCeremonyMismatchOf(t, pageRenderer, auditLogger, rr, req, authContext)

				buildHandler(ceremonyStore).ServeHTTP(rr, req)

				// Nothing was saved and nowhere was redirected to: the auth context is untouched,
				// so the ceremony the user is actually on is still theirs to finish.
				assert.Empty(t, rr.Header().Get("Location"))

				pageRenderer.AssertExpectations(t)
				assertStillHeld(t, ceremonyStore, cookies, authContext)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("User not found", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the gate below is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(nil, nil)

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return err.Error() == "user not found"
		})).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	t.Run("User disabled", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the gate below is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			State:               otpProofState,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:      1,
			Enabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
		database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, int64(10)).
			Return([]record.RedirectURI{{URI: otpProofRedirect}}, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return()
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		handler.ServeHTTP(rr, req)

		assertAccessDeniedDisabledRedirect(t, rr, http.StatusSeeOther)
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Empty OTP code", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		// The ceremony matches, so the gate below is what answers. Without an id in the body the
		// submission would be refused one gate earlier and this case would stop proving anything.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:      1,
			Enabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html", mock.Anything).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// A live passcode, correct for the user's own secret, put in the target's query alone. It
	// must be answered as though no code were submitted at all. r.FormValue would merge the
	// query behind the body and verify it, which is worse than a leak: TryConsumeUserOTPStep
	// would burn the step, so the passcode the user is about to type into the real form would
	// then be refused as a replay. The mock is given no TryConsumeUserOTPStep expectation, so
	// reaching it fails the test on an unexpected call (#202).
	t.Run("OTP code in the query alone", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		// The ceremony id is in the body, so the gate above passes and the credential read is
		// what answers. The passcode is in the query and nowhere else.
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		target := "/auth/otp?" + url.Values{"otp": {otpCode}}.Encode()
		req, _ := http.NewRequest("POST", target, strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:                 1,
			Enabled:            true,
			OTPEnabled:         true,
			OTPSecretEncrypted: encryptOTPForTest(t, otpSecret),
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// The code-required re-render, carrying the ceremony id so the user can retry: the
		// same answer an empty submission gets. No audit entry either, because no credential
		// was checked, which is why auditLogger is given no expectation.
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["ceremonyId"] == testCeremonyID &&
					bind["error"] == "Enter the 6-digit code from your authenticator app."
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		// Nothing was authenticated and nothing was redirected to.
		assert.Empty(t, rr.Header().Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Invalid OTP code for enabled OTP", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		// A refused code against the enrolled authenticator advances the consecutive
		// count (#489).
		expectOTPWriteTransactions(database)
		database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
			Return(false, nil).Once()

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", "123456")
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:                 1,
			Enabled:            true,
			OTPEnabled:         true,
			OTPSecretEncrypted: encryptOTPForTest(t, "test-secret"),
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, mock.Anything).Return()

		// The error re-render is a path no happy-path case sees, and it has to carry the ceremony
		// id: without it a single mistyped code would end the ceremony, because the retry would
		// name no ceremony and be refused (#79 seam 4).
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["ceremonyId"] == testCeremonyID && bind["error"] != nil
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The other template the error path can pick. renderError chooses the enrollment form when the
	// ceremony carries both the image and the secret, which the enrolled case above never does, so
	// this is the only case that observes the ceremony id on that branch (#79 seam 4).
	t.Run("Invalid OTP code while enrolling rerenders the enrollment form", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", "123456")
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		authContext.OTPKeyURL = otpTestKeyURL("test-secret")

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client"}, nil)

		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, mock.Anything).Return()

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html",
			"/auth_otp_enrollment.html", mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["ceremonyId"] == testCeremonyID &&
					bind["secretKey"] == "test-secret" &&
					bind["base64Image"] == otpTestRenderedQR(t, otpTestKeyURL("test-secret"))
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The other arm of the error rerender's template selection, and the only one left now that
	// the seed and its image are one field: a ceremony carrying no key falls back to the
	// verification page, because there is nothing to draw an enrolment page from. Reachable
	// when HandleAuthOTPGet's enrolled arm cleared the key and the authenticator was then
	// removed elsewhere before this submission arrived.
	//
	// It used to be reached by setting a secret and no image, which the two-field condition
	// read as "not enrolling". No GET ever wrote that state, so what the case pinned was an
	// inconsistency rather than a branch (#247).
	t.Run("Invalid OTP code for disabled OTP with no key on the ceremony", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", "123456")
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:         1,
			Enabled:    true,
			OTPEnabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, mock.Anything).Return()

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				// Neither is bound, because neither can be derived from nothing.
				_, hasImage := bind["base64Image"]
				_, hasSecret := bind["secretKey"]
				return !hasImage && !hasSecret
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Successful OTP validation for enabled OTP", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		ctx := reqctx.WithSettings(req.Context(), &record.Settings{})
		ctx = reqctx.WithSessionIdentifier(ctx, otpProofSessionID)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:  ceremony.AuthStateLevel2OTP,
			CeremonyID: testCeremonyID,
			UserID:     1,
			ClientID:   "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sess := &record.UserSession{ID: 7, SessionIdentifier: otpProofSessionID, UserID: 1}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
			Return(sess, nil).Once()
		userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, mock.Anything).
			Return(true).Once()

		user := &record.User{
			ID:                  1,
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  encryptOTPForTest(t, otpSecret),
			OTPConfigGeneration: 3,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// The verification claim, at the generation the user was read with, matched exactly
		// rather than with mock.Anything: it is what binds the claim to the authenticator the
		// passcode was checked against (#111 decision 10, #471 decision 3).
		database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything, int64(3)).
			Return(true, nil)

		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, mock.Anything).Return()

		// An accepted authenticator code replaces the browser session's identifier at once,
		// rather than leaving it to /auth/completed one redirect later. Ordering is asserted
		// as well as occurrence: rotation persists the session's contents as they are, so
		// running it after the save would leave a failure window in which the identifier the
		// browser arrived with names a row already marked authentication_completed, which is
		// what a planted identifier needs (#266 decision 20).
		authContextSaved := false
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once().
			Run(func(mock.Arguments) {
				assert.False(t, authContextSaved,
					"rotation must run before the auth context recording the OTP is saved")
			})

		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateAuthenticationCompleted &&
				ac.AuthMethods == oidc.AuthMethodOTP.String() &&
				ac.AuthenticatedAt != nil && !ac.AuthenticatedAt.IsZero() &&
				// OTP is level 2 and must not claim level 1: a ceremony can reach here by
				// reusing a session rather than by entering a password, so setting this
				// would let it recreate a session that was just ended (#129 decision 15).
				!ac.Level1AuthCompleted
		})).Return(nil).Run(func(mock.Arguments) { authContextSaved = true })

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/completed?ceremony="+testCeremonyID, rr.Header().Get("Location"))
		assert.True(t, authContextSaved, "the ceremony must still record that the code was accepted")
		// An accepted code shows no form, so it reads neither the client nor its logo.
		database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "ClientHasLogo", mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("a ceremony replaced before the save answers no longer active", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(&ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(&record.User{
			ID:                  1,
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  encryptOTPForTest(t, otpSecret),
			OTPConfigGeneration: 3,
		}, nil)
		database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything, int64(3)).
			Return(true, nil)
		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, mock.Anything).Return().Once()
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
		expectStepSaveReplaced(t, ceremonyStore, pageRenderer, rr, req)

		handler.ServeHTTP(rr, req)

		assertAnsweredNoLongerActive(t, rr)
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Successful OTP validation for disabled OTP (enrollment)", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		ctx := reqctx.WithSettings(req.Context(), &record.Settings{})
		ctx = reqctx.WithSessionIdentifier(ctx, otpProofSessionID)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:  ceremony.AuthStateLevel2OTP,
			CeremonyID: testCeremonyID,
			UserID:     1,
			ClientID:   "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		sess := &record.UserSession{ID: 7, SessionIdentifier: otpProofSessionID, UserID: 1}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, otpProofSessionID).
			Return(sess, nil).Once()
		userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, mock.Anything).
			Return(true).Once()

		authContext.OTPKeyURL = otpTestKeyURL(otpSecret)

		user := &record.User{
			ID:         1,
			Enabled:    true,
			OTPEnabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// false, because enrollment claims before the enable write and otp_enabled is
		// still off at that point (#111 decision 10). Matched exactly for the reason the
		// verification subtest above matches true.
		database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(true, nil)

		// The enable write and the counter advance commit together, so there is no state in
		// which the authenticator is on and no session knows (#242 decision 2). Registered
		// against this exact handle, so a write that slipped back to the pool would arrive
		// carrying a nil tx and fail as an unexpected call.
		var calls []string
		datamocks.ExpectRunInTransaction(database, otpEnrolTx, func(edge string) { calls = append(calls, edge) })
		// A compare-and-set expecting OTP off at the generation this request read, 0 here (#471
		// decision 2).
		database.On("TryEstablishUserOTP", mock.Anything, otpEnrolTx, int64(1), int64(0),
			mock.MatchedBy(func(secretEncrypted []byte) bool {
				// The secret must be stored encrypted. There is no plaintext column any more:
				// migration 000048 dropped users.otp_secret (#98).
				if len(secretEncrypted) == 0 {
					return false
				}
				decrypted, err := testDataCipher.Decrypt(secretEncrypted)
				return err == nil && decrypted == otpSecret
			})).Return(true, nil).
			Run(func(mock.Arguments) { calls = append(calls, "establish") }).Once()
		database.On("IncrementUserOTPConfigGeneration", mock.Anything, otpEnrolTx, int64(1)).Return(int64(6), nil).
			Run(func(mock.Arguments) { calls = append(calls, "increment") }).Once()
		database.On("ClearPendingOTPEnrollment", mock.Anything, otpEnrolTx, int64(1)).Return(nil).
			Run(func(mock.Arguments) { calls = append(calls, "clear") }).Once()
		// The rebind's clear, in the enrolment's own transaction (#489).
		database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpEnrolTx, int64(1)).Return(nil).Once()
		// Password-grant refresh tokens revoked in the same transaction (#949 decision 5).
		database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpEnrolTx, int64(1)).
			Return([]*record.RefreshToken(nil), nil).Run(func(mock.Arguments) { calls = append(calls, "revoke-password-grants") }).Once()
		// The new authenticator's recovery codes, in the same transaction: the sign-in setup
		// creates a set as the account page does (#257 decision 1).
		var storedHashes []string
		database.On("ReplaceUserRecoveryCodes", mock.Anything, otpEnrolTx, int64(1),
			mock.MatchedBy(func(hashes []string) bool { return len(hashes) == 10 })).Return(nil).
			Run(func(args mock.Arguments) {
				calls = append(calls, "recovery-codes")
				storedHashes = args.Get(3).([]string)
			}).Once()
		// The row the enrolment holds, read in its transaction for the set-up notice (#724).
		database.On("GetUserByIDForUpdate", mock.Anything, otpEnrolTx, int64(1)).
			Return(&record.User{ID: 1, OTPEnabled: true}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return()
		// The set is audited beside the enable, naming the user and nothing of the codes.
		auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, map[string]interface{}{
			"user_id": int64(1),
		}).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, mock.Anything).Return()

		// Rotation joins the ordering this case already tracks, which is what makes the
		// sequence readable in one assertion: the enrolment commits, THEN the identifier is
		// replaced, THEN the acceptance is recorded (#266 decision 20).
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once().
			Run(func(mock.Arguments) { calls = append(calls, "rotate") })

		var savedRecoveryCodes []string
		ceremonyStore.On("SaveAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			savedRecoveryCodes = append([]string(nil), ac.RecoveryCodes...)
			// The set the new authenticator came with waits on the ceremony for the page that shows
			// it, the step after this one (#257 decision 14); /auth/completed comes after that.
			return ac.AuthState == ceremony.AuthStateLevel2RecoveryCodes &&
				ac.AuthMethods == oidc.AuthMethodOTP.String() &&
				ac.AuthenticatedAt != nil && !ac.AuthenticatedAt.IsZero() &&
				// The value the increment returned, not the pre-enrollment value /auth/level2
				// captured. This ceremony answered the level 2 question by MOVING the counter,
				// so promoting the older value at /auth/completed would leave the session it is
				// about to create owing another prompt at once (#242).
				ac.OTPConfigGeneration != nil && *ac.OTPConfigGeneration == 6 &&
				// The enrolment key is spent: it has just proved the user holds the
				// authenticator and nothing downstream reads it, so carrying it through
				// /auth/completed, /auth/consent and /auth/issue, and leaving it in the
				// cookie of a ceremony abandoned here, is a credential outliving its
				// purpose. Asserted on the value SAVED rather than on the field afterwards,
				// because what the cookie receives is the whole claim (#247).
				ac.OTPKeyURL == "" &&
				// OTP is level 2 and must not claim level 1: a ceremony can reach here by
				// reusing a session rather than by entering a password, so setting this
				// would let it recreate a session that was just ended (#129 decision 15).
				!ac.Level1AuthCompleted
		})).Return(nil).Run(func(mock.Arguments) { calls = append(calls, "save") })

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, testBaseURL+"/auth/recovery-codes?ceremony="+testCeremonyID, rr.Header().Get("Location"))

		// The codes the ceremony holds are the ones whose hashes were stored, one for one: the set
		// the page shows is the set that signs in.
		if assert.Len(t, savedRecoveryCodes, 10) {
			shownHashes := make([]string, 0, len(savedRecoveryCodes))
			for _, code := range savedRecoveryCodes {
				assert.Regexp(t, `^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){5}$`, code)
				shownHashes = append(shownHashes, recoveryCodeHashForTest(strings.ReplaceAll(code, "-", "")))
			}
			assert.ElementsMatch(t, storedHashes, shownHashes)
		}

		assert.Equal(t, []string{"begin", "establish", "increment", "clear", "recovery-codes", "revoke-password-grants", "commit", "rotate", "save"}, calls,
			"the enable write, the counter advance and the pending-enrolment clear belong inside "+
				"one transaction, commit last. The clear is handed otpEnrolTx rather than nil: on "+
				"a nil transaction it would commit on its own, and a rolled back enrolment would "+
				"discard a pending seed the account API still owes the user (#247). The identifier "+
				"is then replaced BEFORE the acceptance is saved, so a failure between the two "+
				"cannot leave a planted identifier naming an authentication_completed row "+
				"(#266 decision 20)")

		assert.Empty(t, authContext.OTPKeyURL,
			"a successful enrolment must leave no copy of the key on the ceremony")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Error updating user during OTP enrollment", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		authContext.OTPKeyURL = otpTestKeyURL(otpSecret)

		user := &record.User{
			ID:         1,
			Enabled:    true,
			OTPEnabled: false,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// The claim succeeds and the enable write then fails, which is the ordering §4
		// asks for: a burned code and a retry beats OTP left enabled on a refused request.
		database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(true, nil)

		updateError := errors.New("failed to update user")
		stub := datamocks.ExpectRunInTransaction(database, otpEnrolTx)
		database.On("TryEstablishUserOTP", mock.Anything, otpEnrolTx, int64(1), int64(0), mock.Anything).
			Return(false, updateError).Once()

		pageRenderer.On("InternalServerError", rr, req, updateError).Return()

		handler.ServeHTTP(rr, req)

		// Neither is registered, so reaching either would already fail. Saying so explicitly is
		// the point: a failed enable rolls back whole, and the counter must not move for an
		// authenticator that was never established.
		database.AssertNotCalled(t, "IncrementUserOTPConfigGeneration", mock.Anything, mock.Anything, mock.Anything)
		require.ErrorIs(t, stub.BodyErr, updateError, "the body hands its error to the helper, which rolls back")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The other half of the transaction: the enable write lands and the counter advance fails.
	// Committing here would leave the authenticator on with every session's snapshot still
	// matching, so they would all keep asserting acr level2_optional with amr ["pwd"] for a user
	// who now has an authenticator. That is precisely the state the re-prompt exists to prevent,
	// and the caller cannot recover from it: a retry is refused with OTP_ALREADY_ENABLED
	// (#242 decision 2).
	t.Run("Counter advance failure rolls the enrollment back", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		authContext.OTPKeyURL = otpTestKeyURL(otpSecret)

		user := &record.User{ID: 1, Enabled: true, OTPEnabled: false}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(true, nil)

		incrementError := errors.New("the database is unwell")
		stub := datamocks.ExpectRunInTransaction(database, otpEnrolTx)
		database.On("TryEstablishUserOTP", mock.Anything, otpEnrolTx, int64(1), int64(0), mock.Anything).
			Return(true, nil).Once()
		database.On("IncrementUserOTPConfigGeneration", mock.Anything, otpEnrolTx, int64(1)).
			Return(int64(0), incrementError).Once()

		// The clear sits after the increment inside the transaction, so a failed increment must
		// stop before it. Asserted below rather than stubbed here.

		pageRenderer.On("InternalServerError", rr, req, incrementError).Return()

		handler.ServeHTTP(rr, req)

		require.ErrorIs(t, stub.BodyErr, incrementError, "the body hands its error to the helper, which rolls back")
		database.AssertNotCalled(t, "ClearPendingOTPEnrollment", mock.Anything, mock.Anything, mock.Anything)
		// Nothing is audited as an enrollment that did not happen, and the ceremony does not
		// advance: no auth method is added and no context is saved.
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
	})

	// The two subtests below are deliberately thin: seam 1 owns the matcher table and seam 2
	// owns the claim table, so all this layer has to show is that the handler consults the
	// claim and translates its two answers correctly (#111 seam 5).
	t.Run("Replayed OTP code is refused for enabled OTP", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:                  1,
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  encryptOTPForTest(t, otpSecret),
			OTPConfigGeneration: 3,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// The code validates against the secret, so the matcher accepts it; the claim is
		// what refuses it. That is the whole point of the case: without the claim this is
		// an ordinary successful authentication.
		expectedStep := time.Now().UTC().Unix() / otp.StepSeconds
		database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything, int64(3)).
			Return(false, nil)
		// A refused code against the enrolled authenticator advances the consecutive
		// count, a replay as much as a wrong code, against the authenticator the code was
		// checked against (#489).
		expectOTPWriteTransactions(database)
		database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, mock.Anything, int64(1), int64(3)).
			Return(false, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventOTPCodeReplayDetected,
			mock.MatchedBy(func(payload map[string]interface{}) bool {
				step, ok := payload["step"].(int64)
				if !ok {
					return false
				}
				// The submitted code is generated at the same instant, so its step is the
				// current one; allow the neighbours in case the clock crosses a period
				// boundary mid-test. Never the code itself.
				if step < expectedStep-1 || step > expectedStep+1 {
					return false
				}
				_, hasCode := payload["otp"]
				return payload["user_id"] == int64(1) && !hasCode
			})).Return()
		// Emitted alongside, not instead: the replay is additional signal on top of the
		// ordinary failure the caller sees (#111 decision 5).
		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, mock.Anything).Return()

		// A replay must be indistinguishable from a wrong code, so it renders the same
		// message the wrong-code branch renders, computed here the way the handler does.
		expectedError := i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil).Localize(req.Context())
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", "/auth_otp.html",
			mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["error"] == expectedError
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The enrolling arm of the same refusal. #387's three-arm table has three columns —
	// browser enrolled, browser enrolling, account API enable — and this is the one nothing
	// pinned: TestHandleAccountOTPPut_Enable_ReplayIsRefused holds the API's column, where
	// no failure event is raised at all, and the case above holds the enrolled one. The
	// difference is the whole reason the extracted verify reports an outcome and leaves the
	// audit set to its caller.
	t.Run("Replayed OTP code is refused while enrolling", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		// The seed is on the ceremony rather than on the user row, which is what makes this
		// the enrolling arm: the user has no authenticator yet.
		keyURL := otpTestKeyURL(otpSecret)
		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			OTPKeyURL:           keyURL,
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false}, nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client"}, nil)

		// The enrolment claim on this arm, for the reason #111 decision 10 gives:
		// enrollment establishes the authenticator rather than asserting it. The code
		// matches the seed, so the claim is what refuses the submission.
		expectedStep := time.Now().UTC().Unix() / otp.StepSeconds
		database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(false, nil)

		auditLogger.On("Log", mock.Anything, audit.EventOTPCodeReplayDetected,
			mock.MatchedBy(func(payload map[string]interface{}) bool {
				step, ok := payload["step"].(int64)
				if !ok {
					return false
				}
				// Same tolerance as the enrolled case: the code is generated at this
				// instant, so its step is the current one, and the neighbours are allowed
				// in case the clock crosses a period boundary mid-test. Never the code.
				if step < expectedStep-1 || step > expectedStep+1 {
					return false
				}
				_, hasCode := payload["otp"]
				return payload["user_id"] == int64(1) && !hasCode
			})).Return()
		auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, mock.Anything).Return()

		// Refused exactly as a wrong enrollment code is, back to the enrollment page with
		// the same secret and QR code, so the user can retype from the authenticator they
		// have already scanned.
		expectedError := i18n.NewLocalizedError(i18n.ErrCodeOTPIncorrectCode, nil).Localize(req.Context())
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html",
			"/auth_otp_enrollment.html", mock.MatchedBy(func(bind map[string]interface{}) bool {
				return bind["error"] == expectedError &&
					bind["ceremonyId"] == testCeremonyID &&
					bind["secretKey"] == otpSecret &&
					bind["base64Image"] == otpTestRenderedQR(t, keyURL)
			})).Return(nil)

		handler.ServeHTTP(rr, req)

		// Nothing is written and no transaction opens, so the authenticator is not
		// established and neither success event can be raised.
		database.AssertNotCalled(t, "TryEstablishUserOTP",
			mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventEnabledOTP, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventAuthSuccessOTP, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Error consuming the OTP step", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:                  1,
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  encryptOTPForTest(t, otpSecret),
			OTPConfigGeneration: 3,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		// A database fault must surface as a 500 rather than being collapsed into either
		// answer: "not consumed" would refuse valid codes for the duration of the fault,
		// and "consumed" would accept replays through it.
		consumeError := errors.New("failed to consume the OTP step")
		database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything, int64(3)).
			Return(false, consumeError)

		pageRenderer.On("InternalServerError", rr, req, consumeError).Return()

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("User account is disabled", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)

		otpCode := otptest.Code(t, otpSecret, time.Now())

		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otpCode)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			RedirectURI:         otpProofRedirect,
			ResponseType:        "code",
			ResponseMode:        "query",
			State:               otpProofState,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

		user := &record.User{
			ID:         1,
			Enabled:    false,
			OTPEnabled: true,
		}
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)

		client := &record.Client{
			ID:               10,
			ClientIdentifier: "test-client",
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
		database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, int64(10)).
			Return([]record.RedirectURI{{URI: otpProofRedirect}}, nil)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(1),
		}).Return()
		ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil)

		handler.ServeHTTP(rr, req)

		assertAccessDeniedDisabledRedirect(t, rr, http.StatusSeeOther)
		database.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// TestHandleAuthOTPPost_ALostEnrolmentEndsTheSignIn is the browser half of #471 decision 2 and
// #144's enrolment half. The passcode matched the seed this ceremony rendered, and the establish
// then found the account's authenticator no longer as this request read it: another enrolment, or
// an enable and a disable, landed in between. Nothing is stored, so the sign-in cannot claim a
// second factor it never installed. It ends on a page of its own saying so, at 409, in the
// visitor's language: not the enrolment form again, whose QR code is for an authenticator that was
// never stored, and not the "no longer active" page, which says a later sign-in or sign-out ended
// this one. The ceremony is cleared first, so nothing can continue it, and nothing is audited as an
// enable or as a successful second factor.
func TestHandleAuthOTPPost_ALostEnrolmentEndsTheSignIn(t *testing.T) {
	testCases := []struct {
		locale  string
		title   string
		message string
	}{
		{
			locale:  "en",
			title:   "Your two-factor authentication settings changed",
			message: "The two-factor authentication settings of this account changed while you were signing in, so this sign-in cannot continue. Go back to the application you were signing in to and sign in again.",
		},
		{
			locale:  "pt-BR",
			title:   "Suas configurações de dois fatores mudaram",
			message: "As configurações de autenticação de dois fatores desta conta mudaram enquanto você entrava, portanto este acesso não pode continuar. Volte para o aplicativo em que você estava entrando e entre novamente.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.locale, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:  pageRenderer,
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   auditLogger,
			})

			otpSecret := otpTestMintedSecret(t)
			otpCode := otptest.Code(t, otpSecret, time.Now())

			form := url.Values{}
			form.Add(ceremony.IDField, testCeremonyID)
			form.Add("otp", otpCode)
			req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
			req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
			req = req.WithContext(i18n.WithLocale(req.Context(), true, tc.locale))
			rr := httptest.NewRecorder()

			authContext := &ceremony.AuthContext{
				AuthState:           ceremony.AuthStateLevel2OTP,
				Level1AuthCompleted: true,
				PasswordVerifiedAt:  recentPasswordVerifiedAt(),
				CeremonyID:          testCeremonyID,
				UserID:              1,
				ClientID:            "test-client",
				OTPKeyURL:           otpTestKeyURL(otpSecret),
			}
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)

			user := &record.User{ID: 1, Enabled: true, OTPEnabled: false, OTPConfigGeneration: 3}
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
			database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
				Return(true, nil)

			var calls []string
			datamocks.ExpectRunInTransaction(database, otpEnrolTx, func(edge string) { calls = append(calls, edge) })
			// The generation this request read, 3, is what the compare-and-set expects.
			database.On("TryEstablishUserOTP", mock.Anything, otpEnrolTx, int64(1), int64(3), mock.Anything).
				Return(false, nil).Run(func(mock.Arguments) { calls = append(calls, "establish") }).Once()

			ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil).
				Run(func(mock.Arguments) { calls = append(calls, "clear-ceremony") }).Once()
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					return data["_httpStatus"] == http.StatusConflict &&
						data["title"] == tc.title &&
						data["error"] == tc.message
				})).Return(nil).Run(func(mock.Arguments) { calls = append(calls, "render") }).Once()

			handler.ServeHTTP(rr, req)

			assert.Equal(t, []string{"begin", "establish", "commit", "clear-ceremony", "render"}, calls,
				"the ceremony is cleared before the page commits the response, so its Set-Cookie still "+
					"reaches the browser (#141)")
			database.AssertNotCalled(t, "IncrementUserOTPConfigGeneration", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "ClearPendingOTPEnrollment", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
				"/auth_otp_enrollment.html", mock.Anything)
		})
	}
}

// An enrolment form submitted after the user finished setting up an authenticator elsewhere, in
// another tab or on their account page, ends the sign-in on the same page as a lost enrolment.
// Until the review of the ACR and AMR page before 1.7.0 found it, the code was checked against the
// other authenticator, refused as incorrect, and answered with this form's QR code again, whose seed
// could never be stored: a loop no code could leave. The code isn't looked at, no step is spent, and
// nothing is audited.
func TestHandleAuthOTPPost_AnEnrolmentFormAfterAnEnrolmentElsewhereEndsTheSignIn(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	handler := buildAuthOTPPost(authOTPPostDeps{
		pageRenderer:  pageRenderer,
		ceremonyStore: ceremonyStore,
		database:      database,
		auditLogger:   auditLogger,
	})

	otpSecret := otpTestMintedSecret(t)
	otpCode := otptest.Code(t, otpSecret, time.Now())

	form := url.Values{}
	form.Add(ceremony.IDField, testCeremonyID)
	form.Add("otp", otpCode)
	req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
	rr := httptest.NewRecorder()

	ceremonyStore.On("GetAuthContext", mock.Anything).Return(&ceremony.AuthContext{
		AuthState:           ceremony.AuthStateLevel2OTP,
		Level1AuthCompleted: true,
		PasswordVerifiedAt:  recentPasswordVerifiedAt(),
		CeremonyID:          testCeremonyID,
		UserID:              1,
		ClientID:            "test-client",
		OTPKeyURL:           otpTestKeyURL(otpSecret),
	}, nil)
	// The account has an authenticator now, set up after this ceremony rendered its enrolment.
	database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
		Return(&record.User{ID: 1, Enabled: true, OTPEnabled: true, OTPConfigGeneration: 4}, nil)

	ceremonyStore.On("ClearAuthContext", rr, req, testCeremonyID).Return(nil).Once()
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["_httpStatus"] == http.StatusConflict &&
				data["title"] == "Your two-factor authentication settings changed"
		})).Return(nil).Once()

	handler.ServeHTTP(rr, req)

	database.AssertNotCalled(t, "TryConsumeUserOTPStep", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything,
		"/auth_otp_enrollment.html", mock.Anything)
}

// TestHandleAuthOTPPost_SpendsTheLimiterBudgetOnFailuresOnly is seam 2 for the OTP form,
// with the same shape and the same reason as the password one: the handler is driven
// through a real middleware.RateLimiter, because the reservation it converts is placed by
// the limiter and lives in the request context. Called directly, the handler has nothing to
// convert and RecordCredentialFailure is a no-op, so the case would pass while proving
// nothing (#219).
func TestHandleAuthOTPPost_SpendsTheLimiterBudgetOnFailuresOnly(t *testing.T) {
	const budget = 5 // failures per 15 minutes, keyed on the user id

	otpSecret := otpTestMintedSecret(t)

	// newHandler wires one handler and its limiter together, the way routes.go does.
	//
	// enrolled picks which half of the handler runs: the enrolled half verifies the code
	// against the user's stored secret, the enrollment half against the one the ceremony is
	// carrying. consumed is the step claim's answer, and false is a step that has
	// already been spent. The two flags together select one of the four credential-rejection
	// branches, each of which is its own recording call site.
	newHandler := func(t *testing.T, enrolled bool, consumed bool) (http.Handler, *ceremony.AuthContext) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		authContext := &ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
		}
		ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
		ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
		// Only the accepted-code case reaches it, and this table covers both outcomes.
		ceremonyStore.On("RegenerateSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()

		user := &record.User{ID: 1, Enabled: true, OTPEnabled: enrolled, OTPConfigGeneration: 3}
		template := "/auth_otp.html"
		if enrolled {
			user.OTPSecretEncrypted = encryptOTPForTest(t, otpSecret)
		} else {
			// What HandleAuthOTPGet leaves on the ceremony for an enrolling user, and what
			// puts the handler on its enrollment branch: the secret it verifies against comes
			// from the auth context rather than from the user row.
			authContext.OTPKeyURL = otpTestKeyURL(otpSecret)
			template = "/auth_otp_enrollment.html"
		}

		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
		// Only a refusal reads it, for the form it shows again; this table covers both outcomes.
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
			Return(&record.Client{ClientIdentifier: "test-client"}, nil).Maybe()
		// The claim follows enrolled: the enrolled half asserts an authenticator, at the
		// generation read with it, and the enrollment half establishes one (#111 decision 10,
		// #471 decision 3).
		if enrolled {
			database.On("TryConsumeEnrolledUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything,
				user.OTPConfigGeneration).Return(consumed, nil).Maybe()
			// A refused code against the enrolled authenticator advances the consecutive
			// count, a replay as much as a wrong code (#489); the enrollment half below
			// verifies a supplied seed, which counts nothing.
			expectOTPWriteTransactions(database)
			database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, mock.Anything, int64(1),
				user.OTPConfigGeneration).
				Return(false, nil).Maybe()
		} else {
			database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
				Return(consumed, nil).Maybe()
		}
		auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
		pageRenderer.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/auth_layout.html",
			template, mock.Anything).Return(nil).Maybe()

		rateLimiter := newTestRateLimiter(ceremonyStore)
		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			database:           database,
			auditLogger:        auditLogger,
			credentialFailures: rateLimiter,
		})
		return rateLimiter.LimitOTP(handler), authContext
	}

	post := func(handler http.Handler, code string) int {
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", code)
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		req.RemoteAddr = "203.0.113.7:5000"
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	// currentCode is the code an authenticator would be showing right now. The replay cases
	// need a code that matches, since a replay is refused after the match rather than
	// instead of it.
	currentCode := func(t *testing.T) string {
		t.Helper()
		code := otptest.Code(t, otpSecret, time.Now())
		return code
	}

	// wrongCode is six digits this secret refuses at this instant. A literal cannot be
	// assumed wrong: TOTP emits every six-digit value, and MatchStep accepts the previous and
	// the current step and tells the next one apart, so a fixed "000000" is the right answer
	// about three runs in a million and the case then takes the success, replay or clock-ahead
	// path instead of the rejection it claims to drive. Confirmed against the matcher the handler itself
	// uses, which is the only thing that can establish it (#219).
	wrongCode := func(t *testing.T) string {
		t.Helper()
		for _, candidate := range []string{"000000", "111111", "222222"} {
			if _, match := otp.MatchStep(candidate, otpSecret, time.Now().UTC()); match == otp.NoMatch {
				return candidate
			}
		}
		t.Fatal("could not find a six-digit code that the secret refuses")
		return ""
	}

	// Each of the four cases below drives one credential-rejection branch. They are separate
	// call sites, so a mutation deleting any one recording call has to fail exactly one of
	// them; a single case covering "the OTP form charges failures" would leave the other
	// three branches free to stop charging without a test noticing (#219).
	t.Run("wrong codes fill the budget and the next attempt is refused", func(t *testing.T) {
		handler, _ := newHandler(t, true, true)
		for i := 0; i < budget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, wrongCode(t)), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, wrongCode(t)),
			"attempt %d should be refused by the limiter", budget+1)
	})

	t.Run("a replayed code fills the budget", func(t *testing.T) {
		// The code matches and the step is refused as already spent. A replay proves
		// nothing about who is submitting it, so it costs what a wrong code costs.
		handler, _ := newHandler(t, true, false)
		for i := 0; i < budget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, currentCode(t)), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, currentCode(t)),
			"attempt %d should be refused by the limiter", budget+1)
	})

	t.Run("a wrong enrollment code fills the budget", func(t *testing.T) {
		handler, _ := newHandler(t, false, true)
		for i := 0; i < budget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, wrongCode(t)), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, wrongCode(t)),
			"attempt %d should be refused by the limiter", budget+1)
	})

	t.Run("a replayed enrollment code fills the budget", func(t *testing.T) {
		handler, _ := newHandler(t, false, false)
		for i := 0; i < budget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, currentCode(t)), "attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, currentCode(t)),
			"attempt %d should be refused by the limiter", budget+1)
	})

	// Against a stored authenticator, a code from the next step fills the otp budget like any other
	// wrong code (#950). On the setup form during sign-in, where the user holds the key, it still
	// spends nothing (#142).
	t.Run("a code from the next step fills the budget", func(t *testing.T) {
		handler, _ := newHandler(t, true, true)
		for i := 0; i < budget; i++ {
			assert.Equal(t, http.StatusOK, post(handler, otptest.NextStepCode(t, otpSecret)),
				"attempt %d should reach the handler", i+1)
		}
		assert.Equal(t, http.StatusTooManyRequests, post(handler, otptest.NextStepCode(t, otpSecret)),
			"attempt %d should be refused by the limiter", budget+1)
	})

	t.Run("an enrollment code from the next step spends nothing", func(t *testing.T) {
		handler, _ := newHandler(t, false, true)
		for i := 0; i < budget*2; i++ {
			assert.Equal(t, http.StatusOK, post(handler, otptest.NextStepCode(t, otpSecret)),
				"attempt %d should reach the handler", i+1)
		}
	})

	t.Run("a correct code spends nothing", func(t *testing.T) {
		handler, authContext := newHandler(t, true, true)
		// Well past the budget. The same limiter covers enrollment, where a user pointing
		// an authenticator at the form legitimately submits several codes in a row.
		for i := 0; i < budget*3; i++ {
			otpCode := otptest.Code(t, otpSecret, time.Now())
			authContext.AuthState = ceremony.AuthStateLevel2OTP
			assert.Equal(t, http.StatusSeeOther, post(handler, otpCode), "verification %d should succeed", i+1)
		}
	})
}

// TestHandleAuthOTPPost_ANextStepCodeDiffersBetweenSignInAndSetup covers #950 decision 1 at POST
// /auth/otp: against a stored authenticator at sign-in, a code from the next step is answered with
// the wrong-code message, counts toward consecutive failures, and is audited as auth_failed_otp
// with reason clock_ahead; on the setup form during sign-in, it keeps the clock message (#142) and
// counts nothing. The limiter's half is TestHandleAuthOTPPost_SpendsTheLimiterBudgetOnFailuresOnly.
func TestHandleAuthOTPPost_ANextStepCodeDiffersBetweenSignInAndSetup(t *testing.T) {
	const wrongCode = "That code isn't right. Codes change every 30 seconds, so enter the one your app shows now. " +
		"If your codes keep being refused, check that your device sets its date and time automatically."
	const clockAhead = "Your device's clock seems to be ahead. Check that its date and time are set " +
		"automatically, then enter the code your app shows."

	for _, arm := range []struct {
		name     string
		enrolled bool
		template string
		wantMsg  string
	}{
		{name: "at the sign-in prompt", enrolled: true, template: "/auth_otp.html", wantMsg: wrongCode},
		{name: "on the sign-in setup form", enrolled: false, template: "/auth_otp_enrollment.html", wantMsg: clockAhead},
	} {
		t.Run(arm.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			handler := buildAuthOTPPost(authOTPPostDeps{
				pageRenderer:  pageRenderer,
				ceremonyStore: ceremonyStore,
				database:      database,
				auditLogger:   auditLogger,
			})

			otpSecret := otpTestMintedSecret(t)
			authContext := &ceremony.AuthContext{
				AuthState:           ceremony.AuthStateLevel2OTP,
				Level1AuthCompleted: true,
				PasswordVerifiedAt:  recentPasswordVerifiedAt(),
				CeremonyID:          testCeremonyID,
				UserID:              1,
				ClientID:            "test-client",
			}
			user := &record.User{ID: 1, Enabled: true, OTPConfigGeneration: 3}
			if arm.enrolled {
				user.OTPEnabled = true
				user.OTPSecretEncrypted = encryptOTPForTest(t, otpSecret)
				countTx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, countTx)
				database.On("IncrementUserOTPConsecutiveFailures", mock.Anything, countTx, int64(1), int64(3)).
					Return(false, nil).Once()
			} else {
				authContext.OTPKeyURL = otpTestKeyURL(otpSecret)
			}
			ceremonyStore.On("GetAuthContext", mock.Anything).Return(authContext, nil)
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).Return(user, nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ClientIdentifier: "test-client"}, nil)

			auditLogger.On("Log", mock.Anything, audit.EventAuthFailedOTP, map[string]interface{}{
				"user_id": int64(1),
				"reason":  "clock_ahead",
			}).Return().Once()

			form := url.Values{}
			form.Add(ceremony.IDField, testCeremonyID)
			form.Add("otp", otptest.NextStepCode(t, otpSecret))
			req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
			req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()

			pageRenderer.On("RenderTemplate", rr, req, "/layouts/auth_layout.html", arm.template,
				mock.MatchedBy(func(bind map[string]interface{}) bool {
					return bind["error"] == arm.wantMsg && bind["ceremonyId"] == testCeremonyID
				})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			// Nothing claimed, nothing established, and no session saved.
			database.AssertNotCalled(t, "TryConsumeEnrolledUserOTPStep",
				mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "TryConsumeUserOTPStep",
				mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			if !arm.enrolled {
				database.AssertNotCalled(t, "IncrementUserOTPConsecutiveFailures",
					mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			}
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventOTPCodeReplayDetected, mock.Anything)

			pageRenderer.AssertExpectations(t)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	}
}

// Turning two-factor authentication on during sign-in setup audits revoked_password_grants beside
// enabled_otp (with empty logged_in_user) only when this call moved at least one password-grant
// refresh token from live to revoked (#949 decision 5).
func TestHandleAuthOTPPost_EnrolmentAuditsRevokedPasswordGrantsOnlyWhenTokensRevoked(t *testing.T) {
	t.Run("tokens moved from live to revoked", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otptest.Code(t, otpSecret, time.Now()))
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(&ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			OTPKeyURL:           otpTestKeyURL(otpSecret),
		}, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false}, nil)
		database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(true, nil)

		datamocks.ExpectRunInTransaction(database, otpEnrolTx)
		database.On("TryEstablishUserOTP", mock.Anything, otpEnrolTx, int64(1), int64(0), mock.Anything).
			Return(true, nil).Once()
		database.On("IncrementUserOTPConfigGeneration", mock.Anything, otpEnrolTx, int64(1)).Return(int64(1), nil).Once()
		database.On("ClearPendingOTPEnrollment", mock.Anything, otpEnrolTx, int64(1)).Return(nil).Once()
		database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpEnrolTx, int64(1)).Return(nil).Once()
		database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpEnrolTx, int64(1)).
			Return([]*record.RefreshToken{
				{ID: 21, RefreshTokenJTI: "jti-signin-1", FirstRefreshTokenJTI: "fam-signin-1", Revoked: false},
			}, nil).Once()
		database.On("MarkRefreshTokenAsRevoked", mock.Anything, otpEnrolTx, int64(21)).Return(true, nil).Once()
		database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, otpEnrolTx, "fam-signin-1", "two_factor_enabled").
			Return(true, nil).Once()
		database.On("ReplaceUserRecoveryCodes", mock.Anything, otpEnrolTx, int64(1), mock.Anything).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpEnrolTx, int64(1)).
			Return(&record.User{ID: 1, OTPEnabled: true}, nil).Once()

		var events []string
		auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, map[string]interface{}{
			"user_id": int64(1),
		}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventEnabledOTP) }).Once()
		auditLogger.On("Log", mock.Anything, audit.EventRevokedPasswordGrants, map[string]interface{}{
			"user_id":                    int64(1),
			"reason":                     "two_factor_enabled",
			"logged_in_user":             "",
			"revoked_refresh_token_jtis": []string{"jti-signin-1"},
		}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventRevokedPasswordGrants) }).Once()
		auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, map[string]interface{}{
			"user_id": int64(1),
		}).Return().Run(func(mock.Arguments) { events = append(events, audit.EventRecoveryCodesCreated) }).Once()
		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, mock.Anything).Return().Once()
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
		ceremonyStore.On("SaveAuthContext", rr, req, mock.Anything).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusSeeOther, rr.Code)
		assert.Equal(t, []string{audit.EventEnabledOTP, audit.EventRecoveryCodesCreated, audit.EventRevokedPasswordGrants}, events)
		auditLogger.AssertExpectations(t)
	})

	t.Run("no live password-grant tokens moved", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthOTPPost(authOTPPostDeps{
			pageRenderer:  pageRenderer,
			ceremonyStore: ceremonyStore,
			database:      database,
			auditLogger:   auditLogger,
		})

		otpSecret := otpTestMintedSecret(t)
		form := url.Values{}
		form.Add(ceremony.IDField, testCeremonyID)
		form.Add("otp", otptest.Code(t, otpSecret, time.Now()))
		req, _ := http.NewRequest("POST", "/auth/otp", strings.NewReader(form.Encode()))
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{}))
		rr := httptest.NewRecorder()

		ceremonyStore.On("GetAuthContext", mock.Anything).Return(&ceremony.AuthContext{
			AuthState:           ceremony.AuthStateLevel2OTP,
			Level1AuthCompleted: true,
			PasswordVerifiedAt:  recentPasswordVerifiedAt(),
			CeremonyID:          testCeremonyID,
			UserID:              1,
			ClientID:            "test-client",
			OTPKeyURL:           otpTestKeyURL(otpSecret),
		}, nil)
		database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
			Return(&record.User{ID: 1, Enabled: true, OTPEnabled: false}, nil)
		database.On("TryConsumeUserOTPStep", mock.Anything, mock.Anything, int64(1), mock.Anything).
			Return(true, nil)

		datamocks.ExpectRunInTransaction(database, otpEnrolTx)
		database.On("TryEstablishUserOTP", mock.Anything, otpEnrolTx, int64(1), int64(0), mock.Anything).
			Return(true, nil).Once()
		database.On("IncrementUserOTPConfigGeneration", mock.Anything, otpEnrolTx, int64(1)).Return(int64(1), nil).Once()
		database.On("ClearPendingOTPEnrollment", mock.Anything, otpEnrolTx, int64(1)).Return(nil).Once()
		database.On("ClearUserOTPConsecutiveFailures", mock.Anything, otpEnrolTx, int64(1)).Return(nil).Once()
		database.On("GetPasswordGrantRefreshTokensByUserID", mock.Anything, otpEnrolTx, int64(1)).
			Return([]*record.RefreshToken{
				{ID: 22, RefreshTokenJTI: "jti-already-revoked", FirstRefreshTokenJTI: "fam-signin-2", Revoked: true},
			}, nil).Once()
		database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, otpEnrolTx, "fam-signin-2", "two_factor_enabled").
			Return(false, nil).Once()
		database.On("ReplaceUserRecoveryCodes", mock.Anything, otpEnrolTx, int64(1), mock.Anything).Return(nil).Once()
		database.On("GetUserByIDForUpdate", mock.Anything, otpEnrolTx, int64(1)).
			Return(&record.User{ID: 1, OTPEnabled: true}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventEnabledOTP, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventRecoveryCodesCreated, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventAuthSuccessOTP, mock.Anything).Return().Once()
		ceremonyStore.On("RegenerateSession", rr, req, testCeremonyID, int64(1)).Return(nil).Once()
		ceremonyStore.On("SaveAuthContext", rr, req, mock.Anything).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusSeeOther, rr.Code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventRevokedPasswordGrants, mock.Anything)
		auditLogger.AssertExpectations(t)
	})
}
