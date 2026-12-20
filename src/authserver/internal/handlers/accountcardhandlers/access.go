package accountcardhandlers

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/i18n"
)

const (
	freshAuthMaxAge            = 5 * time.Minute
	freshAuthPostMaxAge        = 15 * time.Minute // matches accountops.OTPEnrollmentLifetime (#1285)
	cardFlashPRGGrace          = 1 * time.Minute
	recoveryCodesFlashLifetime = 15 * time.Minute
)

var errRecoveryCodesFlashUnchanged = errors.New("recovery codes flash unchanged")

// cardContext carries the verified session, user, settings, and launch context established by
// wrapCardRoute into the card handler.
type cardContext struct {
	settings      *record.Settings
	accessLevel   AccessLevel
	flowID        string
	launch        *accountlaunch.StoredLaunch // non-nil when flow is active (client launch or Hub delete marker)
	session       *record.UserSession
	user          *record.User
	soleAdmin     bool
	recoveryCodes []string // populated on GET /account/otp or /account/recovery-codes PRG flash
}

func (c *cardContext) isClientLaunched() bool {
	return c != nil && c.launch != nil && c.launch.ClientID != ""
}

func (c *cardContext) currentSessionID() string {
	if c == nil || c.session == nil {
		return ""
	}
	return c.session.SessionIdentifier
}

type cardFlashPayload struct {
	UserID            int64     `json:"user_id,omitempty"`
	SessionIdentifier string    `json:"session_id,omitempty"`
	Card              string    `json:"card"`
	Path              string    `json:"path,omitempty"`
	FlowID            string    `json:"flow_id,omitempty"`
	Message           string    `json:"message"`
	FromFreshPost     bool      `json:"from_fresh_post,omitempty"`
	CreatedAt         time.Time `json:"created_at,omitempty"`
}

type recoveryCodesFlashPayload struct {
	UserID              int64     `json:"user_id"`
	SessionIdentifier   string    `json:"session_id,omitempty"`
	AuthStateGeneration int64     `json:"auth_state_generation,omitempty"`
	Level2Generation    int64     `json:"level2_generation,omitempty"`
	FlowID              string    `json:"flow_id,omitempty"`
	Card                string    `json:"card"`
	Codes               []string  `json:"codes"`
	CreatedAt           time.Time `json:"created_at"`
}

func (d *Deps) wrapCardRoute(meta RouteMeta, limiterMW func(http.Handler) http.Handler, handler cardHandlerFunc) http.Handler {
	invoke := func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler(w, r, cc)
		})
		if limiterMW != nil {
			h = limiterMW(h)
		}
		h.ServeHTTP(w, r)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			d.Renderer.InternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		cc := &cardContext{settings: settings, accessLevel: meta.AccessLevel}

		// Static /account/deleted is public and always accessible even with Hub off.
		if meta.AccessLevel == AccessPublic {
			invoke(w, r, cc)
			return
		}

		// Read optional flow query parameter (validated against browser session).
		flowID := strings.TrimSpace(r.URL.Query().Get(accountlaunch.FlowQueryParameter))
		if flowID != "" {
			launch, err := d.LaunchStore.GetLaunch(r, flowID)
			if err != nil {
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			if launch == nil {
				d.renderExpiredLaunch(w, r, settings)
				return
			}
			cc.flowID = flowID
			cc.launch = launch
		}

		// Apply sanitized ui_locales from launch when present (before user PageLanguage override).
		if cc.launch != nil && cc.launch.UILocales != "" {
			if tags := i18n.SanitizeUILocales(cc.launch.UILocales); len(tags) > 0 {
				r = r.WithContext(i18n.WithLocale(r.Context(), true, tags...))
			}
		}

		// Return actions (/account/cancel, /account/done) handle their own launch/Hub logic.
		if meta.AccessLevel == AccessReturnFlow {
			invoke(w, r, cc)
			return
		}

		// C5: The Account Hub (GET /account) is ALWAYS 404 when AccountHubEnabled is false,
		// even if a client flow parameter is passed. Non-client-launched visits to any card also
		// require AccountHubEnabled.
		if !settings.AccountHubEnabled && (meta.Pattern == "/account" || !cc.isClientLaunched()) {
			d.Renderer.NotFound(w, r)
			return
		}

		// C5: A launch flow is bound to the card it was created for (and that card's sub-routes).
		// Reject reuse of a flow on any different card so a client launch cannot open arbitrary cards.
		if cc.launch != nil && cc.launch.Card != "" && meta.Card != "" && cc.launch.Card != meta.Card {
			d.renderExpiredLaunch(w, r, settings)
			return
		}

		// Delete Account requires settings.AccountDeletionEnabled.
		if meta.AccessLevel == AccessDeleteFlow && !settings.AccountDeletionEnabled {
			d.Renderer.NotFound(w, r)
			return
		}

		// Direct Hub GET /account/delete mints a Hub flow marker and redirects to ?flow=<id>
		// so the delete flow carries a flow-scoped proof key recognized by GetLaunch (#1276).
		if meta.AccessLevel == AccessDeleteFlow && cc.flowID == "" {
			if r.Method != http.MethodGet {
				d.renderExpiredLaunch(w, r, settings)
				return
			}
			newFlowID, err := accountlaunch.NewFlowID()
			if err != nil {
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			marker := accountlaunch.StoredLaunch{
				FlowID:   newFlowID,
				Card:     CardDelete,
				SafeMode: reqctx.BrandSafeMode(r.Context()),
			}
			if err := d.LaunchStore.SaveLaunch(w, r, marker); err != nil {
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			http.Redirect(w, r, cardURL("/account/delete", newFlowID), http.StatusFound)
			return
		}

		// Load live session (if any).
		session, user, err := d.loadLiveSession(r.Context(), settings)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		if user != nil && user.PageLanguage != "" {
			r = r.WithContext(i18n.WithPageLanguage(r.Context(), user.PageLanguage))
		}

		expectedSub := ""
		if cc.isClientLaunched() {
			expectedSub = cc.launch.ExpectedSubject
		}
		sessionSub := ""
		if user != nil {
			sessionSub = user.Subject
		}
		signedInAgain := accountlaunch.IsSignedInAgain(r.URL.Query())

		// P11: on GET /account/otp or /account/recovery-codes, if the immediately preceding
		// POST flashed newly minted one-time recovery codes for this user+session+flow, serve them
		// across reloads on the live session without re-running the 5m freshness step-up until the
		// user clicks Done/Cancel, an invalidating change happens, or the flash expires (#1288).
		if r.Method == http.MethodGet &&
			(meta.Pattern == "/account/otp" || meta.Pattern == "/account/recovery-codes") &&
			session != nil && user != nil && (expectedSub == "" || sessionSub == expectedSub) {
			codes, found, flashErr := d.peekRecoveryCodesFlash(w, r, user, session.SessionIdentifier, cc.flowID, meta.Card)
			if flashErr != nil {
				d.Renderer.InternalServerError(w, r, flashErr)
				return
			}
			if found {
				cc.session = session
				cc.user = user
				cc.recoveryCodes = codes
				invoke(w, r.WithContext(reqctx.WithAccountCardSubject(r.Context(), user.Subject)), cc)
				return
			}
		}

		// Evaluate access level.
		now := d.now()
		var outcome accountlaunch.CardGuardOutcome
		var minACR record.ACRLevel
		var accountFlowID string

		switch meta.AccessLevel {
		case AccessLiveSession:
			switch {
			case session != nil && user != nil && (expectedSub == "" || sessionSub == expectedSub):
				outcome = accountlaunch.CardGuardOutcome{Decision: accountlaunch.CardGuardAllow}
			case signedInAgain:
				outcome = accountlaunch.CardGuardOutcome{Decision: accountlaunch.CardGuardLoopStopped, RequireFreshAuth: true}
			default:
				outcome = accountlaunch.CardGuardOutcome{Decision: accountlaunch.CardGuardStepUp, RequireFreshAuth: true}
			}
			minACR = record.ACRLevel2Optional

		case AccessNoRememberedBrowser:
			minACR = record.ACRLevel1
			outcome = accountlaunch.EvaluateCardAccess(session, expectedSub, sessionSub, now, 0, record.ACRLevel1, false, signedInAgain)

		case AccessFresh:
			minACR = record.ACRLevel2Optional
			maxAge := freshAuthMaxAge
			if r.Method == http.MethodPost {
				maxAge = freshAuthPostMaxAge
			} else if r.Method == http.MethodGet &&
				session != nil && user != nil && (expectedSub == "" || sessionSub == expectedSub) {
				hasPRGFlash, flashErr := d.hasFreshPRGFlash(r, user.ID, session.SessionIdentifier, meta.Card, meta.Pattern, cc.flowID, now)
				if flashErr != nil {
					d.Renderer.InternalServerError(w, r, flashErr)
					return
				}
				if hasPRGFlash {
					// A Hub AccessFresh POST accepted in the 15m submit window redirects back to
					// the card's GET to show the one-time flash; keep ACR and no-remembered-browser
					// checks without forcing step-up on that immediate PRG GET (#1285).
					maxAge = 0
				}
			}
			outcome = accountlaunch.EvaluateCardAccess(session, expectedSub, sessionSub, now, maxAge, record.ACRLevel2Optional, false, signedInAgain)

		case AccessFreshStrict:
			minACR = record.ACRLevel2Optional
			outcome = accountlaunch.EvaluateCardAccess(session, expectedSub, sessionSub, now, freshAuthMaxAge, record.ACRLevel2Optional, false, signedInAgain)

		case AccessDeleteFlow:
			minACR = record.ACRLevel2Optional
			accountFlowID = cc.flowID
			// P6: on live owned session, check sole administrator BEFORE step-up (GET) and
			// BEFORE consuming the deletion proof (POST).
			if session != nil && user != nil && (expectedSub == "" || sessionSub == expectedSub) {
				sole, soleErr := accountops.CheckSoleAdministrator(r.Context(), d.Database, user)
				if soleErr != nil {
					d.Renderer.InternalServerError(w, r, soleErr)
					return
				}
				if sole {
					cc.session = session
					cc.user = user
					cc.soleAdmin = true
					invoke(w, r.WithContext(reqctx.WithAccountCardSubject(r.Context(), user.Subject)), cc)
					return
				}
				hasProof, proofErr := d.LaunchStore.HasValidDeletionProof(r, cc.flowID, user.ID, session.SessionIdentifier, user.AuthStateGeneration, now)
				if proofErr != nil {
					d.Renderer.InternalServerError(w, r, proofErr)
					return
				}
				outcome = accountlaunch.EvaluateCardAccess(session, expectedSub, sessionSub, now, freshAuthMaxAge, record.ACRLevel2Optional, !hasProof, signedInAgain)
			} else {
				outcome = accountlaunch.EvaluateCardAccess(session, expectedSub, sessionSub, now, freshAuthMaxAge, record.ACRLevel2Optional, true, signedInAgain)
			}

		default:
			panic("unknown account card access level: " + string(meta.AccessLevel))
		}

		switch outcome.Decision {
		case accountlaunch.CardGuardAllow:
			cc.session = session
			cc.user = user
			invoke(w, r.WithContext(reqctx.WithAccountCardSubject(r.Context(), user.Subject)), cc)
			return

		case accountlaunch.CardGuardStepUp:
			returnPath := cardReturnTarget(meta, cc.flowID)
			signedReturn, err := accountlaunch.AppendSignedInAgain(returnPath)
			if err != nil {
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			var clientID string
			var uiLocales []string
			safeMode := reqctx.BrandSafeMode(r.Context())
			if cc.isClientLaunched() {
				clientID = cc.launch.ClientID
				if cc.launch.UILocales != "" {
					uiLocales = i18n.SanitizeUILocales(cc.launch.UILocales)
				}
				safeMode = safeMode || cc.launch.SafeMode
			}
			sessionID, _ := reqctx.SessionIdentifierFrom(r.Context())
			res, err := d.AccountCeremony.Start(
				r.Context(),
				ceremonyBrowserAdapter{w: w, r: r, ceremonyStore: d.CeremonyStore},
				settings,
				sessionID,
				authflow.AccountCeremonyInput{
					ClientID:          clientID,
					ExpectedSubject:   expectedSub,
					AccountReturnPath: signedReturn,
					AccountFlowID:     accountFlowID,
					RequireFreshAuth:  outcome.RequireFreshAuth,
					Freshness:         outcome.Freshness,
					MinACRLevel:       minACR,
					UILocales:         uiLocales,
					UserAgent:         r.UserAgent(),
					IPAddress:         middleware.ClientIP(r),
					SafeMode:          safeMode,
				},
			)
			if err != nil {
				d.Renderer.InternalServerError(w, r, err)
				return
			}
			http.Redirect(w, r, res.NextStep+"?ceremony="+url.QueryEscape(res.AuthContext.Request().CeremonyID), http.StatusFound)
			return

		default: // CardGuardLoopStopped
			d.renderLoopStopped(w, r, cc, meta, session != nil && expectedSub != "" && sessionSub != expectedSub)
			return
		}
	})
}

func cardReturnTarget(meta RouteMeta, flowID string) string {
	// For POST sub-actions, return to the owning card's GET URL after step-up so the user lands
	// cleanly on the card form rather than hitting 405 on a POST-only path.
	target := meta.Pattern
	if meta.Method == http.MethodPost {
		switch meta.Pattern {
		case "/account/email/verify", "/account/email/verify/send":
			target = "/account/email/verify"
		case "/account/email/username", "/account/email/remove", "/account/email/pending/cancel":
			target = "/account/email"
		case "/account/sessions/end", "/account/sessions/remembered-browsers/forget", "/account/sessions/remembered-browsers/forget-all":
			target = "/account/sessions"
		case "/account/applications/disconnect":
			target = "/account/applications"
		case "/account/picture/delete":
			target = "/account/picture"
		}
	}
	return cardURL(target, flowID)
}

func (d *Deps) loadLiveSession(ctx context.Context, settings *record.Settings) (*record.UserSession, *record.User, error) {
	sessionID, ok := reqctx.SessionIdentifierFrom(ctx)
	if !ok || sessionID == "" {
		return nil, nil, nil
	}
	us, err := d.Database.GetUserSessionBySessionIdentifier(ctx, nil, sessionID)
	if err != nil {
		return nil, nil, err
	}
	if us == nil {
		return nil, nil, nil
	}
	if err := d.Database.UserSessionLoadUser(ctx, nil, us); err != nil {
		return nil, nil, err
	}
	idleTimeout, maxLifetime := settings.UserSessionLifetimes(us)
	if !d.SessionValidator.HasValidUserSession(us, idleTimeout, maxLifetime, nil) || !us.User.Enabled {
		return nil, nil, nil
	}
	user := us.User
	return us, &user, nil
}

func cardURL(path, flowID string) string {
	if flowID == "" {
		return path
	}
	return path + "?" + accountlaunch.FlowQueryParameter + "=" + url.QueryEscape(flowID)
}

func (d *Deps) baseBind(r *http.Request, cc *cardContext, card string) map[string]interface{} {
	bind := map[string]interface{}{
		"appName":          cc.settings.AppName,
		"flow":             cc.flowID,
		"isClientLaunched": cc.isClientLaunched(),
		"hubEnabled":       cc.settings.AccountHubEnabled,
	}
	if cc.isClientLaunched() {
		bind["cancelAction"] = cardURL("/account/cancel", cc.flowID)
		bind["doneAction"] = cardURL("/account/done", cc.flowID)
		if client, err := d.Database.GetClientByClientIdentifier(r.Context(), nil, cc.launch.ClientID); err == nil && client != nil {
			info := authflow.GetClientDisplayInfo(r.Context(), d.Database, client)
			bind["layoutShowClientSection"] = info.ShowSection
			bind["layoutClientName"] = info.ClientName
			bind["layoutHasClientLogo"] = info.HasLogo
			bind["layoutClientLogoUrl"] = info.LogoURL
			bind["layoutClientDescription"] = info.Description
			bind["layoutClientWebsiteUrl"] = info.WebsiteURL
		}
	} else if cc.settings.AccountHubEnabled {
		bind["hubURL"] = "/account"
	}
	if card != "" {
		bind["cardPath"] = cardURL("/account/"+card, cc.flowID)
	}
	return bind
}

func (d *Deps) renderExpiredLaunch(w http.ResponseWriter, r *http.Request, settings *record.Settings) {
	bodyKey := "account.error.expired_launch_body"
	if settings.AccountHubEnabled {
		bodyKey = "account.error.expired_launch_body_hub"
	}
	bind := map[string]interface{}{
		"appName":     settings.AppName,
		"title":       i18n.T(r.Context(), "account.error.expired_launch_title"),
		"error":       i18n.T(r.Context(), bodyKey),
		"_httpStatus": http.StatusBadRequest,
	}
	if settings.AccountHubEnabled {
		bind["hubURL"] = "/account"
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_error.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}

func (d *Deps) renderLoopStopped(w http.ResponseWriter, r *http.Request, cc *cardContext, meta RouteMeta, subjectMismatch bool) {
	titleKey := "account.error.reauth_required_title"
	bodyKey := "account.error.reauth_required_body"
	if subjectMismatch {
		titleKey = "account.error.wrong_account_title"
		bodyKey = "account.error.wrong_account_body"
	}
	bind := d.baseBind(r, cc, meta.Card)
	bind["title"] = i18n.T(r.Context(), titleKey)
	bind["error"] = i18n.T(r.Context(), bodyKey)
	bind["retryURL"] = cardReturnTarget(meta, cc.flowID)
	bind["_httpStatus"] = http.StatusForbidden
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_error.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}

func (d *Deps) renderLaunchError(w http.ResponseWriter, r *http.Request, settings *record.Settings, titleKey, bodyKey string) {
	bind := map[string]interface{}{
		"appName":     settings.AppName,
		"title":       i18n.T(r.Context(), titleKey),
		"error":       i18n.T(r.Context(), bodyKey),
		"_httpStatus": http.StatusBadRequest,
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/auth_error.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}

func (d *Deps) redirectClientReturn(w http.ResponseWriter, r *http.Request, cc *cardContext, status accountlaunch.ReturnStatus) {
	returnURL, err := accountlaunch.BuildReturnURL(cc.launch.ReturnTo, cc.launch.State, cc.launch.StatePresent, status)
	if err != nil {
		d.Renderer.InternalServerError(w, r, err)
		return
	}
	if err := d.LaunchStore.DeleteLaunch(w, r, cc.flowID); err != nil {
		d.Renderer.InternalServerError(w, r, err)
		return
	}
	if clearErr := d.clearRecoveryCodesFlashForFlow(w, r, cc.flowID); clearErr != nil {
		slog.ErrorContext(r.Context(), "unable to clear recovery codes flash on client return", "error", clearErr)
	}
	http.Redirect(w, r, returnURL, http.StatusSeeOther)
}

func (d *Deps) finishMutation(w http.ResponseWriter, r *http.Request, cc *cardContext, card, redirectPath, flashMessage string) {
	if cc.isClientLaunched() {
		d.redirectClientReturn(w, r, cc, accountlaunch.StatusDone)
		return
	}
	if flashMessage != "" {
		var userID int64
		if cc != nil && cc.user != nil {
			userID = cc.user.ID
		}
		if err := d.setCardFlashPayload(w, r, cardFlashPayload{
			UserID:            userID,
			SessionIdentifier: cc.currentSessionID(),
			Card:              card,
			Path:              redirectPath,
			FlowID:            cc.flowID,
			Message:           flashMessage,
			FromFreshPost:     cc != nil && cc.accessLevel == AccessFresh,
			CreatedAt:         d.now(),
		}); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
	}
	http.Redirect(w, r, cardURL(redirectPath, cc.flowID), http.StatusSeeOther)
}

func (d *Deps) setCardFlash(w http.ResponseWriter, r *http.Request, card, flowID, message string) error {
	return d.setCardFlashPayload(w, r, cardFlashPayload{
		Card:    card,
		FlowID:  flowID,
		Message: message,
	})
}

func (d *Deps) setCardFlashPayload(w http.ResponseWriter, r *http.Request, payload cardFlashPayload) error {
	sess, err := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return d.SessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		values[sessionkeys.AccountCardFlash] = string(encoded)
		return nil
	})
}

func (d *Deps) hasFreshPRGFlash(r *http.Request, userID int64, sessionID, card, path, flowID string, now time.Time) (bool, error) {
	sess, err := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
	if err != nil {
		return false, err
	}
	raw, ok := sess.Values[sessionkeys.AccountCardFlash].(string)
	if !ok || raw == "" {
		return false, nil
	}
	var payload cardFlashPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return false, nil
	}
	if !payload.FromFreshPost || payload.Message == "" || payload.CreatedAt.IsZero() {
		return false, nil
	}
	age := now.Sub(payload.CreatedAt)
	if age < 0 || age > cardFlashPRGGrace {
		return false, nil
	}
	return payload.UserID == userID &&
		payload.SessionIdentifier != "" &&
		payload.SessionIdentifier == sessionID &&
		payload.Card == card &&
		payload.Path == path &&
		payload.FlowID == flowID, nil
}

func (d *Deps) popCardFlash(w http.ResponseWriter, r *http.Request, card, flowID string) (string, error) {
	sess, err := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
	if err != nil {
		return "", err
	}
	raw, ok := sess.Values[sessionkeys.AccountCardFlash].(string)
	if !ok || raw == "" {
		return "", nil
	}
	var payload cardFlashPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return "", nil
	}
	if payload.Card != card || payload.FlowID != flowID {
		return "", nil
	}
	if err := d.SessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		delete(values, sessionkeys.AccountCardFlash)
		return nil
	}); err != nil {
		return "", err
	}
	return payload.Message, nil
}

func (d *Deps) setRecoveryCodesFlash(w http.ResponseWriter, r *http.Request, user *record.User, sessionID, flowID, card string, codes []string) error {
	sess, err := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(recoveryCodesFlashPayload{
		UserID:              user.ID,
		SessionIdentifier:   sessionID,
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
		FlowID:              flowID,
		Card:                card,
		Codes:               codes,
		CreatedAt:           d.now(),
	})
	if err != nil {
		return err
	}
	return d.SessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		values[sessionkeys.AccountRecoveryCodesFlash] = string(encoded)
		return nil
	})
}

func isRecoveryCodesFlashExpired(createdAt, now time.Time) bool {
	if createdAt.IsZero() {
		return true
	}
	age := now.Sub(createdAt)
	return age < 0 || age > recoveryCodesFlashLifetime
}

func (d *Deps) peekRecoveryCodesFlash(w http.ResponseWriter, r *http.Request, user *record.User, sessionID, flowID, card string) ([]string, bool, error) {
	sess, err := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
	if err != nil {
		return nil, false, err
	}
	raw, ok := sess.Values[sessionkeys.AccountRecoveryCodesFlash].(string)
	if !ok || raw == "" {
		return nil, false, nil
	}
	var payload recoveryCodesFlashPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		if clearErr := d.deleteRecoveryCodesFlashIf(w, r, func(s string) bool { return s == raw }); clearErr != nil {
			slog.ErrorContext(r.Context(), "unable to clear malformed recovery codes flash", "error", clearErr)
		}
		return nil, false, nil
	}
	if isRecoveryCodesFlashExpired(payload.CreatedAt, d.now()) {
		// C11: purge expired plaintext recovery codes from server-side session storage immediately.
		if clearErr := d.purgeExpiredRecoveryCodesFlash(w, r); clearErr != nil {
			return nil, false, clearErr
		}
		return nil, false, nil
	}
	if payload.UserID != user.ID ||
		payload.SessionIdentifier == "" ||
		payload.SessionIdentifier != sessionID ||
		payload.AuthStateGeneration != user.AuthStateGeneration ||
		payload.Level2Generation != user.Level2Generation ||
		!signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user) ||
		len(payload.Codes) == 0 {
		// Flash belongs to another user/session, predates a credential/2FA generation change, or is empty: purge it.
		if clearErr := d.deleteRecoveryCodesFlashIf(w, r, func(s string) bool { return s == raw }); clearErr != nil {
			return nil, false, clearErr
		}
		return nil, false, nil
	}
	if payload.FlowID != flowID || payload.Card != card {
		return nil, false, nil
	}
	return payload.Codes, true, nil
}

func (d *Deps) clearRecoveryCodesFlash(w http.ResponseWriter, r *http.Request) error {
	return d.deleteRecoveryCodesFlashIf(w, r, func(string) bool { return true })
}

func (d *Deps) clearRecoveryCodesFlashForFlow(w http.ResponseWriter, r *http.Request, flowID string) error {
	now := d.now()
	return d.deleteRecoveryCodesFlashIf(w, r, func(raw string) bool {
		var payload recoveryCodesFlashPayload
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return true
		}
		if isRecoveryCodesFlashExpired(payload.CreatedAt, now) {
			return true
		}
		return payload.FlowID == flowID
	})
}

func (d *Deps) purgeExpiredRecoveryCodesFlash(w http.ResponseWriter, r *http.Request) error {
	now := d.now()
	return d.deleteRecoveryCodesFlashIf(w, r, func(raw string) bool {
		var payload recoveryCodesFlashPayload
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			return true
		}
		return isRecoveryCodesFlashExpired(payload.CreatedAt, now)
	})
}

func (d *Deps) deleteRecoveryCodesFlashIf(w http.ResponseWriter, r *http.Request, shouldDelete func(raw string) bool) error {
	sess, err := d.SessionStore.Get(r, sessionkeys.AuthServerSessionName)
	if err != nil {
		return err
	}
	raw, exists := sess.Values[sessionkeys.AccountRecoveryCodesFlash]
	if !exists {
		return nil
	}
	if s, ok := raw.(string); ok && !shouldDelete(s) {
		return nil
	}
	err = d.SessionStore.ChangeAndSave(r, w, sess, func(values map[string]any) error {
		cur, ok := values[sessionkeys.AccountRecoveryCodesFlash]
		if !ok {
			return errRecoveryCodesFlashUnchanged
		}
		if s, isStr := cur.(string); isStr && !shouldDelete(s) {
			return errRecoveryCodesFlashUnchanged
		}
		delete(values, sessionkeys.AccountRecoveryCodesFlash)
		return nil
	})
	if errors.Is(err, errRecoveryCodesFlashUnchanged) {
		return nil
	}
	return err
}

func localizeDomainError(ctx context.Context, err error) (string, bool) {
	var coded *accountops.CodedError
	if errors.As(err, &coded) && coded.Message != nil {
		return coded.Message.Localize(ctx), true
	}
	var loc *i18n.LocalizedError
	if errors.As(err, &loc) {
		return loc.Localize(ctx), true
	}
	switch {
	case errors.Is(err, accountops.ErrEmailAlreadyExists):
		return i18n.T(ctx, i18n.ErrCodeEmailAlreadyRegistered), true
	case errors.Is(err, accountops.ErrUsernameTaken):
		return i18n.T(ctx, i18n.ErrCodeProfileUsernameTaken), true
	case errors.Is(err, accountops.ErrUsernameInvalid):
		return i18n.T(ctx, i18n.ErrCodeProfileUsernameInvalid), true
	case errors.Is(err, accountops.ErrOTPCodeRequired):
		return i18n.T(ctx, "handler.account_otp.code_required"), true
	case errors.Is(err, accountops.ErrOTPCodeInvalid):
		return i18n.T(ctx, "handler.account_otp.code_invalid"), true
	case errors.Is(err, accountops.ErrOTPIncorrectCode):
		return i18n.T(ctx, "account.otp.error_incorrect_code"), true
	case errors.Is(err, accountops.ErrOTPEnrollmentNotPending):
		return i18n.T(ctx, "account.otp.error_enrollment_expired"), true
	case errors.Is(err, accountops.ErrOTPAlreadyEnabled):
		return i18n.T(ctx, "account.otp.error_already_enabled"), true
	case errors.Is(err, accountops.ErrOTPNotEnabled), errors.Is(err, accountops.ErrTwoFactorNotEnabled):
		return i18n.T(ctx, "account.otp.error_not_enabled"), true
	case errors.Is(err, accountops.ErrRecoveryCodesNotFound):
		return i18n.T(ctx, "account.recovery_codes.error_not_found"), true
	case errors.Is(err, accountops.ErrVerificationCodeInvalid):
		return i18n.T(ctx, "account.email_verification.error_invalid_code"), true
	case errors.Is(err, accountops.ErrLastAdministrator):
		return i18n.T(ctx, "handler.account_deletion.last_administrator"), true
	case errors.Is(err, accountops.ErrAccountDeletionDisabled):
		return i18n.T(ctx, "handler.account_deletion.disabled"), true
	case errors.Is(err, accountops.ErrConcurrentUpdate),
		errors.Is(err, accountops.ErrEmailVerificationChanged),
		errors.Is(err, accountops.ErrPasswordReplaced),
		errors.Is(err, accountops.ErrAuthenticatorReplaced),
		errors.Is(err, accountops.ErrSecondFactorRequired):
		return i18n.T(ctx, "account.error.concurrent_change"), true
	default:
		return "", false
	}
}
