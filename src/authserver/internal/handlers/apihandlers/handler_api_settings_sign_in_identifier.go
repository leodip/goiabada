package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

type identifierSettingsDatabase interface {
	signInPolicyDatabase
	CountIdentifiers(context.Context, *sql.Tx) (*record.IdentifierCounts, error)
	DeleteDeadPreRegistrations(context.Context, *sql.Tx, time.Time) error
	ClearLapsedPendingEmailChanges(context.Context, *sql.Tx, time.Time) error
}

func identifierResponse(s *record.Settings) api.SettingsSignInIdentifierResponse {
	p := s.Identity()
	return api.SettingsSignInIdentifierResponse{SignInIdentifier: p.Mode, EmailCollection: p.Collection}
}

func HandleSettingsSignInIdentifierGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		writeJSON(w, r, http.StatusOK, identifierResponse(s))
	}
}

func validateIdentifierSwitch(p identity.Policy, counts *record.IdentifierCounts) error {
	if p.Collection == identity.None && counts.Emails+counts.Pending+counts.Registrations > 0 {
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeEmailsRemain, map[string]any{
			"accounts":      counts.Emails,
			"pending":       counts.Pending,
			"registrations": counts.Registrations,
		}), "emailCollection")
	}
	if n := counts.Missing(p); n > 0 {
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeIdentifiersMissing, map[string]any{"count": n}), "signInIdentifier")
	}
	return nil
}

func HandleSettingsSignInIdentifierPut(db identifierSettingsDatabase, logger AuditLogger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		settings, ok := reqctx.SettingsFrom(ctx)
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		actorID, subject, ok := signInMethodsActor(w, r)
		if !ok {
			return
		}
		var req api.UpdateSettingsSignInIdentifierRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		p := identity.Policy{Mode: req.SignInIdentifier, Collection: req.EmailCollection}
		if !p.Valid() {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeIdentifierInvalid, nil))
			return
		}
		if p.Collection == identity.None {
			// Run only normal expiry work, before locking settings to avoid
			// reversing the user -> settings lock order.
			now := time.Now().UTC()
			if err := db.DeleteDeadPreRegistrations(ctx, nil, emaillinks.PreRegistrationDeadBefore(now)); err != nil {
				writeInternalServerError(w, r, err)
				return
			}
			if err := db.ClearLapsedPendingEmailChanges(ctx, nil, record.PendingEmailChangeLapsedBefore(now)); err != nil {
				writeInternalServerError(w, r, err)
				return
			}
		}
		var hintID int64
		var actor *record.User
		var before func(*sql.Tx) error
		if actorID > 0 {
			client, err := db.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
			if client != nil {
				hintID = client.ID
			}
			before = func(tx *sql.Tx) error {
				var err error
				actor, err = db.GetUserByIDForUpdate(ctx, tx, actorID)
				if err != nil {
					return err
				}
				return checkSignInMethodsActor(actor, subject)
			}
		}
		var old identity.Policy
		saved, err := saveSettingsSectionWithTxHooks(ctx, db, settings.ID, before, func(tx *sql.Tx, s *record.Settings) error {
			old = s.Identity()
			if !s.SignupCompatible(p) {
				return i18n.NewLocalizedError(i18n.ErrCodeSignupNeedsEmail, nil)
			}
			counts, err := db.CountIdentifiers(ctx, tx)
			if err != nil {
				return err
			}
			if policyErr := validateIdentifierSwitch(p, counts); policyErr != nil {
				return policyErr
			}
			s.SignInIdentifier, s.EmailCollection = p.Mode, p.Collection
			if actorID == 0 {
				return nil
			}
			client, err := lockAdminConsoleClientTx(ctx, db, tx, hintID)
			if err != nil {
				return err
			}
			registry := signinmethods.Default()
			return registry.ValidateAdminSignInAccess(registry.ResolvePolicy(ctx, s).Usable, s, actor, client)
		}, nil)
		if err != nil {
			var refusal *i18n.LocalizedError
			var access *signinmethods.AdminAccessError
			switch {
			case errors.As(err, &refusal):
				writeValidationError(w, r, err)
			case errors.As(err, &access):
				writeValidationError(w, r, signInMethodsAdminAccessRefusal(access, "signInIdentifier"))
			case !refuseSignInMethodsActor(w, r, err):
				writeInternalServerError(w, r, err)
			}
			return
		}
		if old != p {
			logger.Log(ctx, audit.EventUpdatedSignInIdentifier, map[string]any{
				"logged_in_user":              callerSubject(r),
				"sign_in_identifier":          p.Mode,
				"email_collection":            p.Collection,
				"previous_sign_in_identifier": old.Mode,
				"previous_email_collection":   old.Collection,
			})
		}
		writeJSON(w, r, http.StatusOK, identifierResponse(saved))
	}
}
