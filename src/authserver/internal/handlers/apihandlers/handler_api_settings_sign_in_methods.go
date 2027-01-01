package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/signinmethodadvice"
)

// settingsSignInMethodsDatabase is the narrow port required by PUT
// /api/v1/admin/settings/sign-in-methods: the settings section save plus the locked acting-user
// and built-in console client reads for user-bound administrator protection (#1110 decision 4).
type settingsSignInMethodsDatabase interface {
	GetAllClients(context.Context, *sql.Tx) ([]record.Client, error)
	signInPolicyDatabase
}

type signInPolicyDatabase interface {
	settingsSaveDatabase
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
}

var (
	errSignInMethodsInvalidBody      = errors.New("invalid sign-in methods request body")
	errSignInMethodsIdentityMismatch = errors.New("locked acting user does not match validated access token subject")
)

type errSignInMethodsTokenNotLive struct {
	verdict liveness.Verdict
}

func (e *errSignInMethodsTokenNotLive) Error() string {
	return "acting administrator token is no longer live"
}

// HandleSettingsSignInMethodsGet - GET /api/v1/admin/settings/sign-in-methods
func HandleSettingsSignInMethodsGet() http.HandlerFunc {
	return HandleSettingsSignInMethodsGetWithRegistry(signinmethods.Default())
}

// HandleSettingsSignInMethodsGetWithRegistry serves GET /api/v1/admin/settings/sign-in-methods
// against registry (#1110 decisions 2, 6 and 9).
func HandleSettingsSignInMethodsGetWithRegistry(registry *signinmethods.Registry) http.HandlerFunc {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return func(w http.ResponseWriter, r *http.Request) {
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		policy := registry.ResolvePolicy(r.Context(), settings)
		resp := apimapping.ToSettingsSignInMethodsResponseFromPolicy(settings, registry, policy)
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleSettingsSignInMethodsPut - PUT /api/v1/admin/settings/sign-in-methods
func HandleSettingsSignInMethodsPut(
	database settingsSignInMethodsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return HandleSettingsSignInMethodsPutWithRegistry(database, auditLogger, signinmethods.Default())
}

// HandleSettingsSignInMethodsPutWithRegistry serves PUT /api/v1/admin/settings/sign-in-methods
// against registry (#1110 decisions 3, 4, 6, 7, 9, 12, 13 and 14).
func HandleSettingsSignInMethodsPutWithRegistry(
	database settingsSignInMethodsDatabase,
	auditLogger AuditLogger,
	registry *signinmethods.Registry,
) http.HandlerFunc {
	if registry == nil {
		registry = signinmethods.Default()
	}
	return func(w http.ResponseWriter, r *http.Request) {
		currentSettings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		actingUserID, tokenSubject, ok := signInMethodsActor(w, r)
		if !ok {
			return
		}
		isUserGrant := actingUserID > 0

		parsed, bodyErr := parseSignInMethodsPutBody(r.Body)
		if bodyErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		if parsed.level1Err != nil {
			writeValidationError(w, r, parsed.level1Err)
			return
		}
		proposed := signinmethods.LevelPolicy{
			Level1: parsed.level1,
			Level2: parsed.level2,
		}

		// For a user-bound grant, resolve the built-in console client's row ID as a hint only
		// before opening the transaction so the transaction locks acting user -> settings ->
		// built-in console client (full policy share) without making an ordinary read ahead of its
		// locks (#1110 decision 4). Every field is reloaded and revalidated under the locks.
		var consoleHintID int64
		if isUserGrant {
			hint, hintErr := database.GetClientByClientIdentifier(r.Context(), nil, builtin.AdminConsoleClientIdentifier)
			if hintErr != nil {
				writeInternalServerError(w, r, hintErr)
				return
			}
			if hint != nil && hint.ID > 0 {
				consoleHintID = hint.ID
			}
		}

		var lockedUser *record.User
		var lockedConsole *record.Client
		var policyChange signinmethods.PolicyChange

		var beforeSettingsLock func(tx *sql.Tx) error
		if isUserGrant {
			beforeSettingsLock = func(tx *sql.Tx) error {
				lockedUser = nil
				lockedConsole = nil
				policyChange = signinmethods.PolicyChange{}
				var lockErr error
				lockedUser, lockErr = database.GetUserByIDForUpdate(r.Context(), tx, actingUserID)
				if lockErr != nil {
					return errs.Wrap(lockErr, "unable to lock acting administrator")
				}
				return nil
			}
		}

		saved, err := saveSettingsSectionWithTxHooks(r.Context(), database, currentSettings.ID,
			beforeSettingsLock,
			func(tx *sql.Tx, stored *record.Settings) error {
				policyChange = signinmethods.PolicyChange{}
				if isUserGrant {
					var consoleErr error
					lockedConsole, consoleErr = lockAdminConsoleClientTx(r.Context(), database, tx, consoleHintID)
					if consoleErr != nil {
						return consoleErr
					}
				}

				if valErr := registry.ValidateLevel(signinmethods.Level1, proposed.Level1, stored); valErr != nil {
					return valErr
				}
				if parsed.level2Err != nil {
					return parsed.level2Err
				}
				if valErr := registry.ValidatePolicy(proposed, stored); valErr != nil {
					return valErr
				}

				if isUserGrant {
					if identityErr := checkSignInMethodsActor(lockedUser, tokenSubject); identityErr != nil {
						return identityErr
					}
					// If the console loses a whole level, report the first affected client below.
					if registry.BlockedLevel(proposed.ForClient(lockedConsole), stored) == 0 {
						if accessErr := registry.ValidateAdminSignInAccess(proposed, stored, lockedUser, lockedConsole); accessErr != nil {
							return accessErr
						}
					}
				}

				clients, readErr := database.GetAllClients(r.Context(), tx)
				if readErr != nil {
					return readErr
				}
				if err := validateClientMethods(registry, proposed, stored, clients); err != nil {
					return err
				}
				policyChange = registry.DetectPolicyChange(stored, proposed)
				l1JSON, l2JSON, encErr := signinmethods.EncodePolicy(proposed)
				if encErr != nil {
					return encErr
				}
				stored.SignInMethodsLevel1 = l1JSON
				stored.SignInMethodsLevel2 = l2JSON
				return nil
			},
			nil,
		)
		if err != nil {
			var fieldErr *fieldRefusal
			if errors.As(err, &fieldErr) {
				writeValidationError(w, r, err)
				return
			}
			var valErr *signinmethods.ValidationError
			if errors.As(err, &valErr) {
				writeValidationError(w, r, signInMethodsValidationRefusal(valErr))
				return
			}
			var accessErr *signinmethods.AdminAccessError
			if errors.As(err, &accessErr) {
				writeValidationError(w, r, signInMethodsAdminAccessRefusal(accessErr, signInMethodsLevelToken(accessErr.Level)))
				return
			}
			if refuseSignInMethodsActor(w, r, err) {
				return
			}
			writeInternalServerError(w, r, err)
			return
		}

		actorSource := audit.SignInMethodsActorSourceClient
		if isUserGrant {
			actorSource = audit.SignInMethodsActorSourceAdministrator
		}
		signinmethods.LogPolicyChange(r.Context(), auditLogger, signinmethods.PolicyChangeAudit{
			Change:       policyChange,
			ActorSource:  actorSource,
			LoggedInUser: callerSubject(r),
		})

		writeJSON(w, r, http.StatusOK, apimapping.ToSettingsSignInMethodsResponseWithRegistry(saved, registry))
	}
}

// Both deployment and console-client policy writes must protect the same administrator.
// A zero ID is reserved for client credentials.
func signInMethodsActor(w http.ResponseWriter, r *http.Request) (int64, string, bool) {
	token, ok := reqctx.ValidatedTokenFrom(r.Context())
	if !ok {
		writeInternalServerError(w, r, errs.New("an admin API request reached its handler with no validated access token"))
		return 0, "", false
	}
	id, hasActor := reqctx.ActingUserIDFrom(r.Context())
	if !hasActor && !liveness.IsUserBoundToken(token) {
		return 0, "", true
	}
	subject, hasSubject := liveness.Subject(token)
	if !hasActor || id <= 0 || !hasSubject {
		middleware.RefuseAPIAccessTokenVerdict(w, r, token, liveness.Verdict{Refusal: liveness.BlankSubject})
		return 0, "", false
	}
	return id, subject, true
}

func refuseSignInMethodsActor(w http.ResponseWriter, r *http.Request, err error) bool {
	var notLive *errSignInMethodsTokenNotLive
	if errors.As(err, &notLive) {
		token, _ := reqctx.ValidatedTokenFrom(r.Context())
		middleware.RefuseAPIAccessTokenVerdict(w, r, token, notLive.verdict)
		return true
	}
	if errors.Is(err, errSignInMethodsIdentityMismatch) {
		middleware.RefuseAPIInvalidToken(w, r, err)
		return true
	}
	return false
}

func checkSignInMethodsActor(actor *record.User, subject string) error {
	if actor == nil {
		return &errSignInMethodsTokenNotLive{verdict: liveness.Verdict{Refusal: liveness.UserNotFound}}
	}
	if !actor.Enabled {
		return &errSignInMethodsTokenNotLive{verdict: liveness.Verdict{Refusal: liveness.UserDisabled, User: actor}}
	}
	if actor.Subject != subject {
		return errSignInMethodsIdentityMismatch
	}
	return nil
}

// Client saves that change exclusions take the settings row for share. The
// exclusive lock held by the deployment save therefore stabilizes this list.
func validateClientMethods(registry *signinmethods.Registry, policy signinmethods.LevelPolicy, settings *record.Settings, clients []record.Client) error {
	var first *record.Client
	var blocked int
	for i := range clients {
		c := &clients[i]
		if c.DisabledSignInMethods == "" || c.DisabledSignInMethods == "[]" {
			continue
		}
		if level := registry.BlockedLevel(policy.ForClient(c), settings); level != 0 && (first == nil || c.ID < first.ID) {
			first, blocked = c, level
		}
	}
	if first == nil {
		return nil
	}
	return clientMethodRefusal(first, blocked, "level"+strconv.Itoa(blocked))
}

func clientMethodRefusal(c *record.Client, level int, field string) error {
	return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeClientMethodsBlocked, map[string]any{"client": c.ClientIdentifier, "level": level}), field)
}

// lockAdminConsoleClientTx acquires the full policy shared lock on the built-in admin console
// client row inside tx and revalidates its client_identifier on every attempt (#1110 decision 4).
func lockAdminConsoleClientTx(
	ctx context.Context,
	database signInPolicyDatabase,
	tx *sql.Tx,
	hintID int64,
) (*record.Client, error) {
	if hintID > 0 {
		locked, err := database.GetClientByIDForPolicyShare(ctx, tx, hintID)
		if err != nil {
			return nil, errs.Wrap(err, "unable to lock built-in admin console client")
		}
		if locked != nil && locked.ClientIdentifier == builtin.AdminConsoleClientIdentifier {
			return locked, nil
		}
	}

	found, err := database.GetClientByClientIdentifier(ctx, tx, builtin.AdminConsoleClientIdentifier)
	if err != nil {
		return nil, errs.Wrap(err, "unable to look up built-in admin console client")
	}
	if found == nil || found.ID <= 0 {
		return nil, nil
	}
	locked, err := database.GetClientByIDForPolicyShare(ctx, tx, found.ID)
	if err != nil {
		return nil, errs.Wrap(err, "unable to lock built-in admin console client")
	}
	if locked == nil || locked.ClientIdentifier != builtin.AdminConsoleClientIdentifier {
		return nil, nil
	}
	return locked, nil
}

type parsedSignInMethodsPutBody struct {
	level1    []string
	level1Err error
	level2    []string
	level2Err error
}

// parseSignInMethodsPutBody enforces decision 6's endpoint-specific strict JSON checks:
//   - single JSON object with no trailing data;
//   - only exact-case keys "level1" and "level2", each at most once (any extra, mis-cased or
//     duplicate key yields errSignInMethodsInvalidBody -> 400 INVALID_REQUEST_BODY);
//   - missing, null, non-array or non-string items recorded per level so the handler can report
//     the first error in strict level order (level1 structure/policy, then level2 structure/policy)
//     with JSON Pointers (/level1, /level2, /level1/0, ...).
func parseSignInMethodsPutBody(bodyReader io.Reader) (parsedSignInMethodsPutBody, error) {
	raw, err := io.ReadAll(bodyReader)
	if err != nil {
		return parsedSignInMethodsPutBody{}, errSignInMethodsInvalidBody
	}
	obj, err := parseStrictJSONObject(raw)
	if err != nil {
		return parsedSignInMethodsPutBody{}, errSignInMethodsInvalidBody
	}

	var rawL1, rawL2 json.RawMessage
	var hasL1, hasL2 bool
	for _, f := range obj.fields {
		switch f.key {
		case "level1":
			if hasL1 {
				return parsedSignInMethodsPutBody{}, errSignInMethodsInvalidBody
			}
			hasL1 = true
			rawL1 = f.raw
		case "level2":
			if hasL2 {
				return parsedSignInMethodsPutBody{}, errSignInMethodsInvalidBody
			}
			hasL2 = true
			rawL2 = f.raw
		default:
			return parsedSignInMethodsPutBody{}, errSignInMethodsInvalidBody
		}
	}

	level1, level1Err := parseSignInMethodsLevelList(1, hasL1, rawL1)
	level2, level2Err := parseSignInMethodsLevelList(2, hasL2, rawL2)
	return parsedSignInMethodsPutBody{
		level1:    level1,
		level1Err: level1Err,
		level2:    level2,
		level2Err: level2Err,
	}, nil
}

func parseSignInMethodsLevelList(level int, present bool, raw json.RawMessage) ([]string, error) {
	token := signInMethodsLevelToken(level)
	args := map[string]any{"level": level}
	if !present || isJSONNull(raw) {
		return nil, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsLevelRequired, args), token)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsLevelInvalidList, args), token)
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsLevelInvalidList, args), token)
	}
	items := make([]string, len(rawItems))
	for i, item := range rawItems {
		trimmedItem := bytes.TrimSpace(item)
		if len(trimmedItem) == 0 || trimmedItem[0] != '"' {
			return nil, refusalAt(
				i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsItemNotString, args),
				token, strconv.Itoa(i),
			)
		}
		var s string
		if err := json.Unmarshal(trimmedItem, &s); err != nil {
			return nil, refusalAt(
				i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsItemNotString, args),
				token, strconv.Itoa(i),
			)
		}
		items[i] = s
	}
	return items, nil
}

func signInMethodsLevelToken(level int) string {
	return strings.TrimPrefix(signinmethodadvice.LevelFieldPointer(level), "/")
}

func signInMethodsValidationRefusal(valErr *signinmethods.ValidationError) error {
	token := signInMethodsLevelToken(valErr.Level)
	args := map[string]any{"level": valErr.Level}

	var code string
	switch valErr.Reason {
	case signinmethods.ValidationReasonEmpty:
		code = i18n.ErrCodeSettingsSignInMethodsLevelEmpty
	case signinmethods.ValidationReasonUnknownMethod:
		code = i18n.ErrCodeSettingsSignInMethodsUnknownMethod
	case signinmethods.ValidationReasonReservedMethod:
		code = i18n.ErrCodeSettingsSignInMethodsReservedMethod
	case signinmethods.ValidationReasonFallbackMethod:
		code = i18n.ErrCodeSettingsSignInMethodsFallbackMethod
	case signinmethods.ValidationReasonWrongLevel:
		code = i18n.ErrCodeSettingsSignInMethodsWrongLevel
	case signinmethods.ValidationReasonUnavailableMethod:
		code = i18n.ErrCodeSettingsSignInMethodsUnavailableMethod
	case signinmethods.ValidationReasonDuplicateMethod:
		code = i18n.ErrCodeSettingsSignInMethodsDuplicateMethod
	case signinmethods.ValidationReasonNoLevel2SetupRoute:
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsNoLevel2SetupRoute, nil), token)
	default:
		code = i18n.ErrCodeSettingsSignInMethodsUnknownMethod
	}

	localized := i18n.NewLocalizedError(code, args)
	if valErr.Index >= 0 {
		return refusalAt(localized, token, strconv.Itoa(valErr.Index))
	}
	return refusalAt(localized, token)
}

func signInMethodsAdminAccessRefusal(accessErr *signinmethods.AdminAccessError, token string) error {
	switch accessErr.Reason {
	case signinmethods.AdminAccessReasonConsoleClientUnavailable:
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsAdminConsoleClientUnavailable, nil), token)
	case signinmethods.AdminAccessReasonSelectiveRequiresPwd:
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsAdminSelectiveRequiresPwd, nil), token)
	case signinmethods.AdminAccessReasonLevel2Unusable:
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsAdminLevel2Unusable, nil), token)
	case signinmethods.AdminAccessReasonVerificationRequiresOTP:
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsAdminVerificationRequiresOTP, nil), token)
	default:
		return refusalAt(i18n.NewLocalizedError(i18n.ErrCodeSettingsSignInMethodsAdminLevel1Unusable, nil), token)
	}
}
