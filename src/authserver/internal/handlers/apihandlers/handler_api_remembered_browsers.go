package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/oauth"
)

const manageAccountScope = builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

// rememberedBrowsersListDatabase is the narrow port required by both active remembered-browser
// list handlers to read locked owner, settings, and entry rows through rememberedbrowser.ListActiveEntries.
type rememberedBrowsersListDatabase interface {
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetRememberedBrowsersByUserIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// accountRememberedBrowsersDatabase extends rememberedBrowsersListDatabase with subject resolution
// for the authenticated Account API caller.
type accountRememberedBrowsersDatabase interface {
	rememberedBrowsersListDatabase

	GetUserBySubject(ctx context.Context, tx *sql.Tx, subject string) (*record.User, error)
}

// rememberedBrowsersWriteDatabase is the shared narrow port for transactional remembered-browser
// forget writes: locking owner(s), settings, and client in project order, re-evaluating live
// access-token authority on the transaction, and deleting matching rows for the owner (#1170
// decisions 2 and 3).
type rememberedBrowsersWriteDatabase interface {
	liveness.Database

	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetSettingsByIDForShare(ctx context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error)
	GetClientByIDForPolicyShare(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	DeleteRememberedBrowserByUserIDAndManagementID(ctx context.Context, tx *sql.Tx, userID int64, managementID string) (bool, error)
	DeleteRememberedBrowsersByUserID(ctx context.Context, tx *sql.Tx, userID int64) (int64, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// accountRememberedBrowsersWriteDatabase extends rememberedBrowsersWriteDatabase with the shared
// administrators' lock so self-service forget writes serialize against concurrent authority edits
// without blocking unrelated account callers (#1170 decision 3).
type accountRememberedBrowsersWriteDatabase interface {
	rememberedBrowsersWriteDatabase

	AcquireManagePermissionRowForShare(ctx context.Context, tx *sql.Tx) (int64, error)
}

// adminRememberedBrowsersWriteDatabase extends rememberedBrowsersWriteDatabase with the exclusive
// administrators' lock and user target ceiling reads for Admin API forget writes (#1170 decision 3).
type adminRememberedBrowsersWriteDatabase interface {
	rememberedBrowsersWriteDatabase
	userTargetPolicyDatabase

	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
}

type errRememberedBrowserTokenInvalid struct {
	err error
}

func (e *errRememberedBrowserTokenInvalid) Error() string {
	return "access token is no longer valid"
}

func (e *errRememberedBrowserTokenInvalid) Unwrap() error {
	return e.err
}

type errRememberedBrowserTokenNotLive struct {
	verdict liveness.Verdict
}

func (e *errRememberedBrowserTokenNotLive) Error() string {
	return "access token is no longer live"
}

var (
	errRememberedBrowserUserContextRequired = errors.New("user-bound access token required")
	errRememberedBrowserInsufficientScope   = errors.New("insufficient scope")
)

type rememberedBrowserForgetOutcome struct {
	ownerID       int64
	affectedCount int64
}

// HandleAccountRememberedBrowsersGet - GET /api/v1/account/remembered-browsers
// Lists the authenticated user's currently active remembered browsers (#1170 decisions 2, 3 and 6).
func HandleAccountRememberedBrowsersGet(database accountRememberedBrowsersDatabase) http.HandlerFunc {
	return handleAccountRememberedBrowsersGetWithClock(database, time.Now)
}

func handleAccountRememberedBrowsersGetWithClock(database accountRememberedBrowsersDatabase, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		writeActiveRememberedBrowsers(w, r, database, user.ID, settings.ID, now)
	}
}

// HandleUserRememberedBrowsersGet - GET /api/v1/admin/users/{id}/remembered-browsers
// Lists the selected user's currently active remembered browsers (#1170 decisions 2, 3 and 6).
func HandleUserRememberedBrowsersGet(database rememberedBrowsersListDatabase) http.HandlerFunc {
	return handleUserRememberedBrowsersGetWithClock(database, time.Now)
}

func handleUserRememberedBrowsersGetWithClock(database rememberedBrowsersListDatabase, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseRememberedBrowserAdminUserID(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		writeActiveRememberedBrowsers(w, r, database, id, settings.ID, now)
	}
}

func parseRememberedBrowserAdminUserID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	idStr := r.PathValue("id")
	if idStr == "" {
		writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
		return 0, false
	}

	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeJSONError(w, "Invalid user ID format", "VALIDATION_ERROR", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func writeActiveRememberedBrowsers(
	w http.ResponseWriter,
	r *http.Request,
	database rememberedBrowsersListDatabase,
	userID int64,
	settingsID int64,
	now func() time.Time,
) {
	entries, err := rememberedbrowser.ListActiveEntries(r.Context(), database, rememberedbrowser.ListRequest{
		UserID:       userID,
		SettingsID:   settingsID,
		RequireOwner: true,
		Now:          now,
	})
	if err != nil {
		if errors.Is(err, rememberedbrowser.ErrOwnerNotFound) {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		writeInternalServerError(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, api.GetRememberedBrowsersResponse{
		RememberedBrowsers: apimapping.ToRememberedBrowserResponses(entries),
	})
}

// HandleAccountRememberedBrowserDelete - DELETE /api/v1/account/remembered-browsers/{managementId}
// Forgets one remembered browser owned by the authenticated user after re-evaluating live token
// authority under lock (#1170 decisions 2, 3, 5 and 12).
func HandleAccountRememberedBrowserDelete(database accountRememberedBrowsersWriteDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return handleAccountRememberedBrowserDeleteWithClock(database, auditLogger, time.Now)
}

func handleAccountRememberedBrowserDeleteWithClock(database accountRememberedBrowsersWriteDatabase, auditLogger AuditLogger, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handleAccountRememberedBrowserForget(w, r, database, auditLogger, now, false, r.PathValue("managementId"))
	}
}

// HandleAccountRememberedBrowsersForgetAllPost - POST /api/v1/account/remembered-browsers/forget-all
// Forgets all remembered browsers (active and stale) owned by the authenticated user after
// re-evaluating live token authority under lock (#1170 decisions 2, 3, 5 and 12).
func HandleAccountRememberedBrowsersForgetAllPost(database accountRememberedBrowsersWriteDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return handleAccountRememberedBrowsersForgetAllPostWithClock(database, auditLogger, time.Now)
}

func handleAccountRememberedBrowsersForgetAllPostWithClock(database accountRememberedBrowsersWriteDatabase, auditLogger AuditLogger, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handleAccountRememberedBrowserForget(w, r, database, auditLogger, now, true, "")
	}
}

func handleAccountRememberedBrowserForget(
	w http.ResponseWriter,
	r *http.Request,
	database accountRememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	now func() time.Time,
	forgetAll bool,
	managementID string,
) {
	jwtToken, subject, ok := accountCaller(w, r)
	if !ok {
		return
	}

	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		writeInternalServerError(w, r, reqctx.ErrNoSettings)
		return
	}
	if settings.ID <= 0 {
		writeInternalServerError(w, r, errs.New("settings ID is required"))
		return
	}

	ownerID, hasOwner := reqctx.ActingUserIDFrom(r.Context())
	if !hasOwner || ownerID <= 0 {
		if !liveness.IsUserBoundToken(jwtToken) {
			middleware.RefuseAPIUserContextRequired(w, r, jwtToken)
			return
		}
		if !jwtToken.HasScope(manageAccountScope) {
			middleware.RefuseAPIInsufficientScope(w, r)
			return
		}
		user, err := database.GetUserBySubject(r.Context(), nil, subject)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		ownerID = user.ID
	}

	clientID, err := resolveForgetLockClientID(r.Context(), database, r, jwtToken)
	if err != nil {
		writeInternalServerError(w, r, err)
		return
	}

	var committed rememberedBrowserForgetOutcome
	err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
		committed = rememberedBrowserForgetOutcome{}

		// Shared administrators' lock serializes against concurrent permission/role/group edits
		// while letting unrelated account callers proceed concurrently (#1170 decision 3).
		if _, lockErr := database.AcquireManagePermissionRowForShare(r.Context(), tx); lockErr != nil {
			return errs.Wrap(lockErr, "unable to take the shared administrators' lock")
		}
		acquired, lockErr := rememberedbrowser.AcquireLocksTx(r.Context(), database, tx, rememberedbrowser.LockRequest{
			UserIDs:    []int64{ownerID},
			SettingsID: settings.ID,
			ClientID:   clientID,
		})
		if lockErr != nil {
			return lockErr
		}
		if acquired.Settings == nil {
			return errs.New("locked settings row not found")
		}

		attemptNow := now().UTC()
		if expErr := signingkeys.ValidateTokenExpirationAt(jwtToken, attemptNow); expErr != nil {
			return &errRememberedBrowserTokenInvalid{err: expErr}
		}

		verdict, liveErr := liveness.AccessTokenTx(r.Context(), database, tx, jwtToken, acquired.Settings, attemptNow)
		if liveErr != nil {
			return liveErr
		}
		if !verdict.Live() {
			return &errRememberedBrowserTokenNotLive{verdict: verdict}
		}
		if !liveness.IsUserBoundToken(jwtToken) {
			return errRememberedBrowserUserContextRequired
		}
		if !jwtToken.HasScope(manageAccountScope) {
			return errRememberedBrowserInsufficientScope
		}

		lockedOwner := acquired.User(ownerID)
		if lockedOwner == nil {
			return errAccountGone
		}
		if verdict.User == nil || lockedOwner.ID != ownerID || verdict.User.ID != lockedOwner.ID || lockedOwner.Subject != subject {
			return errs.New("locked remembered-browser owner does not match authorized caller")
		}

		affected, delErr := executeRememberedBrowserForgetTx(r.Context(), database, tx, lockedOwner.ID, forgetAll, managementID)
		if delErr != nil {
			return delErr
		}
		committed = rememberedBrowserForgetOutcome{
			ownerID:       lockedOwner.ID,
			affectedCount: affected,
		}
		return nil
	})
	if handleRememberedBrowserWriteError(w, r, auditLogger, jwtToken, err) {
		return
	}

	if committed.affectedCount > 0 {
		reason := audit.RememberedBrowserReasonForgotten
		if forgetAll {
			reason = audit.RememberedBrowserReasonForgottenAll
		}
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        committed.ownerID,
			Reason:        reason,
			AffectedCount: committed.affectedCount,
			ActorSource:   audit.RememberedBrowserActorSourceSelf,
			LoggedInUser:  subject,
		})
	}

	writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
}

// HandleUserRememberedBrowserDelete - DELETE /api/v1/admin/users/{id}/remembered-browsers/{managementId}
// Forgets one remembered browser for the selected user after taking the administrators' lock,
// locking involved users in ascending order, re-evaluating live token authority, and rechecking
// the target ceiling below authserver:manage (#1170 decisions 2, 3, 5 and 12).
func HandleUserRememberedBrowserDelete(database adminRememberedBrowsersWriteDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return handleUserRememberedBrowserDeleteWithClock(database, auditLogger, time.Now)
}

func handleUserRememberedBrowserDeleteWithClock(database adminRememberedBrowsersWriteDatabase, auditLogger AuditLogger, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handleUserRememberedBrowserForget(w, r, database, auditLogger, now, false, r.PathValue("managementId"))
	}
}

// HandleUserRememberedBrowsersForgetAllPost - POST /api/v1/admin/users/{id}/remembered-browsers/forget-all
// Forgets all remembered browsers (active and stale) for the selected user after taking the
// administrators' lock, locking involved users in ascending order, re-evaluating live token
// authority, and rechecking the target ceiling below authserver:manage (#1170 decisions 2, 3, 5 and 12).
func HandleUserRememberedBrowsersForgetAllPost(database adminRememberedBrowsersWriteDatabase, auditLogger AuditLogger) http.HandlerFunc {
	return handleUserRememberedBrowsersForgetAllPostWithClock(database, auditLogger, time.Now)
}

func handleUserRememberedBrowsersForgetAllPostWithClock(database adminRememberedBrowsersWriteDatabase, auditLogger AuditLogger, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handleUserRememberedBrowserForget(w, r, database, auditLogger, now, true, "")
	}
}

func handleUserRememberedBrowserForget(
	w http.ResponseWriter,
	r *http.Request,
	database adminRememberedBrowsersWriteDatabase,
	auditLogger AuditLogger,
	now func() time.Time,
	forgetAll bool,
	managementID string,
) {
	targetUserID, ok := parseRememberedBrowserAdminUserID(w, r)
	if !ok {
		return
	}

	settings, ok := reqctx.SettingsFrom(r.Context())
	if !ok {
		writeInternalServerError(w, r, reqctx.ErrNoSettings)
		return
	}
	if settings.ID <= 0 {
		writeInternalServerError(w, r, errs.New("settings ID is required"))
		return
	}

	jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
	if !ok {
		writeInternalServerError(w, r, errs.New("an admin API request reached its handler with no validated access token"))
		return
	}

	userIDs := []int64{targetUserID}
	if liveness.IsUserBoundToken(jwtToken) {
		if actingID, hasActing := reqctx.ActingUserIDFrom(r.Context()); hasActing && actingID > 0 {
			userIDs = append(userIDs, actingID)
		} else if sub, hasSub := liveness.Subject(jwtToken); hasSub {
			callerUser, lookupErr := database.GetUserBySubject(r.Context(), nil, sub)
			if lookupErr != nil {
				writeInternalServerError(w, r, lookupErr)
				return
			}
			if callerUser != nil && callerUser.ID > 0 {
				userIDs = append(userIDs, callerUser.ID)
			}
		}
	}

	clientID, err := resolveForgetLockClientID(r.Context(), database, r, jwtToken)
	if err != nil {
		writeInternalServerError(w, r, err)
		return
	}

	holdsManage := jwtToken.HasScope(manageScope)
	var committed rememberedBrowserForgetOutcome
	err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
		committed = rememberedBrowserForgetOutcome{}

		// Take the administrators' lock first on every attempt, even for authserver:manage,
		// before locking involved users in ascending order, settings, and client (#1170 decision 3).
		if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
			return errs.Wrap(lockErr, "unable to take the administrators' lock")
		}
		acquired, lockErr := rememberedbrowser.AcquireLocksTx(r.Context(), database, tx, rememberedbrowser.LockRequest{
			UserIDs:    userIDs,
			SettingsID: settings.ID,
			ClientID:   clientID,
		})
		if lockErr != nil {
			return lockErr
		}
		if acquired.Settings == nil {
			return errs.New("locked settings row not found")
		}

		attemptNow := now().UTC()
		if expErr := signingkeys.ValidateTokenExpirationAt(jwtToken, attemptNow); expErr != nil {
			return &errRememberedBrowserTokenInvalid{err: expErr}
		}

		verdict, liveErr := liveness.AccessTokenTx(r.Context(), database, tx, jwtToken, acquired.Settings, attemptNow)
		if liveErr != nil {
			return liveErr
		}
		if !verdict.Live() {
			return &errRememberedBrowserTokenNotLive{verdict: verdict}
		}
		if !abilities.SatisfiedBy(abilities.UsersSupport, jwtToken.HasScope) {
			return errRememberedBrowserInsufficientScope
		}
		if verdict.User != nil {
			lockedCaller := acquired.User(verdict.User.ID)
			if lockedCaller == nil || lockedCaller.ID != verdict.User.ID {
				return errs.New("locked acting user does not match authorized caller")
			}
		}

		lockedOwner := acquired.User(targetUserID)
		if lockedOwner == nil {
			return errAccountGone
		}
		if lockedOwner.ID != targetUserID {
			return errs.New("locked remembered-browser owner does not match target user")
		}

		if !holdsManage {
			if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, targetUserID); ceilingErr != nil {
				return ceilingErr
			}
		}

		affected, delErr := executeRememberedBrowserForgetTx(r.Context(), database, tx, lockedOwner.ID, forgetAll, managementID)
		if delErr != nil {
			return delErr
		}
		committed = rememberedBrowserForgetOutcome{
			ownerID:       lockedOwner.ID,
			affectedCount: affected,
		}
		return nil
	})
	if handleRememberedBrowserWriteError(w, r, auditLogger, jwtToken, err) {
		return
	}

	if committed.affectedCount > 0 {
		reason := audit.RememberedBrowserReasonForgotten
		if forgetAll {
			reason = audit.RememberedBrowserReasonForgottenAll
		}
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        committed.ownerID,
			Reason:        reason,
			AffectedCount: committed.affectedCount,
			ActorSource:   adminActorSource(r),
			LoggedInUser:  callerSubject(r),
		})
	}

	writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
}

func executeRememberedBrowserForgetTx(
	ctx context.Context,
	database rememberedBrowsersWriteDatabase,
	tx *sql.Tx,
	ownerID int64,
	forgetAll bool,
	managementID string,
) (int64, error) {
	if forgetAll {
		return database.DeleteRememberedBrowsersByUserID(ctx, tx, ownerID)
	}
	if !record.IsCanonicalRememberedBrowserManagementID(managementID) {
		return 0, nil
	}
	deleted, err := database.DeleteRememberedBrowserByUserIDAndManagementID(ctx, tx, ownerID, managementID)
	if err != nil {
		return 0, err
	}
	if !deleted {
		return 0, nil
	}
	return 1, nil
}

func resolveForgetLockClientID(ctx context.Context, database liveness.Database, r *http.Request, jwtToken oauth.JWTToken) (int64, error) {
	if clientID, ok := reqctx.ValidatedClientIDFrom(r.Context()); ok && clientID > 0 {
		return clientID, nil
	}
	if clientID, ok := jwtToken.IntClaim("client_internal_id"); ok && clientID > 0 {
		return clientID, nil
	}
	clientIdentifier := jwtToken.StringClaim("client_id")
	if clientIdentifier == "" {
		return 0, nil
	}
	client, err := database.GetClientByClientIdentifier(ctx, nil, clientIdentifier)
	if err != nil {
		return 0, errs.Wrap(err, "failed to look up client for remembered-browser write lock")
	}
	if client == nil {
		return 0, nil
	}
	return client.ID, nil
}

func handleRememberedBrowserWriteError(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger, jwtToken oauth.JWTToken, err error) bool {
	if err == nil {
		return false
	}
	var tokenInvalid *errRememberedBrowserTokenInvalid
	if errors.As(err, &tokenInvalid) {
		middleware.RefuseAPIInvalidToken(w, r, tokenInvalid.err)
		return true
	}
	var notLive *errRememberedBrowserTokenNotLive
	if errors.As(err, &notLive) {
		middleware.RefuseAPIAccessTokenVerdict(w, r, jwtToken, notLive.verdict)
		return true
	}
	if errors.Is(err, errRememberedBrowserUserContextRequired) {
		middleware.RefuseAPIUserContextRequired(w, r, jwtToken)
		return true
	}
	if errors.Is(err, errRememberedBrowserInsufficientScope) {
		middleware.RefuseAPIInsufficientScope(w, r)
		return true
	}
	if handleAdministratorChangeRefused(w, r, auditLogger, err) {
		return true
	}
	if errors.Is(err, errAccountGone) {
		writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
		return true
	}
	writeInternalServerError(w, r, err)
	return true
}
