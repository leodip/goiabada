package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/rfc3986"
)

// The three ways the row read under the client's lock refuses a save the earlier read let through.
var (
	// errBackchannelLogoutHTTPNotAllowed is an http URI on a client that may no longer have one: one
	// made public since it was loaded.
	errBackchannelLogoutHTTPNotAllowed = errors.New("an http back-channel logout URI on a client that may not have one")
	// errBackchannelLogoutURIInvalidSyntax is a rule-breaking URI that matched the client's stored
	// row when loaded, but no longer matches the row read under the lock because another save
	// corrected or cleared it (#712 decision 9).
	errBackchannelLogoutURIInvalidSyntax = errors.New("a back-channel logout URI breaking RFC 3986 syntax after the stored row changed")
	// errBackchannelLogoutURICeiling is a save below authserver:manage that, compared with the row,
	// sets the URI or changes it: another save changed the URI since this one's caller loaded it.
	errBackchannelLogoutURICeiling = errors.New("a back-channel logout URI change reserved to authserver:manage")
)

// resolveBackchannelLogoutURI decides the URI a save writes and whether it matched the stored row
// verbatim before trimming (#712 decisions 9 and 20). A value equal to stored is kept byte for
// byte and skips the RFC 3986 syntax check; any other value is trimmed as usual.
func resolveBackchannelLogoutURI(rawURI, stored string) (uri string, unchanged bool) {
	if rawURI == stored {
		return rawURI, true
	}
	return strings.TrimSpace(rawURI), false
}

// HandleClientBackchannelLogoutPut - PUT /api/v1/admin/clients/{id}/backchannel-logout
//
// Sets a client's back-channel logout URI, where the auth server POSTs a logout token when a session
// the client was on ends, and whether the client requires the session identifier in every one
// (OpenID Connect Back-Channel Logout 1.0 section 2.2), and answers the client (#784 decision 9).
//
// backchannelLogoutSessionRequired is required. The caller either sends backchannelLogoutUri (an
// empty value clears it) or sets keepBackchannelLogoutUri to true, which preserves whatever URI
// the client row holds when read under the client's lock (#1127 decision 16) and ignores any
// backchannelLogoutUri sent beside it; omitting backchannelLogoutUri without
// keepBackchannelLogoutUri is refused with 400. A URI follows decision
// 6's rule, urlmatch.CheckBackchannelLogoutURI: https on any client,
// http only on a confidential one an administrator created (urlmatch.BackchannelLogoutHTTPAllowed),
// the same rule the sender holds a stored URI to, decided again on the row read under the client's
// lock, as the other client saves decide what they preserve. Beside it, a newly set or changed URI
// must also be valid RFC 3986 absolute-URI syntax (#712 decision 9): a save sending the stored URI
// back verbatim skips the RFC 3986 check and keeps the value byte for byte, judged again against
// the row read under the lock and against the value as sent before trimming (#712 decisions 9 and
// 20). A non-empty URI is refused for a client with neither the authorization code nor the implicit
// flow, including a stored URI sent back unchanged; turning both flows off leaves a stored URI in
// place, and an empty URI can still clear it whatever the client's flows.
//
// Only an authserver:manage token sets a URI or changes the stored one, since an administrator's URI
// reaches any address the auth server can (#784 decision 15); clearing it, or changing the flag
// alone, stays open to authserver:manage-clients. The administrator-client ceiling comes first,
// before and inside the transaction: every caller takes AcquireManagePermissionRow first and
// AcquireClientRow second on every attempt, re-reads the client (answering 404 NOT_FOUND without
// audit if it disappeared), and callers below authserver:manage re-check the target ceiling ahead
// of the locked-row HTTP, URI-ceiling and RFC 3986 checks (#1135 decisions 2, 3, 4 and 5). For an
// allowed target, the URI ceiling is decided before the transaction against the row as read, and
// the comparison is made again under the lock, as the decision compares it: a save below
// authserver:manage carrying back a URI another save changed meanwhile would set a URI the ceiling
// never judged, and is refused as the first comparison refuses, 403 MANAGE_SCOPE_REQUIRED and
// administrator_change_refused, once the transaction has rolled back.
// updated_client_backchannel_logout is recorded once the save has committed.
func HandleClientBackchannelLogoutPut(
	database clientsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for back-channel logout update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateClientBackchannelLogoutRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		// Absent or null is refused rather than read as empty or false: a body that leaves a field
		// out must not clear it, unless keepBackchannelLogoutUri asks to keep the stored address
		// (#1127 decision 16).
		if !req.KeepBackchannelLogoutURI && req.BackchannelLogoutURI == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIRequired, nil))
			return
		}
		if req.BackchannelLogoutSessionRequired == nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutSessionRequiredRequired, nil))
			return
		}
		var rawURI, uri string
		var unchanged bool
		if req.KeepBackchannelLogoutURI {
			uri, unchanged = client.BackchannelLogoutURI, true
		} else {
			rawURI = *req.BackchannelLogoutURI
			uri, unchanged = resolveBackchannelLogoutURI(rawURI, client.BackchannelLogoutURI)
		}
		sessionRequired := *req.BackchannelLogoutSessionRequired
		// Track whether this save passed the initial read only by carrying back a marked stored
		// URI verbatim (one that breaks RFC 3986 syntax, including a trailing Unicode space such
		// as U+00A0). On each transaction attempt, that exact value must still be on the locked
		// row before it can be carried back (#712 decisions 9 and 20).
		reliedOnSyntaxException := !req.KeepBackchannelLogoutURI && uri != "" && unchanged && !rfc3986.IsAbsoluteURI(uri)

		if uri != "" {
			settings, ok := reqctx.SettingsFrom(r.Context())
			if !ok {
				writeInternalServerError(w, r, reqctx.ErrNoSettings)
				return
			}
			if !client.HasBrowserSignIn(settings.ImplicitFlowEnabled) {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutNoSignInFlow, nil))
				return
			}
			if refusal := backchannelLogoutURIRefusal(uri, client, unchanged); refusal != nil {
				writeValidationError(w, r, refusal)
				return
			}
		}

		// Only authserver:manage writes to an administrator client (#402 decision 1), and only
		// authserver:manage sets or changes the URI (#784 decision 15). Both are re-checked inside
		// the transaction under the administrators' and client row locks (#1135 decisions 2, 3 and 4).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		if !backchannelLogoutURICeilingAllows(w, r, auditLogger, client, uri) {
			return
		}
		holdsManage := callerHoldsManage(r)
		canSetBackchannelLogoutURI := callerCanSetBackchannelLogoutURI(r)

		// Opened through RunInTransaction, so a deadlock reruns the locks, the read, the ceiling
		// rechecks and the write together; each attempt decides from the row read under its own
		// locks and writes fixed values, and nothing reaches the response from inside it (#301).
		var saved *record.Client
		// httpRefusal is the refusal of an http URI the row under the lock no longer allows, and
		// refusedRow/refusedURI the row and resolved URI the ceiling refused under the lock, each
		// assigned by the attempt that returned its error.
		var httpRefusal error
		var refusedRow *record.Client
		var refusedURI string
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			saved = nil
			httpRefusal, refusedRow, refusedURI = nil, nil, ""
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if acquireErr := database.AcquireClientRow(r.Context(), tx, client.ID); acquireErr != nil {
				return acquireErr
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return readErr
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			var uriUnderLock string
			var unchangedUnderLock bool
			if req.KeepBackchannelLogoutURI {
				uriUnderLock, unchangedUnderLock = current.BackchannelLogoutURI, true
			} else {
				uriUnderLock, unchangedUnderLock = resolveBackchannelLogoutURI(rawURI, current.BackchannelLogoutURI)
				if reliedOnSyntaxException && !unchangedUnderLock {
					// Keep rawURI untrimmed so a concurrent clear or replacement cannot turn a
					// trailing-space carry-back into a newly trimmed destination (#712 decision 9).
					uriUnderLock = rawURI
				}
			}
			if uriUnderLock != "" && urlmatch.CheckBackchannelLogoutURI(uriUnderLock, urlmatch.BackchannelLogoutHTTPAllowed(current.IsPublic, current.CreatedViaDCR)) == urlmatch.BackchannelLogoutURIPlainHTTP {
				httpRefusal = backchannelLogoutHTTPRefusal(uriUnderLock, current)
				return errBackchannelLogoutHTTPNotAllowed
			}
			// Preserve the restricted caller's 403 MANAGE_SCOPE_REQUIRED and after-rollback audit
			// before the new RFC 3986 syntax refusal when the locked row makes this a reserved
			// URI change (#712 decision 9).
			if !canSetBackchannelLogoutURI && backchannelLogoutURIChangeReserved(current.BackchannelLogoutURI, uriUnderLock) {
				refusedRow = current
				refusedURI = uriUnderLock
				return errBackchannelLogoutURICeiling
			}
			if uriUnderLock != "" && !unchangedUnderLock && !rfc3986.IsAbsoluteURI(uriUnderLock) {
				return errBackchannelLogoutURIInvalidSyntax
			}
			if setErr := database.SetClientBackchannelLogout(r.Context(), tx, client.ID, uriUnderLock, sessionRequired); setErr != nil {
				return setErr
			}
			current.BackchannelLogoutURI = uriUnderLock
			current.BackchannelLogoutSessionRequired = sessionRequired
			saved = current
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		switch {
		case errors.Is(err, errClientNotFound):
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		case errors.Is(err, errBackchannelLogoutHTTPNotAllowed):
			writeValidationError(w, r, httpRefusal)
			return
		case errors.Is(err, errBackchannelLogoutURIInvalidSyntax):
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIInvalidSyntax, nil))
			return
		case errors.Is(err, errBackchannelLogoutURICeiling):
			// The same ceiling as before the transaction, judging the row read under the lock, so the
			// same refusal and record, written now that the transaction has rolled back.
			if !backchannelLogoutURICeilingAllows(w, r, auditLogger, refusedRow, refusedURI) {
				return
			}
			writeInternalServerError(w, r, errs.New("the back-channel logout URI ceiling refused under the client's row and allowed after it"), "client_id", client.ID)
			return
		case err != nil:
			writeInternalServerError(w, r, errs.Wrap(err, "database error updating client back-channel logout"), "client_id", client.ID)
			return
		}

		// The save has committed: it is recorded now, before the reads building the answer, whose
		// failure answers 500 but does not undo the change.
		auditLogger.Log(r.Context(), audit.EventUpdatedClientBackchannelLogout, map[string]interface{}{
			"client_id":      saved.ID,
			"logged_in_user": callerSubject(r),
		})

		if err := database.ClientLoadRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client redirect URIs after back-channel logout update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadPostLogoutRedirectURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client sign-out redirect URIs after back-channel logout update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadAccountReturnURIs(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client account return URIs after back-channel logout update"), "client_id", saved.ID)
			return
		}
		if err := database.ClientLoadWebOrigins(r.Context(), nil, saved); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client web origins after back-channel logout update"), "client_id", saved.ID)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateClientResponse{Client: *apimapping.ToClientResponse(r.Context(), saved)})
	}
}

// backchannelLogoutURIRefusal is the admin API's refusal of a back-channel logout URI that breaks
// decision 6's rule for client, or (when not carried back unchanged) RFC 3986 absolute-URI syntax
// (#712 decisions 9 and 10), in the request's language, or nil for one it admits.
func backchannelLogoutURIRefusal(uri string, client *record.Client, unchanged bool) error {
	switch urlmatch.CheckBackchannelLogoutURI(uri, urlmatch.BackchannelLogoutHTTPAllowed(client.IsPublic, client.CreatedViaDCR)) {
	case urlmatch.BackchannelLogoutURIAcceptable:
		if !unchanged && !rfc3986.IsAbsoluteURI(uri) {
			return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIInvalidSyntax, nil)
		}
		return nil
	case urlmatch.BackchannelLogoutURITooLong:
		if urlmatch.OmitURIInRefusal(uri) {
			return &codedRefusal{
				code:    i18n.ErrCodeClientBackchannelLogoutURITooLong,
				message: i18n.NewLocalizedError(errcode.ClientBackchannelLogoutURITooLongNoURI, map[string]any{"length": len(uri), "max": urlmatch.BackchannelLogoutURIMaxBytes}),
			}
		}
		// The message names the value by its beginning rather than echoing the whole body back.
		return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURITooLong, map[string]any{
			"length": len(uri), "max": urlmatch.BackchannelLogoutURIMaxBytes, "prefix": strings.ToValidUTF8(uri[:80], "")})
	case urlmatch.BackchannelLogoutURISchemeNotHTTP:
		if urlmatch.OmitURIInRefusal(uri) {
			return &codedRefusal{
				code:    i18n.ErrCodeClientBackchannelLogoutURISchemeInvalid,
				message: i18n.NewLocalizedError(errcode.ClientBackchannelLogoutURISchemeInvalidNoURI, nil),
			}
		}
		return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURISchemeInvalid, map[string]any{"uri": uri})
	case urlmatch.BackchannelLogoutURIUserinfo:
		return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIUserinfo, nil)
	case urlmatch.BackchannelLogoutURIPlainHTTP:
		return backchannelLogoutHTTPRefusal(uri, client)
	default:
		if urlmatch.OmitURIInRefusal(uri) {
			return &codedRefusal{
				code:    i18n.ErrCodeClientBackchannelLogoutURIInvalid,
				message: i18n.NewLocalizedError(errcode.ClientBackchannelLogoutURIInvalidNoURI, nil),
			}
		}
		return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIInvalid, map[string]any{"uri": uri})
	}
}

// backchannelLogoutHTTPRefusal is the refusal of an http URI on client, which may not have one: a
// self-registered client, of either type, or a public one an administrator created. It leaves the
// URI out whenever its raw text contains "@" (#1034).
func backchannelLogoutHTTPRefusal(uri string, client *record.Client) error {
	if client.CreatedViaDCR {
		if urlmatch.OmitURIInRefusal(uri) {
			return &codedRefusal{
				code:    i18n.ErrCodeClientBackchannelLogoutURIHTTPSelfRegistered,
				message: i18n.NewLocalizedError(errcode.ClientBackchannelLogoutURIHTTPSelfRegisteredNoURI, nil),
			}
		}
		return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIHTTPSelfRegistered, map[string]any{"uri": uri})
	}
	if urlmatch.OmitURIInRefusal(uri) {
		return &codedRefusal{
			code:    i18n.ErrCodeClientBackchannelLogoutURIHTTPPublicClient,
			message: i18n.NewLocalizedError(errcode.ClientBackchannelLogoutURIHTTPPublicClientNoURI, nil),
		}
	}
	return i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIHTTPPublicClient, map[string]any{"uri": uri})
}
