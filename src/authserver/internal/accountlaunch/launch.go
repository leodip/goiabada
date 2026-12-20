// Package accountlaunch implements authserver's dedicated account-card launch parking,
// validation, coarse return URL construction, session-freshness evaluation, and browser-session
// launch/deletion-proof storage (#1275).
package accountlaunch

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/loopback"
)

const (
	// FlowQueryParameter names the browser-session launch context on authserver account-card URLs.
	FlowQueryParameter = "flow"

	// SignedInAgainParam marks a canonical card GET return after an internal step-up ceremony
	// completed, allowing the card GET guard to stop redirect loops instead of restarting forever.
	SignedInAgainParam = "signed_in_again"

	// MaxStateLength bounds the echoed opaque state value so return Location headers stay bounded.
	MaxStateLength = 2048

	// MaxUILocalesLength bounds the optional ui_locales hint.
	MaxUILocalesLength = 256
)

// ReturnStatus is the closed set of coarse outcome values returned to a client's return_to URI.
// No detailed account attributes or sensitive values are ever returned.
type ReturnStatus string

const (
	StatusDone      ReturnStatus = "done"
	StatusCancelled ReturnStatus = "cancelled"
	StatusDeleted   ReturnStatus = "deleted"
)

var (
	// ErrInvalidLaunch is returned when an account-card launch request fails validation.
	ErrInvalidLaunch = errors.New("invalid account launch request")

	// ErrRepeatedParameter is returned when an allowlisted launch parameter or request_handle
	// appears more than once.
	ErrRepeatedParameter = errors.New("repeated account launch parameter")

	// ErrParkedRequestUnavailable is returned when a request_handle is malformed, unknown,
	// expired, already consumed, or accompanied by other parameters.
	ErrParkedRequestUnavailable = errors.New("parked account launch request unavailable")

	// ErrInvalidReturnStatus is returned when BuildReturnURL is called with a status outside
	// done, cancelled, or deleted.
	ErrInvalidReturnStatus = errors.New("invalid account return status")

	// ErrInvalidReturnURI is returned when a return_to URI is not an emittable absolute URI.
	ErrInvalidReturnURI = errors.New("invalid account return URI")
)

var allowlistedLaunchParams = []string{
	"client_id",
	"id_token_hint",
	"return_to",
	"state",
	"ui_locales",
}

// LaunchDatabase is the narrow database port needed to validate an account-card launch.
type LaunchDatabase interface {
	idtokenhint.ClientLookup
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
}

// ParkingDatabase is what ParkLaunch needs: launch validation reads plus parked_requests INSERT.
type ParkingDatabase interface {
	LaunchDatabase
	parkedrequest.Parking
}

// ResolveDatabase is what ResolveLaunch needs: launch validation reads plus parked_requests claim.
type ResolveDatabase interface {
	LaunchDatabase
	parkedrequest.Consuming
}

// LaunchContext is a validated client-launched account-card request.
type LaunchContext struct {
	Client          *record.Client
	ClientID        string
	ExpectedSubject string
	ReturnTo        string
	State           string
	StatePresent    bool
	UILocales       string
}

// checkAllowlistedParams validates parameter multiplicity, extracts only the 5 allowlisted
// parameters (dropping any other fields such as prefilled action values), and checks bounds.
func checkAllowlistedParams(params url.Values) (
	clientID string,
	idTokenHint string,
	returnTo string,
	state string,
	statePresent bool,
	uiLocales string,
	err error,
) {
	for _, name := range allowlistedLaunchParams {
		if len(params[name]) > 1 {
			return "", "", "", "", false, "", errs.Wrapf(ErrRepeatedParameter, "parameter %q appeared more than once", name)
		}
	}

	clientID = params.Get("client_id")
	idTokenHint = params.Get("id_token_hint")
	returnTo = params.Get("return_to")
	if vals, ok := params["state"]; ok && len(vals) == 1 {
		statePresent = true
		state = vals[0]
	}
	uiLocales = strings.TrimSpace(params.Get("ui_locales"))

	if clientID == "" {
		return "", "", "", "", false, "", errs.Wrap(ErrInvalidLaunch, "client_id is required")
	}
	if idTokenHint == "" {
		return "", "", "", "", false, "", errs.Wrap(ErrInvalidLaunch, "id_token_hint is required")
	}
	if returnTo == "" {
		return "", "", "", "", false, "", errs.Wrap(ErrInvalidLaunch, "return_to is required")
	}
	if len(state) > MaxStateLength {
		return "", "", "", "", false, "", errs.Wrap(ErrInvalidLaunch, "state exceeds maximum length")
	}
	if len(uiLocales) > MaxUILocalesLength {
		return "", "", "", "", false, "", errs.Wrap(ErrInvalidLaunch, "ui_locales exceeds maximum length")
	}
	return clientID, idTokenHint, returnTo, state, statePresent, uiLocales, nil
}

// validateClientAndReturnTo verifies that client is enabled, supports browser sign-in, and has
// returnTo registered byte-for-byte in its Account return URIs (never falling back to RedirectURIs
// or PostLogoutRedirectURIs) and that returnTo is emittable.
func validateClientAndReturnTo(
	ctx context.Context,
	db LaunchDatabase,
	settings *record.Settings,
	client *record.Client,
	returnTo string,
) error {
	if client == nil {
		return errs.Wrap(ErrInvalidLaunch, "client not found")
	}
	if !client.Enabled {
		return errs.Wrap(ErrInvalidLaunch, "client is disabled")
	}
	if !client.HasBrowserSignIn(settings.ImplicitFlowEnabled) {
		return errs.Wrap(ErrInvalidLaunch, "client has no browser sign-in flow enabled")
	}
	if err := db.ClientLoadAccountReturnURIs(ctx, nil, client); err != nil {
		return errs.Wrap(err, "unable to load client account return URIs")
	}
	if len(client.AccountReturnURIs) == 0 {
		return errs.Wrap(ErrInvalidLaunch, "client has no registered account return URIs")
	}
	matched := false
	for _, entry := range client.AccountReturnURIs {
		if entry.URI == returnTo {
			matched = true
			break
		}
	}
	if !matched {
		return errs.Wrap(ErrInvalidLaunch, "return_to is not registered for client")
	}
	if !urlmatch.IsAbsoluteRedirectURI(returnTo) || loopback.IsPlainHTTPOff(returnTo) {
		return errs.Wrap(ErrInvalidReturnURI, "return_to is not an emittable URI")
	}
	return nil
}

// ValidateLaunch performs full validation of an account-card launch (whether direct GET or
// consumed from a parked POST request):
//   - refuses repeated allowlisted parameters and drops any non-allowlisted parameters;
//   - validates id_token_hint via the shared idtokenhint.Validate gates (JWE decrypt, signature,
//     ID-token JOSE header/typ, sub, iat, iss, aud == client_id, nbf <= now, exp present),
//     ignoring past exp and requiring no sid;
//   - verifies the client is enabled, has a browser sign-in flow, and has return_to registered
//     verbatim in client_account_return_uris and emittable.
func ValidateLaunch(
	ctx context.Context,
	db LaunchDatabase,
	settings *record.Settings,
	params url.Values,
	tokenParser idtokenhint.TokenParser,
	dataCipher *encryption.DataCipher,
	now time.Time,
) (*LaunchContext, error) {
	if settings == nil {
		return nil, errs.New("settings are required")
	}
	clientID, hint, returnTo, state, statePresent, uiLocales, err := checkAllowlistedParams(params)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	validated, rej := idtokenhint.Validate(ctx, idtokenhint.ValidateInput{
		Hint:            hint,
		ClientID:        clientID,
		ClientIDPresent: true,
		Issuer:          settings.Issuer,
		Now:             now,
	}, idtokenhint.ValidateDeps{
		Clients:     db,
		TokenParser: tokenParser,
		DataCipher:  dataCipher,
	})
	if rej != nil {
		attrs := make([]any, 0, len(rej.Attrs)+2)
		attrs = append(attrs, "gate", rej.Gate)
		attrs = append(attrs, rej.Attrs...)
		slog.WarnContext(ctx, "account launch id_token_hint rejected", attrs...)
		return nil, errs.Wrapf(ErrInvalidLaunch, "id_token_hint rejected at gate %s", rej.Gate)
	}

	if err := validateClientAndReturnTo(ctx, db, settings, validated.Client, returnTo); err != nil {
		return nil, err
	}

	return &LaunchContext{
		Client:          validated.Client,
		ClientID:        validated.ClientIdentifier,
		ExpectedSubject: validated.Subject,
		ReturnTo:        returnTo,
		State:           state,
		StatePresent:    statePresent,
		UILocales:       uiLocales,
	}, nil
}

// ParkLaunch handles a POST launch to an authserver account card: it checks parameter multiplicity
// and runs the cheap client_id + exact return_to address check (so invalid POSTs never write to
// parked_requests), then parks ONLY the allowlisted raw parameters under
// parkedrequest.EndpointAccountLaunch. ResolveLaunch runs the full ValidateLaunch on the
// redirected GET so anything that changed during the 5-minute parking window (disabled client,
// removed return URI, revoked signing key) is still refused on GET.
func ParkLaunch(
	ctx context.Context,
	db ParkingDatabase,
	settings *record.Settings,
	params url.Values,
) (string, error) {
	if settings == nil {
		return "", errs.New("settings are required")
	}
	clientID, hint, returnTo, state, statePresent, uiLocales, err := checkAllowlistedParams(params)
	if err != nil {
		return "", err
	}

	client, err := db.GetClientByClientIdentifier(ctx, nil, clientID)
	if err != nil {
		return "", errs.Wrap(err, "unable to look up client for account launch")
	}
	if err = validateClientAndReturnTo(ctx, db, settings, client, returnTo); err != nil {
		return "", err
	}

	parked := url.Values{
		"client_id":     {clientID},
		"id_token_hint": {hint},
		"return_to":     {returnTo},
	}
	if statePresent {
		parked.Set("state", state)
	}
	if uiLocales != "" {
		parked.Set("ui_locales", uiLocales)
	}

	handle, err := parkedrequest.Park(ctx, db, parkedrequest.EndpointAccountLaunch, parked)
	if err != nil {
		return "", err
	}
	return handle, nil
}

// ResolveLaunch resolves a GET account-card launch: if request_handle is present, it requires the
// handle to be the sole parameter (refusing duplicates or sibling parameters), consumes it via
// parkedrequest.Consume(EndpointAccountLaunch), and runs ValidateLaunch on the parked parameters.
// Otherwise it runs ValidateLaunch directly on query.
func ResolveLaunch(
	ctx context.Context,
	db ResolveDatabase,
	settings *record.Settings,
	query url.Values,
	tokenParser idtokenhint.TokenParser,
	dataCipher *encryption.DataCipher,
	now time.Time,
) (*LaunchContext, error) {
	resolved, _, err := ResolveLaunchWithLocales(ctx, db, settings, query, tokenParser, dataCipher, now)
	return resolved, err
}

// ResolveLaunchWithLocales behaves like ResolveLaunch and also returns any raw ui_locales value
// recovered from a consumed parked POST launch even when ValidateLaunch fails, so callers can
// localize the refusal page for POST-launched requests (#1276).
func ResolveLaunchWithLocales(
	ctx context.Context,
	db ResolveDatabase,
	settings *record.Settings,
	query url.Values,
	tokenParser idtokenhint.TokenParser,
	dataCipher *encryption.DataCipher,
	now time.Time,
) (*LaunchContext, string, error) {
	if query.Has(parkedrequest.HandleParameter) {
		handles := query[parkedrequest.HandleParameter]
		if len(handles) != 1 {
			return nil, "", errs.Wrap(ErrRepeatedParameter, "request_handle appeared more than once")
		}
		if len(query) != 1 {
			return nil, "", errs.Wrap(ErrParkedRequestUnavailable, "request_handle must not be combined with other query parameters")
		}
		form, found, err := parkedrequest.Consume(ctx, db, parkedrequest.EndpointAccountLaunch, handles[0])
		if err != nil {
			return nil, "", err
		}
		if !found {
			return nil, "", ErrParkedRequestUnavailable
		}
		parkedLocales := form.Get("ui_locales")
		resolved, err := ValidateLaunch(ctx, db, settings, form, tokenParser, dataCipher, now)
		return resolved, parkedLocales, err
	}
	resolved, err := ValidateLaunch(ctx, db, settings, query, tokenParser, dataCipher, now)
	return resolved, "", err
}

// BuildReturnURL appends ONLY the coarse status (done, cancelled, or deleted) and optional echoed
// state to a registered return_to URI using urlmatch.WriteResponseParams, replacing any
// pre-existing status or state parameter in return_to while preserving all other query fields
// verbatim.
func BuildReturnURL(returnTo string, state string, statePresent bool, status ReturnStatus) (string, error) {
	switch status {
	case StatusDone, StatusCancelled, StatusDeleted:
	default:
		return "", errs.Wrapf(ErrInvalidReturnStatus, "unsupported account return status %q", status)
	}
	if !urlmatch.IsAbsoluteRedirectURI(returnTo) || loopback.IsPlainHTTPOff(returnTo) {
		return "", errs.Wrap(ErrInvalidReturnURI, "return_to is not an emittable URI")
	}

	params := make([]urlmatch.ResponseParam, 0, 2)
	params = append(params, urlmatch.ResponseParam{Name: "status", Value: string(status)})
	if statePresent {
		params = append(params, urlmatch.ResponseParam{Name: "state", Value: state})
	}
	return urlmatch.WriteResponseParams(returnTo, params, nil)
}

// IsSignedInAgain reports whether query carries signed_in_again=1.
func IsSignedInAgain(query url.Values) bool {
	return query != nil && query.Get(SignedInAgainParam) == "1"
}

// IsLocalAccountPath reports whether path is a clean local /account path on authserver
// (never protocol-relative //..., never empty, no CR/LF).
func IsLocalAccountPath(rawPath string) bool {
	return urlmatch.IsLocalAccountPath(rawPath)
}

// AppendSignedInAgain adds signed_in_again=1 to a validated local /account path, replacing any
// existing signed_in_again parameter while keeping other query parameters (such as flow).
func AppendSignedInAgain(localPath string) (string, error) {
	if !IsLocalAccountPath(localPath) {
		return "", errs.Errorf("invalid local account return path %q", localPath)
	}
	return urlmatch.WriteResponseParams(localPath, []urlmatch.ResponseParam{
		{Name: SignedInAgainParam, Value: "1"},
	}, nil)
}

// StripSignedInAgain removes any signed_in_again query parameter from a validated local /account
// path while keeping other query parameters (such as flow), so a retry link starts a fresh
// step-up ceremony instead of re-entering the loop-stop guard (#1287).
func StripSignedInAgain(localPath string) (string, error) {
	if !IsLocalAccountPath(localPath) {
		return "", errs.Errorf("invalid local account return path %q", localPath)
	}
	return urlmatch.WriteResponseParams(localPath, nil, []string{SignedInAgainParam})
}

// FlowIDFromAccountPath extracts the flow query parameter from a validated local /account path,
// returning "" when the path is invalid or carries no well-formed flow ID (#1287).
func FlowIDFromAccountPath(localPath string) string {
	if !IsLocalAccountPath(localPath) {
		return ""
	}
	parsed, err := url.Parse(localPath)
	if err != nil {
		return ""
	}
	flowID := strings.TrimSpace(parsed.Query().Get(FlowQueryParameter))
	if !IsWellFormedFlowID(flowID) {
		return ""
	}
	return flowID
}
