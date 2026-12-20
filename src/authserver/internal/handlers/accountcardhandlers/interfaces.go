// Package accountcardhandlers serves authserver's authenticated single-card account screens,
// client launch/return handlers, optional Account Hub (GET /account), and static /account/deleted
// confirmation (#1276).
package accountcardhandlers

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/sessionstore"
)

// Renderer renders HTML templates and errors for account card pages.
type Renderer interface {
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
		data map[string]interface{}) error
	InternalServerError(w http.ResponseWriter, r *http.Request, err error)
	NotFound(w http.ResponseWriter, r *http.Request)
}

// SessionStore is the conditional server-side browser session store.
type SessionStore interface {
	Get(r *http.Request, name string) (*sessionstore.Session, error)
	ChangeAndSave(r *http.Request, w http.ResponseWriter, session *sessionstore.Session,
		change func(values map[string]any) error) error
}

// CeremonyStore adds new internal account step-up ceremonies to the browser session.
type CeremonyStore interface {
	AddAuthContext(w http.ResponseWriter, r *http.Request, authContext *ceremony.AuthContext) error
}

// SessionValidator checks whether a loaded user session is still live.
type SessionValidator interface {
	HasValidUserSession(userSession *record.UserSession, idleTimeoutInSeconds int, maxLifetimeInSeconds int,
		sessionIdleTimeoutOverride *int64) bool
}

// AccountNotifier sends after-response security and account notices (#724).
type AccountNotifier interface {
	Send(r *http.Request, notice accountnotice.Notice, to accountnotice.Recipient)
}

// EmailRenderer renders built-in transactional emails for an HTTP request.
type EmailRenderer interface {
	RenderEmail(r *http.Request, email *emailtemplate.Email, values emailtemplate.Values) (emailtemplate.Message, error)
}

// RateLimiters supplies the browser-surface rate limiters for account-card launch and mutation
// routes, sharing the exact per-subject buckets with the Account API (#1276).
type RateLimiters interface {
	LimitAccountLaunch(next http.Handler) http.Handler
	LimitAccountCardCredentialChange(next http.Handler) http.Handler
	LimitAccountCardEmailChange(next http.Handler) http.Handler
	LimitAccountCardEmailVerificationSend(next http.Handler) http.Handler
	LimitAccountCardEmailVerification(next http.Handler) http.Handler
	LimitAccountCardExport(next http.Handler) http.Handler
	RecordCredentialFailure(r *http.Request)
}

// Database composes the narrow persistence ports required across the 13 account cards, Hub,
// and launch endpoints.
type Database interface {
	accountlaunch.ParkingDatabase
	accountlaunch.ResolveDatabase
	accountops.PasswordDatabase
	accountops.EmailDatabase
	accountops.EmailPendingDatabase
	accountops.EmailVerificationDatabase
	accountops.IdentifierWriter
	accountops.OTPDatabase
	accountops.RecoveryCodesDatabase
	accountops.ExportDatabase
	accountops.DeletionDatabase
	accountops.SessionsDatabase
	accountops.RememberedBrowsersListDatabase
	accountops.RememberedBrowsersWriteDatabase
	accountops.ConnectedClientsDatabase
	accountops.ProfileWriter
	accountops.ProfilePictureDatabase
	accountops.PhoneDatabase
	accountops.AddressDatabase
	accountops.LegalDocumentAcceptancesDatabase

	GetUserSessionBySessionIdentifier(ctx context.Context, tx *sql.Tx, sessionIdentifier string) (*record.UserSession, error)
	UserSessionLoadUser(ctx context.Context, tx *sql.Tx, userSession *record.UserSession) error
	ClientHasLogo(ctx context.Context, tx *sql.Tx, clientID int64) (bool, error)
}

// Deps bundles the dependencies needed to construct and register all account-card routes.
type Deps struct {
	Database                   Database
	Renderer                   Renderer
	SessionStore               SessionStore
	CeremonyStore              CeremonyStore
	LaunchStore                *accountlaunch.Store
	AccountCeremony            *authflow.AccountCeremony
	SessionValidator           SessionValidator
	RateLimiters               RateLimiters
	TokenParser                idtokenhint.TokenParser
	DataCipher                 *encryption.DataCipher
	AuditLogger                accountops.AuditLogger
	AccountNotifier            AccountNotifier
	EmailRenderer              EmailRenderer
	EmailSender                accountops.EmailSender
	LogoutTokens               accountops.LogoutTokenSender
	OTPSecretGenerator         accountops.OTPSecretGenerator
	PasswordValidator          accountops.PasswordValidator
	EmailValidator             accountops.EmailValidator
	ProfileValidator           accountops.ProfileValidator
	PhoneValidator             accountops.PhoneValidator
	AddressValidator           accountops.AddressValidator
	BaseURL                    string
	AdminConsoleBaseURL        string
	ProfilePictureMaxSizeBytes int64
	Now                        func() time.Time
}

func (d *Deps) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

type requestFailureRecorder struct {
	limiters RateLimiters
	r        *http.Request
}

func (f requestFailureRecorder) RecordCredentialFailure() {
	if f.limiters != nil {
		f.limiters.RecordCredentialFailure(f.r)
	}
}

type ceremonyBrowserAdapter struct {
	w             http.ResponseWriter
	r             *http.Request
	ceremonyStore CeremonyStore
}

func (a ceremonyBrowserAdapter) AddAuthContext(ac *ceremony.AuthContext) error {
	return a.ceremonyStore.AddAuthContext(a.w, a.r, ac)
}

type deferredAccountNotifier struct {
	r        *http.Request
	notifier AccountNotifier
	pending  []pendingAccountNotice
}

type pendingAccountNotice struct {
	notice accountnotice.Notice
	to     accountnotice.Recipient
}

func deferNotices(r *http.Request, notifier AccountNotifier) *deferredAccountNotifier {
	return &deferredAccountNotifier{r: r, notifier: notifier}
}

func (n *deferredAccountNotifier) Send(notice accountnotice.Notice, to accountnotice.Recipient) {
	n.pending = append(n.pending, pendingAccountNotice{notice: notice, to: to})
}

func (n *deferredAccountNotifier) Flush() {
	if n == nil || n.notifier == nil {
		return
	}
	for _, p := range n.pending {
		n.notifier.Send(n.r, p.notice, p.to)
	}
	n.pending = nil
}

type requestEmailRenderer struct {
	r        *http.Request
	renderer EmailRenderer
}

func (a requestEmailRenderer) RenderEmail(ctx context.Context, email *emailtemplate.Email, values emailtemplate.Values) (emailtemplate.Message, error) {
	return a.renderer.RenderEmail(a.r.WithContext(ctx), email, values)
}
