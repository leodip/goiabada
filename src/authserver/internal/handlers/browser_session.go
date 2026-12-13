package handlers

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/usersession"
)

// browserSession is the per-request adapter an authflow operation writes the browser session
// through. It holds the response writer and the request of the one request it was built for, and
// passes both, unchanged, to every call it delegates, so a write lands on that request's response
// and runs under that request's context.
//
// A handler builds one for each request, at the point it calls its operation, and never stores it:
// an adapter on a shared struct would write one request's Set-Cookie onto another's response.
type browserSession struct {
	w             http.ResponseWriter
	r             *http.Request
	ceremonyStore CeremonyStore
	// deviceCookie is set only for /auth/completed, whose create arm records the browser's device on
	// the session it starts and writes the device cookie (newSessionStartingBrowserSession).
	deviceCookie *DeviceCookie
	// rememberedBrowserCookie and rememberedBrowserCleanupDB are set only for /auth/completed to
	// read any presented __Host-authserver_remembered cookie and publish or compensate a committed
	// opt-in at the HTTP response boundary (#1169 decisions 2 and 6, #1172 decision 4).
	rememberedBrowserCookie    *RememberedBrowserCookie
	rememberedBrowserCleanupDB rememberedBrowserCleanupDatabase
	// credentialFailures is set only for a step that checks a credential
	// (newCredentialCheckingBrowserSession).
	credentialFailures CredentialFailureRecorder
}

func newBrowserSession(w http.ResponseWriter, r *http.Request, ceremonyStore CeremonyStore) *browserSession {
	return &browserSession{w: w, r: r, ceremonyStore: ceremonyStore}
}

// newRememberedBrowserReadingBrowserSession is newBrowserSession for a step that also reads any
// presented __Host-authserver_remembered cookie without publishing or clearing cookies (#1169
// decision 2, #1172 decision 8).
func newRememberedBrowserReadingBrowserSession(w http.ResponseWriter, r *http.Request, ceremonyStore CeremonyStore,
	rememberedBrowserCookie *RememberedBrowserCookie) *browserSession {
	return &browserSession{
		w:                       w,
		r:                       r,
		ceremonyStore:           ceremonyStore,
		rememberedBrowserCookie: rememberedBrowserCookie,
	}
}

// newSessionStartingBrowserSession is newBrowserSession for a step that also starts a user session.
func newSessionStartingBrowserSession(w http.ResponseWriter, r *http.Request, ceremonyStore CeremonyStore,
	deviceCookie *DeviceCookie, rememberedBrowserCookie *RememberedBrowserCookie,
	rememberedBrowserCleanupDB rememberedBrowserCleanupDatabase) *browserSession {

	return &browserSession{
		w:                          w,
		r:                          r,
		ceremonyStore:              ceremonyStore,
		deviceCookie:               deviceCookie,
		rememberedBrowserCookie:    rememberedBrowserCookie,
		rememberedBrowserCleanupDB: rememberedBrowserCleanupDB,
	}
}

// newCredentialCheckingBrowserSession is newBrowserSession for a step that checks a credential, whose
// refusals are charged to the rate limiter.
func newCredentialCheckingBrowserSession(w http.ResponseWriter, r *http.Request, ceremonyStore CeremonyStore,
	credentialFailures CredentialFailureRecorder) *browserSession {

	return &browserSession{w: w, r: r, ceremonyStore: ceremonyStore, credentialFailures: credentialFailures}
}

// SaveAuthContext is CeremonyStore.SaveAuthContext, a step's conditional save.
func (b *browserSession) SaveAuthContext(authContext *ceremony.AuthContext) error {
	return b.ceremonyStore.SaveAuthContext(b.w, b.r, authContext)
}

// ClearAuthContext is CeremonyStore.ClearAuthContext, a step's conditional clear.
func (b *browserSession) ClearAuthContext(ceremonyID string) error {
	return b.ceremonyStore.ClearAuthContext(b.w, b.r, ceremonyID)
}

// TakeRecoveryCodes is CeremonyStore.TakeRecoveryCodes, which takes the set of recovery codes off
// the ceremony in one conditional write.
func (b *browserSession) TakeRecoveryCodes(ceremonyID string) ([]string, error) {
	return b.ceremonyStore.TakeRecoveryCodes(b.w, b.r, ceremonyID)
}

// SaveAuthContextIfExpected is CeremonyStore.SaveAuthContextIfExpected, a conditional save for
// writes affecting remembered-browser work.
func (b *browserSession) SaveAuthContextIfExpected(expected ceremony.RememberBrowserExpectation,
	authContext *ceremony.AuthContext) error {
	return b.ceremonyStore.SaveAuthContextIfExpected(b.w, b.r, expected, authContext)
}

// ConsumeRememberedBrowserWork is CeremonyStore.ConsumeRememberedBrowserWork, the atomic
// single-use consume of pending remembered-browser opt-in or skip work at binding.
func (b *browserSession) ConsumeRememberedBrowserWork(
	expected ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
	return b.ceremonyStore.ConsumeRememberedBrowserWork(b.w, b.r, expected)
}

// AddAuthContext is CeremonyStore.AddAuthContext, /auth/authorize's save, which starts a ceremony
// beside the ones the browser session holds.
func (b *browserSession) AddAuthContext(authContext *ceremony.AuthContext) error {
	return b.ceremonyStore.AddAuthContext(b.w, b.r, authContext)
}

// RegenerateSession is CeremonyStore.RegenerateSession, a step's conditional rotation of the browser
// session's identifier.
func (b *browserSession) RegenerateSession(ceremonyID string, userID int64) error {
	return b.ceremonyStore.RegenerateSession(b.w, b.r, ceremonyID, userID)
}

// ConfirmCeremony is CeremonyStore.ConfirmCeremony, which writes nothing.
func (b *browserSession) ConfirmCeremony(ceremonyID string) error {
	return b.ceremonyStore.ConfirmCeremony(b.w, b.r, ceremonyID)
}

// RegenerateSessionAndBind is CeremonyStore.RegenerateSessionAndBind, the create arm's conditional
// rotation, which binds the user session it started to the browser session and records the password
// entry's Keep me signed in answer and never-outlives mark.
func (b *browserSession) RegenerateSessionAndBind(ceremonyID string, userID int64, userSessionIdentifier string,
	keepSignedIn ceremony.KeepSignedIn) error {
	return b.ceremonyStore.RegenerateSessionAndBind(b.w, b.r, ceremonyID, userID, userSessionIdentifier, keepSignedIn)
}

// RecordKeepSignedIn is CeremonyStore.RecordKeepSignedIn, the reuse arm's conditional write of the
// password entry's Keep me signed in answer and never-outlives mark.
func (b *browserSession) RecordKeepSignedIn(ceremonyID string, keepSignedIn ceremony.KeepSignedIn) error {
	return b.ceremonyStore.RecordKeepSignedIn(b.w, b.r, ceremonyID, keepSignedIn)
}

// Device is the browser this request comes from, as its device cookie and headers say.
func (b *browserSession) Device() usersession.Device {
	return b.deviceCookie.read(b.r)
}

// WriteDeviceCookie gives the browser its device identifier, on this request's response, for
// maxLifetimeInSeconds up to 400 days.
func (b *browserSession) WriteDeviceCookie(identifier string, maxLifetimeInSeconds int) {
	b.deviceCookie.write(b.w, identifier, maxLifetimeInSeconds)
}

// ReadRememberedBrowserCookie reads any syntactically valid __Host-authserver_remembered secret
// from this request without writing or clearing cookies (#1169 decision 2).
func (b *browserSession) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return b.rememberedBrowserCookie.Read(b.r)
}

// PublishRememberedBrowserOptIn publishes a committed opt-in cookie on this request's response
// once after the final browser save leaving completion, or discards the candidate and runs
// best-effort cleanup of the unissued row on a known post-commit failure (#1169 decision 6).
func (b *browserSession) PublishRememberedBrowserOptIn(ctx context.Context, userID int64,
	result rememberedbrowser.OptInResult, signInOK bool, browserSaveErr error) (bool, error) {
	return b.rememberedBrowserCookie.PublishOptIn(ctx, b.w, b.rememberedBrowserCleanupDB,
		userID, result, signInOK, browserSaveErr)
}

// RecordCredentialFailure is CredentialFailureRecorder.RecordCredentialFailure on this request, whose
// context carries the reservation the rate limiter placed before the handler ran.
func (b *browserSession) RecordCredentialFailure() {
	b.credentialFailures.RecordCredentialFailure(b.r)
}
