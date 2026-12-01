package integration

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSessionEndedOnLegalAcceptance_StartsOverWithoutRecordingAcceptance is the legal acceptance
// twin of TestSessionEndedOnConsentScreen_NoCodeIsIssued (#945 decision 1).
//
// Once /auth/completed has recorded the sign-in in a session and parked the ceremony on
// /auth/legal-acceptance, ending the session stops the next step: submitting Accept restarts the
// sign-in directly at /auth/level1 (303) -> /auth/pwd without recording any acceptance or
// recreating the session.
func TestSessionEndedOnLegalAcceptance_StartsOverWithoutRecordingAcceptance(t *testing.T) {
	f := newLegalAcceptanceFixture(t)
	f.mustAcceptFor(t, "terms-ended", "Terms of Service")

	browser := createHTTPClient(t)
	page, stepURL := toStep(t, browser, f.signInToCompleted(t, browser))
	defer func() { _ = page.Body.Close() }()
	_, documents := readStep(t, page)
	require.Len(t, documents, 1)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, f.user.ID)
	require.NoError(t, err)
	require.Len(t, userSessions, 1, "the ceremony should have created one session before legal acceptance")
	assert.Empty(t, acceptedVersionIDs(t, f.user.ID), "no acceptance stored before submission")

	err = database.DeleteUserSession(context.Background(), nil, userSessions[0].ID)
	require.NoError(t, err)

	resp := postStep(t, browser, stepURL, page, versionsOf(documents), false)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	location := assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, location, "code=",
		"no authorization code may reach the client once the session is gone")

	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()
	assertRedirect(t, resp, "/auth/pwd")

	userSessionsAfter, err := database.GetUserSessionsByUserID(context.Background(), nil, f.user.ID)
	require.NoError(t, err)
	assert.Empty(t, userSessionsAfter,
		"the ended session must not be recreated by a ceremony waiting on legal acceptance")
	assert.Empty(t, acceptedVersionIDs(t, f.user.ID),
		"no legal acceptance may be recorded once the session backing the ceremony is gone")
}

// TestSessionExpiredOnLegalAcceptance_StartsOverWithoutRecordingAcceptance is the legal acceptance
// twin of TestSessionExpiredOnConsentScreen_NoCodeIsIssued (#945 decision 1).
//
// Here the session row survives and belongs to the ceremony's user, but its timestamps are backdated
// past idle timeout and maximum lifetime. Submitting Accept restarts the sign-in directly at
// /auth/level1 (303) -> /auth/pwd without recording any acceptance.
func TestSessionExpiredOnLegalAcceptance_StartsOverWithoutRecordingAcceptance(t *testing.T) {
	f := newLegalAcceptanceFixture(t)
	f.mustAcceptFor(t, "terms-expired", "Terms of Service")

	browser := createHTTPClient(t)
	page, stepURL := toStep(t, browser, f.signInToCompleted(t, browser))
	defer func() { _ = page.Body.Close() }()
	_, documents := readStep(t, page)
	require.Len(t, documents, 1)

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, f.user.ID)
	require.NoError(t, err)
	require.Len(t, userSessions, 1, "the ceremony should have created one session before legal acceptance")
	assert.Empty(t, acceptedVersionIDs(t, f.user.ID), "no acceptance stored before submission")

	longAgo := time.Now().UTC().AddDate(-1, 0, 0)
	session := &userSessions[0]
	session.Started = longAgo
	session.LastAccessed = longAgo
	err = database.UpdateUserSession(context.Background(), nil, session)
	require.NoError(t, err)

	resp := postStep(t, browser, stepURL, page, versionsOf(documents), false)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	location := assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, location, "code=",
		"no authorization code may reach the client on a session that has timed out")
	assert.NotContains(t, location, f.redirectURI,
		"the refusal is a restart, not a response to the client")

	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()
	assertRedirect(t, resp, "/auth/pwd")

	assert.Empty(t, acceptedVersionIDs(t, f.user.ID),
		"no legal acceptance may be recorded once the session backing the ceremony has timed out")
}

// TestSessionEndedOnLegalAcceptance_DeclineStartsOverWithoutAnsweringClient checks that Decline on
// /auth/legal-acceptance also asks first whether the session still stands: when it does not, the
// sign-in restarts at /auth/level1 (303) and sends the app nothing (#945 decision 1).
func TestSessionEndedOnLegalAcceptance_DeclineStartsOverWithoutAnsweringClient(t *testing.T) {
	f := newLegalAcceptanceFixture(t)
	f.mustAcceptFor(t, "terms-decline", "Terms of Service")

	browser := createHTTPClient(t)
	page, stepURL := toStep(t, browser, f.signInToCompleted(t, browser))
	defer func() { _ = page.Body.Close() }()

	userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, f.user.ID)
	require.NoError(t, err)
	require.Len(t, userSessions, 1)

	err = database.DeleteUserSession(context.Background(), nil, userSessions[0].ID)
	require.NoError(t, err)

	resp := postStep(t, browser, stepURL, page, nil, true)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	location := assertRedirect(t, resp, "/auth/level1")
	assert.NotContains(t, location, f.redirectURI,
		"Decline on a sign-in whose session ended must not send access_denied to the app")

	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()
	assertRedirect(t, resp, "/auth/pwd")

	assert.Empty(t, acceptedVersionIDs(t, f.user.ID))
}
