package integration

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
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

// TestSessionEndedOrExpiredOnLegalAcceptance_LeavesEarlierAcceptanceUntouched pairs with the
// empty-state tests above: when the user already accepted version 1 and owes version 2, ending or
// expiring the session before POST /auth/legal-acceptance restarts with 303 and leaves the earlier
// acceptance record intact without recording version 2 (#945 decision 1).
func TestSessionEndedOrExpiredOnLegalAcceptance_LeavesEarlierAcceptanceUntouched(t *testing.T) {
	for _, tc := range []struct {
		name         string
		breakSession func(t *testing.T, session *record.UserSession)
	}{
		{
			name: "session ended",
			breakSession: func(t *testing.T, session *record.UserSession) {
				require.NoError(t, database.DeleteUserSession(context.Background(), nil, session.ID))
			},
		},
		{
			name: "session expired",
			breakSession: func(t *testing.T, session *record.UserSession) {
				longAgo := time.Now().UTC().AddDate(-1, 0, 0)
				session.Started = longAgo
				session.LastAccessed = longAgo
				require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLegalAcceptanceFixture(t)
			termsID, _ := f.mustAcceptFor(t, "terms-preserved", "Terms of Service")

			browser := createHTTPClient(t)
			f.acceptAll(t, browser)

			beforeAcceptances, err := database.GetLegalDocumentAcceptancesByUserID(context.Background(), nil, f.user.ID)
			require.NoError(t, err)
			require.Len(t, beforeAcceptances, 1, "version 1 acceptance must be stored before version 2 is published")
			require.Equal(t, versionID(t, termsID, 1), beforeAcceptances[0].LegalDocumentVersionID)

			// Publish version 2 so a new acceptance is owed while version 1 remains in history.
			publishOverAPI(t, f.adminToken, termsID, "Terms of Service", "Version 2.")

			page, stepURL := toStep(t, browser, f.ssoToCompleted(t, browser))
			defer func() { _ = page.Body.Close() }()
			_, documents := readStep(t, page)
			require.Equal(t, []string{strconv.FormatInt(versionID(t, termsID, 2), 10)}, versionsOf(documents))

			userSessions, err := database.GetUserSessionsByUserID(context.Background(), nil, f.user.ID)
			require.NoError(t, err)
			require.Len(t, userSessions, 1)
			tc.breakSession(t, &userSessions[0])

			resp := postStep(t, browser, stepURL, page, versionsOf(documents), false)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
			location := assertRedirect(t, resp, "/auth/level1")
			assert.NotContains(t, location, "code=",
				"no authorization code may reach the client when the session no longer stands")

			resp = loadPage(t, browser, location)
			defer func() { _ = resp.Body.Close() }()
			assertRedirect(t, resp, "/auth/pwd")

			afterAcceptances, err := database.GetLegalDocumentAcceptancesByUserID(context.Background(), nil, f.user.ID)
			require.NoError(t, err)
			require.Len(t, afterAcceptances, 1, "only the prior version 1 acceptance must remain stored")
			assert.Equal(t, beforeAcceptances[0].ID, afterAcceptances[0].ID, "the earlier acceptance row must not be replaced")
			assert.Equal(t, beforeAcceptances[0].UserID, afterAcceptances[0].UserID)
			assert.Equal(t, beforeAcceptances[0].LegalDocumentVersionID, afterAcceptances[0].LegalDocumentVersionID)
			assert.Truef(t, beforeAcceptances[0].AcceptedAt.Equal(afterAcceptances[0].AcceptedAt),
				"the earlier acceptance time must stay %v, got %v", beforeAcceptances[0].AcceptedAt, afterAcceptances[0].AcceptedAt)
		})
	}
}
