package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/stretchr/testify/mock"
)

// legalAcceptanceTx is the transaction an accepted step records its acceptances in.
var legalAcceptanceTx = &sql.Tx{}

// The acceptance step answers a fault with the 500 page and moves the ceremony nowhere: nothing
// saved, cleared or audited. A step that moved on after a failed read of what is owed, or after an
// acceptance that was never recorded, would let a user past a document they owe (#622).
func TestHandleLegalAcceptance_AFailureAnswers500AndMovesNothingOn(t *testing.T) {
	failure := errors.New("read failed")
	owedTerms := []legaldocuments.InEffect{{
		Document: record.LegalDocument{ID: 3, ShortName: "terms", Kind: record.LegalDocumentKindMustAccept},
		Current:  record.LegalDocumentVersion{ID: 31, LegalDocumentID: 3, VersionNumber: 1},
	}}
	accept := url.Values{"btnAccept": {"accept"}, "shownVersion": {"31"}, "legalDocument": {"31"}}

	for _, tc := range []struct {
		name      string
		method    string
		owed      *owedRead
		recording func(database *datamocks.Database)
	}{
		{name: "the page, with what is owed unreadable", method: http.MethodGet, owed: &owedRead{err: failure}},
		{name: "an acceptance, with what is owed unreadable", method: http.MethodPost, owed: &owedRead{err: failure}},
		{name: "an acceptance the database refuses to record", method: http.MethodPost, owed: &owedRead{owed: owedTerms},
			recording: func(database *datamocks.Database) {
				datamocks.ExpectRunInTransaction(database, legalAcceptanceTx)
				database.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, legalAcceptanceTx, int64(1)).
					Return([]record.LegalDocumentAcceptance{}, nil).Once()
				database.On("CreateLegalDocumentAcceptance", mock.Anything, legalAcceptanceTx, mock.Anything).
					Return(failure).Once()
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			deps := legalAcceptanceDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				templateFS:         fstest.MapFS{},
				auditLogger:        auditLogger,
				permissionChecker:  handlersmocks.NewPermissionChecker(t),
				legalDocuments:     tc.owed,
			}

			var req *http.Request
			var handler http.HandlerFunc
			if tc.method == http.MethodGet {
				req = httptest.NewRequest(http.MethodGet, "/auth/legal-acceptance?ceremony="+testCeremonyID, nil)
				handler = buildLegalAcceptanceGet(deps)
			} else {
				req = httptest.NewRequest(http.MethodPost, "/auth/legal-acceptance", strings.NewReader(accept.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				handler = buildLegalAcceptancePost(deps)
			}
			req = withSessionSettings(req)
			req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), "legal-session"))
			rr := httptest.NewRecorder()

			authContext := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: testCeremonyID,
				ClientID:   "test-client",
			})
			authContext.AuthState = ceremony.AuthStateRequiresLegalAcceptance
			authContext.UserID = 1
			authContext.Scope = "openid"
			ceremonyStore.On("GetAuthContext", req).Return(authContext, nil).Once()
			sess := &record.UserSession{ID: 1, SessionIdentifier: "legal-session", UserID: 1}
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "legal-session").
				Return(sess, nil).Once()
			userSessionManager.On("HasValidUserSession", sess, mock.Anything, mock.Anything, (*int64)(nil)).
				Return(true).Once()
			database.On("GetUserByID", mock.Anything, mock.Anything, int64(1)).
				Return(&record.User{ID: 1, Enabled: true}, nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
				Return(&record.Client{ID: 7, ClientIdentifier: "test-client"}, nil).Once()
			if tc.recording != nil {
				tc.recording(database)
			}
			pageRenderer.On("InternalServerError", rr, req, failure).Return().Once()

			handler.ServeHTTP(rr, req)

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventAcceptedLegalDocument, mock.Anything)
		})
	}
}
