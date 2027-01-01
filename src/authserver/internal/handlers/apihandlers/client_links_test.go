package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleClientUpdatePut_KeepsAnUnchangedLegacyLink(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	const (
		website = "https:///website"
		privacy = "https://app.example/legal[1]\u00a0"
		terms   = "https://user:pw@app.example/terms"
	)
	stored := &record.Client{
		ID:                       7,
		ClientIdentifier:         "legacy-client",
		WebsiteURL:               website,
		PrivacyPolicyURL:         privacy,
		TermsOfServiceURL:        terms,
		Description:              "before",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
	}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
	datamocks.ExpectRunInTransaction(database, clientUpdateTx)
	expectAdministratorsLock(database, clientUpdateTx)
	database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(stored, nil).Once()
	database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
		Run(func(args mock.Arguments) {
			written := args.Get(2).(*record.Client)
			assert.Equal(t, "after", written.Description)
			assert.Equal(t, website, written.WebsiteURL)
			assert.Equal(t, privacy, written.PrivacyPolicyURL)
			assert.Equal(t, terms, written.TermsOfServiceURL)
		}).Return(nil).Once()
	database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "legacy-client").Return(false, nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7",
		strings.NewReader(withExpectedClientSettingsJSON(`{"clientIdentifier":"legacy-client","description":"after","websiteUrl":"`+website+`","privacyPolicyUrl":"`+privacy+`","termsOfServiceUrl":"`+terms+`","enabled":true,"authorizationCodeEnabled":true}`, stored)))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	r = withPathValue(r, "id", "7")
	rr := httptest.NewRecorder()
	HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var response api.UpdateClientResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	assert.Equal(t, "after", response.Client.Description)
	assert.Equal(t, website, response.Client.WebsiteURL)
	assert.Equal(t, privacy, response.Client.PrivacyPolicyURL)
	assert.Equal(t, terms, response.Client.TermsOfServiceURL)

	const guidance = " Use http or https with a valid host and no user name or password. Percent-encode spaces, non-ASCII text, brackets and other invalid characters in the path, query or fragment."
	assert.Equal(t, []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Invalid website URL." + guidance}}, response.Client.WebsiteURLProblems)
	assert.Equal(t, []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Invalid privacy policy URL." + guidance}}, response.Client.PrivacyPolicyURLProblems)
	assert.Equal(t, []api.URIProblemResponse{{Rule: "userinfo", Message: "Invalid terms of service URL." + guidance}}, response.Client.TermsOfServiceURLProblems)
}
