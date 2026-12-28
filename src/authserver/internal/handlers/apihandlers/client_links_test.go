package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestValidateOptionalClientURL(t *testing.T) {
	valid := "https://app.example/legal?doc=privacy#section-2"
	for _, tc := range []struct {
		name     string
		value    string
		expected string
		want     string
	}{
		{"empty", "", "", ""},
		{"trimmed", "  " + valid + "  ", "", valid},
		{"fragment", valid, "", valid},
		{"unchanged legacy value", "https://app.example/legal[1]", "https://app.example/legal[1]", "https://app.example/legal[1]"},
		{"unchanged legacy value keeps its outer whitespace", "  https://app.example/legal[1]  ", "  https://app.example/legal[1]  ", "  https://app.example/legal[1]  "},
		{"unchanged legacy value keeps a trailing non-breaking space", "https://app.example/legal[1]\u00a0", "https://app.example/legal[1]\u00a0", "https://app.example/legal[1]\u00a0"},
		{"unchanged legacy value with a different field", valid, "https://app.example/legal[1]", valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateOptionalClientURL(tc.value, tc.expected, clientWebsiteURLRefusals)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for _, tc := range []struct {
		name  string
		value string
	}{
		{"brackets in path", "https://app.example/legal[1]"},
		{"userinfo", "https://user:pw@app.example/legal"},
		{"hostless", "https:///legal"},
		{"non-ASCII path", "https://app.example/privacidadé"},
		{"bad fragment escape", "https://app.example/legal#section%zz"},
		{"second fragment delimiter", "https://app.example/legal#one#two"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateOptionalClientURL(tc.value, "", clientWebsiteURLRefusals)
			assert.Empty(t, got)
			require.Error(t, err)
			var localized *i18n.LocalizedError
			if assert.True(t, errors.As(err, &localized)) {
				assert.Equal(t, i18n.ErrCodeClientWebsiteURLInvalid, localized.Code)
			}
		})
	}
}

func TestHandleClientUpdatePut_KeepsAnUnchangedLegacyLink(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	legacy := "https://app.example/legal[1]"
	stored := &record.Client{
		ID:                       7,
		ClientIdentifier:         "legacy-client",
		WebsiteURL:               legacy,
		PrivacyPolicyURL:         legacy,
		TermsOfServiceURL:        legacy,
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
			assert.Equal(t, legacy, written.WebsiteURL)
			assert.Equal(t, legacy, written.PrivacyPolicyURL)
			assert.Equal(t, legacy, written.TermsOfServiceURL)
		}).Return(nil).Once()
	database.On("SetClientIdentifier", mock.Anything, clientUpdateTx, int64(7), "legacy-client").Return(false, nil).Once()
	stubClientResponseLoads(database)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/7",
		strings.NewReader(withExpectedClientSettingsJSON(`{"clientIdentifier":"legacy-client","description":"after","websiteUrl":"`+legacy+`","privacyPolicyUrl":"`+legacy+`","termsOfServiceUrl":"`+legacy+`","enabled":true,"authorizationCodeEnabled":true}`, stored)))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	r = withPathValue(r, "id", "7")
	rr := httptest.NewRecorder()
	HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var response api.UpdateClientResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	assert.Equal(t, "after", response.Client.Description)
	assert.Equal(t, legacy, response.Client.WebsiteURL)
	assert.Equal(t, "invalid_syntax", response.Client.WebsiteURLProblems[0].Rule)
	assert.Equal(t, "invalid_syntax", response.Client.PrivacyPolicyURLProblems[0].Rule)
	assert.Equal(t, "invalid_syntax", response.Client.TermsOfServiceURLProblems[0].Rule)
}
