package apihandlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignInIdentifierSwitch(t *testing.T) {
	counts := record.IdentifierCounts{MissingEmail: 3, MissingUsername: 4, MissingBoth: 1}
	require.EqualValues(t, 6, counts.Missing(identity.Resolve(identity.Username, identity.Required)))
	mixed := identity.Resolve(identity.Mixed, identity.Optional)
	require.Error(t, validateIdentifierSwitch(mixed, &counts))
	counts.MissingBoth = 0
	require.NoError(t, validateIdentifierSwitch(mixed, &counts))
	for _, c := range []record.IdentifierCounts{{Emails: 1}, {Pending: 1}, {Registrations: 1}} {
		require.Error(t, validateIdentifierSwitch(identity.Resolve(identity.Username, identity.None), &c))
	}
	s := record.Settings{SelfRegistrationRequiresEmailVerification: true}
	require.True(t, s.SignupCompatible(mixed))
	s.SelfRegistrationEnabled = true
	require.False(t, s.SignupCompatible(mixed))
	require.True(t, s.SignupCompatible(identity.Resolve(identity.Username, identity.Required)))
}

func TestHandleSettingsSignInIdentifierPut_IncompatiblePolicyKeepsIdentifierInvalid(t *testing.T) {
	db := datamocks.NewDatabase(t)
	logger := handlersmocks.NewAuditLogger(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sign-in-identifier",
		bytes.NewBufferString(`{"signInIdentifier":"email","emailCollection":"none"}`))
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
	req = setTokenContextWithClaims(req, map[string]any{"scope": "authserver:manage", "sub": adminSubject})

	rr := httptest.NewRecorder()
	HandleSettingsSignInIdentifierPut(db, logger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	var resp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, i18n.ErrCodeIdentifierInvalid, resp.ErrorCode)
	assert.Equal(t, "Choose a compatible sign-in method and email requirement.", resp.ErrorDescription)
}
