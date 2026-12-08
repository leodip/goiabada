package apihandlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleGroupAttribute_NegativeIDReturnsNotFound(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		serve func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
	}{
		{
			name: "GET",
			serve: func(t *testing.T, database *datamocks.Database, _ *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/group-attributes/-1", nil)
				r.SetPathValue("id", "-1")
				rr := httptest.NewRecorder()
				HandleGroupAttributeGet(database).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "PUT",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/group-attributes/-1", strings.NewReader(`{"key":"tier","value":"gold"}`))
				r.SetPathValue("id", "-1")
				rr := httptest.NewRecorder()
				HandleGroupAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "DELETE",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/group-attributes/-1", nil)
				r.SetPathValue("id", "-1")
				rr := httptest.NewRecorder()
				HandleGroupAttributeDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := tc.serve(t, database, auditLogger)

			require.Equal(t, http.StatusNotFound, rr.Code)
			assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "NOT_FOUND", code)
			assert.Equal(t, "Group attribute not found", description)
			database.AssertNotCalled(t, "GetGroupAttributeByID", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}
