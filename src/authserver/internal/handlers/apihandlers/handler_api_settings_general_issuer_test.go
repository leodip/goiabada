package apihandlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// issuerRuleBaseURL is the configured base URL these tests run under: an http one, as a new install
// on localhost seeds, so the one http issuer the rule accepts is told apart from every other.
const issuerRuleBaseURL = "http://localhost:9090"

// issuerRuleRefusal is the URL refusal's English sentence, which states the rule (#576 decision 3).
const issuerRuleRefusal = "Invalid issuer. Enter an https URL with no query, fragment or user info, or the auth server's base URL."

// putGeneralIssuer saves the general settings with issuer over a stored row holding storedIssuer,
// under issuerRuleBaseURL, and answers the response and the row written, nil when nothing was.
func putGeneralIssuer(t *testing.T, storedIssuer, issuer string) (*httptest.ResponseRecorder, *record.Settings) {
	t.Helper()
	return putGeneralIssuerWithBaseURL(t, issuerRuleBaseURL, storedIssuer, issuer)
}

// putGeneralIssuerWithBaseURL is putGeneralIssuer under an explicit configured base URL, so the
// table can pin that equality with baseURL relaxes only the scheme and never admits a query,
// fragment, user info or non-URI (#713 decision 3).
func putGeneralIssuerWithBaseURL(t *testing.T, baseURL, storedIssuer, issuer string) (*httptest.ResponseRecorder, *record.Settings) {
	t.Helper()
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	var saved *record.Settings
	allowSettingsSave(database)
	database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.Anything).
		Run(func(args mock.Arguments) { saved = args.Get(2).(*record.Settings) }).Return(nil).Maybe()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedGeneralSettings, mock.Anything).Return().Maybe()

	body, err := json.Marshal(api.UpdateSettingsGeneralRequest{
		AppName:                 "Goiabada",
		Issuer:                  issuer,
		SelfRegistrationEnabled: true,
		PasswordPolicy:          "low",
		AccountDeletionEnabled:  accountDeletionOf(true),
		AccountHubEnabled:       accountHubOf(true),
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/general", bytes.NewReader(body))
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1, Issuer: storedIssuer}))
	rr := httptest.NewRecorder()

	HandleSettingsGeneralPut(database, auditLogger, baseURL).ServeHTTP(rr, req)
	return rr, saved
}

// The issuer is an RFC 3986 and Go-parseable https URL with no query, fragment or user info, as
// RFC 8414 section 2, RFC 9207 section 2 and OpenID Connect Discovery 1.0 section 3 require, or
// exactly the configured base URL in http or https — Goiabada's development and no-TLS exception,
// matching what a new install seeds (#576 decision 3, #713 decisions 2, 3 and 13). A trailing
// slash stays accepted on an https issuer. An empty query or fragment, a trailing "?" or "#",
// counts as one. Equality with the base URL relaxes the scheme and nothing else.
func TestHandleSettingsGeneralPut_TheIssuerRule(t *testing.T) {
	const stored = "https://stored.example.com"

	accepted := []struct{ name, baseURL, issuer, want string }{
		{"an https URL", issuerRuleBaseURL, "https://auth.example.com", "https://auth.example.com"},
		{"an https URL with a path", issuerRuleBaseURL, "https://auth.example.com/tenant-a", "https://auth.example.com/tenant-a"},
		{"an https URL with a trailing slash", issuerRuleBaseURL, "https://login.example.com/", "https://login.example.com/"},
		{"an https URL with a path ending in a trailing slash", issuerRuleBaseURL, "https://login.example.com/tenant/", "https://login.example.com/tenant/"},
		{"an https URL with a port", issuerRuleBaseURL, "https://auth.example.com:8443", "https://auth.example.com:8443"},
		{"an https URL with a mixed-case scheme", issuerRuleBaseURL, "HTTPS://auth.example.com", "HTTPS://auth.example.com"},
		{"an https bracketed IPv6 URL", issuerRuleBaseURL, "https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"},
		{"the base URL in http", issuerRuleBaseURL, "http://localhost:9090", "http://localhost:9090"},
		{"the base URL in http with bracketed IPv6 loopback", "http://[::1]:9090", "http://[::1]:9090", "http://[::1]:9090"},
		{"an https URL with surrounding spaces, trimmed", issuerRuleBaseURL, "  https://auth.example.com  ", "https://auth.example.com"},
		{"an https URL padded with spaces past the 60-character limit, trimmed", issuerRuleBaseURL, strings.Repeat(" ", 40) + "https://auth.example.com" + strings.Repeat(" ", 40), "https://auth.example.com"},
	}
	for _, c := range accepted {
		t.Run("accepts "+c.name, func(t *testing.T) {
			rr, saved := putGeneralIssuerWithBaseURL(t, c.baseURL, stored, c.issuer)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, saved)
			assert.Equal(t, c.want, saved.Issuer)
		})
	}

	refused := []struct{ name, baseURL, issuer string }{
		{"a plain name", issuerRuleBaseURL, "goiabada"},
		{"a plain name with a space", issuerRuleBaseURL, "my issuer"},
		{"an http URL other than the base URL", issuerRuleBaseURL, "http://auth.example.com"},
		{"the base URL with a trailing slash", issuerRuleBaseURL, "http://localhost:9090/"},
		{"the base URL with another host spelling", issuerRuleBaseURL, "http://127.0.0.1:9090"},
		{"another scheme", issuerRuleBaseURL, "ftp://auth.example.com"},
		{"user info", issuerRuleBaseURL, "https://admin@auth.example.com"},
		{"user info with a password", issuerRuleBaseURL, "https://admin:secret@auth.example.com"},
		{"a trailing slash with user info", issuerRuleBaseURL, "https://admin@auth.example.com/"},
		{"a query", issuerRuleBaseURL, "https://auth.example.com?tenant=a"},
		{"an empty query", issuerRuleBaseURL, "https://auth.example.com?"},
		{"a trailing slash with a query", issuerRuleBaseURL, "https://auth.example.com/?tenant=a"},
		{"a fragment", issuerRuleBaseURL, "https://auth.example.com#top"},
		{"an empty fragment", issuerRuleBaseURL, "https://auth.example.com#"},
		{"a trailing slash with a fragment", issuerRuleBaseURL, "https://auth.example.com/#top"},
		{"no host", issuerRuleBaseURL, "https://"},
		{"no host before a path", issuerRuleBaseURL, "https:///tenant-a"},
		{"a port and no host", issuerRuleBaseURL, "https://:443"},
		{"an empty port and no host before a path", issuerRuleBaseURL, "https://:/tenant-a"},
		{"an opaque URL", issuerRuleBaseURL, "https:auth.example.com"},
		{"a malformed percent escape", issuerRuleBaseURL, "https://auth.example.com/%zz"},
		{"a malformed port", issuerRuleBaseURL, "https://auth.example.com:invalid"},
		{"a space in the host", issuerRuleBaseURL, "https://auth example.com"},
		{"a space in the path", issuerRuleBaseURL, "https://auth.example.com/my tenant"},
		// Newly refused by the RFC 3986 grammar and Go parser checks (#713 decisions 3 and 13).
		{"brackets in the path", issuerRuleBaseURL, "https://issuer.example/[x]"},
		{"a raw non-ASCII path", issuerRuleBaseURL, "https://auth.example.com/café"},
		{"a raw non-ASCII host", issuerRuleBaseURL, "https://bücher.example"},
		{"a percent-encoded reg-name host", issuerRuleBaseURL, "https://%61uth.example"},
		{"an IPvFuture literal", issuerRuleBaseURL, "https://[v1.x]"},
		// Equality with baseURL relaxes only the scheme, never a query, fragment, user info or non-URI.
		{"the base URL with a query", "http://localhost:9090?tenant=a", "http://localhost:9090?tenant=a"},
		{"the base URL with a fragment", "http://localhost:9090#frag", "http://localhost:9090#frag"},
		{"the base URL with user info", "http://user@localhost:9090", "http://user@localhost:9090"},
		{"a non-URI equal to the base URL", "https://issuer.example/[x]", "https://issuer.example/[x]"},
		{"another scheme equal to the base URL", "ftp://auth.example.com", "ftp://auth.example.com"},
	}
	for _, c := range refused {
		t.Run("refuses "+c.name, func(t *testing.T) {
			rr, saved := putGeneralIssuerWithBaseURL(t, c.baseURL, stored, c.issuer)

			require.Equal(t, http.StatusBadRequest, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.settings_general.issuer_uri_invalid", code)
			assert.Equal(t, issuerRuleRefusal, description)
			assert.Nil(t, saved, "a refused save writes nothing")
		})
	}
}

// A stored issuer the rule refuses stands until the operator changes it: the save applies the rule
// only to an issuer that differs from the stored one, so the other general settings still save
// around it (#576 decision 4). Changing it is held to the rule like any other value.
func TestHandleSettingsGeneralPut_AStoredIssuerTheRuleRefusesStandsUntilChanged(t *testing.T) {
	for _, stored := range []string{
		"goiabada",
		"http://auth.example.com",
		"https://auth.example.com?tenant=a",
		"https://auth.example.com/café",
		"https://auth.example.com/café ",
		"https://auth.example.com/tenant ",
	} {
		t.Run(stored, func(t *testing.T) {
			rr, saved := putGeneralIssuer(t, stored, stored)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, saved)
			assert.Equal(t, stored, saved.Issuer, "the stored issuer is kept")
			assert.True(t, saved.SelfRegistrationEnabled, "the other settings are saved around it")

			rr, saved = putGeneralIssuer(t, stored, stored+"-changed")

			require.Equal(t, http.StatusBadRequest, rr.Code)
			_, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, issuerRuleRefusal, description)
			assert.Nil(t, saved)
		})
	}
}

// Every issuer the save already refused before #713 keeps its error code and its place in the
// order of checks: https://example.org/<b> still answers validator.settings.issuer_angle_brackets,
// and an issuer past 60 UTF-16 code units (even with non-ASCII characters or angle brackets) still
// answers handler.settings_general.issuer_too_long instead of the stricter URI grammar answering
// first.
func TestHandleSettingsGeneralPut_ChangedBoundsRefusalsKeepTheirErrorCodes(t *testing.T) {
	const stored = "https://stored.example.com"
	cases := []struct{ name, issuer, code, description string }{
		{"angle brackets in path", "https://example.org/<b>",
			"validator.settings.issuer_angle_brackets", "The issuer cannot contain the characters < or >."},
		{"longer than 60 ASCII characters", "https://auth.example.com/" + strings.Repeat("a", 36),
			"handler.settings_general.issuer_too_long", "Issuer is too long. The maximum length is 60 characters."},
		{"one code unit past 60 with an astral character", "https://auth.example.com/" + strings.Repeat("a", 34) + "\U0001F600",
			"handler.settings_general.issuer_too_long", "Issuer is too long. The maximum length is 60 characters."},
		{"too long and holding angle brackets answers too long first", "https://example.org/<b>" + strings.Repeat("a", 38),
			"handler.settings_general.issuer_too_long", "Issuer is too long. The maximum length is 60 characters."},
		// Overlapping pre-#713 URI refusals keep issuer_uri_invalid ahead of length and angle checks (#713).
		{"query holding angle brackets answers uri invalid first", "https://example.org?a=<b>",
			"handler.settings_general.issuer_uri_invalid", issuerRuleRefusal},
		{"query longer than 60 characters answers uri invalid first", "https://example.org?" + strings.Repeat("a", 50),
			"handler.settings_general.issuer_uri_invalid", issuerRuleRefusal},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rr, saved := putGeneralIssuer(t, stored, c.issuer)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, c.code, code)
			assert.Equal(t, c.description, description)
			assert.Nil(t, saved, "a refused save writes nothing")
		})
	}
}

// The 60-character limit and the angle-bracket refusal hold every save, an unchanged issuer
// included: only the issuer rule stands aside for a stored issuer (#576 decisions 3 and 4).
func TestHandleSettingsGeneralPut_AnUnchangedIssuerIsStillHeldToItsBounds(t *testing.T) {
	cases := []struct{ name, stored, code, description string }{
		{"longer than 60 characters", "https://auth.example.com/" + strings.Repeat("a", 36),
			"handler.settings_general.issuer_too_long", "Issuer is too long. The maximum length is 60 characters."},
		// 61 UTF-16 code units in 60 code points, as the start refuses it (#615).
		{"one code unit past 60 in 60 code points", "https://auth.example.com/" + strings.Repeat("a", 34) + "\U0001F600",
			"handler.settings_general.issuer_too_long", "Issuer is too long. The maximum length is 60 characters."},
		{"holding an angle bracket", "https://example.org/<b>",
			"validator.settings.issuer_angle_brackets", "The issuer cannot contain the characters < or >."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rr, saved := putGeneralIssuer(t, c.stored, c.stored)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, c.code, code)
			assert.Equal(t, c.description, description)
			assert.Nil(t, saved, "a refused save writes nothing")
		})
	}
}

// An issuer at the 60-unit limit saves unchanged (#615). The limit is counted in UTF-16 code
// units: the 60-ASCII case is also accepted by the start and by a changed save, while a stored
// 60-unit issuer with two astral characters (64 bytes) stands aside for the issuer rule and still
// passes the length bound when saved unchanged. The counts are checked here so they cannot drift
// from what each case is for.
func TestHandleSettingsGeneralPut_AnIssuerAtTheLimitSaves(t *testing.T) {
	ascii := "https://auth." + strings.Repeat("a", 60-len("https://auth.")-len(".example.com")) + ".example.com"
	astral := "https://auth." + strings.Repeat("a", 60-len("https://auth.")-len(".example.com")-4) +
		"\U0001F600\U0001F600.example.com"
	require.Equal(t, 60, inputvalidation.TextLength(ascii))
	require.Len(t, ascii, 60)
	require.Equal(t, 60, inputvalidation.TextLength(astral))
	require.Len(t, astral, 64)

	for name, issuer := range map[string]string{"60 ASCII characters": ascii, "60 code units in 64 bytes": astral} {
		t.Run(name, func(t *testing.T) {
			rr, saved := putGeneralIssuer(t, issuer, issuer)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, saved)
			assert.Equal(t, issuer, saved.Issuer, "the issuer is kept")
		})
	}
}

// When a save relies on the unchanged-issuer exception, the locked settings row must still hold
// that exact legacy issuer: if another save corrected the issuer meanwhile, this save is refused
// with a validation error and writes or audits nothing (#713).
func TestHandleSettingsGeneralPut_RefusesLegacyIssuerWhenLockedRowWasCorrected(t *testing.T) {
	const correctedIssuer = "https://auth.example.com"

	for _, legacyIssuer := range []string{
		"https://auth.example.com?tenant=a",
		"https://auth.example.com/café ",
	} {
		t.Run(legacyIssuer, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			datamocks.ExpectRunInTransaction(database, settingsSaveTx)
			database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Once()
			database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
				Return(&record.Settings{ID: 1, Issuer: correctedIssuer}, nil).Once()

			body, err := json.Marshal(api.UpdateSettingsGeneralRequest{
				AppName:                 "Goiabada",
				Issuer:                  legacyIssuer,
				SelfRegistrationEnabled: true,
				PasswordPolicy:          "low",
				AccountDeletionEnabled:  accountDeletionOf(true),
				AccountHubEnabled:       accountHubOf(true),
			})
			require.NoError(t, err)
			req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/general", bytes.NewReader(body))
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1, Issuer: legacyIssuer}))
			rr := httptest.NewRecorder()

			HandleSettingsGeneralPut(database, auditLogger, issuerRuleBaseURL).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.settings_general.issuer_uri_invalid", code)
			assert.Equal(t, issuerRuleRefusal, description)
			database.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}
