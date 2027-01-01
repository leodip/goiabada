package integration

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/hostport/hostporttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET /api/v1/admin/settings/email
func TestAPISettingsEmailGet_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Read current settings from DB for comparison
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.NotNil(t, settings)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var body api.SettingsEmailResponse
	err = json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)

	assert.Equal(t, settings.SMTPEnabled, body.SMTPEnabled)
	assert.Equal(t, settings.SMTPHost, body.SMTPHost)
	assert.Equal(t, settings.SMTPPort, body.SMTPPort)
	assert.Equal(t, settings.SMTPUsername, body.SMTPUsername)
	assert.Equal(t, settings.SMTPEncryption, body.SMTPEncryption)
	assert.Equal(t, settings.SMTPFromName, body.SMTPFromName)
	assert.Equal(t, settings.SMTPFromEmail, body.SMTPFromEmail)
	assert.Equal(t, len(settings.SMTPPasswordEncrypted) > 0, body.HasSMTPPassword)
}

// PUT /api/v1/admin/settings/email - enable and persist
func TestAPISettingsEmailPut_EnableSuccess(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)

	req := api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPUsername:   "",
		SMTPPassword:   "secret123",
		SMTPEncryption: "starttls",
		SMTPFromName:   "Goiabada QA",
		SMTPFromEmail:  "qa@goiabada.dev",
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var body api.SettingsEmailResponse
	err := json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)

	assert.True(t, body.SMTPEnabled)
	assert.Equal(t, req.SMTPHost, body.SMTPHost)
	assert.Equal(t, req.SMTPPort, body.SMTPPort)
	assert.Equal(t, req.SMTPUsername, body.SMTPUsername)
	assert.Equal(t, strings.ToLower(req.SMTPEncryption), strings.ToLower(body.SMTPEncryption))
	assert.Equal(t, req.SMTPFromName, body.SMTPFromName)
	assert.Equal(t, strings.ToLower(req.SMTPFromEmail), strings.ToLower(body.SMTPFromEmail))
	assert.True(t, body.HasSMTPPassword)

	// Verify DB persisted
	settings, err2 := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err2)
	assert.True(t, settings.SMTPEnabled)
	assert.Equal(t, req.SMTPHost, settings.SMTPHost)
	assert.Equal(t, req.SMTPPort, settings.SMTPPort)
	assert.Equal(t, req.SMTPUsername, settings.SMTPUsername)
	assert.Equal(t, strings.ToLower(req.SMTPEncryption), strings.ToLower(settings.SMTPEncryption))
	assert.Equal(t, req.SMTPFromName, settings.SMTPFromName)
	assert.Equal(t, strings.ToLower(req.SMTPFromEmail), strings.ToLower(settings.SMTPFromEmail))
	assert.NotEmpty(t, settings.SMTPPasswordEncrypted)
}

// PUT: disable should reset fields
func TestAPISettingsEmailPut_DisableResetsFields(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)

	// First enable with a password
	pre := api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPUsername:   "user",
		SMTPPassword:   "p@ss",
		SMTPEncryption: "none",
		SMTPFromName:   "Goiabada",
		SMTPFromEmail:  "noreply@goiabada.dev",
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"
	_ = makeAPIRequest(t, "PUT", url, accessToken, pre)

	// Now disable
	req := api.UpdateSettingsEmailRequest{SMTPEnabled: false}
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Verify DB reset
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.False(t, settings.SMTPEnabled)
	assert.Empty(t, settings.SMTPHost)
	assert.Equal(t, 0, settings.SMTPPort)
	assert.Equal(t, "none", strings.ToLower(settings.SMTPEncryption))
	assert.Empty(t, settings.SMTPUsername)
	assert.Nil(t, settings.SMTPPasswordEncrypted)
	assert.Empty(t, settings.SMTPFromName)
	assert.Empty(t, settings.SMTPFromEmail)
}

// PUT: validation errors
func TestAPISettingsEmailPut_ValidationErrors(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	// Missing host
	resp1 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:   true,
		SMTPHost:      "",
		SMTPPort:      1025,
		SMTPFromEmail: "noreply@goiabada.dev",
	})
	defer func() { _ = resp1.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp1.StatusCode)
	var err1 api.ErrorResponse
	_ = json.NewDecoder(resp1.Body).Decode(&err1)
	assert.Equal(t, "SMTP host is required.", err1.ErrorDescription)

	// Missing port
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:   true,
		SMTPHost:      "mailpit",
		SMTPFromEmail: "noreply@goiabada.dev",
	})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)
	var err2 api.ErrorResponse
	_ = json.NewDecoder(resp2.Body).Decode(&err2)
	assert.Equal(t, "SMTP port is required.", err2.ErrorDescription)

	// Port out of range
	resp3 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:   true,
		SMTPHost:      "mailpit",
		SMTPPort:      70000,
		SMTPFromEmail: "noreply@goiabada.dev",
	})
	defer func() { _ = resp3.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp3.StatusCode)
	var err3 api.ErrorResponse
	_ = json.NewDecoder(resp3.Body).Decode(&err3)
	assert.Equal(t, "SMTP port must be between 1 and 65535.", err3.ErrorDescription)

	// Host too long
	resp4 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:   true,
		SMTPHost:      strings.Repeat("a", 121),
		SMTPPort:      1025,
		SMTPFromEmail: "noreply@goiabada.dev",
	})
	defer func() { _ = resp4.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp4.StatusCode)
	var err4 api.ErrorResponse
	_ = json.NewDecoder(resp4.Body).Decode(&err4)
	assert.Equal(t, "The SMTP host can't be longer than 120 characters.", err4.ErrorDescription)

	// Invalid encryption
	resp5 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPFromEmail:  "noreply@goiabada.dev",
		SMTPEncryption: "invalid",
	})
	defer func() { _ = resp5.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp5.StatusCode)
	var err5 api.ErrorResponse
	_ = json.NewDecoder(resp5.Body).Decode(&err5)
	assert.Equal(t, "Invalid SMTP encryption.", err5.ErrorDescription)

	// Password too long
	resp6 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPFromEmail:  "noreply@goiabada.dev",
		SMTPEncryption: "none",
		SMTPPassword:   strings.Repeat("p", 257),
	})
	defer func() { _ = resp6.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp6.StatusCode)
	var err6 api.ErrorResponse
	_ = json.NewDecoder(resp6.Body).Decode(&err6)
	assert.Equal(t, "handler.settings_email.smtp_password_too_long", err6.ErrorCode)
	assert.Equal(t, "SMTP password must be at most 256 bytes.", err6.ErrorDescription)

	// Oversized password against an unreachable host: the bound is checked before the
	// dial, so the answer is the password error and arrives without the 3s connect wait.
	resp7 := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "127.0.0.1",
		SMTPPort:       65534, // likely closed
		SMTPFromEmail:  "noreply@goiabada.dev",
		SMTPEncryption: "none",
		SMTPPassword:   strings.Repeat("p", 257),
	})
	defer func() { _ = resp7.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp7.StatusCode)
	var err7 api.ErrorResponse
	_ = json.NewDecoder(resp7.Body).Decode(&err7)
	assert.Equal(t, "handler.settings_email.smtp_password_too_long", err7.ErrorCode)
	assert.Equal(t, "SMTP password must be at most 256 bytes.", err7.ErrorDescription)
}

func TestAPISettingsEmailPut_PasswordAtBoundIsAccepted(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPUsername:   "user",
		SMTPPassword:   strings.Repeat("p", 256),
		SMTPEncryption: "none",
		SMTPFromEmail:  "noreply@goiabada.dev",
	})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var body api.SettingsEmailResponse
	err := json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)
	assert.True(t, body.HasSMTPPassword)

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	stored, err := dataCipher.Decrypt(settings.SMTPPasswordEncrypted)
	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("p", 256), stored)
}

// PUT: the sender address and the SMTP username each take up to 254 characters, stored whole in
// the widened columns, and 255 is refused; the sender name keeps its 60 (#632 decision 3).
func TestAPISettingsEmailPut_TheSenderAddressAndUsernameTakeUpTo254Characters(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"
	save := func(username, fromName, fromEmail string) *http.Response {
		return makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
			SMTPEnabled:    true,
			SMTPHost:       "mailpit",
			SMTPPort:       1025,
			SMTPEncryption: "none",
			SMTPUsername:   username,
			SMTPFromName:   fromName,
			SMTPFromEmail:  fromEmail,
		})
	}

	address254 := uniqueAddressOfLength(254)
	require.Len(t, address254, 254)
	username254 := strings.Repeat("u", 254)
	name60 := strings.Repeat("n", 60)

	resp := save(username254, name60, address254)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body api.SettingsEmailResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, username254, body.SMTPUsername)
	assert.Equal(t, address254, body.SMTPFromEmail)

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, username254, settings.SMTPUsername, "stored whole")
	assert.Equal(t, address254, settings.SMTPFromEmail, "stored whole")
	assert.Equal(t, name60, settings.SMTPFromName)

	refusals := []struct {
		name                         string
		username, fromName, fromMail string
		code, description            string
	}{
		{"a 255-character username", strings.Repeat("u", 255), "Acme", "noreply@goiabada.dev",
			"handler.settings_email.smtp_username_too_long", "The SMTP username can't be longer than 254 characters."},
		{"a 255-character sender address", "user", "Acme", uniqueAddressOfLength(255),
			"handler.settings_email.smtp_from_email_too_long", "The sender email can't be longer than 254 characters."},
		{"a 61-character sender name", "user", strings.Repeat("n", 61), "noreply@goiabada.dev",
			"handler.settings_email.smtp_from_name_too_long", "The sender name can't be longer than 60 characters."},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			resp := save(c.username, c.fromName, c.fromMail)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errBody api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errBody))
			assert.Equal(t, c.code, errBody.ErrorCode)
			assert.Equal(t, c.description, errBody.ErrorDescription)

			after, err := database.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			assert.Equal(t, address254, after.SMTPFromEmail, "nothing is written")
			assert.Equal(t, username254, after.SMTPUsername, "nothing is written")
		})
	}
}

// PUT: the sender address is stored with the part before the @ as sent and the domain lowercased,
// and the GET reads that spelling back (RFC 5321 section 2.4).
func TestAPISettingsEmailPut_TheSenderAddressKeepsTheCaseOfItsLocalPart(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPEncryption: "none",
		SMTPFromName:   "Goiabada",
		SMTPFromEmail:  "Notify@Example.COM",
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body api.SettingsEmailResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, "Notify@example.com", body.SMTPFromEmail)

	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, "Notify@example.com", settings.SMTPFromEmail, "stored with its local part's case")

	getResp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)
	var read api.SettingsEmailResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&read))
	assert.Equal(t, "Notify@example.com", read.SMTPFromEmail)
}

// PUT: a null character in the username or in a new password is refused with a code of its own and
// writes nothing: the row keeps the username and the password the last save stored.
func TestAPISettingsEmailPut_ANullCharacterInTheUsernameOrPasswordIsRefused(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"
	save := func(username, password string) *http.Response {
		return makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
			SMTPEnabled:    true,
			SMTPHost:       "mailpit",
			SMTPPort:       1025,
			SMTPEncryption: "none",
			SMTPUsername:   username,
			SMTPPassword:   password,
			SMTPFromEmail:  "noreply@goiabada.dev",
		})
	}

	resp := save("relay-user", "pass-word")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	refusals := []struct {
		name, username, password, code, description string
	}{
		{"a NUL in the username", "relay\x00user", "", "handler.settings_email.smtp_username_invalid_character",
			"The SMTP username can't contain a null character."},
		{"a NUL in the new password", "relay-user", "pass\x00word", "handler.settings_email.smtp_password_invalid_character",
			"The SMTP password can't contain a null character."},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			resp := save(c.username, c.password)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errBody api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errBody))
			assert.Equal(t, c.code, errBody.ErrorCode)
			assert.Equal(t, c.description, errBody.ErrorDescription)

			after, err := database.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			assert.Equal(t, "relay-user", after.SMTPUsername, "nothing is written")
			stored, err := dataCipher.Decrypt(after.SMTPPasswordEncrypted)
			require.NoError(t, err)
			assert.Equal(t, "pass-word", stored, "nothing is written")
		})
	}
}

// PUT: a refused dial answers the fixed message and its coarse cause, and names neither the address
// nor the port it dialled (#410 decision 4). The server under test runs on this machine, so a port
// closed here is closed to its dial.
func TestAPISettingsEmailPut_TCPConnectionFailure(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	req := api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "127.0.0.1",
		SMTPPort:       port,
		SMTPFromEmail:  "noreply@goiabada.dev",
		SMTPEncryption: "none",
	}
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "127.0.0.1", "the answer names no address")
	assert.NotContains(t, string(raw), strconv.Itoa(port), "the answer names no port")

	var errBody api.ErrorResponse
	require.NoError(t, json.Unmarshal(raw, &errBody))
	assert.Equal(t, "handler.settings_email.connect_failed_refused", errBody.ErrorCode)
	assert.Equal(t, "Unable to connect to the SMTP server: connection refused.", errBody.ErrorDescription)
}

// PUT: the host is dialled, bounded and stored in one normalised form: surrounding space trimmed,
// and one pair of brackets taken off an IPv6 literal. The sender uses the stored host on its own as
// the TLS server name, where `[::1]` names nothing, and before #424 the bracketed form never got that
// far: the dial refused it with "missing port in address".
func TestAPISettingsEmailPut_HostIsStoredBare(t *testing.T) {
	// The last row leaves a closed IPv6 port behind, and the tests after this one send mail
	// through whatever the settings row says.
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	tests := []struct {
		name string
		host string
		want string
		ipv6 bool
	}{
		{name: "surrounding space", host: " mailpit ", want: "mailpit"},
		{name: "IPv6 loopback", host: "::1", want: "::1", ipv6: true},
		{name: "IPv6 loopback, bracketed", host: "[::1]", want: "::1", ipv6: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			port := 1025
			if test.ipv6 {
				hostporttest.SkipWithoutIPv6Loopback(t)
				// The handler dials the host before it saves anything, and the server under test
				// runs on this machine, so a listener here is what that dial reaches.
				ln, err := net.Listen("tcp", "[::1]:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = ln.Close() })
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						_ = conn.Close()
					}
				}()
				port = ln.Addr().(*net.TCPAddr).Port
			}

			resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
				SMTPEnabled:    true,
				SMTPHost:       test.host,
				SMTPPort:       port,
				SMTPFromEmail:  "noreply@goiabada.dev",
				SMTPEncryption: "none",
			})
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var body api.SettingsEmailResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			assert.Equal(t, test.want, body.SMTPHost)

			settings, err := database.GetSettingsByID(context.Background(), nil, 1)
			require.NoError(t, err)
			assert.Equal(t, test.want, settings.SMTPHost)
		})
	}
}

// PUT: the stored password's lifecycle through the stored row. A password set is kept by a save that
// omits it or sends it empty, since the API never answers it and a client sending the form back has
// nothing to put there; a host change with neither a new password nor its removal is refused and
// writes nothing; clearSmtpPassword removes it (#410 decisions 1 and 2).
func TestAPISettingsEmailPut_PasswordLifecycle(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	// save sends an enabled save to mailpit's relay, or to host, with extra beside the fields every
	// save sends; a password, or its removal, is sent only when extra names it.
	save := func(t *testing.T, host string, extra map[string]interface{}) *http.Response {
		t.Helper()
		body := map[string]interface{}{
			"smtpEnabled":    true,
			"smtpHost":       host,
			"smtpPort":       1025,
			"smtpUsername":   "",
			"smtpFromName":   "",
			"smtpFromEmail":  "noreply@goiabada.dev",
			"smtpEncryption": "none",
		}
		for key, value := range extra {
			body[key] = value
		}
		resp := makeAPIRequest(t, "PUT", url, accessToken, body)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	hasPassword := func(t *testing.T) bool {
		t.Helper()
		resp := makeAPIRequest(t, "GET", url, accessToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		var body api.SettingsEmailResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		return body.HasSMTPPassword
	}
	storedCiphertext := func(t *testing.T) []byte {
		t.Helper()
		settings, err := database.GetSettingsByID(context.Background(), nil, 1)
		require.NoError(t, err)
		return settings.SMTPPasswordEncrypted
	}

	// Set
	require.Equal(t, http.StatusOK, save(t, "mailpit", map[string]interface{}{"smtpPassword": "abc123"}).StatusCode)
	assert.True(t, hasPassword(t))
	set := storedCiphertext(t)
	plaintext, err := dataCipher.Decrypt(set)
	require.NoError(t, err)
	assert.Equal(t, "abc123", plaintext)

	// Kept by a save that omits it, and by one that sends it empty: the same password, sealed anew
	// under the data key (#492 decision 10)
	assertKept := func(t *testing.T, before []byte, message string) []byte {
		t.Helper()
		after := storedCiphertext(t)
		assert.NotEqual(t, before, after, message+": sealed anew")
		kept, decryptErr := dataCipher.Decrypt(after)
		require.NoError(t, decryptErr)
		assert.Equal(t, "abc123", kept, message)
		return after
	}
	require.Equal(t, http.StatusOK, save(t, "mailpit", nil).StatusCode)
	set = assertKept(t, set, "an omitted password keeps the stored password")
	assert.True(t, hasPassword(t))
	require.Equal(t, http.StatusOK, save(t, "mailpit", map[string]interface{}{"smtpPassword": ""}).StatusCode)
	set = assertKept(t, set, "an empty password keeps the stored password")
	assert.True(t, hasPassword(t))

	// A host change without the password again is refused, and writes nothing
	refused := save(t, "smtp.elsewhere.test", map[string]interface{}{"smtpPassword": ""})
	require.Equal(t, http.StatusBadRequest, refused.StatusCode)
	var errBody api.ErrorResponse
	require.NoError(t, json.NewDecoder(refused.Body).Decode(&errBody))
	assert.Equal(t, "handler.settings_email.smtp_host_changed", errBody.ErrorCode)
	assert.Equal(t, "The SMTP host has changed: enter the SMTP password again, or remove it.", errBody.ErrorDescription)
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, "mailpit", settings.SMTPHost)
	assert.Equal(t, set, settings.SMTPPasswordEncrypted)

	// Cleared
	require.Equal(t, http.StatusOK, save(t, "mailpit", map[string]interface{}{"clearSmtpPassword": true}).StatusCode)
	assert.Empty(t, storedCiphertext(t))
	assert.False(t, hasPassword(t))
}

// POST /api/v1/admin/settings/email/send-test
func TestAPISettingsEmailSendTest_Success(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)

	// Ensure SMTP is enabled and pointing to mailpit
	_ = makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/admin/settings/email", accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPFromEmail:  "noreply@goiabada.dev",
		SMTPEncryption: "none",
	})

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email/send-test"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.SendTestEmailRequest{To: "someone@example.com"})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Mailpit offers no STARTTLS, so STARTTLS if available sends the message unencrypted and the
	// answer says so (#718 decision 16). Decoded into a map so an absent field is not read as false.
	var okBody map[string]any
	err := json.NewDecoder(resp.Body).Decode(&okBody)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"success": true, "encrypted": false}, okBody)
}

func TestAPISettingsEmailSendTest_SMTPDisabled(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)

	// Disable SMTP
	_ = makeAPIRequest(t, "PUT", appConfig.AuthServer.BaseURL+"/api/v1/admin/settings/email", accessToken, api.UpdateSettingsEmailRequest{SMTPEnabled: false})

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email/send-test"
	resp := makeAPIRequest(t, "POST", url, accessToken, api.SendTestEmailRequest{To: "someone@example.com"})
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errBody api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	assert.Equal(t, "SMTP is not enabled", errBody.ErrorDescription)
}

// Unauthorized scenarios
func TestAPISettingsEmail_Unauthorized(t *testing.T) {
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"
	httpClient := createHTTPClient(t)

	// No token - GET
	req, _ := http.NewRequest("GET", url, nil)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	bodyBytes, _ := io.ReadAll(resp.Body)
	assert.Contains(t, string(bodyBytes), "Access token required.")

	// No token - PUT
	req2, _ := http.NewRequest("PUT", url, nil)
	resp2, err := httpClient.Do(req2)
	require.NoError(t, err)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
}

// TestAPISettingsEmailPut_AngleBracketsRejected pins the from-name reject. mail.Address.String
// quotes the name, so this is a consistency choice rather than a header-injection fix: every
// plain-text field this API writes now applies the same rule (#275).
func TestAPISettingsEmailPut_AngleBracketsRejected(t *testing.T) {
	before := restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPEncryption: "starttls",
		SMTPFromName:   "Acme <Support>",
		SMTPFromEmail:  "qa@goiabada.dev",
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "validator.settings.smtp_from_name_angle_brackets", errResp.ErrorCode)

	stored := readSettingsRow(t)
	assert.Equal(t, before.SMTPFromName, stored.SMTPFromName)
}

// TestAPISettingsEmailPut_AmpersandsAndQuotesStoredVerbatim is the accepted twin.
func TestAPISettingsEmailPut_AmpersandsAndQuotesStoredVerbatim(t *testing.T) {
	restoreSettings(t)
	accessToken, _ := createAdminClientWithToken(t)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/email"

	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateSettingsEmailRequest{
		SMTPEnabled:    true,
		SMTPHost:       "mailpit",
		SMTPPort:       1025,
		SMTPPassword:   "secret123",
		SMTPEncryption: "starttls",
		SMTPFromName:   `  Tom & Jerry "QA"  `,
		SMTPFromEmail:  "qa@goiabada.dev",
	})
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var body api.SettingsEmailResponse
	err := json.NewDecoder(resp.Body).Decode(&body)
	require.NoError(t, err)
	assert.Equal(t, `Tom & Jerry "QA"`, body.SMTPFromName)

	stored, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	assert.Equal(t, `Tom & Jerry "QA"`, stored.SMTPFromName)
}
