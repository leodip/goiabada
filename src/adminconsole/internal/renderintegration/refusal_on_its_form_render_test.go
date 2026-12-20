package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refusal the person can act on is drawn on the form they submitted, with the auth server's
// sentence, or the console's own for too many attempts, never as the 500 page or a page with no
// message (#562 decision 7).

// tooManyRequests is the auth server's rate limiter's answer to an API caller, word for word.
var tooManyRequests = &apiclient.APIError{Code: "TOO_MANY_REQUESTS",
	Message: "Too many requests. Please wait and try again later.", StatusCode: http.StatusTooManyRequests}

// ---- Settings > Email > Send test email ----

// sendTestEmailAPI is the auth server as the send-test page reaches it: a send it refuses.
type sendTestEmailAPI struct {
	refusal error
}

func (a *sendTestEmailAPI) SendTestEmail(context.Context, string, *api.SendTestEmailRequest) (*api.SendTestEmailResponse, error) {
	return nil, a.refusal
}

func (*sendTestEmailAPI) GetSettingsEmail(context.Context, string) (*api.SettingsEmailResponse, error) {
	return &api.SettingsEmailResponse{SMTPEnabled: true}, nil
}

func (*sendTestEmailAPI) UpdateSettingsEmail(context.Context, string, *api.UpdateSettingsEmailRequest) (*api.SettingsEmailResponse, error) {
	panic("unexpected call to UpdateSettingsEmail")
}

// A malformed address is refused by the auth server's email validator, a 400 under the localized
// error's own code, which is not one the page named, so it answered the 500 page. It is drawn on the
// form with the address as typed, as every other 400 of the send is.
func TestRender_AdminSettingsEmailSendTest_AMalformedAddressIsDrawnOnTheForm(t *testing.T) {
	const refusal = "Informe um endereço de e-mail válido."
	apiClient := &sendTestEmailAPI{refusal: &apiclient.APIError{
		Code: "validator.email.invalid_format", Message: refusal, StatusCode: http.StatusBadRequest}}

	out := serveRefusal(t,
		adminsettingshandlers.HandleEmailSendTestPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
		"/admin/settings/email/send-test-email", url.Values{"destinationEmail": {"someone@@example"}},
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}))

	assert.Contains(t, out, refusal)
	input := inputRe("destinationEmail").FindString(out)
	require.NotEmpty(t, input, "the address input is drawn")
	assert.Contains(t, input, `value="someone@@example"`, "the address as typed")
}
