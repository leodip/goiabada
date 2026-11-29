package renderintegration

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The email verification page and a client's Tokens tab hand their script the sentence it fills
// with a duration as a script string, in the #js-i18n block with the script's placeholder, and
// draw no token for the script to replace: no {wait} or {duration}, and neither attribute that
// carried them (#667 decision 17).
func TestRender_TheSentencesAScriptFillsWithADurationAreScriptStrings(t *testing.T) {
	verification := renderMenuPage(t, "/account_email_verification.html",
		map[string]interface{}{"email": "ana@example.com", "emailVerified": false, "smtpEnabled": true})
	tokens := serveClientTokens(t,
		adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t),
			&tokensTabAPI{stored: storedTokensClient()}),
		"GET", nil)

	for name, out := range map[string]string{"the email verification page": verification, "the Tokens tab": tokens} {
		assert.NotRegexpf(t, bareToken("wait"), out, "%s draws the wait's token", name)
		assert.NotRegexpf(t, bareToken("duration"), out, "%s draws the duration's token", name)
		assert.NotContainsf(t, out, "data-wait=", "%s carries the wait in an attribute", name)
		assert.NotContainsf(t, out, "data-duration-zero-global=", "%s carries the token hint in an attribute", name)

		m := jsI18nBlockRe.FindStringSubmatch(out)
		require.Lenf(t, m, 2, "%s has no #js-i18n data block", name)
		var strings map[string]string
		require.NoError(t, json.Unmarshal([]byte(m[1]), &strings))
		assert.Equalf(t, "Aguarde {{wait}} antes de pedir outro código.", strings["js.email_verification.wait"], name)
		assert.Equalf(t, "Usa a configuração global ({{duration}})", strings["js.duration.zero_global"], name)
	}
	assert.Contains(t, verification, `data-send-verification`)
}

// bareToken matches name in single braces, {name}, the token a script replaced by hand, and not the
// script string's {{name}}.
func bareToken(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^{])\{` + name + `\}(?:[^}]|$)`)
}
