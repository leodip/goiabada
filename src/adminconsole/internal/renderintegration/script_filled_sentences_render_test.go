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
	tokens := serveClientTokens(t,
		adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t),
			&tokensTabAPI{stored: storedTokensClient()}),
		"GET", nil)

	assert.NotRegexp(t, bareToken("duration"), tokens, "the Tokens tab draws the duration's token")
	assert.NotContains(t, tokens, "data-duration-zero-global=", "the Tokens tab carries the token hint in an attribute")

	m := jsI18nBlockRe.FindStringSubmatch(tokens)
	require.Len(t, m, 2, "the Tokens tab has no #js-i18n data block")
	var strings map[string]string
	require.NoError(t, json.Unmarshal([]byte(m[1]), &strings))
	assert.Equal(t, "Usa a configuração global ({{duration}})", strings["js.duration.zero_global"])
}

// bareToken matches name in single braces, {name}, the token a script replaced by hand, and not the
// script string's {{name}}.
func bareToken(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^{])\{` + name + `\}(?:[^}]|$)`)
}
