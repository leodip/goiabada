package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// An administrator sees and sets a user's Page language on the user's Profile page, beside Language
// and region (#631 decisions 9 and 10).

// storedUserAPI is the admin API as the user Profile page reaches it: one stored user, and a
// refusal, when set, answering every save.
type storedUserAPI struct {
	pageLanguage string
	refusal      error
}

func (a *storedUserAPI) GetUser(_ context.Context, _ string, userID int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{
		User:      api.UserResponse{ID: userID, Email: "ana@example.com", Locale: "de", PageLanguage: a.pageLanguage},
		CallerCan: api.UserCallerCanResponse{Change: true},
	}, nil
}

func (a *storedUserAPI) UpdateUserProfile(context.Context, string, int64, *api.UpdateUserProfileRequest) (*api.UserResponse, error) {
	return nil, a.refusal
}

// The select is labelled, offers Automatic first and then every built-in catalog, each named in
// itself and in English as Language and region names it, selects the user's stored choice, and is
// described by the administrator's hint, which says "client" where the Account Hub says "application",
// all in the page's language.
func TestRender_AdminUserProfile_ThePageLanguageSelect(t *testing.T) {
	out := servePage(t, adminuserhandlers.HandleProfileGet(render.New(web.TemplateFS(), web.StaticFS()),
		newPageLanguageStore(t), &storedUserAPI{pageLanguage: "fr"}),
		http.MethodGet, "/admin/users/9/profile", handlertest.WithPathValue("userId", "9"))

	assert.Contains(t, out, `<label class="field-label" for="pageLanguage">Idioma das páginas</label>`)
	m := pageLanguageSelectRe.FindStringSubmatch(out)
	require.NotNil(t, m, "the Page language select is drawn")
	assert.Contains(t, m[1], `name="pageLanguage"`)
	assert.Contains(t, m[1], `aria-describedby="pageLanguageHint"`)
	assert.NotContains(t, m[1], "aria-invalid")
	options := regexp.MustCompile(`<option value="([^"]*)"( selected)?>([^<]*)</option>`).FindAllStringSubmatch(m[2], -1)
	var drawn []string
	for _, o := range options {
		drawn = append(drawn, o[1]+"|"+o[2]+"|"+o[3])
	}
	assert.Equal(t, []string{
		"||Automático",
		"en||en – English",
		"ar||ar – العربية (Arabic)",
		"de||de – Deutsch (German)",
		"es||es – español (Spanish)",
		"fr| selected|fr – français (French)",
		"hi||hi – हिन्दी (Hindi)",
		"id||id – Indonesia (Indonesian)",
		"it||it – italiano (Italian)",
		"ja||ja – 日本語 (Japanese)",
		"ko||ko – 한국어 (Korean)",
		"pl||pl – polski (Polish)",
		"pt-BR||pt-BR – português (Brasil) (Portuguese (Brazil))",
		"ru||ru – русский (Russian)",
		"sw||sw – Kiswahili (Swahili)",
		"zh-Hans||zh-Hans – 简体中文 (Chinese (Simplified))",
	}, drawn)
	assert.Contains(t, out, `<p class="field-hint" id="pageLanguageHint">O idioma do console, das páginas de entrada `+
		`depois que o usuário digita a senha e dos e-mails enviados ao usuário. Automático usa o idioma que o cliente `+
		`ou o navegador pede e, nos e-mails, o idioma e a região.</p>`)
}

// A page language the auth server refuses marks the select, which names its field-error beside its
// hint; the choice is drawn again as Automatic, the refused value naming no option, and the user's
// stored Language and region is not what is marked.
func TestRender_AdminUserProfile_ARefusedPageLanguageIsTheFieldMarked(t *testing.T) {
	users := &storedUserAPI{pageLanguage: "es", refusal: &apiclient.APIError{Code: i18n.ErrCodeProfilePageLanguageInvalid,
		Message: "Escolha um idioma da lista.", StatusCode: http.StatusBadRequest}}

	out := serveRefusal(t, adminuserhandlers.HandleProfilePost(render.New(web.TemplateFS(), web.StaticFS()),
		newPageLanguageStore(t), users, nil, "https://console.example"),
		"/admin/users/9/profile", url.Values{"username": {"ana"}, "pageLanguage": {"xx"}},
		handlertest.WithPathValue("userId", "9"))

	m := pageLanguageSelectRe.FindStringSubmatch(out)
	require.NotNil(t, m, "the Page language select is drawn")
	assert.Contains(t, m[1], `aria-invalid="true"`)
	assert.Contains(t, m[1], `aria-describedby="pageLanguage-error pageLanguageHint"`)
	assert.Contains(t, m[2], `<option value="" selected>Automático</option>`)
	assert.NotContains(t, m[2], `<option value="es" selected>`, "the refused value is drawn, not the stored one")
	assert.Contains(t, out, `<p class="field-error" id="pageLanguage-error">Escolha um idioma da lista.</p>`)
	assert.NotContains(t, out, `id="profile-error"`)
	assert.NotContains(t, regexp.MustCompile(`<select[^>]*id="locale"[^>]*>`).FindString(out), "aria-invalid")
}
