package handlers

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/turnstile"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestLevel1Choice_EntryOrderAndDispatch(t *testing.T) {
	files := fstest.MapFS{
		"partials/sign_in_demo.html": {Data: []byte(`{{define "sign_in_demo"}}<button type="submit" name="method" value="demo" formaction="/auth/demo">Demo</button>{{end}}`)},
	}
	for _, name := range []string{"layouts/auth_layout.html", "layouts/no_menu_layout.html", "auth_pwd.html", "auth_error.html", "partials/sign_in_pwd.html"} {
		data, err := fs.ReadFile(web.TemplateFS(), name)
		require.NoError(t, err)
		files[name] = &fstest.MapFile{Data: data}
	}
	renderer := render.New(files, web.StaticFS(), nil)
	demo := signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "demo", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
		Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, EntryPartial: "sign_in_demo", Step: signinmethods.Step{State: "level1_demo", Path: "/auth/demo"}},
	}
	reg, err := signinmethods.NewRegistry(append(signinmethods.Default().Methods(), demo)...)
	require.NoError(t, err)
	require.NoError(t, renderer.CheckSignInEntries(reg))
	cs := handlersmocks.NewCeremonyStore(t)
	logger := handlersmocks.NewAuditLogger(t)
	ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: testCeremonyID, ClientID: "app"})
	ac.AuthState = ceremony.AuthStateRequiresLevel1
	cs.On("GetAuthContext", mock.Anything).Return(ac, nil)
	cs.On("SaveAuthContext", mock.Anything, mock.Anything, ac).Return(nil).Twice()
	settings := &record.Settings{AppName: "Test", SignInMethodsLevel1: `["demo","pwd"]`, SignInMethodsLevel2: `["otp"]`}
	boundary := testCeremonyBoundary(renderer, cs, logger)
	mux := http.NewServeMux()
	mux.Handle("GET /auth/level1", buildAuthLevel1Get(authLevel1GetDeps{pageRenderer: renderer, ceremonyStore: cs, auditLogger: logger, registry: reg}))
	prompt := authflow.NewPasswordPrompt(defaultStepClient{}).WithRegistry(reg)
	// No password verifier or failure recorder. A call to either would fail the test.
	mux.Handle("POST /auth/pwd", HandleAuthPwdPost(boundary, renderer, cs, nil, prompt, nil))
	mux.HandleFunc("POST "+demo.Flow.Step.Path, func(w http.ResponseWriter, r *http.Request) {
		_, held, ok := boundary.beginStep(w, r, ceremony.AuthState(demo.Flow.Step.State), ceremony.AuthStateLevel1Choice)
		if ok && boundary.acceptEntry(w, r, held, demo.ID()) {
			assert.Equal(t, "joe", r.PostFormValue("email"))
			w.WriteHeader(http.StatusNoContent)
		}
	})
	send := func(path string, form url.Values) *httptest.ResponseRecorder {
		method := http.MethodGet
		if form != nil {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, withSettings(r, settings))
		return rr
	}
	page := "/auth/level1?ceremony=" + testCeremonyID
	var buttons *goquery.Selection
	for range 2 {
		rr := send(page, nil)
		require.Equal(t, http.StatusOK, rr.Code)
		require.Equal(t, ceremony.AuthStateLevel1Choice, ac.AuthState)
		doc, err := goquery.NewDocumentFromReader(rr.Body)
		require.NoError(t, err)
		require.Equal(t, 1, doc.Find("form[method=post]").Length())
		require.Equal(t, 1, doc.Find("input[name=email]").Length())
		require.Equal(t, 1, doc.Find("input[name=password]").Length())
		require.Empty(t, doc.Find("input[type=checkbox]").Nodes)
		buttons = doc.Find("form button[type=submit]")
		require.Equal(t, 2, buttons.Length())
		require.Equal(t, "demo", buttons.First().AttrOr("value", ""))
		require.Equal(t, "pwd", buttons.Last().AttrOr("value", ""))
		require.Equal(t, "/auth/pwd", buttons.Last().AttrOr("formaction", ""))
	}
	// Enter submits through the first button, even with text in a later field.
	first := buttons.First()
	form := url.Values{"ceremonyId": {testCeremonyID}, "email": {"joe"}, "password": {"unused"}, first.AttrOr("name", ""): {first.AttrOr("value", "")}}
	require.Equal(t, http.StatusNoContent, send(first.AttrOr("formaction", ""), form).Code)
	for _, ids := range [][]string{{"demo"}, {"unknown"}, {"pwd", "pwd"}, nil} {
		form["method"] = ids
		require.Equal(t, http.StatusBadRequest, send("/auth/pwd?method=pwd", form).Code)
	}
	form.Set("method", "pwd")
	form.Del("password")
	rr := send("/auth/pwd", form)
	require.Equal(t, http.StatusOK, rr.Code)
	require.Contains(t, rr.Body.String(), `aria-invalid="true"`)
	require.Contains(t, rr.Body.String(), `formaction="/auth/demo"`)
	settings.SignInMethodsLevel1 = `["pwd"]`
	rr = send(page, nil)
	require.Equal(t, http.StatusFound, rr.Code)
	require.Contains(t, rr.Header().Get("Location"), "/auth/pwd?")
	require.Equal(t, ceremony.AuthStateLevel1Password, ac.AuthState)
}

type recordingChallengeVerifier struct {
	outcome turnstile.Outcome
	calls   int
}

func (v *recordingChallengeVerifier) Check(context.Context, *record.Settings, turnstile.Form, string) turnstile.Outcome {
	v.calls++
	return v.outcome
}

func TestRequirePasswordChallenge_Level1Choice(t *testing.T) {
	files := fstest.MapFS{
		"partials/sign_in_demo.html": {Data: []byte(`{{define "sign_in_demo"}}<button type="submit" name="method" value="demo" formaction="/auth/demo">Demo</button>{{end}}`)},
	}
	for _, name := range []string{"layouts/auth_layout.html", "layouts/no_menu_layout.html", "auth_pwd.html", "auth_error.html", "partials/sign_in_pwd.html"} {
		data, err := fs.ReadFile(web.TemplateFS(), name)
		require.NoError(t, err)
		files[name] = &fstest.MapFile{Data: data}
	}
	renderer := render.New(files, web.StaticFS(), nil)
	demo := signinmethods.Method{
		Protocol: signinmethods.Protocol{ID: "demo", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
		Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, EntryPartial: "sign_in_demo", Step: signinmethods.Step{State: "level1_demo", Path: "/auth/demo"}},
	}
	reg, err := signinmethods.NewRegistry(append(signinmethods.Default().Methods(), demo)...)
	require.NoError(t, err)

	cs := handlersmocks.NewCeremonyStore(t)
	logger := handlersmocks.NewAuditLogger(t)
	ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: testCeremonyID, ClientID: "app"})
	ac.AuthState = ceremony.AuthStateLevel1Choice
	cs.On("GetAuthContext", mock.Anything).Return(ac, nil)

	settings := &record.Settings{
		AppName:             "Test",
		TurnstileEnabled:    true,
		TurnstileSiteKey:    "site-key",
		SignInMethodsLevel1: `["demo","pwd"]`,
		SignInMethodsLevel2: `["otp"]`,
	}
	boundary := testCeremonyBoundary(renderer, cs, logger)
	prompt := authflow.NewPasswordPrompt(defaultStepClient{}).WithRegistry(reg)
	verifier := &recordingChallengeVerifier{outcome: turnstile.Refused}
	handler := RequirePasswordChallenge(boundary, renderer, prompt, verifier)(
		HandleAuthPwdPost(boundary, renderer, cs, nil, prompt, nil),
	)

	send := func(target string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, withSettings(r, settings))
		return rr
	}

	for _, tc := range []struct {
		name    string
		target  string
		methods []string
	}{
		{"missing method", "/auth/pwd", nil},
		{"wrong method", "/auth/pwd", []string{"demo"}},
		{"duplicate method", "/auth/pwd", []string{"pwd", "pwd"}},
		{"query-only method", "/auth/pwd?method=pwd", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier.calls = 0
			form := url.Values{
				ceremony.IDField: {testCeremonyID},
				"email":          {"joe@example.com"},
				"password":       {"secret"},
			}
			if tc.methods != nil {
				form["method"] = tc.methods
			}
			rr := send(tc.target, form)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Zero(t, verifier.calls)
		})
	}

	t.Run("valid method refused by turnstile re-renders both entry blocks", func(t *testing.T) {
		verifier.calls = 0
		form := url.Values{
			ceremony.IDField: {testCeremonyID},
			"email":          {"joe@example.com"},
			"password":       {"secret"},
			"method":         {signinmethods.IDPassword},
		}
		rr := send("/auth/pwd", form)
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, 1, verifier.calls)
		body := rr.Body.String()
		assert.Contains(t, body, `formaction="/auth/demo"`)
		assert.Contains(t, body, `formaction="/auth/pwd"`)
		assert.Contains(t, body, `data-sitekey="site-key"`)
		assert.Contains(t, body, `value="joe@example.com"`)
		assert.Equal(t, ceremony.AuthStateLevel1Choice, ac.AuthState)
	})
}
