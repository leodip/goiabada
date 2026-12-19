package adminsettingshandlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/signinmethodadvice"
)

type fakeSignInMethodsAPI struct {
	current  api.SettingsSignInMethodsResponse
	getErr   error
	putErr   error
	getCalls int
	putCalls []api.UpdateSettingsSignInMethodsRequest
	onGet    func(call int) (*api.SettingsSignInMethodsResponse, error)
}

func (f *fakeSignInMethodsAPI) GetSettingsSignInMethods(_ context.Context, _ string) (*api.SettingsSignInMethodsResponse, error) {
	f.getCalls++
	if f.onGet != nil {
		return f.onGet(f.getCalls)
	}
	if f.getErr != nil {
		return nil, f.getErr
	}
	cp := f.current
	return &cp, nil
}

func (f *fakeSignInMethodsAPI) UpdateSettingsSignInMethods(_ context.Context, _ string, req *api.UpdateSettingsSignInMethodsRequest) (*api.SettingsSignInMethodsResponse, error) {
	if req != nil {
		f.putCalls = append(f.putCalls, *req)
	}
	if f.putErr != nil {
		return nil, f.putErr
	}
	if req != nil {
		f.current.Level1 = append([]string{}, req.Level1...)
		f.current.Level2 = append([]string{}, req.Level2...)
	}
	cp := f.current
	return &cp, nil
}

func strPtr(s string) *string { return &s }

func defaultSignInMethodsFixture() api.SettingsSignInMethodsResponse {
	return api.SettingsSignInMethodsResponse{
		Level1: []string{"pwd"},
		Level2: []string{"otp"},
		Methods: []api.SignInMethodResponse{
			{
				ID:                 "pwd",
				Kinds:              []string{signinmethodadvice.KindKnowledge},
				AllowedLevels:      []int{1},
				RequiresEnrollment: true,
				FallbackOf:         nil,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "otp",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				FallbackOf:         nil,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "recovery_code",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				Fallback:           true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
		},
		Hints: []api.SignInMethodAdviceResponse{
			{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		},
		Warnings:    []api.SignInMethodAdviceResponse{},
		Diagnostics: []api.SignInMethodDiagnosticResponse{},
	}
}

func multiMethodSignInFixture() api.SettingsSignInMethodsResponse {
	return api.SettingsSignInMethodsResponse{
		Level1: []string{"pwd", "email_otp"},
		Level2: []string{"otp"},
		Methods: []api.SignInMethodResponse{
			{
				ID:                 "pwd",
				Kinds:              []string{signinmethodadvice.KindKnowledge},
				AllowedLevels:      []int{1},
				RequiresEnrollment: true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "email_otp",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{1, 2},
				RequiresEnrollment: false,
				Needs:              []string{signinmethodadvice.NeedEmailDelivery, signinmethodadvice.NeedEmailAddress},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "passkey",
				Kinds:              []string{signinmethodadvice.KindPossession, signinmethodadvice.KindInherence},
				AllowedLevels:      []int{1, 2},
				RequiresEnrollment: true,
				Needs:              []string{signinmethodadvice.NeedJavaScript},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "pin_l2",
				Kinds:              []string{signinmethodadvice.KindKnowledge},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "sms_code",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{1, 2},
				RequiresEnrollment: false,
				Needs:              []string{signinmethodadvice.NeedEmailDelivery, signinmethodadvice.NeedVerifiedPhone},
				MissingNeeds:       []string{signinmethodadvice.NeedEmailDelivery},
				Available:          false,
			},
			{
				ID:                 "otp",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
			{
				ID:                 "recovery_code",
				Kinds:              []string{signinmethodadvice.KindPossession},
				AllowedLevels:      []int{2},
				RequiresEnrollment: true,
				FallbackOf:         strPtr("otp"),
				Needs:              []string{},
				MissingNeeds:       []string{},
				Available:          true,
			},
		},
		Hints: []api.SignInMethodAdviceResponse{},
		Warnings: []api.SignInMethodAdviceResponse{
			{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
			{Code: signinmethodadvice.CodeSharedFactorKind, Level: 2, Kinds: []string{signinmethodadvice.KindPossession}},
		},
		Diagnostics: []api.SignInMethodDiagnosticResponse{},
	}
}

func readSignInMethodsDrafts(t *testing.T, store sessionstore.Store, cookies []*http.Cookie) []signInMethodsDraft {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	raw, ok := sess.Values[sessionkeys.SignInMethodsSettingsDrafts].(string)
	if !ok || raw == "" {
		return nil
	}
	var drafts []signInMethodsDraft
	require.NoError(t, json.Unmarshal([]byte(raw), &drafts))
	return drafts
}

func readSignInMethodsFlash(t *testing.T, store sessionstore.Store, cookies []*http.Cookie, key string) bool {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	_, found := sess.TakeFlash(signInMethodsSettingsPath, key)
	return found
}

func TestHandleSignInMethodsGet_LoadsDefaultAndSyntheticMethodsAdviceDiagnosticsAndFlashes(t *testing.T) {
	t.Run("default fixture binds hint, fallback linkage, no move buttons and flashes", func(t *testing.T) {
		store := newSettingsTestStore()
		apiClient := &fakeSignInMethodsAPI{current: defaultSignInMethodsFixture()}

		seedReq := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
		seedRec := httptest.NewRecorder()
		sess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		sess.SetFlash(signInMethodsSettingsPath, "savedSuccessfully", "true")
		require.NoError(t, store.Save(seedReq, seedRec, sess))

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodGet, signInMethodsSettingsPath+"?ui_locales=pt-BR", jwtWithSubject("admin-sub-1"))
		for _, c := range seedRec.Result().Cookies() {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		HandleSignInMethodsGet(httpHelper, store, apiClient).ServeHTTP(rec, req)

		require.NotNil(t, rendered)
		assert.Equal(t, true, rendered["savedSuccessfully"])
		assert.Equal(t, false, rendered["draftExpired"])
		assert.Equal(t, "/admin/settings/sign-in-methods?ui_locales=pt-BR", rendered["formAction"])

		view, ok := rendered["view"].(SettingsSignInMethodsView)
		require.True(t, ok)

		require.Len(t, view.Level1.Methods, 1)
		assert.Equal(t, "pwd", view.Level1.Methods[0].ID)
		assert.True(t, view.Level1.Methods[0].Checked)
		assert.False(t, view.Level1.Methods[0].Disabled)
		assert.False(t, view.Level1.Methods[0].ShowMove, "single enabled choice must not show move buttons")
		require.Len(t, view.Level1.Hints, 1)
		assert.Equal(t, "Users without a password cannot sign in.", view.Level1.Hints[0].Message)
		assert.Empty(t, view.Level1.Warnings)

		require.Len(t, view.Level2.Methods, 1, "recovery_code fallback must not appear as a separate primary box")
		assert.Equal(t, "otp", view.Level2.Methods[0].ID)
		assert.Empty(t, view.Level2.Methods[0].Fallbacks)
		require.Len(t, view.Level2.AccountFallbacks, 1)
		assert.Equal(t, "recovery_code", view.Level2.AccountFallbacks[0].ID)
		assert.False(t, view.Level2.Methods[0].ShowMove)
		assert.False(t, view.ShowUpdateSelection, "single-choice default levels need no selection redraw control")
	})

	t.Run("synthetic fixture orders selected first, keeps configured unavailable removable and disables unchecked unavailable", func(t *testing.T) {
		store := newSettingsTestStore()
		fx := multiMethodSignInFixture()
		fx.Level1 = []string{"sms_code", "passkey"} // sms_code is unavailable but configured!
		fx.Level2 = []string{"otp"}
		fx.Diagnostics = []api.SignInMethodDiagnosticResponse{
			{Code: signinmethodadvice.DiagnosticInvalidStoredMethods, Level: 1},
		}
		apiClient := &fakeSignInMethodsAPI{current: fx}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodGet, signInMethodsSettingsPath, jwtWithSubject("admin-sub-1"))
		HandleSignInMethodsGet(httpHelper, store, apiClient).ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, rendered)
		view := rendered["view"].(SettingsSignInMethodsView)

		// Level 1 order: selected first in saved order (sms_code, passkey), then unselected in registration order (pwd, email_otp).
		require.Len(t, view.Level1.Methods, 4)
		assert.Equal(t, []string{"sms_code", "passkey", "pwd", "email_otp"}, []string{
			view.Level1.Methods[0].ID,
			view.Level1.Methods[1].ID,
			view.Level1.Methods[2].ID,
			view.Level1.Methods[3].ID,
		})
		assert.True(t, view.Level1.Methods[0].Checked)
		assert.False(t, view.Level1.Methods[0].Disabled, "configured unavailable choice must remain removable")
		assert.False(t, view.Level1.Methods[0].Available)
		assert.True(t, view.Level1.Methods[0].ShowMove, "multiple enabled choices show move controls")
		assert.False(t, view.Level1.Methods[0].CanMoveUp)
		assert.True(t, view.Level1.Methods[0].CanMoveDown)
		assert.True(t, view.Level1.Methods[1].ShowMove)
		assert.True(t, view.Level1.Methods[1].CanMoveUp)
		assert.False(t, view.Level1.Methods[1].CanMoveDown)
		assert.False(t, view.Level1.Methods[2].ShowMove, "unselected choices never show move controls")
		assert.True(t, view.Level1.Methods[0].NameIsID, "future method id falls back safely")
		require.Len(t, view.Level1.Diagnostics, 1)
		assert.Equal(t, signinmethodadvice.DiagnosticInvalidStoredMethods, view.Level1.Diagnostics[0].Code)

		// Level 2: sms_code is unchecked and unavailable -> disabled!
		var smsL2 *SignInMethodRow
		for i := range view.Level2.Methods {
			if view.Level2.Methods[i].ID == "sms_code" {
				smsL2 = &view.Level2.Methods[i]
			}
		}
		require.NotNil(t, smsL2)
		assert.False(t, smsL2.Checked)
		assert.True(t, smsL2.Disabled, "unavailable unchecked choice cannot be newly checked")
	})
}

func TestHandleSignInMethodsPost_MoveRedrawsWithoutWritingAndUsesBodyOnly(t *testing.T) {
	store := newSettingsTestStore()
	apiClient := &fakeSignInMethodsAPI{current: multiMethodSignInFixture()}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	var rendered map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sign_in_methods.html", mock.Anything).
		Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()

	// Query string tries to smuggle move and level1, while POST body has pwd then email_otp and moves pwd down.
	req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath+"?move=1:up:pwd&level1=passkey",
		jwtWithSubject("admin-sub-1"),
		handlertest.WithForm(url.Values{
			"level1": {"pwd", "email_otp"},
			"level2": {"otp"},
			"move":   {"1:down:pwd"},
		}),
	)
	HandleSignInMethodsPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	assert.Empty(t, apiClient.putCalls, "moving must redraw without writing to the API")
	require.NotNil(t, rendered)
	view := rendered["view"].(SettingsSignInMethodsView)
	require.Len(t, view.Level1.SelectedMethods, 2)
	assert.Equal(t, []string{"email_otp", "pwd"}, []string{
		view.Level1.SelectedMethods[0].ID,
		view.Level1.SelectedMethods[1].ID,
	})
}

func TestHandleSignInMethodsPost_PreviewSelectionRevealsMoveControlsBeforeSaving(t *testing.T) {
	store := newSettingsTestStore()
	fx := defaultSignInMethodsFixture()
	fx.Methods = append(fx.Methods, api.SignInMethodResponse{
		ID:                 "security_key",
		Kinds:              []string{signinmethodadvice.KindPossession},
		AllowedLevels:      []int{2},
		RequiresEnrollment: true,
		Needs:              []string{},
		MissingNeeds:       []string{},
		Available:          true,
	})
	apiClient := &fakeSignInMethodsAPI{current: fx}
	cache := &invalidationRecorder{}

	// Initial GET advertises ShowUpdateSelection because otp is selected and security_key can be added.
	getHelper := handlersmocks.NewHTTPHelper(t)
	var getRendered map[string]interface{}
	getHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sign_in_methods.html", mock.Anything).
		Run(func(args mock.Arguments) { getRendered = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()
	HandleSignInMethodsGet(getHelper, store, apiClient).ServeHTTP(
		httptest.NewRecorder(),
		handlertest.Request(http.MethodGet, signInMethodsSettingsPath, jwtWithSubject("admin-sub-1")),
	)
	require.NotNil(t, getRendered)
	getView := getRendered["view"].(SettingsSignInMethodsView)
	assert.True(t, getView.ShowUpdateSelection)
	assert.False(t, getView.Level2.Methods[0].ShowMove)

	// Step 1: check security_key alongside otp and submit action=preview -> redraws with move controls, zero PUTs.
	previewHelper := handlersmocks.NewHTTPHelper(t)
	var previewRendered map[string]interface{}
	previewHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sign_in_methods.html", mock.Anything).
		Run(func(args mock.Arguments) { previewRendered = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()

	previewReq := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
		jwtWithSubject("admin-sub-1"),
		handlertest.WithForm(url.Values{
			"level1": {"pwd"},
			"level2": {"otp", "security_key"},
			"action": {"preview"},
		}),
	)
	HandleSignInMethodsPost(previewHelper, store, apiClient, cache, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), previewReq)

	assert.Empty(t, apiClient.putCalls, "preview selection must redraw without writing to the API")
	require.NotNil(t, previewRendered)
	previewView := previewRendered["view"].(SettingsSignInMethodsView)
	require.Len(t, previewView.Level2.SelectedMethods, 2)
	assert.Equal(t, []string{"otp", "security_key"}, []string{
		previewView.Level2.SelectedMethods[0].ID,
		previewView.Level2.SelectedMethods[1].ID,
	})
	assert.True(t, previewView.Level2.SelectedMethods[0].ShowMove)
	assert.True(t, previewView.Level2.SelectedMethods[1].ShowMove)
	assert.True(t, previewView.Level2.SelectedMethods[1].CanMoveUp)

	// Step 2: move security_key up -> redraws [security_key, otp], still zero PUTs.
	moveHelper := handlersmocks.NewHTTPHelper(t)
	var moveRendered map[string]interface{}
	moveHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sign_in_methods.html", mock.Anything).
		Run(func(args mock.Arguments) { moveRendered = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()

	moveReq := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
		jwtWithSubject("admin-sub-1"),
		handlertest.WithForm(url.Values{
			"level1": {"pwd"},
			"level2": {"otp", "security_key"},
			"move":   {"2:up:security_key"},
		}),
	)
	HandleSignInMethodsPost(moveHelper, store, apiClient, cache, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), moveReq)

	assert.Empty(t, apiClient.putCalls, "moving after preview must still make zero PUTs")
	require.NotNil(t, moveRendered)
	moveView := moveRendered["view"].(SettingsSignInMethodsView)
	require.Len(t, moveView.Level2.SelectedMethods, 2)
	assert.Equal(t, []string{"security_key", "otp"}, []string{
		moveView.Level2.SelectedMethods[0].ID,
		moveView.Level2.SelectedMethods[1].ID,
	})

	// Step 3: Save -> single PUT with [security_key, otp].
	saveHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, saveHelper)
	saveReq := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
		jwtWithSubject("admin-sub-1"),
		handlertest.WithForm(url.Values{
			"level1": {"pwd"},
			"level2": {"security_key", "otp"},
			"action": {"save"},
		}),
	)
	saveRec := httptest.NewRecorder()
	HandleSignInMethodsPost(saveHelper, store, apiClient, cache, nil, consoleBaseURL).ServeHTTP(saveRec, saveReq)

	assert.Equal(t, http.StatusFound, saveRec.Code)
	require.Len(t, apiClient.putCalls, 1)
	assert.Equal(t, []string{"pwd"}, apiClient.putCalls[0].Level1)
	assert.Equal(t, []string{"security_key", "otp"}, apiClient.putCalls[0].Level2)
}

func TestHandleSignInMethodsPost_DirectSaveWithoutConfirmationCases(t *testing.T) {
	cases := []struct {
		name    string
		current api.SettingsSignInMethodsResponse
		level1  []string
		level2  []string
	}{
		{
			name:    "default password-only hint saves directly without confirmation",
			current: defaultSignInMethodsFixture(),
			level1:  []string{"pwd"},
			level2:  []string{"otp"},
		},
		{
			name:    "reordering without adding warnings saves directly",
			current: multiMethodSignInFixture(),
			level1:  []string{"email_otp", "pwd"},
			level2:  []string{"otp"},
		},
		{
			name:    "restoring defaults from warned policy saves directly",
			current: multiMethodSignInFixture(),
			level1:  []string{"pwd"},
			level2:  []string{"otp"},
		},
		{
			name: "removing one shared kind from existing shared_factor_kind warning saves directly",
			current: func() api.SettingsSignInMethodsResponse {
				fx := multiMethodSignInFixture()
				fx.Level1 = []string{"pwd", "email_otp"}
				fx.Level2 = []string{"otp", "pin_l2"}
				fx.Warnings = []api.SignInMethodAdviceResponse{
					{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
					{Code: signinmethodadvice.CodeSharedFactorKind, Level: 2, Kinds: []string{signinmethodadvice.KindKnowledge, signinmethodadvice.KindPossession}},
				}
				return fx
			}(),
			level1: []string{"pwd", "email_otp"},
			level2: []string{"otp"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newSettingsTestStore()
			cache := &invalidationRecorder{}
			apiClient := &fakeSignInMethodsAPI{current: tc.current}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
				jwtWithSubject("admin-sub-1"),
				handlertest.WithForm(url.Values{
					"level1": tc.level1,
					"level2": tc.level2,
				}),
			)
			rec := httptest.NewRecorder()
			HandleSignInMethodsPost(httpHelper, store, apiClient, cache, nil, consoleBaseURL).ServeHTTP(rec, req)

			assert.Equal(t, http.StatusFound, rec.Code)
			assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath, rec.Header().Get("Location"))
			require.Len(t, apiClient.putCalls, 1)
			assert.Equal(t, tc.level1, apiClient.putCalls[0].Level1)
			assert.Equal(t, tc.level2, apiClient.putCalls[0].Level2)
			assert.Equal(t, 1, cache.invalidations)
			assert.True(t, readSignInMethodsFlash(t, store, rec.Result().Cookies(), "savedSuccessfully"))
		})
	}
}

func TestHandleSignInMethodsPost_APIRefusalFollowsErrorFieldAndPreservesSubmittedState(t *testing.T) {
	cases := []struct {
		name           string
		apiErr         *apiclient.APIError
		submittedL1    []string
		submittedL2    []string
		wantErrorField string
		wantFocusL1    bool
		wantFocusL2    bool
	}{
		{
			name: "level1 pointer focuses first available level 1 control",
			apiErr: &apiclient.APIError{
				Code:       "handler.settings_sign_in_methods.admin_level1_unusable",
				Message:    "You would not be able to sign back in.",
				Field:      "/level1",
				StatusCode: http.StatusBadRequest,
			},
			submittedL1:    []string{"email_otp", "pwd"},
			submittedL2:    []string{"otp"},
			wantErrorField: "level1",
			wantFocusL1:    true,
		},
		{
			name: "level2 item pointer /level2/0 focuses first available level 2 control",
			apiErr: &apiclient.APIError{
				Code:       "handler.settings_sign_in_methods.admin_verification_requires_otp",
				Message:    "Authenticator app required.",
				Field:      "/level2/0",
				StatusCode: http.StatusBadRequest,
			},
			submittedL1:    []string{"pwd"},
			submittedL2:    []string{"otp"},
			wantErrorField: "level2",
			wantFocusL2:    true,
		},
		{
			name: "classified 403 insufficient scope redraws preserving submitted choices with no field pointer",
			apiErr: &apiclient.APIError{
				Code:       "INSUFFICIENT_SCOPE",
				Message:    "Forbidden",
				StatusCode: http.StatusForbidden,
			},
			submittedL1:    []string{"email_otp", "pwd"},
			submittedL2:    []string{"otp"},
			wantErrorField: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newSettingsTestStore()
			apiClient := &fakeSignInMethodsAPI{
				current: multiMethodSignInFixture(),
				putErr:  tc.apiErr,
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var rendered map[string]interface{}
			httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
				"/admin_settings_sign_in_methods.html", mock.Anything).
				Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
				Return(nil).Once()

			req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
				jwtWithSubject("admin-sub-1"),
				handlertest.WithForm(url.Values{
					"level1": tc.submittedL1,
					"level2": tc.submittedL2,
				}),
			)
			HandleSignInMethodsPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			require.NotNil(t, rendered)
			assert.NotEmpty(t, rendered["error"])
			assert.Equal(t, tc.wantErrorField, rendered["errorField"])
			view := rendered["view"].(SettingsSignInMethodsView)
			gotL1 := make([]string, 0, len(view.Level1.SelectedMethods))
			for _, m := range view.Level1.SelectedMethods {
				gotL1 = append(gotL1, m.ID)
			}
			assert.Equal(t, tc.submittedL1, gotL1, "submitted level 1 order must be preserved on refusal")
			if tc.wantFocusL1 {
				assert.True(t, view.Level1.HasFocusableControl)
				assert.True(t, view.Level1.Methods[0].Focus)
			}
			if tc.wantFocusL2 {
				assert.True(t, view.Level2.HasFocusableControl)
				assert.True(t, view.Level2.Methods[0].Focus)
			}
		})
	}

	t.Run("classified 403 during preliminary read preserves submitted choices without exposing saved settings", func(t *testing.T) {
		store := newSettingsTestStore()
		apiClient := &fakeSignInMethodsAPI{
			current: multiMethodSignInFixture(), // saved has pwd, email_otp
			getErr: &apiclient.APIError{
				Code:       "INSUFFICIENT_SCOPE",
				Message:    "Forbidden",
				StatusCode: http.StatusForbidden,
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"level1": {"passkey", "pwd"},
				"level2": {"pin_l2", "otp"},
			}),
		)
		rec := httptest.NewRecorder()
		HandleSignInMethodsPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, apiClient.putCalls)
		require.NotNil(t, rendered)
		assert.NotEmpty(t, rendered["error"])
		view := rendered["view"].(SettingsSignInMethodsView)
		require.Len(t, view.Level1.Methods, 2, "must preserve only submitted choices without exposing saved metadata")
		assert.Equal(t, []string{"passkey", "pwd"}, []string{view.Level1.Methods[0].ID, view.Level1.Methods[1].ID})
		assert.True(t, view.Level1.Methods[0].Checked)
		assert.True(t, view.Level1.Methods[1].Checked)
		require.Len(t, view.Level2.Methods, 2)
		assert.Equal(t, []string{"pin_l2", "otp"}, []string{view.Level2.Methods[0].ID, view.Level2.Methods[1].ID})
		assert.Empty(t, view.Level1.Hints)
		assert.Empty(t, view.Level1.Warnings)
		assert.Empty(t, view.Level1.Diagnostics)
	})
}

func TestHandleSignInMethodsPost_NewWarningCreatesDraftAndRendersConfirmation(t *testing.T) {
	store := newSettingsTestStore()
	fx := multiMethodSignInFixture()
	fx.Level1 = []string{"pwd"}
	fx.Level2 = []string{"otp"}
	fx.Hints = []api.SignInMethodAdviceResponse{{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}}}
	fx.Warnings = []api.SignInMethodAdviceResponse{}
	apiClient := &fakeSignInMethodsAPI{current: fx}

	httpHelper := handlersmocks.NewHTTPHelper(t)
	var rendered map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
		Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()

	fixedNow := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
		jwtWithSubject("admin-sub-1"),
		handlertest.WithForm(url.Values{
			"level1": {"pwd"},
			"level2": {"otp", "pin_l2"}, // adds shared knowledge kind!
		}),
	)
	rec := httptest.NewRecorder()
	handleSignInMethodsPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return fixedNow }).ServeHTTP(rec, req)

	assert.Empty(t, apiClient.putCalls, "new warning must require confirmation before writing")
	require.NotNil(t, rendered)
	confirmView, ok := rendered["confirm"].(SignInMethodsConfirmView)
	require.True(t, ok)
	require.NotEmpty(t, confirmView.DraftID)
	assert.Equal(t, `["pwd"]`, confirmView.ExpectedSavedLevel1JSON)
	assert.Equal(t, `["otp"]`, confirmView.ExpectedSavedLevel2JSON)
	assert.Equal(t, `["pwd"]`, confirmView.ProposedLevel1JSON)
	assert.Equal(t, `["otp","pin_l2"]`, confirmView.ProposedLevel2JSON)
	require.Len(t, confirmView.NewWarnings, 1)
	assert.Equal(t, signinmethodadvice.CodeSharedFactorKind, confirmView.NewWarnings[0].Code)

	drafts := readSignInMethodsDrafts(t, store, rec.Result().Cookies())
	require.Len(t, drafts, 1)
	assert.Equal(t, confirmView.DraftID, drafts[0].ID)
	assert.Equal(t, "admin-sub-1", drafts[0].Subject)
	assert.Equal(t, fixedNow.Add(signInMethodsDraftTTL).Unix(), drafts[0].ExpiresAt)

	t.Run("invalid selections alongside warning-triggering choices skip draft creation and call PUT directly", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			level1 []string
			level2 []string
		}{
			{
				name:   "empty level 1",
				level1: nil,
				level2: []string{"otp", "pin_l2"},
			},
			{
				name:   "duplicate method",
				level1: []string{"pwd"},
				level2: []string{"otp", "pin_l2", "otp"},
			},
			{
				name:   "fallback recovery_code",
				level1: []string{"pwd"},
				level2: []string{"otp", "pin_l2", "recovery_code"},
			},
			{
				name:   "unavailable sms_code",
				level1: []string{"pwd", "sms_code"},
				level2: []string{"otp", "pin_l2"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				caseStore := newSettingsTestStore()
				caseAPI := &fakeSignInMethodsAPI{
					current: fx,
					putErr: &apiclient.APIError{
						Code:       "handler.settings_sign_in_methods.invalid",
						Message:    "Invalid selection.",
						Field:      "/level2",
						StatusCode: http.StatusBadRequest,
					},
				}
				caseHelper := handlersmocks.NewHTTPHelper(t)
				caseHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
					"/admin_settings_sign_in_methods.html", mock.Anything).Return(nil).Once()

				form := url.Values{"level2": tc.level2}
				if len(tc.level1) > 0 {
					form["level1"] = tc.level1
				}
				caseReq := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
					jwtWithSubject("admin-sub-1"),
					handlertest.WithForm(form),
				)
				caseRec := httptest.NewRecorder()
				handleSignInMethodsPost(caseHelper, caseStore, caseAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow }).ServeHTTP(caseRec, caseReq)

				require.Len(t, caseAPI.putCalls, 1, "invalid proposal must bypass draft confirmation and reach PUT directly")
				assert.Empty(t, readSignInMethodsDrafts(t, caseStore, caseRec.Result().Cookies()))
			})
		}
	})
}

func TestHandleSignInMethodsConfirmPost_ConfirmEditReplayExpiryTamperingAndDrift(t *testing.T) {
	baseFixture := func() api.SettingsSignInMethodsResponse {
		fx := multiMethodSignInFixture()
		fx.Level1 = []string{"pwd"}
		fx.Level2 = []string{"otp"}
		fx.Hints = []api.SignInMethodAdviceResponse{{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}}}
		fx.Warnings = []api.SignInMethodAdviceResponse{}
		return fx
	}

	seedDraft := func(t *testing.T, store sessionstore.Store, sub string, now time.Time) ([]*http.Cookie, string) {
		t.Helper()
		apiClient := &fakeSignInMethodsAPI{current: baseFixture()}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
			jwtWithSubject(sub),
			handlertest.WithForm(url.Values{
				"level1": {"pwd"},
				"level2": {"otp", "pin_l2"},
			}),
		)
		rec := httptest.NewRecorder()
		handleSignInMethodsPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return now }).ServeHTTP(rec, req)
		confirmView := rendered["confirm"].(SignInMethodsConfirmView)
		return rec.Result().Cookies(), confirmView.DraftID
	}

	fixedNow := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)

	t.Run("valid confirm writes once and replay redirects as expired without writing again", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, draftID := seedDraft(t, store, "admin-sub-1", fixedNow)
		apiClient := &fakeSignInMethodsAPI{current: baseFixture()}
		cache := &invalidationRecorder{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		form := url.Values{
			"draft":               {draftID},
			"intent":              {"confirm"},
			"expectedSavedLevel1": {`["pwd"]`},
			"expectedSavedLevel2": {`["otp"]`},
			"proposedLevel1":      {`["pwd"]`},
			"proposedLevel2":      {`["otp","pin_l2"]`},
		}
		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"), handlertest.WithForm(form))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(httpHelper, store, apiClient, cache, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath, rec.Header().Get("Location"))
		require.Len(t, apiClient.putCalls, 1)
		assert.Equal(t, []string{"otp", "pin_l2"}, apiClient.putCalls[0].Level2)
		assert.Equal(t, 1, cache.invalidations)

		// Replay must not write again.
		replayReq := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"), handlertest.WithForm(form))
		for _, c := range rec.Result().Cookies() {
			replayReq.AddCookie(c)
		}
		replayRec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(httpHelper, store, apiClient, cache, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(2 * time.Minute) }).ServeHTTP(replayRec, replayReq)

		assert.Equal(t, http.StatusFound, replayRec.Code)
		assert.Len(t, apiClient.putCalls, 1, "replayed draft must never call PUT again")
		assert.True(t, readSignInMethodsFlash(t, store, replayRec.Result().Cookies(), "draftExpired"))
	})

	t.Run("edit intent consumes draft and redraws editor with proposed selection without writing", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, draftID := seedDraft(t, store, "admin-sub-1", fixedNow)
		apiClient := &fakeSignInMethodsAPI{current: baseFixture()}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"edit"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(rec, req)

		assert.Empty(t, apiClient.putCalls)
		require.NotNil(t, rendered)
		assert.Equal(t, signInMethodsSettingsPath, rendered["formAction"])
		view := rendered["view"].(SettingsSignInMethodsView)
		require.Len(t, view.Level2.SelectedMethods, 2)
		assert.Equal(t, []string{"otp", "pin_l2"}, []string{
			view.Level2.SelectedMethods[0].ID,
			view.Level2.SelectedMethods[1].ID,
		})
		assert.Empty(t, readSignInMethodsDrafts(t, store, rec.Result().Cookies()), "edit consumes the draft")
	})

	t.Run("expired, query-only, tampered and different-subject drafts never write", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			target          string
			sub             string
			at              time.Time
			mutate          func(v url.Values, draftID string)
			keepLiveDraftID bool
		}{
			{
				name:   "expired after 30 minutes",
				target: signInMethodsConfirmPath,
				sub:    "admin-sub-1",
				at:     fixedNow.Add(signInMethodsDraftTTL + time.Second),
				mutate: func(url.Values, string) {},
			},
			{
				name:   "draft id only in query string is ignored",
				target: signInMethodsConfirmPath + "?draft=ignored",
				sub:    "admin-sub-1",
				at:     fixedNow.Add(time.Minute),
				mutate: func(v url.Values, _ string) { v.Del("draft") },
			},
			{
				name:   "tampered proposed level 2",
				target: signInMethodsConfirmPath,
				sub:    "admin-sub-1",
				at:     fixedNow.Add(time.Minute),
				mutate: func(v url.Values, _ string) { v.Set("proposedLevel2", `["pin_l2"]`) },
			},
			{
				name:   "different verified subject",
				target: signInMethodsConfirmPath,
				sub:    "other-admin-sub",
				at:     fixedNow.Add(time.Minute),
				mutate: func(url.Values, string) {},
			},
			{
				name:   "unknown intent cancel",
				target: signInMethodsConfirmPath,
				sub:    "admin-sub-1",
				at:     fixedNow.Add(time.Minute),
				mutate: func(v url.Values, _ string) { v.Set("intent", "cancel") },
			},
			{
				name:   "duplicate intent edit and confirm",
				target: signInMethodsConfirmPath,
				sub:    "admin-sub-1",
				at:     fixedNow.Add(time.Minute),
				mutate: func(v url.Values, _ string) { v["intent"] = []string{"edit", "confirm"} },
			},
			{
				name:   "malformed JSON in proposedLevel1",
				target: signInMethodsConfirmPath,
				sub:    "admin-sub-1",
				at:     fixedNow.Add(time.Minute),
				mutate: func(v url.Values, _ string) { v.Set("proposedLevel1", "not-json") },
			},
			{
				name:            "unknown draft id leaves live draft intact",
				target:          signInMethodsConfirmPath,
				sub:             "admin-sub-1",
				at:              fixedNow.Add(time.Minute),
				mutate:          func(v url.Values, _ string) { v.Set("draft", "unknown-draft-id") },
				keepLiveDraftID: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newSettingsTestStore()
				cookies, draftID := seedDraft(t, store, "admin-sub-1", fixedNow)
				apiClient := &fakeSignInMethodsAPI{current: baseFixture()}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)

				form := url.Values{
					"draft":               {draftID},
					"intent":              {"confirm"},
					"expectedSavedLevel1": {`["pwd"]`},
					"expectedSavedLevel2": {`["otp"]`},
					"proposedLevel1":      {`["pwd"]`},
					"proposedLevel2":      {`["otp","pin_l2"]`},
				}
				tc.mutate(form, draftID)
				req := handlertest.Request(http.MethodPost, tc.target, jwtWithSubject(tc.sub), handlertest.WithForm(form))
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				handleSignInMethodsConfirmPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return tc.at }).ServeHTTP(rec, req)

				assert.Equal(t, http.StatusFound, rec.Code)
				assert.Empty(t, apiClient.putCalls)
				assert.True(t, readSignInMethodsFlash(t, store, rec.Result().Cookies(), "draftExpired"))
				if tc.keepLiveDraftID {
					remaining := readSignInMethodsDrafts(t, store, rec.Result().Cookies())
					require.Len(t, remaining, 1)
					assert.Equal(t, draftID, remaining[0].ID)
				}
			})
		}
	})

	t.Run("session save failure persisting consumption aborts before API write", func(t *testing.T) {
		baseStore := newSettingsTestStore()
		cookies, draftID := seedDraft(t, baseStore, "admin-sub-1", fixedNow)
		failing := &failingSaveStore{Store: baseStore, failSave: true, saveErr: errors.New("session down")}
		apiClient := &fakeSignInMethodsAPI{current: baseFixture()}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		handleSignInMethodsConfirmPost(httpHelper, failing, apiClient, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, apiClient.putCalls)
	})

	t.Run("drift still requiring confirmation issues fresh review without writing", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, draftID := seedDraft(t, store, "admin-sub-1", fixedNow)
		drifted := baseFixture()
		drifted.Level1 = []string{"pwd", "email_otp"} // changed by another admin, but pin_l2 STILL adds new knowledge overlap!
		drifted.Warnings = []api.SignInMethodAdviceResponse{
			{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
			{Code: signinmethodadvice.CodeSharedFactorKind, Level: 2, Kinds: []string{signinmethodadvice.KindPossession}},
		}
		apiClient := &fakeSignInMethodsAPI{current: drifted}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(rec, req)

		assert.Empty(t, apiClient.putCalls)
		require.NotNil(t, rendered)
		assert.NotEmpty(t, rendered["error"])
		freshConfirm := rendered["confirm"].(SignInMethodsConfirmView)
		assert.NotEqual(t, draftID, freshConfirm.DraftID)
		assert.Equal(t, `["pwd","email_otp"]`, freshConfirm.ExpectedSavedLevel1JSON)
	})

	t.Run("drift no longer requiring confirmation returns to fresh form with message without writing", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, draftID := seedDraft(t, store, "admin-sub-1", fixedNow)
		drifted := baseFixture()
		drifted.Level2 = []string{"otp", "pin_l2"} // another admin already saved the warned choice!
		drifted.Warnings = []api.SignInMethodAdviceResponse{
			{Code: signinmethodadvice.CodeSharedFactorKind, Level: 2, Kinds: []string{signinmethodadvice.KindKnowledge}},
		}
		apiClient := &fakeSignInMethodsAPI{current: drifted}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		handleSignInMethodsConfirmPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(httptest.NewRecorder(), req)

		assert.Empty(t, apiClient.putCalls)
		require.NotNil(t, rendered)
		assert.NotEmpty(t, rendered["error"])
		assert.Equal(t, signInMethodsSettingsPath, rendered["formAction"])
	})

	t.Run("SMTP-only drift without list change issues fresh review with updated warnings and zero PUTs", func(t *testing.T) {
		store := newSettingsTestStore()

		// Initial saved state: SMTP enabled, saved [pwd, email_otp] / [otp], proposed [pwd, passkey] / [otp, pin_l2].
		// Initially only knowledge overlap is new (saved already has restricted_level1 and possession overlap).
		initialFx := multiMethodSignInFixture()
		initialAPI := &fakeSignInMethodsAPI{current: initialFx}
		initialHelper := handlersmocks.NewHTTPHelper(t)
		var initialRendered map[string]interface{}
		initialHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { initialRendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		seedReq := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"level1": {"pwd", "passkey"},
				"level2": {"otp", "pin_l2"},
			}),
		)
		seedRec := httptest.NewRecorder()
		handleSignInMethodsPost(initialHelper, store, initialAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow }).ServeHTTP(seedRec, seedReq)
		require.NotNil(t, initialRendered)
		initialConfirm := initialRendered["confirm"].(SignInMethodsConfirmView)
		require.Len(t, initialConfirm.NewWarnings, 1, "initially only knowledge overlap is new")
		assert.Equal(t, signinmethodadvice.CodeSharedFactorKind, initialConfirm.NewWarnings[0].Code)

		// Now SMTP is turned off while both saved lists stay [pwd, email_otp] and [otp]:
		// email_otp becomes unavailable, so saved policy drops to password-only hint and zero warnings.
		// Therefore restricted_level1 and possession overlap are NOW also new!
		smtpOffFx := multiMethodSignInFixture()
		for i := range smtpOffFx.Methods {
			if smtpOffFx.Methods[i].ID == "email_otp" {
				smtpOffFx.Methods[i].Available = false
				smtpOffFx.Methods[i].MissingNeeds = []string{signinmethodadvice.NeedEmailDelivery}
			}
		}
		smtpOffFx.Hints = []api.SignInMethodAdviceResponse{
			{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}},
		}
		smtpOffFx.Warnings = []api.SignInMethodAdviceResponse{}

		confirmAPI := &fakeSignInMethodsAPI{current: smtpOffFx}
		confirmHelper := handlersmocks.NewHTTPHelper(t)
		var confirmRendered map[string]interface{}
		confirmHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { confirmRendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		confirmReq := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {initialConfirm.DraftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd","email_otp"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd","passkey"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range seedRec.Result().Cookies() {
			confirmReq.AddCookie(c)
		}
		confirmRec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(confirmHelper, store, confirmAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(confirmRec, confirmReq)

		assert.Empty(t, confirmAPI.putCalls, "SMTP-only drift must not call PUT")
		require.NotNil(t, confirmRendered)
		assert.NotEmpty(t, confirmRendered["error"])
		freshConfirm := confirmRendered["confirm"].(SignInMethodsConfirmView)
		assert.NotEqual(t, initialConfirm.DraftID, freshConfirm.DraftID, "must issue a fresh draft after consuming stale one")
		require.Len(t, freshConfirm.NewWarnings, 2, "fresh review must surface both restricted_level1 and updated shared_factor_kind")
		assert.Equal(t, signinmethodadvice.CodeRestrictedLevel1, freshConfirm.NewWarnings[0].Code)
		assert.Equal(t, signinmethodadvice.CodeSharedFactorKind, freshConfirm.NewWarnings[1].Code)
		assert.Contains(t, freshConfirm.NewWarnings[1].Message, "Knowledge")
		assert.Contains(t, freshConfirm.NewWarnings[1].Message, "Possession")
	})

	t.Run("classified 403 during confirm preliminary read preserves verified proposal without exposing saved settings or writing", func(t *testing.T) {
		store := newSettingsTestStore()
		// Saved has [pwd, email_otp], proposed has [pwd, passkey] / [otp, pin_l2].
		initialAPI := &fakeSignInMethodsAPI{current: multiMethodSignInFixture()}
		initialHelper := handlersmocks.NewHTTPHelper(t)
		var initialRendered map[string]interface{}
		initialHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { initialRendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		seedRec := httptest.NewRecorder()
		handleSignInMethodsPost(initialHelper, store, initialAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow }).ServeHTTP(
			seedRec,
			handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
				jwtWithSubject("admin-sub-1"),
				handlertest.WithForm(url.Values{
					"level1": {"pwd", "passkey"},
					"level2": {"otp", "pin_l2"},
				}),
			),
		)
		draftID := initialRendered["confirm"].(SignInMethodsConfirmView).DraftID

		refuseAPI := &fakeSignInMethodsAPI{
			current: multiMethodSignInFixture(),
			getErr: &apiclient.APIError{
				Code:       "INSUFFICIENT_SCOPE",
				Message:    "Forbidden",
				StatusCode: http.StatusForbidden,
			},
		}
		confirmHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		confirmHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd","email_otp"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd","passkey"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range seedRec.Result().Cookies() {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(confirmHelper, store, refuseAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, refuseAPI.putCalls)
		require.NotNil(t, rendered)
		assert.NotEmpty(t, rendered["error"])
		view := rendered["view"].(SettingsSignInMethodsView)
		require.Len(t, view.Level1.Methods, 2, "must preserve only verified draft proposal without exposing saved email_otp")
		assert.Equal(t, []string{"pwd", "passkey"}, []string{view.Level1.Methods[0].ID, view.Level1.Methods[1].ID})
		require.Len(t, view.Level2.Methods, 2)
		assert.Equal(t, []string{"otp", "pin_l2"}, []string{view.Level2.Methods[0].ID, view.Level2.Methods[1].ID})
	})

	t.Run("confirm PUT 400 at /level2 re-renders editor with proposed selection, error and level 2 focus", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, draftID := seedDraft(t, store, "admin-sub-1", fixedNow)
		apiClient := &fakeSignInMethodsAPI{
			current: baseFixture(),
			putErr: &apiclient.APIError{
				Code:       "handler.settings_sign_in_methods.admin_verification_requires_otp",
				Message:    "Authenticator app required for level 2.",
				Field:      "/level2",
				StatusCode: http.StatusBadRequest,
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		handleSignInMethodsConfirmPost(httpHelper, store, apiClient, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(httptest.NewRecorder(), req)

		require.Len(t, apiClient.putCalls, 1)
		require.NotNil(t, rendered)
		assert.Equal(t, "Authenticator app required for level 2.", rendered["error"])
		assert.Equal(t, "level2", rendered["errorField"])
		view := rendered["view"].(SettingsSignInMethodsView)
		require.Len(t, view.Level1.SelectedMethods, 1)
		assert.Equal(t, "pwd", view.Level1.SelectedMethods[0].ID)
		require.Len(t, view.Level2.SelectedMethods, 2)
		assert.Equal(t, []string{"otp", "pin_l2"}, []string{view.Level2.SelectedMethods[0].ID, view.Level2.SelectedMethods[1].ID})
		require.NotEmpty(t, view.Level2.Methods)
		assert.True(t, view.Level2.Methods[0].Focus)
	})

	t.Run("drift when proposed email_otp becomes unavailable returns to fresh form with drift_changed and zero drafts or PUTs", func(t *testing.T) {
		store := newSettingsTestStore()
		initialAPI := &fakeSignInMethodsAPI{current: baseFixture()}
		initialHelper := handlersmocks.NewHTTPHelper(t)
		var initialRendered map[string]interface{}
		initialHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { initialRendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		seedRec := httptest.NewRecorder()
		handleSignInMethodsPost(initialHelper, store, initialAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow }).ServeHTTP(
			seedRec,
			handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
				jwtWithSubject("admin-sub-1"),
				handlertest.WithForm(url.Values{
					"level1": {"pwd", "email_otp"},
					"level2": {"otp", "pin_l2"},
				}),
			),
		)
		require.NotNil(t, initialRendered)
		draftID := initialRendered["confirm"].(SignInMethodsConfirmView).DraftID

		drifted := baseFixture()
		for i := range drifted.Methods {
			if drifted.Methods[i].ID == "email_otp" {
				drifted.Methods[i].Available = false
				drifted.Methods[i].MissingNeeds = []string{signinmethodadvice.NeedEmailDelivery}
			}
		}
		confirmAPI := &fakeSignInMethodsAPI{current: drifted}
		confirmHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		confirmHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd","email_otp"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range seedRec.Result().Cookies() {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(confirmHelper, store, confirmAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(rec, req)

		assert.Empty(t, confirmAPI.putCalls)
		assert.Empty(t, readSignInMethodsDrafts(t, store, rec.Result().Cookies()), "unavailable proposed method must not create a new draft")
		require.NotNil(t, rendered)
		assert.Equal(t, "Sign-in method settings changed while you were reviewing them, so nothing was saved. Review the current settings below before saving again.", rendered["error"])
		assert.Equal(t, signInMethodsSettingsPath, rendered["formAction"])
	})
}

func TestHandleSignInMethods_StepUpClearsDraftsAndReturnsToCanonicalGET(t *testing.T) {
	fixedNow := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)

	seedPendingDraft := func(t *testing.T, store sessionstore.Store, cookies []*http.Cookie) ([]*http.Cookie, string) {
		t.Helper()
		fx := multiMethodSignInFixture()
		fx.Level1 = []string{"pwd"}
		fx.Level2 = []string{"otp"}
		fx.Hints = []api.SignInMethodAdviceResponse{{Code: signinmethodadvice.CodeRestrictedLevel1, Level: 1, Kinds: []string{}}}
		fx.Warnings = []api.SignInMethodAdviceResponse{}
		seedAPI := &fakeSignInMethodsAPI{current: fx}
		seedHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		seedHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_sign_in_methods_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()
		req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(url.Values{"level1": {"pwd"}, "level2": {"otp", "pin_l2"}}))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		seedRec := httptest.NewRecorder()
		handleSignInMethodsPost(seedHelper, store, seedAPI, nil, nil, consoleBaseURL, func() time.Time { return fixedNow }).ServeHTTP(seedRec, req)
		return seedRec.Result().Cookies(), rendered["confirm"].(SignInMethodsConfirmView).DraftID
	}

	stepUpErr := &apiclient.APIError{
		Code:       "INSUFFICIENT_USER_AUTHENTICATION",
		Message:    "Step up",
		StatusCode: http.StatusUnauthorized,
	}

	t.Run("step-up on direct save PUT", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, _ := seedPendingDraft(t, store, nil)
		require.Len(t, readSignInMethodsDrafts(t, store, cookies), 1)

		stepUpAPI := &fakeSignInMethodsAPI{
			current: defaultSignInMethodsFixture(),
			putErr:  stepUpErr,
		}
		preparer := &recordingStepUpPreparer{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html",
			"/verify.html", mock.Anything).Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{"level1": {"pwd"}, "level2": {"otp"}}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		HandleSignInMethodsPost(httpHelper, store, stepUpAPI, nil, preparer, consoleBaseURL).ServeHTTP(rec, req)

		assert.True(t, preparer.called)
		assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath+"?signed_in_again=1", preparer.back)
		assert.Empty(t, readSignInMethodsDrafts(t, store, rec.Result().Cookies()), "step-up must discard pending drafts")
	})

	t.Run("step-up on POST preliminary GetSettingsSignInMethods", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, _ := seedPendingDraft(t, store, nil)
		require.Len(t, readSignInMethodsDrafts(t, store, cookies), 1)

		stepUpAPI := &fakeSignInMethodsAPI{
			current: defaultSignInMethodsFixture(),
			getErr:  stepUpErr,
		}
		preparer := &recordingStepUpPreparer{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html",
			"/verify.html", mock.Anything).Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsSettingsPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{"level1": {"pwd"}, "level2": {"otp"}}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		HandleSignInMethodsPost(httpHelper, store, stepUpAPI, nil, preparer, consoleBaseURL).ServeHTTP(rec, req)

		assert.Empty(t, stepUpAPI.putCalls)
		assert.True(t, preparer.called)
		assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath+"?signed_in_again=1", preparer.back)
		assert.Empty(t, readSignInMethodsDrafts(t, store, rec.Result().Cookies()), "step-up on preliminary GET must discard pending drafts")
	})

	t.Run("step-up on confirm POST preliminary GetSettingsSignInMethods", func(t *testing.T) {
		store := newSettingsTestStore()
		cookies, draftID := seedPendingDraft(t, store, nil)
		// Seed a second sibling draft to prove step-up clears all pending drafts, not just the consumed one.
		cookies, _ = seedPendingDraft(t, store, cookies)
		require.Len(t, readSignInMethodsDrafts(t, store, cookies), 2)

		stepUpAPI := &fakeSignInMethodsAPI{
			current: defaultSignInMethodsFixture(),
			getErr:  stepUpErr,
		}
		preparer := &recordingStepUpPreparer{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html",
			"/verify.html", mock.Anything).Return(nil).Once()

		req := handlertest.Request(http.MethodPost, signInMethodsConfirmPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{
				"draft":               {draftID},
				"intent":              {"confirm"},
				"expectedSavedLevel1": {`["pwd"]`},
				"expectedSavedLevel2": {`["otp"]`},
				"proposedLevel1":      {`["pwd"]`},
				"proposedLevel2":      {`["otp","pin_l2"]`},
			}),
		)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		handleSignInMethodsConfirmPost(httpHelper, store, stepUpAPI, nil, preparer, consoleBaseURL, func() time.Time { return fixedNow.Add(time.Minute) }).ServeHTTP(rec, req)

		assert.Empty(t, stepUpAPI.putCalls)
		assert.True(t, preparer.called)
		assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath+"?signed_in_again=1", preparer.back)
		assert.Empty(t, readSignInMethodsDrafts(t, store, rec.Result().Cookies()), "step-up on confirm GET must discard all pending drafts")
	})

	_ = errs.New // keep import check clean if needed
}
