package accounthandlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
)

const recoveryCodesPath = "/account/recovery-codes"

type accountRecoveryCodesAPI interface {
	GetAccountRecoveryCodes(ctx context.Context, accessToken string) (*api.AccountRecoveryCodesResponse, error)
	CreateAccountRecoveryCodes(ctx context.Context, accessToken string, request *api.ChangeAccountRecoveryCodesRequest) (*api.CreateAccountRecoveryCodesResponse, error)
	DeleteAccountRecoveryCodes(ctx context.Context, accessToken string, request *api.ChangeAccountRecoveryCodesRequest) error
}

func HandleRecoveryCodesGet(h HTTPHelper, client accountRecoveryCodesAPI) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			h.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		renderRecoveryCodes(h, client, w, r, info.TokenResponse.AccessToken, nil, "", "")
	}
}

func HandleRecoveryCodesPost(h HTTPHelper, client accountRecoveryCodesAPI, signIn stepUpSignIn, baseURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			h.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		token := info.TokenResponse.AccessToken
		action := r.PostFormValue("action")
		request := &api.ChangeAccountRecoveryCodesRequest{Password: r.PostFormValue("password")}
		var err error
		switch action {
		case "generate":
			var created *api.CreateAccountRecoveryCodesResponse
			created, err = client.CreateAccountRecoveryCodes(r.Context(), token, request)
			if err == nil {
				// The response is the only copy. Do not risk losing it to a follow-up status request.
				renderRecoveryCodes(h, client, w, r, token, created.RecoveryCodes, "", "")
				return
			}
		case "delete":
			err = client.DeleteAccountRecoveryCodes(r.Context(), token, request)
		}
		if err == nil {
			http.Redirect(w, r, baseURL+recoveryCodesPath, http.StatusSeeOther)
			return
		}
		if render.IsStepUpRequired(err) {
			render.HandleStepUpRedirect(h, w, r, signIn, baseURL, recoveryCodesPath)
			return
		}
		if render.IsRateLimited(err) {
			renderRecoveryCodes(h, client, w, r, token, nil, action, render.RateLimitedMessage(r.Context()))
			return
		}
		var apiErr *apiclient.APIError
		if errors.As(err, &apiErr) {
			switch apiErr.Code {
			case "TWO_FACTOR_NOT_ENABLED", "RECOVERY_CODES_NOT_FOUND":
				http.Redirect(w, r, baseURL+recoveryCodesPath, http.StatusSeeOther)
				return
			case "AUTHENTICATION_FAILED":
				renderRecoveryCodes(h, client, w, r, token, nil, action, apiErr.Message)
				return
			}
		}
		render.HandleAPIError(h, w, r, err)
	}
}

func renderRecoveryCodes(h HTTPHelper, client accountRecoveryCodesAPI, w http.ResponseWriter, r *http.Request, token string, codes []string, action, message string) {
	status := &api.AccountRecoveryCodesResponse{Eligible: true, Total: len(codes), Remaining: len(codes)}
	if len(codes) == 0 {
		var err error
		status, err = client.GetAccountRecoveryCodes(r.Context(), token)
		if err != nil {
			render.HandleAPIError(h, w, r, err)
			return
		}
	}
	bind := map[string]interface{}{"status": status, "recoveryCodes": codes}
	if action == "delete" {
		bind["deleteError"] = message
	} else {
		bind["recoveryCodesError"] = message
	}
	if err := h.RenderTemplate(w, r, "/layouts/menu_layout.html", "/account_recovery_codes.html", bind); err != nil {
		h.InternalServerError(w, r, err)
	}
}
