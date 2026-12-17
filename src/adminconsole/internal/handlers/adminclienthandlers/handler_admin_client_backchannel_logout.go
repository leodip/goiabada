package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientBackchannelLogoutGetAPI is what the Back-channel logout tab GET needs: the client
// envelope, which carries globalSettings and callerCan beside the client (#1127 decisions 13, 14).
type clientBackchannelLogoutGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientBackchannelLogoutPostAPI is what the Back-channel logout tab POST needs.
type clientBackchannelLogoutPostAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	UpdateClientBackchannelLogout(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientBackchannelLogoutRequest) (*api.ClientResponse, error)
}

// backchannelLogoutErrorFields maps the tab's URI-related refusals to the URI field. The flag is
// always sent, so its own refusal never comes back; 403 refusals (INSUFFICIENT_SCOPE and
// MANAGE_SCOPE_REQUIRED) are answered at the form level by the shared classifier (#1127 decision 18).
var backchannelLogoutErrorFields = map[string]string{
	i18n.ErrCodeClientBackchannelLogoutURIRequired:           "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutNoSignInFlow:          "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURITooLong:            "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURIInvalid:            "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURIInvalidSyntax:      "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURISchemeInvalid:      "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURIUserinfo:           "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURIHTTPPublicClient:   "backchannelLogoutUri",
	i18n.ErrCodeClientBackchannelLogoutURIHTTPSelfRegistered: "backchannelLogoutUri",
}

// ClientBackchannelLogout is what the Back-channel logout tab is drawn from: the URI the auth server
// POSTs a logout token to when a session the client was on ends, and whether the client requires the
// session identifier in every one (OpenID Connect Back-Channel Logout 1.0 section 2.2). A refused
// save draws it again in the state the submission came from, with the inputs as typed for the
// ordinary form. CanManageBackchannelLogout is true when the client has a sign-in flow and draws
// the editable form; CanClearBackchannelLogout is true when the client has neither sign-in flow
// but still has a stored URI, and draws the clearing state (#784 decision 9, #793 decision 1).
type ClientBackchannelLogout struct {
	ClientID                         int64
	ClientIdentifier                 string
	CanManageBackchannelLogout       bool
	CanClearBackchannelLogout        bool
	BackchannelLogoutURI             string
	BackchannelLogoutURIProblems     []api.URIProblemResponse
	BackchannelLogoutSessionRequired bool
	IsSystemLevelClient              bool
	// IsPublic is not edited here; the tab bar reads it to leave out a public client's
	// Introspection tab.
	IsPublic bool
}

// clientBackchannelLogoutFrom draws the tab from the client as the auth server answers it, the form
// drawn when canManage says so, or the clearing state when canManage is false and a URI is stored.
func clientBackchannelLogoutFrom(c *api.ClientResponse, canManage bool) ClientBackchannelLogout {
	return ClientBackchannelLogout{
		ClientID:                         c.ID,
		ClientIdentifier:                 c.ClientIdentifier,
		CanManageBackchannelLogout:       canManage,
		CanClearBackchannelLogout:        !canManage && c.BackchannelLogoutURI != "",
		BackchannelLogoutURI:             c.BackchannelLogoutURI,
		BackchannelLogoutURIProblems:     c.BackchannelLogoutURIProblems,
		BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
		IsSystemLevelClient:              c.IsSystemLevelClient,
		IsPublic:                         c.IsPublic,
	}
}

// HandleBackchannelLogoutGet draws a client's Back-channel logout tab: the editable form for a
// client with a sign-in flow, the clearing state for a client with neither flow that still has a
// stored URI, or the note alone for a client with neither (#784 decision 9, #793 decision 1).
func HandleBackchannelLogoutGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientBackchannelLogoutGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		id, err := strconv.ParseInt(r.PathValue("clientId"), 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}
		client := clientBackchannelLogoutFrom(&clientEnvelope.Client, usesARedirectFlow(&clientEnvelope.Client, clientEnvelope.GlobalSettings))

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, uriCleared := sess.TakeFlash(r.URL.Path, "uriCleared")
		if savedSuccessfully || uriCleared {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"client":            client,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
			"uriCleared":        uriCleared,
			"verifyCredentials": clientEnvelope.CallerCan.Change && (client.CanManageBackchannelLogout || client.BackchannelLogoutURI != ""),
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_backchannel_logout.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// HandleBackchannelLogoutPost saves the tab through the auth server's own route for both settings,
// PUT /clients/{id}/backchannel-logout.
//
// For a caller who may set the URI (full-administrator and callerCan.setBackchannelLogoutUri),
// an ordinary form Save sends the URI as typed, untrimmed (so a stored URI ending in a space
// character such as U+00A0 can be saved back unchanged; the auth server trims any changed value,
// #712 decision 20), an emptied field clearing it, and the checkbox, on only for its own value.
// For a caller who may not set the URI, no address field is drawn: Save sends
// keepBackchannelLogoutUri: true with the checkbox so the auth server keeps whatever URI it holds
// under the client's row lock (#1127 decision 16). A confirmed Clear URI submission (action=clear
// in the POST body) sends an empty URI together with the checkbox value read from the client
// during this same request, never from the submission, which carries no checkbox (#793 decision 1).
// All fields are read from the body alone: a value in the query is no submission of this form.
//
// A refusal draws the tab again in the state the submission came from: the clearing state for a
// clearing, or the ordinary form with the inputs as typed and the refusal on the field it is about.
// 403 INSUFFICIENT_SCOPE and 403 MANAGE_SCOPE_REQUIRED are handled by the shared classifier
// (#1127 decision 18); any other 403 is a server error, as on every tab.
func HandleBackchannelLogoutPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientBackchannelLogoutPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		id, err := strconv.ParseInt(r.PathValue("clientId"), 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}
		clientResp := &clientEnvelope.Client

		clearing := r.PostFormValue("action") == "clear"
		canSetURI := jwtInfo.HasAbility(abilities.FullAdministrator) && clientEnvelope.CallerCan.SetBackchannelLogoutURI
		var uri string
		var sessionRequired bool
		keepURI := false
		switch {
		case clearing:
			sessionRequired = clientResp.BackchannelLogoutSessionRequired
		case !canSetURI:
			keepURI = true
			sessionRequired = r.PostFormValue("backchannelLogoutSessionRequired") == "on"
		default:
			uri = r.PostFormValue("backchannelLogoutUri")
			sessionRequired = r.PostFormValue("backchannelLogoutSessionRequired") == "on"
		}

		// A refusal is drawn in the state the submission came from: for a clearing, the client's
		// redirect-flow state (sign-in flow with Clear beside Save, or no-flow clear-only state),
		// or the ordinary form for a Save (even if the client has since lost its sign-in flows,
		// since the form was drawn to be submitted).
		renderError := func(message, errorField string) {
			var drawn ClientBackchannelLogout
			if clearing {
				drawn = clientBackchannelLogoutFrom(clientResp, usesARedirectFlow(clientResp, clientEnvelope.GlobalSettings))
				errorField = ""
			} else {
				drawn = clientBackchannelLogoutFrom(clientResp, true)
				if !keepURI {
					drawn.BackchannelLogoutURI = uri
					if drawn.BackchannelLogoutURI != clientResp.BackchannelLogoutURI {
						drawn.BackchannelLogoutURIProblems = nil
					}
				} else {
					errorField = ""
				}
				drawn.BackchannelLogoutSessionRequired = sessionRequired
			}
			bind := map[string]interface{}{
				"client":     drawn,
				"callerCan":  clientEnvelope.CallerCan,
				"error":      message,
				"errorField": errorField,
			}
			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_backchannel_logout.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		req := &api.UpdateClientBackchannelLogoutRequest{
			BackchannelLogoutSessionRequired: &sessionRequired,
		}
		if keepURI {
			req.KeepBackchannelLogoutURI = true
		} else {
			req.BackchannelLogoutURI = &uri
		}

		pagePath := fmt.Sprintf("/admin/clients/%v/backchannel-logout", id)

		_, err = apiClient.UpdateClientBackchannelLogout(r.Context(), jwtInfo.TokenResponse.AccessToken, id, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, backchannelLogoutErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.TakeFlash(pagePath, "savedSuccessfully")
		sess.TakeFlash(pagePath, "uriCleared")
		if clearing {
			sess.SetFlash(pagePath, "uriCleared", "true")
		} else {
			sess.SetFlash(pagePath, "savedSuccessfully", "true")
		}
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
