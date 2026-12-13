package adminuserhandlers

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/countries"
	"github.com/leodip/goiabada/core/sessionstore"
)

// userAddressGetAPI is what the user address page GET needs: the user with callerCan.
type userAddressGetAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
}

// userAddressPostAPI is what the user address page POST needs: the user with callerCan, and the
// address write.
type userAddressPostAPI interface {
	GetUser(ctx context.Context, accessToken string, userID int64) (*api.GetUserResponse, error)
	UpdateUserAddress(ctx context.Context, accessToken string, userID int64, request *api.UpdateUserAddressRequest) (*api.UserResponse, error)
}

func HandleAddressGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userAddressGetAPI,
) http.HandlerFunc {

	countries := countries.All()
	sort.Slice(countries, func(i, j int) bool {
		return countries[i].Name < countries[j].Name
	})

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		userResp, err := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if userResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		user := &userResp.User

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		address := Address{
			AddressLine1:      user.AddressLine1,
			AddressLine2:      user.AddressLine2,
			AddressLocality:   user.AddressLocality,
			AddressRegion:     user.AddressRegion,
			AddressPostalCode: user.AddressPostalCode,
			AddressCountry:    user.AddressCountry,
		}

		bind := map[string]interface{}{
			"user":              user,
			"callerCan":         userResp.CallerCan,
			"address":           address,
			"countries":         countries,
			"page":              r.URL.Query().Get("page"),
			"query":             r.URL.Query().Get("query"),
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_address.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleAddressPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient userAddressPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	countries := countries.All()
	sort.Slice(countries, func(i, j int) bool {
		return countries[i].Name < countries[j].Name
	})

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("userId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Create address update request
		request := &api.UpdateUserAddressRequest{
			AddressLine1:      strings.TrimSpace(r.FormValue("addressLine1")),
			AddressLine2:      strings.TrimSpace(r.FormValue("addressLine2")),
			AddressLocality:   strings.TrimSpace(r.FormValue("addressLocality")),
			AddressRegion:     strings.TrimSpace(r.FormValue("addressRegion")),
			AddressPostalCode: strings.TrimSpace(r.FormValue("addressPostalCode")),
			AddressCountry:    strings.TrimSpace(r.FormValue("addressCountry")),
		}

		user, err := apiClient.UpdateUserAddress(r.Context(), jwtInfo.TokenResponse.AccessToken, id, request)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/users/%v/address", id))
				return
			}
			// Handle validation errors by showing them in the form
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(errorMessage string) {
				// Get user data for form display
				userResp, userErr := apiClient.GetUser(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
				if userErr != nil {
					render.HandleAPIError(httpHelper, w, r, userErr)
					return
				}
				if userResp == nil {
					httpHelper.NotFound(w, r)
					return
				}
				userForDisplay := &userResp.User

				// Create address struct for display with the form values
				address := Address{
					AddressLine1:      request.AddressLine1,
					AddressLine2:      request.AddressLine2,
					AddressLocality:   request.AddressLocality,
					AddressRegion:     request.AddressRegion,
					AddressPostalCode: request.AddressPostalCode,
					AddressCountry:    request.AddressCountry,
				}

				bind := map[string]interface{}{
					"user":       userForDisplay,
					"callerCan":  userResp.CallerCan,
					"address":    address,
					"countries":  countries,
					"page":       r.URL.Query().Get("page"),
					"query":      r.URL.Query().Get("query"),
					"error":      errorMessage,
					"errorField": render.ErrorField(err, render.AddressErrorFields),
				}

				err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_users_address.html", bind)
				if err != nil {
					httpHelper.InternalServerError(w, r, err)
				}
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := fmt.Sprintf("/admin/users/%v/address", user.ID)
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, withListPosition(baseURL, pagePath, r), http.StatusFound)
	}
}
