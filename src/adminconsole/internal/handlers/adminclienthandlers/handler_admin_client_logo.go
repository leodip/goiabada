package adminclienthandlers

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"

	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
)

// clientLogoGetAPI is what the client logo page GET needs: the client envelope with callerCan and
// the current logo info.
type clientLogoGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientLogo(ctx context.Context, accessToken string, clientID int64) (*api.ClientLogoInfoResponse, error)
}

// clientLogoPostAPI is what uploading a client logo POST needs.
type clientLogoPostAPI interface {
	UploadClientLogo(ctx context.Context, accessToken string, clientID int64, logoData []byte, filename string) (*api.ClientLogoUploadResponse, error)
}

// clientLogoDeleteAPI is what deleting a client logo DELETE needs.
type clientLogoDeleteAPI interface {
	DeleteClientLogo(ctx context.Context, accessToken string, clientID int64) error
}

// HandleLogoGet returns a client's logo metadata as JSON. The error surface here answers through
// the console's shared JSON writers rather than the
// hand-rolled {"success": false, "error": <message>} these handlers wrote until #279, which put an
// internal message on the wire at 500 with nothing in the log, answered 401 for the middleware
// invariant the other 100 sites answer 500 for, and rendered the HTML 500 page into a fetch() that
// was about to call response.json(). The success bodies are unchanged.
func HandleLogoGet(
	httpHelper HTTPHelper,
	apiClient clientLogoGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("clientId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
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

		var logoURL string
		logoInfo, err := apiClient.GetClientLogo(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			// The page renders without the logo, but not past a 401 that ends the session: the
			// administrator's session has ended, and nothing on the page would work (#427
			// decision 17).
			if render.IsSessionEnded(err) || render.IsStepUpRequired(err) {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			slog.WarnContext(r.Context(), "unable to fetch the client logo info", "error", err, "client_id", id)
		} else if logoInfo != nil && logoInfo.HasLogo {
			logoURL = fmt.Sprintf("%s?t=%d", logoInfo.LogoURL, time.Now().UnixNano())
		}

		bind := map[string]interface{}{
			"client":    clientResp,
			"callerCan": clientEnvelope.CallerCan,
			"logoUrl":   logoURL,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_logo.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleLogoPost(
	httpHelper HTTPHelper,
	apiClient clientLogoPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientIDStr := r.PathValue("clientId")
		clientID, err := strconv.ParseInt(clientIDStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		// The body is bounded before it gets here, by uploadBodyLimit in the server's
		// request-body table (#426). The argument is not a limit: it is how much of the form is
		// held in memory before the rest spills to temporary files.
		//nolint:gosec // G120: bounded by uploadBodyLimit, as above; G120 flags every multipart parse
		if parseFormErr := r.ParseMultipartForm(10 << 20); parseFormErr != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		file, header, err := r.FormFile("picture")
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}
		defer func() { _ = file.Close() }()

		logoData, err := io.ReadAll(file)
		if err != nil {
			httpHelper.JSONError(w, r, errs.Wrap(err, "failed to read logo data"))
			return
		}

		response, err := apiClient.UploadClientLogo(r.Context(), jwtInfo.TokenResponse.AccessToken, clientID, logoData, header.Filename)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%d/logo", clientID))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		httpHelper.EncodeJSON(w, r, map[string]interface{}{
			"success":    true,
			"pictureUrl": response.PictureURL,
		})
	}
}

func HandleLogoDelete(
	httpHelper HTTPHelper,
	apiClient clientLogoDeleteAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientIDStr := r.PathValue("clientId")
		clientID, err := strconv.ParseInt(clientIDStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		err = apiClient.DeleteClientLogo(r.Context(), jwtInfo.TokenResponse.AccessToken, clientID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%d/logo", clientID))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}

		httpHelper.EncodeJSON(w, r, map[string]interface{}{
			"success": true,
		})
	}
}
