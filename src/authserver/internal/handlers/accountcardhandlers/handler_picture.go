package accountcardhandlers

import (
	"errors"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/imageupload"
	"github.com/leodip/goiabada/core/i18n"
)

func (d *Deps) handlePictureGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardPicture, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderPictureCard(w, r, cc, "", "", flash)
	}
}

func (d *Deps) handlePicturePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		maxBytes := d.ProfilePictureMaxSizeBytes
		if maxBytes <= 0 {
			maxBytes = 3 * 1024 * 1024
		}

		data, err := imageupload.Read(w, r, "picture", maxBytes)
		switch {
		case err == nil:
		case errors.Is(err, imageupload.ErrUploadTooLarge):
			d.renderPictureCard(w, r, cc, i18n.T(ctx, "account.picture.error_invalid_upload"), "picture", "")
			return
		case errors.Is(err, imageupload.ErrNotMultipart):
			d.renderPictureCard(w, r, cc, i18n.T(ctx, "account.picture.error_invalid_upload"), "", "")
			return
		case errors.Is(err, imageupload.ErrNoUpload):
			d.renderPictureCard(w, r, cc, i18n.T(ctx, "account.picture.error_file_required"), "picture", "")
			return
		default:
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		_, err = accountops.UploadProfilePicture(
			ctx,
			d.Database,
			d.AuditLogger,
			cc.user,
			accountops.UploadProfilePictureInput{
				Subject:        cc.user.Subject,
				PictureData:    data,
				BaseURL:        d.BaseURL,
				MaxUploadBytes: maxBytes,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderPictureCard(w, r, cc, msg, domainErrorField(err, pictureErrorFields), "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		if err := d.setCardFlash(w, r, CardPicture, cc.flowID, i18n.T(ctx, "account.picture.saved")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/picture", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) handlePictureDeletePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		if err := accountops.DeleteProfilePicture(ctx, d.Database, d.AuditLogger, cc.user.Subject); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		if err := d.setCardFlash(w, r, CardPicture, cc.flowID, i18n.T(ctx, "account.picture.deleted")); err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		http.Redirect(w, r, cardURL("/account/picture", cc.flowID), http.StatusSeeOther)
	}
}

func (d *Deps) renderPictureCard(w http.ResponseWriter, r *http.Request, cc *cardContext, errMsg, errorField, successMsg string) {
	info, err := accountops.GetProfilePicture(r.Context(), d.Database, cc.user.Subject, d.BaseURL)
	if err != nil {
		d.Renderer.InternalServerError(w, r, err)
		return
	}
	maxBytes := d.ProfilePictureMaxSizeBytes
	if maxBytes <= 0 {
		maxBytes = 3 * 1024 * 1024
	}
	bind := d.baseBind(r, cc, CardPicture)
	bind["uploadAction"] = cardURL("/account/picture", cc.flowID)
	bind["deleteAction"] = cardURL("/account/picture/delete", cc.flowID)
	bind["hasPicture"] = info.HasPicture
	bind["pictureURL"] = info.PictureURL
	bind["maxSizeBytes"] = maxBytes
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_picture.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
