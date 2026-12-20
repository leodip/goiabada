package accountcardhandlers

import (
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/phonecountries"
)

func (d *Deps) handlePhoneGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardPhone, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		d.renderPhoneCard(w, r, cc, cc.user.PhoneNumberCountryUniqueID, cc.user.PhoneNumber, "", "", flash)
	}
}

func (d *Deps) handlePhonePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		countryID := strings.TrimSpace(r.PostFormValue("phoneCountryUniqueId"))
		number := strings.TrimSpace(r.PostFormValue("phoneNumber"))

		_, err := accountops.UpdatePhone(
			ctx,
			d.Database,
			d.PhoneValidator,
			d.AuditLogger,
			accountops.UpdatePhoneInput{
				Subject:              cc.user.Subject,
				PhoneCountryUniqueID: countryID,
				PhoneNumber:          number,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderPhoneCard(w, r, cc, countryID, number, msg, domainErrorField(err, phoneErrorFields), "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		d.finishMutation(w, r, cc, CardPhone, "/account/phone", i18n.T(ctx, "account.phone.saved"))
	}
}

func (d *Deps) renderPhoneCard(w http.ResponseWriter, r *http.Request, cc *cardContext, countryID, number, errMsg, errorField, successMsg string) {
	bind := d.baseBind(r, cc, CardPhone)
	bind["formAction"] = cardURL("/account/phone", cc.flowID)
	bind["phoneCountryUniqueId"] = countryID
	bind["phoneNumber"] = number
	bind["phoneCountries"] = phonecountries.All()
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_phone.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
