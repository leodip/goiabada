package accountcardhandlers

import (
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/countries"
	"github.com/leodip/goiabada/core/i18n"
)

type addressFormValues struct {
	AddressLine1      string
	AddressLine2      string
	AddressLocality   string
	AddressRegion     string
	AddressPostalCode string
	AddressCountry    string
}

func (d *Deps) handleAddressGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardAddress, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		vals := addressFormValues{
			AddressLine1:      cc.user.AddressLine1,
			AddressLine2:      cc.user.AddressLine2,
			AddressLocality:   cc.user.AddressLocality,
			AddressRegion:     cc.user.AddressRegion,
			AddressPostalCode: cc.user.AddressPostalCode,
			AddressCountry:    cc.user.AddressCountry,
		}
		d.renderAddressCard(w, r, cc, vals, "", "", flash)
	}
}

func (d *Deps) handleAddressPost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		vals := addressFormValues{
			AddressLine1:      strings.TrimSpace(r.PostFormValue("addressLine1")),
			AddressLine2:      strings.TrimSpace(r.PostFormValue("addressLine2")),
			AddressLocality:   strings.TrimSpace(r.PostFormValue("addressLocality")),
			AddressRegion:     strings.TrimSpace(r.PostFormValue("addressRegion")),
			AddressPostalCode: strings.TrimSpace(r.PostFormValue("addressPostalCode")),
			AddressCountry:    strings.TrimSpace(r.PostFormValue("addressCountry")),
		}

		_, err := accountops.UpdateAddress(
			ctx,
			d.Database,
			d.AddressValidator,
			d.AuditLogger,
			accountops.UpdateAddressInput{
				Subject:           cc.user.Subject,
				AddressLine1:      vals.AddressLine1,
				AddressLine2:      vals.AddressLine2,
				AddressLocality:   vals.AddressLocality,
				AddressRegion:     vals.AddressRegion,
				AddressPostalCode: vals.AddressPostalCode,
				AddressCountry:    vals.AddressCountry,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				d.renderAddressCard(w, r, cc, vals, msg, domainErrorField(err, addressErrorFields), "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		d.finishMutation(w, r, cc, CardAddress, "/account/address", i18n.T(ctx, "account.address.saved"))
	}
}

func (d *Deps) renderAddressCard(w http.ResponseWriter, r *http.Request, cc *cardContext, vals addressFormValues, errMsg, errorField, successMsg string) {
	bind := d.baseBind(r, cc, CardAddress)
	bind["layoutWide"] = true
	bind["formAction"] = cardURL("/account/address", cc.flowID)
	bind["form"] = vals
	bind["countries"] = countries.All()
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_address.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
