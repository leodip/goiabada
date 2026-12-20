package accountcardhandlers

import (
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/locales"
	"github.com/leodip/goiabada/core/timezones"
)

type pageLanguageOption struct {
	Tag  string
	Name string
}

type profileFormValues struct {
	Username            string
	GivenName           string
	MiddleName          string
	FamilyName          string
	Nickname            string
	Website             string
	Gender              string
	DateOfBirth         string
	ZoneInfoCountryName string
	ZoneInfo            string
	Locale              string
	PageLanguage        string
}

func pageLanguageOptions() []pageLanguageOption {
	tags := i18n.CatalogTags()
	opts := make([]pageLanguageOption, 0, len(tags))
	for _, tag := range tags {
		name := tag
		if l, ok := locales.ByID(tag); ok {
			name = l.Name
		}
		opts = append(opts, pageLanguageOption{Tag: tag, Name: name})
	}
	return opts
}

func (d *Deps) handleProfileGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		flash, err := d.popCardFlash(w, r, CardProfile, cc.flowID)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		user, err := accountops.GetProfile(r.Context(), d.Database, cc.user.Subject)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}
		dob := ""
		if user.BirthDate.Valid {
			dob = user.BirthDate.Time.Format("2006-01-02")
		}
		pageLang := ""
		if i18n.IsCatalogTag(user.PageLanguage) {
			pageLang = user.PageLanguage
		}
		vals := profileFormValues{
			Username:            user.Username,
			GivenName:           user.GivenName,
			MiddleName:          user.MiddleName,
			FamilyName:          user.FamilyName,
			Nickname:            user.Nickname,
			Website:             user.Website,
			Gender:              user.Gender,
			DateOfBirth:         dob,
			ZoneInfoCountryName: user.ZoneInfoCountryName,
			ZoneInfo:            user.ZoneInfo,
			Locale:              user.Locale,
			PageLanguage:        pageLang,
		}
		d.renderProfileCard(w, r, cc, vals, "", "", flash)
	}
}

func (d *Deps) handleProfilePost() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		idPolicy := cc.settings.Identity()

		username := cc.user.Username
		if idPolicy.Mode == identity.Email {
			username = strings.TrimSpace(r.PostFormValue("username"))
		}

		rawZone := strings.TrimSpace(r.PostFormValue("zoneInfo"))
		zoneCountry := strings.TrimSpace(r.PostFormValue("zoneInfoCountryName"))
		zoneInfo := rawZone
		if country, zone, ok := strings.Cut(rawZone, "___"); ok {
			zoneCountry = strings.TrimSpace(country)
			zoneInfo = strings.TrimSpace(zone)
		} else if zoneInfo != "" && zoneCountry == "" {
			if matches := timezones.ByName(zoneInfo); len(matches) > 0 {
				zoneCountry = matches[0].CountryName
			}
		}

		pageLang := strings.TrimSpace(r.PostFormValue("pageLanguage"))
		vals := profileFormValues{
			Username:            username,
			GivenName:           r.PostFormValue("givenName"),
			MiddleName:          r.PostFormValue("middleName"),
			FamilyName:          r.PostFormValue("familyName"),
			Nickname:            r.PostFormValue("nickname"),
			Website:             r.PostFormValue("website"),
			Gender:              r.PostFormValue("gender"),
			DateOfBirth:         strings.TrimSpace(r.PostFormValue("dateOfBirth")),
			ZoneInfoCountryName: zoneCountry,
			ZoneInfo:            zoneInfo,
			Locale:              strings.TrimSpace(r.PostFormValue("locale")),
			PageLanguage:        pageLang,
		}

		updated, err := accountops.UpdateProfile(
			ctx,
			d.Database,
			d.ProfileValidator,
			d.AuditLogger,
			accountops.UpdateProfileInput{
				Subject:             cc.user.Subject,
				Username:            vals.Username,
				GivenName:           vals.GivenName,
				MiddleName:          vals.MiddleName,
				FamilyName:          vals.FamilyName,
				Nickname:            vals.Nickname,
				Website:             vals.Website,
				Gender:              vals.Gender,
				DateOfBirth:         vals.DateOfBirth,
				ZoneInfoCountryName: vals.ZoneInfoCountryName,
				ZoneInfo:            vals.ZoneInfo,
				Locale:              vals.Locale,
				PageLanguage:        &pageLang,
			},
		)
		if err != nil {
			if msg, ok := localizeDomainError(ctx, err); ok {
				errorField := domainErrorField(err, profileErrorFields)
				if errorField == "username" && idPolicy.Mode != identity.Email {
					errorField = ""
				}
				d.renderProfileCard(w, r, cc, vals, msg, errorField, "")
				return
			}
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		// Re-localize flash in the newly chosen page language if one was selected.
		msgCtx := ctx
		if updated != nil && updated.PageLanguage != "" {
			msgCtx = i18n.WithPageLanguage(ctx, updated.PageLanguage)
		}
		d.finishMutation(w, r, cc, CardProfile, "/account/profile", i18n.T(msgCtx, "account.profile.saved"))
	}
}

func (d *Deps) renderProfileCard(w http.ResponseWriter, r *http.Request, cc *cardContext, vals profileFormValues, errMsg, errorField, successMsg string) {
	bind := d.baseBind(r, cc, CardProfile)
	bind["layoutWide"] = true
	bind["formAction"] = cardURL("/account/profile", cc.flowID)
	bind["form"] = vals
	bind["canEditUsername"] = cc.settings.Identity().Mode == identity.Email
	bind["familyFirst"] = i18n.T(r.Context(), "common.name_order") == "family_first"
	bind["timezones"] = timezones.All()
	bind["locales"] = locales.All()
	bind["pageLanguages"] = pageLanguageOptions()
	if errMsg != "" {
		bind["error"] = errMsg
		bind["errorField"] = errorField
		bind["_httpStatus"] = http.StatusBadRequest
	}
	if successMsg != "" {
		bind["flashSuccess"] = successMsg
	}
	if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_profile.html", bind); err != nil {
		d.Renderer.InternalServerError(w, r, err)
	}
}
