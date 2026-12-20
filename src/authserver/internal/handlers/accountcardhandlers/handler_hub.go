package accountcardhandlers

import (
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/personname"
)

type hubCardLink struct {
	Slug        string
	Href        string
	Title       string
	Description string
	Danger      bool
}

func (d *Deps) handleHubGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		ctx := r.Context()
		if clearErr := d.purgeExpiredRecoveryCodesFlash(w, r); clearErr != nil {
			slog.ErrorContext(ctx, "unable to purge expired recovery codes flash on hub", "error", clearErr)
		}
		user := cc.user
		idPolicy := cc.settings.Identity()

		picInfo, err := accountops.GetProfilePicture(ctx, d.Database, user.Subject, d.BaseURL)
		if err != nil {
			d.Renderer.InternalServerError(w, r, err)
			return
		}

		displayName := personname.FullName(user.GivenName, user.MiddleName, user.FamilyName)
		if displayName == "" {
			if user.Email != "" {
				displayName = user.Email
			} else {
				displayName = user.Username
			}
		}

		// Card #2 stays reachable in Username mode with Collection == none, labeled "Sign-in username".
		emailTitle := i18n.T(ctx, "account.hub.card.email.title")
		emailDesc := i18n.T(ctx, "account.hub.card.email.description")
		if idPolicy.Collection == identity.None {
			emailTitle = i18n.T(ctx, "account.hub.card.username.title")
			emailDesc = i18n.T(ctx, "account.hub.card.username.description")
		}

		securityLinks := []hubCardLink{
			{
				Slug:        CardPassword,
				Href:        "/account/password",
				Title:       i18n.T(ctx, "account.hub.card.password.title"),
				Description: i18n.T(ctx, "account.hub.card.password.description"),
			},
			{
				Slug:        CardEmail,
				Href:        "/account/email",
				Title:       emailTitle,
				Description: emailDesc,
			},
			{
				Slug:        CardOTP,
				Href:        "/account/otp",
				Title:       i18n.T(ctx, "account.hub.card.otp.title"),
				Description: i18n.T(ctx, "account.hub.card.otp.description"),
			},
			{
				Slug:        CardRecoveryCodes,
				Href:        "/account/recovery-codes",
				Title:       i18n.T(ctx, "account.hub.card.recovery_codes.title"),
				Description: i18n.T(ctx, "account.hub.card.recovery_codes.description"),
			},
			{
				Slug:        CardSessions,
				Href:        "/account/sessions",
				Title:       i18n.T(ctx, "account.hub.card.sessions.title"),
				Description: i18n.T(ctx, "account.hub.card.sessions.description"),
			},
			{
				Slug:        CardApplications,
				Href:        "/account/applications",
				Title:       i18n.T(ctx, "account.hub.card.applications.title"),
				Description: i18n.T(ctx, "account.hub.card.applications.description"),
			},
		}

		profileLinks := []hubCardLink{
			{
				Slug:        CardProfile,
				Href:        "/account/profile",
				Title:       i18n.T(ctx, "account.hub.card.profile.title"),
				Description: i18n.T(ctx, "account.hub.card.profile.description"),
			},
			{
				Slug:        CardPicture,
				Href:        "/account/picture",
				Title:       i18n.T(ctx, "account.hub.card.picture.title"),
				Description: i18n.T(ctx, "account.hub.card.picture.description"),
			},
			{
				Slug:        CardPhone,
				Href:        "/account/phone",
				Title:       i18n.T(ctx, "account.hub.card.phone.title"),
				Description: i18n.T(ctx, "account.hub.card.phone.description"),
			},
			{
				Slug:        CardAddress,
				Href:        "/account/address",
				Title:       i18n.T(ctx, "account.hub.card.address.title"),
				Description: i18n.T(ctx, "account.hub.card.address.description"),
			},
			{
				Slug:        CardLegalDocuments,
				Href:        "/account/legal-documents",
				Title:       i18n.T(ctx, "account.hub.card.legal_documents.title"),
				Description: i18n.T(ctx, "account.hub.card.legal_documents.description"),
			},
		}

		dataLinks := []hubCardLink{
			{
				Slug:        CardData,
				Href:        "/account/data",
				Title:       i18n.T(ctx, "account.hub.card.data.title"),
				Description: i18n.T(ctx, "account.hub.card.data.description"),
			},
		}
		if cc.settings.AccountDeletionEnabled {
			dataLinks = append(dataLinks, hubCardLink{
				Slug:        CardDelete,
				Href:        "/account/delete",
				Title:       i18n.T(ctx, "account.hub.card.delete.title"),
				Description: i18n.T(ctx, "account.hub.card.delete.description"),
				Danger:      true,
			})
		}

		bind := d.baseBind(r, cc, "")
		bind["layoutWide"] = true
		bind["displayName"] = displayName
		bind["userEmail"] = user.Email
		bind["userUsername"] = user.Username
		bind["hasPicture"] = picInfo.HasPicture
		bind["pictureURL"] = picInfo.PictureURL
		bind["securityLinks"] = securityLinks
		bind["profileLinks"] = profileLinks
		bind["dataLinks"] = dataLinks
		bind["signOutURL"] = "/auth/logout"
		bind["emailNeedsVerification"] = idPolicy.Collection != identity.None && cc.settings.SMTPEnabled && (user.ActivePendingEmail(d.now()) != "" || (user.Email != "" && !user.EmailVerified))

		if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_hub.html", bind); err != nil {
			d.Renderer.InternalServerError(w, r, err)
		}
	}
}
