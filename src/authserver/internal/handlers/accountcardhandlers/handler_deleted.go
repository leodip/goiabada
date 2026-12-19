package accountcardhandlers

import "net/http"

func (d *Deps) handleDeletedGet() cardHandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, cc *cardContext) {
		bind := map[string]interface{}{
			"appName": cc.settings.AppName,
		}
		if err := d.Renderer.RenderTemplate(w, r, "/layouts/auth_layout.html", "/account_deleted.html", bind); err != nil {
			d.Renderer.InternalServerError(w, r, err)
		}
	}
}
