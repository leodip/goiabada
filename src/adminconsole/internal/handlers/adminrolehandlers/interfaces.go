package adminrolehandlers

import (
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/render"
)

// HTTPHelper is the page and JSON writer this package's handlers answer through, declared here
// rather than imported from the parent handlers package, so this package compiles against
// nothing above it (#440).
type HTTPHelper interface {
	render.ErrorWriter
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
		data map[string]interface{}) error
	EncodeJSON(w http.ResponseWriter, r *http.Request, data interface{})
}
