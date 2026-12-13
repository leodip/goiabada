package adminclienthandlers

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
)

// HTTPHelper is the page and JSON writer this package's handlers answer through, declared here
// rather than imported from the parent handlers package, so this package compiles against
// nothing above it (#440). It embeds the three writers the classifiers in render answer
// through and adds the two every handler here calls itself. The renderer the composition root
// builds satisfies it structurally, and so does the generated handlers mock.
type HTTPHelper interface {
	render.ErrorWriter
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
		data map[string]interface{}) error
	EncodeJSON(w http.ResponseWriter, r *http.Request, data interface{})
}

// clientTabReturnPath builds the canonical local GET return path for a client tab from the
// route's clientId parameter alone, never from a submitted body or header, falling back to
// /admin/clients when the route parameter is absent or not a positive integer.
func clientTabReturnPath(r *http.Request, tab string) string {
	id, err := strconv.ParseInt(r.PathValue("clientId"), 10, 64)
	if err != nil || id <= 0 {
		return "/admin/clients"
	}
	return fmt.Sprintf("/admin/clients/%d/%s", id, tab)
}
