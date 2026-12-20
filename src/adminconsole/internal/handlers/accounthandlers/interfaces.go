package accounthandlers

import (
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/render"
)

// HTTPHelper is the page writer this package's handlers answer through, declared here rather than
// imported from the parent handlers package, so this package compiles against nothing above it
// (#440). It embeds the error writers the classifiers in render answer through and adds
// RenderTemplate and NotFound. The renderer the composition root builds satisfies it structurally,
// and so does the generated handlers mock.
type HTTPHelper interface {
	render.ErrorWriter
	NotFound(w http.ResponseWriter, r *http.Request)
	RenderTemplate(w http.ResponseWriter, r *http.Request, layoutName string, templateName string,
		data map[string]interface{}) error
}
