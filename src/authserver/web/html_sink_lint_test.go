//go:build !race

package web

import (
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/guard"
)

// TestServedPages_HandNoDataToAnHTMLParser holds every page and script this server serves to the
// rule core/guard.AssertNoHTMLSinks carries with its reasoning (#120): no value reaches the document
// through an HTML or JavaScript parser. The allowlist is empty and stays so; the pages that reach
// the sign-in dialog are anonymous, which is the strongest reason of all for them to hold.
// static/vendor holds digest-pinned third-party libraries (cropperjs, #1276) verified by
// TestVendoredLibraries_AreTheFilesVersionsYAMLPins rather than hand-written code.
func TestServedPages_HandNoDataToAnHTMLParser(t *testing.T) {
	guard.AssertNoHTMLSinks(t, nil, templateFS, withoutVendored{staticFS})
}

type withoutVendored struct{ fs.FS }

func (f withoutVendored) Open(name string) (fs.File, error) {
	if isVendored(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return f.FS.Open(name)
}

func (f withoutVendored) ReadDir(name string) ([]fs.DirEntry, error) {
	if isVendored(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	entries, err := fs.ReadDir(f.FS, name)
	if err != nil {
		return nil, err
	}
	var kept []fs.DirEntry
	for _, e := range entries {
		if !isVendored(path.Join(name, e.Name())) {
			kept = append(kept, e)
		}
	}
	return kept, nil
}

func isVendored(name string) bool {
	return name == "static/vendor" || strings.HasPrefix(name, "static/vendor/")
}
