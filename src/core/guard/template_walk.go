package guard

import (
	"io/fs"
	"strings"
)

// templateFinding is one offending template or script, located.
type templateFinding struct {
	// path is the file as the walked fs.FS spells it, so "template/layouts/auth_layout.html".
	path string
	// detail is the offending text where the rule has one to quote, and empty where the finding is
	// that a spelling is present at all.
	detail string
}

// walkHTMLTemplates calls fn for every .html file under root in fsys, with the file's path as fsys
// spells it and its whole contents as a string, returning how many .html files it reached so its
// caller can refuse to pass over an empty set.
func walkHTMLTemplates(fsys fs.FS, root string, fn func(path, content string)) (int, error) {
	n := 0
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".html") {
			return nil
		}
		b, rErr := fs.ReadFile(fsys, p)
		if rErr != nil {
			return rErr
		}
		n++
		fn(p, string(b))
		return nil
	})
	return n, err
}
