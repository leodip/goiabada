package refgraph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/leodip/goiabada/core/pkgload"
	"github.com/stretchr/testify/require"
)

// writeTree writes a miniature source root: the four go.mod files every graph needs, then the
// fixture's own files, which may replace any of them, and makes it a set of modules the go command
// can load. It is core/guard's helper of the same name, repeated because a test here cannot import
// core/guard, which imports this package.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()
	all := map[string]string{
		"core/go.mod":               "module example.test/core\n",
		"authserver/go.mod":         "module example.test/authserver\n",
		"adminconsole/go.mod":       "module example.test/adminconsole\n",
		"cmd/goiabada-setup/go.mod": "module example.test/setup\n",
	}
	for rel, src := range files {
		all[rel] = src
	}
	for rel, src := range all {
		path := filepath.Join(root, filepath.FromSlash(rel))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(src), 0o644))
	}
	require.NoError(t, pkgload.MakeLoadable(root))
	return root
}
