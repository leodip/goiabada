package web

import "testing"

// utilsJS returns the real embedded static/utils.js, the file the browser is served.
//
// Reading it through staticFS rather than off disk is deliberate: it is the same byte stream
// StaticFS() hands the router, so a file that stopped being embedded fails here rather than
// passing a test and then 404ing in production.
func utilsJS(t *testing.T) string {
	t.Helper()
	b, err := staticFS.ReadFile("static/utils.js")
	if err != nil {
		t.Fatalf("reading static/utils.js: %v", err)
	}
	return string(b)
}
