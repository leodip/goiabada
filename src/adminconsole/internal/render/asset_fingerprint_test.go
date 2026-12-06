package render

import (
	"io/fs"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A page names a static file by its contents, read once: the fingerprint is kept, and a page
// linking the file again opens nothing, since the built-in files cannot change while the server
// runs.
func TestAssetFingerprints_AFileIsReadOnceForItsFingerprint(t *testing.T) {
	fsys := &openCountingFS{FS: fstest.MapFS{"main.css": {Data: []byte("body{color:red}")}}}
	assets := newAssetFingerprints(fsys)

	first, err := assets.url("/static/main.css")
	require.NoError(t, err)
	assert.Equal(t, "/static/main.css?v=15c42ab7768d", first)
	opened := fsys.opens.Load()
	require.Positive(t, opened, "the first link reads the file")

	again, err := assets.url("/static/main.css")
	require.NoError(t, err)
	assert.Equal(t, first, again)
	assert.Equal(t, opened, fsys.opens.Load(), "a second link opens nothing")
}

// openCountingFS is a set of files, static files or templates, that counts what is opened, a Stat
// among them.
type openCountingFS struct {
	fs.FS
	opens atomic.Int64
}

func (f *openCountingFS) Open(name string) (fs.File, error) {
	f.opens.Add(1)
	return f.FS.Open(name)
}

// A layout naming a file the server does not serve fails its render, rather than shipping a page
// whose stylesheet or script answers 404.
func TestAssetFingerprints_AFileTheServerDoesNotServeIsAnError(t *testing.T) {
	assets := newAssetFingerprints(fstest.MapFS{"main.css": {Data: []byte("x")}})

	for _, path := range []string{"/static/missing.js", "/elsewhere/main.css", "main.css"} {
		_, err := assets.url(path)
		require.Error(t, err, path)
	}

	_, err := newAssetFingerprints(nil).url("/static/main.css")
	require.Error(t, err, "a renderer built with no static files names none")
}

// The static file server keeps a file for a year only when the bytes it answers with have the
// fingerprint the URL names, which is the one a page links those contents by: the first 12 hex
// digits of their SHA-256 (#810 decision 7).
func TestAssetFingerprint_IsTheFingerprintAPageLinksTheseContentsBy(t *testing.T) {
	assert.Equal(t, "15c42ab7768d", AssetFingerprint([]byte("body{color:red}")))
	assert.Equal(t, "fab4811e9952", AssetFingerprint([]byte("body{color:blue}")))

	fsys := fstest.MapFS{"main.css": {Data: []byte("body{color:red}")}}
	linked, err := newAssetFingerprints(fsys).url("/static/main.css")
	require.NoError(t, err)
	assert.Equal(t, "/static/main.css?v=15c42ab7768d", linked)
}

// pausedReadFS is a set of static files whose ReadFile, the read for a fingerprint, counts each
// call and waits for release, so a second first link can arrive while the first is still reading.
type pausedReadFS struct {
	fs.FS
	reads   atomic.Int64
	started chan struct{}
	release chan struct{}
}

func (f *pausedReadFS) ReadFile(name string) ([]byte, error) {
	f.reads.Add(1)
	f.started <- struct{}{}
	<-f.release
	return fs.ReadFile(f.FS, name)
}

// Two pages that both link a file before its fingerprint is known read it once between them: the
// second waits for the first's fingerprint rather than computing it again, and both link the file
// by it.
func TestAssetFingerprints_ConcurrentFirstLinksReadAFileOnce(t *testing.T) {
	t.Parallel()
	fsys := &pausedReadFS{
		FS:      fstest.MapFS{"main.css": {Data: []byte("body{color:red}")}},
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	assets := newAssetFingerprints(fsys)

	var wg sync.WaitGroup
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			close(fsys.release)
		})
	}
	defer func() {
		release()
		wg.Wait()
	}()
	urls := make([]string, 2)
	failures := make([]error, len(urls))
	link := func(i int) func() {
		return func() { urls[i], failures[i] = assets.url("/static/main.css") }
	}
	wg.Go(link(0))
	select {
	case <-fsys.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first link did not read the file for its fingerprint")
	}
	secondDone := make(chan struct{})
	wg.Go(func() {
		defer close(secondDone)
		urls[1], failures[1] = assets.url("/static/main.css")
	})
	waitForConcurrentFingerprintLookup(t, fsys.started, secondDone, (*assetFingerprints).fingerprint)
	release()
	wg.Wait()

	for i, got := range urls {
		require.NoError(t, failures[i])
		assert.Equal(t, "/static/main.css?v=15c42ab7768d", got)
	}
	assert.Equal(t, int64(1), fsys.reads.Load(), "the file is read once for its fingerprint")
}

// waitForConcurrentFingerprintLookup blocks until the second goroutine either enters the paused
// file read (catching a duplicate read), finishes early, or is blocked waiting inside lookupFn
// while the first lookup still holds the paused read.
func waitForConcurrentFingerprintLookup(t *testing.T, started <-chan struct{}, secondDone <-chan struct{}, lookupFn any) {
	t.Helper()
	testName, _, _ := strings.Cut(t.Name(), "/")
	lookupName := runtimeFuncName(lookupFn)
	require.NotEmpty(t, lookupName, "lookup function name must resolve")
	pausedReadName := runtimeFuncName((*pausedReadFS).ReadFile)
	require.NotEmpty(t, pausedReadName, "paused read function name must resolve")

	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-started:
			return
		case <-secondDone:
			return
		case <-deadline.C:
			t.Fatal("the second lookup never reached the fingerprint cache while the first read was paused")
		case <-ticker.C:
			if goroutineBlockedIn(testName, lookupName+"(", pausedReadName+"(") {
				return
			}
		}
	}
}

func runtimeFuncName(fn any) string {
	pc := reflect.ValueOf(fn).Pointer()
	if info := runtime.FuncForPC(pc); info != nil {
		return strings.TrimSuffix(info.Name(), "-fm")
	}
	return ""
}

func goroutineBlockedIn(testName, lookupFrame, pausedReadFrame string) bool {
	buf := make([]byte, 64*1024)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	for _, block := range strings.Split(string(buf), "\n\n") {
		header, _, ok := strings.Cut(block, "\n")
		if !ok {
			continue
		}
		if strings.Contains(header, "[running") || strings.Contains(header, "[runnable") {
			continue
		}
		if strings.Contains(block, testName) &&
			strings.Contains(block, lookupFrame) &&
			!strings.Contains(block, pausedReadFrame) {
			return true
		}
	}
	return false
}
