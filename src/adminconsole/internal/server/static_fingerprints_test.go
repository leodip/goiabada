package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newStaticFileTestServer serves fsys as the static files.
func newStaticFileTestServer(t *testing.T, fsys fs.FS) *Server {
	t.Helper()
	s := newStaticBranchTestServer("http://unused.test", newTestSessionStoreOver(sessiontest.NewMemoryBackend()))
	s.staticFS = fsys
	_ = s.initMiddleware()
	s.serveStaticFiles(http.NotFoundHandler())
	return s
}

// countingFS is a set of static files that counts the bytes read from them.
type countingFS struct {
	fs.FS
	read atomic.Int64
}

func (f *countingFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err != nil {
		return nil, err
	}
	return &countingFile{File: file, fsys: f}, nil
}

type countingFile struct {
	fs.File
	fsys *countingFS
}

func (f *countingFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	f.fsys.read.Add(int64(n))
	return n, err
}

func (f *countingFile) Seek(offset int64, whence int) (int64, error) {
	return f.File.(io.Seeker).Seek(offset, whence)
}

// staticFingerprint is the fingerprint a page links content by: the first 12 hex digits of its
// SHA-256 (#810 decision 7).
func staticFingerprint(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:6])
}

func serveStaticRequest(s *Server, target string, header http.Header) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	for name, values := range header {
		request.Header[name] = values
	}
	rr := httptest.NewRecorder()
	s.router.ServeHTTP(rr, request)
	return rr
}

// A static file earns the year by its fingerprint whatever its size, for the whole file and for a
// range of it: no file is too large to fingerprint, as none is held in memory to be answered.
func TestServeStaticFiles_AFileOfAnySizeEarnsTheYearByItsFingerprint(t *testing.T) {
	large := bytes.Repeat([]byte("a"), 2<<20)
	s := newStaticFileTestServer(t, fstest.MapFS{"probe.css": {Data: large}})
	target := "/static/probe.css?v=" + staticFingerprint(large)

	whole := serveStaticRequest(s, target, nil)
	require.Equal(t, http.StatusOK, whole.Code)
	assert.True(t, bytes.Equal(large, whole.Body.Bytes()), "the whole file is answered")
	assert.Equal(t, strconv.Itoa(len(large)), whole.Header().Get("Content-Length"))
	assert.Equal(t, staticLongCache, whole.Header().Get("Cache-Control"))

	ranged := serveStaticRequest(s, target, http.Header{"Range": {"bytes=0-0"}})
	require.Equal(t, http.StatusPartialContent, ranged.Code)
	assert.Equal(t, "a", ranged.Body.String())
	assert.Equal(t, "bytes 0-0/"+strconv.Itoa(len(large)), ranged.Header().Get("Content-Range"))
	assert.Equal(t, staticLongCache, ranged.Header().Get("Cache-Control"))
}

// A file is read once for its fingerprint, which is kept, and every answer is read from the static
// files: three requests by the fingerprint read the file four times, never twice for one request.
func TestServeStaticFiles_AFileIsReadOnceForItsFingerprintAndOnceForEachAnswer(t *testing.T) {
	content := []byte("body { color: blue; }")
	fsys := &countingFS{FS: fstest.MapFS{"probe.css": {Data: content}}}
	s := newStaticFileTestServer(t, fsys)

	for range 3 {
		rr := serveStaticRequest(s, "/static/probe.css?v="+staticFingerprint(content), nil)
		require.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, string(content), rr.Body.String())
		assert.Equal(t, staticLongCache, rr.Header().Get("Cache-Control"))
	}
	assert.Equal(t, int64(4*len(content)), fsys.read.Load(), "one read for the fingerprint, one for each answer")
}

// Concurrent requests for one file share its kept fingerprint safely, each answered with the file
// and the year its fingerprint earns.
func TestServeStaticFiles_ConcurrentRequestsForAFileEachEarnTheYear(t *testing.T) {
	content := []byte("body { color: blue; }")
	s := newStaticFileTestServer(t, fstest.MapFS{"probe.css": {Data: content}})
	target := "/static/probe.css?v=" + staticFingerprint(content)

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			rr := serveStaticRequest(s, target, nil)
			assert.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, string(content), rr.Body.String())
			assert.Equal(t, staticLongCache, rr.Header().Get("Cache-Control"))
		})
	}
	wg.Wait()
}

// pausedReadFS is a set of static files whose ReadFile, the read for a fingerprint, counts each
// call and waits for release, so a second first use can arrive while the first is still reading.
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

// Two requests that both arrive before a file's fingerprint is known read the file once for it
// between them: the second waits for the first's fingerprint rather than computing it again, and
// each is answered with the file and the year.
func TestServeStaticFiles_ConcurrentFirstRequestsReadAFileOnceForItsFingerprint(t *testing.T) {
	t.Parallel()
	content := []byte("body { color: blue; }")
	fsys := &pausedReadFS{
		FS:      fstest.MapFS{"probe.css": {Data: content}},
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	s := newStaticFileTestServer(t, fsys)
	target := "/static/probe.css?v=" + staticFingerprint(content)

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
	request := func() {
		rr := serveStaticRequest(s, target, nil)
		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, string(content), rr.Body.String())
		assert.Equal(t, staticLongCache, rr.Header().Get("Cache-Control"))
	}
	wg.Go(request)
	select {
	case <-fsys.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request did not read the file for its fingerprint")
	}
	secondDone := make(chan struct{})
	wg.Go(func() {
		defer close(secondDone)
		request()
	})
	waitForConcurrentFingerprintLookup(t, fsys.started, secondDone, (*staticFingerprints).fingerprint)
	release()
	wg.Wait()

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

// The fingerprints keep one entry for each file read, under its one name, so no spelling of a
// file and no name that is not one, both of which anyone can request, grows them past the files.
func TestStaticFingerprints_KeepsOneEntryPerFile(t *testing.T) {
	content := []byte("body { color: blue; }")
	fingerprints := newStaticFingerprints(fstest.MapFS{"probe.css": {Data: content}})

	for i := range 100 {
		_, ok := fingerprints.fingerprint("/static/missing-" + strconv.Itoa(i) + ".css")
		assert.False(t, ok, "a name that is not a file has no fingerprint")
	}
	for _, urlPath := range []string{"/static/probe.css", "/static//probe.css", "/static/./probe.css", "/static/x/../probe.css"} {
		sum, ok := fingerprints.fingerprint(urlPath)
		require.True(t, ok, urlPath)
		assert.Equal(t, staticFingerprint(content), sum, urlPath)
	}
	assert.Len(t, fingerprints.known, 1, "one entry, for the one file read")
}
