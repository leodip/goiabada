package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb/sqlitedbtest"
	"github.com/leodip/goiabada/authserver/internal/encryption"
)

// TestMain_AShutdownSignalDuringStartupStopsCleanly is #390 decisions 8 and 9 at the process. A
// signal used to end a starting auth server on the spot, wherever it was: a migration file cut off
// that way is left dirty, and on MySQL and SQL Server partly applied, and the next start refuses
// until an operator repairs it. Now, wherever the signal lands, the running step finishes, nothing
// new starts, the start says so and the process exits 0 with the schema clean.
//
// The child is the real main over a fresh SQLite file it migrates and seeds, signalled with SIGTERM,
// what a container runtime sends, the moment it writes the record each case names. A case signalled
// after the migrations starts from a migrated copy instead (signalledAfterTheMigrations). Each record
// marks a phase: the open, the migrations, the step after them, the seed, and the running server,
// where the existing drain answers. What every case asserts holds whichever step the signal
// actually lands in, so the cases do not depend on timing; what each phase adds is asserted when
// the records show the signal landed there.
func TestMain_AShutdownSignalDuringStartupStopsCleanly(t *testing.T) {
	for _, at := range []string{
		"opening the database",
		"migrating the database",
		"database migrated",
		"database is empty, performing initial bootstrap",
		"starting the http listener",
	} {
		t.Run("signalled at "+at, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.db")
			if signalledAfterTheMigrations(at) {
				sqlitedbtest.WriteMigrated(t, path)
			}

			// Keep a listening HTTP port (serial, via freePort) so that even if the parent's
			// SIGTERM arrives after seeding finishes, the child stays up waiting for the signal
			// and shuts down cleanly with exit 0 instead of failing with "no listener is enabled".
			code, records := runMainSignalledAt(t, path, at)

			require.Equalf(t, 0, code, "a stop the platform asked for, carried out cleanly, exits 0\n%s", dump(records))
			messages := messagesOf(records)
			require.Containsf(t, messages, at, "the signal was sent at this record\n%s", dump(records))
			assert.Equal(t, 1, count(messages, "shutdown signal received"),
				"the signal is said once, whichever phase it reached\n%s", dump(records))
			require.NotEmpty(t, messages)
			assert.Equal(t, "auth server stopped", messages[len(messages)-1], "and the stop is the last thing said")
			assert.Less(t, indexOf(messages, at), indexOf(messages, "shutdown signal received"))
			assert.NotContains(t, messages, "unable to create the database connection", "a stop is not a failure")
			assert.NotContains(t, messages, "unable to bootstrap the database", "a stop is not a failure")

			version, dirty, versionErr := schemaVersion(t, path)
			assert.False(t, dirty, "the schema is left clean wherever the signal landed")

			if stopped := recordNamed(records, "database migration stopped"); stopped != nil {
				// The signal landed during the migrations: the running file finished, the next did
				// not start, and the record says where the schema stopped, which is where it is.
				assert.Less(t, indexOf(messages, "shutdown signal received"), indexOf(messages, "database migration stopped"),
					"the signal is said when it arrives, before the file it waits for ends")
				assert.NotContains(t, messages, "database migrated")
				assert.NotContains(t, messages, "database is empty, performing initial bootstrap", "nothing after the migrations starts")
				reached := int(stopped["reached_version"].(float64))
				if reached == 0 {
					assert.Truef(t, migrator.IsNilVersion(versionErr), "nothing was applied: %v", versionErr)
				} else {
					require.NoError(t, versionErr)
					assert.Equal(t, reached, version, "the schema is at the version the record names")
				}
				assert.Positive(t, int(stopped["remaining"].(float64)), "a stop with nothing left is no stop")
			}
			if contains(messages, "database is empty, performing initial bootstrap") {
				// The seed began, so it committed.
				assert.Contains(t, messages, "database seeded", "a seed under way when the signal arrived runs to its end")
			}
			if at == "migrating the database" {
				// The chain is dozens of files; the signal is sent as the first begins.
				assert.NotNilf(t, recordNamed(records, "database migration stopped"),
					"a signal sent as the migrations begin stops them part of the way\n%s", dump(records))
			}
		})
	}
}

// TestMain_AStopLeavesTheSQLiteDatabaseInOneFile: a stopped auth server closes its database, which
// on SQLite checkpoints the WAL into the database file and removes the -wal and -shm beside it.
// Left open, as it was until #542's live check, a fresh install's data sat in the -wal beside a
// 4 KB database file, so a copy of the database file alone backed up almost nothing, and a
// directory another user took over afterwards still started, read-only. The signal lands in the
// migrations, which NewDatabase answers by closing what it opened, after them, and at the running
// server's drain, which main follows with the close.
func TestMain_AStopLeavesTheSQLiteDatabaseInOneFile(t *testing.T) {
	for _, at := range []string{
		"migrating the database",
		"database migrated",
		"starting the http listener",
	} {
		t.Run("signalled at "+at, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.db")
			if signalledAfterTheMigrations(at) {
				sqlitedbtest.WriteMigrated(t, path)
			}

			// Keep a listening HTTP port (serial, via freePort) so that even if the parent's
			// SIGTERM arrives after seeding finishes, the child stays up waiting for the signal
			// and shuts down cleanly with exit 0 instead of failing with "no listener is enabled".
			code, records := runMainSignalledAt(t, path, at)

			require.Equalf(t, 0, code, "a stop the platform asked for, carried out cleanly, exits 0\n%s", dump(records))
			assert.NotContainsf(t, messagesOf(records), "unable to close the database",
				"a close that failed says why in its record\n%s", dump(records))
			left, err := describeFilesLeftBesideTheDatabase(path)
			require.NoError(t, err, "what the stop left beside the database file can be read")
			if left != "" {
				require.FailNowf(t, "the database is left in more than one file",
					"the stop left %s beside the database file\n%s", left, dump(records))
			}
		})
	}
}

// describeFilesLeftBesideTheDatabase says what a stop left beside the database file, for the
// failure message when the database is not the one file it should be, or "" when nothing was
// left. The -wal's size tells a log the checkpoint emptied, 0 bytes, whose last close did not
// delete it, from a log it did not reset. Whether a log it did not reset holds data the database
// file lacks is what the checkpoint's numbers in the close's warning say (#570). A file that
// cannot be read for any reason but its absence is an error.
func describeFilesLeftBesideTheDatabase(path string) (string, error) {
	walStat, walErr := os.Stat(path + "-wal")
	_, shmErr := os.Stat(path + "-shm")
	for _, err := range []error{walErr, shmErr} {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	if walErr != nil && shmErr != nil {
		return "", nil
	}
	if walErr != nil {
		return "the -shm file with no -wal beside it", nil
	}
	shm := "absent"
	if shmErr == nil {
		shm = "present"
	}
	return fmt.Sprintf("the -wal file at %d bytes with the -shm %s", walStat.Size(), shm), nil
}

// TestDescribeFilesLeftBesideTheDatabase pins what the signal test's failure message says about
// what a stop left beside the database file (#570): the -wal with its size and whether the -shm
// is beside it, a -shm alone, or nothing, and an error for a file that cannot be read.
func TestDescribeFilesLeftBesideTheDatabase(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "s.db")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	describe := func() string {
		t.Helper()
		left, err := describeFilesLeftBesideTheDatabase(path)
		require.NoError(t, err)
		return left
	}

	assert.Empty(t, describe(), "nothing is left beside the database")

	require.NoError(t, os.WriteFile(path+"-wal", []byte("0123456789"), 0o600))
	assert.Equal(t, "the -wal file at 10 bytes with the -shm absent", describe())

	require.NoError(t, os.WriteFile(path+"-shm", []byte("x"), 0o600))
	assert.Equal(t, "the -wal file at 10 bytes with the -shm present", describe())

	require.NoError(t, os.WriteFile(path+"-wal", nil, 0o600))
	assert.Equal(t, "the -wal file at 0 bytes with the -shm present", describe())

	require.NoError(t, os.Remove(path+"-wal"))
	assert.Equal(t, "the -shm file with no -wal beside it", describe())

	// No platform can stat a path with a NUL byte in it, and not because it is absent.
	_, err := describeFilesLeftBesideTheDatabase(path + "\x00")
	require.Error(t, err, "a file that cannot be read is not a file that is absent")
}

// TestMain_ASignalDuringALegacyBootstrapStillSaysTheServerStopped is the same stop in the legacy
// two-step mode, whose seed ends the process rather than handing it to the server. A signal landing
// as the seed begins lets the seed commit and its bootstrap file be published, and the process
// exits 0 either way; what the stop adds is the last record, "auth server stopped", which a stopped
// start writes in every phase (#390 decision 9). The legacy exit used to come before it.
func TestMain_ASignalDuringALegacyBootstrapStillSaysTheServerStopped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "s.db")
	outFile := filepath.Join(dir, "bootstrap.env")
	at := "database is empty, performing initial bootstrap"
	// The signal lands in the seed, after the migrations (signalledAfterTheMigrations).
	sqlitedbtest.WriteMigrated(t, path)

	code, records := runMainSignalledAtNoListener(t, path, at, []string{
		"GOIABADA_AUTHSERVER_BOOTSTRAP_ENV_OUTFILE=" + outFile,
	})

	require.Equalf(t, 0, code, "the seed committed and the stop was carried out cleanly\n%s", dump(records))
	messages := messagesOf(records)
	require.Containsf(t, messages, "using legacy two-step bootstrap mode", "the case runs the legacy mode\n%s", dump(records))
	assert.Contains(t, messages, "database seeded", "a seed under way when the signal arrived runs to its end")
	assert.Truef(t, slices.ContainsFunc(messages, func(m string) bool { return strings.HasPrefix(m, "bootstrap complete") }),
		"and its file is published\n%s", dump(records))
	assert.Equal(t, 1, count(messages, "shutdown signal received"), "the signal is said once\n%s", dump(records))
	assert.Equalf(t, 1, count(messages, "auth server stopped"), "the stop is said once\n%s", dump(records))
	assert.Equalf(t, "auth server stopped", messages[len(messages)-1], "and it is the last thing said\n%s", dump(records))

	_, statErr := os.Stat(outFile)
	require.NoError(t, statErr, "the bootstrap file holding the generated credentials is in place")
	_, dirty, versionErr := schemaVersion(t, path)
	require.NoError(t, versionErr)
	assert.False(t, dirty, "the schema is left clean")
}

// signalledAfterTheMigrations says whether a case's signal lands after the migrations, so that it
// can start from a migrated copy: migrating from empty is some 300 synced commits, which a runner
// with slow disk writes can stretch past the child's 30 s bound. A case signalled at the migrations,
// or at "database migrated", which a database already at head never writes, runs them.
func signalledAfterTheMigrations(at string) bool {
	return at == "database is empty, performing initial bootstrap" || at == "starting the http listener"
}

// singleStepEnv is the configuration that selects the single-step seed and lets the server start
// after it: the admin console's client secret and the auth server's session keys.
var singleStepEnv = []string{
	"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=" + strings.Repeat("ef", 32),
	"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY=" + strings.Repeat("ab", 64),
	"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY=" + strings.Repeat("cd", 32),
}

// runMainSignalledAt runs main over a fresh SQLite file at path, seeding it in single-step mode and
// listening on a free loopback port, sends SIGTERM as it writes the record at, and answers its exit
// code and every record it wrote, in order.
func runMainSignalledAt(t *testing.T, path, at string) (int, []map[string]any) {
	t.Helper()
	return runMainSignalledAtWith(t, path, at, singleStepEnv)
}

// runMainSignalledAtWith is runMainSignalledAt with mode, the variables selecting how an empty
// database is seeded, in place of the single-step ones; mode is appended last, so a variable in it
// replaces the default above. An empty at sends no signal and waits for main to exit by itself.
func runMainSignalledAtWith(t *testing.T, path, at string, mode []string) (int, []map[string]any) {
	t.Helper()
	return runMainSignalledAtOnPort(t, path, at, freePort(t), mode)
}

// runMainSignalledAtNoListener is runMainSignalledAtWith with the HTTP listener disabled
// (port 0), for tests that stop before Server.Start and bind no port.
func runMainSignalledAtNoListener(t *testing.T, path, at string, mode []string) (int, []map[string]any) {
	t.Helper()
	return runMainSignalledAtOnPort(t, path, at, 0, mode)
}

func runMainSignalledAtOnPort(t *testing.T, path, at string, httpPort int, mode []string) (int, []map[string]any) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), mainProcessBound)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = withCoverDir(append([]string{
		runMainMarker + "=1",
		"GOIABADA_DB_TYPE=sqlite",
		"GOIABADA_DB_DSN=file:" + path,
		"GOIABADA_AUTHSERVER_LOG_FORMAT=json",
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
		"GOIABADA_ADMIN_EMAIL=admin@example.com",
		"GOIABADA_ADMIN_PASSWORD=a-long-enough-password-for-the-seed",
		"GOIABADA_AUTHSERVER_LISTEN_HOST_HTTP=127.0.0.1",
		"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=" + strconv.Itoa(httpPort),
	}, mode...))
	stderr, err := cmd.StderrPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())

	var records []map[string]any
	signalled := false
	scanner := bufio.NewScanner(stderr)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		var record map[string]any
		if json.Unmarshal(scanner.Bytes(), &record) != nil {
			record = map[string]any{"msg": "(not a record) " + scanner.Text()}
		}
		records = append(records, record)
		if !signalled && record["msg"] == at {
			signalled = true
			require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
		}
	}

	err = cmd.Wait()
	if ctx.Err() != nil {
		t.Fatalf("main did not exit within %s\n%s", mainProcessBound, dump(records))
	}
	require.Truef(t, signalled || at == "", "main never wrote %q\n%s", at, dump(records))

	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, records
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), records
	default:
		t.Fatalf("running main: %v\n%s", err, dump(records))
		return -1, nil
	}
}

const (
	// Non-ephemeral loopback range for child-process ports: below Linux's default
	// ip_local_port_range (32768-60999) and IANA/macOS/Windows ephemeral ranges (49152-65535),
	// and clear of the repository's fixed test ports (19090, 19091, 19190). Concurrent test
	// packages (such as httptest.NewServer) bind port 0 and receive ports only from the kernel's
	// ephemeral range, so choosing ports outside it keeps a port closed here from being handed
	// to another package's test server before the child binds it or while getWhenUp polls /health.
	freePortRangeLow  = 22000
	freePortRangeHigh = 31999
)

var (
	freePortMu          sync.Mutex
	freePortNext        int
	freePortEphemeralLo int
	freePortEphemeralHi int
)

// ephemeralPortRange returns Linux's ip_local_port_range when readable, or 32768..65535 otherwise.
func ephemeralPortRange() (int, int) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 32768, 65535
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return 32768, 65535
	}
	lo, errLo := strconv.Atoi(fields[0])
	hi, errHi := strconv.Atoi(fields[1])
	if errLo != nil || errHi != nil || lo <= 0 || hi < lo {
		return 32768, 65535
	}
	return lo, hi
}

// freePorts is n distinct loopback ports nothing listens on as it returns, chosen outside the
// kernel's ephemeral port range so that concurrent packages' port-0 binds (httptest.NewServer)
// never reuse a port between its release here and the child's bind. All n are held open until
// every one is chosen and only then released, and the in-process cursor advances monotonically so
// no two tests in this binary reuse a port either.
func freePorts(t *testing.T, n int) []int {
	t.Helper()

	freePortMu.Lock()
	defer freePortMu.Unlock()

	span := freePortRangeHigh - freePortRangeLow + 1
	if freePortNext == 0 {
		freePortNext = freePortRangeLow + rand.IntN(span)
		freePortEphemeralLo, freePortEphemeralHi = ephemeralPortRange()
	}

	listeners := make([]net.Listener, 0, n)
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	ports := make([]int, 0, n)

	for tried := 0; len(ports) < n && tried < span; tried++ {
		port := freePortNext
		freePortNext++
		if freePortNext > freePortRangeHigh {
			freePortNext = freePortRangeLow
		}
		if port >= freePortEphemeralLo && port <= freePortEphemeralHi {
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		listeners = append(listeners, l)
		ports = append(ports, port)
	}

	// Fallback if the host's ephemeral range covers the whole non-ephemeral range or every port in
	// it is currently bound.
	for len(ports) < n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

// freePort is one port of freePorts.
func freePort(t *testing.T) int {
	t.Helper()
	return freePorts(t, 1)[0]
}

// countBindableNonEphemeralPorts probes [freePortRangeLow, freePortRangeHigh] outside
// [ephemeralLo, ephemeralHi] directly with net.Listen, holding up to limit distinct loopback
// ports open simultaneously and releasing them before returning.
func countBindableNonEphemeralPorts(ephemeralLo, ephemeralHi, limit int) int {
	listeners := make([]net.Listener, 0, limit)
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()

	for port := freePortRangeLow; port <= freePortRangeHigh && len(listeners) < limit; port++ {
		if port >= ephemeralLo && port <= ephemeralHi {
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		listeners = append(listeners, l)
	}
	return len(listeners)
}

// TestCountBindableNonEphemeralPorts verifies the prerequisite probe used by
// TestFreePorts_AvoidsTheEphemeralRange: it excludes ports inside the ephemeral range, stops at
// limit, and ignores ports that are already bound.
func TestCountBindableNonEphemeralPorts(t *testing.T) {
	assert.Equal(t, 0, countBindableNonEphemeralPorts(freePortRangeLow, freePortRangeHigh, 6))
	assert.LessOrEqual(t, countBindableNonEphemeralPorts(freePortRangeLow+1, 65535, 6), 1)
	assert.LessOrEqual(t, countBindableNonEphemeralPorts(freePortRangeLow+5, 65535, 6), 5)

	if countBindableNonEphemeralPorts(freePortRangeLow+6, 65535, 6) == 6 {
		assert.Equal(t, 2, countBindableNonEphemeralPorts(freePortRangeLow+6, 65535, 2))

		l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(freePortRangeLow)))
		require.NoError(t, err)
		defer func() { _ = l.Close() }()

		assert.Equal(t, 5, countBindableNonEphemeralPorts(freePortRangeLow+6, 65535, 6))
	}
}

// TestFreePorts_AvoidsTheEphemeralRange holds freePorts outside the kernel's ephemeral port range
// so concurrent packages' port-0 listeners cannot claim a port it just released.
func TestFreePorts_AvoidsTheEphemeralRange(t *testing.T) {
	const perCall = 3
	const need = perCall * 2

	ephemeralLo, ephemeralHi := ephemeralPortRange()
	available := countBindableNonEphemeralPorts(ephemeralLo, ephemeralHi, need)
	if available < need {
		t.Skipf("host has only %d of %d bindable non-ephemeral test ports in [%d, %d] outside [%d, %d]",
			available, need, freePortRangeLow, freePortRangeHigh, ephemeralLo, ephemeralHi)
	}

	first := freePorts(t, perCall)
	second := freePorts(t, perCall)
	require.Len(t, first, perCall)
	require.Len(t, second, perCall)

	seen := make(map[int]struct{}, need)
	for _, port := range append(first, second...) {
		assert.Truef(t, port < ephemeralLo || port > ephemeralHi,
			"port %d falls inside the kernel ephemeral range [%d, %d]", port, ephemeralLo, ephemeralHi)
		_, dup := seen[port]
		assert.Falsef(t, dup, "port %d was handed out twice", port)
		seen[port] = struct{}{}
	}
}

// schemaVersion reads the version the SQLite file at path records, and whether it is dirty.
func schemaVersion(t *testing.T, path string) (int, bool, error) {
	t.Helper()
	db, err := sqlitedb.New(context.Background(), "file:"+path, false)
	require.NoError(t, err)
	defer func() { _ = db.DB.Close() }()
	m, err := db.NewMigrator(context.Background(), nil)
	require.NoError(t, err)
	return m.Version(context.Background())
}

func messagesOf(records []map[string]any) []string {
	messages := make([]string, 0, len(records))
	for _, r := range records {
		msg, _ := r["msg"].(string)
		messages = append(messages, msg)
	}
	return messages
}

func recordNamed(records []map[string]any, message string) map[string]any {
	for _, r := range records {
		if r["msg"] == message {
			return r
		}
	}
	return nil
}

func indexOf(messages []string, message string) int {
	for i, m := range messages {
		if m == message {
			return i
		}
	}
	return -1
}

func contains(messages []string, message string) bool { return indexOf(messages, message) >= 0 }

func count(messages []string, message string) int {
	n := 0
	for _, m := range messages {
		if m == message {
			n++
		}
	}
	return n
}

// dump renders the records for a failure message.
func dump(records []map[string]any) string {
	var b strings.Builder
	for _, r := range records {
		line, err := json.Marshal(r)
		if err != nil {
			fmt.Fprintf(&b, "(unable to render the record: %v) %v\n", err, r)
			continue
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// seededDB caches one SQLite database migrated to head and seeded by the real main in single-step
// mode under the default test data key (0xab repeated 32 times) and singleStepEnv. Tests whose
// subject is a restart, a key refusal, a stored setting or a listener copy these bytes into their
// own file instead of re-running migrations, RSA key generation and bcrypt hashing every time.
var seededDB struct {
	mu    sync.RWMutex
	bytes []byte
}

func seededDatabaseBytes(t testing.TB) []byte {
	t.Helper()
	seededDB.mu.RLock()
	data := seededDB.bytes
	seededDB.mu.RUnlock()
	if data != nil {
		return data
	}

	seededDB.mu.Lock()
	defer seededDB.mu.Unlock()
	if seededDB.bytes != nil {
		return seededDB.bytes
	}

	seedPath := filepath.Join(t.TempDir(), "seeded.db")
	sqlitedbtest.WriteMigrated(t, seedPath)

	ctx, cancel := context.WithTimeout(context.Background(), mainProcessBound)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0])
	cmd.Env = withCoverDir(append([]string{
		runMainMarker + "=1",
		"GOIABADA_DB_TYPE=sqlite",
		"GOIABADA_DB_DSN=file:" + seedPath,
		"GOIABADA_AUTHSERVER_LOG_FORMAT=json",
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
		"GOIABADA_ADMIN_EMAIL=admin@example.com",
		"GOIABADA_ADMIN_PASSWORD=a-long-enough-password-for-the-seed",
		"GOIABADA_AUTHSERVER_LISTEN_PORT_HTTP=0",
	}, singleStepEnv...))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	require.NoErrorf(t, ctx.Err(), "seed main did not exit within %s\nstdout: %s\nstderr: %s",
		mainProcessBound, stdout.String(), stderr.String())
	var exitErr *exec.ExitError
	require.ErrorAsf(t, err, &exitErr, "seed main with no listener exits 1\nstderr: %s", stderr.String())
	require.Equalf(t, 1, exitErr.ExitCode(), "stderr: %s", stderr.String())
	require.Contains(t, stderr.String(), "database seeded")
	require.Contains(t, stderr.String(), "no listener is enabled")

	left, statErr := describeFilesLeftBesideTheDatabase(seedPath)
	require.NoError(t, statErr)
	require.Empty(t, left, "seeded database must be checkpointed into one file")

	data, readErr := os.ReadFile(seedPath)
	require.NoError(t, readErr)
	seededDB.bytes = data
	return data
}

// writeSeededDatabase writes an independent copy of the pre-seeded SQLite database to path.
func writeSeededDatabase(t testing.TB, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, seededDatabaseBytes(t), 0o600))
}

func TestWriteSeededDatabase_WritesIndependentCheckpointedCopies(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	first := filepath.Join(dir, "first.db")
	second := filepath.Join(dir, "second.db")
	writeSeededDatabase(t, first)
	writeSeededDatabase(t, second)

	left, err := describeFilesLeftBesideTheDatabase(first)
	require.NoError(t, err)
	assert.Empty(t, left, "a seeded copy is one self-contained file with no WAL beside it")

	ctx := context.Background()
	db1, err := sqlitedb.New(ctx, "file:"+first, false)
	require.NoError(t, err)
	defer func() { _ = db1.DB.Close() }()

	settings1, err := db1.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings1)
	signingKey1, err := db1.GetCurrentSigningKey(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, signingKey1)
	_, err = encryption.DecryptText(signingKey1.PrivateKeyPEM, bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err, "the seeded signing key opens under the default test data key")

	settings1.Issuer = "https://mutated.example.test"
	require.NoError(t, db1.UpdateSettings(ctx, nil, settings1))

	db2, err := sqlitedb.New(ctx, "file:"+second, false)
	require.NoError(t, err)
	defer func() { _ = db2.DB.Close() }()
	settings2, err := db2.GetSettingsByID(ctx, nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings2)
	assert.NotEqual(t, settings1.Issuer, settings2.Issuer, "mutating one seeded copy must not affect another")
}
