package main

// run-tests.sh drops goiabada_data or goiabada_integration through this command, with the
// password the stack generated, and starts the data tier with the data key it generated. A
// container created before #627 carries neither, so the script refuses first, with one line naming
// the variable and the remedy (#501). These run it, with each variable unset in turn, against
// stubs first on PATH, so no database is dropped, no test runs, no listener is killed and no file
// under /tmp is removed. The script's lock and its exit cleanup are held here the same way, with
// the lock moved into the test's own directory so that a real run beside the tests is not met.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/sourceroot"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stackVariables are the four values run-tests.sh takes from the stack's generated .env.
var stackVariables = []string{"GOIABADA_AES_ENCRYPTION_KEY", "MYSQL_ROOT_PASSWORD", "POSTGRES_PASSWORD", "MSSQL_SA_PASSWORD"}

// stubBin writes a directory of stubs: go, gofmt, curl, unparam, golangci-lint and tailwindcss, which
// every tier's work goes through, each leaving a marker in markers named after itself when it runs
// and failing; the housekeeping the script does on its way in and on exit, netstat for the
// listeners it kills and rm for the SQLite files, which does nothing but add a line to markers'
// cleanup file for each call; and mkdir for its log and lock directories and sleep, which do nothing.
func stubBin(t *testing.T, markers string) string {
	t.Helper()
	bin := t.TempDir()
	stubs := map[string]string{
		"netstat": "#!/bin/sh\necho netstat >> \"" + markers + "/cleanup\"\nexit 0\n",
		"rm":      "#!/bin/sh\necho rm >> \"" + markers + "/cleanup\"\nexit 0\n",
		"mkdir":   "#!/bin/sh\nexit 0\n",
		"sleep":   "#!/bin/sh\nexit 0\n",
	}
	for _, tool := range tierTools {
		stubs[tool] = "#!/bin/sh\ntouch \"" + markers + "/" + tool + "\"\nexit 1\n"
	}
	for name, body := range stubs {
		writeStub(t, bin, name, body)
	}
	return bin
}

// writeStub writes an executable shell script named name into bin, replacing any stub there.
func writeStub(t *testing.T, bin, name, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(body), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(bin, name), 0o700))
}

// holderRecord is the record run-tests.sh writes in the lock for the run holding it.
func holderRecord(pid int) string {
	return "pid " + strconv.Itoa(pid) + " (--type integration --db sqlite), started 2026-11-07 10:00:00"
}

// exitedPid is the pid of a process that has run and been reaped.
func exitedPid(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	return cmd.Process.Pid
}

// namedRun is bash on a script of its own named run-tests.sh, so that the process's command line
// names run-tests.sh as a run's does, not yet started.
//
// Nothing these tests start leaves a child of its own running when it ends: a child whose parent
// dies is adopted by the container's PID 1, which in the dev container is sleep infinity and never
// reaps it, so it would stay there as a zombie. The one test that needs such a child reaps it
// itself (run_tests_script_linux_test.go).
func namedRun(t *testing.T, body string) *exec.Cmd {
	t.Helper()
	script := filepath.Join(t.TempDir(), "run-tests.sh")
	require.NoError(t, os.WriteFile(script, []byte(body), 0o600))
	return exec.Command("bash", script)
}

// liveRunPid is the pid of a process named as a run is, alive until the test ends. It waits in
// bash's own read on a pipe this test holds, and ends when the test closes it.
func liveRunPid(t *testing.T) int {
	t.Helper()
	cmd := namedRun(t, "read -r _\n")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// zombieRunPid is the pid of a process named as a run is that has exited and not been reaped, so
// that it is still in /proc, until the test ends.
func zombieRunPid(t *testing.T) int {
	t.Helper()
	cmd := namedRun(t, "exit 0\n")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Wait() })
	stat := filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "stat")
	require.Eventually(t, func() bool {
		content, err := os.ReadFile(stat)
		return err == nil && strings.Contains(string(content), ") Z ")
	}, 10*time.Second, 10*time.Millisecond, "the process did not become a zombie")
	return cmd.Process.Pid
}

// holdLock takes the lock file the way another run holds it, flock(2) on a descriptor of its own,
// from this process, and returns what frees it. The test's end frees it too.
func holdLock(t *testing.T, lock string) (release func()) {
	t.Helper()
	fd, err := syscall.Open(lock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC, 0o600)
	require.NoError(t, err)
	require.NoError(t, syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB))
	var once sync.Once
	release = func() { once.Do(func() { _ = syscall.Close(fd) }) }
	t.Cleanup(release)
	return release
}

// releaseOnRequest frees a held lock once a stub asks for it, by creating requested, and then
// creates released, which the stub waits for. It gives up at the test's end.
func releaseOnRequest(t *testing.T, release func(), requested, released string) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
			if _, err := os.Stat(requested); err == nil {
				release()
				_ = os.WriteFile(released, nil, 0o600)
				return
			}
		}
	}()
}

// requestReleaseStub is a stub body that asks releaseOnRequest to free the lock, by its two files,
// waits until it has, and then runs then.
func requestReleaseStub(requested, released, then string) string {
	return "#!/bin/sh\ntouch '" + requested + "'\nwhile [ ! -e '" + released + "' ]; do :; done\n" + then
}

// tierTools are the commands a tier's work goes through, stubbed to leave a marker and fail.
var tierTools = []string{"go", "gofmt", "curl", "unparam", "golangci-lint", "tailwindcss"}

// toolsRun lists the tier tools that left a marker.
func toolsRun(t *testing.T, markers string) []string {
	t.Helper()
	var ran []string
	for _, tool := range tierTools {
		if _, err := os.Stat(filepath.Join(markers, tool)); err == nil {
			ran = append(ran, tool)
		}
	}
	return ran
}

// cleanupLog is the housekeeping stubs' calls in the order they ran, from markers' cleanup file.
func cleanupLog(t *testing.T, markers string) []string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(markers, "cleanup"))
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	return strings.Fields(string(content))
}

// cleanupCalls is how many times each housekeeping stub ran.
func cleanupCalls(t *testing.T, markers string) map[string]int {
	t.Helper()
	calls := map[string]int{}
	for _, call := range cleanupLog(t, markers) {
		calls[call]++
	}
	return calls
}

// scriptEnv is this process's environment with the stubs first on PATH, the lock moved to lockDir,
// TEST_SQLITE_TMPFS_DIR pointed at an absent path inside lockDir so non-SQLite-tmpfs tests never
// touch the container's real /sqlite-tmp, GITHUB_ACTIONS, TEST_SQLITE_FALLBACK_DIR, TEST_LOG_DIR,
// GOFLAGS and GOCOVERDIR left out, and the stack's four variables left out unless set: each name in
// set is given a value.
func scriptEnv(bin, lockDir string, set ...string) []string {
	env := []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"TEST_STACK_LOCK_DIR=" + lockDir,
		"TEST_SQLITE_TMPFS_DIR=" + filepath.Join(lockDir, "absent-sqlite-tmp"),
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name != "PATH" && name != "GITHUB_ACTIONS" && name != "TEST_STACK_LOCK_DIR" && name != "TEST_SQLITE_TMPFS_DIR" && name != "TEST_SQLITE_FALLBACK_DIR" && name != "TEST_LOG_DIR" && name != "GOFLAGS" && name != "GOCOVERDIR" && !slices.Contains(stackVariables, name) {
			env = append(env, kv)
		}
	}
	for _, name := range set {
		env = append(env, name+"=set-by-the-test")
	}
	return env
}

// withEnv returns env with each KEY=VALUE in overrides replacing any existing entry for KEY.
func withEnv(env []string, overrides ...string) []string {
	overrideKeys := make([]string, 0, len(overrides))
	for _, kv := range overrides {
		k, _, _ := strings.Cut(kv, "=")
		overrideKeys = append(overrideKeys, k)
	}
	out := make([]string, 0, len(env)+len(overrides))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(overrideKeys, k) {
			out = append(out, kv)
		}
	}
	return append(out, overrides...)
}

// authserverDir is src/authserver, where run-tests.sh is and runs from.
func authserverDir(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	require.NoError(t, err)
	root, err := sourceroot.FindSourceRoot(cwd)
	require.NoError(t, err)
	return filepath.Join(root, "authserver")
}

// scriptCommand is run-tests.sh with args, run from dir. It runs in a process group of its own, and
// the end of ctx kills the whole group: killing only bash would leave a command it started, a stub
// that hung, running with the output pipes open, and Wait would block on them past any deadline.
// WaitDelay bounds what is left.
func scriptCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "bash", append([]string{filepath.Join(dir, "run-tests.sh")}, args...)...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// runScriptWithOutput runs authserverDir's run-tests.sh with args from workDir, with heldLock,
// when it is not empty, held by this process as another run would hold it, and returns the exit
// status (including 0), standard output, and standard error. A run that has not ended within a
// minute is killed, with everything it started, and fails the test.
func runScriptWithOutput(t *testing.T, workDir string, env []string, heldLock string, args ...string) (int, string, string) {
	t.Helper()
	if heldLock != "" {
		holdLock(t, heldLock)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := scriptCommand(ctx, authserverDir(t), args...)
	cmd.Dir = workDir
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	require.NoError(t, ctx.Err(), "run-tests.sh %v did not end", args)
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, "run-tests.sh did not exit with a status")
	return exit.ExitCode(), stdout.String(), stderr.String()
}

// runScriptAnyExit runs authserverDir's run-tests.sh with args from workDir, with heldLock, when it
// is not empty, held by this process as another run would hold it, and returns the exit status
// (including 0) and the standard error. A run that has not ended within a minute is killed, with
// everything it started, and fails the test.
func runScriptAnyExit(t *testing.T, workDir string, env []string, heldLock string, args ...string) (int, string) {
	t.Helper()
	status, _, stderr := runScriptWithOutput(t, workDir, env, heldLock, args...)
	return status, stderr
}

// runScriptInDir runs authserverDir's run-tests.sh with args from workDir, requiring a non-zero
// exit status, and returns that exit status and the standard error.
func runScriptInDir(t *testing.T, workDir string, env []string, heldLock string, args ...string) (int, string) {
	t.Helper()
	status, stderr := runScriptAnyExit(t, workDir, env, heldLock, args...)
	require.NotEqual(t, 0, status, "run-tests.sh exited 0 unexpectedly")
	return status, stderr
}

// runScript runs run-tests.sh with args, with heldLock, when it is not empty, held by this process
// as another run would hold it, and returns the exit status and the standard error. A run that has
// not ended within a minute is killed, with everything it started, and fails the test.
func runScript(t *testing.T, env []string, heldLock string, args ...string) (int, string) {
	t.Helper()
	return runScriptInDir(t, authserverDir(t), env, heldLock, args...)
}

// TestRunTests_AMissingStackVariableIsRefusedFirst: with one of the four unset, or set empty,
// run-tests.sh exits 1 naming it and pointing at the README's remedy, before droptestdb or a test
// is run.
func TestRunTests_AMissingStackVariableIsRefusedFirst(t *testing.T) {
	t.Parallel()
	for variable, db := range map[string]string{
		"GOIABADA_AES_ENCRYPTION_KEY": "sqlite",
		"MYSQL_ROOT_PASSWORD":         "mysql",
		"POSTGRES_PASSWORD":           "postgres",
		"MSSQL_SA_PASSWORD":           "mssql",
	} {
		for _, missing := range []string{"unset", "empty"} {
			t.Run(variable+"/"+missing, func(t *testing.T) {
				t.Parallel()
				markers := t.TempDir()
				var others []string
				for _, other := range stackVariables {
					if other != variable {
						others = append(others, other)
					}
				}
				env := scriptEnv(stubBin(t, markers), t.TempDir(), others...)
				if missing == "empty" {
					env = append(env, variable+"=")
				}

				status, stderr := runScript(t, env, "", "--type", "data", "--db", db, "--no-build")

				assert.Equal(t, 1, status)
				assert.Contains(t, stderr, "run-tests.sh: "+variable+" is not set")
				assert.Contains(t, stderr, "src/.devcontainer/README.md")
				assert.Empty(t, toolsRun(t, markers), "a tier's command ran before the refusal")
			})
		}
	}
}

// TestRunTests_AFlagWithoutItsValueIsRefused: --type, --db and --run given last, with no value
// after them, exit 2 naming the flag, before any tier starts.
func TestRunTests_AFlagWithoutItsValueIsRefused(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--type"}, {"-t"}, {"--db"}, {"-d"}, {"--run"}, {"-r"},
		{"--no-build", "--type"}, {"--type", "core", "--run"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := scriptCommand(ctx, authserverDir(t), args...)
			cmd.Env = scriptEnv(stubBin(t, markers), t.TempDir(), stackVariables...)
			out, err := cmd.Output()

			require.NoError(t, ctx.Err(), "run-tests.sh %v did not end", args)
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			assert.Equal(t, 2, exit.ExitCode())
			assert.Contains(t, string(out), args[len(args)-1]+" needs a value.")
			assert.Empty(t, toolsRun(t, markers))
		})
	}
}

// TestRunTests_ASecondStackRunIsRefusedNamingTheFirst: while another run holds the lock, a run of
// the data or the integration tier exits 2 with the holder's record, before it builds, kills a
// listener or removes a file, and leaves the record as it found it. The record names a live process
// named as a run is.
func TestRunTests_ASecondStackRunIsRefusedNamingTheFirst(t *testing.T) {
	t.Parallel()
	record := holderRecord(liveRunPid(t))
	for _, args := range [][]string{
		{"--type", "data", "--db", "sqlite"},
		{"--type", "integration", "--db", "sqlite"},
		{"--type", "all"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			lock := filepath.Join(lockDir, "lock")
			require.NoError(t, os.WriteFile(lock, []byte(record+"\n"), 0o600))

			status, stderr := runScript(t, scriptEnv(stubBin(t, markers), lockDir, stackVariables...), lock, args...)

			assert.Equal(t, 2, status)
			assert.Contains(t, stderr, "another data or integration run is using this container's test server and databases: "+record+".")
			assert.Contains(t, stderr, "the lint, module and setup tiers can run beside it with --no-build")
			assert.Empty(t, toolsRun(t, markers), "a tier's command ran after the refusal")
			assert.Empty(t, cleanupCalls(t, markers), "the refused run freed the first run's ports or files")
			after, err := os.ReadFile(lock)
			require.NoError(t, err)
			assert.Equal(t, record+"\n", string(after))
		})
	}
}

// TestRunTests_ARefusedRunReadsTheRecordUntilItsHolderIsAlive: the holder writes its record just
// after it takes the lock, so a run refused in between finds the file empty or holding the previous
// holder's record. The refused run reads it again until it names a live run; the sleep stub stands
// in for the holder, writing its record during the refused run's first wait. A pid that another
// program has now, or a zombie's, is not a live run, though both are in /proc. A record that never
// names a live run is reported for what it is.
func TestRunTests_ARefusedRunReadsTheRecordUntilItsHolderIsAlive(t *testing.T) {
	t.Parallel()
	live := holderRecord(liveRunPid(t))
	exited := holderRecord(exitedPid(t))
	reused := holderRecord(os.Getpid())
	zombie := holderRecord(zombieRunPid(t))
	for _, tc := range []struct {
		name    string
		found   string
		written string
		want    string
	}{
		{"written while it waits, over an empty file", "", live, live + "."},
		{"written while it waits, over the previous holder's record", exited, live, live + "."},
		{"written while it waits, over a record whose pid another program now has", reused, live, live + "."},
		{"never written", "", "", "its pid is not recorded."},
		{"its holder has exited", exited, "", exited + ", which has exited while commands it started still hold the lock."},
		{"its holder has exited and is not reaped yet", zombie, "", zombie + ", which has exited while commands it started still hold the lock."},
		{"unreadable", "pid not-a-pid (--type data --db mysql)", "", "its pid is not recorded."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			lock := filepath.Join(lockDir, "lock")
			require.NoError(t, os.WriteFile(lock, []byte(tc.found), 0o600))
			bin := stubBin(t, markers)
			if tc.written != "" {
				writeStub(t, bin, "sleep", "#!/bin/sh\nprintf '%s\\n' '"+tc.written+"' > '"+lock+"'\n")
			}

			status, stderr := runScript(t, scriptEnv(bin, lockDir, stackVariables...), lock,
				"--type", "data", "--db", "sqlite", "--no-build")

			assert.Equal(t, 2, status)
			assert.Contains(t, stderr, "another data or integration run is using this container's test server and databases: "+tc.want)
			assert.Empty(t, toolsRun(t, markers))
		})
	}
}

// TestRunTests_ARunWhoseHolderFinishesWhileItWaitsGoesOn: a holder that finishes during the refused
// run's wait for its record frees the lock, and the run takes it and goes on rather than being
// refused. This process holds the lock, and the sleep stub has it freed during the run's first
// wait.
func TestRunTests_ARunWhoseHolderFinishesWhileItWaitsGoesOn(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	lock := filepath.Join(lockDir, "lock")
	release := holdLock(t, lock)
	requested, released := filepath.Join(markers, "requested"), filepath.Join(markers, "released")
	releaseOnRequest(t, release, requested, released)

	bin := stubBin(t, markers)
	writeStub(t, bin, "sleep", requestReleaseStub(requested, released, ""))
	status, stderr := runScript(t, scriptEnv(bin, lockDir, stackVariables...), "",
		"--type", "data", "--db", "sqlite", "--no-build")

	assert.Equal(t, 1, status, "the run did not stop on its stubbed go: %s", stderr)
	assert.NotContains(t, stderr, "another data or integration run")
	assert.Contains(t, toolsRun(t, markers), "go")
	record, err := os.ReadFile(lock)
	require.NoError(t, err)
	assert.Contains(t, string(record), "(--type data --db sqlite), started ")
}

// TestRunTests_ARunTakesALockFreedDuringItsLastRead: after its last read of the record, the tenth,
// the run tries the lock once more, so a holder that finishes during that read leaves the lock to
// it rather than to a refusal that says the holder's commands still hold it. The cat stub stands in
// for the read, and has the lock freed during its tenth call.
func TestRunTests_ARunTakesALockFreedDuringItsLastRead(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	lock := filepath.Join(lockDir, "lock")
	release := holdLock(t, lock)
	requested, released := filepath.Join(markers, "requested"), filepath.Join(markers, "released")
	releaseOnRequest(t, release, requested, released)

	bin := stubBin(t, markers)
	counter := filepath.Join(markers, "reads")
	writeStub(t, bin, "cat", "#!/bin/sh\n"+
		"n=$(( $(/bin/cat '"+counter+"' 2>/dev/null || echo 0) + 1 ))\necho \"$n\" > '"+counter+"'\n"+
		"if [ \"$n\" -eq 10 ]; then\n"+
		strings.TrimPrefix(requestReleaseStub(requested, released, ""), "#!/bin/sh\n")+
		"fi\nexec /bin/cat \"$@\"\n")
	status, stderr := runScript(t, scriptEnv(bin, lockDir, stackVariables...), "",
		"--type", "data", "--db", "sqlite", "--no-build")

	assert.Equal(t, 1, status, "the run did not stop on its stubbed go: %s", stderr)
	assert.NotContains(t, stderr, "another data or integration run")
	assert.Contains(t, toolsRun(t, markers), "go")
}

// TestRunTests_TheOtherTiersNeitherLockNorCleanUp: the lint, module and setup tiers run while
// another run holds the lock, and neither kill a listener nor remove a SQLite file, on the way in
// or on exit. Each stops on its stubbed tool, so the tier is known to have started.
func TestRunTests_TheOtherTiersNeitherLockNorCleanUp(t *testing.T) {
	t.Parallel()
	for tier, tool := range map[string]string{
		"internal":     "go",
		"core":         "go",
		"adminconsole": "go",
		"modules":      "go",
		"setup":        "go",
		"lint":         "gofmt",
	} {
		t.Run(tier, func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			lock := filepath.Join(lockDir, "lock")

			status, stderr := runScript(t, scriptEnv(stubBin(t, markers), lockDir, stackVariables...), lock,
				"--type", tier, "--no-build")

			assert.Equal(t, 1, status, "the run did not stop on its stubbed %s: %s", tool, stderr)
			assert.NotContains(t, stderr, "another data or integration run")
			assert.Contains(t, toolsRun(t, markers), tool)
			assert.Empty(t, cleanupCalls(t, markers), "the run freed the ports or removed the SQLite files")
		})
	}
}

// TestRunTests_AStackRunCleansUpOnExit: a data run frees the ports and removes the SQLite files
// before its tier and again when it exits, here on its stubbed go test's failure, and records
// itself in the lock while it holds it. Each cleanup checks the listeners with netstat and then
// removes the files, so the calls are two runs of netstat, each followed by rm.
func TestRunTests_AStackRunCleansUpOnExit(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()

	status, stderr := runScript(t, scriptEnv(stubBin(t, markers), lockDir, stackVariables...), "",
		"--type", "data", "--db", "sqlite", "--no-build")

	assert.Equal(t, 1, status, stderr)
	assert.Contains(t, toolsRun(t, markers), "go")
	calls := cleanupLog(t, markers)
	require.Equal(t, 2, cleanupCalls(t, markers)["rm"], "the SQLite files are removed before the tier and on exit: %v", calls)
	first := slices.Index(calls, "rm")
	assert.Positive(t, first, "the ports are freed before the tier: %v", calls)
	assert.Contains(t, calls[first+1:len(calls)-1], "netstat", "the ports are freed on exit: %v", calls)
	assert.Equal(t, "rm", calls[len(calls)-1], "the exit cleanup ends with the files: %v", calls)
	record, err := os.ReadFile(filepath.Join(lockDir, "lock"))
	require.NoError(t, err)
	assert.Contains(t, string(record), "(--type data --db sqlite), started ")
}

// sqliteTestTmpMarker is the ownership marker run-tests.sh writes inside its per-test temporary
// parent directory so recursive cleanup never deletes an unrelated pre-existing directory.
const sqliteTestTmpMarker = ".goiabada-sqlite-test-tmp"

// recordingRmStub logs each rm invocation to markers/cleanup (keeping cleanupCalls accurate) and
// writes every argument of each call to markers/rm-calls without removing any file.
func recordingRmStub(markers string) string {
	return "#!/bin/sh\n" +
		"echo rm >> \"" + markers + "/cleanup\"\n" +
		"{\n" +
		"  printf '%s\\n' '---CALL---'\n" +
		"  for arg in \"$@\"; do\n" +
		"    printf '%s\\n' \"$arg\"\n" +
		"  done\n" +
		"} >> \"" + markers + "/rm-calls\"\n" +
		"exit 0\n"
}

// recordingMkdirStub writes every argument of each mkdir call to markers/mkdir-calls. When
// allowedRoot is non-empty and any argument targets a path under allowedRoot, it forwards the call
// to real /bin/mkdir so the runner can create directories inside the test's private fixture; calls
// outside allowedRoot (such as /tmp/goiabada-tests-*) are recorded without touching the filesystem.
func recordingMkdirStub(markers, allowedRoot string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("{\n")
	b.WriteString("  printf '%s\\n' '---CALL---'\n")
	b.WriteString("  for arg in \"$@\"; do\n")
	b.WriteString("    printf '%s\\n' \"$arg\"\n")
	b.WriteString("  done\n")
	b.WriteString("} >> \"" + markers + "/mkdir-calls\"\n")
	if allowedRoot != "" {
		b.WriteString("for arg in \"$@\"; do\n")
		b.WriteString("  case \"$arg\" in\n")
		b.WriteString("    \"" + allowedRoot + "\"|\"" + allowedRoot + "\"/*) exec /bin/mkdir \"$@\" ;;\n")
		b.WriteString("  esac\n")
		b.WriteString("done\n")
	}
	b.WriteString("exit 0\n")
	return b.String()
}

// recordingGoStub records the environment and raw -exec wrapper that run-tests.sh passes to
// `go test` without evaluating the wrapper through a shell. When allowRun is true, `go run` (used
// by droptestdb) exits 0 so the script reaches `go test`. When serverPidFile is non-empty, the stub
// waits for the stub auth server to exit after markers/go appears so bash reaps it before
// run-tests.sh exits.
func recordingGoStub(markers string, allowRun bool, serverPidFile string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	if allowRun {
		b.WriteString("if [ \"$1\" = \"run\" ]; then exit 0; fi\n")
	}
	b.WriteString("touch \"" + markers + "/go\"\n")
	b.WriteString("printf 'GOIABADA_DB_DSN=%s\\nTMPDIR=%s\\nGOTMPDIR=%s\\n' \"$GOIABADA_DB_DSN\" \"$TMPDIR\" \"$GOTMPDIR\" > \"" + markers + "/go-env\"\n")
	b.WriteString("exec_arg=\"\"\n")
	b.WriteString("while [ \"$#\" -gt 0 ]; do\n")
	b.WriteString("  if [ \"$1\" = \"-exec\" ] && [ \"$#\" -ge 2 ]; then\n")
	b.WriteString("    exec_arg=\"$2\"\n")
	b.WriteString("    shift 2\n")
	b.WriteString("    continue\n")
	b.WriteString("  fi\n")
	b.WriteString("  shift\n")
	b.WriteString("done\n")
	b.WriteString("if [ -n \"$exec_arg\" ]; then\n")
	b.WriteString("  printf '%s' \"$exec_arg\" > \"" + markers + "/go-exec\"\n")
	b.WriteString("fi\n")
	if serverPidFile != "" {
		b.WriteString("if [ -f \"" + serverPidFile + "\" ]; then\n")
		b.WriteString("  spid=$(/bin/cat \"" + serverPidFile + "\")\n")
		b.WriteString("  while kill -0 \"$spid\" 2>/dev/null; do /bin/sleep 0.02; done\n")
		b.WriteString("fi\n")
	}
	b.WriteString("exit 1\n")
	return b.String()
}

// runExecWrapperWithGoTest passes execArg directly to the pinned `go test -exec` launcher on a tiny
// disposable Go test package so Go itself parses and executes the wrapper (with no shell eval). It
// returns the TMPDIR, GOTMPDIR, and t.TempDir() path observed inside the executed test binary.
func runExecWrapperWithGoTest(t *testing.T, execArg, buildTmp string) map[string]string {
	t.Helper()
	require.NoError(t, os.MkdirAll(buildTmp, 0o700))

	modDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module execprobe\n\ngo 1.24\n"), 0o600))
	probeSrc := `package execprobe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProbe(t *testing.T) {
	out := os.Getenv("EXEC_PROBE_OUT")
	if out == "" {
		t.Fatal("EXEC_PROBE_OUT not set")
	}
	td := filepath.Clean(t.TempDir())
	body := "TMPDIR=" + os.Getenv("TMPDIR") + "\nGOTMPDIR=" + os.Getenv("GOTMPDIR") + "\nGOCOVERDIR=" + os.Getenv("GOCOVERDIR") + "\nTEST_TEMPDIR=" + td + "\n"
	if err := os.WriteFile(out, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
`
	require.NoError(t, os.WriteFile(filepath.Join(modDir, "probe_test.go"), []byte(probeSrc), 0o600))

	outFile := filepath.Join(t.TempDir(), "probe.env")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-exec", execArg, ".")
	cmd.Dir = modDir
	cmd.Env = withEnv(os.Environ(),
		"TMPDIR="+buildTmp,
		"GOTMPDIR="+buildTmp,
		"EXEC_PROBE_OUT="+outFile,
	)
	output, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "pinned go test -exec %q failed:\n%s", execArg, string(output))
	return parseKeyValues(t, outFile)
}

// parseRecordedCalls splits a markers/*-calls file into one argument slice per invocation.
func parseRecordedCalls(t *testing.T, path string) [][]string {
	t.Helper()
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var calls [][]string
	for _, line := range strings.Split(strings.TrimSuffix(string(content), "\n"), "\n") {
		if line == "---CALL---" {
			calls = append(calls, []string{})
			continue
		}
		if len(calls) > 0 {
			calls[len(calls)-1] = append(calls[len(calls)-1], line)
		}
	}
	return calls
}

// parseKeyValues parses KEY=VALUE lines written by a stub into a map.
func parseKeyValues(t *testing.T, path string) map[string]string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(content), "\n"), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		require.Truef(t, ok, "expected KEY=VALUE line in %s, got %q", path, line)
		out[k] = v
	}
	return out
}

// seedDummySQLiteFiles populates dir with shared SQLite database files and their WAL/SHM sidecars.
// When withOwnedTests is true, it also creates a runner-owned dir/tests tree (with its ownership
// marker and a leftover per-test database) so cleanup tests observe both removal steps.
func seedDummySQLiteFiles(t *testing.T, dir string, withOwnedTests bool) []string {
	t.Helper()
	names := []string{
		"goiabada_data.db",
		"goiabada_data.db-wal",
		"goiabada_data.db-shm",
		"goiabada_integration.db",
		"goiabada_integration.db-wal",
		"goiabada_integration.db-shm",
	}
	paths := make([]string, 0, len(names))
	for _, name := range names {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte("stub"), 0o600))
		paths = append(paths, p)
	}
	if withOwnedTests {
		testsParent := filepath.Join(dir, "tests")
		leftover := filepath.Join(testsParent, "leftover-test-dir")
		require.NoError(t, os.MkdirAll(leftover, 0o700))
		require.NoError(t, os.Chmod(testsParent, 0o777))
		require.NoError(t, os.WriteFile(filepath.Join(testsParent, sqliteTestTmpMarker), nil, 0o666))
		require.NoError(t, os.WriteFile(filepath.Join(leftover, "migration_test.db"), []byte("stub"), 0o600))
	}
	return paths
}

// rmCallHasFlag reports whether an rm invocation includes the single-letter flag (e.g. 'r' or 'f')
// in any short flag argument such as "-rf" or "-f".
func rmCallHasFlag(args []string, flag rune) bool {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") {
			continue
		}
		if strings.ContainsRune(arg[1:], flag) {
			return true
		}
	}
	return false
}

// rmTargets returns the non-flag path arguments of an rm invocation.
func rmTargets(args []string) []string {
	var targets []string
	afterDoubleDash := false
	for _, arg := range args {
		if !afterDoubleDash {
			if arg == "--" {
				afterDoubleDash = true
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
		}
		targets = append(targets, arg)
	}
	return targets
}

// assertSharedAndOwnedRmCalls verifies that recorded rm calls perform non-recursive removal of
// every seeded shared DB/sidecar file and separate recursive removal of the children inside
// testsParent (retaining testsParent and its ownership marker), both before the tier and on exit,
// without touching /tmp/goiabada*.
func assertSharedAndOwnedRmCalls(t *testing.T, rmCalls [][]string, seeded []string, testsParent string) {
	t.Helper()
	var nonRecursiveShared [][]string
	var recursiveOwned [][]string
	for i, call := range rmCalls {
		for _, arg := range rmTargets(call) {
			assert.NotContainsf(t, arg, "/tmp/goiabada", "rm call %d must not touch /tmp: %v", i, call)
		}
		if rmCallHasFlag(call, 'r') {
			recursiveOwned = append(recursiveOwned, call)
		} else {
			nonRecursiveShared = append(nonRecursiveShared, call)
		}
	}
	require.Len(t, nonRecursiveShared, 2, "shared SQLite files must be removed non-recursively before the tier and on exit: %v", rmCalls)
	for i, call := range nonRecursiveShared {
		assert.Truef(t, rmCallHasFlag(call, 'f'), "shared rm call %d must pass -f: %v", i, call)
		targets := rmTargets(call)
		for _, p := range seeded {
			assert.Containsf(t, targets, p, "shared rm call %d must reach DB/sidecar %s", i, p)
		}
		assert.NotContainsf(t, targets, testsParent, "shared rm call %d must not include %s", i, testsParent)
	}
	leftoverChild := filepath.Join(testsParent, "leftover-test-dir")
	markerPath := filepath.Join(testsParent, sqliteTestTmpMarker)
	require.Len(t, recursiveOwned, 2, "children of runner-owned %s must be removed recursively before the tier and on exit: %v", testsParent, rmCalls)
	for i, call := range recursiveOwned {
		assert.Truef(t, rmCallHasFlag(call, 'f'), "recursive rm call %d must pass -f: %v", i, call)
		targets := rmTargets(call)
		assert.Equal(t, []string{leftoverChild}, targets, "recursive rm call %d must target only children inside %s", i, testsParent)
		assert.NotContains(t, targets, testsParent, "recursive rm call %d must retain %s", i, testsParent)
		assert.NotContains(t, targets, markerPath, "recursive rm call %d must retain ownership marker", i)
	}
}

// assertSeededFallbackRmCalls verifies that fallback cleanup runs non-recursively before the tier
// and on exit and covers both shared databases and their WAL/SHM sidecars without touching /tmp.
func assertSeededFallbackRmCalls(t *testing.T, rmCalls [][]string, seeded []string, absentDir string) {
	t.Helper()
	require.Len(t, rmCalls, 2, "fallback cleanup must remove SQLite files before the tier and on exit: %v", rmCalls)
	for i, call := range rmCalls {
		assert.Falsef(t, rmCallHasFlag(call, 'r'), "fallback rm call %d must not be recursive: %v", i, call)
		assert.Truef(t, rmCallHasFlag(call, 'f'), "fallback rm call %d must pass -f: %v", i, call)
		targets := rmTargets(call)
		for _, p := range seeded {
			assert.Containsf(t, targets, p, "fallback rm call %d must reach DB/sidecar %s", i, p)
		}
		for _, arg := range targets {
			assert.NotContains(t, arg, absentDir)
			assert.NotContains(t, arg, "/tmp/goiabada")
		}
	}
}

// TestRunTests_SQLiteDataTierUsesInMemoryDirectoryWhenPresentAndFallsBackWhenAbsent: when the
// in-memory directory exists, the SQLite data tier places both its shared database and the data
// test binary's temporary root there (while leaving go test's own build temporary root untouched),
// creates the per-test parent directory, and cleans up both the shared databases (non-recursively,
// with sidecars) and that runner-owned parent directory before the run and on exit. When the
// directory is absent, both paths fall back to /tmp (overridable via TEST_SQLITE_FALLBACK_DIR for
// isolated sidecar assertions) and Go's inherited environment.
func TestRunTests_SQLiteDataTierUsesInMemoryDirectoryWhenPresentAndFallsBackWhenAbsent(t *testing.T) {
	t.Parallel()
	t.Run("in-memory directory present", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		memDir := t.TempDir()
		buildTmp := filepath.Join(t.TempDir(), "build-tmp")
		seeded := seedDummySQLiteFiles(t, memDir, true)
		testsParent := filepath.Join(memDir, "tests")

		bin := stubBin(t, markers)
		writeStub(t, bin, "rm", recordingRmStub(markers))
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))
		writeStub(t, bin, "go", recordingGoStub(markers, false, ""))

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
			"TEST_SQLITE_TMPFS_DIR="+memDir,
			"TMPDIR="+buildTmp,
			"GOTMPDIR="+buildTmp,
		)

		status, stderr := runScript(t, env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, stderr)
		assert.Contains(t, toolsRun(t, markers), "go")

		goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
		assert.Equal(t, filepath.Join(memDir, "goiabada_data.db"), goEnv["GOIABADA_DB_DSN"],
			"the shared SQLite data database must live in the in-memory directory")
		assert.Equal(t, buildTmp, goEnv["TMPDIR"], "go test's build TMPDIR must stay where it was")
		assert.Equal(t, buildTmp, goEnv["GOTMPDIR"], "go test's build GOTMPDIR must stay where it was")

		execArgBytes, err := os.ReadFile(filepath.Join(markers, "go-exec"))
		require.NoError(t, err, "SQLite data tier must pass -exec when the in-memory directory exists")
		probe := runExecWrapperWithGoTest(t, string(execArgBytes), buildTmp)
		assert.Equal(t, testsParent, probe["TMPDIR"], "the data test binary's TMPDIR must be the in-memory parent directory")
		assert.Equal(t, testsParent, probe["GOTMPDIR"], "the data test binary's GOTMPDIR must be the in-memory parent directory")
		assert.Truef(t, strings.HasPrefix(probe["TEST_TEMPDIR"], testsParent+string(os.PathSeparator)),
			"t.TempDir() must land inside %s, got %q", testsParent, probe["TEST_TEMPDIR"])

		assertSharedAndOwnedRmCalls(t, parseRecordedCalls(t, filepath.Join(markers, "rm-calls")), seeded, testsParent)
	})

	t.Run("in-memory directory absent defaults to /tmp", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		absentDir := filepath.Join(t.TempDir(), "absent-mem-dir")
		buildTmp := filepath.Join(t.TempDir(), "build-tmp")

		bin := stubBin(t, markers)
		writeStub(t, bin, "rm", recordingRmStub(markers))
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, ""))
		writeStub(t, bin, "go", recordingGoStub(markers, false, ""))

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
			"TEST_SQLITE_TMPFS_DIR="+absentDir,
			"TMPDIR="+buildTmp,
			"GOTMPDIR="+buildTmp,
		)

		status, stderr := runScript(t, env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, stderr)
		assert.Contains(t, toolsRun(t, markers), "go")

		goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
		assert.Equal(t, "/tmp/goiabada_data.db", goEnv["GOIABADA_DB_DSN"],
			"when the in-memory directory is absent, the shared SQLite database falls back to /tmp")
		assert.Equal(t, buildTmp, goEnv["TMPDIR"])
		assert.Equal(t, buildTmp, goEnv["GOTMPDIR"])

		_, err := os.Stat(filepath.Join(markers, "go-exec"))
		assert.True(t, os.IsNotExist(err), "go test must not receive -exec when the in-memory directory is absent")

		for _, call := range parseRecordedCalls(t, filepath.Join(markers, "mkdir-calls")) {
			for _, arg := range call {
				assert.NotContains(t, arg, absentDir, "run-tests.sh must not create anything under an absent in-memory directory")
			}
		}

		rmCalls := parseRecordedCalls(t, filepath.Join(markers, "rm-calls"))
		require.Len(t, rmCalls, 2, "cleanup must remove SQLite files before the tier and on exit: %v", rmCalls)
		for i, call := range rmCalls {
			assert.Falsef(t, rmCallHasFlag(call, 'r'), "fallback cleanup must not remove directories recursively: %v", call)
			targets := rmTargets(call)
			require.NotEmpty(t, targets, "rm call %d must target /tmp/goiabada_{data,integration}.db* sidecars: %v", i, call)
			for _, arg := range targets {
				assert.Truef(t, strings.HasPrefix(arg, "/tmp/goiabada"),
					"rm call %d fallback target must be under /tmp/goiabada, got %q", i, arg)
				assert.NotContains(t, arg, absentDir)
			}
		}
	})

	t.Run("in-memory directory absent removes shared DBs and WAL/SHM sidecars", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		absentDir := filepath.Join(t.TempDir(), "absent-mem-dir")
		fallbackDir := t.TempDir()
		buildTmp := filepath.Join(t.TempDir(), "build-tmp")
		seeded := seedDummySQLiteFiles(t, fallbackDir, false)

		bin := stubBin(t, markers)
		writeStub(t, bin, "rm", recordingRmStub(markers))
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, ""))
		writeStub(t, bin, "go", recordingGoStub(markers, false, ""))

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
			"TEST_SQLITE_TMPFS_DIR="+absentDir,
			"TEST_SQLITE_FALLBACK_DIR="+fallbackDir,
			"TMPDIR="+buildTmp,
			"GOTMPDIR="+buildTmp,
		)

		status, stderr := runScript(t, env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, stderr)
		assert.Contains(t, toolsRun(t, markers), "go")

		goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
		assert.Equal(t, filepath.Join(fallbackDir, "goiabada_data.db"), goEnv["GOIABADA_DB_DSN"])
		_, err := os.Stat(filepath.Join(markers, "go-exec"))
		assert.True(t, os.IsNotExist(err), "go test must not receive -exec when the in-memory directory is absent")

		assertSeededFallbackRmCalls(t, parseRecordedCalls(t, filepath.Join(markers, "rm-calls")), seeded, absentDir)
	})
}

// TestRunTests_SQLiteIntegrationTierHandsSharedDatabasePathToServerAndTests: the SQLite integration
// tier hands the shared database path in the in-memory directory (or /tmp when absent) to both the
// auth server under test and the integration tests, without redirecting the test binary's temporary
// root, and cleans up the chosen directory (including WAL/SHM sidecars) before the run and on exit.
func TestRunTests_SQLiteIntegrationTierHandsSharedDatabasePathToServerAndTests(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name           string
		present        bool
		seededFallback bool
	}{
		{"in-memory directory present", true, false},
		{"in-memory directory absent defaults to /tmp", false, false},
		{"in-memory directory absent removes shared DBs and WAL/SHM sidecars", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			workDir := t.TempDir()
			var memDir string
			var fallbackDir string
			var seeded []string
			var wantDSN string
			if tc.present {
				memDir = t.TempDir()
				seeded = seedDummySQLiteFiles(t, memDir, true)
				wantDSN = filepath.Join(memDir, "goiabada_integration.db")
			} else {
				memDir = filepath.Join(t.TempDir(), "absent-mem-dir")
				if tc.seededFallback {
					fallbackDir = t.TempDir()
					seeded = seedDummySQLiteFiles(t, fallbackDir, false)
					wantDSN = filepath.Join(fallbackDir, "goiabada_integration.db")
				} else {
					wantDSN = "/tmp/goiabada_integration.db"
				}
			}

			serverDir := filepath.Join(workDir, "tmp")
			require.NoError(t, os.MkdirAll(serverDir, 0o700))
			serverPidFile := filepath.Join(markers, "server.pid")
			serverDsnFile := filepath.Join(markers, "server.dsn")
			serverReadyFile := filepath.Join(markers, "server.ready")
			writeStub(t, serverDir, "goiabada-authserver", "#!/bin/sh\n"+
				"printf '%s' \"$$\" > \""+serverPidFile+"\"\n"+
				"printf '%s' \"$GOIABADA_DB_DSN\" > \""+serverDsnFile+"\"\n"+
				"touch \""+serverReadyFile+"\"\n"+
				"while [ ! -e \""+markers+"/go\" ]; do /bin/sleep 0.02; done\n"+
				"exit 0\n")

			bin := stubBin(t, markers)
			writeStub(t, bin, "rm", recordingRmStub(markers))
			writeStub(t, bin, "curl", "#!/bin/sh\n"+
				"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
				"printf '200'\nexit 0\n")
			writeStub(t, bin, "go", recordingGoStub(markers, false, serverPidFile))

			overrides := []string{
				"TEST_SQLITE_TMPFS_DIR=" + memDir,
				"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
			}
			if fallbackDir != "" {
				overrides = append(overrides, "TEST_SQLITE_FALLBACK_DIR="+fallbackDir)
			}
			env := withEnv(scriptEnv(bin, lockDir, stackVariables...), overrides...)

			status, stderr := runScriptInDir(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--no-build")

			assert.Equal(t, 1, status, stderr)
			assert.Contains(t, toolsRun(t, markers), "go")

			serverDSN, err := os.ReadFile(serverDsnFile)
			require.NoError(t, err, "the stub auth server did not start and record GOIABADA_DB_DSN")
			assert.Equal(t, wantDSN, string(serverDSN), "the integration auth server must receive the shared SQLite path")

			goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
			assert.Equal(t, wantDSN, goEnv["GOIABADA_DB_DSN"], "the integration tests must receive the shared SQLite path")

			_, err = os.Stat(filepath.Join(markers, "go-exec"))
			assert.True(t, os.IsNotExist(err), "integration tests must not receive -exec")

			rmCalls := parseRecordedCalls(t, filepath.Join(markers, "rm-calls"))
			switch {
			case tc.present:
				assertSharedAndOwnedRmCalls(t, rmCalls, seeded, filepath.Join(memDir, "tests"))
			case tc.seededFallback:
				assertSeededFallbackRmCalls(t, rmCalls, seeded, memDir)
			default:
				require.Len(t, rmCalls, 2, "cleanup must remove SQLite files before the tier and on exit: %v", rmCalls)
				for i, call := range rmCalls {
					assert.Falsef(t, rmCallHasFlag(call, 'r'), "fallback cleanup must not be recursive: %v", call)
					targets := rmTargets(call)
					require.NotEmpty(t, targets)
					for _, arg := range targets {
						assert.Truef(t, strings.HasPrefix(arg, "/tmp/goiabada"),
							"rm call %d fallback target must be under /tmp/goiabada, got %q", i, arg)
					}
				}
			}
		})
	}
}

// TestRunTests_NonSQLiteDataTierLeavesTestBinaryTemporaryRootAlone: on mysql, postgres and mssql,
// the data tier does not redirect the test binary's temporary root into the SQLite in-memory
// directory (which Docker mounts noexec, while postgres/mssql tests execute a built binary inside
// t.TempDir()).
func TestRunTests_NonSQLiteDataTierLeavesTestBinaryTemporaryRootAlone(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	memDir := t.TempDir()
	buildTmp := filepath.Join(t.TempDir(), "build-tmp")

	bin := stubBin(t, markers)
	writeStub(t, bin, "rm", recordingRmStub(markers))
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))
	writeStub(t, bin, "go", recordingGoStub(markers, true, ""))

	env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
		"TEST_SQLITE_TMPFS_DIR="+memDir,
		"TMPDIR="+buildTmp,
		"GOTMPDIR="+buildTmp,
	)

	status, stderr := runScript(t, env, "", "--type", "data", "--db", "postgres", "--no-build")

	assert.Equal(t, 1, status, stderr)
	assert.Contains(t, toolsRun(t, markers), "go")

	goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
	assert.Equal(t, buildTmp, goEnv["TMPDIR"])
	assert.Equal(t, buildTmp, goEnv["GOTMPDIR"])

	_, err := os.Stat(filepath.Join(markers, "go-exec"))
	assert.True(t, os.IsNotExist(err), "non-SQLite data tier must not receive -exec")

	testsParent := filepath.Join(memDir, "tests")
	for _, call := range parseRecordedCalls(t, filepath.Join(markers, "mkdir-calls")) {
		assert.NotContains(t, call, testsParent, "non-SQLite data tier must not create SQLite per-test temp parent")
	}
}

// TestRunTests_SQLiteCleanupRefusesUnownedTestsDirectory: recursive removal only applies to a
// per-test directory the runner itself marked as its own. A pre-existing unrelated directory (or
// symlink) named `tests` under TEST_SQLITE_TMPFS_DIR is refused and its contents survive, while a
// stale directory created by an earlier run is reclaimed.
func TestRunTests_SQLiteCleanupRefusesUnownedTestsDirectory(t *testing.T) {
	t.Parallel()
	t.Run("pre-existing directory without marker survives", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		memDir := t.TempDir()
		unownedDir := filepath.Join(memDir, "tests")
		require.NoError(t, os.MkdirAll(unownedDir, 0o700))
		sentinel := filepath.Join(unownedDir, "keep.txt")
		require.NoError(t, os.WriteFile(sentinel, []byte("do not delete"), 0o600))

		bin := stubBin(t, markers)
		require.NoError(t, os.Remove(filepath.Join(bin, "rm")))
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, "unowned tests directory must fail startup cleanup")
		assert.Contains(t, stderr, sqliteTestTmpMarker)
		assert.Empty(t, toolsRun(t, markers), "go must not run when startup cleanup refuses an unowned directory")
		got, err := os.ReadFile(sentinel)
		require.NoError(t, err, "sentinel inside unowned directory must survive")
		assert.Equal(t, "do not delete", string(got))
	})

	t.Run("symlinked tests directory survives", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		memDir := t.TempDir()
		externalDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(externalDir, sqliteTestTmpMarker), nil, 0o600))
		sentinel := filepath.Join(externalDir, "keep.txt")
		require.NoError(t, os.WriteFile(sentinel, []byte("outside target"), 0o600))
		require.NoError(t, os.Symlink(externalDir, filepath.Join(memDir, "tests")))

		bin := stubBin(t, markers)
		require.NoError(t, os.Remove(filepath.Join(bin, "rm")))
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, "symlinked tests directory must fail startup cleanup")
		assert.Contains(t, stderr, sqliteTestTmpMarker)
		assert.Empty(t, toolsRun(t, markers))
		got, err := os.ReadFile(sentinel)
		require.NoError(t, err, "symlink target sentinel must survive")
		assert.Equal(t, "outside target", string(got))
	})

	t.Run("stale directory created by the runner is reclaimed", func(t *testing.T) {
		t.Parallel()
		memDir := t.TempDir()
		testsParent := filepath.Join(memDir, "tests")

		// Run 1: let run-tests.sh create testsParent with its real ownership marker while stubbing
		// rm so the directory and a stale per-test database survive as if the run was killed.
		markers1 := t.TempDir()
		bin1 := stubBin(t, markers1)
		writeStub(t, bin1, "mkdir", recordingMkdirStub(markers1, memDir))
		leftoverDB := filepath.Join(testsParent, "TestLeftover123", "migration.db")
		writeStub(t, bin1, "go", "#!/bin/sh\n"+
			"touch \""+markers1+"/go\"\n"+
			"/bin/mkdir -p -m 0700 \""+filepath.Dir(leftoverDB)+"\"\n"+
			"printf 'stale' > \""+leftoverDB+"\"\n"+
			"exit 1\n")
		env1 := withEnv(scriptEnv(bin1, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status1, stderr1 := runScriptAnyExit(t, authserverDir(t), env1, "", "--type", "data", "--db", "sqlite", "--no-build")
		require.Equal(t, 1, status1, stderr1)
		require.Contains(t, toolsRun(t, markers1), "go")
		_, err := os.Stat(leftoverDB)
		require.NoError(t, err, "run 1 should leave the stale runner-created database behind")

		// Run 2: run with real rm and verify the stale database is reclaimed before go starts and
		// per-test files and directories are removed on exit while retaining testsParent and its
		// ownership marker.
		markers2 := t.TempDir()
		bin2 := stubBin(t, markers2)
		require.NoError(t, os.Remove(filepath.Join(bin2, "rm")))
		writeStub(t, bin2, "mkdir", recordingMkdirStub(markers2, memDir))
		writeStub(t, bin2, "tee", "#!/bin/sh\ncat >/dev/null\n")
		writeStub(t, bin2, "go", "#!/bin/sh\n"+
			"touch \""+markers2+"/go\"\n"+
			"if [ -e \""+leftoverDB+"\" ]; then echo 'leftover survived startup cleanup' >&2; exit 1; fi\n"+
			"exit 0\n")
		env2 := withEnv(scriptEnv(bin2, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status2, stderr2 := runScriptAnyExit(t, authserverDir(t), env2, "", "--type", "data", "--db", "sqlite", "--no-build")
		assert.Equal(t, 0, status2, stderr2)
		assert.Contains(t, toolsRun(t, markers2), "go")
		_, err = os.Stat(leftoverDB)
		assert.True(t, os.IsNotExist(err), "stale leftover database must be removed")
		entries, err := os.ReadDir(testsParent)
		require.NoError(t, err, "marked %s should be retained after emptying its children", testsParent)
		require.Len(t, entries, 1, "only the ownership marker should remain in %s", testsParent)
		assert.Equal(t, sqliteTestTmpMarker, entries[0].Name())
	})
}

// TestRunTests_SQLiteCleanupReclaimsRootOwnedPrivateDir: Go's t.TempDir creates mode-0700
// subdirectories owned by the user running the test. When a root run is killed and leaves a
// nonempty 0700 subdirectory inside the runner-owned tests parent, the next run as a non-root
// container user (vscode) reclaims it instead of printing Permission denied and exiting 0.
func TestRunTests_SQLiteCleanupReclaimsRootOwnedPrivateDir(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("must run as a non-root user to test reclaiming a root-owned 0700 directory")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skipf("passwordless sudo unavailable: %v", err)
	}

	memDir := t.TempDir()
	require.NoError(t, os.Chmod(memDir, 0o777))
	testsParent := filepath.Join(memDir, "tests")
	require.NoError(t, os.MkdirAll(testsParent, 0o777))
	require.NoError(t, os.Chmod(testsParent, 0o777))
	require.NoError(t, os.WriteFile(filepath.Join(testsParent, sqliteTestTmpMarker), nil, 0o666))

	rootPrivateDir := filepath.Join(testsParent, "TestKilledRootRun0001")
	rootPrivateDB := filepath.Join(rootPrivateDir, "isolated.db")
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "rm", "-rf", "--", rootPrivateDir).Run()
	})
	seedCmd := exec.Command("sudo", "-n", "sh", "-c",
		`mkdir -m 0700 "$1" && printf 'root-leftover' > "$1/isolated.db"`, "_", rootPrivateDir)
	seedOut, err := seedCmd.CombinedOutput()
	require.NoErrorf(t, err, "failed to seed root-owned 0700 directory: %s", string(seedOut))

	// Confirm the current user cannot remove the root-owned 0700 tree directly.
	require.Error(t, os.RemoveAll(rootPrivateDir), "plain RemoveAll by non-root should fail on root-owned nonempty 0700 dir")

	markers := t.TempDir()
	bin := stubBin(t, markers)
	require.NoError(t, os.Remove(filepath.Join(bin, "rm")))
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))
	writeStub(t, bin, "tee", "#!/bin/sh\ncat >/dev/null\n")
	writeStub(t, bin, "go", "#!/bin/sh\n"+
		"touch \""+markers+"/go\"\n"+
		"if [ -e \""+rootPrivateDir+"\" ] || [ -e \""+rootPrivateDB+"\" ]; then echo 'root-owned leftover survived' >&2; exit 1; fi\n"+
		"exit 0\n")

	env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
	status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

	assert.Equal(t, 0, status, stderr)
	assert.Contains(t, toolsRun(t, markers), "go")
	_, err = os.Stat(rootPrivateDir)
	assert.True(t, os.IsNotExist(err), "root-owned private directory must be reclaimed")
	entries, err := os.ReadDir(testsParent)
	require.NoError(t, err, "marked %s should be retained after emptying its children", testsParent)
	require.Len(t, entries, 1, "only the ownership marker should remain in %s", testsParent)
	assert.Equal(t, sqliteTestTmpMarker, entries[0].Name())
}

// TestRunTests_SQLiteCleanupFailureFailsTheRun: startup and exit cleanup failures both propagate
// as non-zero exit statuses rather than being swallowed.
func TestRunTests_SQLiteCleanupFailureFailsTheRun(t *testing.T) {
	t.Parallel()
	t.Run("startup cleanup failure stops before go test", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		memDir := t.TempDir()
		seedDummySQLiteFiles(t, memDir, true)

		bin := stubBin(t, markers)
		writeStub(t, bin, "rm", "#!/bin/sh\necho 'rm: simulated permission denied' >&2\nexit 1\n")
		writeStub(t, bin, "sudo", "#!/bin/sh\necho 'sudo: simulated unavailable' >&2\nexit 1\n")
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))

		env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status)
		assert.Contains(t, stderr, "simulated permission denied")
		assert.Empty(t, toolsRun(t, markers), "go must not run when startup cleanup fails")
	})

	t.Run("exit cleanup failure fails an otherwise passing run", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		memDir := t.TempDir()
		rmCount := filepath.Join(markers, "rm-count")

		bin := stubBin(t, markers)
		writeStub(t, bin, "rm", "#!/bin/sh\n"+
			"n=$(( $(/bin/cat '"+rmCount+"' 2>/dev/null || echo 0) + 1 ))\n"+
			"echo \"$n\" > '"+rmCount+"'\n"+
			"if [ \"$n\" -gt 1 ]; then echo 'rm: simulated exit failure' >&2; exit 1; fi\n"+
			"exit 0\n")
		writeStub(t, bin, "sudo", "#!/bin/sh\nexit 1\n")
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))
		writeStub(t, bin, "tee", "#!/bin/sh\ncat >/dev/null\n")
		writeStub(t, bin, "go", "#!/bin/sh\ntouch \""+markers+"/go\"\nexit 0\n")

		env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, "exit cleanup failure must make an otherwise passing run exit non-zero")
		assert.Contains(t, toolsRun(t, markers), "go")
		assert.Contains(t, stderr, "simulated exit failure")
	})
}

// TestRunTests_SQLiteSharedCleanupIgnoresUnrelatedFallbackFiles: shared SQLite cleanup, including
// its privileged sudo retry, only touches the two known test databases (goiabada_data.db and
// goiabada_integration.db) and their SQLite sidecars (-wal, -shm, -journal). Similarly named
// unrelated files and directories in the fallback directory survive and never reach sudo.
func TestRunTests_SQLiteSharedCleanupIgnoresUnrelatedFallbackFiles(t *testing.T) {
	t.Parallel()
	allowedNames := func(dir string) []string {
		return []string{
			filepath.Join(dir, "goiabada_data.db"),
			filepath.Join(dir, "goiabada_data.db-wal"),
			filepath.Join(dir, "goiabada_data.db-shm"),
			filepath.Join(dir, "goiabada_data.db-journal"),
			filepath.Join(dir, "goiabada_integration.db"),
			filepath.Join(dir, "goiabada_integration.db-wal"),
			filepath.Join(dir, "goiabada_integration.db-shm"),
			filepath.Join(dir, "goiabada_integration.db-journal"),
		}
	}

	t.Run("unrelated files and directory survive and tier starts without sudo", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		absentDir := filepath.Join(t.TempDir(), "absent-mem-dir")
		fallbackDir := t.TempDir()

		owned := allowedNames(fallbackDir)
		for _, p := range owned {
			require.NoError(t, os.WriteFile(p, []byte("owned"), 0o600))
		}
		unrelatedDB := filepath.Join(fallbackDir, "goiabada_other.db")
		require.NoError(t, os.WriteFile(unrelatedDB, []byte("keep other db"), 0o600))
		unrelatedBak := filepath.Join(fallbackDir, "goiabada_data.db.bak")
		require.NoError(t, os.WriteFile(unrelatedBak, []byte("keep backup"), 0o600))
		unrelatedDir := filepath.Join(fallbackDir, "goiabada_notes.db.backup")
		unrelatedNote := filepath.Join(unrelatedDir, "note.txt")
		require.NoError(t, os.MkdirAll(unrelatedDir, 0o700))
		require.NoError(t, os.WriteFile(unrelatedNote, []byte("keep note"), 0o600))

		bin := stubBin(t, markers)
		require.NoError(t, os.Remove(filepath.Join(bin, "rm")))
		writeStub(t, bin, "sudo", "#!/bin/sh\n"+
			"{\n"+
			"  printf '%s\\n' '---CALL---'\n"+
			"  for arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n"+
			"} >> \""+markers+"/sudo-calls\"\n"+
			"exit 1\n")
		writeStub(t, bin, "tee", "#!/bin/sh\ncat >/dev/null\n")
		writeStub(t, bin, "go", "#!/bin/sh\ntouch \""+markers+"/go\"\nexit 0\n")

		env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...),
			"TEST_SQLITE_TMPFS_DIR="+absentDir,
			"TEST_SQLITE_FALLBACK_DIR="+fallbackDir,
		)
		status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 0, status, stderr)
		assert.Contains(t, toolsRun(t, markers), "go")
		assert.Empty(t, parseRecordedCalls(t, filepath.Join(markers, "sudo-calls")), "sudo must not be invoked for unrelated entries")
		for _, p := range owned {
			_, err := os.Stat(p)
			assert.Truef(t, os.IsNotExist(err), "owned shared file %s must be removed", p)
		}
		gotOther, err := os.ReadFile(unrelatedDB)
		require.NoError(t, err, "unrelated database must survive")
		assert.Equal(t, "keep other db", string(gotOther))
		gotBak, err := os.ReadFile(unrelatedBak)
		require.NoError(t, err, "unrelated backup file must survive")
		assert.Equal(t, "keep backup", string(gotBak))
		gotNote, err := os.ReadFile(unrelatedNote)
		require.NoError(t, err, "unrelated directory must survive")
		assert.Equal(t, "keep note", string(gotNote))
	})

	t.Run("privileged retry never passes unrelated entries to sudo", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		absentDir := filepath.Join(t.TempDir(), "absent-mem-dir")
		fallbackDir := t.TempDir()

		ownedDB := filepath.Join(fallbackDir, "goiabada_data.db")
		ownedWal := filepath.Join(fallbackDir, "goiabada_data.db-wal")
		require.NoError(t, os.WriteFile(ownedDB, []byte("owned"), 0o600))
		require.NoError(t, os.WriteFile(ownedWal, []byte("owned-wal"), 0o600))
		unrelatedDB := filepath.Join(fallbackDir, "goiabada_other.db")
		require.NoError(t, os.WriteFile(unrelatedDB, []byte("keep other db"), 0o600))
		unrelatedBak := filepath.Join(fallbackDir, "goiabada_data.db.bak")
		require.NoError(t, os.WriteFile(unrelatedBak, []byte("keep backup"), 0o600))
		unrelatedDir := filepath.Join(fallbackDir, "goiabada_notes.db.backup")
		unrelatedNote := filepath.Join(unrelatedDir, "note.txt")
		require.NoError(t, os.MkdirAll(unrelatedDir, 0o700))
		require.NoError(t, os.WriteFile(unrelatedNote, []byte("keep note"), 0o600))

		bin := stubBin(t, markers)
		writeStub(t, bin, "id", "#!/bin/sh\necho 1000\n")
		writeStub(t, bin, "rm", "#!/bin/sh\necho 'rm: simulated permission denied' >&2\nexit 1\n")
		writeStub(t, bin, "sudo", "#!/bin/sh\n"+
			"{\n"+
			"  printf '%s\\n' '---CALL---'\n"+
			"  for arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n"+
			"} >> \""+markers+"/sudo-calls\"\n"+
			"shift 2\n"+
			"exec /bin/rm \"$@\"\n")
		writeStub(t, bin, "tee", "#!/bin/sh\ncat >/dev/null\n")
		writeStub(t, bin, "go", "#!/bin/sh\ntouch \""+markers+"/go\"\nexit 0\n")

		env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...),
			"TEST_SQLITE_TMPFS_DIR="+absentDir,
			"TEST_SQLITE_FALLBACK_DIR="+fallbackDir,
		)
		status, stderr := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 0, status, stderr)
		assert.Contains(t, toolsRun(t, markers), "go")

		sudoCalls := parseRecordedCalls(t, filepath.Join(markers, "sudo-calls"))
		require.Len(t, sudoCalls, 2, "privileged retry should run before the tier and on exit: %v", sudoCalls)
		allowed := allowedNames(fallbackDir)
		for i, call := range sudoCalls {
			require.GreaterOrEqual(t, len(call), 3, "sudo call %d unexpected args: %v", i, call)
			assert.Equal(t, []string{"-n", "rm"}, call[:2])
			targets := rmTargets(call[2:])
			require.NotEmpty(t, targets)
			for _, target := range targets {
				assert.Containsf(t, allowed, target, "sudo call %d must only target known shared files, got %q", i, target)
			}
		}

		_, err := os.Stat(ownedDB)
		assert.True(t, os.IsNotExist(err), "owned DB must be removed by privileged retry")
		_, err = os.Stat(ownedWal)
		assert.True(t, os.IsNotExist(err), "owned WAL must be removed by privileged retry")
		gotOther, err := os.ReadFile(unrelatedDB)
		require.NoError(t, err, "unrelated database must survive privileged retry")
		assert.Equal(t, "keep other db", string(gotOther))
		gotBak, err := os.ReadFile(unrelatedBak)
		require.NoError(t, err, "unrelated backup must survive privileged retry")
		assert.Equal(t, "keep backup", string(gotBak))
		gotNote, err := os.ReadFile(unrelatedNote)
		require.NoError(t, err, "unrelated directory must survive privileged retry")
		assert.Equal(t, "keep note", string(gotNote))
	})
}

// TestRunTests_SQLiteCleanupRecoversAfterPartialRemoval: when cleanup of the runner-owned
// per-test directory is interrupted partway (in either the plain or privileged removal branch),
// the ownership marker remains valid so a subsequent retry reclaims the leftover databases while
// unowned directories are still refused.
func TestRunTests_SQLiteCleanupRecoversAfterPartialRemoval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		privileged bool
	}{
		{"plain removal interrupted partway", false},
		{"privileged removal interrupted partway", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			memDir := t.TempDir()
			testsParent := filepath.Join(memDir, "tests")
			markerPath := filepath.Join(testsParent, sqliteTestTmpMarker)
			dirA := filepath.Join(testsParent, "TestPartialA")
			dirB := filepath.Join(testsParent, "TestPartialB")
			dbA := filepath.Join(dirA, "a.db")
			dbB := filepath.Join(dirB, "b.db")
			require.NoError(t, os.MkdirAll(dirA, 0o700))
			require.NoError(t, os.MkdirAll(dirB, 0o700))
			require.NoError(t, os.WriteFile(markerPath, nil, 0o666))
			require.NoError(t, os.WriteFile(dbA, []byte("a"), 0o600))
			require.NoError(t, os.WriteFile(dbB, []byte("b"), 0o600))

			// Run 1: partial cleanup fails partway.
			markers1 := t.TempDir()
			// Partial-removal helper script: records recursive calls, unlinks the ownership marker
			// if asked to delete testsParent itself, otherwise removes only dirA (leaving dirB/b.db
			// stranded even when the EXIT trap retries during the failing run), and exits 1.
			partialRmBody := "#!/bin/sh\n" +
				"is_recursive=false\n" +
				"after_dd=false\n" +
				"targets_tests_parent=false\n" +
				"for arg in \"$@\"; do\n" +
				"  if [ \"$after_dd\" = false ]; then\n" +
				"    if [ \"$arg\" = \"--\" ]; then after_dd=true; continue; fi\n" +
				"    case \"$arg\" in\n" +
				"      -*r*) is_recursive=true; continue ;;\n" +
				"      -*) continue ;;\n" +
				"    esac\n" +
				"  fi\n" +
				"  if [ \"$arg\" = \"" + testsParent + "\" ]; then targets_tests_parent=true; fi\n" +
				"done\n" +
				"if [ \"$is_recursive\" = false ]; then\n" +
				"  exec /bin/rm \"$@\"\n" +
				"fi\n" +
				"{\n" +
				"  printf '%s\\n' '---CALL---'\n" +
				"  for arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n" +
				"} >> \"" + markers1 + "/recursive-rm-calls\"\n" +
				"if [ \"$targets_tests_parent\" = true ]; then\n" +
				"  /bin/rm -f -- \"" + markerPath + "\"\n" +
				"else\n" +
				"  /bin/rm -rf -- \"" + dirA + "\"\n" +
				"fi\n" +
				"echo 'rm: simulated partial failure' >&2\n" +
				"exit 1\n"

			bin1 := stubBin(t, markers1)
			writeStub(t, bin1, "mkdir", recordingMkdirStub(markers1, memDir))
			if tc.privileged {
				require.NoError(t, os.Remove(filepath.Join(bin1, "rm")))
				writeStub(t, bin1, "id", "#!/bin/sh\necho 1000\n")
				writeStub(t, bin1, "find", "#!/bin/sh\necho '"+dirA+"'\n")
				writeStub(t, bin1, "sudo", "#!/bin/sh\nshift 2\n"+strings.TrimPrefix(partialRmBody, "#!/bin/sh\n"))
			} else {
				writeStub(t, bin1, "rm", partialRmBody)
				writeStub(t, bin1, "sudo", "#!/bin/sh\nexit 1\n")
			}

			env1 := withEnv(scriptEnv(bin1, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
			status1, _ := runScriptAnyExit(t, authserverDir(t), env1, "", "--type", "data", "--db", "sqlite", "--no-build")
			assert.Equal(t, 1, status1, "partial cleanup must fail run 1")
			assert.Empty(t, toolsRun(t, markers1), "go must not run after failed startup cleanup")
			recursiveCalls := parseRecordedCalls(t, filepath.Join(markers1, "recursive-rm-calls"))
			require.NotEmpty(t, recursiveCalls, "run 1 should have attempted recursive cleanup")
			for i, call := range recursiveCalls {
				targets := rmTargets(call)
				assert.NotContainsf(t, targets, testsParent, "recursive call %d must never target %s itself", i, testsParent)
				assert.NotContainsf(t, targets, markerPath, "recursive call %d must never target the ownership marker", i)
			}
			_, err := os.Stat(dirA)
			assert.True(t, os.IsNotExist(err), "partial cleanup should have deleted the first child before failing")
			_, err = os.Stat(dbB)
			require.NoError(t, err, "partial cleanup should leave remaining database behind")
			_, err = os.Stat(markerPath)
			require.NoError(t, err, "ownership marker must remain valid across partial cleanup")

			// Run 2: retry with real rm reclaims the remaining database and succeeds.
			markers2 := t.TempDir()
			bin2 := stubBin(t, markers2)
			require.NoError(t, os.Remove(filepath.Join(bin2, "rm")))
			writeStub(t, bin2, "mkdir", recordingMkdirStub(markers2, memDir))
			writeStub(t, bin2, "tee", "#!/bin/sh\ncat >/dev/null\n")
			writeStub(t, bin2, "go", "#!/bin/sh\n"+
				"touch \""+markers2+"/go\"\n"+
				"if [ -e \""+dbB+"\" ]; then echo 'remaining db survived retry' >&2; exit 1; fi\n"+
				"exit 0\n")

			env2 := withEnv(scriptEnv(bin2, t.TempDir(), stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
			status2, stderr2 := runScriptAnyExit(t, authserverDir(t), env2, "", "--type", "data", "--db", "sqlite", "--no-build")
			assert.Equal(t, 0, status2, "retry after partial cleanup must succeed: %s", stderr2)
			assert.Contains(t, toolsRun(t, markers2), "go")
			_, err = os.Stat(dbB)
			assert.True(t, os.IsNotExist(err), "retry must reclaim remaining database")
			entries, err := os.ReadDir(testsParent)
			require.NoError(t, err, "marked tests parent should be retained")
			require.Len(t, entries, 1, "only the ownership marker should remain in %s", testsParent)
			assert.Equal(t, sqliteTestTmpMarker, entries[0].Name())
		})
	}
}

// TestRunTests_SQLitePrepareStagingPreservesPreExistingDirectory: preparing the per-test temporary
// parent allocates a unique staging directory via mktemp -d and never removes a pre-existing
// staging path on collision or allocation failure.
func TestRunTests_SQLitePrepareStagingPreservesPreExistingDirectory(t *testing.T) {
	t.Parallel()
	t.Run("pre-existing PID-named staging directory with sentinel survives", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		memDir := t.TempDir()

		bin := stubBin(t, markers)
		require.NoError(t, os.Remove(filepath.Join(bin, "rm")))
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))
		writeStub(t, bin, "tee", "#!/bin/sh\ncat >/dev/null\n")
		writeStub(t, bin, "go", "#!/bin/sh\ntouch \""+markers+"/go\"\nexit 0\n")

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		scriptPath := filepath.Join(authserverDir(t), "run-tests.sh")
		preExistingPathFile := filepath.Join(markers, "preexisting-path")

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		// Create $memDir/tests.init.$$ with a sentinel before exec'ing run-tests.sh under the
		// exact same PID so a PID-named staging path collides with it.
		cmd := exec.CommandContext(ctx, "bash", "-c",
			`p="$1/tests.init.$$"; /bin/mkdir -p "$p" && printf 'keep-me' > "$p/sentinel" && printf '%s' "$p" > "$3"; exec bash "$2" --type data --db sqlite --no-build`,
			"_", memDir, scriptPath, preExistingPathFile)
		cmd.Dir = authserverDir(t)
		cmd.Env = env
		var stderr strings.Builder
		cmd.Stderr = &stderr
		err := cmd.Run()
		require.NoError(t, ctx.Err())
		assert.NoErrorf(t, err, "run-tests.sh must allocate a unique staging dir without colliding: %s", stderr.String())
		assert.Contains(t, toolsRun(t, markers), "go")

		preExistingBytes, readErr := os.ReadFile(preExistingPathFile)
		require.NoError(t, readErr)
		gotSentinel, sentinelErr := os.ReadFile(filepath.Join(string(preExistingBytes), "sentinel"))
		require.NoError(t, sentinelErr, "pre-existing colliding staging directory sentinel must survive")
		assert.Equal(t, "keep-me", string(gotSentinel))
	})

	t.Run("failed mktemp allocation returns without deleting pre-existing path", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		memDir := t.TempDir()
		preExisting := filepath.Join(memDir, "tests.init.preexisting")
		sentinel := filepath.Join(preExisting, "sentinel")
		require.NoError(t, os.MkdirAll(preExisting, 0o700))
		require.NoError(t, os.WriteFile(sentinel, []byte("do not delete"), 0o600))

		bin := stubBin(t, markers)
		writeStub(t, bin, "rm", "#!/bin/sh\n"+
			"{\n"+
			"  printf '%s\\n' '---CALL---'\n"+
			"  for arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n"+
			"} >> \""+markers+"/rm-calls\"\n"+
			"exec /bin/rm \"$@\"\n")
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, memDir))
		writeStub(t, bin, "mktemp", "#!/bin/sh\nprintf '%s\\n' \""+preExisting+"\"\nexit 1\n")

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...), "TEST_SQLITE_TMPFS_DIR="+memDir)
		status, _ := runScriptAnyExit(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build")

		assert.Equal(t, 1, status, "failed staging allocation must fail before go test")
		assert.Empty(t, toolsRun(t, markers), "go must not run when staging allocation fails")
		got, err := os.ReadFile(sentinel)
		require.NoError(t, err, "pre-existing sentinel must survive failed allocation")
		assert.Equal(t, "do not delete", string(got))
		for i, call := range parseRecordedCalls(t, filepath.Join(markers, "rm-calls")) {
			assert.NotContainsf(t, rmTargets(call), preExisting, "rm call %d must not target uncreated staging path: %v", i, call)
		}
	})
}

// TestRunTests_IntegrationStartupDoesNotPrintCredentials: integration startup keeps its progress
// messages and reaches readiness without printing stack credentials or GH_TOKEN to stdout or
// stderr. Runs against MySQL with a stubbed reset so GOIABADA_DB_PASSWORD is populated with a
// nonempty credential value when the server starts. Builds an explicit, minimal subprocess
// environment instead of inheriting os.Environ so a failing diagnostic never exposes unrelated
// caller or CI credentials.
func TestRunTests_IntegrationStartupDoesNotPrintCredentials(t *testing.T) {
	t.Setenv("GOIABADA_TEST_UNRELATED_CREDENTIAL", "synthetic-unrelated-caller-credential-marker")

	markers := t.TempDir()
	lockDir := t.TempDir()
	workDir := t.TempDir()

	serverDir := filepath.Join(workDir, "tmp")
	require.NoError(t, os.MkdirAll(serverDir, 0o700))
	serverPidFile := filepath.Join(markers, "server.pid")
	serverReadyFile := filepath.Join(markers, "server.ready")
	serverDBPasswordFile := filepath.Join(markers, "server.db-password")
	serverUnrelatedFile := filepath.Join(markers, "server.unrelated")
	writeStub(t, serverDir, "goiabada-authserver", "#!/bin/sh\n"+
		"printf '%s' \"$$\" > \""+serverPidFile+"\"\n"+
		"printf '%s' \"$GOIABADA_DB_PASSWORD\" > \""+serverDBPasswordFile+"\"\n"+
		"printf '%s' \"$GOIABADA_TEST_UNRELATED_CREDENTIAL\" > \""+serverUnrelatedFile+"\"\n"+
		"touch \""+serverReadyFile+"\"\n"+
		"while [ ! -e \""+markers+"/go\" ]; do /bin/sleep 0.02; done\n"+
		"exit 0\n")

	bin := stubBin(t, markers)
	writeStub(t, bin, "curl", "#!/bin/sh\n"+
		"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
		"printf '200'\nexit 0\n")
	writeStub(t, bin, "tee", "#!/bin/sh\ncat\n")
	writeStub(t, bin, "go", "#!/bin/sh\n"+
		"if [ \"$1\" = \"run\" ]; then\n"+
		"  touch \""+markers+"/droptestdb\"\n"+
		"  exit 0\n"+
		"fi\n"+
		"touch \""+markers+"/go\"\n"+
		"if [ -f \""+serverPidFile+"\" ]; then\n"+
		"  spid=$(/bin/cat \""+serverPidFile+"\")\n"+
		"  while kill -0 \"$spid\" 2>/dev/null; do /bin/sleep 0.02; done\n"+
		"fi\n"+
		"exit 0\n")

	const mysqlRootPasswordMarker = "synthetic-mysql-root-password-marker-4"
	credentialMarkers := []struct {
		name  string
		value string
	}{
		{name: "GH_TOKEN", value: "synthetic-gh-token-marker-1"},
		{name: "GOIABADA_AES_ENCRYPTION_KEY", value: "synthetic-aes-key-marker-2"},
		{name: "GOIABADA_DB_PASSWORD", value: "synthetic-inherited-db-password-marker-3"},
		{name: "MYSQL_ROOT_PASSWORD", value: mysqlRootPasswordMarker},
		{name: "POSTGRES_PASSWORD", value: "synthetic-postgres-password-marker-5"},
		{name: "MSSQL_SA_PASSWORD", value: "synthetic-mssql-sa-password-marker-6"},
	}
	env := []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"TEST_STACK_LOCK_DIR=" + lockDir,
		"TEST_SQLITE_TMPFS_DIR=" + filepath.Join(lockDir, "absent-sqlite-tmp"),
		"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
	}
	for _, marker := range credentialMarkers {
		env = append(env, marker.name+"="+marker.value)
	}

	status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "mysql", "--no-build")

	assert.Equal(t, 0, status, stderr)
	assert.Contains(t, toolsRun(t, markers), "go")
	_, err := os.Stat(filepath.Join(markers, "droptestdb"))
	require.NoError(t, err, "stubbed droptestdb reset should have run before server startup")

	serverDBPassword, err := os.ReadFile(serverDBPasswordFile)
	require.NoError(t, err, "stub auth server should have started and recorded GOIABADA_DB_PASSWORD")
	assert.Equal(t, mysqlRootPasswordMarker, string(serverDBPassword),
		"integration auth server must start with a nonempty effective GOIABADA_DB_PASSWORD")

	serverUnrelated, err := os.ReadFile(serverUnrelatedFile)
	require.NoError(t, err, "stub auth server should have recorded GOIABADA_TEST_UNRELATED_CREDENTIAL")
	assert.Empty(t, string(serverUnrelated),
		"subprocess must not inherit unrelated caller environment variables")

	assert.Contains(t, stdout, "Started server with PID:")
	assert.Contains(t, stdout, "Waiting for the server to start...")
	assert.Contains(t, stdout, "Server is up and running")

	for _, marker := range credentialMarkers {
		assert.NotContainsf(t, stdout, marker.value, "stdout must not leak %s", marker.name)
		assert.NotContainsf(t, stderr, marker.value, "stderr must not leak %s", marker.name)
	}
}

// nonEmptyLines returns the non-empty lines of s.
func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// TestRunTests_CoverRefusals: --cover is refused in one line with exit 2, before taking the stack
// lock, building or running any tool, when combined with --race, with --shard, with --type lint, or
// with --no-build for a run that starts the integration server (integration or all).
func TestRunTests_CoverRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "with --race",
			args: []string{"--type", "modules", "--race", "--cover"},
			want: []string{"--cover", "--race"},
		},
		{
			name: "with --shard on data",
			args: []string{"--type", "data", "--db", "sqlite", "--shard", "1/2", "--cover"},
			want: []string{"--cover", "--shard"},
		},
		{
			name: "with --shard on integration",
			args: []string{"--type", "integration", "--db", "sqlite", "--shard", "1/2", "--cover"},
			want: []string{"--cover", "--shard"},
		},
		{
			name: "with --type lint",
			args: []string{"--type", "lint", "--cover"},
			want: []string{"--cover", "lint"},
		},
		{
			name: "with --no-build on integration",
			args: []string{"--type", "integration", "--db", "sqlite", "--no-build", "--cover"},
			want: []string{"--cover", "--no-build"},
		},
		{
			name: "with --no-build on all",
			args: []string{"--type", "all", "--no-build", "--cover"},
			want: []string{"--cover", "--no-build"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			lock := filepath.Join(lockDir, "lock")
			require.NoError(t, os.WriteFile(lock, []byte(holderRecord(liveRunPid(t))+"\n"), 0o600))

			// Hold the lock too: a refusal must happen in argument validation before taking the
			// lock, never turning into a lock-held message.
			status, stdout, stderr := runScriptWithOutput(t, authserverDir(t),
				scriptEnv(stubBin(t, markers), lockDir, stackVariables...), lock, tc.args...)

			assert.Equal(t, 2, status, "stdout=%q stderr=%q", stdout, stderr)
			assert.Empty(t, stderr, "argument refusal should be a single line on stdout")
			lines := nonEmptyLines(stdout)
			require.Len(t, lines, 1, "expected a one-line refusal, got %q", stdout)
			for _, sub := range tc.want {
				assert.Contains(t, lines[0], sub)
			}
			assert.Empty(t, toolsRun(t, markers), "no tool may run after a refusal")
			assert.Empty(t, cleanupCalls(t, markers), "no cleanup may run after a refusal")
		})
	}
}

// TestRunTests_CoverWithNoBuildAcceptedForUnitAndData: --cover with --no-build is accepted for every
// unit tier and for the data tier (reaching go test with coverage settings rather than exiting 2).
func TestRunTests_CoverWithNoBuildAcceptedForUnitAndData(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"internal", []string{"--type", "internal", "--no-build", "--cover"}},
		{"core", []string{"--type", "core", "--no-build", "--cover"}},
		{"adminconsole", []string{"--type", "adminconsole", "--no-build", "--cover"}},
		{"setup", []string{"--type", "setup", "--no-build", "--cover"}},
		{"modules", []string{"--type", "modules", "--no-build", "--cover"}},
		{"data sqlite", []string{"--type", "data", "--db", "sqlite", "--no-build", "--cover"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			logDir := filepath.Join(t.TempDir(), "logs")
			bin := stubBin(t, markers)
			writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
			writeStub(t, bin, "go", "#!/bin/sh\n"+
				"touch \""+markers+"/go\"\n"+
				"printf 'GOFLAGS=%s\\n' \"$GOFLAGS\" > \""+markers+"/go-env\"\n"+
				"printf '%s\\n' \"$@\" > \""+markers+"/go-args\"\n"+
				"exit 1\n")

			env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_LOG_DIR="+logDir)
			status, stdout, stderr := runScriptWithOutput(t, authserverDir(t), env, "", tc.args...)

			assert.Equal(t, 1, status, "expected run to reach stubbed go test; stdout=%q stderr=%q", stdout, stderr)
			assert.Contains(t, toolsRun(t, markers), "go")
			goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
			assert.Contains(t, goEnv["GOFLAGS"], "-cover", "GOFLAGS must carry -cover for programs tests start")
			assert.Contains(t, goEnv["GOFLAGS"], "-coverpkg=", "GOFLAGS must carry -coverpkg= for cross-package coverage")
			goArgs, err := os.ReadFile(filepath.Join(markers, "go-args"))
			require.NoError(t, err)
			assert.Contains(t, string(goArgs), "-test.gocoverdir=", "go test must write binary covdata into the log dir")
		})
	}
}

// TestRunTests_WithoutCoverStartsOrdinaryServerAndKillsOnStop: without --cover, the integration tier
// starts ./tmp/goiabada-authserver (never ./tmp/goiabada-authserver-cover), leaves GOFLAGS without
// coverage settings, keeps the server alive through the test leg, and stops it through the ordinary
// port-kill path (SIGKILL rather than SIGTERM).
func TestRunTests_WithoutCoverStartsOrdinaryServerAndKillsOnStop(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	workDir := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "logs")

	serverDir := filepath.Join(workDir, "tmp")
	require.NoError(t, os.MkdirAll(serverDir, 0o700))
	serverReadyFile := filepath.Join(markers, "server.ready")
	serverPidFile := filepath.Join(markers, "server.pid")
	serverAliveDuringGoFile := filepath.Join(markers, "server.alive-during-go")
	serverTermFile := filepath.Join(markers, "server.term")
	serverTimedOutFile := filepath.Join(markers, "server.timed-out")
	ordinaryStarted := filepath.Join(markers, "ordinary.started")
	coverStarted := filepath.Join(markers, "cover.started")

	// Stay alive through the test leg with a bounded lifetime (10s) and closed stdio so a missing
	// kill causes run-tests.sh to return promptly while the server PID is still alive.
	writeStub(t, serverDir, "goiabada-authserver", "#!/bin/sh\n"+
		"exec >/dev/null 2>&1\n"+
		"printf '%s' \"$$\" > \""+serverPidFile+"\"\n"+
		"touch \""+ordinaryStarted+"\"\n"+
		"trap 'printf TERM > \""+serverTermFile+"\"; exit 0' TERM\n"+
		"touch \""+serverReadyFile+"\"\n"+
		"i=0\n"+
		"while [ \"$i\" -lt 200 ]; do\n"+
		"  /bin/sleep 0.05\n"+
		"  i=$((i + 1))\n"+
		"done\n"+
		"touch \""+serverTimedOutFile+"\"\n"+
		"exit 0\n")
	writeStub(t, serverDir, "goiabada-authserver-cover", "#!/bin/sh\n"+
		"touch \""+coverStarted+"\"\n"+
		"exit 1\n")

	t.Cleanup(func() {
		b, err := os.ReadFile(serverPidFile)
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err == nil && pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})

	bin := stubBin(t, markers)
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
	writeStub(t, bin, "curl", "#!/bin/sh\n"+
		"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
		"printf '200'\nexit 0\n")
	writeStub(t, bin, "go", "#!/bin/sh\n"+
		"touch \""+markers+"/go\"\n"+
		"printf 'GOFLAGS=%s\\n' \"$GOFLAGS\" > \""+markers+"/go-env\"\n"+
		"printf '%s\\n' \"$@\" > \""+markers+"/go-args\"\n"+
		"if [ -f \""+serverPidFile+"\" ]; then\n"+
		"  spid=$(/bin/cat \""+serverPidFile+"\")\n"+
		"  if kill -0 \"$spid\" 2>/dev/null; then\n"+
		"    touch \""+serverAliveDuringGoFile+"\"\n"+
		"  fi\n"+
		"fi\n"+
		"exit 0\n")
	writeStub(t, bin, "netstat", "#!/bin/sh\n"+
		"echo netstat >> \""+markers+"/cleanup\"\n"+
		"if [ -f \""+serverPidFile+"\" ]; then\n"+
		"  spid=$(/bin/cat \""+serverPidFile+"\")\n"+
		"  if kill -0 \"$spid\" 2>/dev/null; then\n"+
		"    printf 'tcp 0 0 0.0.0.0:19090 0.0.0.0:* LISTEN %s/goiabada-authserver\\n' \"$spid\"\n"+
		"  fi\n"+
		"fi\n"+
		"exit 0\n")

	env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
		"TEST_LOG_DIR="+logDir,
		"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
	)
	status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--no-build")

	assert.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)
	_, err := os.Stat(ordinaryStarted)
	require.NoError(t, err, "ordinary ./tmp/goiabada-authserver must start without --cover")
	_, err = os.Stat(coverStarted)
	assert.True(t, os.IsNotExist(err), "./tmp/goiabada-authserver-cover must not start without --cover")
	_, err = os.Stat(serverAliveDuringGoFile)
	require.NoError(t, err, "ordinary server stub must stay alive through the go test leg")

	pidBytes, err := os.ReadFile(serverPidFile)
	require.NoError(t, err)
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	require.NoError(t, err)
	require.Error(t, syscall.Kill(pid, 0), "runner must kill the ordinary server PID %d before exiting", pid)

	_, err = os.Stat(serverTimedOutFile)
	assert.True(t, os.IsNotExist(err), "ordinary server must be killed by the runner, not exit by its timeout")
	_, err = os.Stat(serverTermFile)
	assert.True(t, os.IsNotExist(err), "ordinary server without --cover must be stopped by SIGKILL, not SIGTERM")

	goEnv := parseKeyValues(t, filepath.Join(markers, "go-env"))
	assert.Empty(t, goEnv["GOFLAGS"], "GOFLAGS must not carry coverage flags without --cover")
	goArgs, err := os.ReadFile(filepath.Join(markers, "go-args"))
	require.NoError(t, err)
	assert.NotContains(t, string(goArgs), "-cover")
	assert.Contains(t, stdout, "Killing the server...")
}

// TestRunTests_CoverIntegrationBuildsAndStopsOwnServerWithSIGTERM: under --cover, the integration
// tier builds ./tmp/goiabada-authserver-cover with -cover without replacing an existing ordinary
// ./tmp/goiabada-authserver, starts the coverage server with GOCOVERDIR set to the tier's coverage
// record directory, asks it to stop with SIGTERM rather than killing it with SIGKILL, and writes
// and prints the per-package coverage table with mocks and test-support packages listed apart and
// left out of the totals.
func TestRunTests_CoverIntegrationBuildsAndStopsOwnServerWithSIGTERM(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	workDir := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "logs")

	serverDir := filepath.Join(workDir, "tmp")
	require.NoError(t, os.MkdirAll(serverDir, 0o700))
	ordinaryBin := filepath.Join(serverDir, "goiabada-authserver")
	const ordinarySentinel = "#!/bin/sh\n# ordinary-server-sentinel\n"
	require.NoError(t, os.WriteFile(ordinaryBin, []byte(ordinarySentinel), 0o700))

	serverReadyFile := filepath.Join(markers, "server.ready")
	serverPidFile := filepath.Join(markers, "server.pid")
	serverCoverDirFile := filepath.Join(markers, "server.gocoverdir")
	serverSignalFile := filepath.Join(markers, "server.signal")
	buildArgsFile := filepath.Join(markers, "go-build-args")
	testArgsFile := filepath.Join(markers, "go-test-args")
	testEnvFile := filepath.Join(markers, "go-test-env")

	// The stub coverage server that `go build -cover -o ./tmp/goiabada-authserver-cover ...` writes.
	// It stays alive until signalled; on SIGTERM it records the signal and writes a covcounters
	// file for its PID into $GOCOVERDIR, proving stop_server asked it to stop cleanly instead of
	// sending SIGKILL.
	coverServerBody := "#!/bin/sh\n" +
		"printf '%s' \"$$\" > \"" + serverPidFile + "\"\n" +
		"printf '%s' \"$GOCOVERDIR\" > \"" + serverCoverDirFile + "\"\n" +
		"on_term() {\n" +
		"  printf 'SIGTERM' > \"" + serverSignalFile + "\"\n" +
		"  if [ -n \"$GOCOVERDIR\" ]; then printf 'server-record' > \"$GOCOVERDIR/covcounters.stub.$$.1\"; fi\n" +
		"  exit 0\n" +
		"}\n" +
		"trap on_term TERM\n" +
		"touch \"" + serverReadyFile + "\"\n" +
		"while :; do /bin/sleep 0.05; done\n"
	coverServerTemplate := filepath.Join(markers, "cover-server.sh")
	require.NoError(t, os.WriteFile(coverServerTemplate, []byte(coverServerBody), 0o700))

	// Stub go handles:
	// - `go build ... -o <out> ...`: records args and installs the stub coverage server at <out>.
	// - `go test ...`: records GOFLAGS and args, writes a test marker into the covdata dir, exits 0.
	// - `go tool covdata textfmt ... -o <out>`: writes a deterministic profile with 2 production
	//   packages (3/4 and 1/2 -> 4/6 = 66.7%), 1 mock package (0/10), and 1 test-support
	//   package (6/6), so the test checks exact independent totals and separation.
	goStub := "#!/bin/sh\n" +
		"if [ \"$1\" = \"build\" ]; then\n" +
		"  printf '%s\\n' \"$@\" > \"" + buildArgsFile + "\"\n" +
		"  out=\"\"\n" +
		"  while [ \"$#\" -gt 0 ]; do\n" +
		"    if [ \"$1\" = \"-o\" ] && [ \"$#\" -ge 2 ]; then out=\"$2\"; shift 2; continue; fi\n" +
		"    shift\n" +
		"  done\n" +
		"  /bin/cp \"" + coverServerTemplate + "\" \"$out\"\n" +
		"  /bin/chmod 0700 \"$out\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"test\" ]; then\n" +
		"  touch \"" + markers + "/go\"\n" +
		"  printf 'GOFLAGS=%s\\n' \"$GOFLAGS\" > \"" + testEnvFile + "\"\n" +
		"  printf '%s\\n' \"$@\" > \"" + testArgsFile + "\"\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -test.gocoverdir=*) printf 'test-record' > \"${arg#-test.gocoverdir=}/test.marker\" ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"tool\" ] && [ \"$2\" = \"covdata\" ] && [ \"$3\" = \"textfmt\" ]; then\n" +
		"  out=\"\"\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -o=*) out=\"${arg#-o=}\" ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  cat > \"$out\" <<'EOF'\n" +
		"mode: set\n" +
		"github.com/leodip/goiabada/authserver/internal/handlers/h.go:1.1,4.1 3 1\n" +
		"github.com/leodip/goiabada/authserver/internal/handlers/h.go:5.1,6.1 1 0\n" +
		"github.com/leodip/goiabada/core/baseurl/b.go:1.1,2.1 1 1\n" +
		"github.com/leodip/goiabada/core/baseurl/b.go:3.1,4.1 1 0\n" +
		"github.com/leodip/goiabada/authserver/internal/data/mocks/db_mock.go:1.1,10.1 10 0\n" +
		"github.com/leodip/goiabada/authserver/internal/fake/fake.go:1.1,6.1 6 1\n" +
		"EOF\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"

	bin := stubBin(t, markers)
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
	writeStub(t, bin, "tailwindcss", "#!/bin/sh\nexit 0\n")
	writeStub(t, bin, "go", goStub)
	writeStub(t, bin, "curl", "#!/bin/sh\n"+
		"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
		"printf '200'\nexit 0\n")
	// netstat reports the live coverage server if it is still alive when kill_processes_on_ports
	// runs, so a bug that skips SIGTERM and jumps to kill -9 will kill the server before its trap
	// writes SIGTERM.
	writeStub(t, bin, "netstat", "#!/bin/sh\n"+
		"echo netstat >> \""+markers+"/cleanup\"\n"+
		"if [ -f \""+serverPidFile+"\" ]; then\n"+
		"  spid=$(/bin/cat \""+serverPidFile+"\")\n"+
		"  if kill -0 \"$spid\" 2>/dev/null; then\n"+
		"    printf 'tcp 0 0 0.0.0.0:19090 0.0.0.0:* LISTEN %s/goiabada-authserver-cover\\n' \"$spid\"\n"+
		"  fi\n"+
		"fi\n"+
		"exit 0\n")

	env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
		"TEST_LOG_DIR="+logDir,
		"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
	)
	status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--cover")

	assert.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)

	// Ordinary server file was not replaced.
	gotOrdinary, err := os.ReadFile(ordinaryBin)
	require.NoError(t, err)
	assert.Equal(t, ordinarySentinel, string(gotOrdinary), "existing ./tmp/goiabada-authserver must not be replaced by --cover")

	// Coverage server was built with -cover into its own file.
	buildArgs, err := os.ReadFile(buildArgsFile)
	require.NoError(t, err)
	assert.Contains(t, string(buildArgs), "-cover")
	assert.Contains(t, string(buildArgs), "-coverpkg=")
	assert.Contains(t, string(buildArgs), "./tmp/goiabada-authserver-cover")

	// Server received GOCOVERDIR pointing to the integration-sqlite record directory and stopped on SIGTERM.
	wantCoverDir := filepath.Join(logDir, "coverage", "integration-sqlite")
	gotServerCoverDir, err := os.ReadFile(serverCoverDirFile)
	require.NoError(t, err)
	assert.Equal(t, wantCoverDir, string(gotServerCoverDir))

	gotSignal, err := os.ReadFile(serverSignalFile)
	require.NoError(t, err, "coverage server must be stopped with SIGTERM, not killed with SIGKILL")
	assert.Equal(t, "SIGTERM", string(gotSignal))

	// Both the server's covcounters and the test binary's marker landed in integration-sqlite.
	pidBytes, err := os.ReadFile(serverPidFile)
	require.NoError(t, err)
	pidStr := strings.TrimSpace(string(pidBytes))
	_, err = os.Stat(filepath.Join(wantCoverDir, "covcounters.stub."+pidStr+".1"))
	require.NoError(t, err, "server covcounters record must exist in coverage/integration-sqlite")
	_, err = os.Stat(filepath.Join(wantCoverDir, "test.marker"))
	require.NoError(t, err, "test record must exist in coverage/integration-sqlite")

	// Coverage table is written in the log folder and printed to stdout, with mocks & test-support
	// listed apart and left out of the production total (4/6 = 66.7%).
	tableBytes, err := os.ReadFile(filepath.Join(logDir, "coverage", "table.txt"))
	require.NoError(t, err, "per-package coverage table must be written into $LOG_DIR/coverage/table.txt")
	table := string(tableBytes)
	assert.Contains(t, stdout, table, "coverage table must also be printed at the end of the run")
	assert.Contains(t, table, "github.com/leodip/goiabada/authserver/internal/handlers")
	assert.Contains(t, table, "75.0%")
	assert.Contains(t, table, "github.com/leodip/goiabada/core/baseurl")
	assert.Contains(t, table, "50.0%")
	assert.Contains(t, table, "66.7%")

	// Mocks and test-support appear after the production total, in their own section.
	totalIdx := strings.Index(table, "Total")
	mocksIdx := strings.Index(table, "github.com/leodip/goiabada/authserver/internal/data/mocks")
	fakeIdx := strings.Index(table, "github.com/leodip/goiabada/authserver/internal/fake")
	require.Positive(t, totalIdx, "table must include a Total row:\n%s", table)
	assert.Greater(t, mocksIdx, totalIdx, "generated mocks must be listed apart after Total:\n%s", table)
	assert.Greater(t, fakeIdx, totalIdx, "test-support packages must be listed apart after Total:\n%s", table)
}

// TestRunTests_CoverIntegrationFailingLegStopsCoverageServerWithSIGTERM: when the integration test
// leg fails under --cover, cleanup sends SIGTERM to the owned coverage server and reaps it before
// port cleanup so its counters are written, while preserving the non-zero test exit status.
func TestRunTests_CoverIntegrationFailingLegStopsCoverageServerWithSIGTERM(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	workDir := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "logs")
	require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))

	serverReadyFile := filepath.Join(markers, "server.ready")
	serverPidFile := filepath.Join(markers, "server.pid")
	serverSignalFile := filepath.Join(markers, "server.signal")
	netstatSawLiveServer := filepath.Join(markers, "netstat.saw-live-server")

	coverServerBody := "#!/bin/sh\n" +
		"printf '%s' \"$$\" > \"" + serverPidFile + "\"\n" +
		"on_term() {\n" +
		"  printf 'SIGTERM' > \"" + serverSignalFile + "\"\n" +
		"  if [ -n \"$GOCOVERDIR\" ]; then printf 'server-record' > \"$GOCOVERDIR/covcounters.stub.$$.1\"; fi\n" +
		"  exit 0\n" +
		"}\n" +
		"trap on_term TERM\n" +
		"touch \"" + serverReadyFile + "\"\n" +
		"while :; do /bin/sleep 0.05; done\n"
	coverServerTemplate := filepath.Join(markers, "cover-server.sh")
	require.NoError(t, os.WriteFile(coverServerTemplate, []byte(coverServerBody), 0o700))

	goStub := "#!/bin/sh\n" +
		"if [ \"$1\" = \"build\" ]; then\n" +
		"  out=\"\"\n" +
		"  while [ \"$#\" -gt 0 ]; do\n" +
		"    if [ \"$1\" = \"-o\" ] && [ \"$#\" -ge 2 ]; then out=\"$2\"; shift 2; continue; fi\n" +
		"    shift\n" +
		"  done\n" +
		"  /bin/cp \"" + coverServerTemplate + "\" \"$out\"\n" +
		"  /bin/chmod 0700 \"$out\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"test\" ]; then\n" +
		"  touch \"" + markers + "/go\"\n" +
		"  echo '--- FAIL: TestControlledFailure (0.01s)'\n" +
		"  echo 'FAIL'\n" +
		"  exit 1\n" +
		"fi\n" +
		"exit 1\n"

	bin := stubBin(t, markers)
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
	writeStub(t, bin, "tailwindcss", "#!/bin/sh\nexit 0\n")
	writeStub(t, bin, "go", goStub)
	writeStub(t, bin, "curl", "#!/bin/sh\n"+
		"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
		"printf '200'\nexit 0\n")
	writeStub(t, bin, "netstat", "#!/bin/sh\n"+
		"echo netstat >> \""+markers+"/cleanup\"\n"+
		"if [ -f \""+serverPidFile+"\" ]; then\n"+
		"  spid=$(/bin/cat \""+serverPidFile+"\")\n"+
		"  if kill -0 \"$spid\" 2>/dev/null; then\n"+
		"    touch \""+netstatSawLiveServer+"\"\n"+
		"    printf 'tcp 0 0 0.0.0.0:19090 0.0.0.0:* LISTEN %s/goiabada-authserver-cover\\n' \"$spid\"\n"+
		"  fi\n"+
		"fi\n"+
		"exit 0\n")

	env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
		"TEST_LOG_DIR="+logDir,
		"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
	)
	status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--cover")

	assert.Equal(t, 1, status, "failed integration leg must preserve exit status 1; stdout=%q stderr=%q", stdout, stderr)
	gotSignal, err := os.ReadFile(serverSignalFile)
	require.NoError(t, err, "cleanup must send SIGTERM to the coverage server before port cleanup")
	assert.Equal(t, "SIGTERM", string(gotSignal))
	_, err = os.Stat(netstatSawLiveServer)
	assert.True(t, os.IsNotExist(err), "coverage server must be stopped and reaped before kill_processes_on_ports runs")

	pidBytes, err := os.ReadFile(serverPidFile)
	require.NoError(t, err)
	pidStr := strings.TrimSpace(string(pidBytes))
	wantCounter := filepath.Join(logDir, "coverage", "integration-sqlite", "covcounters.stub."+pidStr+".1")
	_, err = os.Stat(wantCounter)
	require.NoError(t, err, "coverage server must flush its covcounters record even when the test leg fails")
}

// TestRunTests_CoverIntegrationReportsIncompleteMeasurement: under --cover, if the coverage server
// times out ignoring SIGTERM or stops without writing a covcounters record for its PID, the runner
// fails non-zero and reports an incomplete coverage measurement.
func TestRunTests_CoverIntegrationReportsIncompleteMeasurement(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name              string
		serverBody        string
		wantErr           string
		wantServerCounter bool
	}{
		{
			name: "server ignores SIGTERM and times out",
			serverBody: "#!/bin/sh\n" +
				"exec >/dev/null 2>&1\n" +
				"printf '%s' \"$$\" > \"__PID_FILE__\"\n" +
				"trap '' TERM\n" +
				"touch \"__READY_FILE__\"\n" +
				"i=0\n" +
				"while [ \"$i\" -lt 200 ]; do /bin/sleep 0.05; i=$((i + 1)); done\n" +
				"exit 0\n",
			wantErr: "did not stop within 1s after SIGTERM",
		},
		{
			name: "server exits on SIGTERM without writing covcounters",
			serverBody: "#!/bin/sh\n" +
				"printf '%s' \"$$\" > \"__PID_FILE__\"\n" +
				"trap 'exit 0' TERM\n" +
				"touch \"__READY_FILE__\"\n" +
				"while :; do /bin/sleep 0.05; done\n",
			wantErr: "exited without writing a covcounters record",
		},
		{
			name: "server writes covcounters and exits nonzero on SIGTERM",
			serverBody: "#!/bin/sh\n" +
				"printf '%s' \"$$\" > \"__PID_FILE__\"\n" +
				"on_term() {\n" +
				"  if [ -n \"$GOCOVERDIR\" ]; then printf 'server-record' > \"$GOCOVERDIR/covcounters.stub.$$.1\"; fi\n" +
				"  exit 1\n" +
				"}\n" +
				"trap on_term TERM\n" +
				"touch \"__READY_FILE__\"\n" +
				"while :; do /bin/sleep 0.05; done\n",
			wantErr:           "exited with status 1\n",
			wantServerCounter: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			workDir := t.TempDir()
			logDir := filepath.Join(t.TempDir(), "logs")
			require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))

			serverReadyFile := filepath.Join(markers, "server.ready")
			serverPidFile := filepath.Join(markers, "server.pid")
			coverServerTemplate := filepath.Join(markers, "cover-server.sh")
			body := strings.NewReplacer(
				"__PID_FILE__", serverPidFile,
				"__READY_FILE__", serverReadyFile,
			).Replace(tc.serverBody)
			require.NoError(t, os.WriteFile(coverServerTemplate, []byte(body), 0o700))

			t.Cleanup(func() {
				b, err := os.ReadFile(serverPidFile)
				if err != nil {
					return
				}
				pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
				if err == nil && pid > 0 {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			})

			goStub := "#!/bin/sh\n" +
				"if [ \"$1\" = \"build\" ]; then\n" +
				"  out=\"\"\n" +
				"  while [ \"$#\" -gt 0 ]; do\n" +
				"    if [ \"$1\" = \"-o\" ] && [ \"$#\" -ge 2 ]; then out=\"$2\"; shift 2; continue; fi\n" +
				"    shift\n" +
				"  done\n" +
				"  /bin/cp \"" + coverServerTemplate + "\" \"$out\"\n" +
				"  /bin/chmod 0700 \"$out\"\n" +
				"  exit 0\n" +
				"fi\n" +
				"if [ \"$1\" = \"test\" ]; then\n" +
				"  touch \"" + markers + "/go\"\n" +
				"  exit 0\n" +
				"fi\n" +
				"if [ \"$1\" = \"tool\" ] && [ \"$2\" = \"covdata\" ] && [ \"$3\" = \"textfmt\" ]; then\n" +
				"  for arg in \"$@\"; do\n" +
				"    case \"$arg\" in\n" +
				"      -o=*) printf 'mode: set\\n' > \"${arg#-o=}\" ;;\n" +
				"    esac\n" +
				"  done\n" +
				"  exit 0\n" +
				"fi\n" +
				"exit 1\n"

			bin := stubBin(t, markers)
			writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
			writeStub(t, bin, "tailwindcss", "#!/bin/sh\nexit 0\n")
			writeStub(t, bin, "go", goStub)
			writeStub(t, bin, "curl", "#!/bin/sh\n"+
				"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
				"printf '200'\nexit 0\n")

			env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
				"TEST_LOG_DIR="+logDir,
				"TEST_COVER_STOP_TIMEOUT=1",
				"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
			)
			status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--cover")

			pidBytes, err := os.ReadFile(serverPidFile)
			require.NoError(t, err, "fixture must record its PID in %s", serverPidFile)
			serverPidStr := strings.TrimSpace(string(pidBytes))
			serverPid, err := strconv.Atoi(serverPidStr)
			require.NoError(t, err, "fixture PID %q must be numeric", serverPidStr)
			require.Positive(t, serverPid)

			assert.Equal(t, 1, status, "incomplete coverage measurement must fail the run; stdout=%q stderr=%q", stdout, stderr)
			assert.Contains(t, stderr, "coverage measurement incomplete", "stderr must report incomplete coverage measurement")
			assert.Contains(t, stderr, "coverage server PID "+serverPidStr+" "+tc.wantErr, "stderr must name the fixture PID and exact shutdown failure")

			covDir := filepath.Join(logDir, "coverage", "integration-sqlite")
			counters, globErr := filepath.Glob(filepath.Join(covDir, "covcounters.*."+serverPidStr+".*"))
			require.NoError(t, globErr)
			if tc.wantServerCounter {
				assert.NotEmpty(t, counters, "fixture must write a covcounters record for PID %s in %s", serverPidStr, covDir)
			} else {
				assert.Empty(t, counters, "fixture must not write a covcounters record for PID %s", serverPidStr)
			}
		})
	}
}

// TestRunTests_CoverRefusesNonEmptyDestinationOnSecondRun: running --cover twice against the same
// TEST_LOG_DIR refuses the second run with exit 2 and a clear message rather than silently mixing
// the first run's coverage records into the second run.
func TestRunTests_CoverRefusesNonEmptyDestinationOnSecondRun(t *testing.T) {
	t.Parallel()
	markers1 := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "shared-logs")

	goStub := func(markers string) string {
		return "#!/bin/sh\n" +
			"if [ \"$1\" = \"list\" ]; then\n" +
			"  exit 0\n" +
			"fi\n" +
			"if [ \"$1\" = \"test\" ]; then\n" +
			"  touch \"" + markers + "/go\"\n" +
			"  for arg in \"$@\"; do\n" +
			"    case \"$arg\" in\n" +
			"      -test.gocoverdir=*) printf 'meta' > \"${arg#-test.gocoverdir=}/covmeta.stub\" ;;\n" +
			"    esac\n" +
			"  done\n" +
			"  echo '=== RUN   TestFirst'\n" +
			"  echo '--- PASS: TestFirst (0.00s)'\n" +
			"  exit 0\n" +
			"fi\n" +
			"if [ \"$1\" = \"tool\" ] && [ \"$2\" = \"covdata\" ] && [ \"$3\" = \"textfmt\" ]; then\n" +
			"  for arg in \"$@\"; do\n" +
			"    case \"$arg\" in\n" +
			"      -o=*)\n" +
			"        cat > \"${arg#-o=}\" <<'EOF'\n" +
			"mode: set\n" +
			"github.com/leodip/goiabada/core/baseurl/b.go:1.1,2.1 4 1\n" +
			"EOF\n" +
			"        ;;\n" +
			"    esac\n" +
			"  done\n" +
			"  exit 0\n" +
			"fi\n" +
			"exit 1\n"
	}

	bin1 := stubBin(t, markers1)
	writeStub(t, bin1, "mkdir", recordingMkdirStub(markers1, filepath.Dir(logDir)))
	writeStub(t, bin1, "go", goStub(markers1))
	env1 := withEnv(scriptEnv(bin1, t.TempDir(), stackVariables...), "TEST_LOG_DIR="+logDir)
	status1, stdout1, stderr1 := runScriptWithOutput(t, authserverDir(t), env1, "", "--type", "core", "--no-build", "--cover", "--run", "TestFirst")
	require.Equal(t, 0, status1, "first run must succeed; stdout=%q stderr=%q", stdout1, stderr1)
	firstTable, err := os.ReadFile(filepath.Join(logDir, "coverage", "table.txt"))
	require.NoError(t, err)
	assert.Contains(t, string(firstTable), "100.0%")

	markers2 := t.TempDir()
	bin2 := stubBin(t, markers2)
	writeStub(t, bin2, "mkdir", recordingMkdirStub(markers2, filepath.Dir(logDir)))
	writeStub(t, bin2, "go", goStub(markers2))
	env2 := withEnv(scriptEnv(bin2, t.TempDir(), stackVariables...), "TEST_LOG_DIR="+logDir)
	status2, stdout2, stderr2 := runScriptWithOutput(t, authserverDir(t), env2, "", "--type", "core", "--no-build", "--cover", "--run", "TestSecond")

	assert.Equal(t, 2, status2, "second run reusing nonempty coverage destination must be refused; stdout=%q stderr=%q", stdout2, stderr2)
	assert.Contains(t, stderr2, "not empty", "refusal must explain that the coverage directory is not empty")
	assert.Empty(t, toolsRun(t, markers2), "refused second run must not invoke go")
	assert.NotContains(t, stdout2, "100.0%", "refused second run must not report first run's coverage")
}

// TestRunTests_CoverOverlappingRunsClaimDestinationAtomically: two overlapping --cover runs pointed
// at the same fresh TEST_LOG_DIR race on the coverage destination; exactly one claims it atomically
// and records only its own counters, while the competing run is refused with exit 2 before running
// go or writing into the shared directory.
func TestRunTests_CoverOverlappingRunsClaimDestinationAtomically(t *testing.T) {
	t.Parallel()
	logDir := filepath.Join(t.TempDir(), "shared-logs")

	makeGoStub := func(markers, runName string) string {
		return "#!/bin/sh\n" +
			"if [ \"$1\" = \"list\" ]; then\n" +
			"  /bin/sleep 0.25\n" +
			"  exit 0\n" +
			"fi\n" +
			"if [ \"$1\" = \"test\" ]; then\n" +
			"  touch \"" + markers + "/go\"\n" +
			"  for arg in \"$@\"; do\n" +
			"    case \"$arg\" in\n" +
			"      -test.gocoverdir=*)\n" +
			"        printf '%s' \"" + runName + "\" > \"${arg#-test.gocoverdir=}/covcounters." + runName + "\"\n" +
			"        ;;\n" +
			"    esac\n" +
			"  done\n" +
			"  /bin/sleep 0.1\n" +
			"  echo '=== RUN   Test" + runName + "'\n" +
			"  echo '--- PASS: Test" + runName + " (0.00s)'\n" +
			"  exit 0\n" +
			"fi\n" +
			"if [ \"$1\" = \"tool\" ] && [ \"$2\" = \"covdata\" ] && [ \"$3\" = \"textfmt\" ]; then\n" +
			"  in_dir=\"\"\n" +
			"  out_file=\"\"\n" +
			"  for arg in \"$@\"; do\n" +
			"    case \"$arg\" in\n" +
			"      -i=*) in_dir=\"${arg#-i=}\" ;;\n" +
			"      -o=*) out_file=\"${arg#-o=}\" ;;\n" +
			"    esac\n" +
			"  done\n" +
			"  printf 'mode: set\\n' > \"$out_file\"\n" +
			"  if [ -f \"$in_dir/covcounters.runA\" ]; then\n" +
			"    printf 'github.com/leodip/goiabada/core/alpha/a.go:1.1,2.1 2 1\\n' >> \"$out_file\"\n" +
			"  fi\n" +
			"  if [ -f \"$in_dir/covcounters.runB\" ]; then\n" +
			"    printf 'github.com/leodip/goiabada/core/beta/b.go:1.1,2.1 2 1\\n' >> \"$out_file\"\n" +
			"  fi\n" +
			"  exit 0\n" +
			"fi\n" +
			"exit 1\n"
	}

	type runResult struct {
		name    string
		pkg     string
		markers string
		status  int
		stdout  string
		stderr  string
		ctxErr  error
		runErr  error
	}
	runs := []runResult{
		{name: "runA", pkg: "github.com/leodip/goiabada/core/alpha", markers: t.TempDir()},
		{name: "runB", pkg: "github.com/leodip/goiabada/core/beta", markers: t.TempDir()},
	}

	dir := authserverDir(t)
	allowedRoot := filepath.Dir(logDir)
	coverRoot := filepath.Join(logDir, "coverage")
	rendezvousDir := t.TempDir()
	releaseFile := filepath.Join(rendezvousDir, "release")
	arrivedFiles := make([]string, len(runs))
	envs := make([][]string, len(runs))
	for i := range runs {
		arrivedFiles[i] = filepath.Join(rendezvousDir, "arrived-"+runs[i].name)
		// Hold both runs inside `mkdir -p "$COVER_ROOT"` (immediately after the early
		// empty-directory precheck and immediately before the atomic .claim creation)
		// until both have arrived, with a bounded wait so a broken fixture cannot hang.
		rendezvousMkdir := "#!/bin/sh\n" +
			"is_cover_root=0\n" +
			"under_allowed=0\n" +
			"for arg in \"$@\"; do\n" +
			"  case \"$arg\" in\n" +
			"    \"" + allowedRoot + "\"|\"" + allowedRoot + "\"/*) under_allowed=1 ;;\n" +
			"  esac\n" +
			"  if [ \"$arg\" = \"" + coverRoot + "\" ]; then\n" +
			"    is_cover_root=1\n" +
			"  fi\n" +
			"done\n" +
			"if [ \"$under_allowed\" -eq 1 ]; then\n" +
			"  /bin/mkdir \"$@\" || exit $?\n" +
			"fi\n" +
			"if [ \"$is_cover_root\" -eq 1 ]; then\n" +
			"  touch \"" + arrivedFiles[i] + "\"\n" +
			"  iter=0\n" +
			"  while [ ! -e \"" + releaseFile + "\" ] && [ \"$iter\" -lt 200 ]; do\n" +
			"    /bin/sleep 0.05\n" +
			"    iter=$((iter + 1))\n" +
			"  done\n" +
			"  if [ ! -e \"" + releaseFile + "\" ]; then\n" +
			"    echo 'rendezvous timeout waiting for release' >&2\n" +
			"    exit 1\n" +
			"  fi\n" +
			"fi\n" +
			"exit 0\n"
		bin := stubBin(t, runs[i].markers)
		writeStub(t, bin, "mkdir", rendezvousMkdir)
		writeStub(t, bin, "go", makeGoStub(runs[i].markers, runs[i].name))
		envs[i] = withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_LOG_DIR="+logDir)
	}

	var wg sync.WaitGroup
	for i := range runs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := scriptCommand(ctx, dir, "--type", "core", "--no-build", "--cover", "--run", "Test"+runs[idx].name)
			cmd.Dir = dir
			cmd.Env = envs[idx]
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			runs[idx].runErr = cmd.Run()
			runs[idx].ctxErr = ctx.Err()
			runs[idx].stdout = stdout.String()
			runs[idx].stderr = stderr.String()
		}(i)
	}

	// Ensure both runs finished the early destination check and reached `mkdir -p "$COVER_ROOT"`
	// before releasing either into the atomic claim.
	require.Eventually(t, func() bool {
		for _, f := range arrivedFiles {
			if _, err := os.Stat(f); err != nil {
				return false
			}
		}
		return true
	}, 15*time.Second, 10*time.Millisecond, "both runs must pass the early empty-directory check and rendezvous before claiming")
	require.NoError(t, os.WriteFile(releaseFile, nil, 0o600))
	wg.Wait()

	for i := range runs {
		require.NoError(t, runs[i].ctxErr, "run-tests.sh %s did not end", runs[i].name)
		if runs[i].runErr == nil {
			runs[i].status = 0
			continue
		}
		var exit *exec.ExitError
		require.ErrorAs(t, runs[i].runErr, &exit, "run-tests.sh %s did not exit with a status", runs[i].name)
		runs[i].status = exit.ExitCode()
	}

	var winner, loser *runResult
	for i := range runs {
		switch runs[i].status {
		case 0:
			require.Nil(t, winner, "at most one overlapping run may succeed; runA=(%d, stderr=%q) runB=(%d, stderr=%q)",
				runs[0].status, runs[0].stderr, runs[1].status, runs[1].stderr)
			winner = &runs[i]
		case 2:
			require.Nil(t, loser, "at most one overlapping run may be refused; runA=(%d, stderr=%q) runB=(%d, stderr=%q)",
				runs[0].status, runs[0].stderr, runs[1].status, runs[1].stderr)
			loser = &runs[i]
		default:
			t.Fatalf("unexpected exit status for %s: %d (stdout=%q stderr=%q)",
				runs[i].name, runs[i].status, runs[i].stdout, runs[i].stderr)
		}
	}
	require.NotNil(t, winner, "one overlapping run must succeed")
	require.NotNil(t, loser, "the competing overlapping run must be refused with exit 2")

	assert.Empty(t, toolsRun(t, loser.markers), "refused overlapping run %s must not invoke go", loser.name)
	assert.Regexp(t, `already claimed|not empty`, loser.stderr, "refusal must explain that the coverage directory is occupied")

	covDir := filepath.Join(logDir, "coverage", "core")
	_, err := os.Stat(filepath.Join(covDir, "covcounters."+winner.name))
	require.NoError(t, err, "winning run %s must leave its own counter file", winner.name)
	_, err = os.Stat(filepath.Join(covDir, "covcounters."+loser.name))
	assert.True(t, os.IsNotExist(err), "losing run %s must not write counters into the shared coverage directory", loser.name)

	tableBytes, err := os.ReadFile(filepath.Join(logDir, "coverage", "table.txt"))
	require.NoError(t, err)
	table := string(tableBytes)
	assert.Contains(t, table, winner.pkg, "winning run's coverage table must report its own package")
	assert.NotContains(t, table, loser.pkg, "winning run's coverage table must not include the competing run's package")
}

// TestRunTests_CoverIncludesZeroHitUntestedPackagesInDenominator: packages with executable
// statements and no test files are inventoried through Go and merged into the coverage table by
// statement block without dropping them or double-counting packages already present in covdata.
func TestRunTests_CoverIncludesZeroHitUntestedPackagesInDenominator(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "logs")

	goStub := "#!/bin/sh\n" +
		"if [ \"$1\" = \"list\" ]; then\n" +
		"  printf '%s\\n' github.com/leodip/goiabada/core/cmd/imagescanreport github.com/leodip/goiabada/core/healthcheck\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"test\" ]; then\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -coverprofile=*)\n" +
		"        cat > \"${arg#-coverprofile=}\" <<'EOF'\n" +
		"mode: set\n" +
		"github.com/leodip/goiabada/core/cmd/imagescanreport/main.go:10.1,30.1 21 0\n" +
		"github.com/leodip/goiabada/core/healthcheck/hc.go:1.1,3.1 3 0\n" +
		"github.com/leodip/goiabada/core/healthcheck/hc.go:4.1,5.1 1 0\n" +
		"EOF\n" +
		"        exit 0\n" +
		"        ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  touch \"" + markers + "/go\"\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -test.gocoverdir=*) printf 'meta' > \"${arg#-test.gocoverdir=}/covmeta.stub\" ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"tool\" ] && [ \"$2\" = \"covdata\" ] && [ \"$3\" = \"textfmt\" ]; then\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -o=*)\n" +
		"        cat > \"${arg#-o=}\" <<'EOF'\n" +
		"mode: set\n" +
		"github.com/leodip/goiabada/core/baseurl/b.go:1.1,2.1 1 1\n" +
		"github.com/leodip/goiabada/core/baseurl/b.go:3.1,4.1 1 0\n" +
		"github.com/leodip/goiabada/core/healthcheck/hc.go:1.1,3.1 3 1\n" +
		"github.com/leodip/goiabada/core/healthcheck/hc.go:4.1,5.1 1 0\n" +
		"EOF\n" +
		"        ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"

	bin := stubBin(t, markers)
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
	writeStub(t, bin, "go", goStub)

	env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_LOG_DIR="+logDir)
	status, stdout, stderr := runScriptWithOutput(t, authserverDir(t), env, "", "--type", "core", "--no-build", "--cover")

	require.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)
	tableBytes, err := os.ReadFile(filepath.Join(logDir, "coverage", "table.txt"))
	require.NoError(t, err)
	table := string(tableBytes)

	// Zero-hit package appears with its full 21 statements at 0.0%.
	assert.Regexp(t, `github\.com/leodip/goiabada/core/cmd/imagescanreport\s+21\s+0\.0%\s+0\.0%`, table)
	// Package in both covdata and untested inventory is not double-counted (4 stmts, 75.0%).
	assert.Regexp(t, `github\.com/leodip/goiabada/core/healthcheck\s+4\s+75\.0%\s+75\.0%`, table)
	// Total denominator includes all 21 + 4 + 2 = 27 statements, with 4 covered (14.8%).
	assert.Regexp(t, `Total \(excluding mocks and test-support\)\s+27\s+14\.8%\s+14\.8%`, table)
}

// TestRunTests_CoverSQLiteDataPreservesInMemoryTempDirAndPassesGOCOVERDIR: on SQLite data tier with
// --cover and the in-memory temp directory present, go test -exec sets TMPDIR, GOTMPDIR and
// GOCOVERDIR together without dropping any of them.
func TestRunTests_CoverSQLiteDataPreservesInMemoryTempDirAndPassesGOCOVERDIR(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	tmpBase := t.TempDir()
	memDir := filepath.Join(tmpBase, "mem")
	require.NoError(t, os.MkdirAll(memDir, 0o700))
	buildTmp := filepath.Join(t.TempDir(), "build-tmp")
	logDir := filepath.Join(tmpBase, "logs")
	testsParent := filepath.Join(memDir, "tests")

	bin := stubBin(t, markers)
	writeStub(t, bin, "rm", recordingRmStub(markers))
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, tmpBase))
	writeStub(t, bin, "go", recordingGoStub(markers, false, ""))

	env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
		"TEST_SQLITE_TMPFS_DIR="+memDir,
		"TEST_LOG_DIR="+logDir,
		"TMPDIR="+buildTmp,
		"GOTMPDIR="+buildTmp,
	)
	status, _, stderr := runScriptWithOutput(t, authserverDir(t), env, "", "--type", "data", "--db", "sqlite", "--no-build", "--cover")

	assert.Equal(t, 1, status, stderr)
	assert.Contains(t, toolsRun(t, markers), "go")

	execArgBytes, err := os.ReadFile(filepath.Join(markers, "go-exec"))
	require.NoError(t, err, "SQLite data tier with --cover must pass -exec")
	probe := runExecWrapperWithGoTest(t, string(execArgBytes), buildTmp)
	assert.Equal(t, testsParent, probe["TMPDIR"])
	assert.Equal(t, testsParent, probe["GOTMPDIR"])
	assert.Equal(t, filepath.Join(logDir, "coverage", "data-sqlite"), probe["GOCOVERDIR"])
}

// TestRunTests_CoverRelativeLogDirResolvesAgainstInvocationDir: when TEST_LOG_DIR is a relative
// path, run-tests.sh resolves it against the invocation directory before deriving COVER_ROOT so
// module legs that change working directory (such as --type core -> ../core) write their coverage
// records and table into the resolved directory rather than failing with an inaccessible relative
// path.
func TestRunTests_CoverRelativeLogDirResolvesAgainstInvocationDir(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	workDir := filepath.Join(root, "authserver")
	coreDir := filepath.Join(root, "core")
	require.NoError(t, os.MkdirAll(workDir, 0o700))
	require.NoError(t, os.MkdirAll(coreDir, 0o700))

	markers := t.TempDir()
	relLogDir := "./rel-coverage-logs"
	wantLogDir := filepath.Join(workDir, "rel-coverage-logs")
	wantCoreCovDir := filepath.Join(wantLogDir, "coverage", "core")

	goStub := "#!/bin/sh\n" +
		"if [ \"$1\" = \"list\" ]; then\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"test\" ]; then\n" +
		"  touch \"" + markers + "/go\"\n" +
		"  cov_arg=\"\"\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -test.gocoverdir=*) cov_arg=\"${arg#-test.gocoverdir=}\" ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  printf '%s' \"$cov_arg\" > \"" + markers + "/gocoverdir-arg\"\n" +
		"  if [ ! -d \"$cov_arg\" ]; then\n" +
		"    echo \"error: coverage directory $cov_arg does not exist from $(pwd)\" >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"  printf 'meta' > \"$cov_arg/covmeta.stub\"\n" +
		"  echo '=== RUN   TestRelCover'\n" +
		"  echo '--- PASS: TestRelCover (0.00s)'\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"tool\" ] && [ \"$2\" = \"covdata\" ] && [ \"$3\" = \"textfmt\" ]; then\n" +
		"  in_dir=\"\"\n" +
		"  out_file=\"\"\n" +
		"  for arg in \"$@\"; do\n" +
		"    case \"$arg\" in\n" +
		"      -i=*) in_dir=\"${arg#-i=}\" ;;\n" +
		"      -o=*) out_file=\"${arg#-o=}\" ;;\n" +
		"    esac\n" +
		"  done\n" +
		"  if [ ! -f \"$in_dir/covmeta.stub\" ]; then\n" +
		"    echo \"missing covmeta.stub in $in_dir\" >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"  cat > \"$out_file\" <<'EOF'\n" +
		"mode: set\n" +
		"github.com/leodip/goiabada/core/rfc3986/rfc3986.go:1.1,2.1 2 1\n" +
		"EOF\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"

	bin := stubBin(t, markers)
	// Allow both absolute paths under root and relative paths under ./rel-coverage-logs so the
	// unfixed script creates ./rel-coverage-logs inside workDir and then fails once it changes
	// directory into ../core.
	writeStub(t, bin, "mkdir", "#!/bin/sh\n"+
		"for arg in \"$@\"; do\n"+
		"  case \"$arg\" in\n"+
		"    \""+root+"\"|\""+root+"\"/*|./rel-coverage-logs|./rel-coverage-logs/*) exec /bin/mkdir \"$@\" ;;\n"+
		"  esac\n"+
		"done\n"+
		"exit 0\n")
	writeStub(t, bin, "go", goStub)

	env := withEnv(scriptEnv(bin, t.TempDir(), stackVariables...), "TEST_LOG_DIR="+relLogDir)
	status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "core", "--no-build", "--cover", "--run", "TestRelCover")

	require.Equal(t, 0, status, "relative TEST_LOG_DIR must succeed; stdout=%q stderr=%q", stdout, stderr)
	gotArg, err := os.ReadFile(filepath.Join(markers, "gocoverdir-arg"))
	require.NoError(t, err)
	assert.Equal(t, wantCoreCovDir, string(gotArg), "-test.gocoverdir must be resolved to an absolute path under the invocation dir")

	_, err = os.Stat(filepath.Join(wantCoreCovDir, "covmeta.stub"))
	require.NoError(t, err, "coverage record must land under the resolved relative TEST_LOG_DIR")
	tableBytes, err := os.ReadFile(filepath.Join(wantLogDir, "coverage", "table.txt"))
	require.NoError(t, err, "coverage table must exist under the resolved relative TEST_LOG_DIR")
	assert.Contains(t, string(tableBytes), "github.com/leodip/goiabada/core/rfc3986")
	assert.Contains(t, string(tableBytes), "100.0%")
}

// TestRunTests_CoverIntegrationFailingLegPreservesStatusWhenServerExitsNonZero: when the
// integration test leg fails under --cover and the coverage server also exits non-zero on SIGTERM
// during EXIT cleanup, the runner still stops the server cleanly and preserves the original test
// failure rather than masking it.
func TestRunTests_CoverIntegrationFailingLegPreservesStatusWhenServerExitsNonZero(t *testing.T) {
	t.Parallel()
	markers := t.TempDir()
	lockDir := t.TempDir()
	workDir := t.TempDir()
	logDir := filepath.Join(t.TempDir(), "logs")
	require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))

	serverReadyFile := filepath.Join(markers, "server.ready")
	serverPidFile := filepath.Join(markers, "server.pid")
	serverSignalFile := filepath.Join(markers, "server.signal")

	coverServerBody := "#!/bin/sh\n" +
		"printf '%s' \"$$\" > \"" + serverPidFile + "\"\n" +
		"on_term() {\n" +
		"  printf 'SIGTERM' > \"" + serverSignalFile + "\"\n" +
		"  if [ -n \"$GOCOVERDIR\" ]; then printf 'server-record' > \"$GOCOVERDIR/covcounters.stub.$$.1\"; fi\n" +
		"  exit 1\n" +
		"}\n" +
		"trap on_term TERM\n" +
		"touch \"" + serverReadyFile + "\"\n" +
		"while :; do /bin/sleep 0.05; done\n"
	coverServerTemplate := filepath.Join(markers, "cover-server.sh")
	require.NoError(t, os.WriteFile(coverServerTemplate, []byte(coverServerBody), 0o700))

	goStub := "#!/bin/sh\n" +
		"if [ \"$1\" = \"build\" ]; then\n" +
		"  out=\"\"\n" +
		"  while [ \"$#\" -gt 0 ]; do\n" +
		"    if [ \"$1\" = \"-o\" ] && [ \"$#\" -ge 2 ]; then out=\"$2\"; shift 2; continue; fi\n" +
		"    shift\n" +
		"  done\n" +
		"  /bin/cp \"" + coverServerTemplate + "\" \"$out\"\n" +
		"  /bin/chmod 0700 \"$out\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"test\" ]; then\n" +
		"  touch \"" + markers + "/go\"\n" +
		"  echo '--- FAIL: TestOriginalFailure (0.01s)'\n" +
		"  echo 'FAIL'\n" +
		"  exit 1\n" +
		"fi\n" +
		"exit 1\n"

	bin := stubBin(t, markers)
	writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
	writeStub(t, bin, "tailwindcss", "#!/bin/sh\nexit 0\n")
	writeStub(t, bin, "go", goStub)
	writeStub(t, bin, "curl", "#!/bin/sh\n"+
		"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
		"printf '200'\nexit 0\n")

	env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
		"TEST_LOG_DIR="+logDir,
		"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
	)
	status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--cover")

	assert.Equal(t, 1, status, "failed test leg must preserve exit status 1; stdout=%q stderr=%q", stdout, stderr)
	assert.Contains(t, stdout, "FAILED: integration tests (sqlite)", "original test failure report must be preserved")
	assert.Contains(t, stdout, "TestOriginalFailure", "original failing test name must be preserved")
	assert.Contains(t, stderr, "exited with status 1", "server nonzero exit during cleanup must still be diagnosed")
	gotSignal, err := os.ReadFile(serverSignalFile)
	require.NoError(t, err, "cleanup must still send SIGTERM to the coverage server")
	assert.Equal(t, "SIGTERM", string(gotSignal))
}

// TestRunTests_CoverIntegrationRefreshesCSSBeforeBuild: under --cover, the integration build
// runs the shared Tailwind CSS generation step before `go build` so the covered binary embeds
// fresh CSS (leaving any ordinary ./tmp/goiabada-authserver untouched), and fails the build
// without invoking `go build` when CSS generation fails.
func TestRunTests_CoverIntegrationRefreshesCSSBeforeBuild(t *testing.T) {
	t.Parallel()
	t.Run("regenerates CSS before go build", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		workDir := t.TempDir()
		logDir := filepath.Join(t.TempDir(), "logs")
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "web", "tailwindcss"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "web", "static"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "tailwindcss", "input.css"), []byte("/* new-rule */\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "static", "main.css"), []byte("/* stale-css */\n"), 0o600))

		ordinaryBin := filepath.Join(workDir, "tmp", "goiabada-authserver")
		const ordinarySentinel = "#!/bin/sh\n# ordinary-sentinel\n"
		require.NoError(t, os.WriteFile(ordinaryBin, []byte(ordinarySentinel), 0o700))

		cssSeenByGoBuild := filepath.Join(markers, "css-seen-by-go-build")
		callOrderFile := filepath.Join(markers, "call-order")

		bin := stubBin(t, markers)
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
		writeStub(t, bin, "tailwindcss", "#!/bin/sh\n"+
			"echo tailwindcss >> \""+callOrderFile+"\"\n"+
			"in_file=\"\"\n"+
			"out_file=\"\"\n"+
			"while [ \"$#\" -gt 0 ]; do\n"+
			"  case \"$1\" in\n"+
			"    -i) in_file=\"$2\"; shift 2 ;;\n"+
			"    -o) out_file=\"$2\"; shift 2 ;;\n"+
			"    *) shift ;;\n"+
			"  esac\n"+
			"done\n"+
			"/bin/cp \"$in_file\" \"$out_file\"\n"+
			"exit 0\n")
		writeStub(t, bin, "go", "#!/bin/sh\n"+
			"if [ \"$1\" = \"build\" ]; then\n"+
			"  echo go-build >> \""+callOrderFile+"\"\n"+
			"  /bin/cp ./web/static/main.css \""+cssSeenByGoBuild+"\"\n"+
			"  exit 1\n"+
			"fi\n"+
			"exit 1\n")

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
			"TEST_LOG_DIR="+logDir,
			"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
		)
		status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--cover")

		assert.Equal(t, 1, status, "expected controlled failure at stubbed go build; stdout=%q stderr=%q", stdout, stderr)
		orderBytes, err := os.ReadFile(callOrderFile)
		require.NoError(t, err)
		assert.Equal(t, []string{"tailwindcss", "go-build"}, strings.Fields(string(orderBytes)),
			"tailwindcss must run before go build under --cover")
		seenCSS, err := os.ReadFile(cssSeenByGoBuild)
		require.NoError(t, err)
		assert.Equal(t, "/* new-rule */\n", string(seenCSS),
			"go build must observe freshly regenerated web/static/main.css")
		gotOrdinary, err := os.ReadFile(ordinaryBin)
		require.NoError(t, err)
		assert.Equal(t, ordinarySentinel, string(gotOrdinary),
			"ordinary ./tmp/goiabada-authserver must remain untouched")
	})

	t.Run("propagates CSS generation failure without running go build", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		lockDir := t.TempDir()
		workDir := t.TempDir()
		logDir := filepath.Join(t.TempDir(), "logs")
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))

		bin := stubBin(t, markers)
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
		writeStub(t, bin, "tailwindcss", "#!/bin/sh\n"+
			"echo 'synthetic tailwind error' >&2\n"+
			"exit 1\n")
		writeStub(t, bin, "go", "#!/bin/sh\n"+
			"touch \""+markers+"/go\"\n"+
			"exit 0\n")

		env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
			"TEST_LOG_DIR="+logDir,
			"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
		)
		status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", "sqlite", "--cover")

		assert.Equal(t, 1, status, "CSS build failure must fail the coverage build; stdout=%q stderr=%q", stdout, stderr)
		assert.Contains(t, stdout, "Failed to build Tailwind CSS", "build output must report the Tailwind failure")
		assert.NotContains(t, toolsRun(t, markers), "go", "go build must not run after CSS generation fails")
	})

	t.Run("build.sh shares CSS generation step and propagates failure", func(t *testing.T) {
		t.Parallel()
		markers := t.TempDir()
		workDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "web", "tailwindcss"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "web", "static"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "tailwindcss", "input.css"), []byte("/* ordinary-rule */\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "static", "main.css"), []byte("/* stale */\n"), 0o600))

		cssSeenByGoBuild := filepath.Join(markers, "css-seen")
		goOutFile := filepath.Join(markers, "go-out")

		bin := stubBin(t, markers)
		writeStub(t, bin, "tailwindcss", "#!/bin/sh\n"+
			"in_file=\"\"\n"+
			"out_file=\"\"\n"+
			"while [ \"$#\" -gt 0 ]; do\n"+
			"  case \"$1\" in\n"+
			"    -i) in_file=\"$2\"; shift 2 ;;\n"+
			"    -o) out_file=\"$2\"; shift 2 ;;\n"+
			"    *) shift ;;\n"+
			"  esac\n"+
			"done\n"+
			"/bin/cp \"$in_file\" \"$out_file\"\n"+
			"exit 0\n")
		writeStub(t, bin, "go", "#!/bin/sh\n"+
			"/bin/cp ./web/static/main.css \""+cssSeenByGoBuild+"\"\n"+
			"printf '%s\\n' \"$@\" > \""+goOutFile+"\"\n"+
			"exit 0\n")

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", filepath.Join(authserverDir(t), "build.sh"))
		cmd.Dir = workDir
		cmd.Env = scriptEnv(bin, t.TempDir(), stackVariables...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "build.sh should succeed with stubbed tools; output=%q", string(out))
		seenCSS, err := os.ReadFile(cssSeenByGoBuild)
		require.NoError(t, err)
		assert.Equal(t, "/* ordinary-rule */\n", string(seenCSS))
		goArgs, err := os.ReadFile(goOutFile)
		require.NoError(t, err)
		assert.Contains(t, string(goArgs), "./tmp/goiabada-authserver")
		assert.NotContains(t, string(goArgs), "goiabada-authserver-cover")

		// Failure in tailwindcss stops build.sh before go build.
		failMarkers := t.TempDir()
		failBin := stubBin(t, failMarkers)
		writeStub(t, failBin, "tailwindcss", "#!/bin/sh\necho 'tailwind boom' >&2\nexit 1\n")
		writeStub(t, failBin, "go", "#!/bin/sh\ntouch \""+failMarkers+"/go\"\nexit 0\n")
		failCmd := exec.CommandContext(ctx, "bash", filepath.Join(authserverDir(t), "build.sh"))
		failCmd.Dir = workDir
		failCmd.Env = scriptEnv(failBin, t.TempDir(), stackVariables...)
		failOut, failErr := failCmd.CombinedOutput()
		require.Error(t, failErr, "build.sh must fail when tailwindcss fails; output=%q", string(failOut))
		assert.Contains(t, string(failOut), "Failed to build Tailwind CSS")
		assert.NotContains(t, toolsRun(t, failMarkers), "go")
	})

	t.Run("both callers run build-css.sh even when helper lacks execute bit", func(t *testing.T) {
		t.Parallel()
		srcDir := authserverDir(t)
		workDir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "tmp"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "web", "tailwindcss"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(workDir, "web", "static"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "tailwindcss", "input.css"), []byte("/* nonexec-rule */\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "static", "main.css"), []byte("/* stale */\n"), 0o600))

		for _, file := range []struct {
			name string
			mode os.FileMode
		}{
			{"build.sh", 0o755},
			{"run-tests.sh", 0o755},
			{"build-css.sh", 0o644},
		} {
			content, err := os.ReadFile(filepath.Join(srcDir, file.name))
			require.NoError(t, err)
			dst := filepath.Join(workDir, file.name)
			require.NoError(t, os.WriteFile(dst, content, file.mode))
			require.NoError(t, os.Chmod(dst, file.mode))
		}

		// 1. Ordinary build.sh must invoke build-css.sh without requiring +x on build-css.sh.
		markers := t.TempDir()
		cssSeen := filepath.Join(markers, "build-css-seen")
		bin := stubBin(t, markers)
		writeStub(t, bin, "tailwindcss", "#!/bin/sh\n"+
			"in_file=\"\"\nout_file=\"\"\n"+
			"while [ \"$#\" -gt 0 ]; do\n"+
			"  case \"$1\" in\n"+
			"    -i) in_file=\"$2\"; shift 2 ;;\n"+
			"    -o) out_file=\"$2\"; shift 2 ;;\n"+
			"    *) shift ;;\n"+
			"  esac\n"+
			"done\n"+
			"/bin/cp \"$in_file\" \"$out_file\"\nexit 0\n")
		writeStub(t, bin, "go", "#!/bin/sh\n"+
			"/bin/cp ./web/static/main.css \""+cssSeen+"\"\nexit 0\n")

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		buildCmd := exec.CommandContext(ctx, "bash", filepath.Join(workDir, "build.sh"))
		buildCmd.Dir = workDir
		buildCmd.Env = scriptEnv(bin, t.TempDir(), stackVariables...)
		buildOut, buildErr := buildCmd.CombinedOutput()
		require.NoError(t, buildErr, "build.sh must succeed when build-css.sh is 0644; output=%q", string(buildOut))
		gotBuildCSS, err := os.ReadFile(cssSeen)
		require.NoError(t, err)
		assert.Equal(t, "/* nonexec-rule */\n", string(gotBuildCSS))

		// 2. Integration --cover build in run-tests.sh must also invoke build-css.sh without +x.
		require.NoError(t, os.WriteFile(filepath.Join(workDir, "web", "static", "main.css"), []byte("/* stale-cover */\n"), 0o600))
		coverMarkers := t.TempDir()
		coverLogDir := filepath.Join(t.TempDir(), "logs")
		coverCSSSeen := filepath.Join(coverMarkers, "cover-css-seen")
		coverOrder := filepath.Join(coverMarkers, "cover-order")
		coverBin := stubBin(t, coverMarkers)
		writeStub(t, coverBin, "mkdir", recordingMkdirStub(coverMarkers, filepath.Dir(coverLogDir)))
		writeStub(t, coverBin, "tailwindcss", "#!/bin/sh\n"+
			"echo tailwindcss >> \""+coverOrder+"\"\n"+
			"in_file=\"\"\nout_file=\"\"\n"+
			"while [ \"$#\" -gt 0 ]; do\n"+
			"  case \"$1\" in\n"+
			"    -i) in_file=\"$2\"; shift 2 ;;\n"+
			"    -o) out_file=\"$2\"; shift 2 ;;\n"+
			"    *) shift ;;\n"+
			"  esac\n"+
			"done\n"+
			"/bin/cp \"$in_file\" \"$out_file\"\nexit 0\n")
		writeStub(t, coverBin, "go", "#!/bin/sh\n"+
			"if [ \"$1\" = \"build\" ]; then\n"+
			"  echo go-build >> \""+coverOrder+"\"\n"+
			"  /bin/cp ./web/static/main.css \""+coverCSSSeen+"\"\n"+
			"  exit 1\n"+
			"fi\nexit 1\n")

		coverCmd := scriptCommand(ctx, workDir, "--type", "integration", "--db", "sqlite", "--cover")
		coverCmd.Env = withEnv(scriptEnv(coverBin, t.TempDir(), stackVariables...),
			"TEST_LOG_DIR="+coverLogDir,
			"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
		)
		coverOut, _ := coverCmd.CombinedOutput()
		orderBytes, err := os.ReadFile(coverOrder)
		require.NoError(t, err, "run-tests.sh --cover must invoke tailwindcss and go build when build-css.sh is 0644; output=%q", string(coverOut))
		assert.Equal(t, []string{"tailwindcss", "go-build"}, strings.Fields(string(orderBytes)))
		gotCoverCSS, err := os.ReadFile(coverCSSSeen)
		require.NoError(t, err)
		assert.Equal(t, "/* nonexec-rule */\n", string(gotCoverCSS))
	})
}

// goTestParallelFlag parses -parallel from a recorded `go test` argument list (supporting both
// `-parallel N` and `-parallel=N`). It fails the test if -parallel appears without a parseable
// integer value.
func goTestParallelFlag(t *testing.T, args []string) (int, bool) {
	t.Helper()
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-parallel" {
			require.Less(t, i+1, len(args), "-parallel flag missing value in args %v", args)
			n, err := strconv.Atoi(args[i+1])
			require.NoErrorf(t, err, "-parallel value %q is not an integer in args %v", args[i+1], args)
			return n, true
		}
		if raw, ok := strings.CutPrefix(arg, "-parallel="); ok {
			n, err := strconv.Atoi(raw)
			require.NoErrorf(t, err, "-parallel value %q is not an integer in args %v", raw, args)
			return n, true
		}
	}
	return 0, false
}

// withoutEnv returns env with every entry matching any key in keys removed.
func withoutEnv(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(keys, k) {
			out = append(out, kv)
		}
	}
	return out
}

// TestRunTests_DataTierParallelFloor: in the data tier on engines that benefit from running at
// least eight tests at once (postgres and mssql), run-tests.sh passes -parallel with Go's
// runtime.GOMAXPROCS(0) raised to 8 when lower, and leaves Go's number alone when above 8.
// Engines that do not get faster (sqlite and mysql) and the integration tier receive no -parallel
// flag.
func TestRunTests_DataTierParallelFloor(t *testing.T) {
	t.Parallel()
	realGo, err := exec.LookPath("go")
	require.NoError(t, err, "pinned go binary must be on PATH")

	newGoRecorder := func(markers string) string {
		return "#!/bin/sh\n" +
			"if [ \"$1\" = \"run\" ] && [ \"$2\" = \"./cmd/droptestdb\" ]; then\n" +
			"  exit 0\n" +
			"fi\n" +
			"if [ \"$1\" = \"test\" ]; then\n" +
			"  touch \"" + markers + "/go\"\n" +
			"  printf '%s\\n' \"$@\" > \"" + markers + "/go-args\"\n" +
			"  exit 0\n" +
			"fi\n" +
			"exec \"" + realGo + "\" \"$@\"\n"
	}

	readGoArgs := func(t *testing.T, markers string) []string {
		t.Helper()
		raw, readErr := os.ReadFile(filepath.Join(markers, "go-args"))
		require.NoError(t, readErr, "stubbed go test did not run")
		trimmed := strings.TrimSuffix(string(raw), "\n")
		if trimmed == "" {
			return nil
		}
		return strings.Split(trimmed, "\n")
	}

	for _, db := range []string{"postgres", "mssql"} {
		t.Run("data "+db+" raises GOMAXPROCS=4 to -parallel 8", func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			logDir := filepath.Join(t.TempDir(), "logs")

			bin := stubBin(t, markers)
			writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
			writeStub(t, bin, "go", newGoRecorder(markers))

			env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
				"TEST_LOG_DIR="+logDir,
				"GOMAXPROCS=4",
			)
			status, stdout, stderr := runScriptWithOutput(t, authserverDir(t), env, "", "--type", "data", "--db", db, "--no-build")
			require.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)

			got, found := goTestParallelFlag(t, readGoArgs(t, markers))
			require.True(t, found, "data tier on %s with GOMAXPROCS=4 must pass -parallel", db)
			assert.Equal(t, 8, got)
		})

		t.Run("data "+db+" keeps GOMAXPROCS=12 above the floor", func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			logDir := filepath.Join(t.TempDir(), "logs")

			bin := stubBin(t, markers)
			writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
			writeStub(t, bin, "go", newGoRecorder(markers))

			env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
				"TEST_LOG_DIR="+logDir,
				"GOMAXPROCS=12",
			)
			status, stdout, stderr := runScriptWithOutput(t, authserverDir(t), env, "", "--type", "data", "--db", db, "--no-build")
			require.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)

			got, found := goTestParallelFlag(t, readGoArgs(t, markers))
			require.True(t, found, "data tier on %s with GOMAXPROCS=12 must pass -parallel", db)
			assert.GreaterOrEqual(t, got, 12, "GOMAXPROCS=12 must not be lowered to 8")
			assert.Equal(t, 12, got, "must follow Go's GOMAXPROCS rather than machine core count")
		})
	}

	t.Run("data mssql respects CPU affinity when GOMAXPROCS is unset", func(t *testing.T) {
		t.Parallel()
		tasksetPath, lookErr := exec.LookPath("taskset")
		if lookErr != nil {
			t.Skip("taskset not available on PATH")
		}
		markers := t.TempDir()
		lockDir := t.TempDir()
		logDir := filepath.Join(t.TempDir(), "logs")

		bin := stubBin(t, markers)
		writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
		writeStub(t, bin, "go", newGoRecorder(markers))

		env := withoutEnv(withEnv(scriptEnv(bin, lockDir, stackVariables...), "TEST_LOG_DIR="+logDir), "GOMAXPROCS")

		cpu := firstAllowedCPU(t, tasksetPath)

		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, tasksetPath, "-c", cpu, "bash",
			filepath.Join(authserverDir(t), "run-tests.sh"),
			"--type", "data", "--db", "mssql", "--no-build",
		)
		cmd.Dir = authserverDir(t)
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		require.NoError(t, runErr, "run-tests.sh under taskset -c %s failed: %s", cpu, string(out))

		got, found := goTestParallelFlag(t, readGoArgs(t, markers))
		require.True(t, found, "data tier on mssql restricted to 1 CPU via affinity must pass -parallel")
		assert.Equal(t, 8, got)
	})

	for _, db := range []string{"sqlite", "mysql"} {
		t.Run("data "+db+" keeps default command without -parallel", func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			logDir := filepath.Join(t.TempDir(), "logs")

			bin := stubBin(t, markers)
			writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
			writeStub(t, bin, "go", newGoRecorder(markers))

			env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
				"TEST_LOG_DIR="+logDir,
				"GOMAXPROCS=4",
			)
			status, stdout, stderr := runScriptWithOutput(t, authserverDir(t), env, "", "--type", "data", "--db", db, "--no-build")
			require.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)

			got, found := goTestParallelFlag(t, readGoArgs(t, markers))
			assert.False(t, found, "data tier on %s must not pass -parallel (got %d)", db, got)
		})
	}

	for _, db := range []string{"postgres", "mssql"} {
		t.Run("integration "+db+" carries no -parallel flag", func(t *testing.T) {
			t.Parallel()
			markers := t.TempDir()
			lockDir := t.TempDir()
			workDir := t.TempDir()
			logDir := filepath.Join(t.TempDir(), "logs")

			serverDir := filepath.Join(workDir, "tmp")
			require.NoError(t, os.MkdirAll(serverDir, 0o700))
			serverReadyFile := filepath.Join(markers, "server.ready")
			serverPidFile := filepath.Join(markers, "server.pid")
			writeStub(t, serverDir, "goiabada-authserver", "#!/bin/sh\n"+
				"exec >/dev/null 2>&1\n"+
				"printf '%s' \"$$\" > \""+serverPidFile+"\"\n"+
				"touch \""+serverReadyFile+"\"\n"+
				"i=0\n"+
				"while [ \"$i\" -lt 200 ]; do\n"+
				"  /bin/sleep 0.05\n"+
				"  i=$((i + 1))\n"+
				"done\n"+
				"exit 0\n")
			t.Cleanup(func() {
				b, readErr := os.ReadFile(serverPidFile)
				if readErr != nil {
					return
				}
				pid, convErr := strconv.Atoi(strings.TrimSpace(string(b)))
				if convErr == nil && pid > 0 {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			})

			bin := stubBin(t, markers)
			writeStub(t, bin, "mkdir", recordingMkdirStub(markers, filepath.Dir(logDir)))
			writeStub(t, bin, "curl", "#!/bin/sh\n"+
				"while [ ! -e \""+serverReadyFile+"\" ]; do /bin/sleep 0.01; done\n"+
				"printf '200'\nexit 0\n")
			writeStub(t, bin, "netstat", "#!/bin/sh\n"+
				"echo netstat >> \""+markers+"/cleanup\"\n"+
				"if [ -f \""+serverPidFile+"\" ]; then\n"+
				"  spid=$(/bin/cat \""+serverPidFile+"\")\n"+
				"  if kill -0 \"$spid\" 2>/dev/null; then\n"+
				"    printf 'tcp 0 0 0.0.0.0:19090 0.0.0.0:* LISTEN %s/goiabada-authserver\\n' \"$spid\"\n"+
				"  fi\n"+
				"fi\n"+
				"exit 0\n")
			writeStub(t, bin, "go", newGoRecorder(markers))

			env := withEnv(scriptEnv(bin, lockDir, stackVariables...),
				"TEST_LOG_DIR="+logDir,
				"GOMAXPROCS=4",
				"GOIABADA_AUTHSERVER_BASEURL=http://localhost:19090",
			)
			status, stdout, stderr := runScriptWithOutput(t, workDir, env, "", "--type", "integration", "--db", db, "--no-build")
			require.Equal(t, 0, status, "stdout=%q stderr=%q", stdout, stderr)

			got, found := goTestParallelFlag(t, readGoArgs(t, markers))
			assert.False(t, found, "integration tier on %s must not pass -parallel (got %d)", db, got)
		})
	}
}

// firstAllowedCPU returns one CPU ID permitted to the current process so taskset does not fail
// with EINVAL on runners whose cpuset omits CPU 0.
func firstAllowedCPU(t *testing.T, tasksetPath string) string {
	t.Helper()
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			rest, ok := strings.CutPrefix(line, "Cpus_allowed_list:")
			if !ok {
				continue
			}
			if cpu := firstCPUFromList(strings.TrimSpace(rest)); cpu != "" {
				return cpu
			}
		}
	}
	out, err := exec.Command(tasksetPath, "-pc", strconv.Itoa(os.Getpid())).CombinedOutput()
	require.NoError(t, err, "query allowed CPUs via taskset -pc: %s", string(out))
	if idx := strings.LastIndex(string(out), ":"); idx >= 0 {
		if cpu := firstCPUFromList(strings.TrimSpace(string(out[idx+1:]))); cpu != "" {
			return cpu
		}
	}
	t.Fatalf("could not determine an allowed CPU from taskset output %q", string(out))
	return ""
}

func firstCPUFromList(list string) string {
	if list == "" {
		return ""
	}
	firstToken := strings.SplitN(list, ",", 2)[0]
	firstCPU := strings.SplitN(firstToken, "-", 2)[0]
	firstCPU = strings.TrimSpace(firstCPU)
	if _, err := strconv.Atoi(firstCPU); err != nil {
		return ""
	}
	return firstCPU
}
