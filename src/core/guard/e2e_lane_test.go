//go:build linux

package guard

// Behavioral tests for e2e/lane.sh and e2e/deploy.sh --show.
// They copy the scripts into a temporary workspace and stub docker, ssh, and certutil so every test
// runs without touching any real lane, Docker daemon, or user certificate store.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// laneStubDocker simulates Docker image tags, labels, containers, and volumes inside $DOCKER_STATE
// with enough fidelity to test overlapping old/new launchers and container recreation.
// When INTERLEAVE_OLD_BUILD is set, the first `docker build` triggers an overlapping old-launcher
// build of goiabada-e2e-lane:local (port 22, made=oldmade000000000) before returning, reproducing
// two worktrees racing on different lanes.
const laneStubDocker = `#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$DOCKER_STATE/images" "$DOCKER_STATE/tags" "$DOCKER_STATE/containers"
echo "docker $*" >>"$DOCKER_STATE/log"

next_id() {
  local n=$(( $(cat "$DOCKER_STATE/seq" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$DOCKER_STATE/seq"
  printf 'sha256:img-%04d' "$n"
}

case "$1" in
  build)
    shift
    made="" tag="" ctx=""
    while (($# > 0)); do
      case "$1" in
        -q) shift ;;
        --label)
          if [[ "$2" == goiabada-lane.made=* ]]; then made="${2#goiabada-lane.made=}"; fi
          shift 2 ;;
        -t) tag="$2"; shift 2 ;;
        -f) shift 2 ;;
        *) ctx="$1"; shift ;;
      esac
    done
    port="$(awk '$1 == "Port" {print $2; exit}' "$ctx/sshd_config" 2>/dev/null || echo 22)"
    id="$(next_id)"
    mkdir -p "$DOCKER_STATE/images/$id"
    printf '%s\n' "$made" >"$DOCKER_STATE/images/$id/made"
    printf '%s\n' "$port" >"$DOCKER_STATE/images/$id/port"
    printf '%s\n' "$id" >"$DOCKER_STATE/tags/$tag"
    if [[ -n "${INTERLEAVE_OLD_BUILD:-}" && ! -f "$DOCKER_STATE/interleaved" ]]; then
      touch "$DOCKER_STATE/interleaved"
      old_id="$(next_id)"
      mkdir -p "$DOCKER_STATE/images/$old_id"
      printf '%s\n' "oldmade000000000" >"$DOCKER_STATE/images/$old_id/made"
      printf '%s\n' "22" >"$DOCKER_STATE/images/$old_id/port"
      printf '%s\n' "$old_id" >"$DOCKER_STATE/tags/goiabada-e2e-lane:local"
    fi
    printf '%s\n' "$id"
    ;;
  run)
    shift
    name="" label_made="" pub_port="" ref=""
    while (($# > 0)); do
      case "$1" in
        -d|--privileged) shift ;;
        --name) name="$2"; shift 2 ;;
        --label)
          if [[ "$2" == goiabada-lane.made=* ]]; then label_made="${2#goiabada-lane.made=}"; fi
          shift 2 ;;
        -p)
          IFS=':' read -r _ host_p _ <<<"$2"
          if [[ "$host_p" != "80" && "$host_p" != "443" ]]; then pub_port="$host_p"; fi
          shift 2 ;;
        --hostname|--restart|--sysctl|-e|-v) shift 2 ;;
        *) ref="$1"; shift ;;
      esac
    done
    if [[ -f "$DOCKER_STATE/tags/$ref" ]]; then
      id="$(cat "$DOCKER_STATE/tags/$ref")"
    else
      id="$ref"
    fi
    img_made="$(cat "$DOCKER_STATE/images/$id/made")"
    effective_made="${label_made:-$img_made}"
    mkdir -p "$DOCKER_STATE/containers/$name"
    printf 'true\n' >"$DOCKER_STATE/containers/$name/running"
    printf '%s\n' "$id" >"$DOCKER_STATE/containers/$name/image"
    printf '%s\n' "$ref" >"$DOCKER_STATE/containers/$name/config_image"
    printf '%s\n' "$effective_made" >"$DOCKER_STATE/containers/$name/made"
    printf '%s\n' "$pub_port" >"$DOCKER_STATE/containers/$name/pub_port"
    printf '%s\n' "cid-$name"
    ;;
  inspect)
    shift
    fmt=""
    if [[ "$1" == "-f" ]]; then fmt="$2"; shift 2; fi
    target="$1"
    if [[ ! -d "$DOCKER_STATE/containers/$target" ]]; then exit 1; fi
    running="$(cat "$DOCKER_STATE/containers/$target/running")"
    made="$(cat "$DOCKER_STATE/containers/$target/made")"
    image="$(cat "$DOCKER_STATE/containers/$target/image")"
    cfg_image="$(cat "$DOCKER_STATE/containers/$target/config_image")"
    out="$fmt"
    out="${out//'{{.State.Running}}'/$running}"
    out="${out//'{{index .Config.Labels "goiabada-lane.made"}}'/$made}"
    out="${out//'{{.Image}}'/$image}"
    out="${out//'{{.Config.Image}}'/$cfg_image}"
    printf '%s\n' "$out"
    ;;
  image)
    shift
    case "$1" in
      inspect)
        shift
        fmt=""
        if [[ "$1" == "-f" ]]; then fmt="$2"; shift 2; fi
        target="$1"
        if [[ -f "$DOCKER_STATE/tags/$target" ]]; then target="$(cat "$DOCKER_STATE/tags/$target")"; fi
        if [[ ! -d "$DOCKER_STATE/images/$target" ]]; then exit 1; fi
        made="$(cat "$DOCKER_STATE/images/$target/made")"
        out="$fmt"
        out="${out//'{{index .Config.Labels "goiabada-lane.made"}}'/$made}"
        printf '%s\n' "$out"
        ;;
    esac
    ;;
  rm)
    shift
    if [[ "$1" == "-f" ]]; then shift; fi
    rm -rf "$DOCKER_STATE/containers/$1"
    ;;
  start)
    shift
    printf 'true\n' >"$DOCKER_STATE/containers/$1/running"
    ;;
  logs)
    echo "stub docker logs"
    ;;
  volume)
    echo "unexpected volume command: $*" >&2
    exit 1
    ;;
esac
`

// laneStubSSH verifies that ssh connects on the port published by the target lane's container AND
// that the container's underlying image actually runs sshd on that same port.
const laneStubSSH = `#!/usr/bin/env bash
set -euo pipefail
port=22
dest=""
while (($# > 0)); do
  case "$1" in
    -p) port="$2"; shift 2 ;;
    -o) shift 2 ;;
    root@127.0.2.*) dest="$1"; shift; break ;;
    *) shift ;;
  esac
done
n="${dest#root@127.0.2.}"
cdir="$DOCKER_STATE/containers/goiabada-lane-$n"
[[ -d "$cdir" ]] || exit 255
pub_port="$(cat "$cdir/pub_port")"
img_id="$(cat "$cdir/image")"
img_port="$(cat "$DOCKER_STATE/images/$img_id/port")"
if [[ "$port" == "$pub_port" && "$port" == "$img_port" ]]; then
  exit 0
fi
exit 255
`

const laneStubGetent = `#!/usr/bin/env bash
# Answer 127.0.2.<n> for *.lane<n>.goiabada.test.
host="$2"
if [[ "$host" =~ \.lane([1-9])\.goiabada\.test$ ]]; then
  echo "127.0.2.${BASH_REMATCH[1]} STREAM $host"
  exit 0
fi
exit 2
`

const laneStubSleep = `#!/usr/bin/env bash
# Fast stub so a failing readiness loop does not stall tests.
n=$(( $(cat "$DOCKER_STATE/sleeps" 2>/dev/null || echo 0) + 1 ))
echo "$n" >"$DOCKER_STATE/sleeps"
if ((n >= 2)); then
  # Let the script fail fast once ssh has clearly rejected the wrong port.
  exit 1
fi
exit 0
`

// copyLaneTree copies e2e/lane.sh and e2e/lane/* into a temporary workspace so tests never touch
// this checkout's e2e/.lane or e2e/.state.
func copyLaneTree(t *testing.T) (repoDir, e2eDir, made string) {
	t.Helper()
	repoRoot := filepath.Dir(SourceRoot(t))
	tmp := t.TempDir()
	e2eDir = filepath.Join(tmp, "e2e")
	laneFilesDir := filepath.Join(e2eDir, "lane")
	require.NoError(t, os.MkdirAll(laneFilesDir, 0o755))

	laneSh, err := os.ReadFile(filepath.Join(repoRoot, "e2e", "lane.sh"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(e2eDir, "lane.sh"), laneSh, 0o755))

	entries, err := os.ReadDir(filepath.Join(repoRoot, "e2e", "lane"))
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		data, readErr := os.ReadFile(filepath.Join(repoRoot, "e2e", "lane", name))
		require.NoError(t, readErr)
		require.NoError(t, os.WriteFile(filepath.Join(laneFilesDir, name), data, 0o644))
		h.Write(data)
	}
	made = hex.EncodeToString(h.Sum(nil))[:16]
	return tmp, e2eDir, made
}

func setupLaneStubEnv(t *testing.T, repoDir string) (binDir, homeDir, dockerState string) {
	t.Helper()
	binDir = filepath.Join(repoDir, "bin")
	homeDir = filepath.Join(repoDir, "home")
	dockerState = filepath.Join(repoDir, "docker-state")
	require.NoError(t, os.MkdirAll(binDir, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(homeDir, ".ssh"), 0o700))
	require.NoError(t, os.MkdirAll(dockerState, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(homeDir, ".ssh", "id_ed25519.pub"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@local\n"), 0o644))
	// Pre-create ssl-dhparams.pem so tests do not spend seconds generating 2048-bit DH params.
	caDir := filepath.Join(homeDir, ".local", "share", "goiabada-e2e-lanes", "ca")
	require.NoError(t, os.MkdirAll(caDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(caDir, "ssl-dhparams.pem"), []byte("stub-dhparams\n"), 0o644))

	require.NoError(t, os.WriteFile(filepath.Join(binDir, "docker"), []byte(laneStubDocker), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "ssh"), []byte(laneStubSSH), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "getent"), []byte(laneStubGetent), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "sleep"), []byte(laneStubSleep), 0o755))
	return binDir, homeDir, dockerState
}

func TestE2ELane_OverlappingOldAndNewLaunchesKeepMatchingImages(t *testing.T) {
	t.Parallel()
	t.Run("new builds then old builds before new runs", func(t *testing.T) {
		t.Parallel()
		repoDir, e2eDir, made := copyLaneTree(t)
		binDir, homeDir, dockerState := setupLaneStubEnv(t, repoDir)

		cmd := exec.Command("bash", filepath.Join(e2eDir, "lane.sh"), "up", "2")
		cmd.Env = []string{
			"PATH=" + binDir + ":" + os.Getenv("PATH"),
			"HOME=" + homeDir,
			"DOCKER_STATE=" + dockerState,
			"INTERLEAVE_OLD_BUILD=1",
		}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "new launcher failed after interleaved old build:\n%s", out)

		cdir := filepath.Join(dockerState, "containers", "goiabada-lane-2")
		imgID, err := os.ReadFile(filepath.Join(cdir, "image"))
		require.NoError(t, err)
		imgPort, err := os.ReadFile(filepath.Join(dockerState, "images", strings.TrimSpace(string(imgID)), "port"))
		require.NoError(t, err)
		imgMade, err := os.ReadFile(filepath.Join(dockerState, "images", strings.TrimSpace(string(imgID)), "made"))
		require.NoError(t, err)
		assert.Equal(t, "2222", strings.TrimSpace(string(imgPort)), "lane 2 must run the port-2222 image")
		assert.Equal(t, made, strings.TrimSpace(string(imgMade)), "lane 2's image must carry the new marker")

		// Legacy tag must still point to the old launcher's port-22 image.
		legacyID, err := os.ReadFile(filepath.Join(dockerState, "tags", "goiabada-e2e-lane:local"))
		require.NoError(t, err)
		legacyPort, err := os.ReadFile(filepath.Join(dockerState, "images", strings.TrimSpace(string(legacyID)), "port"))
		require.NoError(t, err)
		assert.Equal(t, "22", strings.TrimSpace(string(legacyPort)), "legacy tag must remain on the old launcher's image")
	})

	t.Run("old builds then new builds before old runs", func(t *testing.T) {
		t.Parallel()
		repoDir, e2eDir, made := copyLaneTree(t)
		binDir, homeDir, dockerState := setupLaneStubEnv(t, repoDir)

		// Step 1: old launcher builds goiabada-e2e-lane:local (port 22) for lane 3.
		oldImgDir := filepath.Join(dockerState, "images", "sha256:img-old")
		require.NoError(t, os.MkdirAll(oldImgDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(oldImgDir, "made"), []byte("oldmade000000000\n"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(oldImgDir, "port"), []byte("22\n"), 0o644))
		require.NoError(t, os.MkdirAll(filepath.Join(dockerState, "tags"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dockerState, "tags", "goiabada-e2e-lane:local"), []byte("sha256:img-old\n"), 0o644))

		// Step 2: new launcher runs on lane 2 before the old launcher starts lane 3.
		cmd := exec.Command("bash", filepath.Join(e2eDir, "lane.sh"), "up", "2")
		cmd.Env = []string{
			"PATH=" + binDir + ":" + os.Getenv("PATH"),
			"HOME=" + homeDir,
			"DOCKER_STATE=" + dockerState,
		}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "new launcher failed:\n%s", out)

		// Step 3: old launcher now starts lane 3 from goiabada-e2e-lane:local on port 22.
		oldRun := exec.Command(filepath.Join(binDir, "docker"),
			"run", "-d", "--name", "goiabada-lane-3", "--label", "goiabada-lane.made=oldmade000000000",
			"-p", "127.0.2.3:22:22", "-p", "127.0.2.3:80:80", "-p", "127.0.2.3:443:443",
			"goiabada-e2e-lane:local")
		oldRun.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH"), "DOCKER_STATE=" + dockerState}
		out, err = oldRun.CombinedOutput()
		require.NoError(t, err, "%s", out)

		// Both lanes must now answer SSH on their own port from matching images.
		for _, tc := range []struct {
			lane, port, wantMade string
		}{
			{"2", "2222", made},
			{"3", "22", "oldmade000000000"},
		} {
			sshCheck := exec.Command(filepath.Join(binDir, "ssh"), "-p", tc.port, "root@127.0.2."+tc.lane, "true")
			sshCheck.Env = []string{"DOCKER_STATE=" + dockerState}
			require.NoError(t, sshCheck.Run(), "lane %s failed SSH on port %s", tc.lane, tc.port)

			cdir := filepath.Join(dockerState, "containers", "goiabada-lane-"+tc.lane)
			imgID, err := os.ReadFile(filepath.Join(cdir, "image"))
			require.NoError(t, err)
			imgMade, err := os.ReadFile(filepath.Join(dockerState, "images", strings.TrimSpace(string(imgID)), "made"))
			require.NoError(t, err)
			assert.Equal(t, tc.wantMade, strings.TrimSpace(string(imgMade)))
		}
	})
}

func TestE2ELane_MismatchedContainerRecreatedKeepingVolume(t *testing.T) {
	t.Parallel()
	repoDir, e2eDir, made := copyLaneTree(t)
	binDir, homeDir, dockerState := setupLaneStubEnv(t, repoDir)

	// Seed a corrupted lane 2 container: container label was forged to the new marker while its
	// underlying image is the old port-22 image (and Config.Image is the legacy tag).
	oldImgDir := filepath.Join(dockerState, "images", "sha256:img-old")
	require.NoError(t, os.MkdirAll(oldImgDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(oldImgDir, "made"), []byte("oldmade000000000\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(oldImgDir, "port"), []byte("22\n"), 0o644))

	cdir := filepath.Join(dockerState, "containers", "goiabada-lane-2")
	require.NoError(t, os.MkdirAll(cdir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cdir, "running"), []byte("true\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cdir, "image"), []byte("sha256:img-old\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cdir, "config_image"), []byte("goiabada-e2e-lane:local\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cdir, "made"), []byte(made+"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cdir, "pub_port"), []byte("2222\n"), 0o644))

	cmd := exec.Command("bash", filepath.Join(e2eDir, "lane.sh"), "up", "2")
	cmd.Env = []string{
		"PATH=" + binDir + ":" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"DOCKER_STATE=" + dockerState,
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "expected mismatched container to be recreated:\n%s", out)

	imgID, err := os.ReadFile(filepath.Join(cdir, "image"))
	require.NoError(t, err)
	imgPort, err := os.ReadFile(filepath.Join(dockerState, "images", strings.TrimSpace(string(imgID)), "port"))
	require.NoError(t, err)
	assert.Equal(t, "2222", strings.TrimSpace(string(imgPort)))

	logBytes, err := os.ReadFile(filepath.Join(dockerState, "log"))
	require.NoError(t, err)
	logStr := string(logBytes)
	assert.Contains(t, logStr, "docker rm -f goiabada-lane-2")
	assert.NotContains(t, logStr, "docker volume rm")
}

// stubCertutil simulates NSS certutil -N / -A / -L / -D against <db>/cert9.db (one nickname per line),
// matching real certutil's exit 255 when a database or requested nickname does not exist.
const stubCertutil = `#!/usr/bin/env bash
set -euo pipefail
db="" op="" nick=""
while (($# > 0)); do
  case "$1" in
    -d) db="${2#sql:}"; shift 2 ;;
    -N) op="init"; shift ;;
    -A) op="add"; shift ;;
    -L) op="list"; shift ;;
    -D) op="del"; shift ;;
    -n) nick="$2"; shift 2 ;;
    -t|-i) shift 2 ;;
    --empty-password) shift ;;
    *) shift ;;
  esac
done
case "$op" in
  init)
    [[ -d "$db" ]] || exit 255
    : >>"$db/cert9.db"
    ;;
  add)
    [[ -f "$db/cert9.db" ]] || exit 255
    printf '%s\n' "$nick" >>"$db/cert9.db"
    ;;
  list)
    [[ -f "$db/cert9.db" ]] || exit 255
    if [[ -n "$nick" ]]; then
      grep -Fxq "$nick" "$db/cert9.db" || exit 255
    else
      cat "$db/cert9.db"
    fi
    ;;
  del)
    [[ -f "$db/cert9.db" ]] || exit 255
    grep -Fxq "$nick" "$db/cert9.db" || exit 255
    grep -Fxv "$nick" "$db/cert9.db" >"$db/cert9.db.tmp" || true
    mv "$db/cert9.db.tmp" "$db/cert9.db"
    ;;
  *) exit 1 ;;
esac
`

func TestE2ELane_TrustRespectsChromiumNSSStore(t *testing.T) {
	t.Parallel()
	repoDir, e2eDir, _ := copyLaneTree(t)
	readmeBytes, err := os.ReadFile(filepath.Join(filepath.Dir(SourceRoot(t)), "e2e", "README.md"))
	require.NoError(t, err)
	readme := string(readmeBytes)

	// Extract the undo NSS lines from e2e/README.md (everything between update-ca-certificates --fresh
	// and rm -rf ... goiabada-e2e-lanes).
	var undoLines []string
	inUndo := false
	for _, line := range strings.Split(readme, "\n") {
		if strings.Contains(line, "update-ca-certificates --fresh") {
			inUndo = true
			continue
		}
		if inUndo {
			if strings.Contains(line, "rm -rf") && strings.Contains(line, "goiabada-e2e-lanes") {
				break
			}
			undoLines = append(undoLines, line)
		}
	}
	require.NotEmpty(t, undoLines, "undo NSS lines not found in e2e/README.md")
	undoScript := strings.Join(undoLines, "\n")

	for _, tc := range []struct {
		name               string
		seedLegacy         bool
		seedXDG            bool
		addLegacyAfterInit bool
		wantLegacyExists   bool
	}{
		{name: "existing XDG store keeps XDG active", seedXDG: true, wantLegacyExists: false},
		{name: "existing legacy store uses legacy", seedLegacy: true, wantLegacyExists: true},
		{name: "fresh user creates XDG store not legacy", wantLegacyExists: false},
		{name: "XDG setup then legacy store created before undo", seedXDG: true, addLegacyAfterInit: true, wantLegacyExists: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := filepath.Join(t.TempDir(), "home")
			xdg := filepath.Join(home, "xdg data")
			bin := filepath.Join(t.TempDir(), "bin")
			require.NoError(t, os.MkdirAll(home, 0o755))
			require.NoError(t, os.MkdirAll(bin, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(bin, "certutil"), []byte(stubCertutil), 0o755))

			legacyDB := filepath.Join(home, ".pki", "nssdb")
			xdgDB := filepath.Join(xdg, "pki", "nssdb")
			if tc.seedLegacy {
				require.NoError(t, os.MkdirAll(legacyDB, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(legacyDB, "cert9.db"), []byte("Existing Local CA\n"), 0o644))
			}
			if tc.seedXDG {
				require.NoError(t, os.MkdirAll(xdgDB, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(xdgDB, "cert9.db"), []byte("Existing Local CA\n"), 0o644))
			}

			env := []string{
				"PATH=" + bin + ":" + os.Getenv("PATH"),
				"HOME=" + home,
				"XDG_DATA_HOME=" + xdg,
			}

			trustCmd := exec.Command("bash", filepath.Join(e2eDir, "lane.sh"), "trust", "1")
			trustCmd.Env = env
			trustOut, err := trustCmd.CombinedOutput()
			require.NoError(t, err, "%s", trustOut)
			trustStr := string(trustOut)
			assert.Contains(t, trustStr, "trust anchor's name constraints", "trust output should carry the trust-anchor qualifier")

			// Extract lines after `sudo apt-get install -y libnss3-tools`.
			var nssInstallLines []string
			afterApt := false
			for _, line := range strings.Split(trustStr, "\n") {
				if strings.Contains(line, "libnss3-tools") {
					afterApt = true
					continue
				}
				if afterApt && strings.TrimSpace(line) != "" {
					nssInstallLines = append(nssInstallLines, line)
				}
			}
			require.NotEmpty(t, nssInstallLines, "no NSS install commands printed:\n%s", trustStr)

			installCmd := exec.Command("bash", "-euo", "pipefail", "-c", strings.Join(nssInstallLines, "\n"))
			installCmd.Env = env
			out, err := installCmd.CombinedOutput()
			require.NoError(t, err, "NSS install commands failed:\n%s", out)

			_, legacyStatErr := os.Stat(legacyDB)
			if tc.wantLegacyExists {
				require.NoError(t, legacyStatErr, "expected legacy NSS dir to exist")
			} else {
				assert.True(t, os.IsNotExist(legacyStatErr), "must not create legacy ~/.pki/nssdb when it did not exist")
			}

			activeDB := xdgDB
			if tc.wantLegacyExists {
				activeDB = legacyDB
			}
			dbAfterAdd, err := os.ReadFile(filepath.Join(activeDB, "cert9.db"))
			require.NoError(t, err)
			assert.Contains(t, string(dbAfterAdd), "Goiabada e2e lanes")
			if tc.seedLegacy || tc.seedXDG {
				assert.Contains(t, string(dbAfterAdd), "Existing Local CA")
			}

			if tc.addLegacyAfterInit {
				require.NoError(t, os.MkdirAll(legacyDB, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(legacyDB, "cert9.db"), []byte("Legacy Local CA\n"), 0o644))
			}

			// Run the documented undo commands and verify the lane CA is gone while existing CAs remain.
			undoCmd := exec.Command("bash", "-euo", "pipefail", "-c", undoScript)
			undoCmd.Env = env
			out, err = undoCmd.CombinedOutput()
			require.NoError(t, err, "NSS undo commands failed:\n%s", out)

			dbAfterUndo, err := os.ReadFile(filepath.Join(activeDB, "cert9.db"))
			require.NoError(t, err)
			assert.NotContains(t, string(dbAfterUndo), "Goiabada e2e lanes")
			if tc.seedLegacy || tc.seedXDG {
				assert.Contains(t, string(dbAfterUndo), "Existing Local CA")
			}
			if tc.addLegacyAfterInit {
				legacyAfterUndo, err := os.ReadFile(filepath.Join(legacyDB, "cert9.db"))
				require.NoError(t, err)
				assert.Contains(t, string(legacyAfterUndo), "Legacy Local CA")
				assert.NotContains(t, string(legacyAfterUndo), "Goiabada e2e lanes")
			}
		})
	}
	_ = repoDir
}

func TestE2EDeploy_ShowQuotesKnownHostsPath(t *testing.T) {
	t.Parallel()
	repoRoot := filepath.Dir(SourceRoot(t))
	deploySrc, err := os.ReadFile(filepath.Join(repoRoot, "e2e", "deploy.sh"))
	require.NoError(t, err)
	libSrc, err := os.ReadFile(filepath.Join(repoRoot, "e2e", "infra", "lib.sh"))
	require.NoError(t, err)

	runShow := func(t *testing.T, laneSettings string) []string {
		t.Helper()
		tmp := t.TempDir()
		e2eDir := filepath.Join(tmp, "e2e")
		require.NoError(t, os.MkdirAll(filepath.Join(e2eDir, "infra"), 0o755))
		require.NoError(t, os.MkdirAll(filepath.Join(e2eDir, ".state"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(e2eDir, "deploy.sh"), deploySrc, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(e2eDir, "infra", "lib.sh"), libSrc, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(e2eDir, ".state", "environment.env"), []byte(
			"E2E_TAG=e2e-test\nE2E_PREPARED_AT=now\nE2E_AUTH_URL=https://auth.example\nE2E_ADMIN_URL=https://admin.example\nE2E_WEBTEST1_URL=https://w1.example\nE2E_WEBTEST2_URL=https://w2.example\nE2E_ADMIN_EMAIL=admin@example\n",
		), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(e2eDir, ".state", "admin-password"), []byte("pw\n"), 0o644))
		if laneSettings != "" {
			require.NoError(t, os.WriteFile(filepath.Join(e2eDir, ".lane"), []byte(laneSettings), 0o600))
		}

		cmd := exec.Command("bash", filepath.Join(e2eDir, "deploy.sh"), "--show")
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + tmp,
			"E2E_VPS_HOST=vps.example",
			"E2E_VPS_USER=root",
		}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)

		var mailLine string
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "Mail") {
				mailLine = strings.TrimSpace(strings.TrimPrefix(trimmed, "Mail"))
				break
			}
		}
		require.NotEmpty(t, mailLine, "Mail line not found in deploy.sh --show:\n%s", out)

		// Parse the printed command line through bash exactly as a user pasting it would.
		parseCmd := exec.Command("bash", "-c", `eval "set -- $1"; printf '%s\n' "$@"`, "bash", mailLine)
		parsed, err := parseCmd.CombinedOutput()
		require.NoError(t, err, "could not parse printed command %q: %s", mailLine, parsed)
		return strings.Split(strings.TrimRight(string(parsed), "\n"), "\n")
	}

	parseSSHConfig := func(t *testing.T, argv []string) map[string][]string {
		t.Helper()
		require.NotEmpty(t, argv)
		require.Equal(t, "ssh", argv[0])
		args := append([]string{"-F", "/dev/null", "-G"}, argv[1:]...)
		out, err := exec.Command("ssh", args...).CombinedOutput()
		require.NoError(t, err, "ssh -G failed for %q:\n%s", argv, out)
		cfg := make(map[string][]string)
		for _, line := range strings.Split(string(out), "\n") {
			key, val, ok := strings.Cut(line, " ")
			if ok {
				cfg[key] = append(cfg[key], val)
			}
		}
		return cfg
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{
			name: "lane with spaces in known_hosts path",
			path: "/tmp/lane data/lane-1/known_hosts",
		},
		{
			name: "lane with whitespace and embedded quotes in known_hosts path",
			path: `/tmp/lane 's "data"/lane-1/known_hosts`,
		},
		{
			name: "lane with backslashes, double quotes, and percent in known_hosts path",
			path: `/tmp/a\b \"c\" 100%/lane-1/known_hosts`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lane := "E2E_LANE=1\nE2E_VPS_HOST=127.0.2.1\nE2E_VPS_USER=root\nE2E_SSH_PORT=2222\nE2E_SSH_KNOWN_HOSTS=" + tc.path + "\n"
			argv := runShow(t, lane)
			cfg := parseSSHConfig(t, argv)
			assert.Equal(t, []string{"root"}, cfg["user"])
			assert.Equal(t, []string{"127.0.2.1"}, cfg["hostname"])
			assert.Equal(t, []string{"2222"}, cfg["port"])
			assert.Equal(t, []string{tc.path}, cfg["userknownhostsfile"])
		})
	}

	t.Run("VPS without lane settings", func(t *testing.T) {
		t.Parallel()
		argv := runShow(t, "")
		assert.Equal(t, []string{
			"ssh",
			"-o", "ServerAliveInterval=15",
			"-N",
			"-L", "8025:127.0.0.1:18025",
			"root@vps.example",
		}, argv)
		cfg := parseSSHConfig(t, argv)
		assert.Equal(t, []string{"root"}, cfg["user"])
		assert.Equal(t, []string{"vps.example"}, cfg["hostname"])
		assert.Equal(t, []string{"22"}, cfg["port"])
	})
}
