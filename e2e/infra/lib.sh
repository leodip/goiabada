# shellcheck shell=bash disable=SC2034
# SC2034: sourced, so the variables it sets are used by the scripts that source it.
# Shared by prepare.sh, verify.sh and teardown.sh: the environment's settings and a few helpers.
# Sourced, never run.

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_DIR="$E2E_DIR/.state"

# e2e/.env holds what differs per machine; anything already in the environment wins over it, so a
# CI job can set the same names as secrets. e2e/.lane, which e2e/lane.sh writes when it points this
# checkout at a lane on this computer, wins over both: a shell that exports E2E_VPS_HOST for the VPS
# must not send a lane checkout's build there.
if [[ -f "$E2E_DIR/.lane" ]]; then
  while IFS='=' read -r key value; do
    [[ -z "$key" || "$key" == \#* ]] && continue
    export "$key=$value"
  done < "$E2E_DIR/.lane"
fi
if [[ -f "$E2E_DIR/.env" ]]; then
  while IFS='=' read -r key value; do
    [[ -z "$key" || "$key" == \#* ]] && continue
    [[ -z "${!key:-}" ]] && export "$key=$value"
  done < "$E2E_DIR/.env"
fi

E2E_VPS_HOST="${E2E_VPS_HOST:-}"
E2E_VPS_USER="${E2E_VPS_USER:-root}"
# What the scripts call the server they deploy to, in what they print: this checkout's lane when
# e2e/.lane points it at one (e2e/lane.sh), the VPS otherwise. The tag marks the lines the
# server itself prints.
if [[ -n "${E2E_LANE:-}" ]]; then
  E2E_SERVER="lane $E2E_LANE" E2E_SERVER_TAG="lane $E2E_LANE"
else
  E2E_SERVER="the VPS" E2E_SERVER_TAG="vps"
fi
E2E_AUTH_HOST="${E2E_AUTH_HOST:-e2e-auth.goiabada.dev}"
E2E_ADMIN_HOST="${E2E_ADMIN_HOST:-e2e-admin.goiabada.dev}"
E2E_WEBTEST1_HOST="${E2E_WEBTEST1_HOST:-e2e-webtest1.goiabada.dev}"
E2E_WEBTEST2_HOST="${E2E_WEBTEST2_HOST:-e2e-webtest2.goiabada.dev}"
E2E_ADMIN_EMAIL="${E2E_ADMIN_EMAIL:-admin@goiabada.dev}"
E2E_DB="${E2E_DB:-postgres}"
# On the VPS: the Compose project's directory (and so its name), and the certificate's name.
E2E_REMOTE_DIR="${E2E_REMOTE_DIR:-/root/goiabada-e2e}"
E2E_CERT_NAME="${E2E_CERT_NAME:-e2e.goiabada.dev}"
# Mailpit catches the mail the auth server sends. Its web UI and API listen on the VPS's loopback only;
# e2e/test.sh reaches them through an SSH tunnel. Its default is tools.mailpit in src/authserver/versions.yaml,
# at CI's mirror of Docker Hub's image (#867), written here by ./version-manager.sh update.
E2E_MAILPIT_IMAGE="${E2E_MAILPIT_IMAGE:-ghcr.io/leodip/goiabada-ci/mailpit:v1.34.1}"
E2E_MAILPIT_PORT="${E2E_MAILPIT_PORT:-18025}"
# The test app (e2e/testapp), built on the VPS into this image and run twice, one container per test
# app host, on 127.0.0.1:9092 and 9093.
E2E_TESTAPP_IMAGE="${E2E_TESTAPP_IMAGE:-goiabada-e2e-testapp:local}"

E2E_ALL_HOSTS=("$E2E_AUTH_HOST" "$E2E_ADMIN_HOST" "$E2E_WEBTEST1_HOST" "$E2E_WEBTEST2_HOST")

# A network between this machine and the VPS can drop a connection that has carried nothing for a few
# minutes without telling either end, and from then on the connection hangs. The suite's tunnel to
# Mailpit sits idle between the tests that read mail, and on one such network it was dropped after
# between 210 and 270 seconds. A keepalive every 15 seconds keeps every connection the scripts open in
# use, and when four in a row go unanswered ssh ends the connection, within about a minute and a
# quarter, rather than leaving it to hang.
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4)
# A lane's host key is in a file of its own, which e2e/lane.sh writes, rather than in ~/.ssh/known_hosts,
# and its SSH listens on a port of its own so a host SSH server on 22 does not block it.
if [[ -n "${E2E_SSH_PORT:-}" ]]; then SSH_OPTS+=(-o "Port=$E2E_SSH_PORT"); fi
if [[ -n "${E2E_SSH_KNOWN_HOSTS:-}" ]]; then SSH_OPTS+=(-o "UserKnownHostsFile=$E2E_SSH_KNOWN_HOSTS"); fi
# shellcheck disable=SC2029 # the remote command is built on this side on purpose
ssh_vps() { ssh "${SSH_OPTS[@]}" "$E2E_VPS_USER@$E2E_VPS_HOST" "$@"; }
scp_vps() { scp -q "${SSH_OPTS[@]}" "$@"; }

# Keeps a tunnel from 127.0.0.1:<local port> here to 127.0.0.1:<remote port> on the VPS open until it is
# stopped. Whenever its ssh exits, because the keepalives found the connection dead or because it could
# not connect, the tunnel is opened again on the same port, so an address handed to the tests stays
# right. The wait before each try doubles while tries fail at once, up to 30 seconds, and each
# reopening is reported on standard error with the time. Run it in the background and stop it with
# kill, which ends its ssh too: keep_tunnel exits once its ssh has.
keep_tunnel() { # local_port remote_port
  local ssh_pid="" pause_pid="" status started delay=1
  trap 'kill $ssh_pid $pause_pid 2>/dev/null; wait $ssh_pid $pause_pid 2>/dev/null; exit 0' TERM
  while :; do
    started=$SECONDS
    ssh "${SSH_OPTS[@]}" -o ExitOnForwardFailure=yes -N -L "127.0.0.1:$1:127.0.0.1:$2" \
      "$E2E_VPS_USER@$E2E_VPS_HOST" &
    ssh_pid=$!
    wait "$ssh_pid"
    status=$?
    ssh_pid=""
    # A tunnel that stayed up for a minute was a working one: the next try comes after a second.
    if ((SECONDS - started >= 60)); then delay=1; fi
    warn "$(date +%T) the SSH tunnel to port $2 on $E2E_SERVER closed (ssh exited with $status): opening it again in ${delay}s"
    # In the background, so that a kill ends the wait at once rather than after the sleep.
    sleep "$delay" &
    pause_pid=$!
    wait "$pause_pid"
    pause_pid=""
    delay=$((delay * 2 > 30 ? 30 : delay * 2))
  done
}

# The records a public resolver answers for a name, one per line, through Cloudflare's DNS over
# HTTPS so no local resolver or dig is needed. A name under .test, which no public DNS holds (RFC 6761),
# is a lane's (e2e/lane.sh): this machine's resolver answers it, from its hosts file.
dns_answers() { # host type
  if [[ "$1" == *.test ]]; then
    python3 -c '
import socket, sys
family = {"A": socket.AF_INET, "AAAA": socket.AF_INET6}[sys.argv[2]]
try:
    answers = socket.getaddrinfo(sys.argv[1], None, family, socket.SOCK_STREAM)
except socket.gaierror:
    answers = []
for address in dict.fromkeys(a[4][0] for a in answers):
    print(address)
' "$1" "$2"
    return
  fi
  curl -fsS --max-time 10 -H 'accept: application/dns-json' \
    "https://cloudflare-dns.com/dns-query?name=$1&type=$2" |
    python3 -c '
import json, sys
types = {"A": 1, "AAAA": 28}
for answer in json.load(sys.stdin).get("Answer", []):
    if answer["type"] == types[sys.argv[1]]:
        print(answer["data"])
' "$2"
}

if [[ -t 1 ]]; then BOLD=$'\e[1m'; RED=$'\e[31m'; GREEN=$'\e[32m'; YELLOW=$'\e[33m'; RESET=$'\e[0m'
else BOLD=; RED=; GREEN=; YELLOW=; RESET=; fi
step() { printf '\n%s==> %s%s\n' "$BOLD" "$*" "$RESET"; }
warn() { printf '%sWARN%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die()  { printf '%sERROR%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

# The newest published release's tag, from GitHub's API.
latest_release_tag() {
  curl -fsS --max-time 15 https://api.github.com/repos/leodip/goiabada/releases/latest |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"])'
}

# The Playwright suite's packages, installed the first time and when package-lock.json changes, and its
# browsers: Chromium, and Firefox and WebKit for the spec that keeps the focus clear of the console's
# header. Playwright skips a browser already installed, so a machine that had only Chromium gets the
# other two on its next run. WebKit also needs system libraries, installed once by hand (README.md).
# Run from anywhere; leaves the working directory as it was.
ensure_suite_packages() {
  command -v npm >/dev/null || die "npm is not installed"
  local suite="$E2E_DIR/playwright"
  if [[ ! -d "$suite/node_modules" || "$suite/package-lock.json" -nt "$suite/node_modules/.package-lock.json" ]]; then
    step "Installing the suite's packages"
    (cd "$suite" && npm ci --no-fund --no-audit) || die "npm ci failed"
  fi
  (cd "$suite" && npx playwright install chromium firefox webkit) || die "could not install Chromium, Firefox and WebKit"
}

# The e2e suite and the rate-limits suite each hold this for their run, so they never run at once: the
# rate-limits suite switches the limiter on for the whole environment, and restarts the auth server.
hold_suite_lock() {
  command -v flock >/dev/null || die "flock is not installed"
  mkdir -p "$STATE_DIR"
  exec 9>"$STATE_DIR/suite.lock"
  flock -n 9 || die "a run of the e2e suite or the rate-limits suite holds e2e/.state/suite.lock"
}

# The scripts that reach the VPS call this first.
require_vps() {
  [[ -n "$E2E_VPS_HOST" ]] || die "set E2E_VPS_HOST, the VPS address, in e2e/.env or the environment (see e2e/.env.example)"
}

# Turns the auth server's Turnstile challenge off in the e2e environment, before a suite's browser
# signs in. It is off already, unless a run of the Turnstile spec was killed with it on: then every
# sign-in is refused, the setup step's included, so nothing in the browser could turn it off. The
# auth server's recover command does it without signing in. It names no user, ends no sessions and
# keeps the keys, and changes nothing when the challenge is already off.
turnstile_off() {
  local out
  out="$(ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && docker compose run --rm -T goiabada-authserver recover --disable-turnstile" 2>&1)" || {
    printf '%s\n' "$out" >&2
    die "could not turn the Turnstile challenge off on $E2E_VPS_HOST"
  }
  if grep -q 'turnstile challenge turned off' <<<"$out"; then
    warn "the Turnstile challenge was on: turned it off"
  else
    echo "The Turnstile challenge is off."
  fi
}
