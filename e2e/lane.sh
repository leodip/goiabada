#!/usr/bin/env bash
# Lanes: e2e environments on this computer, each a machine that stands in for the e2e VPS
# (e2e/lane/Dockerfile), with its own names, certificate, Docker engine and data. Point a checkout at
# a lane, and its e2e scripts build, test and show that lane instead of the VPS.
#
#   e2e/lane.sh up <n>        start lane n (1 to 9) and point this checkout at it (e2e/.lane)
#   e2e/lane.sh down <n>      stop lane n and remove its machine; --purge also drops its Docker cache
#   e2e/lane.sh status        the lanes on this computer, and which one this checkout uses
#   e2e/lane.sh trust <n>...  the one-time commands, run with sudo, that make this computer know the
#                             lanes' names and trust their certificate authority
#   e2e/lane.sh off           point this checkout back at the VPS
#
# Then, in this checkout: e2e/reset.sh --source builds the environment from its src/ on the lane,
# e2e/test.sh runs the suite against it, and e2e/deploy.sh --show says how to reach it.
#
# Lane n answers on 127.0.2.n (ports 80 and 443 for HTTP/HTTPS, and 2222 for SSH), as auth, admin,
# webtest1 and webtest2 under lane<n>.goiabada.test. Its certificate comes from a certificate authority
# kept on this computer, whose name constraints permit names under goiabada.test only and no IP
# address (for clients that enforce a trust anchor's name constraints). What the lanes keep lives in
# ~/.local/share/goiabada-e2e-lanes.
set -euo pipefail
E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/goiabada-e2e-lanes"
CA_DIR="$HOME_DIR/ca"
IMAGE_REPO=goiabada-e2e-lane
DOMAIN=goiabada.test

if [[ -t 1 ]]; then BOLD=$'\e[1m'; RED=$'\e[31m'; GREEN=$'\e[32m'; RESET=$'\e[0m'; else BOLD=; RED=; GREEN=; RESET=; fi
step() { printf '\n%s==> %s%s\n' "$BOLD" "$*" "$RESET"; }
die() { printf '%sERROR%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

# Read the lane's SSH port from its sshd_config so that changing the port there updates the published
# port, known_hosts, e2e/.lane, and the goiabada-lane.made hash together.
SSH_PORT="$(awk '$1 == "Port" {print $2; exit}' "$E2E_DIR/lane/sshd_config")"
[[ "$SSH_PORT" =~ ^[0-9]+$ ]] || die "no Port in $E2E_DIR/lane/sshd_config"

lane_number() { [[ "${1:-}" =~ ^[1-9]$ ]] || die "a lane is a number from 1 to 9, not '${1:-}'"; }
address() { echo "127.0.2.$1"; }
hosts() { echo "auth.lane$1.$DOMAIN admin.lane$1.$DOMAIN webtest1.lane$1.$DOMAIN webtest2.lane$1.$DOMAIN"; }
container() { echo "goiabada-lane-$1"; }
lane_dir() { echo "$HOME_DIR/lane-$1"; }
is_wsl() { grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; }

# The certificate authority, made once for this computer. Its name constraints permit names under
# goiabada.test only, and no IP address, which clients that enforce a trust anchor's name constraints
# hold it to.
ensure_ca() {
  [[ -f "$CA_DIR/ca.crt" && -f "$CA_DIR/ca.key" ]] && return
  step "Making this computer's certificate authority for the lanes"
  mkdir -p "$CA_DIR" && chmod 700 "$CA_DIR"
  (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$CA_DIR/ca.key" 2>/dev/null)
  openssl req -x509 -new -key "$CA_DIR/ca.key" -sha256 -days 3650 -out "$CA_DIR/ca.crt" \
    -subj "/CN=Goiabada e2e lanes on $(hostname)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;DNS:$DOMAIN,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0" 2>/dev/null
  echo "$CA_DIR/ca.crt"
}

# Playwright's Firefox keeps a store of its own, which takes no authority from the computer's. It
# reads enterprise policies from the file PLAYWRIGHT_FIREFOX_POLICIES_JSON names, at startup, and this
# one has it trust the lanes' authority (e2e/.lane sets the variable).
ensure_firefox_policy() {
  python3 -c 'import json, sys; print(json.dumps({"policies": {"Certificates": {"Install": [sys.argv[1]]}}}))' \
    "$CA_DIR/ca.crt" >"$HOME_DIR/firefox-policies.json"
}

# Diffie-Hellman parameters for nginx, as certbot leaves them on the VPS; made once.
ensure_dhparams() {
  [[ -f "$CA_DIR/ssl-dhparams.pem" ]] || openssl dhparam -out "$CA_DIR/ssl-dhparams.pem" 2048 2>/dev/null
}

# The lane's certificate, where remote-prepare.sh looks for the VPS's, and issued again when it is
# missing or ends within 30 days.
ensure_certificate() { # n
  local n="$1" live
  live="$(lane_dir "$n")/letsencrypt/live/lane$n.$DOMAIN"
  if [[ -f "$live/cert.pem" ]] && openssl x509 -in "$live/cert.pem" -noout -checkend $((30 * 86400)) >/dev/null &&
    openssl verify -CAfile "$CA_DIR/ca.crt" "$live/cert.pem" >/dev/null 2>&1; then
    return
  fi
  step "Issuing lane $n's certificate"
  mkdir -p "$live"
  local sans="" host
  for host in $(hosts "$n"); do sans+="${sans:+,}DNS:$host"; done
  (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$live/privkey.pem" 2>/dev/null)
  openssl req -new -key "$live/privkey.pem" -subj "/CN=auth.lane$n.$DOMAIN" -out "$live/request.csr" 2>/dev/null
  openssl x509 -req -in "$live/request.csr" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" -CAcreateserial \
    -days 397 -sha256 -out "$live/cert.pem" -extfile <(printf '%s\n' \
      "subjectAltName=$sans" "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=serverAuth") 2>/dev/null
  rm -f "$live/request.csr"
  cp "$live/cert.pem" "$live/fullchain.pem"
  echo "$sans, until $(openssl x509 -in "$live/cert.pem" -noout -enddate | cut -d= -f2)"
  RENEWED=true
}

# A running lane copied its certificate when it started: a new one reaches its nginx only when copied
# in again. A lane that starts later copies it by itself.
apply_certificate() { # n
  local n="$1"
  [[ "${RENEWED:-false}" == true ]] || return 0
  [[ "$(docker inspect -f '{{.State.Running}}' "$(container "$n")" 2>/dev/null)" == true ]] || return 0
  ssh -p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=10 -o "UserKnownHostsFile=$(lane_dir "$n")/known_hosts" "root@$(address "$n")" \
    'rm -rf /etc/letsencrypt && cp -r /lane/letsencrypt /etc/letsencrypt && nginx -s reload' ||
    die "lane $n runs, and its new certificate did not reach its nginx"
  echo "lane $n's nginx serves the new certificate"
}

# What the lane mounts at /lane: the authority's certificate, the certificate and nginx's TLS settings
# as certbot leaves them, the SSH host key, and the keys allowed in as root (this user's).
prepare_lane_dir() { # n
  local n="$1" dir
  dir="$(lane_dir "$n")"
  mkdir -p "$dir/ssh" "$dir/letsencrypt"
  chmod 700 "$dir"
  cp "$CA_DIR/ca.crt" "$dir/ca.crt"
  cp "$CA_DIR/ssl-dhparams.pem" "$dir/letsencrypt/ssl-dhparams.pem"
  cat >"$dir/letsencrypt/options-ssl-nginx.conf" <<'CONF'
# As certbot writes it on the VPS.
ssl_session_cache shared:le_nginx_SSL:10m;
ssl_session_timeout 1440m;
ssl_session_tickets off;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";
CONF
  [[ -f "$dir/ssh/ssh_host_ed25519_key" ]] ||
    ssh-keygen -q -t ed25519 -N '' -C "goiabada-lane-$n" -f "$dir/ssh/ssh_host_ed25519_key"
  local keys
  keys="$(cat "$HOME"/.ssh/id_*.pub 2>/dev/null || true)"
  [[ -n "$keys" ]] || die "no public key in ~/.ssh (id_*.pub) to sign in to the lane with: make one with ssh-keygen"
  printf '%s\n' "$keys" >"$dir/ssh/authorized_keys"
  local host_entry
  host_entry="$(address "$n")"
  [[ "$SSH_PORT" == 22 ]] || host_entry="[$host_entry]:$SSH_PORT"
  printf '%s %s\n' "$host_entry" "$(cut -d' ' -f1,2 "$dir/ssh/ssh_host_ed25519_key.pub")" >"$dir/known_hosts"
}

# Every name of the lane must reach its address on this computer, through the hosts file.
check_names() { # n
  local n="$1" host found missing=()
  for host in $(hosts "$n"); do
    found="$(getent ahostsv4 "$host" | awk 'NR == 1 {print $1}' || true)"
    [[ "$found" == "$(address "$n")" ]] || missing+=("$host")
  done
  ((${#missing[@]} == 0)) && return
  die "this computer does not know ${missing[*]} as $(address "$n"): run the commands e2e/lane.sh trust $n prints"
}

start_lane() { # n
  local n="$1" name state
  name="$(container "$n")"
  # The image's files, hashed: a machine made from other files is made again, and one made from these
  # keeps running, with the environment on it. Tagging by the hash reserves the legacy :local tag for
  # older worktrees so overlapping launches on different lanes never overwrite each other's image.
  local made image
  made="$(cat "$E2E_DIR"/lane/* | sha256sum | cut -c1-16)"
  image="$IMAGE_REPO:$made"
  step "Building the lane's image"
  docker build -q --label "goiabada-lane.made=$made" -t "$image" -f "$E2E_DIR/lane/Dockerfile" "$E2E_DIR/lane" >/dev/null ||
    die "the lane's image did not build"
  state="$(docker inspect -f '{{.State.Running}}|{{index .Config.Labels "goiabada-lane.made"}}|{{.Image}}|{{.Config.Image}}' "$name" 2>/dev/null || true)"
  local running=""
  if [[ -n "$state" ]]; then
    local container_made container_image container_ref image_made
    IFS='|' read -r running container_made container_image container_ref <<<"$state"
    image_made="$(docker image inspect -f '{{index .Config.Labels "goiabada-lane.made"}}' "$container_image" 2>/dev/null || true)"
    if [[ "$container_made" != "$made" || "$container_ref" != "$image" || ( -n "$image_made" && "$image_made" != "$made" ) ]]; then
      echo "the lane's image changed: starting a new machine (its Docker cache stays; e2e/reset.sh builds the environment again)"
      docker rm -f "$name" >/dev/null
      state=""
      running=""
    fi
  fi
  if [[ "$running" == true ]]; then
    echo "lane $n runs"
  elif [[ -n "$state" ]]; then
    docker start "$name" >/dev/null
    echo "lane $n started again"
  else
    local ip
    ip="$(address "$n")"
    # Omit --label on docker run so the container inherits goiabada-lane.made strictly from the image
    # it actually runs, rather than stamping the launcher's expected hash over a mismatched image.
    docker run -d --name "$name" --hostname "lane$n" --privileged --restart unless-stopped \
      --sysctl net.ipv6.conf.all.disable_ipv6=0 \
      -e LANE_HOSTS="$(hosts "$n")" \
      -p "$ip:$SSH_PORT:$SSH_PORT" -p "$ip:80:80" -p "$ip:443:443" \
      -v "goiabada-lane-$n-docker:/var/lib/docker" \
      -v "$(lane_dir "$n"):/lane:ro" \
      "$image" >/dev/null || die "lane $n's machine did not start"
    echo "lane $n's machine started on $ip"
  fi
  local ssh_opts=(-p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=5 -o "UserKnownHostsFile=$(lane_dir "$n")/known_hosts")
  for _ in $(seq 1 60); do
    ssh "${ssh_opts[@]}" "root@$(address "$n")" 'docker info >/dev/null 2>&1' 2>/dev/null && return
    sleep 2
  done
  docker logs --tail 30 "$name" >&2
  die "lane $n's machine does not answer over SSH with its Docker engine running"
}

point_checkout() { # n
  local n="$1" dir
  dir="$(lane_dir "$n")"
  read -r auth admin webtest1 webtest2 <<<"$(hosts "$n")"
  cat >"$E2E_DIR/.lane" <<SETTINGS
# Written by e2e/lane.sh up $n: this checkout's e2e scripts use lane $n on this computer, not the VPS.
# e2e/lane.sh off removes it.
E2E_LANE=$n
E2E_VPS_HOST=$(address "$n")
E2E_VPS_USER=root
E2E_SSH_PORT=$SSH_PORT
E2E_SSH_KNOWN_HOSTS=$dir/known_hosts
E2E_AUTH_HOST=$auth
E2E_ADMIN_HOST=$admin
E2E_WEBTEST1_HOST=$webtest1
E2E_WEBTEST2_HOST=$webtest2
E2E_CERT_NAME=lane$n.$DOMAIN
E2E_REMOTE_DIR=/root/goiabada-e2e
NODE_EXTRA_CA_CERTS=$CA_DIR/ca.crt
PLAYWRIGHT_FIREFOX_POLICIES_JSON=$HOME_DIR/firefox-policies.json
SETTINGS
}

cmd="${1:-}"
case "$cmd" in
  -h | --help | "") sed -n '2,${/^#/!q; s/^# \{0,1\}//p}' "$0"; exit 0 ;;
  up)
    lane_number "${2:-}"
    n="$2"
    for tool in docker openssl ssh ssh-keygen getent; do command -v "$tool" >/dev/null || die "$tool is not installed"; done
    ensure_ca
    ensure_firefox_policy
    ensure_dhparams
    ensure_certificate "$n"
    prepare_lane_dir "$n"
    start_lane "$n"
    apply_certificate "$n"
    point_checkout "$n"
    check_names "$n"
    printf '\n%sLane %s is up%s, and this checkout uses it (e2e/.lane). Next: e2e/reset.sh --source\n' "$GREEN" "$n" "$RESET"
    ;;
  down)
    lane_number "${2:-}"
    n="$2"
    docker rm -f "$(container "$n")" >/dev/null 2>&1 && echo "lane $n's machine is removed" || echo "lane $n had no machine"
    if [[ "${3:-}" == --purge ]]; then
      docker volume rm "goiabada-lane-$n-docker" >/dev/null 2>&1 && echo "its Docker cache is removed" || true
    fi
    if [[ -f "$E2E_DIR/.lane" ]] && grep -qx "E2E_LANE=$n" "$E2E_DIR/.lane"; then
      rm -f "$E2E_DIR/.lane"
      echo "this checkout uses the VPS again"
    fi
    ;;
  off)
    rm -f "$E2E_DIR/.lane"
    echo "this checkout uses the VPS again (e2e/.env)"
    ;;
  status)
    docker ps -a --filter name=goiabada-lane- --format '{{.Names}}: {{.Status}}' | sort
    if [[ -f "$E2E_DIR/.lane" ]]; then
      echo "this checkout uses lane $(sed -n 's/^E2E_LANE=//p' "$E2E_DIR/.lane")"
    else
      echo "this checkout uses the VPS"
    fi
    ;;
  trust)
    shift
    (($# > 0)) || die "name the lanes, as in: e2e/lane.sh trust 1 2 3"
    for n in "$@"; do lane_number "$n"; done
    ensure_ca >/dev/null
    ca="$(printf '%q' "$CA_DIR/ca.crt")"
    lines=""
    for n in "$@"; do lines+="$(address "$n") $(hosts "$n")"$'\n'; done
    cat <<TEXT
Run these once, in a terminal of your own: they need sudo.

TEXT
    if is_wsl; then
      cat <<'TEXT'
# 1. The lanes' names. WSL writes /etc/hosts anew each time it starts, so tell it not to first.
grep -q '^generateHosts *= *false' /etc/wsl.conf 2>/dev/null || printf '\n[network]\ngenerateHosts = false\n' | sudo tee -a /etc/wsl.conf >/dev/null
TEXT
    else
      echo "# 1. The lanes' names."
    fi
    cat <<TEXT
sudo tee -a /etc/hosts >/dev/null <<'HOSTS'
${lines%$'\n'}
HOSTS

# 2. The lanes' certificate authority, whose name constraints permit names under $DOMAIN only
#    and no IP address (for clients that enforce a trust anchor's name constraints): trusted by
#    this computer (curl, WebKit) and by Chromium's own store.
sudo cp $ca /usr/local/share/ca-certificates/goiabada-e2e-lanes.crt && sudo update-ca-certificates
sudo apt-get install -y libnss3-tools
if [ -d "\$HOME/.pki/nssdb" ]; then nssdb="\$HOME/.pki/nssdb"; else nssdb="\${XDG_DATA_HOME:-\$HOME/.local/share}/pki/nssdb"; fi
mkdir -p "\$nssdb" && { [ -f "\$nssdb/cert9.db" ] || certutil -d "sql:\$nssdb" -N --empty-password; }
certutil -d "sql:\$nssdb" -A -t C,, -n 'Goiabada e2e lanes' -i $ca
TEXT
    ;;
  *) die "unknown command $cmd; see e2e/lane.sh --help" ;;
esac
