#!/usr/bin/env bash
# Runs on the VPS. prepare.sh copies it, the nginx template and the admin password into a staging
# directory there, passes that directory as $1 and the settings in the environment (E2E_*), and
# removes the directory afterwards. For a build of a checkout (E2E_SOURCE_BUILD=true) it copies the
# checkout's src/ there too, as src.tar.gz.
#
# It replaces whatever environment ran before, from scratch: the Compose project and its volumes go,
# the release's own setup wizard writes new Compose files, and nginx is pointed at the new servers.
# For a build of a checkout, the wizard and both images are built here from that source first.
# Every image built here builds on CI's mirror of its bases, --build-arg
# baseRegistry=ghcr.io/leodip/goiabada-ci, rather than asking Docker Hub for them (#867).
# The certificate is the one thing kept, and requested only when it is missing or does not cover
# the four hosts.
set -euo pipefail

stage="$1"
log()  { printf '    [%s] %s\n' "${E2E_SERVER_TAG:-server}" "$*"; }
fail() { printf '    [%s] ERROR %s\n' "${E2E_SERVER_TAG:-server}" "$*" >&2; exit 1; }

version="${E2E_TAG#v}"
project="$(basename "$E2E_REMOTE_DIR")"
hosts=("$E2E_AUTH_HOST" "$E2E_ADMIN_HOST" "$E2E_WEBTEST1_HOST" "$E2E_WEBTEST2_HOST")

for cmd in docker nginx certbot curl sha256sum openssl ss; do
  command -v "$cmd" >/dev/null || fail "$cmd is not installed"
done
docker compose version >/dev/null 2>&1 || fail "the docker compose plugin is not installed"

case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "unsupported architecture $(uname -m)" ;;
esac

# --- 1. Remove the previous environment -----------------------------------------------------------

log "removing the previous environment ($project), its containers and volumes"
if [[ -f "$E2E_REMOTE_DIR/docker-compose.yml" ]]; then
  (cd "$E2E_REMOTE_DIR" && docker compose down -v --remove-orphans --timeout 30 >/dev/null 2>&1) || true
fi
# Also when the directory is gone but the project is not.
docker compose -p "$project" down -v --remove-orphans --timeout 30 >/dev/null 2>&1 || true
docker volume ls -q --filter "label=com.docker.compose.project=$project" | xargs -r docker volume rm >/dev/null
rm -rf "$E2E_REMOTE_DIR"

# The generated Compose files publish the servers on loopback (9090 and 9091 on older releases), and testapp.sh the test
# app on 9092 and 9093.
for port in 9090 9091 9092 9093 9443 9444; do
  if ss -ltnH "sport = :$port" | grep -q .; then
    fail "port $port is taken by something outside $project: $(ss -ltnpH "sport = :$port")"
  fi
done

# --- 2. Generate the Compose files with the release's setup wizard --------------------------------

mkdir -m 700 "$E2E_REMOTE_DIR"
cd "$E2E_REMOTE_DIR"

wizard="goiabada-setup-linux-$arch"
if [[ "${E2E_SOURCE_BUILD:-false}" == true ]]; then
  # What a release ships, built from the checkout's source as the release builds it: both servers from
  # their Dockerfiles with the same build arguments, and the wizard with the same tag and -X values,
  # imageTag naming the images built here. The images are labelled so the next build, and
  # teardown.sh, remove them without touching anyone else's. Unlike a release, they build on the
  # mirror's copy of their bases.
  tar -xzf "$stage/src.tar.gz" -C "$stage"
  src="$stage/src"
  commit="${E2E_TAG#e2e-}"
  for server in authserver adminconsole; do
    log "building leodip/goiabada:$server-$version"
    if ! docker build --label goiabada-e2e=server -f "$src/build/Dockerfile-$server" \
      -t "leodip/goiabada:$server-$version" --build-arg "version=$version" \
      --build-arg "buildDate=$(date -u +%Y-%m-%d)" --build-arg "gitCommit=${commit%-dirty}" \
      --build-arg baseRegistry=ghcr.io/leodip/goiabada-ci "$src" \
      >"$stage/build-$server.log" 2>&1; then
      tail -40 "$stage/build-$server.log" >&2
      fail "the $server image did not build"
    fi
  done
  docker image ls --filter label=goiabada-e2e=server --format '{{.Repository}}:{{.Tag}}' |
    { grep -v -e "-$version\$" -e '<none>' || true; } | xargs -r docker image rm >/dev/null
  docker image prune -f --filter label=goiabada-e2e=server >/dev/null

  # The wizard's Go image is tools.go, the release Dockerfiles' Go, which version-manager.sh update
  # writes into the build stage's base below.
  log "building $wizard"
  if ! docker build --output "type=local,dest=$E2E_REMOTE_DIR" --build-arg "version=$version" \
    --build-arg baseRegistry=ghcr.io/leodip/goiabada-ci -f - "$src" >"$stage/build-wizard.log" 2>&1 <<EOF
ARG baseRegistry=docker.io/library
FROM \${baseRegistry}/golang:1.27.5-alpine AS build
COPY core /src/core
COPY cmd/goiabada-setup /src/cmd/goiabada-setup
WORKDIR /src/cmd/goiabada-setup
ARG version
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \\
  CGO_ENABLED=0 go build -buildvcs=false -tags=production \\
  -ldflags "-w -X main.version=\${version} -X main.imageTag=\${version}" -o /out/$wizard .
FROM scratch
COPY --from=build /out/$wizard /
EOF
  then
    tail -40 "$stage/build-wizard.log" >&2
    fail "the setup wizard did not build"
  fi
else
  base="https://github.com/leodip/goiabada/releases/download/$E2E_TAG"
  log "downloading $wizard from release $E2E_TAG"
  curl -fsSLO "$base/$wizard" || fail "release $E2E_TAG has no $wizard"
  curl -fsSLO "$base/checksums.txt" || fail "release $E2E_TAG has no checksums.txt"
  grep " $wizard\$" checksums.txt | sha256sum -c --quiet - || fail "$wizard does not match checksums.txt"
fi
chmod +x "$wizard"
log "$("./$wizard" --version)"

log "running the setup wizard: production, $E2E_DB"
umask 077
if ! "./$wizard" --no-color --type production --db "$E2E_DB" \
  --auth-url "https://$E2E_AUTH_HOST" --admin-url "https://$E2E_ADMIN_HOST" \
  --admin-email "$E2E_ADMIN_EMAIL" --admin-password-file "$stage/admin-password" >wizard.log 2>&1; then
  cat wizard.log >&2
  fail "the setup wizard failed"
fi
rm -f "$stage/admin-password"

# Use the wizard's default. Older releases still publish HTTP, so select the
# endpoints once for nginx, the readiness checks and the later system tests.
if grep -q 'GOIABADA_AUTHSERVER_INTERNALBASEURL=https://goiabada-authserver:9443' docker-compose.yml; then
  log "issuing internal certificates for this test deployment"
  mkdir internal-tls
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj /CN=Goiabada-E2E -keyout "$stage/ca.key" -out internal-tls/ca.crt
  for server in authserver adminconsole; do
    dir="internal-tls/$server"
    mkdir "$dir"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=goiabada-$server" -addext "subjectAltName=DNS:goiabada-$server" \
      -keyout "$dir/tls.key" -out "$stage/$server.csr"
    openssl x509 -req -in "$stage/$server.csr" -CA internal-tls/ca.crt -CAkey "$stage/ca.key" \
      -CAcreateserial -days 30 -copy_extensions copy -out "$dir/tls.crt"
    chown -R 10001:10001 "$dir"
  done
  chmod 644 internal-tls/ca.crt
  auth=https://goiabada-authserver:9443
  admin=https://goiabada-adminconsole:9444
  cat >internal.curl <<'CURL'
cacert = "internal-tls/ca.crt"
resolve = "goiabada-authserver:9443:127.0.0.1"
resolve = "goiabada-adminconsole:9444:127.0.0.1"
CURL
else
  auth=http://127.0.0.1:9090
  admin=http://127.0.0.1:9091
  : >internal.curl
fi
printf '%s\n' "$auth" >auth-url

# The image line names the registry, and a release's wizard pins the digest beside the tag (#686
# section 5); the wizards before it wrote leodip/goiabada:<tag> alone.
for server in authserver adminconsole; do
  grep -Eq "^    image: \"?(docker\.io/)?leodip/goiabada:$server-$version(@sha256:[0-9a-f]{64})?\"?\$" docker-compose.yml ||
    fail "docker-compose.yml does not name leodip/goiabada:$server-$version"
done

# Mailpit, beside the wizard's two files rather than in them: the override holds the secrets and is the
# wizard's. COMPOSE_FILE in .env makes every docker compose command run in this directory take all
# three, the scripts' and a person's alike. The auth server reaches it as mailpit:1025; its API listens
# on the VPS's loopback, for the tests' SSH tunnel.
log "adding Mailpit ($E2E_MAILPIT_IMAGE), its API on 127.0.0.1:$E2E_MAILPIT_PORT"
cat >mailpit.yml <<EOF
services:
  mailpit:
    image: $E2E_MAILPIT_IMAGE
    restart: unless-stopped
    environment:
      MP_SMTP_AUTH_ACCEPT_ANY: "true"
      MP_SMTP_AUTH_ALLOW_INSECURE: "true"
      MP_MAX_MESSAGES: "5000"
    ports:
      - "127.0.0.1:$E2E_MAILPIT_PORT:8025"
    networks:
      - goiabada-network
EOF
files=docker-compose.yml:docker-compose.override.yml:mailpit.yml
# A machine that stands in for the VPS on someone's computer (e2e/lane) has the servers trust its
# local certificate authority, through a Compose file of its own. The VPS has none.
if [[ -f /etc/goiabada-e2e/servers.yml ]]; then
  log "adding this machine's servers.yml"
  cp /etc/goiabada-e2e/servers.yml machine-servers.yml
  files+=:machine-servers.yml
fi
printf 'COMPOSE_FILE=%s\n' "$files" >.env

# --- 3. Start it ------------------------------------------------------------------------------------

log "pulling images"
# Not the two servers' for a build of a checkout: they were built here, and no registry has them.
pull=()
if [[ "${E2E_SOURCE_BUILD:-false}" == true ]]; then
  mapfile -t pull < <(docker compose config --services | grep -vx -e goiabada-authserver -e goiabada-adminconsole)
fi
docker compose pull --quiet "${pull[@]}" >pull.log 2>&1 || { cat pull.log >&2; fail "docker compose pull failed"; }

log "starting"
# The environment targets releases after v1.7.0, whose wizard probes PostgreSQL over TCP, so a failed
# first up -d is a defect (#551) and fails the build at once, printing its output.
docker compose up -d >up.log 2>&1 || { cat up.log >&2; fail "docker compose up -d failed"; }

wait_for() { # name url
  for _ in $(seq 1 60); do
    if curl -K internal.curl -fsS -o /dev/null --max-time 5 "$2" 2>/dev/null; then
      log "$1 answers on $2"
      return 0
    fi
    sleep 5
  done
  docker compose ps -a >&2
  docker compose logs --no-color --tail 50 >&2
  fail "$1 did not answer on $2 within 5 minutes"
}
wait_for "the auth server" "$auth/health"
wait_for "the admin console" "$admin/health"
wait_for "Mailpit" "http://127.0.0.1:$E2E_MAILPIT_PORT/api/v1/info"

docker compose ps --format '{{.Service}}: {{.Image}} ({{.Status}})' | sed "s/^/    [${E2E_SERVER_TAG:-server}]   /"

# --- 4. nginx and the certificate -------------------------------------------------------------------

umask 022
# The placeholder pages the test app hosts served before the test app was deployed there.
rm -rf /var/www/goiabada-e2e

conf=/etc/nginx/conf.d/goiabada-e2e.conf
rendered="$(sed -e "s/__AUTH_HOST__/$E2E_AUTH_HOST/g" -e "s/__ADMIN_HOST__/$E2E_ADMIN_HOST/g" \
  -e "s/__WEBTEST1_HOST__/$E2E_WEBTEST1_HOST/g" -e "s/__WEBTEST2_HOST__/$E2E_WEBTEST2_HOST/g" \
  -e "s/__CERT_NAME__/$E2E_CERT_NAME/g" "$stage/nginx.conf.template")"

if [[ "$auth" == https:* ]]; then
  install -m 644 internal-tls/ca.crt /etc/nginx/goiabada-e2e-ca.crt
else
  rendered="$(sed -e '/proxy_ssl_/d' -e 's|https://127.0.0.1:9443|http://127.0.0.1:9090|' \
    -e 's|https://127.0.0.1:9444|http://127.0.0.1:9091|' <<<"$rendered")"
fi

reload_nginx() {
  nginx -t -q 2>/dev/null || { nginx -t; fail "nginx refused $conf"; }
  systemctl reload nginx
}

cert="/etc/letsencrypt/live/$E2E_CERT_NAME/cert.pem"
covered=true
if [[ -f "$cert" ]]; then
  sans="$(openssl x509 -in "$cert" -noout -ext subjectAltName)"
  for host in "${hosts[@]}"; do
    grep -qE "DNS:$host(,|\$)" <<<"$sans" || covered=false
  done
else
  covered=false
fi

if [[ "$covered" == false ]]; then
  log "requesting certificate $E2E_CERT_NAME for ${hosts[*]}"
  # The full configuration names a certificate that does not exist yet, so serve the HTTP block
  # alone, which answers Let's Encrypt's challenge, until it does.
  printf '%s\n' "$rendered" | sed -n '/^# HTTP:/,$p' >"$conf"
  reload_nginx
  domains=()
  for host in "${hosts[@]}"; do domains+=(-d "$host"); done
  certbot certonly --webroot -w /var/www/certbot --non-interactive --quiet \
    --cert-name "$E2E_CERT_NAME" "${domains[@]}" || fail "certbot could not issue $E2E_CERT_NAME"
else
  log "certificate $E2E_CERT_NAME covers the four hosts, $(openssl x509 -in "$cert" -noout -enddate)"
fi

printf '%s\n' "$rendered" >"$conf"
reload_nginx
log "nginx serves ${hosts[*]}"
