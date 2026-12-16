#!/usr/bin/env bash
# Drive the staged admin-console-client secret rotation in the e2e Compose deployment
# without ever printing a secret value to stdout, stderr, or command lines.
#
#   e2e/infra/rotate-admin-console-secret.sh <stage-new|resume-staged|switch-console-to-staged|switch-console-to-original|status|complete|cancel|check-original-rejected|cleanup>
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

action="${1:-}"
case "$action" in
  stage-new | resume-staged | switch-console-to-staged | switch-console-to-original | status | complete | cancel | check-original-rejected | cleanup) ;;
  -h | --help | "")
    sed -n '2,6s/^# \{0,1\}//p' "$0"
    exit 0
    ;;
  *) die "unknown action ${action}; see e2e/infra/rotate-admin-console-secret.sh --help" ;;
esac

require_vps

switch_compose_secret() {
  local secret_file="$1"
  ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && umask 077 && awk -v f=$(printf %q "$secret_file") '
    BEGIN {
      if ((getline secret < f) <= 0 || secret == \"\") {
        print \"missing secret file\" > \"/dev/stderr\"
        exit 1
      }
      close(f)
      count = 0
    }
    /GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=/ {
      key = \"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=\"
      idx = index(\$0, key)
      prefix = substr(\$0, 1, idx + length(key) - 1)
      rest = substr(\$0, idx + length(key))
      sub(/^[^\"'\''[:space:]]+/, \"\", rest)
      \$0 = prefix secret rest
      count++
    }
    { print }
    END {
      if (count == 0) {
        print \"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET not found in docker-compose.override.yml\" > \"/dev/stderr\"
        exit 1
      }
    }
  ' docker-compose.override.yml > docker-compose.override.yml.tmp && mv docker-compose.override.yml.tmp docker-compose.override.yml && docker compose up -d --no-deps --wait goiabada-adminconsole"
}

case "$action" in
  stage-new)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && umask 077 && if [ ! -f .rotation-original.secret ]; then awk -F'GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=' 'NF > 1 { val = \$2; sub(/[\"'\''[:space:]].*/, \"\", val); print val; exit }' docker-compose.override.yml > .rotation-original.secret; [ -s .rotation-original.secret ] || { echo 'GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET not found in docker-compose.override.yml' >&2; exit 1; }; fi && openssl rand -hex 32 > .rotation-staged.secret && docker compose run --rm -T goiabada-authserver rotate-admin-console-secret prepare --secret-stdin < .rotation-staged.secret"
    ;;
  resume-staged)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && docker compose run --rm -T goiabada-authserver rotate-admin-console-secret prepare --secret-stdin < .rotation-staged.secret"
    ;;
  switch-console-to-staged)
    switch_compose_secret ".rotation-staged.secret"
    ;;
  switch-console-to-original)
    switch_compose_secret ".rotation-original.secret"
    ;;
  status)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && docker compose run --rm -T goiabada-authserver rotate-admin-console-secret status"
    ;;
  complete)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && docker compose run --rm -T goiabada-authserver rotate-admin-console-secret complete"
    ;;
  cancel)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && docker compose run --rm -T goiabada-authserver rotate-admin-console-secret cancel"
    ;;
  check-original-rejected)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && resp=\$(tr -d '\r\n' < .rotation-original.secret | curl -sS --max-time 15 -w '\n%{http_code}' -X POST --data-urlencode 'grant_type=client_credentials' --data-urlencode 'client_id=admin-console-client' --data-urlencode 'scope=authserver:browser-sessions' --data-urlencode 'client_secret@-' -K internal.curl \"\$(cat auth-url)/auth/token\") && code=\$(printf '%s\n' \"\$resp\" | tail -n 1) && body=\$(printf '%s\n' \"\$resp\" | sed '\$d') && err=\$(printf '%s' \"\$body\" | sed -n 's/.*\"error\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p') && printf '%s %s\n' \"\$code\" \"\${err:-ok}\""
    ;;
  cleanup)
    ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && rm -f .rotation-staged.secret .rotation-original.secret"
    ;;
esac
