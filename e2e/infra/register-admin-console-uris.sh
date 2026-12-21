#!/usr/bin/env bash
# Register the admin console's configured redirect URI, sign-out redirect URI and account return URI on
# admin-console-client in the e2e environment, with the auth server's recover command.
#
#   e2e/infra/register-admin-console-uris.sh
#
# Runs the Docker Compose command from the lockout guide against the e2e Compose project on the
# VPS. Names no user, ends no sessions, and changes nothing when all three addresses are already
# registered. Used by the redirect-URI recovery system test and before each suite run, in case an
# earlier run was killed while the console's callback address was removed.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

case "${1:-}" in
  "") ;;
  -h | --help) sed -n '2,10s/^# \{0,1\}//p' "$0"; exit 0 ;;
  *) die "unknown argument ${1}; see e2e/infra/register-admin-console-uris.sh --help" ;;
esac

require_vps
out="$(ssh_vps "cd $(printf %q "$E2E_REMOTE_DIR") && docker compose run --rm -T goiabada-authserver recover --register-admin-console-uris" 2>&1)" || {
  printf '%s\n' "$out" >&2
  die "could not register the admin console's redirect URIs on $E2E_VPS_HOST"
}
if grep -q 'registered admin console addresses for' <<<"$out"; then
  printf '%s\n' "$out"
elif grep -q 'already has all three addresses for' <<<"$out"; then
  echo "The admin console's redirect URIs are registered."
else
  printf '%s\n' "$out" >&2
  die "unexpected output from recover --register-admin-console-uris on $E2E_VPS_HOST"
fi
