#!/usr/bin/env bash
# Keep Apple signing/notarization values in the macOS login keychain once,
# then copy them into any GitHub repository's Actions secrets.
#
#   scripts/apple-secrets.sh save <DeveloperID.p12>   # once per Apple account
#   scripts/apple-secrets.sh push <owner/repo>        # once per repository
#   scripts/apple-secrets.sh check                    # which values are saved
#
# Values never touch disk: they live in the keychain (service below) and are
# piped to `gh secret set` on stdin. See docs/notarize.md.
set -euo pipefail

SERVICE="github-ci-apple-signing"
NAMES=(APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_SIGNING_IDENTITY APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID)

die() { echo "error: $*" >&2; exit 1; }

kc_put() { # name value
  # -U updates an existing item. The value is passed as an argument, so it is
  # briefly visible to other processes of this user; acceptable on a personal Mac.
  security add-generic-password -U -s "$SERVICE" -a "$1" -w "$2" >/dev/null
}

kc_get() { # name
  security find-generic-password -s "$SERVICE" -a "$1" -w 2>/dev/null
}

ask() { # prompt [secret]
  local reply
  if [ "${2:-}" = secret ]; then read -r -s -p "$1: " reply; echo >&2; else read -r -p "$1: " reply; fi
  printf '%s' "$reply"
}

cmd_save() {
  local p12="${1:-}"
  [ -f "$p12" ] || die "usage: $0 save <DeveloperID.p12>"

  local identity
  identity=$(security find-identity -v -p codesigning | sed -n 's/.*"\(Developer ID Application: .*\)"/\1/p' | head -n1)
  [ -n "$identity" ] || die "no 'Developer ID Application' identity in your keychain (see docs/notarize.md, step 2)"
  echo "Signing identity: $identity"
  local team="${identity##*(}"; team="${team%)}"
  echo "Team ID:          $team"

  local p12_pw apple_id app_pw
  p12_pw=$(ask ".p12 export password" secret)
  apple_id=$(ask "Apple ID email")
  app_pw=$(ask "App-specific password (xxxx-xxxx-xxxx-xxxx)" secret)
  [ -n "$apple_id" ] && [ -n "$app_pw" ] || die "Apple ID and app-specific password are required"

  kc_put APPLE_CERTIFICATE "$(base64 -i "$p12" | tr -d '\n')"
  kc_put APPLE_CERTIFICATE_PASSWORD "$p12_pw"
  kc_put APPLE_SIGNING_IDENTITY "$identity"
  kc_put APPLE_ID "$apple_id"
  kc_put APPLE_PASSWORD "$app_pw"
  kc_put APPLE_TEAM_ID "$team"
  echo "Saved in the login keychain under service '$SERVICE'."
}

cmd_push() {
  local repo="${1:-}"
  [ -n "$repo" ] || die "usage: $0 push <owner/repo>"
  command -v gh >/dev/null || die "GitHub CLI (gh) is not installed"
  local name value
  for name in "${NAMES[@]}"; do
    value=$(kc_get "$name") || die "$name is not saved; run: $0 save <DeveloperID.p12>"
    printf '%s' "$value" | gh secret set "$name" -R "$repo"
  done
  echo "Apple signing secrets set on $repo."
}

cmd_check() {
  local name
  for name in "${NAMES[@]}"; do
    if kc_get "$name" >/dev/null; then echo "saved    $name"; else echo "missing  $name"; fi
  done
}

case "${1:-}" in
  save) shift; cmd_save "$@" ;;
  push) shift; cmd_push "$@" ;;
  check) cmd_check ;;
  *) echo "usage: $0 save <DeveloperID.p12> | push <owner/repo> | check" >&2; exit 2 ;;
esac
