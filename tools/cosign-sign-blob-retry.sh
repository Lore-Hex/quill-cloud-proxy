#!/usr/bin/env bash
# Keep the caller's workflow identity and arguments; bound service outages.
set -euo pipefail

args=("$@")
bundle=""
while (( $# )); do
  case "$1" in
    --bundle) bundle="${2:?--bundle requires a path}"; shift ;;
    --bundle=*) bundle="${1#--bundle=}" ;;
  esac
  shift
done
if [[ -z "$bundle" ]]; then
  echo "signing requires a bundle path" >&2
  exit 2
fi

waits=(20 40 60)
attempt_seconds=30
grace_seconds=5
attempts=$((${#waits[@]} + 1))
for ((attempt = 1; attempt <= attempts; attempt++)); do
  rm -f -- "$bundle"
  # cosign's own error stays on stderr: it names the service that failed.
  if timeout -k "$grace_seconds" "$attempt_seconds" cosign sign-blob "${args[@]}" >/dev/null; then
    exit 0
  else
    status=$?
  fi
  echo "signing attempt ${attempt}/${attempts} failed" >&2
  if (( attempt < attempts )); then
    sleep "${waits[attempt - 1]}"
  fi
done
rm -f -- "$bundle"
exit "$status"
