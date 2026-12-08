#!/usr/bin/env bash
# Wait until the exact committed Stage D policy and its exact-identity bundle
# are both public. Signature verification is repeated on every fetched pair so
# an unsigned or wrongly signed CDN response can never open a rollout gate.
#
# A second argument of "custody" waits for the custody list
# (gcp/custody-accepted.json) in the same way: the same fetch, the same byte
# comparison and the same signature check, at that document's own path. A
# third argument names a directory that receives the verified pair. With one
# argument this is the Stage D wait it always was.
set -euo pipefail

expected_file="${1:?expected committed Stage D policy path is required}"
document="${2:-stage-d}"
verified_dir="${3:-}"
case "${document}" in
  stage-d)
    name="stage-d-accepted.json"
    label="Stage D policy"
    validate=(python3 tools/write-stage-d-policy.py --validate)
    ;;
  custody)
    name="custody-accepted.json"
    label="custody list"
    validate=(python3 tools/write-custody-list.py validate)
    ;;
  *)
    echo "unknown trust document '${document}'" >&2
    exit 2
    ;;
esac
attempts="${TR_STAGE_D_POLICY_VERIFY_ATTEMPTS:-60}"
sleep_seconds="${TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS:-15}"
base_url="${TR_TRUST_PAGE_BASE_URL:-https://trust.trustedrouter.com}"
cache_key="${GITHUB_RUN_ID:-local}-$$"

"${validate[@]}" "${expected_file}"
work_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/stage-d-policy-verify-XXXXXX")"
trap 'rm -rf "${work_dir}"' EXIT
# Each fetched pair sits at the path the trust page serves it from, so
# tools/check-trust-signatures.py checks it as the publishers check what they
# publish: a protobuf bundle holding a signing certificate, which cosign
# verifies under publish-trust-gcp.yml's identity.
site="${work_dir}/site"
payload="${site}/gcp/${name}"
bundle="${payload}.bundle"
mkdir -p "${site}/gcp"

for ((attempt = 1; attempt <= attempts; attempt++)); do
  rm -f "${payload}" "${bundle}"
  url="${base_url}/gcp/${name}?nocache=${cache_key}-${attempt}"
  bundle_url="${base_url}/gcp/${name}.bundle?nocache=${cache_key}-${attempt}"
  if curl -fsS --connect-timeout 5 --max-time 15 -o "${payload}" "${url}" &&
     curl -fsS --connect-timeout 5 --max-time 15 -o "${bundle}" "${bundle_url}" &&
     cmp -s "${expected_file}" "${payload}" &&
     python3 tools/check-trust-signatures.py "${site}" >/dev/null; then
    if [ -n "${verified_dir}" ]; then
      mkdir -p "${verified_dir}"
      cp "${payload}" "${bundle}" "${verified_dir}/"
    fi
    echo "public ${label} matches the committed bytes and its bundle verifies under publish-trust-gcp.yml"
    exit 0
  fi
  echo "attempt ${attempt}/${attempts}: exact signed ${label} has not converged"
  if (( attempt < attempts )); then
    sleep "${sleep_seconds}"
  fi
done

echo "public ${label} or exact-identity bundle did not converge" >&2
exit 1
