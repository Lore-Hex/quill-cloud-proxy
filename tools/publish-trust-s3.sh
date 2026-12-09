#!/usr/bin/env bash
set -euo pipefail

source_dir="${1:-trust-page}"
bucket="${TRUST_S3_BUCKET:-trust.quill.lorehex.co}"
script_dir="$(dirname "$0")"

for required in \
  index.html \
  trust/gcp-release.json \
  trust/aws-release.json \
  trust/azure-release.json \
  trust/pcr0-aws.txt \
  trust/hostdata-azure.txt \
  pcr0.txt
do
  test -f "${source_dir}/${required}"
done
python3 "${script_dir}/check-trust-copies.py" "${source_dir}"
python3 "${script_dir}/check-trust-signatures.py" "${source_dir}"

# Let the AWS CLI infer each MIME type. The legacy deploy forced every object
# to text/html, including JSON and measurement files. --delete makes the mirror
# an exact copy, while excluding the separately managed optional custody files
# so the mandatory sync neither uploads nor deletes them.
#
# publish-trust-s3.yml is the mirror's one publisher: it runs this script, one
# run at a time, from a fresh checkout of main. aws s3 sync skips a same-size
# file whose local copy is older than the S3 copy, so a sync from an older
# checkout, or one racing another writer, can upload a file's root copy and
# skip its trust/ copy.
aws s3 sync "${source_dir}/" "s3://${bucket}/" \
  --delete \
  --exclude "gcp/custody-accepted.json" \
  --exclude "gcp/custody-accepted.json.bundle" \
  --cache-control "max-age=60, public"

# The custody list is an optional surface published after the mandatory sync
# has succeeded, so mandatory upload is not delayed at all and cannot be failed
# by custody work (later steps of the mirror workflow wait for this trailing
# section). Configured waits are 80 seconds (75s + 5s grace) for staging and
# 65 seconds (60s + 5s grace) per upload, plus local file work.
# The mirror uploads the bundle first and skips the list upload if the bundle
# upload fails (so a failed bundle upload never places a new list beside an old
# bundle). After a failed list upload, the mirror holds the new bundle beside
# the old list, and it stays so until a later publication succeeds; a verifier
# refuses such a pair, so the mirror then serves no usable list while the trust
# page still does.
custody_dir=""
cleanup_custody_dir() {
  if [ -n "${custody_dir}" ]; then
    rm -rf "${custody_dir}" 2>/dev/null || true
  fi
}
trap cleanup_custody_dir EXIT

if custody_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/custody-s3-XXXXXX" 2>/dev/null)"; then
  chmod 700 "${custody_dir}" 2>/dev/null || true
  timeout -k 5 75 bash "${script_dir}/custody-list-step.sh" stage-work "${custody_dir}" https://trust.quill.lorehex.co || true
  if python3 "${script_dir}/write-custody-list.py" check-stage-marker "${custody_dir}" >/dev/null 2>&1; then
    if timeout -k 5 60 aws s3 cp \
         "${custody_dir}/custody-accepted.json.bundle" \
         "s3://${bucket}/gcp/custody-accepted.json.bundle" \
         --cache-control "max-age=60, public"; then
      if ! timeout -k 5 60 aws s3 cp \
           "${custody_dir}/custody-accepted.json" \
           "s3://${bucket}/gcp/custody-accepted.json" \
           --cache-control "max-age=60, public"; then
        echo "custody list: mirror upload of gcp/custody-accepted.json failed; continuing" >&2
      fi
    else
      echo "custody list: mirror upload of gcp/custody-accepted.json.bundle failed; skipping list upload and continuing" >&2
    fi
  else
    echo "custody list: no verified pair for mirror; keeping existing mirror objects" >&2
  fi
  rm -rf "${custody_dir}" 2>/dev/null || true
  custody_dir=""
else
  echo "custody list: could not create private staging directory; skipping mirror custody upload" >&2
fi
