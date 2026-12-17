#!/usr/bin/env bash
# The check before the last wave of a release
# (docs/design/sealed-batches-first-launch.md, "The release interlock").
# Before anything of the last region is replaced, every instance of that
# region gives a complete signed answer, and every epoch that was live at the
# release's entry, and every epoch one of those instances holds, is proven by
# two instances outside the region. It reads, and changes nothing.
#
# The rollout job runs it at the start of the last region's step, inside that
# step's forward deadline. The job has no minutes left for a step of its own:
# tools/test_gate_hold.py recomputes its worst case against the limit of a
# hosted job. So this script brings what the two continuity jobs get from
# steps of their own, the pinned cosign and the verifier's runtime. Every part
# is bounded, under ten minutes in all, and the whole takes well under one
# when nothing has to be waited for. It ends with 0 when the check passed and
# with 1 otherwise. What a refusal costs is the step's to say.
set -euo pipefail

: "${RUNNER_TEMP:?}" "${GITHUB_RUN_ID:?}" "${GITHUB_RUN_ATTEMPT:?}" "${GITHUB_SHA:?}" "${IMAGE_DIGEST:?}"

baseline="${BASELINE:-}"
if (( ${#baseline} < 1 || ${#baseline} > 65536 )) || [[ ! "$baseline" =~ ^[0-9a-fA-F]+$ ]]; then
  echo "missing or invalid continuity baseline" >&2
  exit 1
fi
# The checker reads the baseline from its input. Nothing started here needs
# it in its environment.
unset BASELINE

cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ "$(git rev-parse HEAD)" != "$GITHUB_SHA" ]]; then
  echo "last-wave check: the checkout is not the release's commit" >&2
  exit 1
fi

work="${RUNNER_TEMP}/last-wave-continuity"
mkdir -p "$work"

# cosign, by the release and the checksum that .github/actions/cosign-install
# pins for it. tools/test_continuity_workflow.py holds the two to each other.
COSIGN_RELEASE=v2.6.5
COSIGN_SHA256=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
if [[ "$(uname -s)/$(uname -m)" != "Linux/x86_64" ]]; then
  echo "last-wave check: no pinned cosign for this machine" >&2
  exit 1
fi
ready=""
for _ in 1 2 3; do
  if timeout -s 9 25s curl -fsSL --connect-timeout 10 -o "${work}/cosign.download" \
      "https://github.com/sigstore/cosign/releases/download/${COSIGN_RELEASE}/cosign-linux-amd64" \
      && echo "${COSIGN_SHA256}  ${work}/cosign.download" | sha256sum --check --strict --quiet -; then
    ready=1
    break
  fi
  # What was fetched and is not the pinned file does not stay.
  rm -f "${work}/cosign.download"
  sleep 2
done
if [[ -z "$ready" ]]; then
  echo "last-wave check: no cosign with the pinned checksum" >&2
  exit 1
fi
chmod 0755 "${work}/cosign.download"
mv -f "${work}/cosign.download" "${work}/cosign"

# The verifier's runtime, from the hashes of tools/verify-attestation.py.lock.
# A second try starts in a directory of its own.
runtime=""
for try in 1 2; do
  if timeout -s 9 90s python3 tools/release_possession.py prepare-runtime "${work}/proof-verifier-${try}"; then
    runtime="${work}/proof-verifier-${try}"
    break
  fi
  sleep 2
done
if [[ -z "$runtime" ]]; then
  echo "last-wave check: the verifier's runtime could not be prepared" >&2
  exit 1
fi

# The checker gets the release's identity and its baseline. It gets none of
# what this job holds for GitHub, for the probes or for the other cloud.
if ! env -u GH_TOKEN -u STAGE_D_PROBE_API_KEY \
    -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
    PATH="${work}:${PATH}" \
    timeout -s 9 320s "${runtime}/bin/python" -m tools.release_continuity last-wave \
    --run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" \
    --incoming "$IMAGE_DIGEST" <<< "$baseline"; then
  echo "last-wave check: did not pass" >&2
  exit 1
fi
