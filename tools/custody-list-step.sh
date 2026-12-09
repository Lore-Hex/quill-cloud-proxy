#!/usr/bin/env bash
# The custody list steps of the release pipeline.
#
# The custody list (trust-page/gcp/custody-accepted.json) names the gateway
# images that may be handed a sealing key; docs/design/sealed-batches.md, "The
# custody list". tools/write-custody-list.py builds and checks lists and
# proposal statements. This script handles everything around it: reading the
# accepted list from a fresh clone of main, proposing a new list, and
# verifying, signing and promoting a proposal in publish-trust-gcp.yml.
#
# PRODUCERS PROPOSE; ONE JOB CHECKS, SIGNS AND PROMOTES.
# Releases, the daily re-issue and the manual prune never commit custody files
# to main. Each builds a proposed list and a signed proposal statement in a
# private temporary directory and hands them to publish-trust-gcp.yml as
# workflow_dispatch inputs. Only that workflow's custody-promote job signs a
# custody list, checks its log time and bundle bounds before committing, and
# commits all four served files (list, mirror and both bundles) together in
# one commit on main. main never holds a custody list without its bundle.
#
# THE ACCEPTED LIST COMES FROM A FRESH CLONE OF MAIN, never from the job's
# checkout and never from the trust hosts. Nothing observed in the cloud
# project is read here at all: no instance group, no template, no metadata, no
# Stage D policy.
#
# A LIST IS WRITTEN ONLY BY A RIGHT CLOCK. Every producer and the promotion
# job compare the runner's clock with an outside clock (api.github.com Date
# header) and stop when they differ by more than 60 seconds or when the
# outside clock cannot be read.
#
#   propose transitional DIGEST  build a transitional proposal from main's
#                                accepted list (or --first when main holds
#                                none), sign the statement, dispatch
#                                publish-trust-gcp.yml.
#   propose final DIGEST         build a final proposal (DIGEST alone) from
#                                main's accepted list, sign and dispatch.
#   propose reissue              build a re-issue proposal from main's
#                                accepted list, sign and dispatch (clean
#                                notice when main holds no list yet).
#   propose prune                build a prune proposal keeping the digests in
#                                CUSTODY_PRUNE_KEEP, sign and dispatch.
#   promote                      run inside publish-trust-gcp.yml on main:
#                                decode inputs, verify statement signature and
#                                GitHub claims, check against fresh main,
#                                re-check rule for kind, check clocks, sign,
#                                verify signature and log time, and commit all
#                                four files together without force.
#   wait-published SHA256        wait until the trust page serves the signed
#                                list with that SHA-256 and a valid log time.
#   freshness                    the newest signed list on the trust hosts
#                                that a gateway would accept is younger than
#                                three days, unexpired and not too long; clean
#                                skip on 404 only when fresh main holds none.
#
# Written for the bash of the runners and for bash 3.2.
set -euo pipefail

LIST_PATH=trust-page/gcp/custody-accepted.json
MIRROR_PATH=trust-page/trust/gcp/custody-accepted.json
LIST_BUNDLE_PATH=trust-page/gcp/custody-accepted.json.bundle
MIRROR_BUNDLE_PATH=trust-page/trust/gcp/custody-accepted.json.bundle
TOOL=(python3 tools/write-custody-list.py)
TRUST_HOSTS=(https://trust.trustedrouter.com https://trust.quill.lorehex.co)
REPO_SLUG=Lore-Hex/quill-cloud-proxy
OIDC_ISSUER=https://token.actions.githubusercontent.com
SIGNER_IDENTITY="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main"
DEPLOY_IDENTITY="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/deploy-enclave-gcp.yml@refs/heads/main"
REISSUE_IDENTITY="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/reissue-custody-list.yml@refs/heads/main"
PRUNE_IDENTITY="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/prune-custody-list.yml@refs/heads/main"
WORK_DIR=""

note() {
  echo "custody list: $*"
}

die() {
  echo "custody list: $*" >&2
  exit 1
}

leave() {
  if [ -n "${WORK_DIR}" ]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap leave EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP

temporary_directory() {
  local dir
  dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/custody-list-XXXXXX")"
  chmod 700 "${dir}"
  echo "${dir}"
}

sha256_file() {
  python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

b64_file() {
  python3 -c 'import base64, sys; print(base64.b64encode(open(sys.argv[1], "rb").read()).decode("ascii"))' "$1"
}

# The SHA-256 of the file at PATH in commit REV of REPO_DIR, or "absent".
# A REV that is not a commit, or a PATH that is not a regular file there, is
# an error: only a tree that was read and does not hold the path says "absent".
blob_sha() {
  local repo="$1" rev="$2" path="$3" entry
  entry="$(git -C "${repo}" ls-tree "${rev}^{commit}" -- "${path}")" || die "could not read ${path} at ${rev}"
  if [ -z "${entry}" ]; then
    echo absent
    return 0
  fi
  case "${entry}" in
    "100644 blob "*) ;;
    *) die "${path} at ${rev} is not a regular file" ;;
  esac
  git -C "${repo}" cat-file blob "${rev}:${path}" |
    python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
}

output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "$1" >> "${GITHUB_OUTPUT}" || return 1
  else
    echo "output: $1"
  fi
}

# This runner's clock in Unix seconds, once it agrees with an outside clock:
# the Date header of an HTTPS response from api.github.com, a host every one
# of these jobs already depends on. tools/write-custody-list.py parses the
# header and compares. An outside clock that cannot be read is a refusal, not
# a pass. Every list is stamped with a time printed here and nothing else.
checked_now() {
  local headers="$1/outside-clock.headers" now
  curl -sS --head --connect-timeout 5 --max-time 15 -o "${headers}" https://api.github.com/ ||
    die "could not read an outside clock from api.github.com; no list is written"
  now="$(date -u +%s)"
  "${TOOL[@]}" check-clock --now "${now}" --headers "${headers}" >&2 ||
    die "this runner's clock does not agree with the outside clock; no list is written"
  echo "${now}"
}

require_digest() {
  [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]] || die "not an image digest: '$1'"
}

require_sha256() {
  [[ "$1" =~ ^[0-9a-f]{64}$ ]] || die "$2"
}

require_commit_sha() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] || die "$2"
}

require_run_id() {
  [[ "$1" =~ ^[0-9]{1,32}$ ]] || die "$2"
}

# Copy any http.*.extraheader credentials from the checkout's local git config
# into CLONE_DIR/.git/config without putting header values on any command line.
# actions/checkout stores the checkout's token (such as TRUST_PUSH_TOKEN in
# publish-trust-gcp.yml) in http.<url>.extraheader.
copy_checkout_git_auth() {
  local clone_dir="$1"
  (git config --local --null --get-regexp '^http\..*\.extraheader$' 2>/dev/null || true) |
    python3 -c '
import os, sys
cfg = sys.argv[1]
raw = sys.stdin.buffer.read()
if not raw:
    sys.exit(0)
def esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\"", "\\\"")
blocks = []
for record in raw.split(b"\0"):
    if not record:
        continue
    key_b, sep, val_b = record.partition(b"\n")
    if not sep:
        continue
    key = key_b.decode("utf-8")
    val = val_b.decode("utf-8")
    if key == "http.extraheader":
        blocks.append(f"[http]\n\textraheader = \"{esc(val)}\"\n")
    elif key.startswith("http.") and key.endswith(".extraheader"):
        sub = key[len("http."):-len(".extraheader")]
        blocks.append(f"[http \"{esc(sub)}\"]\n\textraheader = \"{esc(val)}\"\n")
if blocks:
    os.chmod(cfg, 0o600)
    with open(cfg, "a", encoding="utf-8") as handle:
        handle.writelines(blocks)
' "${clone_dir}/.git/config"
}

# Build a fresh clone of origin's main branch in CLONE_DIR (never reusing the
# job's checkout tree or object store). MODE is "shallow" (depth 1, for reading
# main's tip) or "full" (complete main history and detached HEAD on main's tip,
# for ancestry verification and non-forced pushes). Sets MAIN_HEAD.
clone_main() {
  local clone_dir="$1" mode="$2" origin_url
  origin_url="$(git remote get-url origin)" || return 1
  rm -rf "${clone_dir}"
  mkdir -p "${clone_dir}"
  chmod 700 "${clone_dir}"
  git init --quiet "${clone_dir}" || return 1
  git -C "${clone_dir}" remote add origin "${origin_url}" || return 1
  copy_checkout_git_auth "${clone_dir}" || return 1
  if [ "${mode}" = shallow ]; then
    git -C "${clone_dir}" fetch --quiet --no-tags --depth 1 origin refs/heads/main:refs/remotes/origin/main || return 1
  else
    git -C "${clone_dir}" fetch --quiet --no-tags origin refs/heads/main:refs/remotes/origin/main || return 1
  fi
  MAIN_HEAD="$(git -C "${clone_dir}" rev-parse --verify --quiet 'refs/remotes/origin/main^{commit}')" || return 1
  if [ "${mode}" = full ]; then
    git -C "${clone_dir}" checkout --quiet --detach "${MAIN_HEAD}" || return 1
  fi
}

# Read the accepted custody list from MAIN_HEAD in CLONE_DIR and verify its
# bundle under publish-trust-gcp.yml's identity, plus identical root and
# mirror copies for both list and bundle. Sets PRIOR_SHA ("none" when main
# holds no list and no companion files) and PRIOR_FILE.
read_accepted_list() {
  local clone_dir="$1" site_dir="$2" list_sha mirror_sha bundle_sha mirror_bundle_sha path
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed; the bundle on main cannot be verified"
  list_sha="$(blob_sha "${clone_dir}" "${MAIN_HEAD}" "${LIST_PATH}")"
  PRIOR_FILE=""
  if [ "${list_sha}" = absent ]; then
    for path in "${MIRROR_PATH}" "${LIST_BUNDLE_PATH}" "${MIRROR_BUNDLE_PATH}"; do
      [ "$(blob_sha "${clone_dir}" "${MAIN_HEAD}" "${path}")" = absent ] ||
        die "origin/main holds ${path} but not ${LIST_PATH}; refusing to treat this as no list yet"
    done
    PRIOR_SHA=none
    return 0
  fi
  mirror_sha="$(blob_sha "${clone_dir}" "${MAIN_HEAD}" "${MIRROR_PATH}")"
  [ "${mirror_sha}" = "${list_sha}" ] ||
    die "origin/main copy at ${MIRROR_PATH} is missing or differs from ${LIST_PATH}"
  bundle_sha="$(blob_sha "${clone_dir}" "${MAIN_HEAD}" "${LIST_BUNDLE_PATH}")"
  [ "${bundle_sha}" != absent ] ||
    die "origin/main holds ${LIST_PATH} without its bundle"
  mirror_bundle_sha="$(blob_sha "${clone_dir}" "${MAIN_HEAD}" "${MIRROR_BUNDLE_PATH}")"
  [ "${mirror_bundle_sha}" = "${bundle_sha}" ] ||
    die "origin/main bundle copy at ${MIRROR_BUNDLE_PATH} is missing or differs from ${LIST_BUNDLE_PATH}"
  rm -rf "${site_dir}"
  mkdir -p "${site_dir}/gcp"
  PRIOR_FILE="${site_dir}/gcp/custody-accepted.json"
  git -C "${clone_dir}" cat-file blob "${MAIN_HEAD}:${LIST_PATH}" > "${PRIOR_FILE}"
  git -C "${clone_dir}" cat-file blob "${MAIN_HEAD}:${LIST_BUNDLE_PATH}" > "${PRIOR_FILE}.bundle"
  "${TOOL[@]}" validate "${PRIOR_FILE}" ||
    die "the custody list on origin/main (${MAIN_HEAD}) is not a valid custody list"
  "${TOOL[@]}" check-bundle --bundle "${PRIOR_FILE}.bundle" ||
    die "the custody list bundle on origin/main (${MAIN_HEAD}) is not a valid protobuf bundle"
  python3 tools/check-trust-signatures.py "${site_dir}" > "${site_dir}.check" 2>&1 ||
    die "the custody list on origin/main (${MAIN_HEAD}) does not verify ($(head -n 1 "${site_dir}.check"))"
  PRIOR_SHA="${list_sha}"
}

# Verify a proposal statement's Sigstore bundle under the exact workflow
# identity for its kind, OIDC issuer and GitHub workflow claims.
verify_statement_bundle() {
  local statement_file="$1" bundle_file="$2" kind="$3" source_commit="$4" cert_der="$5" identity
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed; the proposal statement cannot be verified"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed; the proposal certificate cannot be checked"
  case "${kind}" in
    transitional|final) identity="${DEPLOY_IDENTITY}" ;;
    reissue) identity="${REISSUE_IDENTITY}" ;;
    prune) identity="${PRUNE_IDENTITY}" ;;
    *) die "unknown proposal kind '${kind}'" ;;
  esac
  "${TOOL[@]}" check-bundle --bundle "${bundle_file}" --cert-out "${cert_der}" ||
    die "the proposal statement bundle is not a valid protobuf bundle with a signing certificate"
  openssl x509 -inform DER -noout -in "${cert_der}" >/dev/null 2>&1 ||
    die "the proposal statement bundle carries no valid X.509 signing certificate"
  cosign verify-blob --new-bundle-format \
    --bundle "${bundle_file}" \
    --certificate-identity "${identity}" \
    --certificate-oidc-issuer "${OIDC_ISSUER}" \
    --certificate-github-workflow-repository "${REPO_SLUG}" \
    --certificate-github-workflow-ref "refs/heads/main" \
    --certificate-github-workflow-sha "${source_commit}" \
    "${statement_file}" >/dev/null ||
    die "the proposal statement bundle did not verify under ${identity} for commit ${source_commit}"
}

propose() {
  local kind="${1:-}" digest="" wanted="" now proposal_dir list_file statement_file statement_bundle
  local list_b64 statement_b64 statement_bundle_b64 proposed_sha
  local -a keep stmt_args
  keep=()
  stmt_args=()
  case "${kind}" in
    transitional|final)
      [ "$#" -eq 2 ] || die "propose ${kind} takes exactly one image digest"
      digest="$2"
      require_digest "${digest}"
      ;;
    reissue)
      [ "$#" -eq 1 ] || die "propose reissue takes no extra arguments"
      ;;
    prune)
      [ "$#" -eq 1 ] || die "propose prune takes no extra arguments"
      wanted="${CUSTODY_PRUNE_KEEP:-}"
      set -f
      for digest in ${wanted//,/ }; do
        require_digest "${digest}"
        keep+=(--keep "${digest}")
      done
      set +f
      [ "${#keep[@]}" -gt 0 ] || die "prune needs at least one digest to keep (CUSTODY_PRUNE_KEEP)"
      digest=""
      ;;
    *) die "propose takes transitional, final, reissue or prune" ;;
  esac
  require_commit_sha "${GITHUB_SHA:-}" "GITHUB_SHA must be a 40-hex commit sha"
  require_run_id "${GITHUB_RUN_ID:-}" "GITHUB_RUN_ID must be decimal digits"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  command -v gh >/dev/null 2>&1 || die "gh is not installed"

  WORK_DIR="$(temporary_directory)"
  proposal_dir="${WORK_DIR}/proposal"
  mkdir -p "${proposal_dir}"
  list_file="${proposal_dir}/list.json"
  statement_file="${proposal_dir}/statement.json"
  statement_bundle="${proposal_dir}/statement.json.bundle"

  clone_main "${WORK_DIR}/main-clone" shallow ||
    die "could not fetch origin/main; a fetch that failed never means there is no list yet"
  read_accepted_list "${WORK_DIR}/main-clone" "${WORK_DIR}/prior-site"
  if [ "${PRIOR_SHA}" = none ]; then
    if [ "${kind}" = reissue ]; then
      echo "::notice::custody list: origin/main holds no custody list yet; nothing to re-issue"
      return 0
    fi
    if [ "${kind}" != transitional ]; then
      die "origin/main holds no custody list; only transitional may propose the first list"
    fi
    note "origin/main (${MAIN_HEAD}) holds no custody list: proposing the first"
  fi

  now="$(checked_now "${WORK_DIR}")"
  if [ "${kind}" = transitional ]; then
    if [ "${PRIOR_SHA}" = none ]; then
      "${TOOL[@]}" transitional --incoming "${digest}" --first --out "${list_file}" --now "${now}"
      stmt_args=(--kind transitional --incoming "${digest}" --first)
    else
      "${TOOL[@]}" transitional --incoming "${digest}" --prior "${PRIOR_FILE}" --out "${list_file}" --now "${now}"
      stmt_args=(--kind transitional --incoming "${digest}" --prior "${PRIOR_FILE}")
    fi
  elif [ "${kind}" = final ]; then
    "${TOOL[@]}" final --incoming "${digest}" --prior "${PRIOR_FILE}" --out "${list_file}" --now "${now}"
    stmt_args=(--kind final --incoming "${digest}" --prior "${PRIOR_FILE}")
  elif [ "${kind}" = reissue ]; then
    "${TOOL[@]}" reissue --prior "${PRIOR_FILE}" --out "${list_file}" --now "${now}"
    stmt_args=(--kind reissue --prior "${PRIOR_FILE}")
  else
    "${TOOL[@]}" prune --prior "${PRIOR_FILE}" "${keep[@]}" --out "${list_file}" --now "${now}"
    stmt_args=(--kind prune --prior "${PRIOR_FILE}")
  fi

  "${TOOL[@]}" statement "${stmt_args[@]}" \
    --list "${list_file}" \
    --source-commit "${GITHUB_SHA}" \
    --run-id "${GITHUB_RUN_ID}" \
    --now "${now}" \
    --out "${statement_file}"

  COSIGN_YES=true cosign sign-blob --new-bundle-format \
    --bundle "${statement_bundle}" "${statement_file}"
  "${TOOL[@]}" check-bundle --bundle "${statement_bundle}" ||
    die "cosign wrote a statement bundle that does not satisfy the bundle rules"

  list_b64="$(b64_file "${list_file}")"
  statement_b64="$(b64_file "${statement_file}")"
  statement_bundle_b64="$(b64_file "${statement_bundle}")"

  gh workflow run publish-trust-gcp.yml --ref main \
    -f only=custody \
    -f "list_b64=${list_b64}" \
    -f "statement_b64=${statement_b64}" \
    -f "statement_bundle_b64=${statement_bundle_b64}"

  proposed_sha="$(sha256_file "${list_file}")"
  note "proposed ${kind} custody list ${proposed_sha} (prior ${PRIOR_SHA})"
  output "list_sha256=${proposed_sha}"
}

promote() {
  local in_dir list_file statement_file statement_bundle
  local kind statement_prior_sha statement_list_sha source_commit actual_list_sha
  local attempt clone_dir prior_site sign_site now count
  [ "${GITHUB_REF:-}" = "refs/heads/main" ] ||
    die "promote runs only on refs/heads/main (got '${GITHUB_REF:-}')"
  [ "${GITHUB_REPOSITORY:-}" = "${REPO_SLUG}" ] ||
    die "promote runs only in ${REPO_SLUG} (got '${GITHUB_REPOSITORY:-}')"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed"

  WORK_DIR="$(temporary_directory)"
  in_dir="${WORK_DIR}/in"
  mkdir -p "${in_dir}"
  list_file="${in_dir}/list.json"
  statement_file="${in_dir}/statement.json"
  statement_bundle="${in_dir}/statement.json.bundle"

  # Step 1: decode the three inputs (strict single-line base64, exact limits).
  printf '%s' "${CUSTODY_LIST_B64:-}" |
    "${TOOL[@]}" decode-b64 --limit 16384 --name list_b64 --out "${list_file}"
  printf '%s' "${CUSTODY_STATEMENT_B64:-}" |
    "${TOOL[@]}" decode-b64 --limit 4096 --name statement_b64 --out "${statement_file}"
  printf '%s' "${CUSTODY_STATEMENT_BUNDLE_B64:-}" |
    "${TOOL[@]}" decode-b64 --limit 65536 --name statement_bundle_b64 --out "${statement_bundle}"

  # Step 2: parse the statement strictly.
  "${TOOL[@]}" validate-statement "${statement_file}"
  kind="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["kind"])' "${statement_file}")"
  statement_prior_sha="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["prior_sha256"])' "${statement_file}")"
  statement_list_sha="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["list_sha256"])' "${statement_file}")"
  source_commit="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["source_commit"])' "${statement_file}")"

  # Step 3: verify the statement's bundle under its producer's identity and claims.
  verify_statement_bundle "${statement_file}" "${statement_bundle}" "${kind}" "${source_commit}" "${in_dir}/stmt.der"

  # Step 4: list_sha256 matches the decoded list bytes, and the list validates strictly.
  actual_list_sha="$(sha256_file "${list_file}")"
  [ "${actual_list_sha}" = "${statement_list_sha}" ] ||
    die "proposed list sha256 ${actual_list_sha} does not match statement ${statement_list_sha}"
  "${TOOL[@]}" validate "${list_file}"

  for attempt in 1 2 3; do
    clone_dir="${WORK_DIR}/clone-${attempt}"
    prior_site="${WORK_DIR}/prior-${attempt}"
    sign_site="${WORK_DIR}/signed-${attempt}"

    # Step 5: fresh clone of main; source_commit is an ancestor; accepted list verifies.
    clone_main "${clone_dir}" full ||
      die "could not clone origin/main"
    git -C "${clone_dir}" merge-base --is-ancestor "${source_commit}^{commit}" HEAD ||
      die "statement source_commit ${source_commit} is not an ancestor of origin/main (${MAIN_HEAD})"
    read_accepted_list "${clone_dir}" "${prior_site}"

    # Step 6: prior_sha256 matches main's accepted list (or out of date: notice, exit 0).
    if [ "${statement_prior_sha}" != "${PRIOR_SHA}" ]; then
      echo "::notice::custody list: proposal (${kind}) is out of date (computed from ${statement_prior_sha}, main holds ${PRIOR_SHA}); nothing changed"
      return 0
    fi

    # Step 7: check the rule for the kind against the prior list and statement.
    if [ "${PRIOR_SHA}" = none ]; then
      "${TOOL[@]}" check-proposal --statement "${statement_file}" --list "${list_file}" --first
    else
      "${TOOL[@]}" check-proposal --statement "${statement_file}" --list "${list_file}" --prior "${PRIOR_FILE}"
    fi

    # Step 8: outside clock check, statement freshness and list time bounds.
    now="$(checked_now "${WORK_DIR}")"
    "${TOOL[@]}" check-proposal-time --statement "${statement_file}" --list "${list_file}" --now "${now}"

    # Step 9: sign the list, verify under this workflow's own identity, check log time and bundle bounds.
    rm -rf "${sign_site}"
    mkdir -p "${sign_site}/gcp"
    cp "${list_file}" "${sign_site}/gcp/custody-accepted.json"
    COSIGN_YES=true cosign sign-blob --new-bundle-format \
      --bundle "${sign_site}/gcp/custody-accepted.json.bundle" \
      "${sign_site}/gcp/custody-accepted.json"
    python3 tools/check-trust-signatures.py "${sign_site}" > "${sign_site}.check" 2>&1 ||
      die "the newly signed custody list did not verify under ${SIGNER_IDENTITY} ($(head -n 1 "${sign_site}.check"))"
    "${TOOL[@]}" check-log-time --bundle "${sign_site}/gcp/custody-accepted.json.bundle" \
      "${sign_site}/gcp/custody-accepted.json"

    # Step 10: commit all four served files together on the cloned head and push without force.
    mkdir -p "${clone_dir}/trust-page/gcp" "${clone_dir}/trust-page/trust/gcp"
    cp "${list_file}" "${clone_dir}/${LIST_PATH}"
    cp "${list_file}" "${clone_dir}/${MIRROR_PATH}"
    cp "${sign_site}/gcp/custody-accepted.json.bundle" "${clone_dir}/${LIST_BUNDLE_PATH}"
    cp "${sign_site}/gcp/custody-accepted.json.bundle" "${clone_dir}/${MIRROR_BUNDLE_PATH}"
    cmp -s "${list_file}" "${clone_dir}/${LIST_PATH}"
    cmp -s "${list_file}" "${clone_dir}/${MIRROR_PATH}"
    cmp -s "${sign_site}/gcp/custody-accepted.json.bundle" "${clone_dir}/${LIST_BUNDLE_PATH}"
    cmp -s "${sign_site}/gcp/custody-accepted.json.bundle" "${clone_dir}/${MIRROR_BUNDLE_PATH}"
    git -C "${clone_dir}" add -- "${LIST_PATH}" "${LIST_BUNDLE_PATH}" "${MIRROR_PATH}" "${MIRROR_BUNDLE_PATH}"
    count="$(python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["image_digests"]))' "${list_file}")"
    git -C "${clone_dir}" \
      -c user.name="github-actions[bot]" \
      -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
      commit --quiet -m "[bot] custody list: ${kind} (${count} digests)"
    if git -C "${clone_dir}" push origin HEAD:main; then
      note "promoted ${kind} custody list ${actual_list_sha} on top of ${MAIN_HEAD}"
      return 0
    fi
    note "the push was refused (attempt ${attempt}): main moved; re-reading main from step 5"
  done
  die "could not promote the custody list after 3 attempts"
}

wait_published() {
  local expected="${1:-}" attempts pause base_url cache_key site payload bundle attempt
  require_sha256 "${expected}" "wait-published needs the SHA-256 of the list this run proposed"
  attempts="${CUSTODY_PUBLISHED_WAIT_ATTEMPTS:-60}"
  pause="${CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS:-15}"
  base_url="${TR_TRUST_PAGE_BASE_URL:-https://trust.trustedrouter.com}"
  cache_key="${GITHUB_RUN_ID:-local}-$$"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  WORK_DIR="$(temporary_directory)"
  site="${WORK_DIR}/site"
  payload="${site}/gcp/custody-accepted.json"
  bundle="${payload}.bundle"
  mkdir -p "${site}/gcp"

  for ((attempt = 1; attempt <= attempts; attempt++)); do
    rm -f "${payload}" "${bundle}"
    if curl -fsS --connect-timeout 5 --max-time 15 -o "${payload}" \
         "${base_url}/gcp/custody-accepted.json?nocache=${cache_key}-${attempt}" &&
       curl -fsS --connect-timeout 5 --max-time 15 -o "${bundle}" \
         "${base_url}/gcp/custody-accepted.json.bundle?nocache=${cache_key}-${attempt}" &&
       [ "$(sha256_file "${payload}")" = "${expected}" ] &&
       "${TOOL[@]}" validate "${payload}" >/dev/null 2>&1 &&
       python3 tools/check-trust-signatures.py "${site}" >/dev/null 2>&1; then
      "${TOOL[@]}" check-log-time --bundle "${bundle}" "${payload}"
      note "the signed custody list ${expected} is public"
      output "published_sha256=${expected}"
      return 0
    fi
    note "attempt ${attempt}/${attempts}: exact signed custody list ${expected} has not converged"
    if (( attempt < attempts )); then
      sleep "${pause}"
    fi
  done
  die "public custody list ${expected} or its bundle did not converge"
}

# One look at the trust hosts, for `freshness` below.
freshness_look() {
  local host index=0 absent=0 newest="" newest_issued=-1 site payload_code bundle_code issued verdict path
  # A look is a process of its own, so no two looks of a run ask a cache for
  # the same URL.
  local cache_key="${GITHUB_RUN_ID:-local}-$$"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  WORK_DIR="$(temporary_directory)"
  for host in "${TRUST_HOSTS[@]}"; do
    index=$((index + 1))
    site="${WORK_DIR}/site-${index}"
    mkdir -p "${site}/gcp"
    payload_code="$(curl -sS --connect-timeout 5 --max-time 20 -o "${site}/gcp/custody-accepted.json" \
      -w '%{http_code}' "${host}/gcp/custody-accepted.json?nocache=${cache_key}-payload" || true)"
    bundle_code="$(curl -sS --connect-timeout 5 --max-time 20 -o "${site}/gcp/custody-accepted.json.bundle" \
      -w '%{http_code}' "${host}/gcp/custody-accepted.json.bundle?nocache=${cache_key}-bundle" || true)"
    if [ "${payload_code}" = 404 ] && [ "${bundle_code}" = 404 ]; then
      absent=$((absent + 1))
      note "${host} serves no custody list"
      continue
    fi
    if [ "${payload_code}" != 200 ] || [ "${bundle_code}" != 200 ]; then
      echo "::warning::custody list: ${host} did not serve the list and its bundle (HTTP ${payload_code}/${bundle_code})"
      continue
    fi
    if ! python3 tools/check-trust-signatures.py "${site}" > "${site}.check" 2>&1; then
      echo "::warning::custody list: ${host} serves a custody list that does not verify ($(head -n 1 "${site}.check"))"
      continue
    fi
    if ! "${TOOL[@]}" validate "${site}/gcp/custody-accepted.json" 2> "${site}.check"; then
      echo "::warning::custody list: ${host} serves a signed document that is not a valid custody list ($(head -n 1 "${site}.check"))"
      continue
    fi
    # What a gateway refuses although the signature is good does not count
    # either: a bundle above its size limit or not in the one form it reads,
    # or a list issued more than 300 seconds ahead of its signature's
    # transparency log time.
    if ! "${TOOL[@]}" check-log-time --bundle "${site}/gcp/custody-accepted.json.bundle" \
      "${site}/gcp/custody-accepted.json" > /dev/null 2> "${site}.check"; then
      echo "::warning::custody list: ${host} serves a signed custody list that a gateway would refuse ($(head -n 1 "${site}.check"))"
      continue
    fi
    issued="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["issued_at"])' "${site}/gcp/custody-accepted.json")"
    note "${host} serves a signed custody list issued at ${issued}"
    if [ "${issued}" -gt "${newest_issued}" ]; then
      newest_issued="${issued}"
      newest="${site}/gcp/custody-accepted.json"
    fi
  done
  if [ -z "${newest}" ]; then
    if [ "${absent}" -eq "${#TRUST_HOSTS[@]}" ]; then
      if ! clone_main "${WORK_DIR}/freshness-main" shallow; then
        echo "::error::custody list: no trust host serves a custody list and origin/main could not be read"
        exit 1
      fi
      for path in "${LIST_PATH}" "${MIRROR_PATH}" "${LIST_BUNDLE_PATH}" "${MIRROR_BUNDLE_PATH}"; do
        if [ "$(blob_sha "${WORK_DIR}/freshness-main" "${MAIN_HEAD}" "${path}")" != absent ]; then
          echo "::error::custody list: origin/main holds ${path}, but no trust host serves a custody list"
          exit 1
        fi
      done
      echo "::notice::custody list: no trust host serves a custody list and origin/main holds none; nothing to check"
      return 0
    fi
    echo "::error::custody list: no trust host serves a custody list that verifies"
    exit 1
  fi
  if ! verdict="$("${TOOL[@]}" check-fresh "${newest}" --now "$(date -u +%s)" 2>&1)"; then
    echo "::error::custody list: ${verdict}"
    exit 1
  fi
  note "${verdict}"
}

# The freshness check. A red run of the freshness workflow notifies the
# operator, so a failure has to be one that lasted. A publication under way (a
# host does not change a list and its bundle at one instant), a network fault
# on the runner, or minutes in which the signature checker cannot reach what
# it needs are over soon, and none of them says anything about the list. So
# this looks up to four times, ten minutes apart, and fails only when every
# look failed. A list that is stale stays stale. Only the last look's
# annotations are printed as such.
freshness() {
  local looks="${CUSTODY_FRESHNESS_LOOKS:-4}" pause="${CUSTODY_FRESHNESS_SLEEP_SECONDS:-600}" look=1 log
  [[ "${looks}" =~ ^[1-9]$ ]] || die "CUSTODY_FRESHNESS_LOOKS must be 1 to 9"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  WORK_DIR="$(temporary_directory)"
  log="${WORK_DIR}/look.log"
  while :; do
    if bash "${BASH_SOURCE[0]}" freshness-look > "${log}" 2>&1; then
      cat "${log}"
      [ "${look}" -eq 1 ] ||
        echo "::warning::custody list: the check passed only on look ${look}; the earlier looks in this log did not"
      return 0
    fi
    if [ "${look}" -ge "${looks}" ]; then
      cat "${log}"
      exit 1
    fi
    sed -E "s/^::(error|warning|notice)::/look ${look} of ${looks}, not the last: /" "${log}"
    look=$((look + 1))
    sleep "${pause}"
  done
}

command="${1:-}"
[ "$#" -gt 0 ] && shift
case "${command}" in
  propose) propose "$@" ;;
  promote) promote "$@" ;;
  wait-published) wait_published "$@" ;;
  freshness) freshness ;;
  freshness-look) freshness_look ;;
  *) die "unknown command '${command}'" ;;
esac
