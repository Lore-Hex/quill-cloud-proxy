#!/usr/bin/env bash
# Custody list workflow and publisher steps for the GCP plane.
#
# The custody list names the gateway images that may be handed a sealing key
# (docs/design/sealed-batches.md, "The custody list"). It lives on its own
# branch (`custody-list-gcp`, whose tree is exactly `custody-accepted.json`
# and `custody-accepted.json.bundle`) and is signed only by
# `.github/workflows/custody-list-gcp.yml` on `main`.
#
#   issue                        read P from custody-list-gcp (or none) and S
#                                from a fresh fetch of main, decide the next
#                                digest set via write-custody-list.py, check
#                                the clock, sign, verify, check log time, and
#                                push one commit to custody-list-gcp without
#                                force.
#   stage SITE_DIR BASE_URL      run stage-work in a private directory under
#                                timeout -k 5 75, check the marker hashes after
#                                the worker has exited, and only then copy and
#                                rename both files into SITE_DIR/gcp/. Always
#                                prints one line and exits 0 unless stopped by
#                                a signal.
#   stage-work OUT_DIR BASE_URL  worker that evaluates custody-list-gcp and
#                                BASE_URL without touching any site tree, writes
#                                the winning pair into OUT_DIR, and writes the
#                                SHA-256 marker as its last action.
#   confirm SHA256               verify both trust hosts serve SHA256 by a
#                                forward-only clock (180s phase 1, then
#                                dispatch publish-trust-page.yml at most once,
#                                then 480s phase 2).
#   health                       verify custody-list-gcp (when present) is
#                                valid, fresh, <= 16 digests, and served
#                                byte-for-byte by both trust hosts.
#   report                       comment on (or open) the single open issue
#                                titled "Custody list (gcp) needs attention"
#                                with sanitized reasons and exit 1.
#
# Written for the bash of the runners and for bash 3.2.
set -euo pipefail

BRANCH_NAME=custody-list-gcp
BRANCH_REF="refs/heads/${BRANCH_NAME}"
LIST_NAME=custody-accepted.json
BUNDLE_NAME=custody-accepted.json.bundle
STAGE_D_PATH=trust-page/gcp/stage-d-accepted.json
REPO_SLUG=Lore-Hex/quill-cloud-proxy
OIDC_ISSUER=https://token.actions.githubusercontent.com
SIGNER_IDENTITY="https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main"
TRUST_HOSTS=(https://trust.trustedrouter.com https://trust.quill.lorehex.co)
REPORT_ISSUE_TITLE="Custody list (gcp) needs attention"
MAX_LIST_BYTES=16384
MAX_POLICY_BYTES=16384
MAX_BUNDLE_BYTES=65536
STAGE_WORK_TIMEOUT_SECONDS=75
STAGE_WORK_GRACE_SECONDS=5
STAGE_CMD_TIMEOUT_SECONDS=20
CONFIRM_PHASE1_SECONDS=180
CONFIRM_PHASE1_SLEEP_SECONDS=20
CONFIRM_PHASE2_SECONDS=480
CONFIRM_PHASE2_SLEEP_SECONDS=30
CONFIRM_CURL_CONNECT_SECONDS=5
CONFIRM_CURL_MAX_SECONDS=15
CONFIRM_VERIFY_MAX_SECONDS=20
CONFIRM_DISPATCH_MAX_SECONDS=30

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL=(python3 "${SCRIPT_DIR}/write-custody-list.py")

WORK_DIR=""
STAGING_IN_PROGRESS=0
STAGE_TMP_LIST=""
STAGE_TMP_BUNDLE=""
STAGE_DST_LIST=""
STAGE_DST_BUNDLE=""
MONO_CLOCK_LAST=0
CLOCK_NOW=0

note() {
  echo "custody list: $*"
}

die() {
  echo "custody list: $*" >&2
  exit 1
}

leave() {
  trap '' TERM INT HUP
  if [ -n "${STAGE_TMP_LIST}" ]; then
    rm -f "${STAGE_TMP_LIST}" 2>/dev/null || true
  fi
  if [ -n "${STAGE_TMP_BUNDLE}" ]; then
    rm -f "${STAGE_TMP_BUNDLE}" 2>/dev/null || true
  fi
  if [ "${STAGING_IN_PROGRESS}" = "1" ]; then
    if [ -n "${STAGE_DST_LIST}" ]; then
      rm -f "${STAGE_DST_LIST}" 2>/dev/null || true
    fi
    if [ -n "${STAGE_DST_BUNDLE}" ]; then
      rm -f "${STAGE_DST_BUNDLE}" 2>/dev/null || true
    fi
  elif [ -n "${STAGE_DST_LIST}" ] && [ -n "${STAGE_DST_BUNDLE}" ]; then
    if [ -e "${STAGE_DST_LIST}" ] && [ ! -e "${STAGE_DST_BUNDLE}" ]; then
      rm -f "${STAGE_DST_LIST}" 2>/dev/null || true
    elif [ ! -e "${STAGE_DST_LIST}" ] && [ -e "${STAGE_DST_BUNDLE}" ]; then
      rm -f "${STAGE_DST_BUNDLE}" 2>/dev/null || true
    fi
  fi
  if [ -n "${WORK_DIR}" ]; then
    rm -rf "${WORK_DIR}" 2>/dev/null || true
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
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
  fi
}

file_size_ok() {
  local path="$1" limit="$2" size
  [ -f "${path}" ] && [ ! -L "${path}" ] || return 1
  size="$(wc -c < "${path}" | tr -d '[:space:]')" || return 1
  [[ "${size}" =~ ^[0-9]+$ ]] && [ "${size}" -ge 1 ] && [ "${size}" -le "${limit}" ]
}

output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "$1" >> "${GITHUB_OUTPUT}" || return 1
  else
    echo "output: $1"
  fi
}

require_sha256() {
  [[ "$1" =~ ^[0-9a-f]{64}$ ]] || die "$2"
}

read_clock_now() {
  local raw
  raw="$(date +%s)" || raw="${MONO_CLOCK_LAST}"
  if ! [[ "${raw}" =~ ^[0-9]+$ ]]; then
    raw="${MONO_CLOCK_LAST}"
  fi
  if [ "${raw}" -lt "${MONO_CLOCK_LAST}" ]; then
    CLOCK_NOW="${MONO_CLOCK_LAST}"
  else
    MONO_CLOCK_LAST="${raw}"
    CLOCK_NOW="${raw}"
  fi
}

run_cmd() {
  local limit="$1"
  shift
  if [ "${limit}" = "0" ]; then
    "$@"
  else
    "${TOOL[@]}" run-bounded --timeout "${limit}" -- "$@"
  fi
}

# Copy any http.*.extraheader credentials from the checkout's local git config
# (including included config files) into REPO_DIR/.git/config without putting
# header values on any command line.
copy_checkout_git_auth() {
  local repo_dir="$1"
  (git config --local --includes --null --get-regexp '^http\..*\.extraheader$' 2>/dev/null || true) |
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
' "${repo_dir}/.git/config"
}

init_private_repo() {
  local repo_dir="$1" origin_url
  origin_url="$(git remote get-url origin)" || return 1
  rm -rf "${repo_dir}"
  mkdir -p "${repo_dir}"
  chmod 700 "${repo_dir}"
  git init --quiet "${repo_dir}" || return 1
  git -C "${repo_dir}" remote add origin "${origin_url}" || return 1
  copy_checkout_git_auth "${repo_dir}" || return 1
}

# Verify that commit REV in REPO_DIR has a tree holding exactly the two regular
# custody files within size limits, and write them out using git show.
extract_branch_pair() {
  local repo_dir="$1" rev="$2" out_list="$3" out_bundle="$4"
  local tree_listing list_size bundle_size
  tree_listing="$(git -C "${repo_dir}" ls-tree "${rev}^{commit}")" || return 1
  printf '%s\n' "${tree_listing}" | python3 -c '
import re, sys
lines = [line for line in sys.stdin.read().splitlines() if line != ""]
want = [
    re.compile(r"^100644 blob [0-9a-f]{40}\tcustody-accepted\.json$"),
    re.compile(r"^100644 blob [0-9a-f]{40}\tcustody-accepted\.json\.bundle$"),
]
ordered = sorted(lines, key=lambda line: line.split("\t", 1)[-1])
if len(ordered) != 2 or not all(p.fullmatch(line) for p, line in zip(want, ordered)):
    sys.exit(1)
' || return 1
  list_size="$(git -C "${repo_dir}" cat-file -s "${rev}:${LIST_NAME}")" || return 1
  bundle_size="$(git -C "${repo_dir}" cat-file -s "${rev}:${BUNDLE_NAME}")" || return 1
  if ! [[ "${list_size}" =~ ^[0-9]+$ ]] || [ "${list_size}" -lt 1 ] || [ "${list_size}" -gt "${MAX_LIST_BYTES}" ]; then
    return 1
  fi
  if ! [[ "${bundle_size}" =~ ^[0-9]+$ ]] || [ "${bundle_size}" -lt 1 ] || [ "${bundle_size}" -gt "${MAX_BUNDLE_BYTES}" ]; then
    return 1
  fi
  git -C "${repo_dir}" show "${rev}:${LIST_NAME}" > "${out_list}" || return 1
  git -C "${repo_dir}" show "${rev}:${BUNDLE_NAME}" > "${out_bundle}" || return 1
}

# Verify a (list, bundle) pair against all verified-pair checks: size limits,
# strict parse, bundle form, the 5-minute issue-time/log-time rule, X.509
# certificate parse, and cosign verify-blob under custody-list-gcp.yml's exact
# identity and OIDC issuer. Expiry is checked separately where needed.
verify_pair() {
  local list_file="$1" bundle_file="$2" cert_der="$3" limit="$4"
  "${TOOL[@]}" check-pair --verify --timeout "${limit}" \
    --bundle "${bundle_file}" --cert-out "${cert_der}" "${list_file}" >/dev/null 2>&1 || return 1
}

# Verify a candidate (list, bundle) pair: all verified-pair checks plus
# non-expiry at NOW. Prints issued_at on stdout when valid.
verify_candidate_pair() {
  local list_file="$1" bundle_file="$2" cert_der="$3" limit="$4" now="$5"
  "${TOOL[@]}" check-pair --verify --timeout "${limit}" \
    --bundle "${bundle_file}" --cert-out "${cert_der}" --now "${now}" "${list_file}" 2>/dev/null
}

# Runner's clock in Unix seconds, once it agrees with api.github.com's Date header.
checked_now() {
  local headers="$1/outside-clock.headers" now
  curl -sS --head --connect-timeout 5 --max-time 15 -o "${headers}" https://api.github.com/ ||
    die "could not read an outside clock from api.github.com; no list is written"
  now="$(date -u +%s)"
  "${TOOL[@]}" check-clock --now "${now}" --headers "${headers}" >&2 ||
    die "this runner's clock does not agree with the outside clock; no list is written"
  echo "${now}"
}

# Check whether refs/heads/custody-list-gcp exists on origin.
# Returns 0 if present, 2 if absent, 1 on any read/network error.
branch_exists_on_origin() {
  local repo_dir="$1" limit="$2" rc=0
  if run_cmd "${limit}" git -C "${repo_dir}" ls-remote --exit-code --heads origin "${BRANCH_REF}" >/dev/null 2>&1; then
    return 0
  else
    rc=$?
    if [ "${rc}" -eq 2 ]; then
      return 2
    fi
    return 1
  fi
}

issue() {
  local main_repo custody_repo stage_d_file stage_d_entry stage_d_size stage_d_error=""
  local has_prior=0 prior_commit="" prior_list prior_bundle plan_file
  local new_dir new_list new_bundle now list_blob bundle_blob tree commit
  local count degraded new_sha rc=0
  local -a decide_args

  command -v git >/dev/null 2>&1 || die "git is not installed"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
  command -v curl >/dev/null 2>&1 || die "curl is not installed"
  command -v gh >/dev/null 2>&1 || die "gh is not installed"

  WORK_DIR="$(temporary_directory)"
  main_repo="${WORK_DIR}/main-repo"
  custody_repo="${WORK_DIR}/custody-repo"
  stage_d_file="${WORK_DIR}/stage-d-accepted.json"
  prior_list="${WORK_DIR}/prior/${LIST_NAME}"
  prior_bundle="${WORK_DIR}/prior/${BUNDLE_NAME}"
  plan_file="${WORK_DIR}/plan.json"
  new_dir="${WORK_DIR}/new"
  new_list="${new_dir}/${LIST_NAME}"
  new_bundle="${new_dir}/${BUNDLE_NAME}"
  mkdir -p "${WORK_DIR}/prior" "${new_dir}"

  # Read Stage D policy S from a fresh fetch of origin main.
  # A missing, non-regular, oversized or invalid Stage D policy on main is
  # passed into decide so that with a verified prior P we re-issue P unchanged
  # (degraded) and without P we stop and sign nothing.
  init_private_repo "${main_repo}" || die "could not prepare private repository for main"
  git -C "${main_repo}" fetch --quiet --no-tags origin main ||
    die "could not fetch origin main"
  stage_d_entry="$(git -C "${main_repo}" ls-tree FETCH_HEAD -- "${STAGE_D_PATH}" 2>/dev/null || true)"
  if [ -z "${stage_d_entry}" ]; then
    stage_d_error="${STAGE_D_PATH} is missing on origin main"
  else
    case "${stage_d_entry}" in
      "100644 blob "*)
        stage_d_size="$(git -C "${main_repo}" cat-file -s "FETCH_HEAD:${STAGE_D_PATH}" 2>/dev/null || true)"
        if ! [[ "${stage_d_size}" =~ ^[0-9]+$ ]] || [ "${stage_d_size}" -lt 1 ] || [ "${stage_d_size}" -gt "${MAX_POLICY_BYTES}" ]; then
          stage_d_error="${STAGE_D_PATH} size ${stage_d_size:-unknown} is outside 1..${MAX_POLICY_BYTES}"
        elif ! git -C "${main_repo}" show "FETCH_HEAD:${STAGE_D_PATH}" > "${stage_d_file}" 2>/dev/null; then
          stage_d_error="could not read ${STAGE_D_PATH} from origin main"
        fi
        ;;
      *)
        stage_d_error="${STAGE_D_PATH} on origin main is not a regular file"
        ;;
    esac
  fi

  # Read prior accepted pair P from custody-list-gcp (or confirm branch is absent).
  init_private_repo "${custody_repo}" || die "could not prepare private repository for ${BRANCH_NAME}"
  rc=0
  branch_exists_on_origin "${custody_repo}" 0 || rc=$?
  if [ "${rc}" -eq 0 ]; then
    has_prior=1
    git -C "${custody_repo}" fetch --quiet --no-tags origin "${BRANCH_REF}:refs/remotes/origin/${BRANCH_NAME}" ||
      die "could not fetch ${BRANCH_NAME}; refusing to treat as no prior"
    prior_commit="$(git -C "${custody_repo}" rev-parse --verify --quiet "refs/remotes/origin/${BRANCH_NAME}^{commit}")" ||
      die "could not resolve ${BRANCH_NAME} head commit"
    extract_branch_pair "${custody_repo}" "${prior_commit}" "${prior_list}" "${prior_bundle}" ||
      die "${BRANCH_NAME} tree is not the exact two regular custody files within size limits"
    verify_pair "${prior_list}" "${prior_bundle}" "${WORK_DIR}/prior.der" 0 ||
      die "prior custody list on ${BRANCH_NAME} (${prior_commit}) failed verification"
  elif [ "${rc}" -eq 2 ]; then
    has_prior=0
    note "${BRANCH_NAME} branch does not exist yet; building the first list"
  else
    die "could not read ${BRANCH_NAME} from origin; an unreadable prior is never treated as no prior"
  fi

  # Decide the next digest set (Steps A and B).
  decide_args=(--main-repo "${main_repo}" --out "${plan_file}")
  if [ -n "${stage_d_error}" ]; then
    decide_args+=(--stage-d-error "${stage_d_error}")
  else
    decide_args+=(--stage-d "${stage_d_file}")
  fi
  if [ "${has_prior}" -eq 1 ]; then
    decide_args+=(--prior "${prior_list}")
  fi
  "${TOOL[@]}" decide "${decide_args[@]}"

  # Check clock against outside time source and build the new list.
  now="$(checked_now "${WORK_DIR}")"
  if [ "${has_prior}" -eq 1 ]; then
    "${TOOL[@]}" write --plan "${plan_file}" --prior "${prior_list}" --now "${now}" --out "${new_list}"
  else
    "${TOOL[@]}" write --plan "${plan_file}" --now "${now}" --out "${new_list}"
  fi

  # Sign, verify under our exact identity, and check bundle form + log time.
  COSIGN_YES=true cosign sign-blob --new-bundle-format \
    --bundle "${new_bundle}" "${new_list}"
  verify_pair "${new_list}" "${new_bundle}" "${WORK_DIR}/new.der" 0 ||
    die "newly signed custody list failed verification under ${SIGNER_IDENTITY}"
  "${TOOL[@]}" check-log-time --bundle "${new_bundle}" "${new_list}" ||
    die "newly signed custody list failed log-time check"

  # Build one commit whose tree is exactly the two custody files, and push without force.
  list_blob="$(git -C "${custody_repo}" hash-object -w "${new_list}")"
  bundle_blob="$(git -C "${custody_repo}" hash-object -w "${new_bundle}")"
  tree="$(printf '100644 blob %s\t%s\n100644 blob %s\t%s\n' \
    "${list_blob}" "${LIST_NAME}" "${bundle_blob}" "${BUNDLE_NAME}" |
    git -C "${custody_repo}" mktree)"
  count="$(python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["image_digests"]))' "${new_list}")"
  degraded="$(python3 -c 'import json, sys; print("true" if json.load(open(sys.argv[1]))["degraded"] else "false")' "${plan_file}")"
  if [ "${has_prior}" -eq 1 ]; then
    commit="$(
      GIT_AUTHOR_NAME="github-actions[bot]" \
      GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com" \
      GIT_COMMITTER_NAME="github-actions[bot]" \
      GIT_COMMITTER_EMAIL="41898282+github-actions[bot]@users.noreply.github.com" \
      git -C "${custody_repo}" commit-tree "${tree}" -p "${prior_commit}" \
        -m "[bot] custody list (${count} digests)"
    )"
  else
    commit="$(
      GIT_AUTHOR_NAME="github-actions[bot]" \
      GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com" \
      GIT_COMMITTER_NAME="github-actions[bot]" \
      GIT_COMMITTER_EMAIL="41898282+github-actions[bot]@users.noreply.github.com" \
      git -C "${custody_repo}" commit-tree "${tree}" \
        -m "[bot] custody list (${count} digests)"
    )"
  fi
  git -C "${custody_repo}" update-ref --no-deref HEAD "${commit}"
  git -C "${custody_repo}" push origin "HEAD:${BRANCH_REF}" ||
    die "push to ${BRANCH_NAME} was refused; not forcing or retrying"

  # Write outputs only after the push succeeded.
  new_sha="$(sha256_file "${new_list}")"
  output "list_sha256=${new_sha}"
  output "degraded=${degraded}"
  note "issued custody list ${new_sha} (digests=${count}, degraded=${degraded})"
}

stage() {
  stage_with_limits "${1:-}" "${2:-}" \
    "${STAGE_WORK_TIMEOUT_SECONDS}" \
    "${STAGE_WORK_GRACE_SECONDS}" \
    "${STAGE_CMD_TIMEOUT_SECONDS}"
}

# Worker: evaluate both candidates without touching any site tree, write the
# winning pair into OUT_DIR, and as its very last action write stage-ready.json
# holding the SHA-256 of both files.
stage_work() {
  local out_dir="${1:-}" base_url="${2:-}" cmd_timeout="${3:-${STAGE_CMD_TIMEOUT_SECONDS}}"
  local now cache_key
  local branch_repo branch_list branch_bundle branch_commit branch_ok=0 branch_issued=0 branch_reason="unavailable"
  local live_list live_bundle live_ok=0 live_issued=0 live_reason="unavailable"
  local winner="" win_list="" win_bundle="" win_issued=0

  if ! [[ "${cmd_timeout}" =~ ^[1-9][0-9]*$ ]] || [ "${cmd_timeout}" -gt "${STAGE_CMD_TIMEOUT_SECONDS}" ]; then
    cmd_timeout="${STAGE_CMD_TIMEOUT_SECONDS}"
  fi
  if [ -z "${out_dir}" ] || [ -z "${base_url}" ] || [ ! -d "${out_dir}" ]; then
    return 1
  fi
  base_url="${base_url%/}"

  if ! command -v cosign >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    printf '%s\n' "cosign or openssl not available" > "${out_dir}/stage-reason.txt" 2>/dev/null || true
    return 0
  fi

  WORK_DIR="$(temporary_directory)"
  read_clock_now
  now="${CLOCK_NOW}"
  cache_key="${GITHUB_RUN_ID:-local}-$$"

  # Candidate 1: custody-list-gcp branch (one shallow fetch, read with git show).
  branch_repo="${WORK_DIR}/branch-repo"
  branch_list="${WORK_DIR}/branch/${LIST_NAME}"
  branch_bundle="${WORK_DIR}/branch/${BUNDLE_NAME}"
  mkdir -p "${WORK_DIR}/branch"
  if command -v git >/dev/null 2>&1 && init_private_repo "${branch_repo}" 2>/dev/null; then
    if run_cmd "${cmd_timeout}" git -C "${branch_repo}" fetch --quiet --no-tags --depth 1 \
         origin "${BRANCH_REF}:refs/remotes/origin/${BRANCH_NAME}" >/dev/null 2>&1; then
      if branch_commit="$(git -C "${branch_repo}" rev-parse --verify --quiet "refs/remotes/origin/${BRANCH_NAME}^{commit}" 2>/dev/null)" &&
         extract_branch_pair "${branch_repo}" "${branch_commit}" "${branch_list}" "${branch_bundle}" 2>/dev/null; then
        if branch_issued="$(verify_candidate_pair "${branch_list}" "${branch_bundle}" "${WORK_DIR}/branch.der" "${cmd_timeout}" "${now}")"; then
          branch_ok=1
        else
          branch_reason="verification or expiry check failed"
        fi
      else
        branch_reason="invalid branch tree or file size"
      fi
    else
      branch_reason="branch absent or fetch failed"
    fi
  else
    branch_reason="git or origin unavailable"
  fi

  # Candidate 2: what this host currently serves.
  live_list="${WORK_DIR}/live/${LIST_NAME}"
  live_bundle="${WORK_DIR}/live/${BUNDLE_NAME}"
  mkdir -p "${WORK_DIR}/live"
  if command -v curl >/dev/null 2>&1; then
    if run_cmd "${cmd_timeout}" curl -fsS --connect-timeout 5 --max-time 15 --max-filesize "${MAX_LIST_BYTES}" \
         -o "${live_list}" "${base_url}/gcp/${LIST_NAME}?nocache=${cache_key}-list" >/dev/null 2>&1 &&
       run_cmd "${cmd_timeout}" curl -fsS --connect-timeout 5 --max-time 15 --max-filesize "${MAX_BUNDLE_BYTES}" \
         -o "${live_bundle}" "${base_url}/gcp/${BUNDLE_NAME}?nocache=${cache_key}-bundle" >/dev/null 2>&1 &&
       file_size_ok "${live_list}" "${MAX_LIST_BYTES}" &&
       file_size_ok "${live_bundle}" "${MAX_BUNDLE_BYTES}"; then
      if live_issued="$(verify_candidate_pair "${live_list}" "${live_bundle}" "${WORK_DIR}/live.der" "${cmd_timeout}" "${now}")"; then
        live_ok=1
      else
        live_reason="verification or expiry check failed"
      fi
    else
      live_reason="fetch failed"
    fi
  else
    live_reason="curl unavailable"
  fi

  # Select winner: greater issued_at wins; branch wins on a tie.
  if [ "${branch_ok}" -eq 1 ] && [ "${live_ok}" -eq 1 ]; then
    if [ "${branch_issued}" -ge "${live_issued}" ]; then
      winner=branch
    else
      winner=live
    fi
  elif [ "${branch_ok}" -eq 1 ]; then
    winner=branch
  elif [ "${live_ok}" -eq 1 ]; then
    winner=live
  fi

  if [ -z "${winner}" ]; then
    printf '%s\n' "branch: ${branch_reason}; live: ${live_reason}" > "${out_dir}/stage-reason.txt" 2>/dev/null || true
    return 0
  fi

  if [ "${winner}" = "branch" ]; then
    win_list="${branch_list}"
    win_bundle="${branch_bundle}"
    win_issued="${branch_issued}"
  else
    win_list="${live_list}"
    win_bundle="${live_bundle}"
    win_issued="${live_issued}"
  fi

  cp "${win_list}" "${out_dir}/${LIST_NAME}" || return 1
  chmod 644 "${out_dir}/${LIST_NAME}" || return 1
  cp "${win_bundle}" "${out_dir}/${BUNDLE_NAME}" || return 1
  chmod 644 "${out_dir}/${BUNDLE_NAME}" || return 1
  # Very last action: write the SHA-256 marker for both files.
  "${TOOL[@]}" write-stage-marker --winner "${winner}" --issued-at "${win_issued}" "${out_dir}" >/dev/null
}

# Caller install step: verify the marker and hashes in OUT_DIR, and only if
# both match, copy and rename both files into SITE_DIR/gcp/. When nothing
# verifies, SITE_DIR is not touched at all.
install_staged_pair() {
  local out_dir="${1:-}" site_dir="${2:-}"
  local marker_info winner win_issued win_sha reason=""

  if ! marker_info="$("${TOOL[@]}" check-stage-marker "${out_dir}" 2>/dev/null)"; then
    if [ -f "${out_dir}/stage-reason.txt" ] && [ ! -L "${out_dir}/stage-reason.txt" ]; then
      reason="$(head -n 1 "${out_dir}/stage-reason.txt" 2>/dev/null || true)"
    fi
    if [ -z "${reason}" ]; then
      reason="worker did not produce a verified pair"
    fi
    note "stage: nothing staged (${reason})"
    return 0
  fi

  read -r winner win_issued win_sha <<< "${marker_info}"
  STAGE_DST_LIST="${site_dir}/gcp/${LIST_NAME}"
  STAGE_DST_BUNDLE="${site_dir}/gcp/${BUNDLE_NAME}"

  if ! mkdir -p "${site_dir}/gcp" 2>/dev/null; then
    note "stage: nothing staged (could not create destination directory)"
    return 0
  fi
  STAGE_TMP_LIST="${site_dir}/gcp/.${LIST_NAME}.stage.$$"
  STAGE_TMP_BUNDLE="${site_dir}/gcp/.${BUNDLE_NAME}.stage.$$"
  if ! cp "${out_dir}/${LIST_NAME}" "${STAGE_TMP_LIST}" 2>/dev/null ||
     ! cp "${out_dir}/${BUNDLE_NAME}" "${STAGE_TMP_BUNDLE}" 2>/dev/null ||
     ! chmod 644 "${STAGE_TMP_LIST}" "${STAGE_TMP_BUNDLE}" 2>/dev/null; then
    rm -f "${STAGE_TMP_LIST}" "${STAGE_TMP_BUNDLE}" 2>/dev/null || true
    STAGE_TMP_LIST=""
    STAGE_TMP_BUNDLE=""
    note "stage: nothing staged (could not write temporary staging files)"
    return 0
  fi

  STAGING_IN_PROGRESS=1
  if ! mv -f "${STAGE_TMP_LIST}" "${STAGE_DST_LIST}" 2>/dev/null ||
     ! mv -f "${STAGE_TMP_BUNDLE}" "${STAGE_DST_BUNDLE}" 2>/dev/null; then
    rm -f "${STAGE_TMP_LIST}" "${STAGE_TMP_BUNDLE}" "${STAGE_DST_LIST}" "${STAGE_DST_BUNDLE}" 2>/dev/null || true
    STAGING_IN_PROGRESS=0
    STAGE_TMP_LIST=""
    STAGE_TMP_BUNDLE=""
    note "stage: nothing staged (move into site directory failed)"
    return 0
  fi
  STAGING_IN_PROGRESS=0
  STAGE_TMP_LIST=""
  STAGE_TMP_BUNDLE=""

  note "stage: staged ${winner} custody list ${win_sha} (issued_at=${win_issued})"
  return 0
}

stage_with_limits() {
  local site_dir="${1:-}" base_url="${2:-}"
  local work_timeout="${3:-${STAGE_WORK_TIMEOUT_SECONDS}}"
  local work_grace="${4:-${STAGE_WORK_GRACE_SECONDS}}"
  local cmd_timeout="${5:-${STAGE_CMD_TIMEOUT_SECONDS}}"
  local out_dir

  if ! [[ "${work_timeout}" =~ ^[1-9][0-9]*$ ]] || [ "${work_timeout}" -gt "${STAGE_WORK_TIMEOUT_SECONDS}" ]; then
    work_timeout="${STAGE_WORK_TIMEOUT_SECONDS}"
  fi
  if ! [[ "${work_grace}" =~ ^[1-9][0-9]*$ ]] || [ "${work_grace}" -gt "${STAGE_WORK_GRACE_SECONDS}" ]; then
    work_grace="${STAGE_WORK_GRACE_SECONDS}"
  fi
  if ! [[ "${cmd_timeout}" =~ ^[1-9][0-9]*$ ]] || [ "${cmd_timeout}" -gt "${STAGE_CMD_TIMEOUT_SECONDS}" ]; then
    cmd_timeout="${STAGE_CMD_TIMEOUT_SECONDS}"
  fi
  if [ -z "${site_dir}" ] || [ -z "${base_url}" ] || [ ! -d "${site_dir}" ]; then
    note "stage: nothing staged (invalid site directory or base URL)"
    return 0
  fi

  WORK_DIR="$(temporary_directory)"
  out_dir="${WORK_DIR}/stage-out"
  mkdir -p "${out_dir}"
  chmod 700 "${out_dir}"

  if [ "${cmd_timeout}" -eq "${STAGE_CMD_TIMEOUT_SECONDS}" ]; then
    timeout -k "${work_grace}" "${work_timeout}" \
      bash "${SCRIPT_DIR}/custody-list-step.sh" stage-work "${out_dir}" "${base_url}" >/dev/null 2>&1 || true
  else
    timeout -k "${work_grace}" "${work_timeout}" \
      bash "${SCRIPT_DIR}/custody-list-step.sh" stage-work "${out_dir}" "${base_url}" "${cmd_timeout}" >/dev/null 2>&1 || true
  fi

  install_staged_pair "${out_dir}" "${site_dir}"
}

# One look across both trust hosts for confirm, bounded by PHASE_END.
# Sets CONFIRM_FAILURES.
confirm_look() {
  local expected="$1" tag="$2" phase_end="$3"
  local remaining req_limit conn_limit host index=0 host_dir list_file bundle_file actual_sha
  local cache_key="${GITHUB_RUN_ID:-local}-$$"
  CONFIRM_FAILURES=""
  for host in "${TRUST_HOSTS[@]}"; do
    index=$((index + 1))
    host_dir="${WORK_DIR}/confirm-${tag}-${index}"
    list_file="${host_dir}/${LIST_NAME}"
    bundle_file="${host_dir}/${BUNDLE_NAME}"
    mkdir -p "${host_dir}"

    read_clock_now
    remaining=$((phase_end - CLOCK_NOW))
    if [ "${remaining}" -le 0 ]; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: phase time limit reached"$'\n'
      break
    fi
    req_limit="${CONFIRM_CURL_MAX_SECONDS}"
    if [ "${remaining}" -lt "${req_limit}" ]; then
      req_limit="${remaining}"
    fi
    conn_limit="${CONFIRM_CURL_CONNECT_SECONDS}"
    if [ "${req_limit}" -lt "${conn_limit}" ]; then
      conn_limit="${req_limit}"
    fi
    if ! run_cmd "${req_limit}" curl -fsS --connect-timeout "${conn_limit}" --max-time "${req_limit}" --max-filesize "${MAX_LIST_BYTES}" \
         -o "${list_file}" "${host}/gcp/${LIST_NAME}?nocache=${cache_key}-${tag}-list" >/dev/null 2>&1; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: failed to fetch /gcp/${LIST_NAME}"$'\n'
      continue
    fi

    read_clock_now
    remaining=$((phase_end - CLOCK_NOW))
    if [ "${remaining}" -le 0 ]; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: phase time limit reached"$'\n'
      break
    fi
    req_limit="${CONFIRM_CURL_MAX_SECONDS}"
    if [ "${remaining}" -lt "${req_limit}" ]; then
      req_limit="${remaining}"
    fi
    conn_limit="${CONFIRM_CURL_CONNECT_SECONDS}"
    if [ "${req_limit}" -lt "${conn_limit}" ]; then
      conn_limit="${req_limit}"
    fi
    if ! run_cmd "${req_limit}" curl -fsS --connect-timeout "${conn_limit}" --max-time "${req_limit}" --max-filesize "${MAX_BUNDLE_BYTES}" \
         -o "${bundle_file}" "${host}/gcp/${BUNDLE_NAME}?nocache=${cache_key}-${tag}-bundle" >/dev/null 2>&1; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: failed to fetch /gcp/${BUNDLE_NAME}"$'\n'
      continue
    fi

    if ! file_size_ok "${list_file}" "${MAX_LIST_BYTES}" || ! file_size_ok "${bundle_file}" "${MAX_BUNDLE_BYTES}"; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: served file size outside limits"$'\n'
      continue
    fi
    actual_sha="$(sha256_file "${list_file}")"
    if [ "${actual_sha}" != "${expected}" ]; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: served list sha256 ${actual_sha} does not match expected ${expected}"$'\n'
      continue
    fi

    read_clock_now
    remaining=$((phase_end - CLOCK_NOW))
    if [ "${remaining}" -le 0 ]; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: phase time limit reached"$'\n'
      break
    fi
    req_limit="${CONFIRM_VERIFY_MAX_SECONDS}"
    if [ "${remaining}" -lt "${req_limit}" ]; then
      req_limit="${remaining}"
    fi
    if ! verify_candidate_pair "${list_file}" "${bundle_file}" "${host_dir}/cert.der" "${req_limit}" "${CLOCK_NOW}" >/dev/null; then
      CONFIRM_FAILURES="${CONFIRM_FAILURES}${host}: served pair failed signature, schema, log-time or expiry verification"$'\n'
      continue
    fi
  done
  [ -z "${CONFIRM_FAILURES}" ]
}

confirm() {
  local expected="${1:-}"
  local phase1_start phase1_end phase2_start phase2_end
  local look remaining sleep_for
  require_sha256 "${expected}" "confirm needs the 64-hex SHA-256 of the expected custody list"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
  command -v curl >/dev/null 2>&1 || die "curl is not installed"
  command -v gh >/dev/null 2>&1 || die "gh is not installed"

  WORK_DIR="$(temporary_directory)"
  CONFIRM_FAILURES=""

  # Phase 1: ends CONFIRM_PHASE1_SECONDS (180s) after confirm starts.
  read_clock_now
  phase1_start="${CLOCK_NOW}"
  phase1_end=$((phase1_start + CONFIRM_PHASE1_SECONDS))
  look=0
  while true; do
    read_clock_now
    if [ "${CLOCK_NOW}" -ge "${phase1_end}" ]; then
      break
    fi
    look=$((look + 1))
    if confirm_look "${expected}" "p1-${look}" "${phase1_end}"; then
      note "confirmed ${expected} on both trust hosts (phase 1 look ${look})"
      return 0
    fi
    read_clock_now
    remaining=$((phase1_end - CLOCK_NOW))
    if [ "${remaining}" -le 0 ]; then
      break
    fi
    sleep_for="${CONFIRM_PHASE1_SLEEP_SECONDS}"
    if [ "${remaining}" -lt "${sleep_for}" ]; then
      sleep_for="${remaining}"
    fi
    sleep "${sleep_for}"
  done

  # Start the trust page publisher at most once, as soon as phase 1 ends.
  note "expected list ${expected} not yet served on both hosts after phase 1; starting publish-trust-page.yml"
  run_cmd "${CONFIRM_DISPATCH_MAX_SECONDS}" gh workflow run publish-trust-page.yml --ref main ||
    die "could not start publish-trust-page.yml"

  # Phase 2: ends CONFIRM_PHASE2_SECONDS (480s) after the publisher was started.
  read_clock_now
  phase2_start="${CLOCK_NOW}"
  phase2_end=$((phase2_start + CONFIRM_PHASE2_SECONDS))
  look=0
  while true; do
    read_clock_now
    if [ "${CLOCK_NOW}" -ge "${phase2_end}" ]; then
      break
    fi
    look=$((look + 1))
    if confirm_look "${expected}" "p2-${look}" "${phase2_end}"; then
      note "confirmed ${expected} on both trust hosts (phase 2 look ${look})"
      return 0
    fi
    read_clock_now
    remaining=$((phase2_end - CLOCK_NOW))
    if [ "${remaining}" -le 0 ]; then
      break
    fi
    sleep_for="${CONFIRM_PHASE2_SLEEP_SECONDS}"
    if [ "${remaining}" -lt "${sleep_for}" ]; then
      sleep_for="${remaining}"
    fi
    sleep "${sleep_for}"
  done

  printf '%s' "${CONFIRM_FAILURES}" >&2
  die "expected custody list ${expected} was not confirmed on both trust hosts"
}

health() {
  local health_repo branch_commit branch_list branch_bundle branch_sha now
  local host index=0 host_dir host_list host_bundle cache_key fresh_out rc=0
  local -a problems
  problems=()

  command -v git >/dev/null 2>&1 || die "git is not installed"
  command -v cosign >/dev/null 2>&1 || die "cosign is not installed"
  command -v openssl >/dev/null 2>&1 || die "openssl is not installed"
  command -v curl >/dev/null 2>&1 || die "curl is not installed"

  WORK_DIR="$(temporary_directory)"
  health_repo="${WORK_DIR}/health-repo"
  branch_list="${WORK_DIR}/branch/${LIST_NAME}"
  branch_bundle="${WORK_DIR}/branch/${BUNDLE_NAME}"
  mkdir -p "${WORK_DIR}/branch"

  init_private_repo "${health_repo}" || die "could not prepare private repository for health check"
  rc=0
  branch_exists_on_origin "${health_repo}" 0 || rc=$?
  if [ "${rc}" -eq 2 ]; then
    note "health: no ${BRANCH_NAME} branch; nothing to check"
    return 0
  elif [ "${rc}" -ne 0 ]; then
    die "health: could not check ${BRANCH_NAME} on origin"
  fi

  git -C "${health_repo}" fetch --quiet --no-tags --depth 1 \
    origin "${BRANCH_REF}:refs/remotes/origin/${BRANCH_NAME}" ||
    die "health: could not fetch ${BRANCH_NAME}"
  branch_commit="$(git -C "${health_repo}" rev-parse --verify --quiet "refs/remotes/origin/${BRANCH_NAME}^{commit}")" ||
    die "health: could not resolve ${BRANCH_NAME} head commit"
  extract_branch_pair "${health_repo}" "${branch_commit}" "${branch_list}" "${branch_bundle}" ||
    die "health: ${BRANCH_NAME} tree is not the exact two regular custody files within size limits"
  verify_pair "${branch_list}" "${branch_bundle}" "${WORK_DIR}/branch.der" 0 ||
    die "health: ${BRANCH_NAME} pair failed verification"
  "${TOOL[@]}" check-log-time --bundle "${branch_bundle}" "${branch_list}" >/dev/null ||
    die "health: ${BRANCH_NAME} pair failed log-time check"

  now="$(date -u +%s)"
  if ! fresh_out="$("${TOOL[@]}" check-fresh --now "${now}" "${branch_list}" 2>&1)"; then
    problems+=("branch list: ${fresh_out}")
  fi

  cache_key="${GITHUB_RUN_ID:-local}-$$"
  for host in "${TRUST_HOSTS[@]}"; do
    index=$((index + 1))
    host_dir="${WORK_DIR}/host-${index}"
    host_list="${host_dir}/${LIST_NAME}"
    host_bundle="${host_dir}/${BUNDLE_NAME}"
    mkdir -p "${host_dir}"
    if ! curl -fsS --connect-timeout 5 --max-time 15 --max-filesize "${MAX_LIST_BYTES}" \
         -o "${host_list}" "${host}/gcp/${LIST_NAME}?nocache=${cache_key}-list" >/dev/null 2>&1; then
      problems+=("${host}: could not fetch /gcp/${LIST_NAME}")
    elif ! cmp -s "${branch_list}" "${host_list}"; then
      problems+=("${host}: /gcp/${LIST_NAME} differs from ${BRANCH_NAME}")
    fi
    if ! curl -fsS --connect-timeout 5 --max-time 15 --max-filesize "${MAX_BUNDLE_BYTES}" \
         -o "${host_bundle}" "${host}/gcp/${BUNDLE_NAME}?nocache=${cache_key}-bundle" >/dev/null 2>&1; then
      problems+=("${host}: could not fetch /gcp/${BUNDLE_NAME}")
    elif ! cmp -s "${branch_bundle}" "${host_bundle}"; then
      problems+=("${host}: /gcp/${BUNDLE_NAME} differs from ${BRANCH_NAME}")
    fi
  done

  if [ "${#problems[@]}" -gt 0 ]; then
    local reason
    for reason in "${problems[@]}"; do
      echo "custody list health: ${reason}" >&2
    done
    exit 1
  fi

  branch_sha="$(sha256_file "${branch_list}")"
  note "health: ok (${branch_sha}) on ${BRANCH_NAME} and both trust hosts"
}

report() {
  local issue_result="${ISSUE_RESULT:-unknown}"
  local confirm_result="${CONFIRM_RESULT:-unknown}"
  local degraded="${CUSTODY_DEGRADED:-false}"
  local unhealthy="${CUSTODY_UNHEALTHY:-false}"
  local list_sha="${CUSTODY_LIST_SHA256:-}"
  local run_id="${GITHUB_RUN_ID:-}"
  local server_url="${GITHUB_SERVER_URL:-https://github.com}"
  local body_file existing issues_json
  local -a reasons
  reasons=()

  command -v gh >/dev/null 2>&1 || die "gh is not installed"

  # Sanitize every value so nothing unvalidated reaches the issue comment.
  case "${issue_result}" in
    success|failure|cancelled|skipped) ;;
    *) issue_result="unknown" ;;
  esac
  case "${confirm_result}" in
    success|failure|cancelled|skipped) ;;
    *) confirm_result="unknown" ;;
  esac
  if ! [[ "${list_sha}" =~ ^[0-9a-f]{64}$ ]]; then
    list_sha=""
  fi
  if ! [[ "${run_id}" =~ ^[0-9]{1,32}$ ]]; then
    run_id="unknown"
  fi
  if ! [[ "${server_url}" =~ ^https://[A-Za-z0-9._-]+$ ]]; then
    server_url="https://github.com"
  fi

  if [ "${issue_result}" != "success" ]; then
    reasons+=("issue job did not succeed (${issue_result})")
  fi
  if [ "${unhealthy}" = "true" ]; then
    reasons+=("pre-issue health check failed")
  fi
  if [ "${degraded}" = "true" ]; then
    if [ -n "${list_sha}" ]; then
      reasons+=("Stage D policy or build record check failed; re-issued prior digests unchanged (list_sha256=${list_sha})")
    else
      reasons+=("Stage D policy or build record check failed; re-issued prior digests unchanged")
    fi
  fi
  if [ "${issue_result}" = "success" ] && [ "${confirm_result}" != "success" ]; then
    if [ -n "${list_sha}" ]; then
      reasons+=("confirm job did not succeed (${confirm_result}) for list_sha256=${list_sha}")
    else
      reasons+=("confirm job did not succeed (${confirm_result})")
    fi
  fi
  if [ "${#reasons[@]}" -eq 0 ]; then
    reasons+=("custody list workflow reported an attention condition")
  fi

  WORK_DIR="$(temporary_directory)"
  body_file="${WORK_DIR}/issue-comment.md"
  {
    echo "Custody list (gcp) workflow run needs attention:"
    echo
    local reason
    for reason in "${reasons[@]}"; do
      echo "- ${reason}"
    done
    echo
    echo "Run: ${server_url}/${REPO_SLUG}/actions/runs/${run_id}"
  } > "${body_file}"

  issues_json="$(gh issue list --repo "${REPO_SLUG}" --state open \
    --search "\"${REPORT_ISSUE_TITLE}\" in:title" --limit 100 --json number,title)" ||
    die "could not list open issues for report"
  existing="$(printf '%s' "${issues_json}" | python3 -c '
import json, sys
title = sys.argv[1]
items = json.load(sys.stdin)
matches = [str(item["number"]) for item in items if isinstance(item, dict) and item.get("title") == title and type(item.get("number")) is int]
print(matches[0] if matches else "")
' "${REPORT_ISSUE_TITLE}")"

  if [ -n "${existing}" ]; then
    gh issue comment "${existing}" --repo "${REPO_SLUG}" --body-file "${body_file}" ||
      die "could not comment on issue #${existing}"
  else
    gh issue create --repo "${REPO_SLUG}" --title "${REPORT_ISSUE_TITLE}" --body-file "${body_file}" ||
      die "could not create attention issue"
  fi
  die "custody list run needs attention; see the issue comment and run log"
}

main() {
  local command="${1:-}"
  [ "$#" -gt 0 ] && shift
  case "${command}" in
    issue) issue "$@" ;;
    stage) stage "$@" ;;
    stage-work) stage_work "$@" ;;
    confirm) confirm "$@" ;;
    health) health "$@" ;;
    report) report "$@" ;;
    *) die "unknown command '${command}'" ;;
  esac
}

if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
  main "$@"
fi
