#!/usr/bin/env bash
# The custody list steps of the release pipeline.
#
# The custody list (trust-page/gcp/custody-accepted.json) names the gateway
# images that may be handed a sealing key; docs/design/sealed-batches.md, "The
# custody list". tools/write-custody-list.py computes a list. This script is
# everything around it: where the previous list comes from, and how a new one
# reaches main.
#
# THE PREVIOUS LIST COMES FROM THE REPOSITORY. Every publishing command reads
# trust-page/gcp/custody-accepted.json from a fresh fetch of origin/main,
# inside a job that holds the deploy workflow's concurrency group. It is never
# read from the checkout of the triggering commit (which is older than main)
# or from the trust host: a signature shows that a list was once issued, not
# that it is the newest, so whoever serves the trust host could hand back an
# old signed list and have its digests issued again. "The first list ever"
# means the file is absent from origin/main after a fetch that succeeded.
# Nothing observed in the cloud project is read here at all: no instance
# group, no template, no metadata, no Stage D policy.
#
# A NEW LIST IS A COMPARE-AND-UPDATE ON MAIN. A list is committed only on top
# of the commit whose list it was computed from; if main moved and its list
# changed, the prepared list is not pushed.
#
# A LIST IS SIGNED ONLY ONCE IT IS ON MAIN, by publish-trust-gcp.yml, which
# the push starts and which signs the bytes of that commit. Nothing here
# signs. cosign is only ever asked to verify, and never a list that is not on
# main yet: the previous list as main holds it, a new one once main holds it
# and the trust page serves the same bytes, and, in the freshness check, what
# the trust hosts serve. A job that stops before its push leaves nothing
# signed.
#
# A LIST IS WRITTEN ONLY BY A RIGHT CLOCK. Every command that writes one first
# compares this runner's clock with an outside one and writes nothing when
# they are more than 60 seconds apart, or when the outside one cannot be read.
#
#   transitional DIGEST        build-and-release, before the release commit:
#                              prepare the list for DIGEST from main's list,
#                              whose bundle on main must verify, and stage it
#                              if the checkout already is that commit.
#   final DIGEST SHA256        finalize-trust-artifacts, before the release
#                              commit: prepare the list that names DIGEST
#                              alone. main's list must be the transitional
#                              list this run wrote (its SHA-256).
#   settle REV                 called where a release commit is built on REV:
#                              put the prepared list in the index and the
#                              working tree if REV's list is the one it was
#                              computed from, and REV's own list if not.
#   confirm                    after the release commit was pushed: the commit
#                              holds the prepared list on top of the list it
#                              was computed from.
#   wait-published SHA256      main holds the list with that SHA-256, the
#                              trust page serves the same bytes with a bundle
#                              that verifies, and the list's issue time is not
#                              ahead of the signature's transparency log time.
#   publish reissue            the daily re-issue, and the manual prune
#   publish prune              (digests to keep in CUSTODY_PRUNE_KEEP): read,
#                              compute, commit on that exact head, push; a
#                              rejected push reads the head again.
#   freshness                  the newest signed list on the trust hosts that a
#                              gateway would accept is younger than three
#                              days, has not expired and is not too long;
#                              looked at up to four times before it fails.
#
# The release workflow calls these so that, while its CUSTODY_LIST_MODE is
# `report`, no outcome of any of them can fail or change a release; see the
# comment at that variable in .github/workflows/deploy-enclave-gcp.yml.
#
# Written for the bash of the runners and for bash 3.2.
set -euo pipefail

LIST_PATH=trust-page/gcp/custody-accepted.json
MIRROR_PATH=trust-page/trust/gcp/custody-accepted.json
TOOL=(python3 tools/write-custody-list.py)
TRUST_HOSTS=(https://trust.trustedrouter.com https://trust.quill.lorehex.co)
# While `settle` is changing the two paths, the commit to put them back to.
SETTLING_ON=""
WORK_DIR=""

note() {
  echo "custody list: $*"
}

die() {
  echo "custody list: $*" >&2
  exit 1
}

leave() {
  if [ -n "${SETTLING_ON}" ]; then
    restore_pair "${SETTLING_ON}" || true
  fi
  if [ -n "${WORK_DIR}" ]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap leave EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP

temporary_directory() {
  mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/custody-list-XXXXXX"
}

sha256_file() {
  python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

# The SHA-256 of the file at PATH in commit REV, or "absent". A REV that is
# not a commit, or a PATH that is not a regular file there, is an error: only
# a tree that was read and does not hold the path says "absent".
blob_sha() {
  local rev="$1" path="$2" entry
  entry="$(git ls-tree "${rev}^{commit}" -- "${path}")" || die "could not read ${path} at ${rev}"
  if [ -z "${entry}" ]; then
    echo absent
    return 0
  fi
  case "${entry}" in
    "100644 blob "*) ;;
    *) die "${path} at ${rev} is not a regular file" ;;
  esac
  git cat-file blob "${rev}:${path}" | python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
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

# Read the previous custody list from a fresh fetch of origin/main into
# DIRECTORY. Sets MAIN_HEAD, PRIOR_SHA ("absent" when main holds no list) and
# PRIOR_FILE. With "signed", the bundle beside the list on main must verify
# for exactly those bytes, as the publishers check it; while it does not (the
# signing workflow has not caught up with a new list) this fetches and reads
# again, for CUSTODY_SIGNATURE_WAIT_SECONDS at most (default 10 minutes).
read_main_list() {
  local directory="$1" signed="$2"
  local budget="${CUSTODY_SIGNATURE_WAIT_SECONDS:-600}"
  local pause="${CUSTODY_SIGNATURE_WAIT_SLEEP_SECONDS:-15}"
  local deadline reason path
  deadline=$(( $(date +%s) + budget ))
  if [ "${signed}" = signed ]; then
    command -v cosign >/dev/null 2>&1 || die "cosign is not installed; the bundle on main cannot be verified"
  fi
  while :; do
    git fetch --quiet --no-tags origin main ||
      die "could not fetch origin/main; a fetch that failed never means there is no list yet"
    MAIN_HEAD="$(git rev-parse --verify --quiet 'FETCH_HEAD^{commit}')" || die "the fetch of origin/main gave no commit"
    PRIOR_SHA="$(blob_sha "${MAIN_HEAD}" "${LIST_PATH}")"
    PRIOR_FILE=""
    if [ "${PRIOR_SHA}" = absent ]; then
      for path in "${MIRROR_PATH}" "${LIST_PATH}.bundle" "${MIRROR_PATH}.bundle"; do
        [ "$(blob_sha "${MAIN_HEAD}" "${path}")" = absent ] ||
          die "origin/main holds ${path} but not ${LIST_PATH}; refusing to treat this as no list yet"
      done
      return 0
    fi
    rm -rf "${directory}"
    mkdir -p "${directory}/gcp"
    PRIOR_FILE="${directory}/gcp/custody-accepted.json"
    git cat-file blob "${MAIN_HEAD}:${LIST_PATH}" > "${PRIOR_FILE}"
    "${TOOL[@]}" validate "${PRIOR_FILE}" ||
      die "the custody list on origin/main (${MAIN_HEAD}) is not a valid custody list"
    if [ "${signed}" != signed ]; then
      return 0
    fi
    reason=""
    if [ "$(blob_sha "${MAIN_HEAD}" "${MIRROR_PATH}")" != "${PRIOR_SHA}" ]; then
      reason="its copy at ${MIRROR_PATH} is missing or different"
    elif [ "$(blob_sha "${MAIN_HEAD}" "${LIST_PATH}.bundle")" = absent ]; then
      reason="it has no bundle beside it yet"
    else
      git cat-file blob "${MAIN_HEAD}:${LIST_PATH}.bundle" > "${PRIOR_FILE}.bundle"
      # The publishers' own check, on the pair laid out at the path the
      # trust page serves it from: a protobuf bundle whose signing
      # certificate cosign verifies under publish-trust-gcp.yml's identity.
      if python3 tools/check-trust-signatures.py "${directory}" > "${directory}.check" 2>&1; then
        return 0
      fi
      reason="its bundle on main does not verify for these bytes ($(head -n 1 "${directory}.check"))"
    fi
    if [ "$(date +%s)" -ge "${deadline}" ]; then
      die "the custody list on origin/main (${MAIN_HEAD}) is not signed: ${reason}; waited ${budget}s for publish-trust-gcp.yml"
    fi
    note "the custody list on origin/main is ahead of its signature (${reason}); reading again in ${pause}s"
    sleep "${pause}"
  done
}

# Put both copies of the list, in the index and the working tree, back to
# what commit REV holds: its bytes, or no file.
restore_pair() {
  local rev="$1" path
  for path in trust-page/gcp/custody-accepted.json trust-page/trust/gcp/custody-accepted.json; do
    if [ -n "$(git ls-tree "${rev}^{commit}" -- "${path}")" ]; then
      git checkout --quiet "${rev}" -- "${path}" || return 1
    else
      printf '0 0000000000000000000000000000000000000000\t%s\n' "${path}" |
        git update-index --index-info || return 1
      rm -f -- "${path}" || return 1
    fi
  done
}

# Write SOURCE at both paths and stage both. Every command is checked by
# hand: the caller tests this function's status, and bash does not stop at a
# failing command inside a function whose status is being tested.
install_pair() {
  local source="$1"
  mkdir -p trust-page/gcp trust-page/trust/gcp || return 1
  cp "${source}" trust-page/gcp/custody-accepted.json || return 1
  cp "${source}" trust-page/trust/gcp/custody-accepted.json || return 1
  cmp -s "${source}" trust-page/gcp/custody-accepted.json || return 1
  cmp -s "${source}" trust-page/trust/gcp/custody-accepted.json || return 1
  git add trust-page/gcp/custody-accepted.json trust-page/trust/gcp/custody-accepted.json || return 1
}

# The prepared list in a state directory: candidate.json, its SHA-256, and
# the SHA-256 of the list it was computed from ("absent" for the first list).
# Keep these three files readable by later versions of this script: after a
# rebase the release commit step runs main's copy of it, which may be newer
# than the one that prepared the list.
state_directory() {
  local state="${CUSTODY_LIST_STATE:-}"
  [ -n "${state}" ] && [ -f "${state}/candidate.json" ] && [ -f "${state}/candidate.sha256" ] &&
    [ -f "${state}/prior.sha256" ] || die "no custody list was prepared in this job"
  "${TOOL[@]}" validate "${state}/candidate.json" || die "the prepared custody list is not valid"
  [ "$(sha256_file "${state}/candidate.json")" = "$(cat "${state}/candidate.sha256")" ] ||
    die "the prepared custody list changed after it was written"
  echo "${state}"
}

save_state() {
  local state="$1"
  "${TOOL[@]}" validate "${state}/candidate.json"
  sha256_file "${state}/candidate.json" > "${state}/candidate.sha256"
  printf '%s\n' "${PRIOR_SHA}" > "${state}/prior.sha256"
}

# Only now do later steps of the job see the prepared list. The step's own
# output first, the environment of the release commit step last: if either
# write fails, that step's custody line never runs. Every command is checked
# by hand, because the caller tests this function's status.
announce_state() {
  local state="$1"
  output "prepared=true" || return 1
  if [ -n "${GITHUB_ENV:-}" ]; then
    echo "CUSTODY_LIST_STATE=${state}" >> "${GITHUB_ENV}" || return 1
  fi
}

# On any doubt both copies go back to what REV holds: a release commit built
# after a failed settle carries no change to the custody list at all.
settle() {
  local base="$1" state candidate prior_sha
  git rev-parse --verify --quiet "${base}^{commit}" > /dev/null || die "settle: ${base} is not a commit"
  if ! state="$(state_directory)"; then
    SETTLING_ON="${base}"
    restore_pair "${base}" || die "could not put the custody list back to ${base}'s"
    SETTLING_ON=""
    die "the prepared custody list cannot be used; both copies are ${base}'s"
  fi
  candidate="${state}/candidate.json"
  prior_sha="$(cat "${state}/prior.sha256")"
  if [ "$(blob_sha "${base}" "${LIST_PATH}")" = "${prior_sha}" ]; then
    SETTLING_ON="${base}"
    if ! install_pair "${candidate}"; then
      die "could not put the prepared custody list in place; both copies go back to ${base}'s"
    fi
    SETTLING_ON=""
    note "the prepared custody list is staged on $(git rev-parse --short "${base}^{commit}")"
  else
    # main's list is not the one the prepared list was computed from. In
    # build-and-release that is the usual first answer (the checkout is the
    # triggering commit; the list is staged after the rebase onto main). After
    # a rebase, or in the final step, it means the list on main changed under
    # this run, and a list computed from another one must not be pushed.
    SETTLING_ON="${base}"
    restore_pair "${base}" || die "could not put the custody list back to ${base}'s"
    SETTLING_ON=""
    note "the list at $(git rev-parse --short "${base}^{commit}") is not the one the prepared list was computed from; nothing staged"
  fi
}

prepare_transitional() {
  local digest="${1:-}" state candidate now
  require_digest "${digest}"
  state="$(temporary_directory)"
  candidate="${state}/candidate.json"
  read_main_list "${state}/main" signed
  now="$(checked_now "${state}")"
  if [ "${PRIOR_SHA}" = absent ]; then
    note "origin/main (${MAIN_HEAD}) holds no custody list: this is the first"
    "${TOOL[@]}" transitional --incoming "${digest}" --first --out "${candidate}" --now "${now}"
  else
    "${TOOL[@]}" transitional --incoming "${digest}" --prior "${PRIOR_FILE}" --out "${candidate}" --now "${now}"
  fi
  save_state "${state}"
  CUSTODY_LIST_STATE="${state}" settle HEAD
  # A list that later steps were not told about must not ride in the release
  # commit: it would be committed without the settle after a rebase and
  # without the confirm.
  if ! announce_state "${state}"; then
    restore_pair HEAD || true
    die "could not hand the prepared custody list to the release commit step; both copies are back to the checkout's"
  fi
}

prepare_final() {
  local digest="${1:-}" transition_sha="${2:-}" state candidate now
  require_digest "${digest}"
  require_sha256 "${transition_sha}" "this run wrote no transitional custody list, so it writes no final one"
  state="$(temporary_directory)"
  candidate="${state}/candidate.json"
  # Unsigned read: this job has no cosign. The bytes are tied to this run by
  # their SHA-256. Once the mode is `required`, the rollout cannot have begun
  # unless verify-transition-trust-page verified the signed public copy of
  # exactly these bytes; in `report` mode that check only warns.
  read_main_list "${state}/main" unsigned
  [ "${PRIOR_SHA}" = "${transition_sha}" ] ||
    die "the custody list on origin/main (${MAIN_HEAD}) is not the transitional list this run wrote"
  [ "$(blob_sha "${MAIN_HEAD}" "${MIRROR_PATH}")" = "${PRIOR_SHA}" ] ||
    die "the two copies of the custody list on origin/main differ"
  now="$(checked_now "${state}")"
  "${TOOL[@]}" final --incoming "${digest}" --prior "${PRIOR_FILE}" --out "${candidate}" --now "${now}"
  save_state "${state}"
  announce_state "${state}" || die "could not hand the prepared custody list to the release commit step"
}

confirm() {
  local state candidate_sha prior_sha
  state="$(state_directory)"
  candidate_sha="$(cat "${state}/candidate.sha256")"
  prior_sha="$(cat "${state}/prior.sha256")"
  [ "$(blob_sha HEAD "${LIST_PATH}")" = "${candidate_sha}" ] ||
    die "the release commit does not hold the prepared custody list"
  [ "$(blob_sha HEAD "${MIRROR_PATH}")" = "${candidate_sha}" ] ||
    die "the release commit does not hold the prepared custody list at ${MIRROR_PATH}"
  [ "$(blob_sha 'HEAD^' "${LIST_PATH}")" = "${prior_sha}" ] ||
    die "the release commit does not sit on the list its custody list was computed from"
  git diff --quiet HEAD -- "${LIST_PATH}" "${MIRROR_PATH}" ||
    die "the custody list in the working tree is not the committed one"
  note "the release commit $(git rev-parse --short HEAD) holds the custody list ${candidate_sha}"
  output "list_sha256=${candidate_sha}"
}

wait_published() {
  local expected="${1:-}" attempts pause main_sha
  require_sha256 "${expected}" "wait-published needs the SHA-256 of the list this run committed"
  # Sized by the caller. The release workflow gives two quick tries in
  # report mode, where the list went public with the Stage D policy that the
  # job has already waited for, and the Stage D wait's own budget otherwise.
  attempts="${CUSTODY_PUBLISHED_WAIT_ATTEMPTS:-60}"
  pause="${CUSTODY_PUBLISHED_WAIT_SLEEP_SECONDS:-15}"
  WORK_DIR="$(temporary_directory)"
  git fetch --quiet --no-tags origin main || die "could not fetch origin/main"
  main_sha="$(blob_sha 'FETCH_HEAD' "${LIST_PATH}")"
  [ "${main_sha}" = "${expected}" ] || die "origin/main does not hold the custody list this run committed"
  git cat-file blob "FETCH_HEAD:${LIST_PATH}" > "${WORK_DIR}/custody-accepted.json"
  TR_STAGE_D_POLICY_VERIFY_ATTEMPTS="${attempts}" TR_STAGE_D_POLICY_VERIFY_SLEEP_SECONDS="${pause}" \
    bash tools/wait-stage-d-policy.sh "${WORK_DIR}/custody-accepted.json" custody "${WORK_DIR}/verified"
  # The pair in verified/ is the one tools/check-trust-signatures.py just
  # verified. Its log entry's integrated time is read from the bundle by
  # tools/write-custody-list.py, not by cosign.
  "${TOOL[@]}" check-log-time --bundle "${WORK_DIR}/verified/custody-accepted.json.bundle" \
    "${WORK_DIR}/verified/custody-accepted.json"
  note "the signed custody list ${expected} is public"
  output "published_sha256=${expected}"
}

# The deploy workflow's own way of pushing trust files to protected main: the
# checkout's token (TRUST_PUSH_TOKEN), or the repository's deploy key when it
# has one. Sets PUSH_REMOTE.
choose_push_remote() {
  PUSH_REMOTE=origin
  if [ -n "${TR_TRUST_PUSH_DEPLOY_KEY:-}" ]; then
    install -m 600 /dev/null "${RUNNER_TEMP}/trust_push_key"
    printf '%s\n' "${TR_TRUST_PUSH_DEPLOY_KEY}" > "${RUNNER_TEMP}/trust_push_key"
    # Pinned from GitHub Docs, "GitHub's SSH key fingerprints":
    # https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
    printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "${RUNNER_TEMP}/trust_push_known_hosts"
    export GIT_SSH_COMMAND="ssh -i ${RUNNER_TEMP}/trust_push_key -o IdentitiesOnly=yes -o UserKnownHostsFile=${RUNNER_TEMP}/trust_push_known_hosts"
    PUSH_REMOTE=git@github.com:Lore-Hex/quill-cloud-proxy.git
  fi
}

publish() {
  local kind="${1:-}" attempt candidate now digest count wanted pushed_sha
  local -a keep
  keep=()
  case "${kind}" in
    reissue) ;;
    prune)
      wanted="${CUSTODY_PRUNE_KEEP:-}"
      set -f
      for digest in ${wanted//,/ }; do
        require_digest "${digest}"
        keep+=(--keep "${digest}")
      done
      set +f
      [ "${#keep[@]}" -gt 0 ] || die "prune needs at least one digest to keep (CUSTODY_PRUNE_KEEP)"
      ;;
    *) die "publish takes reissue or prune" ;;
  esac
  [ -z "$(git status --porcelain)" ] || die "the checkout has changes of its own"
  WORK_DIR="$(temporary_directory)"
  candidate="${WORK_DIR}/candidate.json"
  choose_push_remote
  for attempt in 1 2 3; do
    read_main_list "${WORK_DIR}/main" signed
    if [ "${PRIOR_SHA}" = absent ]; then
      [ "${kind}" = reissue ] || die "origin/main holds no custody list; there is nothing to prune"
      echo "::notice::custody list: origin/main holds no custody list yet; nothing to re-issue"
      return 0
    fi
    now="$(checked_now "${WORK_DIR}")"
    rm -f "${candidate}"
    if [ "${kind}" = reissue ]; then
      "${TOOL[@]}" reissue --prior "${PRIOR_FILE}" --out "${candidate}" --now "${now}"
    else
      "${TOOL[@]}" prune --prior "${PRIOR_FILE}" "${keep[@]}" --out "${candidate}" --now "${now}"
    fi
    "${TOOL[@]}" validate "${candidate}"
    # Commit on exactly the head the list was read from. The push below is
    # not forced, so it lands only while main is still that head.
    git checkout --quiet --detach "${MAIN_HEAD}"
    SETTLING_ON="${MAIN_HEAD}"
    install_pair "${candidate}" || die "could not put the new custody list in place"
    SETTLING_ON=""
    count="$(python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["image_digests"]))' "${candidate}")"
    git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
      commit --quiet -m "[bot] custody list: ${kind} at ${now} (${count} digests)"
    pushed_sha="$(sha256_file "${candidate}")"
    if git push "${PUSH_REMOTE}" HEAD:main; then
      note "pushed the ${kind} list on top of ${MAIN_HEAD}"
      output "list_sha256=${pushed_sha}"
      return 0
    fi
    note "the push was refused (attempt ${attempt}): main moved; reading its head again and computing the list again"
  done
  die "could not publish the custody list after 3 attempts"
}

# One look at the trust hosts, for `freshness` below.
freshness_look() {
  local host index=0 absent=0 newest="" newest_issued=-1 site payload_code bundle_code issued verdict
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
      echo "::notice::custody list: no trust host serves a custody list yet; nothing to check"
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
  transitional) prepare_transitional "$@" ;;
  final) prepare_final "$@" ;;
  settle) settle "${1:?settle needs the commit the release commit sits on}" ;;
  confirm) confirm ;;
  wait-published) wait_published "$@" ;;
  publish) publish "$@" ;;
  freshness) freshness ;;
  freshness-look) freshness_look ;;
  *) die "unknown command '${command}'" ;;
esac
