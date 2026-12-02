#!/usr/bin/env bash
# Mark a release image whose gateway reads the load balancer's PROXY line.
#
# usage: tag-proxy-line-image.sh <image-repository> <image-digest> <short-sha>
#
# The gateway requires and reads the balancer's PROXY line from one commit on
# (FLOOR_COMMIT in tools/gcp_gateway_balancer.py). An image built from before
# it closes every connection from the balancer while its liveness check stays
# green, so no region may be sent balancer traffic while it runs one, and a
# rollback to one has to leave the region out of the balancer.
#
# Nothing at run time can tell such an image from a later one by looking at
# it. So the build job, which has the repository's whole history, says so
# here: if HEAD descends from the floor commit, the image's digest gets the
# tag <CAPABILITY_TAG><short-sha>. The DNS reconciler then admits a region to
# the balancer only if its instances attest a digest that carries such a tag
# (tools/reconcile-enclave-dns.py, evaluate_balancer). The image embeds its
# commit, so one digest is one commit.
#
# With the reconciler's balancer setting off, which is the default, nothing
# reads the tag. A build that cannot write it still fails: a release that
# silently lacked it would later be kept out of the balancer everywhere.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <image-repository> <image-digest> <short-sha>" >&2
  exit 2
fi
repository="$1"
digest="$2"
short_sha="$3"
if ! [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "invalid image digest '${digest}'" >&2
  exit 2
fi
if ! [[ "${short_sha}" =~ ^[0-9a-f]{7,40}$ ]]; then
  echo "invalid commit '${short_sha}'" >&2
  exit 2
fi

tools_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
facts="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import gcp_gateway_balancer as b; print(b.FLOOR_COMMIT, b.CAPABILITY_TAG)' "${tools_dir}")"
read -r floor_commit tag_prefix <<<"${facts}"
if ! [[ "${floor_commit}" =~ ^[0-9a-f]{40}$ ]] || [ -z "${tag_prefix}" ]; then
  echo "could not read the floor commit and tag prefix" >&2
  exit 1
fi

ancestry=0
git merge-base --is-ancestor "${floor_commit}" HEAD || ancestry=$?
case "${ancestry}" in
  0) ;;
  1)
    echo "HEAD does not descend from ${floor_commit}; ${digest} is not marked as reading the PROXY line"
    exit 0
    ;;
  *)
    # A shallow checkout cannot answer, and "unknown" must not read as "no".
    echo "could not decide whether HEAD descends from ${floor_commit} (git exit ${ancestry}); is the history complete?" >&2
    exit 1
    ;;
esac

tag="${tag_prefix}${short_sha}"
for attempt in 1 2 3; do
  if tags="$(skopeo list-tags "docker://${repository}")" &&
      existing="$(jq -r --arg tag "${tag}" '.Tags | arrays | index($tag) != null' <<<"${tags}")"; then
    case "${existing}" in
      false)
        if gcloud artifacts docker tags add "${repository}@${digest}" "${repository}:${tag}" --quiet; then
          echo "marked ${digest} as reading the PROXY line (${tag})"
          exit 0
        fi
        ;;
      true)
        # Never move the tag: it must already name this digest.
        if current="$(gcloud artifacts docker images describe "${repository}:${tag}" \
            --format='value(image_summary.digest)')"; then
          if [ "${current}" = "${digest}" ]; then
            echo "${digest} is already marked as reading the PROXY line (${tag})"
            exit 0
          fi
          echo "tag ${tag} names ${current}, not ${digest}; refusing to move it" >&2
          exit 1
        fi
        ;;
      *)
        echo "could not read the tags of ${repository}" >&2
        exit 1
        ;;
    esac
  fi
  if [ "${attempt}" -lt 3 ]; then
    sleep $((attempt * 5))
  fi
done
echo "could not mark ${digest} after 3 attempts" >&2
exit 1
