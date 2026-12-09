# Sealed batches: an encrypted Batch API

Status: design. Nothing here is built yet. Step 1 (key custody) is specified
in full; steps 2 to 5 are outlined and each gets its own detailed section
before it is built. `docs/design/batch-api.md` describes batches as they run
today.

## Goal

A batch that nobody but the customer can read, the operator included.

- The customer seals each request on their own machine to a key that exists
  only inside attested gateway enclaves.
- The batch stays sealed while it waits, which can be weeks.
- It is opened only inside an attested gateway enclave while it runs.
- Each answer is sealed to a key only the customer holds.

The code and the documents call this "sealed batches".

## What can be claimed, and what cannot

Today a batch is stored encrypted under a key that the cloud key service
releases to approved gateway images. That stops a party that can only read
the storage bucket. It does not stop an operator with cloud administrator
rights, who can grant themselves the key, admit an image of their choosing,
or rewrite the unauthenticated job record so that the gateway returns
another owner's results.

With this design:

- No cloud key service can release the key. It is created inside an enclave
  and passed from enclave to enclave. Nobody can take it out of one.
- A running enclave hands the key only to another enclave whose attestation
  it has checked against the **custody list**: a signed, publicly logged,
  short-lived list of images that only the release pipeline can add to.
  That check is part of the measured code.

What this supports, as specified for step 1: **nobody, the operator
included, can read a sealed job without first publishing a gateway release
that does it.** Every release is open source and recorded in a public log,
so it cannot be done unseen. Saying "cannot" without that qualification
needs more: a rule under which shipping a release is not enough to receive
the key. See "Recipient rule" for the options and what each costs.

Limits that public text must state:

- **The model provider sees the request.** A provider need not run in an
  enclave. When it does not, the provider sees the request and the answer,
  and the operator may be able to see them through its account with that
  provider. A customer who wants more asks for confidential routes only.
- **Some things stay visible**: request counts and sizes, timing, the model
  or grade, token totals for billing, and which key owns the batch. See "What
  stays visible".
- **If every enclave that holds the key stops at once, the key is gone.**
  Jobs that still need that epoch then fail at once and have to be
  submitted again. Finished answers of sealed jobs stay readable, because
  they are sealed to the customer's key and not to ours, and they can still
  be fetched (step 3 says how). Finished answers of unsealed jobs that have
  not been fetched yet are lost with the key. All of this is about
  artifacts stored only under the held key: during step 2's `shadow` phase,
  and for older artifacts until they age out, a copy of the data key under
  the cloud key service remains.
- **An unsealed batch is protected at rest, not sealed.** It arrives over
  TLS that ends inside an enclave, like any other request, and that enclave
  sees its plaintext whether or not it holds an epoch: custody decides how
  the batch is stored afterwards, not which enclave sees it first, and an
  unsealed client does not make the sealed client's check of the key's
  attestation. From step 2 the batch is stored under the held key, which no
  cloud key service can release. Its answers are not sealed to the
  customer: an enclave that holds the epoch can decrypt the stored requests
  and answers, and any copy of their ciphertext, until the epoch expires.
  Answers are deleted from our storage 7 days after the job ends, or
  earlier when the customer asks; deleting them does not take the key away
  from an enclave that holds it and does not erase a copy already taken
  (see "Expiry"). The claim above is made for sealed jobs only.
- **A key is as safe as every image that has held it.** An image that
  received a key keeps it until the key expires, even after a later list
  drops that image.
- **A discounted provider-native batch is not a sealed batch.** Its content
  is uploaded to the provider as a file. It is offered as a kind of its own
  and is labelled as not sealed wherever it is chosen and wherever it is
  shown.

## Decisions

Taken:

| Question | Decision |
| --- | --- |
| Who holds the key | The enclaves. No cloud key service can release it. |
| Which batches | Sealed batches will cover the text, image and video endpoints, Pool orders included. Unsealed batches stay accepted, and provider-native discounted batches stay a separate kind that is not sealed. |
| Must the model provider be an enclave | No. Public text says what a provider that is not one can see. |
| Clouds | GCP only at first. Batches exist only in GCP builds. |
| Recipient rule | For now the custody list alone: a release that the pipeline publishes may receive the key. The claim is worded accordingly. Stricter rules can follow without a format change (see "Recipient rule"). |
| Unsealed batches | Stay accepted, so a customer needs no SDK or tool to keep using batches. From step 2 they are stored under the held key like sealed ones (step 2 describes the transition). No create is refused for being unsealed. |
| Provider-native discounted batches | Kept, as a separate kind that is plainly labelled as not sealed. A sealed job never takes that path. |
| When the key is lost | Jobs that need it fail at once, not at their deadline. |
| Finished answers | Kept for 7 days after the job ends. The customer can delete them earlier. |

## Steps and switches

Each step ships on its own and starts switched off. A switch is a compiled
constant in `cmd/enclave`, so turning it is a reviewed source change and a new
image digest. Environment variables and bootstrap data never change one.

| # | Step | Switch |
| --- | --- | --- |
| 1 | **Key custody.** Enclaves create the key, pass it on during releases, and publish the public half with attestation. No batch uses it. The point is to prove the key survives real releases. | `sealedCustodyMode`: `off`, then `dark` |
| 2 | **Storage.** Batches are stored under that key instead of the cloud key service. First both keys side by side, then only the held one. Job records become authenticated. | `sealedStorageMode`: `off`, `shadow`, `held` |
| 3 | **Sealed requests and answers** for the text endpoints: the sealed create format, answers sealed to the customer, a reference client. | `sealedCreateMode`: `off`, `accept` |
| 4 | **SDK batch clients** (Go, Python, JavaScript first) and a command-line tool. | per SDK |
| 5 | **Image and video batches.** Unsealed text batches stay accepted. | new batch kinds |

Off always means unavailable. A sealed create is never served through an
unsealed path, and no switch position falls back silently to the cloud key
service.

## Terms

- **Launcher**: the Confidential Space component that issues Google-signed
  attestation tokens to the workload.
- **Custody list**: the signed list of images that may receive the key,
  `trust-page/gcp/custody-accepted.json` with its Sigstore bundle. New with
  this design.
- **Stage D policy**: the existing signed list of accepted gateway images.
  It is **not** used for custody, because it also contains every digest
  found running in the cloud project (see "The custody list").
- **Epoch**: one generation of the sealing key.
- **Holder**: an instance that holds at least one epoch.
- **Sidecar**: the second binary in the image, which already carries the
  Sigstore verifier.
- **Drop**: a prefix in the batch bucket used as an untrusted message
  exchange between instances.

---

# Step 1: key custody

Scope: new package `enclave-go/internal/custody`, a token verifier, one
sidecar endpoint, a manager loop, `GET /sealing-key`, and the publisher of
the custody list in the release pipeline. No batch reads or writes anything
from it. With `sealedCustodyMode` at `off` none of it runs and the route
answers as an unknown route does.

## Rules for this code

1. **No input from the operator.** The recipient check and the path that
   exports a seed read nothing from the environment, from bootstrap data,
   from instance metadata or from anything observed in the cloud project.
   Audiences, the issuer, the project number, the service account, the
   signer identity, the trust hosts and the bucket are compiled constants.
   There is no emergency override. The one thing custody reads from the
   platform is the drain attribute (see "Operations"), which can only make
   an instance do less: it stops the instance from making new epochs.
2. **One function serializes a seed**, and only the hand-off calls it. A
   source test pins that.
3. **Bounded, and apart from serving.** The manager runs in its own
   goroutines, recovers from panics, and works inside the budgets under
   "Budgets". Nothing on the request path waits for it. `/sealing-key`
   reads one atomic pointer. The one shared resource is the launcher; see
   "Launcher".
4. **Fail closed.** A check that cannot be made (no sidecar, no key set, no
   valid custody list) means no hand-off, not a hand-off without the check.
5. **Nothing secret in logs.** Log lines carry epoch ids, image digests,
   list issue times and outcomes. Never a seed, a private key or a token.
6. **A deadline is checked where the key is used**, not only by a cleanup
   timer.

## The custody list

**Why not the Stage D policy.** A transitional Stage D policy is the
incoming image, the previous policy, and every digest the deploy finds
running in the instance groups. The last part is read from the cloud
project. An administrator of the project could start an image of their own
in an instance group, wait for the next ordinary deploy, and find its
digest in a signed policy without having changed the repository. That is
harmless for what Stage D gates today and unacceptable for key hand-off.

**Content.** `trust-page/gcp/custody-accepted.json`, exactly:

    {"schema":"tr.custody-accepted/1", "plane":"gcp",
     "issued_at":<Unix seconds>, "expires_at":<Unix seconds>,
     "image_digests":["sha256:...", ...]}

`image_digests` is sorted, duplicate-free and holds 1 to 64 digests. The
publisher writes lists that are valid for 14 days (`expires_at -
issued_at`); a reader accepts up to 15. Lists are ordered by `issued_at`;
there is no other sequence number. A list is at most 16 KiB.

**One workflow, one identity, one branch.** The custody list is built,
signed and watched by its own workflow on `main`,
`.github/workflows/custody-list-gcp.yml` (`Publish custody list (gcp)`),
under the certificate identity

    https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main

with issuer `https://token.actions.githubusercontent.com`. Nothing else is
ever signed under that identity. The list and its signature live on a
dedicated branch of this repository, `custody-list-gcp`, whose tree holds
exactly two regular files: `custody-accepted.json` and
`custody-accepted.json.bundle`. `main` is not meant to hold a custody file, and a mandatory plain-shell
step in the trust page publisher before the optional staging step removes
both custody destination paths from `trust-page/gcp/` and stops the job if
either still exists, so unchecked custody files from `main` are never
published. The
workflow triggers on pushes to `main` touching
`trust-page/gcp/stage-d-accepted.json`, once a day on a schedule, and on
manual dispatch without inputs. It uses its own concurrency group
(`custody-list-gcp`, not cancelling in-progress runs) and the workflow's own
token with no repository secrets.

**Which digests enter a list.** Throughout this workflow and the
publishers, a **verified pair** means the same thing everywhere (`P` in
`issue`, both candidates in the staging worker, `confirm`, and `health`):
bounded sizes, strict list and bundle form, a valid X.509 signing
certificate, a `cosign verify-blob --new-bundle-format` signature under
the exact identity and OIDC issuer above, and the 5-minute rule between
`issued_at` and the transparency log's integrated time. Expiry is a
separate check, asked where stated below.

Each run reads two inputs: `P`, the prior accepted pair fetched fresh
from `custody-list-gcp` (whose tree must hold only the exact two regular
files and form a verified pair), and `S`, the Stage D policy read from a
fresh fetch of `main` and validated with `tools/write-stage-d-policy.py`.
An expired `P` is still accepted as `P` so a list can be renewed after a
lapse. Only an absent `custody-list-gcp` branch means there is no `P`; if
the branch exists and fails any check or cannot be read, the workflow
stops and signs nothing.

`S` is used only for its `kind`, its `sequence` and a consistency check on
its digest set. `S`'s digest set is never copied into the custody list,
because a transitional Stage D policy also includes digests observed running
in the cloud project, and nothing observed there may add a recipient of the
key. If `S` on `main` is missing, not a regular file, larger than 16 KiB,
or invalid, it is treated like a missing build record: with a verified
`P`, `P`'s digests are re-issued unchanged and the run is marked degraded;
without `P`, the workflow stops and signs nothing.

When `P` exists and `S` asks for no change (`S.kind` is `transitional` and
every digest of `S` is already in `P`, or `S.kind` is `final` and `S`'s
digests equal `P`'s), the workflow re-issues `P`'s digests unchanged without
calling the GitHub API. Otherwise, it checks the release build record:

1. Compute the release run number `N = S.sequence // 2`, refusing a parity
   that does not match `S.kind` (`2 * N` for `transitional`, `2 * N + 1` for
   `final`).
2. Find run `N` of `.github/workflows/deploy-enclave-gcp.yml` on branch
   `main` through the GitHub API (at most three pages of 100 runs, newest
   first, stopping once `run_number` drops below `N`). Verify the run's
   workflow path, `head_branch` (`main`), event (`push` or
   `workflow_dispatch`), repository and head repository
   (`Lore-Hex/quill-cloud-proxy`), that its 40-hex `head_sha` is an
   ancestor of the fetched `main`, and that `referenced_workflows` is a
   list holding exactly one entry for the qualification workflow whose
   `path` is
   `Lore-Hex/quill-cloud-proxy/.github/workflows/qualify-release-oci.yml@<head_sha>`,
   whose `sha` equals `head_sha`, and whose `ref` is `refs/heads/main`.
   (That full-ref check excludes a tag named `main`; the tag-collision
   test is built from GitHub's documented `referenced_workflows` field
   rather than captured from a real run. This full-ref proof rests on GitHub
   recording, for the qualification workflow that the release calls from its
   own repository, the ref the release itself ran on; a release workflow of an
   old commit that called it differently would not be covered by this
   reasoning.) Status and conclusion are not
   checked, because the list is needed while a release is still running.
3. Read that run's artifacts (one page of 100), requiring `total_count` to
   be an integer equal to the number of artifacts returned so the listing
   is complete, and inspect every returned artifact named
   `oci-record-gcp-1` or `oci-record-gcp-2`. Require at least one of
   each, none expired, each at most 16 KiB (declared and downloaded), and
   each belonging to that run (`workflow_run.id` and
   `workflow_run.head_sha`). Each zip archive must hold exactly one member,
   `record.json` (at most 1 KiB, read directly from the zip without
   extracting paths), containing strict JSON with exactly the keys `digest`,
   `plane` (`gcp`) and `source` (equal to `head_sha`). Records of every
   attempt of the run that are returned must agree on one digest `D`.
4. Confirm `D` is one of `S`'s digests.

If all of this holds, a `transitional` policy yields `P`'s digests plus `D`
(or `D` alone when there is no `P`), and a `final` policy yields `D` alone.
When a `transitional` transition would exceed 64 digests (64 accepted digests
plus a new one), or when any check or API call (after three tries five seconds
apart) fails: with a `P`, the workflow re-issues `P`'s digests unchanged and
marks the run degraded so the list stays alive without naming anything new;
without a `P`, it stops and signs nothing. Any diagnostic reason written into
the decision plan is bounded to at most 200 printable ASCII characters, so an
unusable policy cannot expand past the plan's 32 KiB limit.

Before signing, the workflow compares its clock with an outside clock,
checks that the set holds 1 to 64 digests and that `issued_at` is strictly
later than `P.issued_at`, sets `expires_at` to exactly 14 days later, signs
in a private temporary directory, verifies the new pair under its own
identity (including bundle form and the 5-minute log-time rule), and
pushes one non-forced commit on top of `custody-list-gcp` (failing without
retrying if the push is refused). Renewal can still be stopped by an
unreadable or invalid accepted list `P`, an unreadable `main`, the outside
clock check, the signing service, a refused push, or the job's time limit;
once a verified `P` exists, a commit of data alone on `main` can no longer
stop renewal.

**Trust boundary.** The build record rests on the workflow code of the
commit that ran (also for old runs) and on GitHub's storage of a run's
artifacts: GitHub's record shows which run stored a file, while the
meaning of the file comes from that workflow code. A digest enters a
custody list only when that record of a release run on `refs/heads/main`,
at a commit of `main`, has matching qualification records naming this
digest, and records of every attempt of the run that are returned agree.
A change of data alone on `main` cannot add a digest that has no build
record; it can point at another genuine release (re-listing its image or
collapsing the list to it), keep a transitional list alive, or freeze the
list's membership (for instance by damaging the Stage D policy file),
which is then re-issued unchanged and reported. What runs in the cloud
project cannot add a digest either. Whoever can write the
`custody-list-gcp` branch can put back an older signed pair or delete the
branch; that can re-list an image an older list named and cannot add any
other, and the next list is built on it. The digest can be reproduced by
anyone from the public source with `tools/build-release-oci.sh gcp
<commit>`.

**Failed releases.** A failed rollout leaves its image listed only if the
list of its transition was issued and published before; `issue` runs are
separate from the release, can be replaced by a later one while waiting,
and can fall back to re-issuing the old list. When that transitional list
was issued and published, the daily re-issue keeps both the previous
release and the candidate listed until a later release succeeds and
writes a `final` Stage D policy. A digest that only ever ran through a
manual change to an instance group is never listed, and instances of it
cannot receive a key.

**Publishing, confirming and watching.** Staging never touches the site
tree from inside the worker. A worker (`custody-list-step.sh stage-work`)
runs in a private directory created by its caller, compares two
candidates — a shallow fetch of `custody-list-gcp` (read with `git show`,
nothing checked out) and the pair currently served by that host — and
counts a candidate only if it is a verified pair and has not expired by
the runner's clock. Inside the worker, the shallow `git fetch`, the two
`curl` downloads, and the two verification programs (`openssl` and `cosign`)
each run through a bounded runner in their own process group with a
time limit and file-backed output rather than pipes; local file work
(directory setup, `git` plumbing, hashing, copying, marker writing and
cleanup) does not. One function starts each such command and ends its
process group, for the runner and for the calls to the GitHub API alike.
Once the child exists, its group is ended exactly once on every way out
(the command's own exit with any status, the time limit, a signal): TERM,
then a forced stop with signal 9 after 2 seconds, then up to 2 seconds for
the group to disappear, so at most 4 seconds of ending time per call. While
such a call lasts, TERM, INT and HUP are only noted, never raised from the
handler, so there is no moment, the starting of the child included, at
which a signal takes control away before the group has been ended; the
wait looks at the note every 50 milliseconds, and the call then reports the
signal. These limits end commands
that stay in their process group while the supervising process lives; a
program that leaves its group, or a supervisor that is itself ended from
outside, is not covered. The tools involved (`git`, `curl`, `openssl`,
`cosign`, `gh`, `aws`) are trusted programs and the limits exist to bound a
hang, not to hold untrusted code. Of the candidates that count, the worker
writes the one with the greater `issued_at` (the branch's on a tie) into
the caller's private directory and, as its very last action, writes a marker
file holding the SHA-256 of both files.

Each publisher runs the worker under `timeout -k 5 75` (TERM at 75 seconds,
forced stop with signal 9 at 80 seconds), which normally ends the worker
within 80 seconds, and ignores its exit status.

- **Trust page publisher** (`.github/workflows/publish-trust-page.yml`):
  runs three steps after its existing copy and signature checks have passed
  (those checks inspect what `main` holds before staging runs and never see
  the worker's output) and before `actions/configure-pages`:
  1. A mandatory plain-shell step (calling only `rm` and `test`) that removes
     `trust-page/gcp/custody-accepted.json`,
     `trust-page/gcp/custody-accepted.json.bundle` and the private staging
     directory `trust-page/gcp/.custody-stage`, whatever is there (a file, a
     directory, a link), and requires none of the three to exist, not even as
     a dangling link; if one still exists, the step fails and with it the
     job, so nothing is published.
  2. The optional staging step (`bash tools/custody-list-step.sh stage
     trust-page https://trust.trustedrouter.com`) with
     `continue-on-error: true` and `timeout-minutes: 2`. For callers outside
     this workflow, `stage` also removes, as far as it can, what is at the
     three paths before running the worker. After the worker exits, the
     caller creates the private directory `trust-page/gcp/.custody-stage`
     with `mkdir`, which fails if anything is at that name (then nothing is
     staged), copies the worker's two files into it, hashes those copies
     against the marker, renames them to the two destinations, and removes
     the directory; on any mismatch it removes the directory and leaves both
     destination paths absent. It writes into nothing, and changes the mode
     of nothing, that it did not create in this run.
  3. A mandatory plain-shell step (calling only `rm` and `test`) that removes
     the private directory, requires it to be gone, and, unless both
     destination paths are regular files (not links), removes both and
     requires neither to exist.
  The three steps name three literal paths and nothing else: the two custody
  files and the private directory. None uses a pattern. So names that a
  commit can put on `main`, however many, are ordinary files of the tree:
  they are neither touched nor in the way, and for anything a commit can put
  at the three paths themselves (a file, a directory with any content, a
  link) both mandatory steps succeed, since a checkout makes every directory
  writable by its owner. They fail only on a runner whose own files it
  cannot remove, and then nothing is published.
  These two mandatory steps enforce the trust-page property: after the third
  step, the uploaded tree holds at the two custody paths either neither path
  or both files of the verified pair that `stage` installed after hashing its
  copies, and no private directory, whatever happens inside the optional
  step (including a forced stop at any point; the single-file case after a
  forced stop between the two renames no longer exists). Pages deploys the
  whole tree at once, so no reader sees one file without the other. Custody
  normally costs at most 80 seconds of waiting plus local file work; the
  optional step's two-minute limit (`timeout-minutes: 2`) is the outer bound,
  enforced by the runner.
- **Mirror publisher** (`tools/publish-trust-s3.sh`): custody files never
  enter the tree that is synced. The mandatory `aws s3 sync` passes
  `--exclude "gcp/custody-accepted.json"` and `--exclude
  "gcp/custody-accepted.json.bundle"` (so it neither uploads nor deletes
  them) and is otherwise unchanged, including its failure stopping the
  script. All custody work runs after the sync has succeeded, so the
  mandatory upload is not delayed at all; afterwards the mirror's run can
  be longer by the three configured waits (80, 65 and 65 seconds) plus local
  file work, and its later steps wait for that. After running the worker
  into a private directory (`timeout -k 5 75`) and checking the marker, the
  script uploads the bundle first via `timeout -k 5 60 aws s3 cp` with the
  sync's cache header; if the bundle upload fails, it does not attempt the
  list upload (so that failure never creates a new list beside the old
  bundle). If the bundle upload succeeds, it uploads the list via
  `timeout -k 5 60 aws s3 cp`, printing and ignoring any failure. With no
  verified pair, nothing is uploaded and nothing is deleted: the mirror
  keeps the pair it has. The two files on the mirror are not replaced
  together: after a failed list upload the mirror holds the new bundle
  beside the old list, and it stays so until a later publication succeeds; a
  verifier refuses such a pair, so the mirror then serves no usable list
  while the trust page still does.

After `issue` pushes, the `confirm` job (`timeout-minutes: 16`, which is the
outer bound enforced by the runner) checks both trust hosts
(`https://trust.trustedrouter.com` and `https://trust.quill.lorehex.co`)
inside `tools/write-custody-list.py confirm` using Python's monotonic clock
(`time.monotonic()`), which cannot be set; Unix time is used only where a
list's expiry is checked. Phase one lasts 180 seconds from the start of
`confirm`. Before each child command in a look (each download, then
`openssl`, then `cosign`), `confirm` computes the time remaining to the
phase's end, gives the child the smaller of its own limit (15 seconds for
downloads, 20 seconds for verification programs) and that remainder minus
the 4 seconds ending it can take, and does not start a child with less than
one second left; each child therefore finishes at or before the phase's end
(plus local work). A look counts as good only if it completed strictly before
the phase's end. When phase one ends without a good look (at 180 seconds),
`confirm` starts `publish-trust-page.yml` on `main` exactly once (its command
has a 30-second limit plus up to 4 seconds ending; a failure or timeout of
that command fails `confirm` by 214 seconds; never a second start). Phase two
lasts 480 seconds from the moment the command that starts the publisher has
returned (not from the moment a publisher job begins to run), applying the
same per-child clipping and 4-second ending reservation, and fails `confirm`
if it ends without a good look. Pauses between looks (20 seconds in phase one,
30 seconds in phase two) never run past the phase's end. The worst-case wait
of `confirm` is 180 seconds for phase one, plus 30 seconds and up to 4
seconds ending for starting the publisher, plus 480 seconds for phase two —
694 seconds plus local work (within the 16-minute job limit enforced by the
runner). Before each `issue` run, a
`health` check verifies that the branch's pair (when the branch exists) is a
verified pair, is unexpired, at most 3 days old, names at most 16 digests,
and matches both trust hosts byte-for-byte. When `issue` or `confirm` does
not succeed, or `degraded` or `unhealthy` is true, a `report` job comments
on (or creates, with no label) one open issue titled `Custody list (gcp)
needs attention` with the run link and sanitized one-line reasons, and fails
the run; keeping a single open issue is by convention and best effort.

**What can still touch a release.**

- The release workflow and the signing workflow are not changed and do not
  run, wait for or read anything of the custody list. `main` gets no custody
  commits.
- The trust page publisher gains one optional staging step whose failure is
  ignored, bracketed by two mandatory plain-shell cleanup steps (each using
  only `rm` and `test`); custody normally costs at most 80 seconds of waiting
  plus local file work, and the optional step's two-minute limit is the outer
  bound enforced by the runner.
- The mirror publisher's mandatory upload is not delayed at all; afterwards
  its run can be longer by the three waits (80, 65 and 65 seconds) plus
  local file work, and its later steps wait for that.
- When phase one (180 seconds from the start of `confirm`) ends without a
  good look, the custody workflow starts one extra run of the trust page
  publisher. That run takes the publisher's concurrency group like any run,
  can replace a waiting run of that publisher (the run that remains
  publishes `main`'s current content), and costs a full ordinary publication
  (whose completion triggers the mirror publisher as usual).
- Custody jobs use hosted runners like every other job of the repository,
  sharing runner capacity.
- The custody test suites run in a dedicated 10-minute step inside the CI
  job that a release waits for.

A later change ("required mode") will make a release wait for a list that
names its image before it rolls out. Nothing of that is wired here.

**Verification.** The sidecar gets one endpoint, `POST
/verify-custody-list`, taking a list's exact bytes and its bundle. It
verifies the Sigstore bundle over those bytes with:

- certificate identity exactly
  `https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main`;
- OIDC issuer exactly `https://token.actions.githubusercontent.com`;
- one signed certificate timestamp, one transparency log entry, and the
  log's signed integrated time (not a timestamp authority, not the current
  time) as the time the certificate is judged at.

The only accepted bundle is the Sigstore protobuf bundle in its JSON
encoding, media type `application/vnd.dev.sigstore.bundle.v0.3+json`, with
a message signature over the list's bytes: what `cosign sign-blob
--new-bundle-format` writes in the publish workflow. A legacy cosign
bundle, a DSSE envelope or another media type is refused. A bundle is at
most 64 KiB. (A change of the signing tool's output format must therefore
ship in the gateway before the pipeline uses it.)

It answers with the SHA-256 of the bytes it verified and the integrated
time. The main binary compares the hash with its own and parses the list
itself; it does not trust the sidecar's reading of the content. The main
binary refuses to use the endpoint when the sidecar it started is not the
process on the socket.

The Sigstore trusted root is refreshed through TUF every 12 hours in the
background. When a verification fails and the last refresh attempt is more
than 10 minutes old, the sidecar refreshes once and tries that verification
again, so that a normal key rotation at Sigstore does not block hand-off
for half a day. Until a refresh has succeeded, the root embedded in the
image is used. That root is a fixed, authenticated fallback; it is not
evidence that the trust root is current, and it does not apply later
revocations. Between refreshes the sidecar keeps the TUF metadata it last
accepted, and a refresh that offers older metadata is refused and changes
nothing. This state is held in memory only, so a newly started instance
begins again from the roots embedded in the image.

**Fetching.** The main binary fetches the list and its bundle from the two
live trust hosts with a dedicated client: fixed hosts and paths, `GET` only,
no redirects, size limits, a 10-second limit. It does so every two minutes,
and at once (not more than twice a minute) when a request arrives from a
digest it does not know. A list can also arrive inside a hand-off message.
Where a list comes from does not matter; only its signature does.

**Acceptance.** An instance keeps one accepted list. A list is considered
only after its signature verified and it parsed strictly.

- A list whose `issued_at` is more than 5 minutes ahead of the instance's
  clock, or more than 5 minutes ahead of the log's integrated time of its
  own signature, or whose `expires_at` has passed, is refused. (The
  publisher checks the second condition too and does not publish a list
  that fails it, so a runner with a wrong clock cannot issue a list for
  the future.)
- With no accepted list yet, the instance accepts a list only if it names
  **the instance's own image digest**. (An instance learns its own digest
  from its own launcher token.) This is the digest's earliest signed
  listing at the oldest; it is not a statement about which release is
  current.
- After that, it accepts a list only if its `issued_at` is higher. An equal
  `issued_at` with the same bytes changes nothing. An equal `issued_at`
  with different bytes is refused and logged.
- **An accepted list that has expired authorizes nothing.** The instance
  keeps its epochs, hands out none, accepts none, makes none, and waits for
  a newer list.

**The clock.** These rules use the platform's clock, which in Confidential
Space the cloud provider sets and the project's administrator does not, and
they assume it is right to within 5 minutes. Inside custody the clock never
goes back: it is the later of the platform clock and the latest time
already used.

**What the list does and does not bound.**

- A holder exports a key only to an image that its accepted, unexpired
  list names. Because lists expire, the last such export happens at most 15
  days and 5 minutes after the last list naming the image was issued. (A
  daily re-issue is a new list: a failed candidate whose transitional list
  was issued and published stays listed until a later release succeeds.)
  What was exported just before can still arrive just after.
- A later list removes an image only at holders that learn of the later
  list. A holder kept from newer lists keeps handing out under its last
  one until that expires.
- A seed that was handed out cannot be taken back. It ends when the epoch
  expires.
- An instance never goes back to an older list, and the donor's list
  travels with the seeds in every hand-off (see "Hand-off"), so after an
  import an instance's list is never older than the list the donor exported
  under.
- An epoch is made only by an instance whose accepted, unexpired list names
  its own image. So every image that has held an epoch was named in a
  custody list issued at or after the list its creator had accepted when
  it made the epoch: the creator by the creation rule, every later holder
  by the export rule. Each epoch carries that issue time. This bounds which
  images can have held it; it does not say which did.

## Encodings

Appendix A gives every byte format. In short:

- **Canonical bytes** are what hashes, signatures and key derivation cover:
  an ASCII label, one `0x00` byte, then typed fields in a fixed order, each
  with a 4-byte big-endian length. Ids and hashes are their raw bytes,
  never hex. Integers are 8 bytes, big-endian, unsigned.
- **Messages** are JSON objects. Byte strings are standard base64 with
  padding; ids are lowercase hex. A decoder enforces the size limit before
  parsing and rejects unknown fields, duplicate keys and trailing data.
  The one exception is the published key document, whose readers ignore
  fields they do not know.
- **Image digests** are `sha256:` followed by 64 lowercase hex digits.

Attestation audiences: `trustedrouter-sealing-key-v1` and
`trustedrouter-custody-peer-v1`.

## Epochs

An epoch is a random 32-byte **seed**, made inside an enclave, and a
**record** of eight fields, all fixed at creation:

| Field | Meaning |
| --- | --- |
| `version` | 1 |
| `epoch_id` | 16 random bytes |
| `created_at` | Unix seconds |
| `seal_not_after` | clients must not seal to this epoch after this time |
| `open_not_after` | no holder uses the seed from this time on, and each destroys it |
| `rule` | the recipient rule this epoch is bound to, `release-list-v1` |
| `genesis_digest` | image digest of the instance that made the seed |
| `genesis_list_issued_at` | `issued_at` of the custody list that instance had accepted |

Every key is derived from the seed **and** the record:

    salt = SHA-256(canonical bytes of the record)
    prk  = HKDF-Extract(SHA-256, ikm = seed, salt = salt)
    sub(label) = HKDF-Expand(SHA-256, prk, label, 32)

| Key | Derived as |
| --- | --- |
| X25519 key pair | `DHKEM(X25519).DeriveKeyPair(sub(.../hpke-x25519))` |
| X-Wing key pair | `MLKEM768X25519.DeriveKeyPair(sub(.../hpke-xwing))` |
| data-key wrapping key | `sub(.../dek-wrap)`, AES-256-GCM |
| result-signing key | `ed25519.NewKeyFromSeed(sub(.../result-sign))` |
| job record MAC key | `sub(.../record-mac)`, HMAC-SHA-256 |
| possession key | `ed25519.NewKeyFromSeed(sub(.../possession))` |

Because the record is in the salt, a key's lifetime and origin are bound to
the key: a holder that was told a different `open_not_after` would derive
different keys and could not open anything sealed to the published one.

Lifetimes (compiled constants, carried in each record once it is made):
`seal_not_after = created_at + 7 days`, `open_not_after = seal_not_after +
35 days` (the longest Pool deadline of 28 days plus 7 days). A record with
other proportions is refused at import if its times are out of order or its
lifetime exceeds 60 days.

**Expiry.** From `open_not_after` on, no key operation, export or import
works for the epoch, whether or not a cleanup has run; opening a sealed
create stops two minutes after `seal_not_after`. A sweep each minute then
destroys the seed and every key derived from it. Anything that caches a key
derived from an epoch (step 2's data-key cache is one) must drop it at the
same deadline. This is the only deletion that also covers copies of
ciphertext someone may have taken. Erasing a single batch this way is not
possible while keys derive from the epoch seed.

Primitives are the Go standard library only: `crypto/hpke` (RFC 9180, base
mode), `crypto/hkdf`, `crypto/ed25519`, `crypto/hmac`, `crypto/aes`.

## The keyring

The keyring is the set of epochs an instance holds. It only grows, by union,
and an epoch leaves it only at `open_not_after`.

- Merging an epoch the keyring already has: the seeds must be equal
  (compared in constant time) and the records must be equal. Otherwise the
  incoming epoch is refused, the stored one stays, and one line is logged
  (`custody.epoch_conflict`).
- An epoch whose rule this build does not implement is not imported.
- **Capacity is 256 epochs, and a held epoch is never dropped to make
  room.** At capacity, a new epoch is neither created nor imported, and one
  error line says so. (Weekly rotation keeps about seven epochs alive; the
  rest of the room is for duplicates from separate cold starts.)

**An epoch is advertised for sealing only once it has spread.** An
instance learns where an epoch is held from other instances' signed
requests, which list what they hold, and from accepted responses that
carried it; each comes with an attestation token that names the sender's
zone, and so its region. An instance starts to advertise an epoch when both
of these hold:

- it has held the epoch for at least 30 minutes;
- for every region from which it has seen a valid request in the last 30
  minutes, it knows of a holder of the epoch in that region (itself, for
  its own region).

Once it advertises an epoch it keeps doing so. Until then the epoch is
`pending`: held, usable to open what a peer's client sealed, and not
offered to clients by this instance. An instance that hears from nobody
else advertises after the 30 minutes.

This is evidence from the past. It shows that the epoch was held in those
regions when their instances signed, not that those instances still run,
and an instance that is kept from hearing the others advertises alone. Its
purpose is that an epoch has normally spread before a client uses it. It is
not what protects an epoch across a rollout; the gate and the drain state
under "Operations" do that.

The **preferred** epoch is the one clients should seal to: among advertised
epochs with `now < seal_not_after` the newest, ties broken by the lowest
id. **Whether a particular instance holds a particular epoch is still best
effort**; a client's sealed create that reaches an instance without the
epoch is answered with a retryable error (step 3), and that instance asks
its peers for the epoch at once.

Operations (used by steps 2 and 3, built and tested now), each refusing at
the epoch's deadline:

- open an HPKE recipient context for a `key_id`; the context itself checks
  the deadline on every use;
- wrap and unwrap a 32-byte data key under an epoch (AES-256-GCM, random
  12-byte nonce, caller-supplied additional data);
- sign with an epoch's result key; MAC with its record key; sign a
  possession message with its possession key (never anything else with it,
  and never caller-chosen bytes with the result key);
- sweep.

A seed is an opaque type. Printing or JSON-encoding it yields a fixed
placeholder or an error. Only the hand-off's bundle encoder reads its bytes.

## Instance identity

At start each instance makes, in memory only, a 16-byte random **boot id**,
an Ed25519 **identity key** and an X-Wing **hand-off key**. Its **peer card**
is the boot id, the two public keys and an attestation token bound to them:
the token has the audience `trustedrouter-custody-peer-v1` and exactly one
nonce, the hex of the card binding (Appendix A). It is minted again every
30 minutes. Tokens of an instance that has stopped are useless to anyone:
the private keys they name are gone.

## Attestation tokens

**Minting.** One new function next to `MintOIDCToken`:

    MintBoundToken(ctx, audience string, binding [32]byte) ([]byte, error)

It accepts only the two audiences above and sends exactly one nonce, the
lowercase hex of `binding`. No caller of the public API can reach it, and
the public `/attestation` route keeps its own audience and always sends at
least two nonces, so a token with one of these audiences never carries a
value an outside caller chose. Non-GCP builds get a stub that returns an
error.

**Verifying** another instance's token (new Go code, standard library only).
The signature is checked first. Then all of these must hold, each read at
its documented place in the token and nowhere else:

- the header says `RS256` and names a `kid`; the signature verifies under
  that key from Google's key set for the issuer. A header with a `crit`
  member is refused. Any other header member is ignored and never used: the
  key always comes from the key set, so a header that carries or points at
  a key gains nothing. (Refusing unknown members instead would mean that a
  new member from the issuer stops every hand-off, to the release that
  fixes it included.)
- `iss` is exactly `https://confidentialcomputing.googleapis.com`;
- `aud` is exactly the expected audience (a string, or a list of exactly
  that one string);
- `exp` is in the future; `iat` and `nbf` (if present) are not more than
  60 seconds ahead; `iat` is not older than 2 hours;
- `eat_nonce` is one string, or a list of exactly one string, of 64 lowercase
  hex digits;
- `swname` is `CONFIDENTIAL_SPACE`; `dbgstat` is `disabled-since-boot`;
  `submods.confidential_space.support_attributes` contains `STABLE`;
- `hwmodel` is `GCP_AMD_SEV`, `GCP_AMD_SEV_ES` or `GCP_INTEL_TDX`, so not a
  virtual machine whose memory is not encrypted. (The fleet runs on the
  last. A move to another hardware family takes two releases: the one that
  accepts the new value must run everywhere before the first such instance
  starts.)
- `submods.gce.project_number` is the production project's number;
  `google_service_accounts` contains the workload service account;
- `submods.container.image_digest` is a well-formed digest, and
  `submods.gce.instance_id` is present.

These are the conditions the workload identity provider already enforces
before the cloud key service releases today's batch key, plus the time
window, the audience, the single nonce and the hardware model. They do not by themselves tell a
gateway from any other image an administrator runs in the project; the
custody list does that. The verifier returns the image digest, the nonce,
and the virtual machine's id and zone from the same verified token; the
caller compares the nonce with the binding it computed and looks the digest
up in the custody list.

The key set is found through the issuer's OpenID configuration. Both URLs
must be `https` on a `googleapis.com` host; redirects are refused; answers
are size-limited. Keys are cached for an hour. An unknown `kid` triggers at
most one refetch a minute. RSA keys under 2048 bits are refused.

## Launcher

The launcher mints one token at a time. Today four callers may wait, each
up to 15 seconds, and the anonymous `/attestation` route shares that queue.

- Custody mints use a lane of their own. They do not take one of the four
  waiting places, and a waiting custody mint gets the slot next, after the
  mint in progress: public callers already waiting wait one mint longer. So
  a custody mint waits for at most one mint and then runs its own, and the
  limit of 90 seconds for one attempt covers that. An attempt can still
  fail; it is then tried again.
- At most one custody mint is waiting or running at a time per instance.
  When both tokens are due, the peer token goes first, and a public caller
  that is waiting goes before the second of them.
- Budget: the peer token and the document token every 30 minutes each, and
  the document token again when the document changes, at most once in five
  minutes. Failed mints back off from 5 seconds to a minute, each token on
  its own.
- What this costs public callers: one more mint to wait for, typically
  about a second. A public caller's own limits do not change, so when the
  launcher is slow that extra wait can turn into the same retryable 503 a
  slow launcher gives today, and a full public queue still refuses at once
  as today. That is the guarantee; it is not "never".

## Hand-off

**Transport.** Instances exchange messages through the drop, the prefix
`trustedrouter-custody/v1/` in the batch bucket, with create-only writes and
listing. Nothing about confidentiality depends on it: every message is
checked end to end, and the party that controls storage can delay, delete
or flood messages but cannot read or forge them.

    trustedrouter-custody/v1/requests/<request id>.json
    trustedrouter-custody/v1/responses/<request id>/<responder boot id>.json
    trustedrouter-custody/v1/locks/create.json

**Request.** An instance publishes a request:

- while it holds no epoch inside its seal window: every 45 seconds, from
  the moment it has a peer token and a valid accepted list;
- otherwise every 15 minutes (with 10% jitter), so that epochs made
  anywhere reach everyone;
- at once when a sealed create names a key it does not hold (not more than
  once in 30 seconds).

It reads the answers to a request for two minutes and then removes the
request and its answers. It has at most three requests out at a time.

    {"v":1, "request_id":"<32 hex>", "created_at":<unix>,
     "card":{"boot_id":"..","sign_pub":"..","kem_pub":"..","token":".."},
     "have":["<epoch id>", ...],
     "list":{"document":"..","bundle":".."},
     "sig":".."}

`have` names every unexpired epoch the requester holds, in ascending order.
`list` is the requester's accepted list (always present: an instance
without a valid accepted list publishes nothing). `sig` is the identity
key's Ed25519 signature over the **request hash** (Appendix A), which
covers all of it. A request is therefore also a signed statement of what an
instance holds, and every instance reads every request.

**A holder answers a request** when all of this holds, checked in this
order:

1. The object is at most 256 KiB, parses strictly, is not the holder's own,
   and its `request_id` has not been answered by this holder.
2. `created_at` is within 10 minutes of the holder's clock.
3. The card's token verifies for the peer audience, and its nonce equals the
   binding computed from the card.
4. `sig` verifies under the card's identity key.
5. The request's list is offered for acceptance. If it does not verify or
   is not accepted, that alone refuses nothing.
6. The holder has an accepted, unexpired list and the requester's image
   digest is in it. If the digest is not, the holder fetches the list once
   more and checks again.
7. For each epoch: the holder implements the epoch's rule and the rule
   allows this recipient. For `release-list-v1` that is condition 6.

The holder judges the requester against its accepted list and takes the
epochs it hands over in one step: no list is accepted and no epoch is made
or merged in between.

A request that passes 1 to 6 is evidence that its sender, in the region
its token names, holds the epochs in `have` (see "The keyring"). The holder then answers only if it holds an
epoch that is not in `have`. A refusal writes nothing and is counted by
reason (`custody.handoff_refused`).

**Response.**

    {"v":1, "request_id":"..", "created_at":<unix>,
     "card":{...the responder's card...},
     "enc":"..", "ciphertext":"..", "sig":".."}

The plaintext is the **bundle**: every unexpired epoch the holder has
(record and seed) and its accepted list with its Sigstore bundle. It is
sealed with HPKE (X-Wing, HKDF-SHA-256, AES-256-GCM) to the requester's
hand-off key, with `info` binding the request hash and the responder, and
empty additional data. `sig` is the responder's identity key over the
request hash, `created_at`, `enc` and `ciphertext` (Appendix A).

**The requester accepts a response** as one step that either completes or
changes nothing:

1. It is at most 1 MiB, parses strictly, and names a request this instance
   published in the last 10 minutes. Everything below is checked against
   the request exactly as it was stored when it was published.
2. The responder's token verifies for the peer audience and its nonce equals
   the binding computed from the responder's card.
3. The requester has an accepted, unexpired list and the responder's image
   digest is in it.
4. `sig` verifies under the responder's identity key.
5. The ciphertext opens under the hand-off key with the expected `info`.
6. The bundle parses strictly and its list verifies (signature and parse).
   If that list is newer than the requester's, the requester accepts it
   under the acceptance rules, and if it cannot, the response is refused.
   If it has the same `issued_at`, its bytes must be the same, or the
   response is refused. If it is older, the requester keeps its own.
7. Only now are the epochs merged.

The check of the responder against the requester's accepted list, the
adoption of the donor's list and the merge happen in one step at one
reading of the clock. So after taking seeds from a donor, an instance's
list is never older than the list the donor exported under, and it hands
those seeds on only to images which that list or a newer one names. The
check is mutual on purpose: a requester that took seeds from an unverified
sender could be given a key that someone outside an enclave knows, and
would then publish it as its own.

**Replays.** A replayed request only produces ciphertext for the original
requester's hand-off key. A response is bound to one request hash.

## Start, creation, rotation

- **Normal start.** Holders answer the first request within seconds.
- **No holder answers.** An instance that still holds no epoch inside its
  seal window five minutes after its first request was written, having
  written at least three, makes one. It first takes the create lock (a
  create-only object naming its boot id). If another instance's lock is
  younger than 10 minutes by the store's own creation time, it keeps
  requesting instead; an older lock is removed (by generation) and taken.
  The lock only reduces duplicate epochs, and only when storage is honest.
  If two instances each make one, both epochs spread and the preference
  rule picks the same one wherever both are held. No job is lost by that,
  because each job names its epoch.
- **Rotation.** When no held epoch has more than 24 hours of seal window
  left, a holder waits a random time up to 10 minutes, publishes a request
  and reads its answers, checks again, and only then makes the next epoch
  under the lock.
- Making an epoch needs an accepted, unexpired list that names the
  instance's own image, and room in the keyring.

## Budgets

Each of these is a compiled constant.

| What | Limit |
| --- | --- |
| Poll of the request prefix | every 5 seconds, at most 200 names per poll |
| Requests examined per poll | at most 20, one at a time; the next poll continues after the last name examined and wraps at the end |
| Poll of answers to an own request | every 2 seconds for 2 minutes, at most 64 names per poll, at most 8 examined per poll, one in memory at a time |
| Own requests out at once | 3 |
| Object read | the listing gives each object's size, generation and creation time; an object over its kind's limit (256 KiB request, 1 MiB response, 4 KiB lock) is not read; a read names the listed generation and stops at the limit, so an object swapped after the listing is not read either |
| Remembered request ids | 10 minutes, at most 4096 |
| Cleanup | objects whose creation time (the store's) is over an hour old, and objects over their size limit, deleted by generation, at most 100 a minute |
| Refusal logging | one line a minute with counts by reason |
| Token verifications and list checks | one at a time |

A party that controls storage can fill the prefix and so slow or stop
hand-off. It cannot make an instance read large objects, use unbounded
memory, or log without bound.

## Publishing the key

`GET /sealing-key` is anonymous, like `/receipt-key`, and is allowed on the
confidential and trusted hostnames. It answers:

    {"document":"<base64 of the exact document bytes>",
     "att":"<attestation token>", "att_kind":"gcp-cs-jwt"}

The **document** is JSON:

    {"v":1, "as_of":<unix>,
     "custody_list":{"issued_at":<n>, "sha256":"<hex>"},
     "epochs":[
       {"epoch_id":"..", "created_at":.., "seal_not_after":..,
        "open_not_after":.., "rule":"release-list-v1",
        "genesis_digest":"sha256:..", "genesis_list_issued_at":..,
        "keys":[{"key_id":"..", "suite":"x25519-hkdf-sha256-aes-256-gcm",
                 "public_key":".."},
                {"key_id":"..", "suite":"xwing-hkdf-sha256-aes-256-gcm",
                 "public_key":".."}],
        "result_signing_key":{"alg":"Ed25519", "public_key":".."},
        "possession_key":{"alg":"Ed25519", "public_key":".."},
        "preferred":true}
     ],
     "pending":[
       {"epoch_id":"..", "open_not_after":..,
        "possession_key":{"alg":"Ed25519", "public_key":".."}}
     ],
     "open_only":[ ...same shape... ]}

`epochs` lists every advertised epoch inside its seal window, `pending`
every held epoch inside its seal window that is not advertised yet, and
`open_only` every held epoch past its seal window that has not expired;
each sorted by `created_at` and then id. Together they are everything the
instance holds. The token has the audience `trustedrouter-sealing-key-v1` and exactly
one nonce: the hex of the document binding (Appendix A).

The instance builds a new document and mints a new token when the content
changes (within the launcher budget) and at least every 30 minutes. It
serves a document only together with the token minted for those exact
bytes, so a key is never advertised before it is attested. Until then, and
while it holds no epoch, the route answers 503.

**What a client checks:**

1. The token: signature, issuer, the sealing-key audience, the time window,
   and the production Confidential Space claims listed under "Verifying".
2. The single nonce equals the binding of the document bytes it received.
3. The client has a custody list `L` whose signature it verified itself,
   in the accepted bundle format, which has not expired, and whose
   `issued_at` is not more than 5 minutes ahead of the client's clock or of
   the log's integrated time of its signature. `L.issued_at` is at least
   the document's `custody_list.issued_at`; if they are equal, the hashes
   are equal; if the document names a newer list, the client fetches that
   list before it goes on. A client that keeps state never goes back to an
   older list.
4. The token's image digest is in `L`.
5. The epoch is within its seal window.

A client that has done this knows: when the token was minted, an enclave
running an image named in an unexpired list from the release pipeline held
the private half. `genesis_list_issued_at` tells it which lists bound the
images that can have held that key. It does not learn that a holder is
still running now, that every instance of the fleet holds the key, that
`L` is the newest list there is, or that its job will run: a create can be
answered with a retryable error, and a key can be lost.

No tie to the TLS session is needed for this. Trust sits in the key.

## Recipient rule

As specified, the authority for a new recipient is the custody list, which
the repository's publish workflow signs on `main`. Whoever can change that
workflow, or merge and deploy, can publish a release that receives the key.
The public log makes that visible. It does not prevent it.

The check sits behind one interface in the hand-off code, and every epoch
record carries the id of the rule it was made under. A holder exports an
epoch only under that epoch's rule, and a build that does not implement the
rule neither imports nor exports the epoch. So a stricter rule can be added
later without a format change: new epochs are made under it, and old epochs
keep theirs until they expire.

Options, which combine:

- **A waiting period.** A holder hands over only to a digest that has been
  in a signed custody list for at least some time, judged by the
  transparency log's signed time of the earliest list naming the digest,
  which the operator cannot set back. A release can then be inspected, and
  a customer can withdraw a batch, before the release can receive a key.
  This cannot be applied to a fleet that is replaced in full by every
  release: the old instances would be gone before the new ones were allowed
  the key. It needs the key to be held by a separate set of instances that
  is updated slowly, with the fast gateway fleet passing sealed batches
  along without being able to open them.
- **An independent signer.** Holders also require a second signature over
  the list or the digest, from a key the operator cannot use alone.
- **The customer's consent**, in the strongest form a key share that the
  customer's client releases at run time to an enclave it has verified.

## Operations

- **Rollouts.** A region's new instances start beside the old ones and take
  the key from any holder in any region through the drop. Old instances are
  deleted about ten minutes after the new ones are ready, so the fleet as a
  whole, not the region, carries the key across a release. A new instance
  serving traffic is not evidence that it has the key.
- **The first release with custody** finds no holder: its first instances
  make the first epoch after the five-minute wait, and the regions rolled
  later take it from them.
- **Monitor** (the tail of step 1): a tool asks every instance for
  `/sealing-key`, verifies the answers, and reports each instance's image
  digest, epoch ids and list issue time. The deploy runs it before and
  after each region's roll and prints the result. While custody is dark it
  only reports. A saved answer would pass these checks, so the monitor is a
  report and not a proof.
- **Proof of possession, and the gate** (before step 2 leaves shadow mode).
  `GET /sealing-key/proof?nonce=<64 hex>` answers with a signature by each
  held epoch's possession key over the nonce, the boot id and the time, the
  instance's peer card, and the identity key's signature over the whole
  (Appendix A). The deploy generates the nonce, so a saved answer is of no
  use, and the peer token names the virtual machine. The proof shows that
  this boot of this virtual machine held these epochs when it answered.
  The gate runs before each action of a rollout that starts the replacement
  of instances, a recovery included. The instances such an action deletes
  are its **cohort**: the first region; then the two regions that roll
  together, as one cohort; then the last region.
  - First the deploy puts every instance of the cohort into the **drain
    state**, by an attribute of the virtual machine that only the project's
    administrators can set and that the instance reads from the platform.
    A draining instance makes no epoch and does not start to advertise one.
    Draining is never an input to who may receive a key; whoever can set
    it can delete the instance anyway. An instance's answer says, under
    its identity key, whether it is draining (the state it has applied,
    not the attribute it was asked for), and the gate requires it of every
    instance of the cohort.
  - **A gate's result permits the deletion only while every instance of
    the cohort stays drained.** The deploy keeps the attribute set until
    the instance is deleted. It may remove the attribute only after it has
    cancelled the replacement, and that voids the gate's result: any later
    replacement, a recovery included, runs the whole gate again.
  - Every instance of the cohort must give a complete, valid answer. A
    missing, late, ill-formed or unverifiable answer from any of them
    fails the gate; an instance that holds nothing says so in a signed
    answer.
  - For every epoch any of them holds, two different virtual machines
    outside the cohort, and outside anything else being replaced at that
    time, must prove they hold it. (An epoch made minutes ago can make the
    gate wait until it has spread.)
  Why this covers what a cohort instance holds when it is deleted: an
  epoch it made, it made before it began to drain, so the epoch is in its
  answer; an epoch it took in later reached it, through however many
  hand-offs, either from an instance of the cohort that already held it
  when that instance answered, or from an instance outside the cohort.
  The gate does not cover a second fault: a keeper that stops by itself
  after the gate passed.
- **Custody list freshness.** The daily re-issue keeps the list from
  expiring. A check alerts when the newest list that clients and instances
  can actually fetch and verify is older than three days. If the list does
  expire: clients can no longer verify a sealing key, so no new sealed
  batch can be submitted even though every holder is running; holders keep
  their keys, hand out none and make none; jobs already accepted keep
  running. A new list ends this; a release publishes one before it rolls.
- **Log lines**: `custody.started`, `custody.list_accepted`,
  `custody.list_refused`, `custody.request_published`,
  `custody.response_sent`, `custody.merged`, `custody.epoch_created`,
  `custody.epoch_destroyed`, `custody.epoch_conflict`,
  `custody.handoff_refused`, `custody.capacity`, `custody.error`.

**Ways the key is lost**, none of which exposes anything:

- every holder stops at once;
- a rollout replaces every holder while hand-off is not working: the
  sidecar or the Sigstore trust root unusable on the instances involved, no
  peer token in time, storage unavailable or flooded, or the new image not
  in a valid custody list;
- every holder is replaced by images that are not listed (a manual change
  to the instance groups, or a rollback to an image whose last listing has
  expired);
- the custody list expires and every holder is replaced before a new list
  is published;
- a holder is cut off from the others for as long as it lives: epochs only
  it holds go with it, including any it offered to clients after 30
  minutes of hearing from nobody;
- a keeper that the gate counted stops by itself before the hand-off to the
  new instances is done.

Dark mode exists to find these before any job depends on the key.

## Code layout

    enclave-go/internal/custody/            epochs, keyring, messages, hand-off rules, manager
    enclave-go/internal/custody/cstoken/    Confidential Space token verifier
    enclave-go/internal/custody/trustfetch/ fetch of the list and bundle
    enclave-go/internal/attestation/        MintBoundToken and its lane
    enclave-go/internal/llm/                sidecar client for the list check
    enclave-go/sidecar/                     POST /verify-custody-list
    enclave-go/cmd/enclave/                 sealedCustodyMode, wiring, GET /sealing-key
    tools/                                  the custody list publisher, the reference check, the monitor

`custody` depends only on the standard library and takes the token
verifier, the list verifier, the store, the clock and the randomness source
as interfaces.

## Tests for step 1

- **Byte formats**: fixed vectors for every structure in Appendix A and for
  every derived key and key id; a changed record field changes every key.
- **Keyring**: merge is a union; a conflicting seed or record is refused;
  capacity refuses and never drops; preference; every operation refuses at
  the deadline second without a sweep; an expired or ill-formed epoch is
  not imported.
- **A seed cannot be printed or encoded** by `fmt`, `encoding/json` or
  `log/slog`; a source test pins the one exporting function and its one
  caller.
- **The list**: each acceptance rule; an expired accepted list authorizes
  nothing; a list dated ahead of the clock or of its log time; two lists
  with one issue time; a clock that steps back.
- **Creation and advertising**: no epoch is made by an instance its list
  does not name; a new epoch is `pending` for 30 minutes and until every
  region heard from holds it; an instance whose answers everyone refuses
  never advertises its own epoch while it hears the others; an instance
  that hears nobody advertises after 30 minutes; advertising does not go
  back.
- **A wrong recipient gets nothing.** The holder refuses when the digest is
  not in its accepted list, or only in an older or an unaccepted one; the
  list was signed by another workflow (for example the AWS one) or is in
  another bundle format; the audience is another one; the token has
  expired; there is more than one nonce; debug is on; the project or the
  service account is another one; or the token came from the public
  `/attestation` route with the binding as its caller nonce.
- **A wrong sender is refused, and nothing is merged**: a response from an
  unlisted or unattested sender, for another request, with a changed byte
  anywhere, or whose bundled list does not verify, cannot be accepted, or
  differs at the same issue time.
- **Several instances in one process** with a test launcher and a shared
  in-memory store: hand-off works; a rolling replacement of every instance
  keeps every epoch; two cold instances each make an epoch and converge on
  the same preferred one; every instance stops and the epochs are gone; a
  prefix filled with oversized and ill-formed objects stays within the
  budgets while valid messages still get through.
- **Token verifier**: each claim rule above, each with a token that breaks
  only that rule; key rotation; an unknown `kid`; oversized answers.
- **Launcher lane**: a full public queue does not refuse a custody mint; a
  second custody mint is told to come back.
- **The document**: byte-exact binding; no document without its token.
- **The publisher**: a digest that is not the incoming one and not in the
  previous signed list cannot enter a list; issue times only rise.
- Every refusing test is shown to fail when its check is removed.

---

# Later steps (outlines)

## Step 2: storage

- The batch protector chooses the key by what each stored artifact names:
  `custody:v1:<epoch id>` for the held key, the cloud key's name for old
  artifacts. Its data-key cache is keyed by epoch as well and drops an
  entry at that epoch's `open_not_after`. (Today's protector pins one key
  name and refuses every artifact naming another, so this is a change to
  the protector, not only a second key service behind it.)
- `shadow`: a new artifact version carries the data key wrapped twice,
  under the held key and under the cloud key service. Reads use the held
  key first and count fall-backs. `held`: only the held key; old artifacts
  stay readable through the cloud key service until they age out, then the
  deploy stops granting the key role.
- A sealed, create-only manifest per batch holds everything that must not
  change: owner, endpoint, model, count, deadline, epoch. The job record
  gets a MAC under the epoch's record key that covers its id. A read takes
  the owner from the manifest and checks that the record's id is the id
  asked for. The MAC shows that a record is one the enclave wrote; it does
  not show that it is the latest, so putting back an older record can cost
  a repeated run but not a disclosure.
- All of this holds for sealed and unsealed jobs alike: every stored
  artifact names its epoch, every batch has the manifest, every job record
  carries the MAC.
- An unsealed create names no key, so the instance that receives it picks
  one: an epoch it holds that is inside its seal window. It records that
  epoch in the manifest. If it holds none, the create is answered with a
  retryable error. In `held` it never falls back to the cloud key service,
  and a job never moves to another epoch later.
- An operation on an existing job that needs the job's epoch (reading its
  state or its answers, cancelling it, deleting it, the worker's claim),
  on an instance that does not hold that epoch, asks the peers for it and
  is answered with a retryable error meanwhile. Not holding an epoch is
  never taken for the epoch being lost.
- **When an epoch counts as lost.** After its `open_not_after`, always.
  Before that, only by a rule that this step's detailed section has to
  define before anything is built. That rule must rest on more than one
  instance not holding the epoch, a request to the peers going unanswered,
  or a newer epoch having been made: a holder that is cut off for a while
  is not a lost key. Once an epoch counts as lost, every job that still
  needs it and has not ended fails at once, through a path that opens
  nothing; it does not wait for its deadline.

## Step 3: sealed requests and answers

Same endpoint, `POST /api/beta/batches`, with a `sealed` block before
`requests`, and ciphertext strings as the requests:

    {"endpoint":"/v1/chat/completions", "model":"...",
     "sealed":{"v":1, "suite":"x25519-hkdf-sha256-aes-256-gcm",
               "key_id":"..", "enc":"..", "seal_id":"..",
               "result_key":{"suite":"..", "public_key":".."},
               "count":2},
     "requests":["<ciphertext 0>", "<ciphertext 1>"]}

- One HPKE encapsulation per batch. Its `info` is a header that binds the
  suite, the key id, the endpoint, the model, the count, the owner (the
  SHA-256 of the API key, which the client can compute), the seal id, the
  result key and the `pool` block if there is one. Item `i` is sealed in
  order with its index as additional data. Any reorder, splice, truncation,
  other owner or other key fails to open.
- The batch id is derived from the header and the encapsulation, so sending
  the same sealed body again is the same batch.
- The enclave opens the items in memory at create, validates them as today,
  and stores them under the held key. An older gateway refuses a `sealed`
  block as an unknown field instead of misreading it. An instance that does
  not hold the named key answers `409 sealing_key_unknown`, which a client
  retries.
- The reply carries the epoch's signature over the batch id and the header
  hash, so the client knows a key holder accepted it.
- Each answer is sealed to the customer's result key with its own
  encapsulation, and signed by the epoch's signing key. The signature
  binds the batch id, the item's index, the declared count and the sealed
  answer. The enclave keeps nothing that opens a finished answer.
- A sealed job never takes the provider-native path, and client-supplied
  labels are not forwarded to the control plane for its items.
- The deadline becomes a per-job value, checked at create for both kinds
  of create: the epoch must be inside its seal window (the two minutes of
  grace for opening a sealed create do not count here), and the deadline
  must be no later than the epoch's `open_not_after` minus 7 days, so that
  a job's answers can be kept their 7 days under a key that still works. A
  job ends by its deadline.
- Finished answers are kept for 7 days after the job ends, and the
  customer can delete a job's answers earlier. The bucket's lifecycle rule
  must leave room for the longest deadline plus those 7 days; that is the
  room the rule has to leave, not a reason to keep any answer longer than
  its own 7 days.
- Fetching and deleting the finished answers of a sealed job needs no
  epoch, so that they outlive a lost key. The answers are stored as they
  are returned, sealed to the customer and signed by the epoch, with no
  layer under the held key around them. The request to fetch or to
  delete them carries the header and the encapsulation of the create,
  which the client has (the SDKs keep them beside the result key). The
  batch id is the hash of those two, and the header names the owner: the
  enclave recomputes the id, compares it with the id asked for, and
  compares the header's owner with the hash of the caller's API key.
  Nobody else can be made the owner of that id, and nothing more has to be
  stored in the clear for it. The client verifies each answer's signature
  and checks the batch id, the index and the count against its saved
  create, as it does in any case, so an answer of another batch cannot be
  passed off as this one's. What needs the epoch is the job's state while
  it runs.
- An unsealed create stays accepted beside the sealed one. It is validated
  as today and stored under the held key; its answers are stored under the
  held key and are not sealed to the customer.

## Step 4: SDKs and tool

No SDK has a batch client today. Go, Python and JavaScript get one with
sealing built in, driven by shared test vectors for the header and the
suites, and a small command-line tool covers plain HTTP users.

## Step 5: media

Nothing is refused: unsealed text batches stay accepted (see "Decisions").
Image and video batches need new batch kinds, a binary sealed framing for
large inputs, and outputs stored sealed in parts.

## What stays visible

To a party that can read storage: batch ids, item counts, sizes, which items
finished and when, and the job record's status, model, times and totals.
To the control plane, for each item: the key's tag, the model, token counts,
timing and the provider chosen. On the network: sizes and timing. At the
provider: the request and the answer.

Reducible later: forwarding fewer client-supplied fields, padding sizes,
settling a batch in aggregate. Not reducible without larger changes: counts,
total size, timing, the model or grade, and who owns the batch.

---

# Appendix A: byte formats for step 1

## Canonical bytes

    canonical(label, f1, f2, ...) = ASCII(label) || 0x00 || F(f1) || F(f2) || ...
    F(x)     = u32be(len(x)) || x
    list(xs) = u32be(count) || F(x1) || F(x2) || ...     (not wrapped in an outer F)

Field types:

| Type | Bytes |
| --- | --- |
| `id16` | the 16 raw bytes of an epoch, boot or request id |
| `hash` | the 32 raw bytes of a SHA-256 value |
| `u64` | 8 bytes, big-endian, unsigned; a negative or missing value is an error |
| `text` | the ASCII bytes of a label, suite name, rule id, image digest (`sha256:` and 64 hex digits) or token (the compact JWT as received) |
| `bytes` | raw bytes of a public key, an encapsulation or a ciphertext |

| Structure | Label | Fields in order |
| --- | --- | --- |
| epoch record (hashed for the salt) | `trustedrouter-sealed-v1/epoch` | `version` u64, `epoch_id` id16, `created_at` u64, `seal_not_after` u64, `open_not_after` u64, `rule` text, `genesis_digest` text, `genesis_list_issued_at` u64 |
| key id (first 16 bytes of the SHA-256) | `trustedrouter-sealed-v1/key-id` | suite text, public key bytes |
| card binding (SHA-256) | `trustedrouter-sealed-v1/peer-card` | `boot_id` id16, `sign_pub` bytes, `kem_pub` bytes |
| request hash (SHA-256) | `trustedrouter-sealed-v1/handoff-request` | `request_id` id16, `created_at` u64, `boot_id` id16, `sign_pub` bytes, `kem_pub` bytes, `token` text, `have` as a list of id16, the SHA-256 of the list document as a hash, the SHA-256 of the list bundle as a hash |
| response `info` | `trustedrouter-sealed-v1/handoff-response` | the request hash as a hash, the responder's card binding as a hash |
| response signature input (signed as is) | `trustedrouter-sealed-v1/handoff-response-sig` | the request hash as a hash, `created_at` u64, `enc` bytes, `ciphertext` bytes |
| document binding (SHA-256) | `trustedrouter-sealed-v1/sealing-key-document` | the exact document bytes |
| possession message (signed as is, per epoch) | `trustedrouter-sealed-v1/possession` | the nonce as 32 raw bytes, `boot_id` id16, `epoch_id` id16, time u64 |
| possession answer (signed as is) | `trustedrouter-sealed-v1/possession-answer` | the nonce as 32 raw bytes, `boot_id` id16, time u64, `draining` u64 (0 or 1), then a list whose elements are each the 80 bytes `epoch_id` followed by that epoch's 64-byte signature |

HKDF `info` labels, used as plain ASCII with nothing added:
`trustedrouter-sealed-v1/epoch/hpke-x25519`,
`trustedrouter-sealed-v1/epoch/hpke-xwing`,
`trustedrouter-sealed-v1/epoch/dek-wrap`,
`trustedrouter-sealed-v1/epoch/result-sign`,
`trustedrouter-sealed-v1/epoch/record-mac`,
`trustedrouter-sealed-v1/epoch/possession`. Each label is used for exactly
one purpose. Key pairs come from `DeriveKeyPair` on the 32 derived bytes,
not from loading those bytes as a private key.

In a possession answer, the identity key signs the nonce, the boot id, the
time, whether the instance is draining, and the per-epoch signatures; the
card is tied to that key by its token. `time` and `boot_id` in each
per-epoch message are the answer's.

The request signature is Ed25519 over the 32-byte request hash. The
hand-off HPKE call uses empty additional data.

## Suites

| Name | KEM | KDF | AEAD |
| --- | --- | --- | --- |
| `x25519-hkdf-sha256-aes-256-gcm` | DHKEM(X25519, HKDF-SHA256), `0x0020` | HKDF-SHA256, `0x0001` | AES-256-GCM, `0x0002` |
| `xwing-hkdf-sha256-aes-256-gcm` | X-Wing (ML-KEM-768 with X25519), `0x647a`, as implemented by Go 1.26 `crypto/hpke` | HKDF-SHA256, `0x0001` | AES-256-GCM, `0x0002` |

The hand-off always uses the X-Wing suite.

## JSON messages

Field names and order are as shown in the text. Types:

| Message | Limit | Fields |
| --- | --- | --- |
| card | part of its message | `boot_id` hex 32, `sign_pub` base64 of 32 bytes, `kem_pub` base64 of the X-Wing public key, `token` string |
| request | 256 KiB encoded | `v` 1, `request_id` hex 32, `created_at` integer, `card`, `have` [hex 32, ascending, at most 256], `list` {`document`, `bundle` base64}, `sig` base64 of 64 bytes |
| response | 1 MiB encoded | `v` 1, `request_id`, `created_at`, `card`, `enc` base64, `ciphertext` base64, `sig` base64 of 64 bytes |
| bundle (plaintext) | inside the response | `v` 1, `epochs` [{`record` {the eight fields; `epoch_id` hex}, `seed` base64 of 32 bytes}], `list` {`document`, `bundle`} |
| custody list | 16 KiB; its bundle 64 KiB (decoded bytes) | as under "The custody list" |
| token | 16 KiB | compact JWT text |
| lock | 4 KiB | `v` 1, `boot_id` hex 32 |
| key envelope | | `document` base64, `att` string, `att_kind` |
| possession answer | | `v` 1, `nonce` hex 64, `time` integer, `draining` 0 or 1, `card`, `proofs` [{`epoch_id`, `sig`}] in ascending id order (empty when nothing is held), `sig` |

Integers are whole numbers from 0 to 2^53. A bundle holds at most 256
epochs. The inner limits fit the outer ones: a list and its bundle at their
limits, base64-encoded, with a card and `have`, stay under the request
limit, and an instance accepts a list only if it and its bundle are within
their limits.
