# Sealed batches: an encrypted Batch API

**Amended on 2026-12-17 by [the first launch](sealed-batches-first-launch.md).**
Where the two disagree, that document is right until this text is corrected.

Status: design. Step 1 (key custody) and step 2 (storage) are specified in
full in this document. Steps 3 to 5 each have a document of their own, and
so has the order in which everything ships. `docs/design/batch-api.md`
describes batches as they run today.

| Document | Holds |
| --- | --- |
| this one | the goal, what can be claimed, the decisions, step 1 (key custody) and step 2 (storage) in full, the byte formats of both (Appendix A and B) |
| `sealed-batches-step-3.md` | sealed requests and answers: the sealed create, the receipt, sealed and signed answers, fetching finished answers without the key, deleting, the 7 days, the hard end; its byte formats (Appendix C) |
| `sealed-batches-step-4.md` | the SDK batch clients and the command-line tool: what a client checks and keeps, the calls, the job file, the test vectors |
| `sealed-batches-step-5.md` | image and video batches: inputs and outputs in sealed parts; its byte formats (Appendix D) |
| `sealed-batches-rollout.md` | the rollout plan: every switch and stage, what each waits for, the owner's part, what is watched, when to stop and how to go back |
| `sealed-batches-first-launch.md` | the first launch: sealed managed jobs without the move of unsealed storage, the release interlock, qualification, compensation and what is deferred. It amends the others |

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

**Public text calls a sealed batch end-to-end encrypted**, and puts no
qualification beside it. A request is encrypted on the customer's machine
for the gateway's enclave. The gateway gives it to a confidential provider:
one that runs the model on verified confidential hardware, takes the
request encrypted end to end, and keeps nothing. The answer goes back
sealed to a key that only the customer holds. That is so for every request
that does not itself ask for a lower privacy level.

What public text also states, where it describes the matter:

- **A request can ask for a lower level.** With `provider.min_privacy` below
  `confidential` it can go to a provider that sees the request and the
  answer, and the operator may be able to see them through its account
  with that provider.
- **Some things stay visible**: request counts and sizes, timing, the model
  or grade, token totals for billing, and which key owns the batch. See "What
  stays visible".
- **If every holder stops and no acceptable hand-off answer remains for
  a surviving instance, the key is gone.** An answer can still carry the
  epoch to the living boot whose private hand-off key and remembered
  request match it ("Ways the key is lost").
  Jobs that still need that epoch then fail once the loss is established:
  not before two hours after the last holder wrote its mark in storage,
  and then as the instances get to each job (step 2 says how). They have
  to be submitted again. Where the loss cannot be established, such a job
  stays unavailable until storage deletes it. Finished answers of sealed jobs stay readable, because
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
  From step 3 on, answers are deleted from our storage 7 days after the
  job ends, or earlier when the customer asks (until then step 2 says how
  long they can be read); deleting them does not take the key away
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
| Must the model provider be an enclave | Yes, unless the request asks for a lower privacy level: a request that names none goes to confidential providers alone, and fails uncharged when none has its model. Public text says what a provider below that level can see. |
| Clouds | GCP only at first. Batches exist only in GCP builds. |
| Recipient rule | For now the custody list alone: a release that the pipeline publishes may receive the key. The claim is worded accordingly. Stricter rules can follow without a format change (see "Recipient rule"). |
| Unsealed batches | Stay accepted, so a customer needs no SDK or tool to keep using batches. From step 2 they are stored under the held key like sealed ones (step 2 describes the transition). No create is refused for being unsealed. |
| Provider-native discounted batches | Kept, as a separate kind that is plainly labelled as not sealed. A sealed job never takes that path. |
| When the key is lost | Jobs that need it fail once the loss is established (not before two hours after the last holder's mark; step 2 says how), not at their deadline. |
| Finished answers | Kept for 7 days after the job ends. The customer can delete them earlier. Step 3 builds this; until then step 2, "How long objects are needed", says what holds. |

## Steps and switches

Each step ships on its own and starts switched off. A switch is a compiled
constant in `cmd/enclave`, so turning it is a reviewed source change and a new
image digest. Environment variables and bootstrap data never change one.

| # | Step | Switch |
| --- | --- | --- |
| 1 | **Key custody.** Enclaves create the key, pass it on during releases, and publish the public half with attestation. No batch uses it. The point is to prove the key survives real releases. | `sealedCustodyMode`: `off`, then `dark` |
| 2 | **Storage.** Batches are stored under that key instead of the cloud key service. First both keys side by side, then only the held one. Job records become authenticated. | `sealedStorageMode`: `off`, `shadow`, `held` |
| 3 | **Sealed requests and answers** for the text endpoints: the sealed create format, answers sealed to the customer, a reference client. | `sealedCreateMode`: `off`, `accept`; `sealedDeleteMode`: `off`, `on` |
| 4 | **SDK batch clients** (Go, Python, JavaScript first) and a command-line tool. | per SDK |
| 5 | **Image and video batches.** Unsealed text batches stay accepted. | `sealedMediaMode`: `off`, `images`, `images+videos` |

Off always means unavailable. A sealed create is never served through an
unsealed path, and no switch position falls back silently to the cloud key
service. For step 2 that means: a job stored in step 2's own format is
never handled through the cloud key service; with the storage switch at
`off` or `shadow`, jobs use that service openly, as today.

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
   an instance do less: it stops the instance from making new epochs, and
   for two hours at most its batch workers from taking up most new work.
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
   These lines are internal: the production image fixes
   `tee.launch_policy.log_redirect=never`, so no workload output leaves
   the instance. They are not a production observation channel.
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
such a call lasts, TERM, INT and HUP are held: the system keeps them
pending instead of delivering them, so there is no moment, the starting of
the child included, at which a signal takes control away before the group
has been ended. The wait looks for a held signal every 50 milliseconds, and
one that is pending ends it. When the group has been ended, the signal mask
that the tool had when the call began is put back, and a pending signal that
this mask does not block takes effect then as at any other moment: by
default TERM and HUP end the tool and INT interrupts it. The tool installs
no handler of its own, blocks no signal apart from this hold and takes no
signal away from itself. If it was started with one of the three signals
blocked, that signal stays blocked throughout, and pending once it has come:
each such call that finds it pending stops waiting for its command, ends
the command's group and reports the signal, and no call tells whether the
signal came during that call or earlier. The command is started with none
of the held signals blocked, and a signal the tool ignores stays ignored.
This is said of a program with one thread, which the tool is. These limits
end commands
that stay in their process group while the supervising process lives; a
program that leaves its group, or a supervisor that is itself ended from
outside by a signal that cannot be held, is not covered. The tools involved (`git`, `curl`, `openssl`,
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
     caller goes on only if both destinations are free, with nothing at
     either name, not even a dangling link (if the removal left something
     there, nothing is staged). It creates the private directory
     `trust-page/gcp/.custody-stage` with `mkdir`, which fails if anything
     is at that name (then nothing is staged), copies the worker's two files
     into it, hashes each of those copies against the marker, renames them
     to the two destinations, and removes the directory; on any mismatch it
     removes the directory and leaves both destination paths absent. It
     writes into nothing, and changes the mode of nothing, that it did not
     create in this run.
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

After `issue` pushes, the `confirm` job (`timeout-minutes: 51`, which is the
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
lasts 2700 seconds from the moment the command that starts the publisher has
returned (not from the moment a publisher job begins to run), applying the
same per-child clipping and 4-second ending reservation, and fails `confirm`
if it ends without a good look. It is that long because it has to outlast
publisher runs that first wait for a hosted runner, and `confirm` controls
neither the wait nor the run. It was 600 seconds at first. On 2026-12-09, in
the first runs after `confirm` began to start the mirror publisher itself,
runs waited 15 to 25 minutes for a runner, and the list was on the second
host 27 minutes after phase two began: `confirm` had given up 17 minutes
earlier, and a list that was published was reported as needing attention.
2700 seconds is 45 minutes. That does not cover the worst that day could
have produced: the trust page run that `confirm` started took 28 minutes and
the mirror run that it started 42, which one after the other is about 70;
the list was earlier only because other runs carried it: a trust page run
begins when a release run or a trust record run ends, and a mirror run
begins when a trust page run has ended in success. Phase two is not made
long enough for that too, for this reason: a `confirm` that is still
looking keeps the next run of this workflow waiting (the whole workflow is
one concurrency group), that run is the one that issues the next list, and
the report of a run that needs attention waits for `confirm` as well.
Phase two ends at the first good look, so its length costs time only when
the list is late. `confirm` does not rely on the mirror
publisher following that publisher run by itself. On the first real run, on
2026-12-09, the publisher run that `confirm` had started published the trust
page and no mirror run was seen to begin, so the second host never had the
list; why, is not known here. So in phase two, at the first look that finds
the expected list verified on the first host and not on the second,
`confirm` starts `publish-trust-s3.yml` on `main` itself, exactly once (a
child like any other: the same 30-second limit, clipped to the phase's end;
a failure or timeout of that command fails `confirm` at once, although the
request may have been accepted; never a second start). It does not start it
before the first host serves the list.

This start is the mirror publisher's start by hand, and in one respect it
is weaker than the mirror publisher's own trigger. The trigger starts the
mirror only after a trust page publisher run has ended in success. The
start from `confirm` waits only until the first host serves the expected
list: the run that deployed the list may still be at its checks after
deployment, and the run that `confirm` started may still be waiting if
another run deployed the list first. The mirror then publishes `main`'s
trust files as it finds them, every bundle verified before any upload, and
the custody pair by its own staging. Nothing unverified is published, and
`confirm` still requires the exact expected list, verified, on both hosts.
What is given up, for this one start, is that the mirror never publishes
before a trust page publisher run has finished. The mirror publisher's own
trigger may fire as well: then there are two mirror runs, which its
concurrency group runs one after the other without cancelling one that is
running (one that is waiting can be replaced by a newer one), and each run
that takes place publishes the `main` it checks out and the custody pair it
selects itself. Pauses between looks (20 seconds in phase one,
30 seconds in phase two) never run past the phase's end. The worst-case wait
of `confirm` is 180 seconds for phase one, plus 30 seconds and up to 4
seconds ending for starting the publisher, plus 2700 seconds for phase two —
2914 seconds plus local work. The job's limit of 51 minutes, which the runner
enforces, leaves 146 seconds beyond that for the job's own setup (checkout,
installing `cosign`) and the local work; a job that needs more is ended by
the runner before phase two is over. Before each `issue` run, a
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
  publishes `main`'s current content), and costs a full ordinary publication.
  `confirm` may also start one run of the mirror publisher (when the first
  host serves the list and the second does not), which takes that
  publisher's concurrency group like any run and costs one ordinary mirror
  publication. If the mirror publisher's own trigger fires for the same
  publication as well, that is a second ordinary mirror publication.
- Custody jobs use hosted runners like every other job of the repository,
  sharing runner capacity.
- The custody test suites run in a dedicated 10-minute step inside the CI
  job that a release waits for.

A later change ("required mode") will make a release wait for a list that
is verified, unexpired and served by both trust hosts, naming the incoming
image and the images holding the epochs, before its first replacement
action. It stops otherwise. Nothing of that is wired here; the rollout
plan requires it before `held`, preferably in stage 1b. The ordinary trust
and Stage D gates do not establish custody-list admission.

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
- **Messages** of this step are JSON objects. Byte strings are standard
  base64 with padding; ids are lowercase hex. A decoder of these messages
  enforces the size limit before parsing and rejects unknown fields,
  duplicate keys and trailing data. The one exception among them is the
  published key document, whose readers ignore fields they do not know.
  The answers of the API that step 3 adds are read by its own rule, as
  ordinary JSON (`sealed-batches-step-3.md`, Appendix C).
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
  error line says so. (A new epoch every three days keeps about fourteen
  alive; the rest of the room is for duplicates from separate cold starts.)

**An epoch is advertised for sealing only once it has spread.** An
instance learns where an epoch is held from other instances' signed
requests, which list what they hold, and from accepted responses that
carried it; each comes with an attestation token that names the sender's
zone, and so its region. An instance starts to advertise an epoch when both
of these hold:

- it has held the epoch for at least 30 minutes, or the epoch was made at
  least 12 hours ago;
- for every region from which it has seen a valid request in the last 30
  minutes, it knows of a holder of the epoch in that region (itself, for
  its own region).

The 30 minutes are the time that a new epoch is given to spread. An epoch
made 12 hours ago has had that time, and a new instance that imports it
does not wait it out again. The next epoch is due when the newest one has
four days of its seal window left, and is normally made within minutes. It is
then old long before that window ends, so an instance that holds both has an
old one to offer. There can be a time without one in the first 12 hours
after a cold start, and when the next epoch is made about three and a half
days late or later (while the list is a release's transitional one, no epoch
is made). A client also wants a minute of the window left.

Once it advertises an epoch it keeps doing so. Until then the epoch is
`pending`: held, usable to open what a peer's client sealed, and not
offered to clients by this instance. An instance that hears from nobody
else meets the region condition too. The offer is visible only after a
document mint.

This is evidence from the past. It shows that the epoch was held in those
regions when their instances signed, not that those instances still run.
An instance that is kept from hearing the others advertises alone, and one
that has just started can offer an old epoch before it has heard from every
region. The purpose of the two conditions is that an epoch has normally
spread before a client uses it. They are not what protects an epoch across
a rollout; the gate and the drain state under "Operations" do that.

A new instance can open with an epoch as soon as it imports it, and it can
start to advertise an old one then. The answers that show a holder in each
region arrive over a few seconds, though, and the first document is made in
the same seconds. If the epoch becomes advertised while that document's
token is minted, the document is dropped and the next one is made at once
("Launcher"). If it becomes advertised later, the document lists it as
`pending`, and the next one normally follows after five minutes. It takes
longer when a region it hears has no holder yet to answer its request, as
when two regions are replaced at once: each new instance then normally
learns of a holder there from the other region's next request. The longest
planned time between two requests is 16 minutes 30 seconds, and asking and
minting come on top. Another change of the document in the five minutes
before, a late poll or a failed mint adds to these times.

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

- Custody accounting is enabled once, before starting the manager and before
  serving requests. With custody off, public calls use the original queue
  steps without a fairness lock, registry entry, or notification allocation.
  A custody mint before activation is a programming error and is refused.
- Custody mints use a lane of their own. They do not take one of the four
  waiting places. A custody mint waits until every public caller that has
  already waited through a custody mint has started or left the queue.
  There is no service-time guarantee for custody under public load; failed
  attempts back off, and a document that cannot be refreshed is withdrawn.
- At most one custody mint is waiting or running at a time per instance.
  When both tokens are due, the peer token goes first, and a public caller
  that is waiting goes before the second of them.
- Budget: the peer token and the document token every 30 minutes each, and
  the document token again when the document changes, at most once in five
  minutes. Once per start, before anything was published, a document that
  changed while its token was minted does not count, and the next one is
  made at once. Failed mints and drop credential exchanges back off from 5
  seconds to a minute, each token on its own.
- Asking begins at the custody epoch reading under the queue mutex, in the
  same critical section as nonblocking admission. A caller paused before
  reaching that step is not yet visible to the queue. From asking until its
  own mint starts, an admitted public caller waits through at
  most one custody mint, including one already running: the peer token,
  document token, or drop credential. A public caller's own limits do not
  change, so when the launcher is slow that extra wait can turn into the
  same retryable 503 a slow launcher gives today. Before taking the mutex,
  an enabled arrival tries one of five reservations without waiting. If none
  is available it refuses at once, with the same queue-full log and error.
  A reservation holder may wait for the mutex, then tries admission without
  waiting and returns its reservation, after the mutex is released, on success
  or refusal. An arrival can therefore be refused while a public place is free:
  while holders of reservations are on their way to the free places, and also
  while reservations of earlier arrivals that were themselves refused have not
  been returned yet. A burst that starts with no reservation outstanding and
  sees no departure admits as many as it would have without reservations; only
  which of the simultaneous arrivals get a place can differ. How long a paused
  holder keeps its reservation is not bounded. Refused calls never
  register. Only the five admitted callers can enter the registry; a custody
  sequence number and a check for pending registrations cover the gap between
  admission and registration. An eligibility check cannot pass between an
  arrival's reading and admission.
  After eligibility, the single custody permit prevents another mint from
  charging a later arrival before this mint marks it. Custody need not wait
  again while holding the active slot that a public caller needs to drain.
  At most five reservation holders, five admitted public callers and the one
  custody caller can hold or wait for the mutex, at every critical section;
  a caller transitioning from reserved to admitted counts only once. This
  bounds contenders, not elapsed mutex wait or end-to-end response time.
  Registry operations hold a lock only for bounded state updates (at most five
  entries), with no logging or issuer work inside; departures send a coalesced
  wakeup without allocating a channel. That is the guarantee; it is not "never".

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

A live holder is a usable donor only if the recipient's accepted,
unexpired list still allows the holder's image when it checks the donor,
including the recheck at import. Removing an image does not destroy its
epochs, and it can still answer a listed recipient. But a recipient
already on the new-only list refuses that donor, even for an answer
written before removal. A recipient still on old+new can accept it and
adopt the bundled newer list in the same import.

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
- **Rotation.** When no held epoch has more than four days of seal window
  left, a holder waits a random time up to 10 minutes, publishes a request
  and reads its answers, checks again, and only then makes the next epoch
  under the lock. In steady state one is made every three days, and two or
  three are inside their seal window. An older one takes no new batch once
  its window has ended, stays for the batches it has, and is destroyed at
  its `open_not_after`.
- Making an epoch needs an accepted, unexpired list that names the
  instance's own image and no other, and room in the keyring. A list
  that names a second image is a release's transitional list: while an
  instance has accepted one it makes no epoch, by either rule above, and
  everything else it does stays as it is. The final list of a release
  names one image again.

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

A build for a plane without custody (every plane but GCP, for now) has the
route as well while the switch is `dark`. Such a build never has a manager
and so never an answer: it answers that 503 always, as its batch routes
answer that batches are unavailable there, with the state `no_manager`
("When the key is not ready", below). Of the custody packages it links only
what that answer needs; a test pins the exact set.

### When the key is not ready

A 503 keeps the same body and retry delay. Its two diagnostic headers carry
short compiled names, never identifiers, counts, times, digests, object names or error text:
`X-TR-Sealing-Key-State` is the one deliberate, coarse disclosure of progress;
`X-TR-Sealing-Key-Error` is the last start error, retained as history after start.

| State | Meaning; if it lasts, look at next |
|---|---|
| `no_manager` | There is no manager: construction failed, or the build is for a plane without custody (every plane but GCP, for now), which answers this always. Waiting cannot repair it. On GCP, check the start error and compiled configuration. |
| `no_peer_token` | The proof route has no verified, current peer token. Check peer-token renewal. |
| `proof_unavailable` | The local proof builder could not encode an answer. No error details are exposed; check the local clock and proof implementation. |
| `proof_busy` | The proof route could not take one of its four answer slots immediately. Retry later. |
| `starting` | Startup has not published a keyring. Investigate after three minutes (90-second mint + 30-second self-verification + up to 60-second retry backoff); retries can take longer. Check the start error, identity, launcher and self-token verification. |
| `no_list` | No list has ever been accepted. Investigate after eight minutes: two work-and-delay cycles allow 2 × (45-second fetch + 2 × 30-second verification + 120-second delay) = 7½ minutes for the two trust hosts. Use the outside reference check below, then investigate the instance's fetch and verifier. |
| `no_request` | A list was accepted, but no own request was written and no epoch was observed. Beyond 75 seconds after acceptance, the request is late or incomplete: ordinary peer-list adoption can leave a 45-second retry + 20-second successful write = 65 seconds. Check current list validity, peer token and drop write access. |
| `no_epoch` | A request was written, but no unexpired epoch was observed. Five minutes from the first write and three written requests permit creation, not completion: polling/store work and 45-second creation retries can extend this. Check peers, creation eligibility and the create lock; a fresh lock delays creation until ten minutes old, and replacement can extend that wait. |
| `no_document` | An unexpired epoch was observed, but no document is published. Investigate after ten minutes (two dropped mints of 90 seconds, the five-minute budget and a third mint are 9½ minutes; retries are capped at a minute); ongoing content changes can extend this. Check the launcher/document token and peer-token renewal that shares its lane. |

For `no_list`, the list and its signature are public: use the reference check
(`tools/sealing_key_check.py`) from outside to verify the signature and validity
and check that the list names the image. What remains inside is the instance's
own fetch from the trust hosts and its verifier.
The error header is recorded only during construction (`config`, `token_source`,
`drop_store`, `new_manager`, `start_panic`) and pre-loop manager start (`new_identity`,
`mint_peer`, `self_claims`, `new_list_state`, `new_keyring`, `new_handoff`,
`verify_self_token`, `start_panic`). No drop object is processed in that phase.
The states themselves show progress that an object written by another party can cause (a first list, a first key), and this is intended.
At successful start, a set-once atomic copy freezes the error header before any loop runs, so later history writes cannot change it; runtime tests enforce this boundary and the absence of pre-freeze drop access. All loop errors and list failures/refusals
still count in minute summaries. These are separate atomic observations, which can
straddle transitions; list/request progress survives restarts, epoch observation survives
token-loop exit, and shutdown freezes observations. Success/summary draining does not
clear start history. A published document answers 200 without these headers. CORS
exposure is unchanged; the monitor keeps `unavailable` for 503 and includes valid
headers in text and JSON reports.

The minute summaries never leave a production instance. Outside checks
use these route answers, the drop's requests, responses and locks,
processor use and public attestation latency and status. A 200 does not
prove that hand-off or attestation serving is healthy; `as_of` is a cached
attested snapshot, not a heartbeat. The rollout plan gives the checks.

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
  the key through the drop from a live holder whose image the recipient's
  accepted list still allows as a donor. The MIG's 600-second readiness
  hold is not a custody-ready hold: RUNNING precedes secrets, certificates
  and serving. The fleet carries the key across the regional cohorts;
  the rollout plan gives the conditional timing and its limits. A new
  instance serving traffic is not evidence that it has the key. The early
  advisory custody wait runs after the signed transitional trust check and
  before the reservation. Blocking admission runs after the reservation in
  `continuity-before`. If the last holder disappears before any surviving
  successor imports its epoch, and no acceptable addressed answer remains
  for a surviving boot, later admission cannot recover it. Admission just
  before deletion may still leave too little time for list acceptance and
  hand-off. Entry and exit checks gate rollout start and trust narrowing.
  Only the synchronous per-action interlock protects the epoch inventory
  before each cohort replacement.
- **The first release with custody** finds no holder: its first instances
  make the first epoch after the five-minute wait, and the regions rolled
  later take it from them.
- **Monitor** (the tail of step 1): a tool asks every instance for
  `/sealing-key`, verifies the answers, and reports each instance's image
  digest, epoch ids and list issue time. The deploy runs it before and
  after each region's roll and prints the result once stage 1b is built.
  While custody is dark it only reports. A saved answer would pass these
  checks, so the monitor is a report and not a proof.
- **Proof of possession, and the gate** (before step 2 leaves shadow mode).
  `GET /sealing-key/proof?nonce=<64 lowercase hex>` answers with a signature by each
  held epoch's possession key over the nonce, the boot id and the time, the
  instance's peer card, and the identity key's signature over the whole
  (Appendix A). The deploy generates the nonce, so a saved answer is of no
  use, and the peer token names the virtual machine. The proof shows that
  this boot of this virtual machine held these epochs when it answered.
  The gate runs before each action of a rollout that starts the replacement
  of instances, a recovery included. The instances such an action deletes
  are its **cohort**: the first region; then the two regions that roll
  together, as one cohort; then the last region.
  The proof route is available only in `dark`, with exactly one literal
  `nonce` query parameter and no other query fields. It permits at most four
  concurrent answers and refuses immediately when full. Malformed queries
  return an empty 400; unavailable answers use the same 503 framing and
  diagnostic headers as `/sealing-key`. Every response is `no-store` with
  public CORS. The reference check's `proof` command verifies the card and
  both levels of signatures against verified sealing-key documents.

  For example, run `python3 tools/sealing_key_check.py proof --host
  api.trustedrouter.com --ip <instance-address> --custody-list <list.json>
  --custody-bundle <list.bundle> --strict --json`. It chooses a random nonce;
  `--nonce` supplies a chosen nonce. Repeat `--ip` for more instances. By
  default sealing-key envelopes from the queried instances are verified first;
  repeat `--sealing-key <envelope.json>` to use saved envelopes, which are
  verified before use. Only verified envelopes contribute epoch public keys;
  an empty possession answer needs no envelope. The proof command requires Python's `cryptography`
  package for Ed25519 verification.

  The GCP reader follows only the compiled instance attribute
  `tr-sealing-drain` at the metadata server, with `Metadata-Flavor: Google`.
  Any present value (including exactly `1`, empty or unrecognized text)
  drains; 404 clears draining. Errors and panics retain the last applied
  state. Before the first successful read it is false. The reader uses
  ETag-based `wait_for_change` with `timeout_sec=55`, a 65-second request
  deadline, a five-second polling floor, and error backoff capped at one
  minute. It does not follow redirects or read proxy configuration. Only
  the proof's signed `draining` exposes the applied state.

  - First the deploy puts every instance of the cohort into the **drain
    state**, by an attribute of the virtual machine that only the project's
    administrators can set and that the instance reads from the platform.
    A draining instance makes no epoch and does not start to advertise one.
    Its batch workers finish what they have begun and leave the rest to other
    instances, for two hours at most and with a few exceptions (see
    [batch-api.md](batch-api.md), "When a release replaces a gateway"). The
    instance's answer says nothing about the workers: it goes on saying that
    the instance is draining when those two hours are over.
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
  The release keeps donor images on the custody list until the new images
  hold every epoch before moving to new-only. `continuity-after` enforces
  that boundary check before trust narrowing.
- **Entry and exit continuity checks.** Two mandatory independent jobs
  gate rollout entry and trust narrowing. `continuity-before` runs after
  the reservation and before rollout. It requires a strict, settled
  all-region inventory, a fresh signed challenge response from every
  instance, no drains, and a nonempty epoch set with at least two distinct
  holders of each epoch. It also requires the same signed, unexpired
  custody list on both trust hosts naming all verified donor images and
  the incoming image. On pass it transfers a trusted baseline through
  direct job outputs. That baseline is bound to this run, attempt, source
  commit and incoming image. `continuity-after` runs after a successful
  rollout and before trust narrowing. It requires every instance to be
  settled on the exact incoming image. Every instance must prove every
  epoch in the entry baseline plus any additional verified epochs seen
  during exit. Both trust hosts must still serve the same signed,
  unexpired custody list naming the committed incoming image and donor
  images. A failed job blocks its dependent action and retains the
  reservation for operator resolution. A missed observation cannot earn
  permission. The early advisory wait and monitors, including the
  possession observer, stay advisory. Individual replacement, recovery and
  cancellation calls are not yet blocked. The per-action interlock code is
  exercised only in offline tests with synthetic fleet operations. Entry
  and exit checks can miss an epoch created and lost between them. The
  strict 240-second per-action limit, single joint wave, existing gates,
  earlier cleanup and all `held` prerequisites remain in place.
- **Future boot rules for per-action interlock.** Release-boundary checks
  (`continuity-before` and `continuity-after`) are live, while individual
  replacements remain advisory. Automated repairs stay enabled. Opt-in
  constructors (`NewWithBootHold`, `NewKeyringWithBootHold`, and
  `DeploymentInterlock.protected`) and `tools/replacement_hold.py` and
  `tools/replacement_authority.py` run offline only. No new boot behavior
  runs today. Under a boot hold, a new instance holds epoch creation and
  first advertisement while serving, importing, proving, and joining
  handoff. Repaired, rebooted, and autoscaled members do the same while
  held. An independent boot authority with a pinned pure Ed25519 key
  distinct from the audit signer signs clearances without changing key
  custody. Each clearance binds an immutable generation up to `2^53`, the
  reservation hash, prior settlement hashes, the exact attested zone,
  decimal instance ID, image digest, and boot ID. It also binds a locally
  generated 32-byte single-use challenge, the exact nonempty live epoch
  set, and fresh possession for an independent challenge. Dual clocks cap
  clearance lifetime at 120 seconds from the challenge. Context revocation
  cancels clearance. An unknown drain state or operator drain vetoes
  clearance, and a workload accepts no permit during local operator drain.
  The authority commits all leases before signing. It serializes holds
  (refusal to issue) with issuance for the group and all successors, and
  accounts for all signed or in-flight clearances before acknowledging a
  hold. Every affected gateway proves an applied drain with its signed
  boot identity. Dispatch requires strict proofs from the full fleet and
  unchanged inventory. Missing or stale authority fails closed. A
  membership change invalidates the action and keeps drains and the
  reservation until full reconciliation.

  Authority mode differs from metadata-owner mode. The protected runner
  writes no metadata and never falls back automatically. Active, incoming,
  and rollback images must meet the compatible image floor with matching
  pinned keys. Rollback follows the same clearance, drain, reservation,
  image floor, and custody list rules. Automated repair, the 240-second
  limit, no release on ambiguity, independent durable audit, and no trust
  narrowing stay in force. Cold start recovery needs explicit recovery
  authority when no live holder remains and never clears on a timeout or
  missed observation. Existing semantics stay in force until a separate
  migration deploys the authority and independent store, sets the image
  floor, runs owner rehearsal, and binds every live workflow mutation.

  Protected forward confirmation requires one independent, authenticated
  durable reconciliation by decision ID of the signed hold after fresh
  proof, history, and control checks. Every predecessor field must match
  before local advancement. Ambiguity forbids retry or trust narrowing,
  and recovery and cancellation cannot advance a forward hold. The
  proposed `setInstanceTemplate` adapter sends only the approved targets
  after synchronous preflight through a provided host transport and is
  tested offline. An offline synchronous single-release host adapter in
  `tools/replacement_host.py` composes four distinct collaborators for
  control, audit, boot authority, and compute transport with explicit
  role separation and fail-closed poisoning on uncertain mutations. It
  arms a single-use dispatcher only after exact audit-prefix retention
  and enforces single-call guarded preflight during custody narrowing.
  When reading template-change history, it freezes the complete bounded
  record list without filtering and requires every accepted operation ID
  from the latest dispatch to match a unique terminal `DONE` record with
  the expected region, template, and no error. Today the live workflow
  enforces release-boundary checks only and has no production wiring for
  protected replacement dispatch. Live use still needs external
  authority services, verified compatible images, authenticated readers,
  secure transport, and migration.
- **Custody list freshness.** The daily re-issue keeps the list from
  expiring. A check alerts when the newest list that clients and instances
  can actually fetch and verify is older than three days. If the list does
  expire: clients can no longer verify a sealing key, so no new sealed
  batch can be submitted even though every holder is running; holders keep
  their keys, hand out none and make none; jobs already accepted keep
  running. A new list ends this. The early custody wait stays advisory.
  `continuity-before` blocks rollout entry unless both trust hosts serve
  the same signed, unexpired custody list naming all verified donor images
  and the incoming image.
- **Log lines**: `custody.started`, `custody.list_accepted`,
  `custody.list_refused`, `custody.request_published`,
  `custody.response_sent`, `custody.merged`, `custody.epoch_created`,
  `custody.epoch_destroyed`, `custody.epoch_conflict`,
  `custody.handoff_refused`, `custody.capacity`, `custody.error`.

**Ways the key is lost**, none of which exposes anything:

- every holder stops and no acceptable answer remains addressed to a
  living boot with the matching private hand-off key and remembered
  request. That boot can still import after all donors stop. The manager
  has only the rest of its two-minute response watch, further limited by
  token and list validity, donor admission and any remembered refusal.
  The core's ten-minute request limit is not ten minutes of polling.
  If all boots stop, ciphertext addressed to them cannot help new boots;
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

    enclave-go/internal/custody/            epochs, keyring, messages, hand-off rules
    enclave-go/internal/custody/manager/    custody manager loops, budgets, published document
    enclave-go/internal/custody/gcsdrop/    Cloud Storage drop adapter for manager.Store
    enclave-go/internal/custody/cstoken/    Confidential Space token verifier
    enclave-go/internal/custody/trustfetch/ fetch of the list and bundle
    enclave-go/internal/attestation/        MintBoundToken and its lane
    enclave-go/internal/llm/                sidecar client for the list check
    enclave-go/sidecar/                     POST /verify-custody-list
    enclave-go/cmd/enclave/                 sealedCustodyMode, wiring, GET /sealing-key and /sealing-key/proof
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
  `log/slog` (`custody` does not import `log/slog`; logging a seed prints an
  encoding error from its marshalers or the placeholder via `fmt`, never its
  bytes); a source test pins the one exporting function, its one caller, and
  the package's imports.
- **The list**: each acceptance rule; an expired accepted list authorizes
  nothing; a list dated ahead of the clock or of its log time; two lists
  with one issue time; a clock that steps back.
- **Creation and advertising**: no epoch is made by an instance its list
  does not name; a new epoch is `pending` for 30 minutes and until every
  region heard from holds it; an epoch that is 12 hours old is advertised
  right after its import, unless a region heard from has no known holder,
  the instance drains or it is under a boot hold; an instance that starts
  during a rotation finds such an epoch if the next one was made in time;
  an instance whose answers everyone refuses never advertises its own epoch
  while it hears the others; an instance that hears nobody advertises a new
  epoch after 30 minutes; advertising does not go back.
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
- **The document**: byte-exact binding; no document without its token; a
  minted document is dropped if its content is no longer that of the
  current snapshot. Only the first such mismatch between two valid
  snapshots before the first publication does not count against the budget;
  a result with nothing left to publish, or a failed call, is not one.
- **The publisher**: a digest that is not the incoming one and not in the
  previous signed list cannot enter a list; issue times only rise.
- Every refusing test is shown to fail when its check is removed.

---

# Step 2: storage

Scope: how the batch service stores a batch. In **format 3**, defined
below, every encrypted object of a job is under a data key that only the
job's custody epoch can unwrap, a sealed manifest fixes what must never
change about the batch, and the job record is authenticated. The API does
not change in this step: creates stay unsealed and answers are returned as
today. Sealed creates and sealed answers are step 3.

Why more than another key. Today the job record is plain JSON with no
protection, and the read path takes the batch's owner from it: whoever can
write the bucket can put the hash of their own API key there, and the
enclave then serves them the batch's answers. The record also supplies the
endpoint the worker runs against, and for a Pool order its terms, the least
privacy it accepts among them. Moving the data key into custody closes none
of that. And today's protector pins one key name and refuses every artifact
that names another, so even the key change is a change to the protector,
not a second key service behind it.

What step 2 needs first: **step 1 deployed, with custody running in every
image.** `sealedStorageMode` leaves `off` only in an image whose
`sealedCustodyMode` is `dark`; a test refuses any other pair of constants.
An image without custody can recognize a format 3 job and can do nothing
else with it.

Everything below applies to managed jobs and to Pool jobs alike; where they
differ it says so.

## Rules for this code

1. **Two formats, and nothing in between.** A job is in today's format or
   in format 3, for its whole life. A format 3 job is never opened, worked
   on or answered through the cloud key service, in any image, in any
   state: its objects carry no wrap of the cloud key, and no path of the
   code leads from a format 3 record to that service.
2. **The switch starts, the job decides.** The switch decides only what a
   new job gets. How an existing job is handled follows from the job
   itself, in every image that carries this code and runs custody.
3. **No way around the manifest.** The data key of a format 3 job's
   content cannot be unwrapped without the job's manifest in hand, and on
   a read only under the caller's own key hash. That is a property of what
   the wrap is bound to, not of the order in which code happens to check
   things.
4. **Not holding is not losing.** An instance that does not hold a job's
   epoch answers with a retryable error, asks its peers, and changes
   nothing of that job. Only the rule under "When an epoch counts as lost"
   lets it do more, and what it may then do opens nothing.
5. **`internal/batch` imports no custody package.** It reaches the held key
   through an interface that `cmd/enclave/sealed_custody*.go` implements,
   so the guards of step 1's off state stay as they are.
6. **One verified context per job.** Opening a format 3 job yields one
   value that holds what was checked (the batch id, the epoch, the manifest
   and its hash, and on a read the caller's key hash). Every later
   operation on the job's objects takes that value; none takes these things
   from the record again, and a read carries it from its first check to its
   last streamed answer.

## The switch

This document calls today's stored layout **format 2** (today's records
carry no such number) and this step's **format 3**.

| `sealedStorageMode` | A new job gets |
| --- | --- |
| `off` | format 2, as today |
| `shadow` | format 2, as today, and beside it what format 3 would have had: see "Shadow" |
| `held` | format 3. If the instance holds no usable epoch, the create is answered with `503 sealing_key_unavailable`, before anything is written or registered |

In `shadow` a job is a format 2 job in every respect that decides
anything: it is read, worked on and finished by today's code through the
cloud key service. The epoch's wrap, the manifest and the MAC are written
beside it and checked by instances that hold the epoch, and what they find
is counted. Nothing fails in `shadow` that would not fail in `off`.

## The data key and the artifact

As today, an artifact is encrypted with AES-256-GCM under a 32-byte random
data key and a random 12-byte nonce. A process reuses a cached data key of
a batch for up to an hour; a restart, an eviction or another instance makes
a new one sooner, so a batch has several. Format 3 keeps that, and changes
what wraps the data key and what the encryption is bound to. It applies to
every encrypted object of the job: the input, each item's result and
state, a Pool job's grant records and run checkpoints, and the
provider-native state, authorizations and ledger entries.

    {"version":3,"epoch":"<32 hex>","wrapped_dek":"<base64>",
     "nonce":"<base64>","ciphertext":"<base64>"}

(on one line as stored; here and below a line is broken only for the page)

- `epoch` is the job's epoch, in every artifact of the job.
- `wrapped_dek` is the data key wrapped by the keyring under that epoch
  (step 1's wrap operation).
- The object has one spelling (Appendix B): these fields in this order with
  no white space, `wrapped_dek` in 80 characters and `nonce` in 16. A reader
  accepts those bytes and nothing else, and checks the size before it looks
  at a byte. That is stricter than step 1's rules for JSON and excludes what
  they exclude: a duplicate key, anything after the value, any other field,
  and a field of the cloud key among them.

**Two kinds of data key, never mixed.** The manifest is encrypted under a
data key of its own, which is used for nothing else. Every other object is
under content keys. The writer's cache keeps the two apart.

**What the wrap is bound to** (its additional data; Appendix B). For the
manifest's key: the batch id. For a content key: the batch id, the owner's
key hash and the SHA-256 of the manifest's plaintext. The reader supplies
these values itself: the batch id it was asked for, the manifest it has
just opened, and as the owner the hash of the caller's API key on a read,
or the manifest's owner in the worker. Beside another manifest, or for
another caller, the unwrap fails.

**What an artifact is bound to** (the additional data of the encryption):
the batch id and the object's full name. Today's binding names a kind, such
as `result:7`, which is the same for two runs of one Pool item, so one
run's stored result can stand in for another's. A format 3 artifact opens
under its own name only.

**The data-key cache** keeps unwrapped data keys in memory as today (an
hour, at most 256). A format 3 entry is found only under all of: the epoch,
the kind of key, the wrap's additional data and the SHA-256 of the wrapped
bytes. So a key unwrapped for one caller is never found for another. Every
use of an entry first asks whether the instance may use the epoch now (the
keyring still holds it, and the instance has a permission for it; see
"When an epoch counts as lost"), so nothing is opened from the cache after
the epoch's `open_not_after`. Format 2 keeps today's cache, apart from
this one.

Inside a format 3 job every artifact is read by the format 3 reader only.
An artifact in an older version, or with a field of the cloud key, is
refused there; it is never handed to today's reader.

## The manifest

`manifest.enc` beside the job's other artifacts: written first at create,
create-only, never rewritten, itself a format 3 artifact. Its plaintext is
JSON of at most 16 KiB with exactly these fields in this order, in its one
spelling (Appendix B):

    {"v":1,"batch_id":"..","kind":"managed","sealed":false,
     "owner":"<key hash>","endpoint":"..","model":"..","count":2,
     "created_at":<unix>,"deadline_bound":<unix>,"epoch":"<32 hex>",
     "pool":{..}}

- `kind` is `managed` or `pool`. `sealed` is false in this step.
- `pool` is present exactly for a Pool job and holds the order's terms in
  the form the record keeps them, so that the two can be compared field by
  field: the order id, the grade, the price limit, the lifetime, what to do
  at the deadline, the least privacy accepted, the highest price, the
  finish time, and `instant`. They are what the customer asked for, with
  one term in another form: an order whose finish time was asked for as
  "instant" has `finish_within` "60s", `lifetime_seconds` 60 and `instant`
  true, as its record has; every other order has `instant` false and its
  finish time as it was written in the create.
- `deadline_bound` is the latest time the job's deadline can be. For a
  managed job it is the deadline itself, 24 hours after the create. For a
  Pool job it is the create time plus the lifetime asked for plus one hour;
  the control plane fixes the order's real end at registration and that
  value lives in the record. A registration that names a later end than
  the bound is not accepted: the order is cancelled and the create is
  answered as a registration whose outcome is unknown is today.
- `model` is at most 1024 bytes, `endpoint` at most 256, and each text
  among a Pool order's terms at most 128. Every text of a manifest is made
  of printable ASCII characters other than the quotation mark and the
  backslash, so a manifest never holds an escape. In `held` a create with a
  longer text, or with another character in one, is refused (`400`).

The manifest is the only source for: the owner, the endpoint, the model,
the count, the epoch, and a Pool order's terms. The record keeps copies of
some of these, because the public answer is built from it. These copies
must be **equal** to the manifest's: the id, the owner, the endpoint, the
model, the count, the create time, and a Pool order's terms. The record's
deadline is **bounded** by the manifest: equal to `deadline_bound` for a
managed job, not later for a Pool job.

A manifest never changes, so an instance may keep opened manifests in
memory (at most 4096), each under its batch id, its epoch and the hash the
record names; a record that names another hash does not find it. Only an
instance that may use the epoch now uses such an entry.

## The job record

For a job of format 3 the stored object is an envelope around today's
record:

    {"format":3,"schema":1,"epoch":"<32 hex>","manifest":"<64 hex>",
     "record":"<base64 of the record's JSON>","mac":"<base64>"}

- An object is a format 3 record only if it is this envelope in its one
  spelling (Appendix B): exactly these fields in this order, no white
  space. Anything else goes to today's decoder, which accepts it as a
  format 2 record or refuses it; a record of today's shape with a `format`
  field added is not format 3.
- `schema` numbers the layout of the record inside. A change to the record
  that an older image would lose by rewriting it, or must not ignore,
  raises the number.
- `manifest` is the SHA-256 of the manifest's plaintext.
- `mac` is HMAC-SHA-256 under the epoch's record key (step 1) over the
  object's full name and every other field of the envelope, the exact bytes
  of `record` among them (Appendix B). The same record under another name,
  or beside another manifest, does not verify: an active record cannot be
  passed off as a finished one, and a record cannot be moved to another
  batch. `mac` is always present.
- The envelope as stored is bounded as today's record is, by the store's
  limit for one object, 256 MiB. The record inside is carried in base64, so
  it can be about three quarters of that. How much exactly follows from
  that limit and from the number of digits of `schema`: at most
  201,326,433 bytes beside a `schema` of up to four digits, and 3 bytes
  fewer for each further group of up to four digits, down to 201,326,424
  beside one of sixteen. That is less than today's 256 MiB. A Pool record
  grows with the runs it has kept: for a batch of today's largest size,
  50,000 requests, with a result kept from a different run for every
  request, it is about 2.4 MB. No other upper limit on a record's size is
  introduced. A record that would not fit is not written: the writer
  refuses it before it builds the envelope.

**A schema this image does not know stops everything.** An image passes
such a job over: it does not work on it, rewrite it, finish it or give it
up, and a read answers `503 batch_format_newer`, which another instance
may answer better.

The MAC is computed over stored bytes and never over a re-encoding. That
lets every image verify what any image wrote. It does not make rewrites
safe between images that know different fields; the `schema` rule does
that.

**Finishing a job writes a new record.** Today a finished Pool record is
the active record's bytes copied to the finished name. With the name under
the MAC that cannot stay: the finished record is a new envelope with its
own MAC, made from the active record after that has been verified, written
create-only, and only then is the active record deleted at its generation.
If a finished record is already there, it stands when it verifies and says
the same as the one about to be written; otherwise it is replaced at its
generation. A start that finds a finished state under an active name goes
through the same steps.

**What the MAC does not give.** It shows that an enclave holding the epoch
wrote this record for this name and this manifest. It does not show that
the record is the latest: whoever can write the bucket can put back an
older one, or an older version of an artifact that is rewritten in place
(the provider-native state). What that can do:

- A managed job: finished items run again. Each item's charge is tied to
  the batch id and the item's index, and results are create-only, so the
  run repeats without a second charge and stores nothing new.
- A Pool job: more. Which run's result counts for an item is written in
  the record, and granted work is paid by grant and quantity, not by item.
  An older record can make finished items look open, so that a later grant
  or the spot run does them again and they are charged again, and it can
  hide results that were paid for.

Whoever can write the bucket can do all of this today, and more, since
today they can write any record at all. Step 2 does not close it; that
needs a note of what is finished somewhere they cannot write, which is not
part of this design.

## Which path a job takes

An instance **may use an epoch now** when its keyring holds the epoch and
it has a permission for it (under "When an epoch counts as lost"). What
an instance does with a job's record:

| The record | The instance | What happens |
| --- | --- | --- |
| is a format 3 envelope, `schema` known | may use the epoch now | the five checks below; then the job is read or worked on |
| the same | may not use the epoch now | "Without the epoch": retry, or the loss rule. Nothing is opened |
| a format 3 envelope with a `schema` it does not know | any | passed over; a read answers `503 batch_format_newer` |
| accepted by today's decoder | any | format 2, today's code, the cloud key service (until "The end of the cloud key") |
| neither | any | damaged: a read answers `500 batch_state_invalid`, a worker passes it over, one line is logged |

A job that has a marker (under "Giving a job up") is given up whatever its
record says.

**The five checks**, in this order, by an instance that may use the epoch
now. One of the first four failing ends the operation with `500
batch_state_invalid` and one line in the log; the job is passed over by
workers and is never given up for it. The fifth failing is an ordinary
`404`. A storage error while reading the manifest is a storage error, as
today, not a failed check.

1. The object is a format 3 envelope (its one spelling).
2. The manifest opens under the epoch, its SHA-256 is the envelope's
   `manifest`, its `batch_id` is the id asked for, and its `epoch` is the
   envelope's and the one its own artifact names.
3. The MAC verifies.
4. The record inside names the same id, its copies of manifest fields are
   equal, and its deadline is within the bound.
5. On a read: the manifest's owner is the hash of the caller's API key.
   Otherwise the answer is the same `404` as for an unknown batch.

Two instances can answer differently for the same job: one may use the
epoch and the other is still waiting for it, or has stopped itself (see
the loss rule); one has the manifest in memory and the other finds it
gone from storage; one of them runs an older image and does not know the
schema.

## Creating a job

Managed, format 3:

1. Pick a usable epoch (next section). None means `503
   sealing_key_unavailable` and nothing is written.
2. Write the manifest (create-only).
3. Write the input (create-only).
4. Write the active record (create-only). **The job exists once this write
   has happened.**
5. Provider-native work starts, as today, only after step 4.

Before step 4 is attempted, a step that fails ends the create: what is
known to be written is deleted by generation, the caller gets today's
storage error, and step 4 is not attempted. Objects of a create that never
got its record are left to the bucket's deletion age, the manifest
included, as today's orphaned inputs are.

Once step 4 has been attempted, nothing of the job is deleted unless the
store refused the write in a way that says the object was not written (a
client error other than "already exists"). With any other outcome the
write may have landed or may still land:

- the instance looks under the active name and under the finished name. A
  record of this job under either, the one it sent or a later one that
  verifies, means the job exists, and the create succeeds;
- otherwise the caller is answered `503` with the batch id in the message.
  The job may exist and run; its objects stay.

An empty name is not proof that the write will not land.

Pool, format 3: steps 1 to 3, then the active record in its registering
state (create-only), then the registration at the control plane, which
takes the hold, then the record's rewrite to registered. The rule above
holds for that first record too: if its write has no clear outcome, the
order is not registered, the caller is answered `503` with the batch id,
and a record that did land is taken up by the sweep that settles
unregistered Pool records today. The epoch is
picked before anything is registered, and it has to be usable only then:
later rewrites need the instance to be allowed to use the epoch now, not
the epoch to be inside its seal window. From the registration call on,
today's rules stay as they are: an outcome that is not known cancels the
order and answers `503 pool_unavailable`; a last write that cannot be
confirmed answers with the batch id; the objects stay for the sweep that
settles such a job.

## Choosing the epoch

An epoch is **usable** for a create when all of this holds:

- the instance may use it now (so it has written its mark), and the epoch
  is inside its seal window;
- the job's `deadline_bound` is no later than its `open_not_after` minus 7
  days;
- the instance advertises it, or its last look at the epoch's holder marks
  showed another instance's mark less than 30 minutes old by the store's
  times.

An unsealed create names no key, so the instance that receives it picks
the job's epoch: its preferred epoch (step 1: the newest one it advertises)
if that is usable, otherwise the newest usable epoch it holds.

None of this proves that another instance holds the epoch at this moment.
An advertised epoch had spread when its holders last signed; a holder mark
shows that some instance wrote one in the last half hour, and it is not
authenticated. An instance can be alone with an epoch after a start in
which nobody answered, after it made the next epoch while cut off from the
others, or when the instance it got the epoch from has stopped since. The
conditions make that rare; if its only holder stops and no acceptable
answer remains for a surviving boot, the epoch is lost with it.
The deploy gate of step 1 is a different thing and is not weakened by this:
it covers every epoch that an instance about to be replaced holds.

A job never moves to another epoch.

## How long objects are needed

A format 3 job's answers can be read while an instance may use its epoch
and the objects are still there. Every object of the job, the manifest, the
input and the first results included, is needed until the epoch's
`open_not_after`, and the earliest of them is written at the create. An
epoch expires at most 42 days after a create under it, so before `held` is
turned on the bucket's deletion age is raised from 30 to 45 days (the
owner's change). A manifest in memory does not replace a stored one.

What the customer can rely on in this step, as long as the epoch is not
lost and the objects are kept: answers that have been stored can be read
until the epoch's `open_not_after`, which is at least 7 days after the
job's deadline. A job that ends by its deadline therefore has its answers
for at least 7 days. A job that ends later has them for what is left
until `open_not_after`: work goes on after the deadline today (a Pool
order's grants are settled and what is left is run at the spot price, a
provider-native job is reconciled), and a job that ends 6 days late into
a margin of exactly 7 days has its answers for one day. A job that has
not ended when its epoch expires is given up like any job whose epoch is
lost. Public text for this step says exactly that, and no more.

Step 2 adds no hard end to that work and deletes no answer early. The
rule "kept for 7 days after the job ends, and the customer can delete
earlier" is step 3's: it needs a hard end for work after the deadline,
which step 3 has to define, and a deletion that step 3 adds.

At `open_not_after` the keyring refuses the epoch at once, so reads become
unavailable at once (`503`), and a read that is being streamed ends as a
storage failure does today. They become `410` only when the ordinary rule
establishes the loss and a marker is written: not before two hours after
the holders' last marks, and not at all in the cases where that rule
concludes nothing.

## Without the epoch

An instance that may not use the epoch of a format 3 job now:

- answers a read with `503 sealing_key_unavailable` and `Retry-After: 30`,
  and, if its keyring does not hold the epoch, asks its peers for it with
  step 1's request, not more than once in 30 seconds;
- as a worker, passes the job over and writes nothing.

## When an epoch counts as lost

Hand-off is not a measure of who holds an epoch: a holder can read, open
and run batches while its hand-off is broken (no peer token, an expired
list, a verifier that fails). So the rule does not use hand-off. It has two
halves that belong together: a mark that every holder writes, and a
holder's own rule to stop when it cannot write it.

**The holder mark.** Every five minutes, each instance writes
`holders/<epoch id>/<its worker id>.json` in the batch bucket for every
epoch its keyring holds, and `holders/clock/<its worker id>.json` in any
case. It writes them again in place, so each carries the time of its last
write as the store recorded it. A mark has no content that matters and is
not authenticated.

**A holder stops itself.** An instance may use an epoch for format 3 jobs
only while it has a **permission** for that epoch. A permission comes from
a mark write that the store acknowledged, and it lasts 30 minutes from the
moment the instance **sent** that write, not from the moment the answer
came. An answer that arrives later than that grants nothing; a write
without an answer grants nothing; a process starts with none. The 30
minutes are measured on two clocks, and the earlier end counts: a clock
that keeps running while the instance is suspended and that cannot be set,
and step 1's clock.

The permission is asked for at the moment of each act, never carried over
from an earlier check: before a read is answered and before each further
part of an answer is sent; before a job is claimed; before any object of
the job is written, the writes of recovery and of finishing included;
before a data key is unwrapped or taken from the cache and before a MAC is
made or checked; and before each request for the job is sent to a provider
or to the control plane, each attempt of a retry and each other endpoint
tried included. Work that was prepared before a pause asks again when it
goes on. One kind of request is outside this rule and outside the marker's:
a settlement or refund that is already queued for a request that has
already run may still be sent, whatever has happened to the job since.
That includes the replay, after a restart, of one that was durably parked
in today's outbox, where its sweeper is enabled. The exception adds no
guarantee of delivery or of recovery after a stop: a queued request that
was not parked is gone with the process, as today. It finishes the
accounting of past work, needs no key of the job, and writes no record or
artifact of the job.

"Asked at the moment of each act" means that the last decision before an
act is made after every wait the code itself puts before that act (a lock
it takes, the permission table, a clock that serializes its readers,
randomness, a token, the store, the network), that it covers every epoch
the act uses, on both clocks, together with the epoch's own end, and that
nothing the code waits for comes between it and the act. What code cannot
exclude is a pause of the process or its machine after that decision; the
hour and a half between the end of the last permission and a judgement
that the epoch is lost is the margin for it.

Sending an answer, or a part of one, is the gateway's call that hands
those bytes to its connection. Below that call lies the connection's own
path for a write: the lock that keeps its writes apart, the deadline it
sets for the write, the lock of its count of what was sent, the TLS layer
and the socket. After waiting for earlier writes on the same connection,
the gateway sets a 30-second I/O deadline for this write. If setting it
fails, the gateway sends no bytes. The wait for earlier writes lies
outside that deadline. The margin covers it as it covers a pause.
So the check for a send is made right before that call,
after every wait of the gateway's own code, and a sealed create hands its
whole answer to the connection in one such call.

Sending a request to the store, to a provider or to the control plane is
the moment the transport gives the request its connection, after the
token, the dial, the TLS handshake and the hooks of the request's caller.
The request's last decision is made at that moment. After it comes only
the transport's own path for the request: checks of the connection and of
the provider that can only refuse the request (the protocol the connection
negotiated, a provider's attestation that it verified), and the write of
the request to the connection. That path waits only for that connection or
for a lock that is held only while the transport's own state is read or
replaced, and none of it lasts longer than the transport's deadline for the
request. The margin covers it as it covers a pause.

Using a key of the epoch waits last for the lock that guards the epoch's
keys. The last decision for it is made by the code that holds the keys,
with that lock held, on the earliest end that bounds the act on each
clock. For a signature that a worker makes for its job, those ends
include the job's hard end and the end of its clearance ("Giving a job
up"), and the worker is asked last whether it still stands by the act. It
answers at once, without a lock, from its lease as it is at that moment,
the end of the work done under it, the first refusal the worker met, and
whether, since the worker's own check, a look has taken the clearance back
or any look of the instance has seen the job's marker. So a refused
renewal, an end of the work, something at the marker's name that does not
read as a marker, or the job's marker, that comes while the signature waits
for the lock, refuses it.

For a worker that holds a job, the last decision before each act for the
job also covers whether the job is clear ("Giving a job up") and the
worker's lease on it: the lease's end on the service clock and on a clock
of elapsed time, a loss of the lease that the worker knows of (the store
refused a write of the record under it, or an earlier decision found it
past), and the end of the work done under it. Where this design says that
nothing new is sent for a job later than some moment (90 seconds after a
look, the end of a lease), it means that nothing new is decided later than
that moment. A loss of the lease, a refused renewal of it or an end of the
work that is published after an act was decided does not recall the act.
Such an act cannot rewrite the job's record, store a second answer for an
item or a second summary for the job, or charge an item twice: the active
record is written only at the generation that the worker last wrote;
answers and the final summary are written only where nothing is yet, or a
summary over an object at its name that is not the job's, at that object's
generation; and every charge of an item carries the item's idempotency
key. For a worker's read from the store, what counts is not when its
request leaves but what is done with its answer: what the read returns is
accepted only once the worker has decided its lease again, after the read
and after whatever opened or checked what it returned.

Without a permission the instance behaves as one without the epoch. It
goes on trying to write the mark, and one acknowledged write gives it a
permission again.

One thing cannot be taken back: a request that has already gone to a
provider runs on there. If the permission is gone when its answer comes,
the answer is not stored ("Money", the item charged and not stored).

What follows: no instance starts anything under an epoch later than 30
minutes after it sent its last acknowledged mark write, and the store
recorded that write no earlier than it was sent. So when the store shows
no mark of an epoch under two hours old, every permission for it ran out
at least an hour and a half ago, less whatever an instance's clock and the
store's differ by over two hours, which is seconds.

**The rule.** An instance whose keyring does not hold epoch E judges it in
one pass, with no memory of earlier passes:

1. It writes its clock mark and takes that write's time from the store's
   answer. All times below are the store's; the instance's own clock
   decides nothing here.
2. It lists `holders/E/` to the end (at most 20 pages of 1000 names, in at
   most two minutes, or it does not judge).
3. If there is no mark at all, E is **unknown**: nothing is concluded.
4. If any mark is less than two hours older than the time of step 1, or
   newer than it, E is **held somewhere**.
5. Otherwise E is **lost**: marks exist, and for two hours no holder has
   written one, so for about an hour and a half no instance has had a
   permission for E.

The two hours are a threshold, not a time by which things happen: a job
is given up when the task that looks for jobs reaches it with a judgement
that its epoch is lost.

What the rule needs from the store, and what the adapter has to provide
(today's has none of it): for a write, the time the store recorded for
exactly the generation written; for a listing, each entry's generation and
that time; and, for the two tasks that walk a prefix, a listing in the
order of the names that begins behind a given name, so that a run goes on
from where the last one stopped without reading again what lies before. A
listing that follows a write sees it (Cloud Storage states
this for writes and listings). An entry whose time is missing or does not
parse fails the whole listing; a failed or unfinished listing, and a clock
write without an answer, conclude nothing. A mark is rewritten with the
generation of the instance's own last write as its condition, and
create-only the first time; when the condition fails, the instance reads
the present generation and writes once more against that. These points are
checked against the real store by an acceptance test before `shadow` is
turned on.

What it does not exclude:

- **An instance that holds the epoch and cannot write its mark.** It stops
  itself after 30 minutes, and if every holder is in that state for two
  hours, their jobs are given up, although the epoch still exists in
  memory. A failure to write to one prefix, or a defect in the task that
  writes marks, has this effect; it shows after 30 minutes as jobs that
  stand still.
- **A holder that returns** between the start of another instance's
  judgement (its clock mark) and its marker: see "Giving a job up"; the
  marker wins.
- **Whoever controls the bucket** making an epoch look lost by removing
  fresh marks. They can as well delete its jobs. By writing marks they can
  make a lost epoch look held, which keeps its jobs waiting.

Where it concludes nothing, and a format 3 job therefore stays unavailable
until storage deletes it: an epoch without any mark (the id in a forged
record; marks removed from the bucket; marks of a lost epoch that have
reached the bucket's deletion age, 45 days after the loss); an epoch with
more marks than one judgement reads; an instance whose own writes or
listings fail.

**Three tasks, each on its own.** None waits for another, for the workers'
scans, for a free worker or for the Pool's state.

*Marks.* Every five minutes the instance writes its marks. The writes come
first and depend on nothing else, so that slow work elsewhere cannot cost
an instance its permission. After them it lists the marks of the epochs it
holds (this is where it sees other instances' marks) and removes marks
that are more than a day old, of those epochs and clock marks, at most 100
at a time, each at the generation listed.

*Looking for jobs.* A run lasts at most four minutes and starts again
five minutes after the last one began. It walks the two active prefixes in
name order from the record where it stopped, and from the beginning again
after the end. A record it has not seen at its present generation is read
(it remembers the epoch and the schema of the 10,000 records it met most
recently; one it has forgotten is read again). For a format 3 record with
a schema it knows and an epoch its keyring does not hold, it takes the
epoch's judgement: one made in the last five minutes, or a new one. If the
epoch is lost, the job is given up. A run makes at most 16 new judgements;
when they are used up it stops at that record and goes on from it next
time. So records are taken strictly in order: an epoch id planted in a
forged record costs one judgement and delays what comes after it, and
cannot push another job out of its turn. The judgement that is made once
more before a job's marker is written ("Giving a job up") is a new one and
one of the 16, so one instance's run gives up at most 16 jobs. A job whose
marker another instance has written already needs no judgement before a
marker, so the instances share that work; its epoch's judgement comes
first as for any record, and costs one of the 16 when none is kept and
nobody is making one. A judgement that is kept, or that another caller is
making, costs a run nothing, also when the run has none of its own left.

*Markers.* The same kind of run over `lost/`: in name order from where it
stopped, at most four minutes. It takes up markers that are not closed,
and remembers the 10,000 it most recently saw closed.

A judgement is kept for five minutes, at most 1024 of them; one that was
forgotten is made again. A read that meets an epoch without a judgement
makes one, so a reader does not wait for a task.

A restart starts the three from the beginning. With many jobs, or forged
records and markers in the way, a job's turn comes later; there is no
fixed time by which a given job is reached. Marks grow with the instances
that held an epoch in the last day while somebody holds it, and stop
growing when nobody does.

## Giving a job up

This applies to a format 3 job whose `schema` the instance knows, on an
instance that judges the job's epoch lost. It opens nothing. Everything it
acts on comes from the object's name, which has to be a record's name with
a well-formed batch id; the id inside the record has to be the same.

**The marker is the decision.** `lost/<batch id>.json`, beside `active/`
and `jobs/`, written create-only: the batch id, the epoch, the owner's key
hash as the record gives it, the phase and the time. Once it exists the
job is given up for good, whatever happens afterwards:

- a read of that job answers `410 sealing_key_lost` to a caller whose key
  hash is the marker's, and `404` to anyone else, before it looks at any
  record. Nothing from the record is returned, because nothing in it can
  be checked any more;
- no instance works on the job. A job that is being worked on is **clear**
  for 90 seconds from the moment the instance began a look that found no
  marker, on the clock that keeps running while the instance is
  suspended. A worker looks when it claims a format 3 job and then with
  every renewal of its lease on it (every 40 seconds today), which
  normally keeps the job clear. Every act that sends something out for
  the job asks whether it is clear at that moment, the same acts and in
  the same places as for the permission: each item, each request to a
  provider or the control plane, retries inside helpers, the renewal of a
  Pool grant, each write. A job that is not clear sends nothing, also
  while a new look is still on its way. So no new send for the job is
  decided later than 90 seconds after the last look that began before the
  marker was written, whatever else the instance is doing ("A holder stops
  itself" says what remains of a send after its decision). What a provider
  has already accepted runs on there;
- a read looks for the marker before it starts, with a look that is at
  most five minutes old. So reads can still start for up to five minutes
  after a marker is written, and a read that has started runs to its end:
  the answers are real. From the first look that sees the marker, reads
  are refused. A look counts by the moment it began: one that is more
  than five minutes old when its answer is there is no look, and the read
  does not start;
- the records and artifacts are left where they are, for the bucket's
  deletion age.

An instance remembers the markers it has seen, apart from the looks it
keeps for other jobs: for as long as it runs, and for the 100,000 jobs
whose marker it saw or was asked about most recently. For a job in that
memory the instance refuses reads and is not clear, for every worker of
the instance and from the moment any of its looks saw the marker,
whatever a later look finds and whatever answer of an earlier look
arrives afterwards. Of two looks that saw no marker, the one that began
later counts, whichever is answered first. This memory is more than the
store gives. A marker that is taken out of the store, which only someone
who can write the bucket can do, is unknown to an instance that never saw
it or no longer remembers it.

That includes a holder that comes back. If an instance that holds the
epoch returns after the judgement began and before the marker, it can
claim the job and start sends for it for up to 90 seconds after the
marker; the marker still wins, and that work, and what it charged, is
wasted. A finished record that lands after the marker changes nothing
either.

The steps, each of which any instance can take or repeat. An instance
that takes a marker up takes the batch id from the marker's name, which
has to be well formed, and nothing else from the marker but the owner
hash:

| State found | Step | Then |
| --- | --- | --- |
| an active job, its epoch judged lost, no marker | judge the epoch once more; write the marker with phase `marked` (create-only) | if the write says the marker exists: read it and go on from what it says. If it gives no answer: write it again; nothing is released until a write or a read shows the marker |
| a finished job read by its owner, its epoch judged lost, no marker | write the marker with phase `closed` (create-only) | answer `410` once the marker is known to exist; a marker that was already there stays as it is |
| a marker that does not parse | nothing: it authorizes no release | a read of that job answers `500 batch_state_invalid` |
| a marker at `marked` | release what can be released without the key (below); then rewrite the marker to `closed` at the generation read | if that generation is gone, another instance wrote: read again and stop if it is `closed` |
| a marker at `marked` that is more than 24 hours old | rewrite it to `closed`, saying what was not released | one line at error level |
| a marker at `closed` | nothing | |

What is released, from the name alone:

- A Pool job: the order whose id is in the batch id is cancelled, with the
  marker's owner hash; the control plane refuses a hash that does not own
  the order. The call can be repeated.
- A managed job that has a provider-native state object (the name is
  visible): at each provider on the compiled list, the job is looked up by
  its submission token, which derives from the batch id alone. If it is
  found, a cancel is sent and the files the lookup named are removed.
  Nothing waits for the provider to confirm the cancel, and files that the
  provider writes afterwards, or an upload that never became a job, are
  not found again: they are left to the expiry that was asked for when
  they were uploaded. A lookup that fails or
  reaches its page limit is not "not found"; it is tried again while the
  marker is at `marked`. Stored provider ids, addresses and file ids are
  never used.

The instance whose write closes a marker, or creates it closed, logs one
line at error level, `batch.key_lost`: the batch id, the epoch, the kind,
what was released and what was not. Never a record's content. The line is
a help, not the record: an instance can stop between the write and the
line. What is stored in the marker is what counts.

**Money.** The steps stop and release; none charges, settles or refunds,
and none uses an amount, a grant or an authorization from the record. What
that leaves, each of it named in the internal `batch.key_lost` line:

That line never leaves a production instance. How a person learns what
needs settlement must be resolved before `held`; the rollout plan's
reporting constraints apply.

| What | What happens by itself |
| --- | --- |
| Items that were charged and whose answers can no longer be opened (a finished job, or the finished part of an active one) | Nothing. Not refunded automatically |
| An item that was charged and not yet stored when the key went, or that a returning holder ran after the marker | Nothing. Today the job would ask for the first again without a second charge; that is no longer possible |
| A Pool order's hold | Released by the cancel |
| A Pool grant that was on offer | Lapses at the control plane, as after any cancel |
| A Pool grant that was claimed, with work done under it | Ends with its lease. The gateway cannot send its settlement, so the provider's work stays unpaid until it is settled by hand |
| A provider-native job's authorizations | Never settled or refunded by this path. They end when the control plane ends an authorization that nobody settled. That this happens, and after how long, has to be confirmed at the control plane before `held` is turned on |
| A provider-native job at the provider | Cancelled and its known files removed if the lookup finds it; otherwise it runs to its end there, at the operator's cost, and its files stay with the provider |

Whoever can write the bucket can write a marker, or a record that leads to
one. Because every target comes from the name, they reach only the job
stored under that name, which they could have deleted.

## Shadow

`shadow` answers a narrower question than `held` asks: for the operations
it sees, did the epoch do what the cloud key did, on fresh boots of a
released image under load? A job created in `shadow` is a format 2 job. Beside
it, in this order at create:

1. The instance picks a usable epoch as `held` would. Without one the job
   gets no side fields; its record says so (below).
2. The manifest, exactly as format 3 has it, is written before the input.
   If that write fails, the job gets no side fields either.
3. The input and every later artifact carry a field that today's reader
   ignores, `"side":{"epoch":"..","wrapped_dek":".."}`: the same data key
   wrapped under the epoch with format 3's binding.
4. The record carries `"side":{"epoch":"..","schema":1,"manifest":"..",
   "mac":".."}` as its **last** field. The MAC is over the object's name,
   the manifest hash and the record's bytes without the field (Appendix B).
   Because the field is last, "without the field" is the stored bytes up
   to it plus the closing brace, so no image has to encode a record again
   to check one. Wherever today's code copies a record to another name, as
   it does for a finished Pool record, the field is made anew for that
   name.

An instance that cannot make a side field for a `shadow` job writes a note
in its place, `"side":{"none":".."}`, with `no_epoch`, `no_manifest` or
`not_usable`. So where every image writes in `shadow`, every record and
artifact of a job created in `shadow` carries the field, real or a note.
A field that is simply missing was dropped by an image that writes as
today (at `off`, or older; below), or removed.

`no_manifest` also stands for a manifest the instance could not read: the
read failed, or did not answer within five seconds, the bound on each
storage call `shadow` makes of its own (the manifest's write at create,
its reads at load). The job keeps its epoch, which its manifest names,
and its later writes carry real fields again once a read of the manifest
succeeds. While a release turns `shadow` on, images that still write as
today (at `off`, or older) work on jobs created in `shadow`. Their
rewrites, and the artifacts they write, carry no field (`side_missing`);
their copy of a finished Pool record that a `shadow` image left under its
active name keeps the field made for that name (`side_failed`). Those
objects stay until a `shadow` image rewrites them or the bucket deletes
them, and any `shadow` boot that reads or scans one counts it. The
qualifying run in the production fleet follows an earlier release in
`shadow`, so no such image runs during it; its boots still serve customer
reads and scan the shared prefixes and can meet such an object, which
fails the run (`sealed-batches-rollout.md`, 2b). Opening the run well
after the release that turned `shadow` on, once the jobs of that window
have ended and been read, makes that unlikely. A run that meets one
fails like any other, and the fact takes the same route: its cause is
found or recorded as unexplained.

A job created before `shadow`, or by an image at `off`, has no field
anywhere and no manifest. The checks tell a `shadow` job by its record's
field, real or a note, or else by its `manifest.enc`. They pass a job with
neither over before they begin: it changes no count and no fact. Looking
for the manifest costs one storage read, and only for a job whose record
has no field. A writer adds no field or note to a job that has neither:
its rewrites, later artifacts and copies, a Pool job's copy to its
finished name included, stay as today's, so the checks pass it over for
its whole life.

An instance that may use the epoch checks what it finds beside a job it
reads or works on: the manifest opens and agrees with the record, the
epoch's wrap gives the same data key as the cloud's, the MAC verifies. No
result of these checks changes what the instance does. The marks are
written, permissions are computed and the three tasks run as in `held`,
and nothing is stopped and nothing is given up.

One line a minute, `batch.custody`, gives these counts since the last
line:

| Count | Meaning |
| --- | --- |
| `created` | creates in `shadow` |
| `no_epoch_at_create` | of those: no usable epoch. `held` would have answered `503` |
| `no_manifest_at_create` | of those: the manifest write failed. In `held`, the same create is answered with today's storage error |
| `side_ok`, one count for each of: create, read, claim, rewrite, finishing, recovery after a stop | a check beside a job that agreed, by the operation that made it |
| `side_none` | a note met or written, by its reason. `not_usable` is what `held` would have answered with a retry |
| `side_missing` | a record or artifact of a `shadow` job with no field at all |
| `side_failed` | a field is there and does not check: a defect, or an object that was changed. A field whose `schema` this image does not know is counted apart and not checked |
| `self_stopped` | an operation on a `shadow` job while the keyring held the epoch and the instance had no permission |
| `would_give_up` | `shadow` jobs whose epoch was judged lost, each once per process. The search walks the two active prefixes only, so a job under its finished name is never counted |

These are internal counts, not visible production logs. The production
image fixes `tee.launch_policy.log_redirect=never`
(`enclave-go/Dockerfile.enclave.gcp.multi`, launch labels;
`tools/write-trust-artifacts.py`, `trust_html`). The reporting design
below must be built and reviewed before `shadow` begins. Outside route
and bucket checks alone cannot establish the conditions below.

### What shadow reports

The channel reports a fixed set of facts for one process lifetime, called
a boot here. Each fact starts at no and can become yes once. It then
stays yes until that boot ends. No count, per-job entry or event stream
leaves the process. A restart makes a new
boot; it cannot erase the old boot from the collector's record.

Every boot in `shadow` reports, in production as in a load run. Stage 2b
ends on one qualifying load run: the facts of its fresh boots decide it.
There is no multi-day production window. Production facts outside a run
are watched for diagnosis and do not gate 2b; a disqualifying one is
investigated before `held` ("Conditions for held").

**Owner decisions C1 and C2.** Both were accepted on 2026-12-12 under the
owner's delegation. They apply to each boot in production and in load runs.

- **C1. The create rule follows the order of events within each boot.**
  `no_epoch_at_create` disqualifies only after that boot was ready, as
  defined below. Before readiness it is allowed. `no_manifest_at_create`
  remains an internal, non-gating storage failure: in `held`, the same
  create is answered with today's storage error. It is not exported. A
  ratio can improve with later creates; fixed monotonic facts cannot
  recover it for arbitrary intervals. C1 gives up the ratio's bound on
  startup exceptions and manifest-write failures. It also removes its
  small allowance for epoch failures after readiness.
  Systematic manifest-write failure cannot supply
  `ok[create,kind]`: no create would succeed with side fields. The
  coverage rule still requires that success for each kind, from the
  qualifying run's fresh boots.
- **C2. The same ordering replaces "first minutes".** A
  `side_none` observation with `not_usable`, whether met or written,
  disqualifies only after that boot was ready. Before readiness it is
  allowed, in production and qualifying load runs. This gives up any
  elapsed-time limit on startup and any grace after first readiness.
  A later loss of usability never restores the allowance. Readiness for
  one create does not mean every later job's deadline will fit an epoch;
  such later failures still disqualify. Import, create usability and
  offering keep their existing meanings.

**Readiness stays inside the process.** Set local `ready` in the shadow
create epoch-selection path, immediately when it first finds an epoch
usable for that create under every condition in "Choosing the epoch",
before returning that selection or attempting the manifest write. This
includes the create's deadline bound. It does not wait for a successful
manifest write, side check or create response. Import alone, a health
probe and a sealing offer do not set it. Once set, it never clears, even
if all epochs later become unusable. "After ready" means the readiness
update precedes the observation in the atomic ordering described below,
within this same boot. There is no startup count, timer or event time.

No operator flag selects a weaker rule. A C1 or C2 failure fails the
qualifying run, just like the other zero conditions. Its cause takes the
route in "Conditions for held".

The reporting set has 25 facts before closure. Twelve cells are the
ordered product of operations (create, read, claim, rewrite,
finishing, recovery after a stop) and kinds (managed, Pool). There is no
image field in a fact; the verifier gets the digest from attestation.

| Fact | Exactly what sets it to yes |
| --- | --- |
| `seen[operation,kind]` (12) | Entering that operation's shadow check, including a check that will find a note, a missing field or an unknown schema. For create, entering the shadow create attempt that the internal `created` counter counts. Set before its result is known. The operation and kind are fixed call-site enums, never parsed from customer text. |
| `ok[operation,kind]` (12) | The same event that increments `side_ok` for that cell. Set its `seen` bit in the same atomic update. A skipped check never sets `ok`. |
| `disqualified` (1) | Any event that increments `side_failed`, `side_missing`, `self_stopped` or `would_give_up`. After this boot sets `ready`, also `no_epoch_at_create` (C1) or a `side_none` observation with `not_usable`, met or written (C2). Any one of these events prevents qualification. |

`side_none` with `no_epoch` or `no_manifest` uses the corresponding create
rule when written at create. Meeting such a note later sets `seen`
and no `ok`, but adds no new zero requirement. Unknown schemas remain
counted apart internally as today; they set `seen`, not `ok`, and do not
silently become `side_failed`. `created` needs no separate fact: its
existence is the OR of the two create `seen` bits. Separate bad-reason
bits would not change a run's decision. They would aid the diagnosis of a
production fact, which now gates `held` ("Conditions for held"), but they
are still omitted: the format stays at 26 facts, and a fact whose cause
cannot be found has its own way forward there.
The two bits per cell distinguish unexercised, exercised without success,
and exercised with success. An absent success alone cannot tell a cell
that was never exercised from a check that never succeeded; the
difference guides diagnosis.

One more monotonic fact, `closed`, proves completeness at orderly exit.
Only the process lifecycle code sets it, after admission of batch work
has ended, every batch request and background worker has joined, and all
shadow observations have been recorded. There can be no later fact update
or batch work in that boot. A custody drain flag, a health change, an empty
queue, or an upload finishing is not this proof. If shutdown cannot reach
that state, it must leave `closed` at no. It may leave unfinished stored
jobs for another instance to recover. This makes 26 exported facts in all:
24 coverage bits, `disqualified` and `closed`. Neither local `ready` nor
`no_manifest_at_create` is exported.

**Identity and privacy.** The fact payload contains no identifiers. The
authentication envelope necessarily contains the boot id, identity public
key, peer card and attestation. The token binds that card to a cloud
project, VM id, zone and image digest. The token retains its issuer key
reference as needed to verify it. These are infrastructure evidence,
not job, batch, workspace, customer key or request identifiers. Literal
prohibition of *all* identifiers on the channel is incompatible with
proving which boot reported.

**Owner decision P1.** Accepted on 2026-12-12 under the owner's delegation.
Permit this authentication evidence, infrastructure inventory and the
following timing disclosure in restricted records.
Each boot is linkable across its objects, names and publication metadata.
Periodic samples bound when each fact first became yes: first exercise
and first success of each cell, or failure recorded by `disqualified`.
Hour marks, orderly closure at a non-hour minute, boot start and the
lifecycle record together can narrow a first exercise, first success or
failure to less than an hour, down to a short boot's lifetime, with
Appendix B's clock margins and the lifecycle source's uncertainty. Closure
also discloses shutdown timing. Missing samples can widen the interval
between periodic samples; boot and closure bounds can still narrow it.
These facts disclose existence and timing, never a count, a job or a
customer. Keep the fact payload identifier-free and the raw records
private. This narrows the reporting constraint, not an end condition.

Changing this disclosure requires review. A coarser compiled cadence
widens intervals between periodic samples, gives fewer datable coverage
witnesses and increases the wait for after-end samples. It does not remove
the finer bounds from boot start, closure and lifecycle evidence.
Interval-only facts require a new design to date coverage to fixed
intervals without retaining transition history;
they cannot supply this design's in-run first-yes proofs.
Both still need evidence after the end for surviving boots and closed
facts for ended boots. Neither closes an abrupt-exit tail. Coverage
requires evidence that the operation occurred.

**One channel: signed objects.** Use the identity key and Appendix B's
snapshot label. `enclave-go/internal/custody/identity.go`, `NewIdentity`,
`Binding` and `Card`, define the boot and attested card. Shadow reporting
adds no instance route or caller-requested answer.

Each snapshot is a new object in a separate reporting bucket whose name
is a compiled constant. Appendix B names each periodic object by boot and
hour mark, with one separate closed object per boot. All writes are
create-only. The compiled cadence is every hour on the hour in UTC,
whether or not facts changed, plus a best-effort `closed` write at orderly
exit. Hour marks bound timing between periodic samples, subject to clock
margins. Boot start, closure and lifecycle evidence can give finer bounds
under P1. Hourly samples write less than a five-minute cadence; a load
run therefore lasts several hours, to collect dated samples inside it.
There is no startup, bit-change or catch-up write.
Load-run boundaries begin and end on UTC hour
marks. A failed or missed tick waits for the next hour. The collector can
still read every five minutes; reads do not trigger instance snapshots.

The signed sample time and attestation establish a sample's age; an object
generation does not. Objects can outlive their boot. Creation permission
alone is not evidence of origin. Another writer in the pool can place
bytes under an unused name, including an old valid snapshot. It cannot
change bits, time, boot or card without invalidating the signature. The
collector checks the name against the signed fields, archives every
collected sample and takes the OR of verified facts. It never replaces a
yes with a later no. Qualification rests on these signed objects, the
independent lifecycle record and the protected archive, under the same gap
rule. They cannot close an unreported tail.

Before collection, the infrastructure owner must provision the reporting
bucket separately from both the batch bucket and the collector archive.
Grant `roles/storage.objectCreator` on this bucket to the gateway workload
identity pool as one pool-wide principal set. That single grant is enough:
every accepted report has its own verified signature and attestation,
including the accepted image digest and matching boot lifecycle. No
per-image reporting grant is required at release. This grant permits only
object creation for the workload: no list, object-body or metadata get,
overwrite or delete. Remove any inherited or other grant that adds those
permissions. Public, customer and unrelated identities have no access.
Only the collector, release and review roles may list objects and read
their bodies and metadata. Lock retention for at least 45 days and use
owner-managed holds through the `held` decision if later. Nobody may delete
or overwrite a retained object before that period ends.

The batch bucket still needs workload listing and its existing batch
access. `tools/reconcile-gcp-batch-image-access.sh` grants
`roles/storage.objectAdmin` there, and `tools/prune_batch_image_access.py`
prunes it; that bucket grant cannot reach the reporting bucket. Release
maintainers must make both tools and their tests preserve this separation.
Check the reporting bucket's pool grant and effective permissions before
collection and after each release reconciliation, including grant and
prune. Demonstrate allowed workload
creation and refused workload list, body get, metadata get, overwrite and
delete. An unrelated identity outside those grants must be refused all
six operations, including creation. Demonstrate allowed list, body and metadata reads for
the collector, release and review roles, and refused overwrite and delete
of retained objects by every role. Test the archive's separate policy too.
If these controls cannot be enforced, stage 2b stays blocked.

Use create-if-absent with `ifGenerationMatch=0` for every snapshot.
Existing `enclave-go/internal/custody/gcsdrop/gcsdrop.go`, `Store.Create`,
is create-only. Use a separate reporting client with the compiled bucket
and strict Appendix B name validation. Preserve the fixed API host, no
redirects and the existing 15-second request cap. No replacement method,
object read or delete is needed. Only the reporter's own boot paths are
writable by its code; pool-wide IAM does not enforce that separation.
A name conflict or uncertain write response is a failed attempt. Do not
retry or overwrite it; the next fixed tick uses a new name. The collector
may recover a valid object whose write response was lost. Shared creation
can cause conflicts or fill collection bounds, but cannot make missing
evidence pass. The gap rule is unchanged: any unreported required interval
fails the whole run, even with retained earlier objects.

**Every boot, including ones no collection saw.** Start a restricted lifecycle
ledger before the qualifying run. Take a full Compute instance and MIG inventory,
then continuously retain the candidate source: Google Cloud Audit Logs
Admin Activity and System Event records for Compute instances, covering
creation, start, reset, stop, deletion, repair and automatic replacement.
Include all gateway templates and service-account instances, in all
regions, including pending regions and instances outside expected MIGs.
Reconcile full inventories at each collection and at run close. Use
numeric VM identity, not a reused name. `tools/gcp_enclave_inventory.py`,
`compare` and `validate_inventories`, check the main and pending MIG lists;
they do not enumerate historical instances. The `build-and-release` job
in `.github/workflows/deploy-enclave-gcp.yml` lists currently RUNNING
templates. Neither is evidence that a short-lived VM never existed.

The ledger joins VM intervals to verified boot cards. Every process restart
needs a new card and a separately accounted interval, even on the same VM.
Before 2b, the infrastructure piece must demonstrate that its provider
lifecycle evidence covers workload restarts as well as VM replacement, or
prove from the measured launcher policy that a process cannot restart
without a recorded VM lifecycle boundary. A Compute listing alone cannot
prove this. For a run's participating boots (below), an unexplained new
card, a restart interval with no card, an unknown image, or a VM that ran
and left no facts is a gap. Conservatively count as participating a VM
that may have run a participating boot, even if it never became healthy.
Under L1 this includes any gateway VM that may have been alive at any
time from the harness's first create request to the run's end.
A boot of an earlier digest that was
deleted before the harness's first create request, and a boot that starts
after the run's end, are recorded in the ledger and need no closure for
the run. Their facts remain evaluated as production facts ("Conditions
for held").

Read lifecycle records through authenticated provider APIs, retaining the
query scope and pagination evidence. Do not accept a supplied instance list
as a substitute. Retain source records in an archive the workload and
batch-bucket writers cannot edit or delete. Save the export configuration,
reconciliations and delivery checkpoints too. A log query with no results is not a completeness
certificate. Before closing a run, require the lifecycle source's
reviewed delivery/completeness contract through the run's end and
post-window closure (keeping external ledger coverage over earlier
retained boots) and all pages of the queries. A quiet interval or an arbitrary wait is not such a contract.
Delivery, source retention sufficient to recover delayed exports, archive
retention for the required lifetime, completeness and process restart
coverage are open infrastructure prerequisites. The infrastructure owner
must demonstrate them before the qualifying run; the current repository
does not provide that evidence. If the source cannot establish them, the
run stays incomplete. Do not assume
an audit feed is perfect merely because it is called an audit feed.

Under [the load-test design](sealed-batches-load-test.md), every gateway
boot in the production project alive at any time from the harness's first
create request, accepted or not, to the run's end participates. The lifecycle
ledger, allowing for its own uncertainty and the driver's clock margin,
must show that the last boot of any other digest was deleted before that
request. For a participating boot alive at the run's end, require a
verified snapshot taken after that end. Its monotonic facts cover the
whole preceding interval. For one that ends inside the run, require a
verified `closed=yes` snapshot for that same boot. A last open
sample followed by a cloud deletion event is insufficient: work could have
happened between them. The same rule applies to autoscaler removals and
failures. No final answer means a gap, even if an earlier sample was all
no. **A gap fails the entire run, not just that boot's coverage.** A new
run, with new boots, follows the gap and any cause needing repair. Abrupt
loss can therefore prevent qualification. Durable asynchronous reporting cannot promise otherwise
without making work wait for an external record, which this design forbids.

**The collector and its record.** Add a tool
`tools/collect-shadow-facts.py` with collection and offline decision modes,
and a dedicated `.github/workflows/collect-shadow-facts-gcp.yml`, every
five minutes, one run at a time without cancelling a running collection.
Stage 1b's reports and stage 1c's pre-deletion gate call the same tool and
archive results. The gate's last open snapshot is useful but cannot replace
closure. Keep this work in its own job; no extra wait is charged to batch
requests or custody transfer. The scheduler is not a completeness source.
A delayed run may recover from objects; missing evidence remains a gap.

Each collection has a four-minute deadline, at most 16 concurrent calls,
a ten-second object-read timeout, a 96 KiB snapshot cap, and no read retry.
Bound inventory and object listing to 100 pages of 1,000 entries each. Reaching a
limit without exhausting the source records an incomplete collection; do
not silently truncate or choose a subset. The reviewed fleet sizing must
fit these bounds. Retain the archive for at least 45 days and through the
`held` decision, whichever is later. Infrastructure identifiers and tokens
stay access-controlled; public output is only the decision and fixed
reason codes, not raw samples or a fleet activity summary.

A run record contains its UTC hour boundaries, collector source and
schema version, decisions C1, C2, C3, P1 and L1–L9, the exact digest, release
record, lifecycle evidence and its reconciliation, each raw signed snapshot
and receipt time, each bucket object's name and generation,
verification result and verifier policy/key material, and a row for every
VM interval and boot. Keep conflicting or refused evidence as well. Sign
the archive index with the collector workflow identity and hash its files.
A later reviewer can repeat verification at the recorded first-receipt
time without treating a token that has since expired as fresh today.

Verify tokens with `enclave-go/internal/custody/cstoken/cstoken.go`,
`Verifier.Verify`, and the claim rules in `cstoken/claims.go`, `readClaims`.
Require the peer audience, the card binding nonce, production policy,
nonempty zone, matching VM interval, and, for a run, its exact digest.
Do not use the unsigned self-read helpers. Verify the snapshot signature.
At first collection the token must be valid then; a newly found object
with an expired token is missing evidence.
Archive the token and issuer verification material at collection time.
Reject a path/card mismatch or changed public keys for the same boot.
A newer signed sample cannot clear an older bit. Arrival order is not
sample order: an older subset can be retained as old evidence, never as
the latest state. Incomparable bit sets conflict even within one minute.
Token refresh may change only the token in a card, with the same binding.
Unresolved signed conflicts fail the run. A signature authenticates a
sample, not the inventory or the collector's clock.

The offline decision is mechanical:

1. Require the approved rules, a complete lifecycle ledger covering
   earlier retained boots through the run and post-window closure, only
   shadow-capable images anywhere during the run, and closure of every
   participating boot as above. Apply L1's opening-rollout and fresh-boot
   rules (`sealed-batches-load-test.md`, L1): prior `shadow` digest boots
   may overlap only before the first create attempt, verified deleted by
   full inventory and the lifecycle ledger (allowing for uncertainty and
   the driver's clock margin), and every participating boot must be a
   fresh boot of the exact digest started wholly inside the run.
   Earlier-digest boots' facts remain evaluated as production facts
   ("Conditions for held"). Verify
   step 2 tests and store acceptance from their separate records. Never
   infer these from facts.
2. OR `disqualified` over all required samples of the participating
   boots. Any yes fails. Use full-boot facts conservatively: a failure
   after the run's end but before the closing sample rejects it too.
   There is no reset route; a later run needs new boots in any case. A
   failure discovered later invalidates a previously provisional pass of
   the run whose covered interval includes it.
   Readiness never clears this bit. Allowed observations before readiness
   do not set it retroactively. Readiness is local and is not a per-boot
   pass condition. Manifest-write failure is internal and non-gating.
   Neither is exported; still require the create success coverage below.
3. Each of the twelve cells needs a dated witness from a participating
   boot: an in-run sample with `seen=yes` and `ok=yes`. The boot's
   lifecycle began in the run, so its facts started at no inside it.
   Samples used to date coverage must lie wholly within the run, accounting
   for the clock margin in Appendix B. A yes first sampled after the end
   earns no coverage. Evidence that cannot date a success earns no
   coverage, even if it may be real.
4. Require the harness's record of the same run (below), and record each
   cell's boot and witness sample. Facts from production boots outside the
   run play no part in this decision; a disqualifying one is investigated
   before `held` ("Conditions for held").

The deployment, provider, driver, forced procedures and implementation pieces
are specified in [the stage 2b load-test design](sealed-batches-load-test.md).
The load run uses the signatures, boot accounting, closure, zero and
witness-dating rules above, applied to its recorded hour-aligned
boundaries. Complete setup before the run begins. Every participating
boot must start within those boundaries, including recovery boots; its
lifecycle evidence must place its start wholly inside the run. A reused
boot is not eligible, and its earlier yes counts for nothing. Each of the
twelve cells needs a dated witness that its facts became yes inside the
run: an in-run `seen=yes` and `ok=yes` sample from that fresh boot, with
the full sample interval inside the run under Appendix B's clock margin. A
final yes after the run ends does not date a success within it. Archive
each cell's boot, lifecycle start, signed witness, sample interval and
verification result. Plan enough hour marks to collect those witnesses
before the end and after-end samples for survivors. Keep the same gap rule.

The load-run record also keeps the harness's private evidence required by
stage 2b: exact production digest, stand-in provider, real store, sizing
target and unit,
held duration of at least an hour, synthetic job/request totals, and the
forced cases and their results. These totals come from the harness's own
synthetic schedule, never from instance reporting or customer work. The
image bytes must be unchanged. Bind all participating boot cards to the
run; a differently built test image supplies no coverage. A deployment in
another project uses a separately pinned verifier policy for its project
and service account, with the same production image and Confidential
Space checks; it cannot qualify a run. The stand-in provider must be
reachable through the exact image's supported harness path, with no new
operator input to the reporter. If that path is unavailable, the load test
is blocked, not replaced by a different digest.

**Owner decision C3.** Accepted on 2026-12-12 under the owner's delegation.
For the qualifying run, stop an instance in an orderly way during a stored
job. Join its local work without completing that job, capture its signed
`closed` facts, then prove recovery on another instance. Rehearse abrupt
loss separately. Show recovery and require the collector to refuse the
gap. That rehearsal supplies no coverage. Its unreported tail cannot
establish zero internal failures.

**The instance code.** Put the 26 exported facts, local readiness and fixed
enums in a new `enclave-go/internal/shadowfacts` package. `internal/batch`
calls its typed observation methods; it still imports no custody package.
Keep the facts and local readiness in one `atomic.Uint64`; a snapshot is
one atomic load masked to the 26 exported bits. Keep local `ready` outside
the wire word, for example at bit 32. Unconditional updates use atomic OR.
For either readiness-dependent observation, use a compare-and-swap loop on that same word. Read `ready` from the expected
word and add `disqualified` only if it is yes; preserve every existing bit.
Retry on a changed word. The successful comparison orders the observation
against readiness, even when no bit needs adding. Never read readiness
separately and later OR a decision based on that stale read. Set `ready`
at the epoch-selection point above. In each outcome branch, update its
fact before the corresponding internal counter and before returning.
Never defer the observation or hand it to another goroutine. There is no
queue that can drop facts. There is no input string, allocation,
clock read, signing, token mint, storage call or reporting mutex on a batch
request path. A missing observation hook is a correctness defect.

Wire lifecycle and publisher in `cmd/enclave/sealed_custody*.go`
and `internal/custody/manager`. Add a typed snapshot signer in
`internal/custody`, not a public arbitrary-byte signing method. Keep the
private key inside `Identity`. Pin one identity for the entire process,
before any batch work; keep accumulating facts even before attestation is
ready. Today `manager/manager.go`, `runStartAttempt`, creates a new identity
on each startup attempt. The code piece must move that lifetime out of
those retries; neither retry nor token refresh may reset facts or boot id.
Failure to create an identity must not delay serving for reporting: record
no evidence, and let the collector reject that boot's interval.

One background worker snapshots and publishes on the compiled UTC hour
marks. It reuses the current peer token through an immutable published
card. Respect the existing custody mint budget. A missing or expired card
means no sample at that tick; there is no caller-facing answer. Use an
independent storage client and token-source gate so a stalled report does
not hold custody or batch locks. Every write creates a new object with
`ifGenerationMatch=0`; the publisher needs no object read or prior
generation. Keep one pending snapshot, no event queue and no unbounded
retries. No new environment, metadata, config
or operator-selected destination, cadence, fields or thresholds.

On normal shutdown, build the final snapshot only after `closed` can be
set. A best-effort upload may use the remaining existing shutdown budget;
reporting never extends it or delays termination. The current shutdown in
`enclave-go/cmd/enclave/main.go`, `main`, is not itself a proof that all
batch workers have joined. The code piece must establish that join before
signing closure. Do not emit closed merely on receiving the signal.

**Review and tests for the code piece.** These are acceptance checks:

- Enumerate all observation call sites. Each takes only fixed enums and
  booleans. Test each count outcome against its exact bit, every operation
  and both kinds, concurrency, startup retries, and no yes-to-no change.
  Check both allowed outcomes before readiness, both disqualifying outcomes
  after it, later loss of usability, and concurrent readiness and outcome
  updates. A usable selection sets readiness even if its manifest write
  fails. Manifest-write failure sets only the usual exercise bit in the
  export, never `ok` or `disqualified` by itself. Neither readiness nor
  manifest-write failure has an exported bit. Systematic failure
  must leave create success coverage missing. No retry resets readiness.
- Assert the complete wire field allowlist and exact bytes in Appendix B.
  No counts, ratios, totals, rates, sizes, error text, dynamic labels, job,
  batch, workspace, epoch, customer or sealing key, or service request id
  may occur, including in object names and headers. No
  epoch inventory, key hash or customer-derived fingerprint is exported.
  Only the listed identity evidence is an identifier exception under P1.
- Vary model, endpoint, owner, prompts, responses, stored content and
  customer fields while holding the fixed check outcomes and their order
  constant, including usable epoch selection. The
  fact bytes must be identical. No content bytes, hashes, lengths or
  derived labels reach the reporter. The required outcome booleans are
  the entire allowed information flow from a check.
- Vary observation times while keeping the same final facts, boot identity,
  lifecycle, card and shutdown time. Nothing may change except the disclosed
  hour marks at which facts first appear as yes and the signatures covering
  them. Moves within the same sampled hour produce identical snapshots;
  moves across marks change only that fact's position in the hourly
  sequence. Include exercise, success and disqualification. Vary local
  readiness and manifest-write failure while holding the exported outcomes
  fixed; neither may add a field or bit to the wire.
- Test a non-hour closure: an open no at 12:00 and closed yes at 12:05
  bound the first exercise, success or disqualifying failure to
  11:55–12:11 with Appendix B's margins. Test a short-lived boot that
  starts and closes between hour marks. Its first yes can be bounded by
  that boot's lifetime and the lifecycle and sample clock uncertainties.
  Check the combined inference from hour marks, boot start, closure and
  lifecycle evidence, including with a coarser periodic cadence. These
  cases must match the disclosure in P1.
- Repeated equal snapshots have equal size. Publication is on compiled UTC
  hour marks, independent of jobs, failures or bit changes, with only the
  closed write at exit. Test aligned run boundaries, missed ticks and
  no catch-up writes. Only closed samples may use a non-hour minute.
  Attestation retains its required issuer time fields, not copies of
  workload times. Test the reporting bucket and archive access policies
  before collection and after release grant and prune reconciliation.
  Include every allowed and refused operation listed above for the
  workload, unrelated identities and the collector, release and review
  roles. Verify batch grants cannot reach the reporting bucket.
- Check stale objects, missing objects, name conflicts, wrong VM, card,
  digest or binding, conflicting bits, invalid spelling, expired first-seen tokens, and
  truncated inventories. Each must withhold the affected decision.
- Rehearse a VM that starts and vanishes between collections, a restart on the
  same VM, an autoscaler removal, delayed lifecycle records, failure after
  the last open sample, and orderly closure with an unfinished job. The
  first five cannot pass without complete evidence; a saved open sample
  cannot substitute for closure. Test run boundaries and coverage that
  predates the run. A retained bad fact cannot be cleared by later
  objects.
- Reject a load run that reuses a boot whose `ok` became yes during setup
  or an earlier run, even if its final facts are yes and its outer operations
  succeed. Test fresh boots with facts dated inside the recorded run,
  recovery boots, samples straddling its boundaries and successes first
  witnessed after its end. Archive a dated witness for each of the twelve
  cells. In the production fleet, test that a boot of another digest alive
  between the first create request and the run's end fails the run, and
  that a boot that starts after the run's end does not participate.
- Stall signing, token refresh, the collector and storage. Batch serving
  and custody transfer must proceed. Prove shutdown cannot sign closed
  while any worker can still observe, and cannot resume work after closed.

### Conditions for held

`held` is turned on only when all of this is true. Apply the offline
decision in "What shadow reports" to the signed record, including the
lifecycle ledger, closure of every participating boot's interval and
the harness evidence for the same run. Missing evidence never satisfies
a condition.

- `shadow` is on in production, only shadow-capable images run anywhere
  during the run (`sealed-batches-load-test.md`, L1), no image without
  format 3 code runs anywhere, and a load run has passed
  (`sealed-batches-rollout.md`, stage 2b): fresh
  boots of an exact image digest running in production in `shadow`, on
  its batch paths, with a stand-in provider, at the sizing target, over
  the operations named for `side_ok` above, for managed and for Pool jobs.
  The run includes C3's orderly mid-job stop and recovery. The qualifying
  run below is the last one that passed. A disqualifying fact fails a
  run and takes the route of a production fact (below).
- `disqualified=no` in every required sample of every participating
  boot. This requires zero `side_failed`, `side_missing`, `self_stopped`
  and `would_give_up` throughout. Once a boot sets local `ready` when
  a create first finds a usable epoch, `no_epoch_at_create` (C1) and
  `side_none` with `not_usable`, met or written (C2), also disqualify.
  Both are allowed before that update. The ordering is atomic within
  each boot.
  Readiness never clears and is not itself required for a boot to pass.
  `no_manifest_at_create` stays internal and does not disqualify.
- the run's fresh boots counted `side_ok` for each combination of
  operation and job kind, including create for both kinds. All twelve
  need a dated `seen=yes` and `ok=yes` witness wholly inside the run.
- every disqualifying fact that a production boot in `shadow` reported
  outside a run, or that failed a run, has been investigated, and its
  cause found or recorded by the owner as unexplained. The evidence is one
  bit per boot, dated only by its samples, with no logs, so a cause may
  not be knowable. A cause is found when a reviewed record, kept with the
  archive, names what set the bit from outside evidence: bucket objects
  and their generations, holder marks, lifecycle and release records,
  custody reports, or a test that reproduces it. A fact needs a run when
  its cause is a defect or when it is recorded as unexplained. Production
  facts do not otherwise gate `held`;
- the release that turns `held` on ships the batch and custody code of
  the qualifying run, changed only in the storage switch's value. Every
  participating boot of that run started after the sample that first
  reported each fact that needs a run: the boot's lifecycle start
  interval, with the lifecycle source's uncertainty, lies wholly after
  that sample's interval under Appendix B's clock margin. For a defect,
  its digest carries the fix. That code is every file other than a `_test.go` file: under
  `enclave-go/internal/batch/`, `enclave-go/internal/custody/` and
  `enclave-go/internal/shadowfacts/`; in every other package of the module
  that these import, as `go list -deps` lists them with the image's build
  tags (`cloud_gcp`, `llm_multi`, and `pq_required` when the build sets
  it, as in `enclave-go/Dockerfile.enclave.gcp.multi`), at both commits
  compared; in `enclave-go/cmd/enclave/`, every file that imports
  `internal/batch` or `internal/custody`, every `batch*.go` and
  `sealed_*.go` file, and `main.go`; and in the whole sidecar module,
  `enclave-go/sidecar/`, with the local modules its `go.mod` replaces in
  (today `enclave-go/third_party/tinfoil-verifier/`). It also covers the
  gateway module's `go.mod` and `go.sum`, and the Go toolchain that builds
  the image (the builder stage of the same Dockerfile). The release record
  of every release in `shadow` keeps its comparison with the last passing
  run's release commit (`sealed-batches-rollout.md`, stage 2b, "The code
  `held` ships");
- independently of `shadow`, one real rotation of the epoch has happened
  in production, and afterwards every instance holds every epoch of the
  verified pre-rotation inventory and the new one(s) (outside evidence: the
  monitor's per-instance epochs, full ids, before and after);
- the tests of this step pass. They, and not `shadow`, show what `shadow`
  cannot: the strict reading of the envelope and of a format 3 artifact;
  the manifest as a precondition; rewrites of the envelope and the
  `schema` rule; a permission running out and stopping an instance; an
  artifact's binding to its name; markers and giving a job up; that no
  path leads from format 3 to the cloud key service; a job that lives 28
  days; an epoch that expires under a finished job; a lost epoch;
- the store's acceptance test has passed, and the bucket keeps objects for
  45 days;
- step 1's deploy gate and drain state are in force, since from here on a
  rollout that loses the epochs loses jobs;
- the release waits for the verified, unexpired transitional custody list
  on both trust hosts before its first replacement action, as required
  mode specifies;
- two things are confirmed at the control plane ("Money"): that it ends
  an authorization that nobody settled, and that it refuses to cancel an
  order for a key hash that does not own it.
- lost-key charge identification and settlement are resolved under stage
  2b's reporting constraints ("Money").

## Order of releases

1. **The code, with the storage switch off**, in an image that runs
   custody. From this image on, every image handles format 3. No job gets
   it yet.
2. **`shadow`**, in a later release. An older image may still run beside
   it: a `shadow` job is a format 2 job.
3. **`held`**, in a later release, when the conditions under "Shadow" are
   met and no image older than image 1 runs anywhere.
4. **The end of the cloud key.** When no format 2 job is left (none in
   either active prefix, and the last object of a finished one is older
   than the bucket's deletion age), an image without the code that reads
   formats 1 and 2 and calls the cloud key service is released, and the
   deploy stops granting the enclave that key. The count of days is not
   the test; the empty prefixes are.

What may run beside what:

- An image from before this code does not understand format 3: its workers
  pass such jobs over and its reads fail. From `held` on, a rollback goes
  no further back than image 1.
- A rollback target has to be able to receive the epochs: it runs custody
  and its image is in the custody list in force, which means it is rolled
  out through the release pipeline like any release. An image that cannot
  receive the epochs cannot work on format 3 jobs, and if it replaces
  every holder the epochs are lost (step 1, "Ways the key is lost").
- An image with the switch at `off` or `shadow` that works on a format 3
  job keeps it in format 3. The switch is about jobs an image creates.
- After the end of the cloud key, no image that can call the cloud key
  service may run, as a rollback target either. The withdrawn grant does
  not replace that rule: an administrator can grant the key again.

## What step 2 gives, and what it does not

It gives, for a job of format 3:

- No cloud key service can release the job's data keys. They are wrapped
  under an epoch that exists only inside attested gateway enclaves.
- Writing the bucket cannot change who owns that job, where it runs, or a
  Pool order's terms, and cannot make a record of it that an enclave
  holding the epoch accepts.

It does not give:

- **Sealing.** An unsealed batch is still read by the enclave that receives
  it, and its answers are not sealed to the customer ("What can be
  claimed").
- **Freshness.** An older record of the same job can be put back, with the
  results described under "The job record"; for a Pool job that includes
  work done and charged twice.
- **Less to see.** The record stays readable in the bucket as today:
  status, model, counts, times, totals and the owner's key hash, and now
  the epoch. Object names show counts and runs as today.
- **Until the end of the cloud key**, for as long as any image that can
  call that service may run: an operator with cloud administrator rights
  who can also write the bucket can put a job of their own making, in
  format 2, in the place of a real one or beside it, under any owner's key
  hash, which is visible in the bucket. The enclave then treats it as that
  owner's: it runs the requests in it, charges that owner for them, routes
  them as the forged job says, cancels what it says, and serves its
  answers to that owner. That is today's weakness, unchanged until then.
  They cannot read a real format 3 job. A sealed job's client checks each
  answer's signature (step 3), which shows a forged answer and does not
  undo forged work or charges.
- **Jobs of format 2** keep today's weaknesses for as long as they exist.

## What step 3 will need

Step 3 does not fit into format 3 as it stands, and is not meant to: the
manifest admits only `"sealed": false`, and every read of a format 3 job
opens the manifest under the epoch before anything else. Step 3 therefore:

- adds its own `schema` of the manifest and the record, which images of
  step 2 pass over; it ships its reader before its first writer and sets a
  new floor for rollbacks, as this step does;
- adds a branch for the finished answers of a sealed job that is taken
  before any check that needs the epoch: it is authorized by the create's
  header and encapsulation, which the caller supplies and which hash to the
  batch id, and it serves and deletes only objects whose names follow from
  that id;
- replaces today's fixed 24 hours for a managed job by a per-job deadline,
  and defines the hard end of work after it;
- makes the 7 days a rule of deletion with the customer's delete.

## Limits, answers and log lines

| Thing | Limit |
| --- | --- |
| Manifest plaintext | 16 KiB; `model` 1024 bytes, `endpoint` 256, each text among a Pool order's terms 128 |
| Record envelope as stored | 256 MiB, the store's limit for one object; the record inside at most 201,326,433 bytes beside a `schema` of up to four digits, 3 bytes fewer for each further group of up to four digits |
| Marker of a job given up | 4 KiB |
| Opened manifests kept in memory | 4096 |
| Holder marks | every 5 minutes |
| A permission | 30 minutes from sending an acknowledged mark write |
| A mark counts as another holder at create | under 30 minutes old, store's times |
| An epoch is lost | marks exist, none under 2 hours old, store's times |
| One judgement | 20 pages of 1000 marks, 2 minutes |
| Judgements | kept 5 minutes, 1024 remembered, 16 new ones per run of the task that looks for jobs |
| Looking for jobs, taking up markers | each run at most 4 minutes, in name order from where the last one stopped; 10,000 records and 10,000 closed markers remembered |
| A running job is clear to send | for 90 seconds from the start of a look that found no marker; looks at each claim and each lease renewal |
| A read looks for the marker | a look at most 5 minutes old, before it starts; reads can start for up to 5 minutes after a marker; the looks of 10,000 jobs are kept |
| Markers an instance has seen | remembered while it runs, for the 100,000 jobs whose marker it saw or was asked about most recently |
| Releases for one marker | tried for 24 hours |

| Case | Answer |
| --- | --- |
| Create in `held`, no usable epoch | `503 sealing_key_unavailable`, `Retry-After: 5` |
| Create in `held`, a text of the manifest too long or with a character a manifest cannot hold | `400` |
| Create, the record's write cannot be confirmed | `503` with the batch id in the message |
| Read or worker, the instance may not use the epoch now, epoch not judged lost | `503 sealing_key_unavailable`, `Retry-After: 30`; the worker passes over |
| Read, the instance has seen the job's marker (a look at most 5 minutes old) | `410 sealing_key_lost` to the owner the marker names, `404` to others |
| Read, a schema this image does not know | `503 batch_format_newer`, `Retry-After: 30` |
| Read, one of the first four checks fails, or the job's marker does not parse | `500 batch_state_invalid` |
| Read, caller is not the owner | `404`, as for an unknown batch |
| Storage fails | today's answers |

Log lines, none with a record's content, a key or a request:
`batch.custody` (the counts, once a minute), `batch.custody_invalid` (a
failed check: batch id, epoch, the check's number; at most one per job an
hour), `batch.key_lost` (a marker closed), `batch.key_lost_retry` (a
release failed and will be tried again; at most one per job an hour).

## Code layout

    enclave-go/internal/batch/format3/    the byte formats alone: the structures of Appendix B; the artifact, the manifest, the record envelope and the marker, each with its writer and its reader; and the holder mark's bytes. It imports the standard library only
    enclave-go/internal/batch/            everything that uses them: the side fields, holder marks, the loss rule, giving a job up; an interface for the held key
    enclave-go/cmd/enclave/               sealedStorageMode; the adapter from that interface to the keyring and the manager, in a sealed_custody*.go file

The store adapter gains what "the rule needs from the store" lists.
Storage formats add nothing to `internal/custody`. The separate reporting
piece in "What shadow reports" adds its typed signers, manager wiring and
bounded create-only reporting client there.

## Tests for step 2

- **Byte formats**: fixed vectors for a format 3 artifact, a manifest, a
  record envelope, a marker, the side fields, and each structure of
  Appendix B, first written by a second implementation made from the
  appendix alone. For each stored object: whatever bytes its reader
  accepts are the bytes its writer writes for what was read.
- **Off is today.** With the switch off, a job the image creates is stored
  byte for byte as today's code stores it; the existing fixtures of stored
  records and object names stay as they are.
- **Shadow is today plus fields.** A job created in `shadow` is read,
  worked on and finished by today's code unchanged, by an image from
  before this step too, whose rewrites drop the field; removing every side
  field and the manifest changes no result; no check beside a job changes
  what an instance does; a record's side MAC written by one image checks
  in another that encodes the record differently; a record copied to
  another name gets a new field.
- **Old formats stay readable**: stored fixtures of version 1 and version
  2 artifacts, of today's records and of old Pool item names are read by
  the new code with today's results.
- **The manifest cannot be gone around**: a content key does not unwrap
  without the manifest, beside another job's manifest, or for another
  caller's key hash, also when the cache already holds it for the owner;
  the manifest's key never opens content, and a content key never opens a
  manifest; nothing opens from the cache once the instance may no longer
  use the epoch, also in the middle of a streamed read.
- **No path to the cloud key**: for every kind of format 3 object, valid,
  damaged or with fields of the cloud key added, on a holder and on an
  instance without the epoch, the cloud key service is never called; a
  source test pins that the format 3 code holds no reference to it.
- **Which path**: each row of the table; a record of today's shape with a
  `format` field added is format 2; an envelope with one field more is
  damaged.
- **Each check, alone**: for each of the five checks, a job that breaks
  only that check is refused, is not worked on, and is not given up.
- **Writing the bucket**: a record with another owner, endpoint, model,
  count or Pool term; a record moved from active to finished or to another
  batch; an artifact moved to another name or another run; a manifest
  replaced by another job's. None is accepted, and no answer is served to
  a caller who is not the owner.
- **An older record put back**: for a managed job, a repeated run with the
  same stored results and no second charge; for a Pool job, the test shows
  what the text says can happen, so that nobody takes the MAC for more.
- **Rewrites between images**: a record with a higher `schema` is left
  byte for byte by work, by finishing and by the loss pass, and a read
  answers `503 batch_format_newer`; every rewrite (claim, lease, back-off,
  registration, grant changes, provider-native state, finishing, recovery
  after a stop between two writes) by one image verifies in the other.
- **Finishing**: the finished record has its own MAC under its own name; a
  stop between the two writes is recovered; a finished record that is
  already there stands or is replaced by the rule.
- **Several images in one process**, each with its own keyring and its own
  empty caches, over one in-memory bucket, with switches `off`, `shadow`
  and `held` side by side: a format 3 job created by one is worked on and
  finished by any other that may use its epoch; an image without custody
  passes format 3 over.
- **Creating**: each step failing before the record is attempted; the
  record's write refused, and without a clear outcome while the record is
  there, is there in a later state, has already been finished, is not
  there, and lands afterwards; nothing of a job is deleted after its
  record was attempted unless the store said it was not written; for
  managed and Pool; nothing is registered before an epoch is picked or
  after a first record without a clear outcome.
- **Choosing the epoch**: each condition of "usable", alone.
- **The permission**: it runs from the sending of the mark write, also
  when the answer comes late, and an answer that comes after 30 minutes
  grants nothing; a lost answer and a restart grant nothing; each act the
  text lists asks at its own moment, so that a paused instance does not
  go on from an earlier check; with either clock stopped or set far off,
  the other still ends it; one acknowledged write restores it.
- **The loss rule**: an epoch with no mark is unknown; with a fresh mark it
  is held, whatever hand-off says; with only old marks it is lost; a mark
  newer than the clock mark counts as fresh; an entry without a valid time,
  a listing that fails, does not end or takes too long, and a clock write
  without an answer conclude nothing; planted epoch ids delay the task and
  do not stop it.
- **Giving up**: each row of the table; a stop after each step, and two
  instances at once, end with the same stored state; nothing is deleted; a
  read answers `410` from the marker before any record is looked at; a
  holder that returns after the marker does not work on the job, and one
  that returned just before starts no send later than 90 seconds after
  its last look that found nothing, also when the next look or the lease
  renewal is slow and while the task that takes up markers is far behind;
  a job whose look for its marker fails, or has not come back, sends
  nothing once it is no longer clear; a settlement already queued for a
  request that ran may still be sent, and one parked in the outbox is
  replayed after a restart; reads start for at most five minutes
  after a marker and one that had started goes on; a finished record
  landing after the marker changes nothing; a marker that does not parse
  releases nothing; a forged record under one
  job's name cannot cancel another job's order or touch another job's
  provider files; nothing is opened (the test's keyring holds no epoch at
  all) and the control plane is asked for nothing but the cancel.
- **The three tasks**: slow listings and reads in the other two do not
  delay the marks; with more jobs, epochs and markers than one run takes,
  and with planted epoch ids in between, every job and every marker is
  reached in order; a restart starts again and still reaches them.
- **Shadow counts**: every count is produced by the case it names, and a
  missing field is told from a note. A job from before `shadow` that a
  `shadow` image claims, rewrites and finishes, a Pool job's copy to its
  finished name included, keeps no field or note anywhere and changes no
  count or fact. A `shadow` job that has a manifest and whose record lost
  its field counts as `side_missing`.
- **`internal/batch` imports no custody package**; step 1's guards pass
  unchanged with `sealedStorageMode` at each value.
- Every refusing test is shown to fail when its check is removed.

---

# Later steps

## Step 2: storage

Specified in full above ("Step 2: storage").

## Step 3: sealed requests and answers

Specified in `sealed-batches-step-3.md`. In short: the same endpoint,
with a `seal` block before `requests` and ciphertext strings as the
requests. One HPKE encapsulation per batch, whose `info` is a header that
binds the suite, the key id, the endpoint, the model, the count, the
owner, a seal id, the customer's result key and the `pool` block; the
batch id is a hash of the header and the encapsulation. The enclave opens
the requests in memory at create and stores them under the held key. The
reply carries the epoch's signature as a receipt. Each answer is sealed to
the customer's result key and signed by the epoch, and the enclave keeps
nothing that opens it. Finished answers are fetched and deleted without
the epoch, so they outlive a lost key. A job has a hard end; its answers
are kept 7 days after it and can be deleted earlier. A sealed job never
takes the provider-native path. An unsealed create stays accepted beside
the sealed one.

## Step 4: SDKs and tool

Specified in `sealed-batches-step-4.md`. No SDK has a batch client today.
Go, Python and JavaScript get one that seals by default and makes every
check of this design, driven by shared test vectors, and the
`trustedrouter` tool gets a `batch` command for plain HTTP users.

## Step 5: media

Specified in `sealed-batches-step-5.md`. Nothing is refused: unsealed
text batches stay accepted (see "Decisions"). Image and video batches are
new batch kinds, sealed only, with inputs sent and outputs returned in
sealed parts.

## What stays visible

To a party that can read storage: batch ids, item counts, sizes, which items
finished and when, and the job record's status, model, times and totals.
To the control plane, for each item: the key's tag, the model, token counts,
timing and the provider chosen. On the network: sizes and timing. At a
provider below the confidential level, for a request that asks for such a
level: the request and the answer.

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
| token | 64 KiB | compact JWT text. The limit is the token verifier's own, so that custody carries every token an instance can get and check: a token holds the image's whole environment and grows with it (about 14 KiB for the production image) |
| lock | 4 KiB | `v` 1, `boot_id` hex 32 |
| key envelope | | `document` base64, `att` string, `att_kind` |
| possession answer | 1 MiB encoded; at most 256 proofs | `v` 1, `nonce` hex 64, `time` integer, `draining` 0 or 1, `card`, `proofs` [{`epoch_id`, `sig`}] in ascending id order (empty when nothing is held), `sig` |

Integers are whole numbers from 0 to 2^53. A bundle holds at most 256
epochs. The inner limits fit the outer ones: a list and its bundle at their
limits, base64-encoded, with a card and `have`, stay under the request
limit, and an instance accepts a list only if it and its bundle are within
their limits.

---

# Appendix B: byte formats for step 2

`canonical` and the field types are those of Appendix A. Here `text` also
covers a batch id, an object's full name in the bucket and an owner's key
hash, each as the ASCII bytes stored.

| Structure | Label | Fields in order |
| --- | --- | --- |
| additional data of the wrap of a manifest's data key | `trustedrouter-sealed-v1/batch-manifest-key` | batch id text |
| additional data of the wrap of a content data key | `trustedrouter-sealed-v1/batch-key` | batch id text, owner text, the SHA-256 of the manifest's plaintext as a hash |
| additional data of a format 3 artifact's encryption | `trustedrouter-sealed-v1/batch-artifact` | batch id text, object name text |
| record MAC input, format 3 (used as is) | `trustedrouter-sealed-v1/batch-record` | object name text, `format` u64, `schema` u64, `epoch` id16, the manifest hash as a hash, the bytes of `record` as bytes |
| side MAC input, `shadow` (used as is) | `trustedrouter-sealed-v1/batch-record-side` | object name text, `schema` u64, `epoch` id16, the manifest hash as a hash, the SHA-256 of the record's stored bytes without the `side` field, as a hash |

A batch id is `batch_` and 32 lowercase hex digits for a managed job and
`batch_pool_` and 32 lowercase hex digits for a Pool job; an owner's key
hash is 64 lowercase hex digits; an object's name is at most 1024 bytes of
the characters a text may hold. A structure is built for values of these
forms only. In a manifest, `deadline_bound` is `created_at` plus 86400 for
a managed job and `created_at` plus `lifetime_seconds` plus 3600 for a Pool
job; a manifest that says otherwise is not read.

The wrap is step 1's operation (AES-256-GCM under the epoch's wrapping
key, random 12-byte nonce) with the additional data above. A `side` wrap in
`shadow` is the same operation with the same additional data, over the
data key that the cloud key service also wraps as today.

JSON objects. Each has one spelling: the fields in the order shown and no
others, no white space, integers in decimal with no sign and no leading
zero, hex in lower case, base64 in the standard alphabet with padding, and
every text made of printable ASCII characters other than the quotation
mark and the backslash, so that no escape occurs. A reader accepts that
spelling and nothing else, and checks the size before it looks at a byte.
What step 1's rules for JSON exclude (a duplicate key, an unknown or
missing field, anything after the value) is excluded by that.

The values: an integer is a whole number from 0 to 2^53, both included;
where the table says "at least 1" zero is excluded too. A text is never
empty, with one exception: the `run` of an answer of step 3 is empty
exactly for a managed job (`sealed-batches-step-3.md`, Appendix C).
`deadline_bound` is itself an integer of this range, so a manifest whose
arithmetic would leave the range does not exist. A reader refuses an
object in the right spelling whose values break one of these rules, as it
refuses a wrong spelling.

| Object | Limit | Fields |
| --- | --- | --- |
| artifact, format 3 | 256 MiB for the whole stored object, as today | `version` 3, `epoch` hex 32, `wrapped_dek` base64 of 60 bytes, `nonce` base64 of 12 bytes, `ciphertext` base64 of at least 16 bytes |
| manifest (plaintext) | 16 KiB | `v` 1, `batch_id`, `kind` `managed` or `pool`, `sealed` false, `owner`, `endpoint` (at most 256 bytes), `model` (at most 1024 bytes), `count` integer of at least 1, `created_at` integer of at least 1, `deadline_bound` integer, `epoch` hex 32, and for a Pool job `pool` {`order_id`, `grade`, `limit_bps` integer, `lifetime_seconds` integer of at least 1, `on_deadline`, `min_privacy`, `max_price`, `finish_within`, `instant` true or false; each text at most 128 bytes} |
| record envelope, format 3 | 256 MiB for the whole stored object, the base64 included | `format` 3, `schema` integer, `epoch` hex 32, `manifest` hex 64, `record` base64 of at least one byte, `mac` base64 of 32 bytes |
| marker of a job given up | 4 KiB | `v` 1, `batch_id`, `epoch` hex 32, `owner`, `phase` `marked` or `closed`, `at` integer of at least 1, and when closed `released` (`all`, `part` or `none`; `all` when there was nothing to release) |
| holder mark, clock mark | 64 bytes | `v` 1. It is written only: nothing reads a mark's content |

The two `side` fields of `shadow` are not parsed strictly by anything that
decides: today's decoders ignore them, and the checks beside a job count
what they find. In an artifact: `side` {`epoch` hex 32, `wrapped_dek`
base64}. In a record, as its last field: `side` {`epoch` hex 32, `schema`
integer, `manifest` hex 64, `mac` base64 of 32 bytes}. In either, in place
of those: `side` {`none`: `no_epoch`, `no_manifest` or `not_usable`}. The
record's bytes "without the field" are the stored bytes before `,"side":`
followed by the closing brace.

## Shadow fact snapshot

This message has its own label. It uses Appendix A's `canonical`
framing and Appendix B's one JSON spelling. It is not a batch record or
possession proof. "What shadow reports" defines the bits, including C1
and C2. A different rule requires a new version and label.

| Structure | Label | Fields in order |
| --- | --- | --- |
| shadow snapshot signature input (signed as is) | `trustedrouter-sealed-v1/shadow-facts` | `v` u64 (1), card binding hash, SHA-256 of exact card token text as a hash, `sample_minute` u64, facts as 4 raw bytes |

The signature is Ed25519 with that card's identity key. The snapshot
binds the boot and both public keys through the Appendix A card binding,
and binds the exact attestation token too. The token's peer audience is
`trustedrouter-custody-peer-v1`; its sole nonce must equal the card binding.
No epoch key signs this message. No image digest is self-reported.

| Object | Limit | Fields, in order |
| --- | --- | --- |
| shadow snapshot | 96 KiB | `v` 1, `sample_minute` integer, `facts` hex 8, `card` as in Appendix A, `sig` base64 of 64 bytes |

The card fields have Appendix A's order and lengths, including its 64 KiB
token limit. Serialize them with Appendix B's exact spelling. Apply the
outer byte limit before parsing, then every inner limit. Missing, extra,
duplicate or reordered fields, white space, escapes, noncanonical numbers,
upper-case hex, wrong base64 padding and trailing bytes are refused.

`facts` is an unsigned 32-bit big-endian word, encoded as exactly eight
lowercase hex digits. Number bits from the least significant bit, zero.
Cells 0 through 11 are create/managed, create/Pool, read/managed, read/Pool,
claim/managed, claim/Pool, rewrite/managed, rewrite/Pool, finishing/managed,
finishing/Pool, recovery/managed, recovery/Pool. Bits 0 through 11 are
`seen` for those cells. Bits 12 through 23 are their `ok` bits. Bit 24 is
`disqualified`; bit 25 is `closed`. Bits 26 through 31 are reserved and
must be zero, including the freed bits 26 and 27. The 26 exported facts
contain no count or timer. Local `ready` is set at usable epoch selection
before the manifest write. Only observations ordered after that update
can set the C1/C2 part of `disqualified`. Neither readiness nor manifest
failure is exported. They do not change the other zero conditions.
Refuse an `ok` bit without its `seen` bit. All fields and bit positions are
present even when zero. There are no optional diagnostic fields.

`sample_minute` is floor(UTC Unix seconds / 60), not an event time or an
uptime counter. It is an integer in the Appendix B range. For periodic
samples it is a multiple of 60: the compiled worker runs at each UTC hour
mark. It reads the UTC minute immediately before and after its one atomic
fact load. Both must equal that scheduled hour's first minute; otherwise
it skips the tick. It never takes a delayed sample labelled as an earlier
mark. A final closed sample instead uses its actual UTC minute and requires
both reads to agree. It can fall between hour marks and discloses shutdown
timing. Together with boot start and lifecycle evidence it can also narrow
first exercise, first success or failure below an hour, down to a short
boot's lifetime with the clock margins. Load-run boundaries are UTC hour
marks.

With step 1's five-minute clock bound, the collector treats the sample as
lying anywhere from that minute's start minus five minutes
to the next minute's start plus five minutes. The entire interval must be
after a run's end to close a still-running boot's interval, or inside the
run to date a coverage witness. A final closed snapshot
covers the boot's full work regardless of its upload time. Require its
sample interval to be consistent with the lifecycle interval. A clock
outside the assumed bound makes evidence unavailable. Do not narrow the
margin from object receipt time alone. The sample at the ending hour mark
straddles that boundary under this margin, so it cannot close a surviving
boot's interval; a later hour's sample is needed. The same margin excludes
boundary-straddling samples as dated coverage witnesses.

The separate reporting bucket has a compiled name. It stores only the
exact snapshot bytes, no wrapper or metadata copied from a job. Each write
creates a new object with `ifGenerationMatch=0`. Names are:

- Periodic: `trustedrouter-custody/v1/shadow/<boot id>/hour/<sample_minute>.json`.
- Closed: `trustedrouter-custody/v1/shadow/<boot id>/closed.json`.

The boot id has the card's exact spelling. The hour component is the
signed `sample_minute` in canonical decimal, without leading zeroes,
and must be a multiple of 60. A periodic object has `closed=no`; the one
closed object has `closed=yes` and may have a non-hour minute. Even closure
on an hour mark has its own name. The collector checks each name against
the signed card, minute and closed bit; other names are refused. Names and
provider publication metadata are restricted under P1 along with the
bodies. No workload list or get is needed. The collector validates a
snapshot at first receipt with a then-valid token and saves the evidence.
For an open snapshot it marks freshness only when the reported minute's start is no
more than 66 minutes behind receipt and no more than five minutes
ahead. These bounds allow one hourly cadence, minute rounding and the
clock margin. An older open snapshot can contribute a retained yes
but cannot close a later interval. Freshness alone never replaces the
run-end time test above. Signed closed facts never reopen. Receipt times,
provider lifecycle times and token times are retained at the precision
needed for authentication and boot matching, not as workload event times.

Fixed vectors must cover each bit position, the snapshot signature input,
a changed token and card, all spelling refusals, hourly and closed sample
times, reserved bits, object names and the time bounds.
A second implementation must produce the same bytes before this channel
is used for stage 2b.
