# Sealed batches: test vectors

Fixed vectors for the byte formats of sealed batches, step 3
(`docs/design/sealed-batches-step-3.md`, Appendix C), for both suites,
managed and Pool. The gateway's Go implementation of step 3 has to
reproduce them, and the SDKs of step 4 run them
(`docs/design/sealed-batches-step-4.md`, "Test vectors").

They were first written by a second implementation made from the design
documents alone, `tools/sealed_batch_formats.py`, not from the gateway's
code. Every JSON file at the top of this directory is generated from fixed
seeds and fixed randomness:

    python3 tools/sealed_batch_formats.py generate   # rewrite the files
    python3 tools/sealed_batch_formats.py check      # exit 1 if one differs
    python3 -m unittest tools.test_sealed_batch_formats

The test regenerates every file and fails on any difference, and on a JSON
file here that the generator does not make. Do not edit a generated file by
hand: change the generator and regenerate.

Beyond their own tests, the vectors were checked once, outside this
repository's CI, with Go 1.26.12's standard library: `crypto/hpke` derived
the same key pairs, opened every sealed request, answer and validation
detail, and `crypto/ed25519` verified every signature (and refused the ones
that must not verify).

## Conventions

- A field whose name ends in `_hex` is lower-case hex, one in `_b64` is
  standard base64 with padding. A field named `json` or ending in `_json`,
  and the values of `extra_summaries` and `extra_answers`, hold the exact
  bytes of a JSON object as a string: the object's bytes are the string's
  characters, which are ASCII. `plaintext` fields are UTF-8.
- `epochs.json` holds two test epochs, `epoch` and `other-epoch`, each made
  from a seed and a record as `sealed-batches.md` says under "Epochs":
  HKDF-SHA256 over the record's canonical bytes, then the suites'
  `DeriveKeyPair` and Ed25519's key from a seed. Every other set seals to
  and signs with `epoch`. `signing_key` in a case names one of the two.
  Their derivation agrees with step 1's own vectors
  (`enclave-go/internal/custody/testdata/vectors.json`), which the tests
  check.
- Private keys: X25519's is the 32 bytes that `DeriveKeyPair` gives
  (RFC 9180, 7.1.3), unclamped, as RFC 9180's vectors list them; X-Wing's is
  its 32-byte private key, as Go 1.26's `crypto/hpke` takes it
  (`NewPrivateKey`) and as draft-ietf-hpke-pq's vectors list it.
- A result key is `DeriveKeyPair(seed_hex)` of its suite, the form of the
  sealed job file's `private_seed` (step 4).
- Sender randomness (`sender_randomness`) is given in the convention of the
  published HPKE vectors: for X25519, the ephemeral key pair is
  `DeriveKeyPair(ikm_e)` (also given as `ephemeral_private_hex` and
  `ephemeral_public_b64`); for X-Wing, `ikm_e` is ML-KEM-768's encapsulation
  randomness `m` (32 bytes) followed by the ephemeral X25519 private key
  (32 bytes). An SDK seals with given randomness in its tests only, through
  an internal entry point; in `tools/sealed_batch_formats.py` those entry
  points are the private functions `_seal_create`, `_seal_answer`,
  `_seal_validation_detail` and `_hpke_sender`.
- Plaintexts of requests and answers are illustrative JSON. Appendix C fixes
  that a request's plaintext is the item of today's create and an answer's
  is today's result object, not their content.
- The `state` of a stored answer is a format 3 artifact in its form
  (Appendix B) whose bytes are placeholders: it does not open, because the
  state's plaintext and its wrap are step 2's formats, not Appendix C's.

## The sets

| File | Set (step 4's table) | Holds |
| --- | --- | --- |
| `epochs.json` | | The two test epochs: seed, record, its canonical bytes, the derived key pairs and key ids, the result-signing key |
| `header-and-id.json` | Header and id | For five cases (managed and Pool, both suites, and one with the sealing suite and the result suite different): the inputs, the `pool` block, the header bytes, header hash, `enc` and batch id; and header inputs that must be refused |
| `sealing.json` | Sealing | The recipient key pair, the sender randomness, the key schedule, each request's plaintext, additional data, nonce and ciphertext, the `seal` block and the whole create body; and twelve bodies per case that must not open (another owner, endpoint, model, count, result key, `pool` block, `enc`; a request left out, moved, repeated or changed), each with the index that fails first or the reason the body is refused |
| `receipt-refusal-detail.json` | Receipt, refusal, detail | The receipt and ones that must not verify (another id, another header, another key, a refusal's signature); the `seal` object of the reply; the stored receipt at `accepted/<id>.json` as an instance without the epoch hands it on, and handed-on answers that must not be accepted; a signed refusal for each reason, and refusals that must not verify or be accepted; a validation error's sealed detail with its plaintext, and details that must not be shown (the same detail under another batch, a changed byte, another batch's detail, plaintexts that break a rule of the plaintext) |
| `answers.json` | Answers | The result key pair, the stored answers (with their names, infos, signature inputs and the answers as returned), the final summary, and `client_checks`: the valid set, and for each rule of "What the client checks" sets that break only that rule (a summary signed by another key, changed after signing, of another batch, with another count; a shortened set, a repeated answer; an answer of another batch, of another index, of another run, with a changed byte; an answer that does not open). `check` is the rule's number |
| `deletion-marker.json` | (step 3) | Markers by `owner` and by `age`, one with an owner of 64 zeros, and markers that do not count (under another name, a malformed id, another `by`, `at` 0) |
| `spelling.json` | (Appendix B) | For each JSON object of Appendix C's table, its valid bytes and the variants a reader refuses: white space, a trailing new line, an unknown, duplicate or missing field, fields out of order, upper-case hex, base64 without its padding or not canonical, an integer with a leading zero, above 2^53, negative or with a fraction or exponent, an escape, a byte that is not ASCII |
| `primitives/hpke-rfc9180.json` | | Published: RFC 9180's vector for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, in the accumulated form of Go 1.26.12's `src/crypto/hpke/testdata/rfc9180.json`, with the accumulation written out |
| `primitives/hpke-pq.json` | | Published: draft-ietf-hpke-pq's vectors for ML-KEM-768 (KEM 0x0041) and for MLKEM768-X25519, that is X-Wing (KEM 0x647a), with HKDF-SHA256, as Go 1.26.12 carries them in `src/crypto/hpke/testdata/hpke-pq.json` |
| `primitives/mlkem768-accumulated.json` | | Published: C2SP CCTV's accumulated vectors for ML-KEM-768 (100 and 10,000 iterations), with the values Go 1.26.12 checks in `src/crypto/mlkem/mlkem_test.go` |

The files in `primitives/` are transcribed, not generated. The installed
`cryptography` has ML-KEM-768, but only with its own randomness, so
`tools/sealed_batch_formats.py` carries ML-KEM-768 (FIPS 203) in pure
Python for sealing with given randomness. It passes these three files (the
10,000 iterations were run once by hand; the tests run 100), and the tests
also check it against `cryptography`'s ML-KEM-768 and X-Wing where the
installed version has them.

## Left for later

Step 4's sets **"Key document"** (a document, a token signed by a test
issuer, a custody list with a bundle made against a test trust root, and one
case for each check of "Getting and checking the sealing key"), **"Job file"**
(a job file in each state, with `external` and with `replaces`, and what each
tool command prints) and **"Tool"** (input and output files for
`create --dry-run`, `results` and `verify`) are not here yet. They belong to
step 4 and will be added to this directory by the same generator.

## Readings

Where Appendices A, B or C leave room, or seem to say two things, the
vectors take the reading below. Each is the generator's choice, to be
confirmed or corrected in the design.

1. **Objects without a limit.** Appendix C's table gives no limit for the
   `seal` object in the API's answers, for the signed refusal, and for an
   answer as returned, while Appendix B says: "A reader accepts that
   spelling and nothing else, and checks the size before it looks at a
   byte." Reading: 4 KiB for the `seal` object and the signed refusal, and
   the stored answer's 256 MiB for an answer as returned.
2. **An empty `run`.** Appendix B: "A text is never empty." Appendix C, stored
   answer: "`run` (empty for a managed job)". Reading: `run` is the one text
   that may be empty, and it is empty exactly for a managed job (an id that
   starts with `batch_`).
3. **A well-formed run name.** Step 3, "Reading": "the run that the summary's
   `kept` names for that index, which has to be a well-formed run name".
   The form is not given in these documents; `batch-api.md` says "a run is
   named `<generation of the write that took the job>-<number>`". Reading:
   1 to 19 decimal digits without a leading zero, `-`, then 1 to 19 decimal
   digits without a leading zero (or `0`).
4. **The form of `kept`.** Step 3: "`kept` is present for a Pool job and
   says, in the form the record keeps it, which run's answer counts for each
   item", with the example `"items":"0-41,43"`. The record's form is not in
   these documents. Reading: `items` is a comma-separated list of `a` or
   `a-b` (a < b), in decimal without leading zeros, ascending, neither
   overlapping nor adjacent (`0-1,3`, not `0,1,3`); a run is named once; a
   client requires every index from 0 to `count` minus 1 to be named
   exactly once; and `kept` is present exactly when the batch id starts
   with `batch_pool_`.
5. **The plaintext of a validation error's detail.** Appendix C: "not in one
   spelling: JSON in UTF-8 as any JSON parser reads it. ... A client refuses
   a detail that lacks one of the three or has one of another type, and
   ignores any other member." Parsers differ on a duplicate member. Reading:
   a duplicate member is refused; `index` is a JSON integer without a
   fraction or an exponent; `message` is measured in the UTF-8 bytes of the
   decoded string; a `rule` outside its characters is refused.
6. **"Cut to fit".** Limits table: "Plaintext of a validation error's detail
   | 8 KiB; its `message` at most 4096 bytes, cut to fit". JSON escapes can
   make a 4096-byte message longer than 8 KiB once encoded. Reading: the
   writer cuts `message` at a character boundary to 4096 UTF-8 bytes, and
   further, a character at a time, until the encoded plaintext fits 8 KiB.
7. **The spelling of a create.** Step 3: "`seal` has exactly the fields
   shown, in that order", Appendix C's table lists the `seal` block with "one
   spelling", and "The order of the top-level fields is fixed as today".
   Reading: the `seal` block's own bytes are in its one spelling and at most
   4 KiB wherever it sits in the body; each element of `requests` is a JSON
   string without escapes; white space between the create's other tokens is
   as today's. A text of the header (endpoint, model, Pool terms) is the
   decoded JSON string ("A text in the header is as the create has it").
8. **The Pool terms in the header.** Appendix C: "each exactly as the create
   sends it, the defaults written out". Reading: the create's texts as sent
   (`finish_within` `instant` stays `instant`, although the manifest keeps
   `60s`), with `on_deadline` `spot` and `min_privacy` `confidential` when the
   create leaves them out (`batch-api.md`'s defaults).
9. **X-Wing's `DeriveKeyPair`.** Step 4: "the key pair is what the suite's
   `DeriveKeyPair` makes of them (RFC 9180, section 7.1.3 for X25519; the
   X-Wing suite's own derivation for X-Wing), the way step 1 derives an
   epoch's key pairs." Reading: Go 1.26 `crypto/hpke`'s
   `MLKEM768X25519().DeriveKeyPair`, which is draft-ietf-hpke-pq's: SHAKE256
   `LabeledDerive` with the suite id `KEM` 0x647a and the label
   `DeriveKeyPair` to 32 bytes, then X-Wing's expansion of that private key.
   It is what step 1 uses (its vectors agree), and not the X-Wing draft's
   own `SHAKE256(ikm, 32)`.
10. **The owner.** Step 3: "the owner (the SHA-256 of the API key, in
    lower-case hex, as the gateway computes it)". The computation is not
    given. Reading: SHA-256 over the bytes of the API key exactly as the
    caller sends it (`api_key_preimage`).
11. **The `seal` object's receipt.** Appendix C: "`receipt` base64 of 64
    bytes wherever the answering instance wrote or checked the job with the
    epoch ... or hands a stored receipt on". Reading: the field is optional
    in the object's one spelling; a client requires it where it relies on
    it.
12. **The summary's integers.** Appendix C: "`count`, `completed`, `failed`,
    `created_at`, `finalized_at`, `ended_at` integers (`ended_at` not later
    than `finalized_at`)". Reading: integers of Appendix B's range, and no
    other relation is checked by a reader (not `completed` plus `failed`
    equal to `count`); the client checks `count` against its header. The
    summary's `epoch` is not among the client's checks ("its `batch_id` and
    `header_hash` are the client's own; its `count` is the header's"), and
    the reference client does not compare it: the signing key ties it.
13. **The order of the answers.** "There is exactly one answer for every
    index from 0 to `count` minus 1." Reading: the client checks the set,
    not the order in which the answers come.
14. **The summary inside a read.** The read answers
    `"final":{<the summary, with its signature>}`, and the signature covers
    "the SHA-256 of the summary's stored bytes without the `sig` field".
    Reading: since the summary has one spelling, a client that parses
    `final` gets the stored bytes back by writing the object in that
    spelling, and hashes those.
15. **The manifest's `end_bound`.** Step 3: "`end_bound` is the job's hard
    end. It is in every schema 2 manifest." Reading: a reader refuses a
    manifest whose `end_bound` is not the hard end's table (`created_at` +
    86400 + 3600 for a managed job, `deadline_bound` + 86400 for a Pool
    job), as Appendix B refuses another `deadline_bound`, and one whose
    `instant` is true with another `finish_within` than `60s` or another
    `lifetime_seconds` than 60.
16. **The signed refusal on the wire.** Step 3 answers "`409
    sealing_key_expired` with a **signed refusal**", but does not say where
    in the body of the 409 the refusal object sits; step 4's job file keeps
    `"refusal":"<base64>"` without saying of which bytes. The vectors hold
    the refusal object alone.
17. **A result key that cannot be sealed to.** No rule refuses a create
    whose X25519 result key is a point of small order, or whose X-Wing result
    key has an ML-KEM-768 part that is not reduced; HPKE refuses both when an
    answer is sealed. The `seal` block's reader here checks lengths only;
    `check_public_key` is there for a create that should refuse them.
