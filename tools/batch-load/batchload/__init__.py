"""The sealed batches stage 2b load harness: piece 4 of
docs/design/sealed-batches-load-test.md ("Stub and driver").

Modules:

* manifest:   the versioned run manifest and its strict validation; the
              seeded create schedule.
* fixtures:   synthetic item text, markers and the seeded response plan
              that the stub answers with and the verifier expects.
* stub:       the stand-in provider: OpenAI-compatible chat completions,
              barriers, forced errors, caps, and an append-only ledger with
              each request's real client address. It never forwards.
* journal:    the driver's append-only, restart-safe journal and the
              accounting folded from it.
* httpclient: bounded HTTP calls; credentials read from files, never shown.
* verifier:   the bounded, streamed reader and checker of batch results.
* driver:     the paced driver, polling, forced-case jobs, reconciliation of
              ambiguous creates, the report and the recorded cleanup.
* controller: the independent stop controller.
* helper:     the bounded rewrite helper of "Rewrite under contention".

The command line is tools/batch-load/batch_load.py; it needs Python 3.10 or
later. CI runs the Python that uv chooses for the job's virtual environment
(3.14 at this writing); the tests also pass on 3.10 and 3.12. No module has
a default target, credential or address: every one comes from the manifest.

What other pieces must supply is listed in the docstrings of controller
(the control-plane run operations, piece 2) and stub (the provider route of
the stand-in, piece 3).
"""

VERSION = "tr-batch-load/1"
