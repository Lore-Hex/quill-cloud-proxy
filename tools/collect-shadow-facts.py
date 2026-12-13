"""Review a restricted collector export offline.

Run with the isolated interpreter and locked shadow_signature dependencies.
Pass exactly verify-scan-index or verify-run-index. Supply two distinct,
owner-private regular files opened read-only at offset zero on descriptors
3 and 4. Descriptor 3 is the independently authenticated roster, scope and
tip (TRSP). Descriptor 4 is the retained export (TRSA). Both use the v1
format in shadow_stream. Never derive one input from the other. Keep the
files immutable through review. Neither contents nor paths belong in logs.

Zero means the requested index check succeeded. The stage decision remains
incomplete. Collection, authoritative pins and the separate ledger, receipt,
harness and completeness checks are prerequisites for any decision.
"""
from __future__ import annotations

import os
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


def _unavailable(_kind, _value, _traceback):
    # An uncaught failure still exits nonzero. Keep path and provider
    # details out of public diagnostics, including during imports.
    print('{"decision":"incomplete","reason":"review_unavailable"}')


if __name__ == "__main__":
    sys.excepthook = _unavailable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    # Keep library diagnostics private during imports and verification.
    with open(os.devnull, "w") as sink, redirect_stderr(sink), redirect_stdout(sink):
        from tools.shadow_review import review

        status, output = review(sys.argv[1:], 3, 4)
    print(output)
    raise SystemExit(status)
