import copy
import unittest

from check_growth_attempt_canary import EVENT, KEYS, expectations, verify


def fixture():
    rows = [
        {"request_id": "rlog_" + str(i)*32, "route": "/v1/responses", "status": code,
         **{key: "" if i == 1 else "f"*64 for key in KEYS}}
        for i, code in enumerate((401, 400, 200), start=1)
    ]
    manifest = {"instance_id": "987", "attempts": rows}
    wanted = expectations(manifest)
    records = [{"jsonPayload": {"event": EVENT, "attempt_id": aid, "stage": stage,
                "route": row["route"], "at_ms": 1700000000000 + (stage == "end"),
                "http_status": row["status"] if stage == "end" else 0,
                "elapsed_ms": int(stage == "end"),
                **{k: row[k] if k == KEYS[0] or stage == "end" else "" for k in KEYS}}}
               for aid, row in wanted.items() for stage in ("start", "end")]
    return manifest, wanted, records


class CanaryCheck(unittest.TestCase):
    def test_complete_and_exact_duplicate(self):
        _, wanted, entries = fixture()
        self.assertEqual(verify(wanted, list(reversed(entries)) + entries[:1]), 3)

    def test_missing_conflicting_wrong_owner_or_content_fails(self):
        _, wanted, entries = fixture()
        with self.assertRaises(ValueError):
            verify(wanted, entries[:-1])
        for change in ({"elapsed_ms": 5}, {"workspace_fingerprint": "a"*64}, {"prompt": "private"}):
            extra = copy.deepcopy(entries[-1])
            extra["jsonPayload"].update(change)
            with self.assertRaises(ValueError):
                verify(wanted, entries + [extra])

    def test_never_accept_success_only_or_duplicate_response_ids(self):
        manifest, _, _ = fixture()
        for changed in (manifest["attempts"][2:]*3, [dict(row, status=200) for row in manifest["attempts"]]):
            with self.assertRaises(ValueError):
                expectations(dict(manifest, attempts=changed))
