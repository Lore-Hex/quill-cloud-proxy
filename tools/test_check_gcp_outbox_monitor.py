import copy
import io
import json
import unittest
from unittest.mock import patch

from check_gcp_outbox_monitor import CURRENT, LEGACY, NOTIFICATIONS, PROJECT, TOPIC, read_notifications, require_monitor


class OutboxMonitorGateTests(unittest.TestCase):
    def setUp(self):
        metric = ('resource.type="pubsub_topic" AND resource.labels.topic_id="settle-outbox-attention" '
                  'AND metric.type="pubsub.googleapis.com/topic/send_request_count" '
                  'AND metric.labels.response_class="success"')
        self.policies = [
            {"displayName": LEGACY, "enabled": True, "notificationChannels": ["on-call"]},
            {"displayName": CURRENT, "enabled": True, "notificationChannels": ["on-call"],
             "conditions": [{"conditionThreshold": {"filter": metric, "comparison": "COMPARISON_GT", "duration": "0s"}}]},
        ]
        self.notes = [{"id": str(i), "selfLink": f"https://www.googleapis.com{NOTIFICATIONS}/{i}",
                       "topic": f"//pubsub.googleapis.com/projects/{PROJECT}/topics/{TOPIC}",
                       "object_name_prefix": f"trustedrouter-settle-outbox/v1/{p}/",
                       "payload_format": "NONE", "event_types": ["OBJECT_FINALIZE"]}
                      for i, p in enumerate(("attention", "dead", "quarantine"), 1)]

    def test_accepts_content_free_events_for_every_outcome(self):
        require_monitor(self.policies, self.notes)

    def test_incomplete_signals_do_not_authorize_drain(self):
        for k, value in (("topic", "another"), ("selfLink", "https://www.googleapis.com/storage/v1/b/other/notificationConfigs/1"),
                         ("payload_format", "JSON_API_V1"),
                         ("event_types", ["OBJECT_DELETE"]), ("object_name_prefix", "")):
            altered = copy.deepcopy(self.notes)
            altered[0][k] = value
            with self.assertRaises(ValueError):
                require_monitor(self.policies, altered)
        with self.assertRaises(ValueError):
            require_monitor(self.policies, self.notes[:2])
        for k, v in (("enabled", False), ("notificationChannels", []),
                     ("notificationChannels", ["unrelated"]), ("conditions", [])):
            altered = copy.deepcopy(self.policies)
            altered[1][k] = v
            with self.assertRaises(ValueError):
                require_monitor(altered, self.notes)

    @patch("check_gcp_outbox_monitor.subprocess.check_output", return_value="unit-test-token\n")
    @patch("check_gcp_outbox_monitor.http.client.HTTPSConnection")
    def test_reads_only_fixed_bucket_without_quota_override_or_redirects(self, connect, _token):
        conn = connect.return_value
        for status, data in ((200, {"kind": "storage#notifications", "items": self.notes}),
                             (302, {}), (403, {}), (200, {"kind": "storage#objects", "items": []})):
            with self.subTest(status=status, kind=data.get("kind")):
                response = io.BytesIO(json.dumps(data).encode())
                response.status = status
                conn.getresponse.return_value = response
                if data.get("kind") == "storage#notifications":
                    require_monitor(self.policies, read_notifications())
                else:
                    with self.assertRaises(ValueError):
                        read_notifications()
                connect.assert_called_once_with("storage.googleapis.com", timeout=20)
                conn.request.assert_called_once_with("GET", NOTIFICATIONS, headers={"Authorization": "Bearer unit-test-token"})
                conn.close.assert_called_once_with()
                connect.reset_mock()
