import copy
import unittest

from check_gcp_outbox_monitor import BUCKET, CURRENT, LEGACY, PROJECT, TOPIC, require_monitor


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
        self.notes = [{"Bucket URL": "gs://" + BUCKET + "/",
                       "Notification Configuration": {"topic": f"//pubsub.googleapis.com/projects/{PROJECT}/topics/{TOPIC}",
                           "object_name_prefix": f"trustedrouter-settle-outbox/v1/{p}/",
                           "payload_format": "NONE", "event_types": ["OBJECT_FINALIZE"]}}
                      for p in ("attention", "dead", "quarantine")]

    def test_accepts_content_free_events_for_every_outcome(self):
        require_monitor(self.policies, self.notes)

    def test_incomplete_signals_do_not_authorize_drain(self):
        for k, value in (("topic", "another"), ("payload_format", "JSON_API_V1"),
                         ("event_types", ["OBJECT_DELETE"]), ("object_name_prefix", "")):
            altered = copy.deepcopy(self.notes)
            altered[0]["Notification Configuration"][k] = value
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
