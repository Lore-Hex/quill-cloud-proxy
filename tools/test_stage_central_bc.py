import copy
import unittest
from unittest import mock

import stage_central_bc as s


REF = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:gcp-release-92c56b27"
DIGEST = "sha256:" + "a" * 64
TPL = "quill-enclave-tpl-us-669"
SRC = {
    "name": TPL, "description": "original", "properties": {
        "machineType": "c3-standard-4", "confidentialInstanceConfig": {"confidentialInstanceType": "TDX"},
        "tags": {"items": ["quill-enclave"]}, "metadata": {"items": [{"key": "tee-image-reference", "value": REF}]},
        "serviceAccounts": [{"email": "existing"}], "disks": [{"sourceImage": "original"}],
    },
}


class Standby(unittest.TestCase):
    def test_export_preserves_exact_metadata_and_native_config_types(self):
        raw = """properties:
  canIpForward: false
  metadata:
    items:
      - {key: flag, value: on}
      - {key: num, value: 001}
      - {key: nil, value: null}
"""
        items = [{"key": k, "value": v} for k, v in (("flag", "on"), ("num", "001"), ("nil", "null"))]
        api = {"properties": {"metadata": {"items": list(reversed(items))}}}
        with mock.patch.object(s, "gc", return_value=raw), mock.patch.object(s, "record", return_value=api):
            props = s.exported(TPL)["properties"]
            self.assertIs(props["canIpForward"], False)
            self.assertEqual(props["metadata"]["items"], items)
            api["properties"]["metadata"]["items"][0] = {"key": "nil", "value": "changed"}
            with self.assertRaisesRegex(ValueError, "differs"):
                s.exported(TPL)
            api["properties"]["metadata"]["items"].append(items[0])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                s.exported(TPL)

    def test_clone_changes_only_name_and_membership_tag(self):
        clone, ref = s.clone(SRC, {REF})
        self.assertEqual((clone["name"], ref), (s.NEW + "-669", REF))
        self.assertEqual(clone["properties"]["tags"], {"items": [s.TAG]})
        clone["name"], clone["properties"]["tags"] = TPL, {"items": ["quill-enclave"]}
        self.assertEqual(clone, SRC)

    def test_drift_refused_before_any_mutation(self):
        for field, value in (("tags", {"items": ["quill-enclave", "unexpected"]}),
                             ("machineType", "n2-standard-4"), ("confidentialInstanceConfig", {})):
            src = copy.deepcopy(SRC)
            src["properties"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                s.clone(src, {REF})
        with self.assertRaises(ValueError):
            s.clone(SRC, set())

    def test_backend_and_zone_drift_refused(self):
        with mock.patch.object(s, "record", return_value=[{"backends": [{"group": "x/instanceGroups/" + s.NEW}]}]):
            with self.assertRaisesRegex(ValueError, "balancer traffic"):
                s.check_no_backend()
        g = {"name": s.NEW, "baseInstanceName": s.NEW, "targetSize": 5, "instanceTemplate": "x/t",
             "versions": [{"instanceTemplate": "x/t"}], "distributionPolicy": {"targetShape": "BALANCED",
             "zones": [{"zone": "x/us-central1-f"}, {"zone": "x/us-central1-c"}]}}
        with self.assertRaisesRegex(ValueError, "placement"):
            s.check_candidate(g, "t", 5)

    def test_plan_no_writes_or_credentials_outside_gcp(self):
        g = {"targetSize": 5, "instanceTemplate": "x/" + TPL,
             "autoscaler": {"autoscalingPolicy": {**s.POLICY, "mode": "OFF"}}}
        with (mock.patch.object(s, "group", return_value=g), mock.patch.object(s, "exported", return_value=SRC),
              mock.patch.object(s, "accepted", side_effect=[{DIGEST}, {REF}]),
              mock.patch.object(s, "record", return_value={"image_summary": {"digest": DIGEST}}),
              mock.patch.object(s, "list_named", return_value=False), mock.patch.object(s, "check_no_backend"),
              mock.patch.object(s, "gc") as write, mock.patch.object(s.subprocess, "run") as lease):
            s.stage(TPL, DIGEST)
            write.assert_not_called()
            lease.assert_not_called()

    def test_unknown_autoscaler_policy_is_not_silently_dropped(self):
        g = {"autoscaler": {"autoscalingPolicy": {**s.POLICY, "mode": "OFF", "scalingSchedules": {"peak": {}}}}}
        self.assertFalse(s.policy_matches(g, {"OFF"}))

    def test_resume_existing_standby_sets_exact_held_autoscaler(self):
        template, _ = s.clone(SRC, {REF})
        old = {"targetSize": 5, "instanceTemplate": "x/" + TPL,
               "autoscaler": {"autoscalingPolicy": {**s.POLICY, "mode": "OFF"}}}
        new = {"name": s.NEW, "baseInstanceName": s.NEW, "targetSize": 5,
               "instanceTemplate": "x/" + template["name"],
               "versions": [{"instanceTemplate": "x/" + template["name"]}],
               "distributionPolicy": {"zones": [{"zone": z} for z in s.ZONES], "targetShape": "BALANCED"}}
        with (mock.patch.object(s, "group", side_effect=[old, new, new, new, {**new, "autoscaler": old["autoscaler"]}]),
              mock.patch.object(s, "exported", side_effect=[SRC, template, template]),
              mock.patch.object(s, "accepted", side_effect=[{DIGEST}, {REF}]),
              mock.patch.object(s, "record", return_value={"image_summary": {"digest": DIGEST}}),
              mock.patch.object(s, "list_named", return_value=True), mock.patch.object(s, "check_no_backend"),
              mock.patch.object(s, "gc") as write, mock.patch.object(s.subprocess, "run", return_value=mock.Mock(returncode=0))):
            s.stage(TPL, DIGEST, apply=True)
            write.assert_called_once_with("compute", "instance-groups", "managed", "set-autoscaling", s.NEW,
                                         "--region=us-central1", "--min-num-replicas=2", "--max-num-replicas=8",
                                         "--target-cpu-utilization=0.6", "--cpu-utilization-predictive-method=none",
                                         "--cool-down-period=480",
                                         "--scale-in-control=max-scaled-in-replicas=1,time-window=600", "--mode=off")

    def test_only_the_known_missing_predictive_default_is_repaired(self):
        cfg = copy.deepcopy({**s.POLICY, "mode": "OFF"})
        del cfg["cpuUtilization"]["predictiveMethod"]
        group = {"autoscaler": {"autoscalingPolicy": cfg}}
        self.assertTrue(s.needs_prediction_pin(group))
        self.assertNotIn("predictiveMethod", cfg["cpuUtilization"])
        for drift in ({"mode": "ON"}, {"maxNumReplicas": 9}, {"cpuUtilization": {"utilizationTarget": 0.7}},
                      {"cpuUtilization": {"utilizationTarget": 0.6, "predictiveMethod": "OPTIMIZE_AVAILABILITY"}},
                      {"unknown": True}):
            with self.subTest(drift=drift):
                self.assertFalse(s.needs_prediction_pin({"autoscaler": {"autoscalingPolicy": {**cfg, **drift}}}))

    def test_no_shrunken_member_set_can_pass(self):
        with (mock.patch.object(s, "group", return_value={"status": {"isStable": True}, "targetSize": 5}),
              mock.patch.object(s, "record", return_value=[]), self.assertRaisesRegex(ValueError, "incomplete")):
            s.verify_members()
