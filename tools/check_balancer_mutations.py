#!/usr/bin/env python3
"""Remove each gateway-balancer rule in turn on a disposable COPY; its test must fail.

Usage: python3 tools/check_balancer_mutations.py [name ...]

Each mutation is (name, file, exact original fragment, replacement, test). The
test is run on the untouched copy first (it must pass), then on the mutant (it
must fail), then on the restored copy. A mutant that does not compile or that
times out is build-broken, not killed. So is one whose code cannot run as
written: a name it uses is not defined, a call does not fit its function (a
builtin's too), a module has no such attribute, an import fails (in Python,
seen as raised in the copy's code even where that code catches it: run_gate),
or a command is not found (in a shell script's output), where the test did
not do so before: at the same place, the same file and line (each line of the
mutant at the line it was in the file: change_of), with the same error. The watch
runs in every Python process a test starts, a `python3 -c` program and a
file a test copies into a folder of its own included, and every gate suite
hands it to each environment it makes from nothing
(check_fresh_environments). Each kill says how its test failed: on an
assertion, or on an error, and which. The checkout is never altered.

Tests are named `<suite>:<Class.method>` (or `<suite>:<Class>`), or just the
suite for the shell one, or `go:<package>:<TestName>` for a Go test of
enclave-go (run with the GCP production build tags).

Besides the list below, every reader of gcloud's and the aws CLI's answers is
mutated mechanically (READERS, generated_mutations): each type check made to
pass, each default a missing field is read as dropped, each literal an empty
answer falls back to dropped, and each check of the value rule
(cloud_dns_records: identity, members, unique, one_of) made to let through
what it is there to stop. Every reader must also be swept by
malformed_answers.value_shapes (malformed_answers.SWEPT,
check_every_reader_is_swept).
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R = "tools/reconcile-enclave-dns.py"
B = "tools/gcp_gateway_balancer.py"
SYNC = "tools/sync-route53-api-aliases.py"
DEPLOY = "tools/deploy-gcp-mig.sh"
SECONDARY = "tools/roll-secondary-region.sh"
RECOVER = "tools/recover-gcp-region.sh"
WAIT = "tools/wait-canonical-drained.sh"
CLEANUP = "tools/cleanup-enclave-rollout-drains.sh"
AUTOSCALER = "tools/gcp-mig-autoscaler.sh"
TAG = "tools/tag-proxy-line-image.sh"
ROLLOUT = ".github/workflows/deploy-enclave-gcp.yml"
MODE = ".github/workflows/set-gateway-balancer-mode.yml"
SCHEDULED = ".github/workflows/reconcile-enclave-dns.yml"
DOCKER = "tools/Dockerfile.reconciler"
# The one rule every tool here reads a Cloud DNS record set by.
RULE = "tools/cloud_dns_records.py"
T_RECONCILE = "tools/test_reconcile_balancer.py"
# Loads the verifier: needs its locked dependencies, as in ci.yml.
T_CONTRACT = "tools/test_reconcile_verifier_contract.py"
T_MODULE = "tools/test_gcp_gateway_balancer.py"
T_OFF = "tools/test_balancer_off_is_today.py"
T_SYNC = "tools/test_sync_route53_balancer.py"
T_ALIASES = "tools/test_sync_route53_api_aliases.py"
T_AUTOSCALER = "tools/tests/test-gcp-mig-autoscaler.sh"
T_TRUST = "tools/test_write_trust_artifacts.py"
T_RECOVER = "tools/test_recover_gcp_region.py"
T_WAVE = "tools/test_secondary_wave.py"
# This harness, and its own tests: what counts as a kill (review, round 11).
CHECKER = "tools/check_balancer_mutations.py"
T_CHECKER = "tools/test_check_balancer_mutations.py"
T_DNS = "tools/test_reconcile_enclave_dns.py"
HEALTH = "enclave-go/cmd/enclave/shutdown.go"
HTTPIO = "enclave-go/cmd/enclave/http_io.go"
TRUST = "tools/write-trust-artifacts.py"
LIB = "tools/enclave-rollout-drain-lib.sh"
MAIN = "enclave-go/cmd/enclave/main.go"
STOCKOUT = ".github/workflows/relieve-mig-stockout.yml"
PAIR = ("uv run --script tools/reconcile-enclave-dns.py --apply\n"
        "          python3 tools/sync-route53-api-aliases.py --apply\n")
GO_ENCLAVE = "go:./cmd/enclave"

# No mutant here changes a cleanup: what is removed (rm, rmdir, rmtree,
# unlink, any remove, the reconciler's clear_membership, the library's
# end_pass_handover), when, or
# which file or folder it acts on (where a handover is made or named). One
# such mutant once removed a shared temporary folder. Each of those behaviours
# is asserted by its own test instead:
#   - a folder of another shape is never removed, and the pass's own always
#     is, none named under set -u and one whose name starts with a dash
#     included: test_sync_route53_balancer.py CallerTests.
#     test_only_a_folder_new_pass_handover_made_is_removed,
#     test_the_cleanup_with_no_file_named_under_set_u_is_a_warning,
#     test_a_handover_folder_whose_name_starts_with_a_dash_is_removed and
#     test_each_call_hands_over_in_a_file_new_for_it;
#   - a recovery's every pass gets a file new for it, removed after it:
#     test_recover_gcp_region.py RecoverGCPRegionTests.
#     test_every_pass_hands_its_copy_a_file_new_for_it;
#   - the stockout finalizer's own file: CallerTests.
#     test_the_stockout_finalizer_copies_only_what_its_own_pass_handed_over;
#   - the reconciler clears an earlier file, never on a dry run, after
#     drains moved, and goes on when it cannot (test_reconcile_balancer.py
#     MembershipHandoverTests), names no default file and leaves no
#     temporary one (test_gcp_gateway_balancer.py MembershipTests).
# check_mutations_touch_no_cleanup below refuses to run a list that has one.
CLEANUP_PATTERN = re.compile(
    r"\brm\b|rmdir|rmtree|unlink|remove|clear_membership|end_pass_handover|new_pass_handover"
    r"|mktemp|mkdtemp|TemporaryDirectory|QUILL_MEMBERSHIP_FILE|RUNNER_TEMP|TMPDIR")

# Where the pass writes the membership records: the one choice, and its two places.
MEMBERSHIP_FIRST = "    membership_first = started is not None and not CANONICAL_GEO and not below_the_floor\n"
EARLY_MEMBERSHIP = "            if membership_first:\n                membership()\n"
LATE_MEMBERSHIP = "                    if not membership_first:\n                        membership()\n"

MUTATIONS = [
    # The setting and the record ------------------------------------------
    ("off written as the new version", B,
     '    if mode == "off":\n        return ["v2"]',
     '    if mode == "off":\n        return [PUBLISHED_VERSION, "balancer=off"]',
     f"{T_MODULE}:SettingTests.test_off_is_written_as_the_payload_from_before_the_balancer"),
    ("an unknown mode read as a known one", B,
     '        if key == "balancer" and separator and mode in {"mixed", "only"}:',
     '        if key == "balancer" and separator:',
     f"{T_MODULE}:SettingTests.test_v3_names_a_mode_that_publishes_and_nothing_else"),
    ("a published setting written under the old version", B,
     'PUBLISHED_VERSION = "v3"', 'PUBLISHED_VERSION = "v2"',
     f"{T_RECONCILE}:RecordTests.test_mixed_and_only_are_a_new_version_that_keeps_the_drains"),
    ("a published setting written so that old code can read it", B,
     '        return [PUBLISHED_VERSION, f"balancer={mode}"]',
     '        return ["v2"]',
     f"{T_RECONCILE}:OldCodeLockoutTests.test_a_pass_writes_no_record_while_the_balancer_is_published"),
    ("a published setting whose drain flags old code can run", B,
     '        return [PUBLISHED_VERSION, f"balancer={mode}"]',
     '        return ["v2"]',
     f"{T_RECONCILE}:OldCodeLockoutTests.test_its_drain_flags_fail_so_its_rollout_cannot_start"),
    ("the drain flag drops the setting from the record", R,
     "    set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, mode))\n    if not enabled:",
     "    set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))\n    if not enabled:",
     f"{T_RECONCILE}:DrainFlagTests.test_set_takes_the_region_out_then_waits_then_records_the_drain"),
    ("the setting left out of the re-check before a write", R,
     "        require_drains_unchanged(_PINNED_DRAINS, mode=_PINNED_MODE)",
     "        require_drains_unchanged(_PINNED_DRAINS)",
     f"{T_RECONCILE}:WithdrawnTests.test_a_setting_that_changes_during_the_pass_stops_every_write"),
    ("the pass does not pin the setting", R,
     "        with pinned_drains(persistent, mode=balancer_mode):",
     "        with pinned_drains(persistent):",
     f"{T_RECONCILE}:WithdrawnTests.test_a_setting_that_changes_during_the_pass_stops_every_write"),
    # off is today ---------------------------------------------------------
    ("the balancer evaluated with the setting off", R,
     '    if balancer_mode != "off":\n        ends = ',
     '    if True:\n        ends = ',
     f"{T_RECONCILE}:OffIsTheReconcilerFromBeforeTheBalancer.test_every_scenario_is_identical_and_touches_no_balancer"),
    ("the derived names handed a publisher with the setting off", R,
     '        return {} if publisher is None else {"publisher": publisher}',
     '        return {"publisher": publisher}',
     f"{T_RECONCILE}:PublishedTests.test_the_derived_names_are_handed_the_publisher_and_off_is_handed_nothing"),
    ("a drain touches capacity with the setting off", R,
     '    if mode == "off" and not balancer_engaged(mode):\n        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))\n        return drains',
     '    if False:\n        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))\n        return drains',
     f"{T_RECONCILE}:DrainFlagTests.test_with_the_setting_off_no_capacity_is_touched_once_no_record_holds_the_balancer"),
    ("with the setting off a drain leaves capacity alone while a record holds the balancer", R,
     '    if mode == "off" and not balancer_engaged(mode):\n        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))',
     '    if mode == "off":\n        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))',
     f"{T_RECONCILE}:DrainFlagTests.test_with_the_setting_off_drains_follow_the_balancer_while_a_record_holds_it"),
    ("with the setting off a record that holds the balancer is ignored", R,
     '    if held:\n        log(\n            f"balancer: the setting is off, but {held} still hold',
     '    if False:\n        log(\n            f"balancer: the setting is off, but {held} still hold',
     f"{T_RECONCILE}:DrainFlagTests.test_with_the_setting_off_drains_follow_the_balancer_while_a_record_holds_it"),
    ("with the setting off records that cannot be read count as free of the balancer", R,
     '            f"balancer\'s address could not be read ({exc}); drains still follow the balancer"\n        )\n        return True',
     '            f"balancer\'s address could not be read ({exc}); drains still follow the balancer"\n        )\n        return False',
     f"{T_RECONCILE}:DrainFlagTests.test_with_the_setting_off_drains_follow_the_balancer_while_a_record_holds_it"),
    ('only the canonical record is looked at for the balancer', R,
     '    records = [(DNS_ZONE, RECORD), *CANONICAL_MIRRORS]\n',
     '    records = [(DNS_ZONE, RECORD)]\n',
     f"{T_RECONCILE}:DrainFlagTests.test_whether_a_record_holds_the_balancer_is_read_from_the_records_and_its_address"),
    ("a roll's update policy changed for a group with no autoscaler", DEPLOY,
     '    --update-policy-max-surge="$ROLLOUT_SURGE" \\',
     '    --update-policy-max-surge="4" \\',
     f"{T_OFF}:OffIsToday.test_every_scenario_issues_the_fixtures_commands_and_only_adds_listed_reads"),
    ("a gate's command edited", ROLLOUT,
     "--duration-min 3 --rollback-after 3 --skip-baseline --initial-grace-sec 60",
     "--duration-min 3 --rollback-after 3 --skip-baseline --initial-grace-sec 30",
     f"{T_OFF}:OffIsToday.test_the_rollout_jobs_steps_and_gates_are_the_fixtures"),
    ("the primary's suspend line does something else", ROLLOUT,
     "          bash tools/gcp-mig-autoscaler.sh suspend us-central1 quill-enclave-mig-us\n",
     "          bash tools/gcp-mig-autoscaler.sh detach us-central1 quill-enclave-mig-us\n",
     f"{T_OFF}:OffIsToday.test_the_rollout_jobs_steps_and_gates_are_the_fixtures"),
    # P1 to P5 -------------------------------------------------------------
    ("P1 GEO routing no longer withdraws", R,
     '    if CANONICAL_GEO:\n        reasons.append("GEO routing is on; the balancer is not published together with it")\n    try:\n',
     '    if False:\n        reasons.append("GEO routing is on; the balancer is not published together with it")\n    try:\n',
     f"{T_RECONCILE}:WithdrawnTests.test_p1_geo_routing_and_the_balancer_are_not_published_together"),
    ("P2 the proxies are not asked", R,
     "    try:\n        balancer.require_proxies_write_the_line()\n    except (balancer.Refused, balancer.Unreadable) as exc:\n        reasons.append(str(exc))",
     "    try:\n        pass\n    except (balancer.Refused, balancer.Unreadable) as exc:\n        reasons.append(str(exc))",
     f"{T_RECONCILE}:WithdrawnTests.test_p2_the_address_the_proxies_and_the_marker"),
    ("P2 a proxy refusal is ignored", R,
     "    except (balancer.Refused, balancer.Unreadable) as exc:\n        reasons.append(str(exc))\n    try:\n        service = balancer.backend_service()",
     "    except (balancer.Refused, balancer.Unreadable) as exc:\n        pass\n    try:\n        service = balancer.backend_service()",
     f"{T_RECONCILE}:WithdrawnTests.test_p2_the_address_the_proxies_and_the_marker"),
    ("P2 the capacity owner marker is not required", R,
     "    if not balancer.capacity_is_owned_by_the_rollout(service):\n        reasons.append(",
     "    if False:\n        reasons.append(",
     f"{T_RECONCILE}:WithdrawnTests.test_p2_the_address_the_proxies_and_the_marker"),
    ("P2 an unreadable address still publishes", R,
     "    except balancer.Unreadable as exc:\n        reasons.append(str(exc))\n    # The alarm first",
     "    except balancer.Unreadable as exc:\n        pass\n    # The alarm first",
     f"{T_RECONCILE}:WithdrawnTests.test_p2_the_address_the_proxies_and_the_marker"),
    ("P3 a backend outside the inventory is accepted", R,
     "        if backend.region not in known or groups.get(backend.region) != backend.group:",
     "        if False:",
     f"{T_RECONCILE}:WithdrawnTests.test_p3_backends_must_be_inventory_groups_with_a_readable_capacity"),
    ("P3 an unknown capacity is taken as serving", R,
     "        elif backend.capacity is None:\n            reasons.append(f\"{backend.region}'s backend has no readable capacity\")\n",
     "        elif backend.capacity is None:\n            serving.append(backend)\n",
     f"{T_RECONCILE}:WithdrawnTests.test_p3_backends_must_be_inventory_groups_with_a_readable_capacity"),
    ("P3 a drained region that is still a target is accepted", R,
     "            if backend.capacity != 0:\n                inconsistent = True",
     "            if False:\n                inconsistent = True",
     f"{T_RECONCILE}:WithdrawnTests.test_p3_a_drained_region_that_is_still_a_target_fails_the_pass"),
    ("P3 the inconsistency does not fail the pass", R,
     "        if publisher.verdict.inconsistent:\n            return 1",
     "        if publisher.verdict.inconsistent:\n            pass",
     f"{T_RECONCILE}:WithdrawnTests.test_p3_a_drained_region_that_is_still_a_target_fails_the_pass"),
    ("P4 a target the reconciler never reached is ignored", R,
     "            elif found is None:\n                reasons.append(",
     "            elif False:\n                reasons.append(",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_every_target_must_have_been_attested_by_address"),
    ("P4 a backend with no health answer is ignored", R,
     "        if backend.region not in members:\n            reasons.append(",
     "        if backend.region not in members:\n            continue\n            reasons.append(",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_every_target_must_have_been_attested_by_address"),
    ("P4 a target that does not attest is ignored", R,
     '                reasons.append(f"balancer target {name} in {backend.region} does not attest")',
     "                pass",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_a_target_that_does_not_attest_withdraws_the_balancer"),
    ("P4 the capability tags are ignored", R,
     "    capable_list = [digest for digest in allowed if digest in capable]",
     "    capable_list = list(allowed)",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_only_images_marked_as_reading_the_line_may_stand_behind_it"),
    ("P4 targets are not asked to prove a marked image", R,
     "    elif targets and capable_list != list(allowed):",
     "    elif False:",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_only_images_marked_as_reading_the_line_may_stand_behind_it"),
    ("P4 the floor of healthy targets is dropped", R,
     "    if healthy < MIN_HEALTHY:\n        reasons.append(",
     "    if False:\n        reasons.append(",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_fewer_than_the_floor_of_healthy_targets"),
    ("P4 an unhealthy target counts as healthy", R,
     '                healthy += state == "HEALTHY"',
     "                healthy += 1",
     f"{T_RECONCILE}:WithdrawnTests.test_p4_fewer_than_the_floor_of_healthy_targets"),
    ("P4 a region at capacity 0 still counts", R,
     "        elif backend.capacity > 0:\n            serving.append(backend)",
     "        elif True:\n            serving.append(backend)",
     f"{T_RECONCILE}:PublishedTests.test_a_region_at_capacity_0_without_a_drain_is_out_of_the_balancer_only"),
    ("P5 the control handshake is not required", R,
     '        elif not balancer.control_handshake(address, API_HOST.rstrip(".")):',
     "        elif False:",
     f"{T_RECONCILE}:WithdrawnTests.test_p5_a_path_that_does_not_complete_a_plain_handshake"),
    ("P5 the spoof probe is not run", R,
     '        if balancer.spoof_handshake(address, API_HOST.rstrip(".")):\n            emergency = True',
     "        if False:\n            emergency = True",
     f"{T_RECONCILE}:WithdrawnTests.test_p5_a_completed_spoof_handshake_is_the_emergency"),
    ("P5 the emergency is logged but the balancer still published", R,
     '            emergency = True\n            reasons.append("the gateway path check failed (B7)")',
     "            emergency = True",
     f"{T_RECONCILE}:WithdrawnTests.test_p5_a_completed_spoof_handshake_is_the_emergency"),
    ("P5 the emergency does not fail the pass", R,
     "        if publisher.verdict.emergency:\n            return BALANCER_EMERGENCY_STATUS",
     "        if publisher.verdict.emergency:\n            pass",
     f"{T_RECONCILE}:WithdrawnTests.test_p5_a_completed_spoof_handshake_is_the_emergency"),
    *[("P5 the emergency line is not logged", R,
       '            log(\n                "reconcile: EMERGENCY gateway path check failed',
       '            str(\n                "reconcile: EMERGENCY gateway path check failed',
       gate) for gate in (
        f"{T_RECONCILE}:WithdrawnTests.test_p5_a_completed_spoof_handshake_is_the_emergency",
        f"{T_RECONCILE}:CheckDeadlineTests.test_the_b7_alarm_is_raised_whatever_becomes_of_the_rest_of_the_check",
        f"{T_RECONCILE}:CommandLineTests.test_status_raises_the_b7_alarm_once_and_exits_1",
    )],
    ("P5 the emergency line is logged again outside a pass", R,
     '    publisher.require_canonical(API_HOST.rstrip("."))\n    return publisher\n',
     "    if publisher.verdict.emergency:\n"
     '        log("reconcile: EMERGENCY gateway path check failed (B7); see docs/runbooks/gateway-balancer.md")\n'
     '    publisher.require_canonical(API_HOST.rstrip("."))\n    return publisher\n',
     f"{T_RECONCILE}:CommandLineTests.test_status_raises_the_b7_alarm_once_and_exits_1"),
    ("--balancer-status exits with the emergency's status", R,
     '        print("  - " + _redacted(reason))\n    return 1\n',
     '        print("  - " + _redacted(reason))\n    return BALANCER_EMERGENCY_STATUS\n',
     f"{T_RECONCILE}:CommandLineTests.test_status_raises_the_b7_alarm_once_and_exits_1"),
    ("P5 the emergency line is logged again where the verdict is read", R,
     "    verdict = publisher.verdict\n    if publisher.eligible:\n",
     "    verdict = publisher.verdict\n    if verdict.emergency:\n"
     '        log("reconcile: EMERGENCY gateway path check failed (B7); see docs/runbooks/gateway-balancer.md")\n'
     "    if publisher.eligible:\n",
     f"{T_RECONCILE}:CheckDeadlineTests.test_the_b7_alarm_is_raised_whatever_becomes_of_the_rest_of_the_check"),
    ("what cannot be read is published", R,
     "    except balancer.Unreadable as exc:\n        reasons.append(str(exc))\n        return verdict()",
     "    except balancer.Unreadable as exc:\n        return verdict()",
     f"{T_RECONCILE}:WithdrawnTests.test_what_cannot_be_read_is_not_published"),
    ("the withdrawal line is not logged", R,
     '            f"reconcile: BALANCER WITHDRAWN (setting {publisher.mode}): "',
     '            f"reconcile: balancer not published ({publisher.mode}): "',
     f"{T_RECONCILE}:WithdrawnTests.test_p5_a_path_that_does_not_complete_a_plain_handshake"),
    # Q1, Q2 ---------------------------------------------------------------
    ("Q2 the canonical name is not attested through the balancer", R,
     "        if self.eligible and not self._attests_through(host):",
     "        if False:",
     f"{T_RECONCILE}:WithdrawnTests.test_attestation_through_the_balancer_decides_for_every_name"),
    ("Q2 a derived name is not attested through the balancer", R,
     "            if not self._attests_through(host):\n",
     "            if False:\n",
     f"{T_RECONCILE}:PublisherTests.test_q2_one_host_of_a_name_failing_keeps_the_whole_name_on_instances"),
    ("Q2 the exporter binding is waived through the balancer", R,
     "                require_exporter=True,\n            )\n        return self._through[host]",
     "                require_exporter=False,\n            )\n        return self._through[host]",
     f"{T_RECONCILE}:PublisherTests.test_q2_goes_through_the_address_with_the_exporter_binding_required"),
    ("the verifier always waives the exporter binding", R,
     '            *([] if require_exporter else ["--no-require-exporter-binding"]),',
     '            "--no-require-exporter-binding",',
     f"{T_RECONCILE}:PublisherTests."
     "test_instance_probes_are_unchanged_and_the_check_through_the_balancer_keeps_the_binding"),
    ("the check through the balancer is a command the verifier refuses", R,
     "                require_exporter=True,\n            )\n        return self._through[host]",
     "                confidential_host=host,\n                require_exporter=True,\n"
     "            )\n        return self._through[host]",
     f"{T_CONTRACT}:VerifierContractTests.test_every_command_a_pass_builds_is_accepted_by_the_verifier"),
    # The policy names never take the balancer's address --------------------
    *[("a policy name is judged like any other", R,
       "        if policy:\n            return qualified_ips\n",
       "        if False:\n            return qualified_ips\n",
       gate) for gate in (
        f"{T_RECONCILE}:PublisherTests.test_a_policy_name_never_takes_the_balancer_in_any_setting",
        f"{T_RECONCILE}:PolicyNameTests.test_in_every_setting_a_policy_name_holds_the_instances_that_passed_its_probe",
        f"{T_RECONCILE}:PolicyNameTests.test_an_instance_leaving_its_group_is_in_no_policy_name",
        f"{T_RECONCILE}:PolicyNameTests.test_a_readmitted_region_cannot_put_a_policy_name_on_the_balancer",
        f"{T_RECONCILE}:PolicyNameTests."
        "test_nothing_trusted_goes_through_the_balancer_and_its_probes_use_only_the_signed_set",
        f"{T_CONTRACT}:VerifierContractTests.test_every_command_a_pass_builds_is_accepted_by_the_verifier",
        f"{T_CONTRACT}:ThroughTheRealVerifierTests."
        "test_a_policy_name_never_takes_the_balancer_whatever_its_path_would_pass",
    )],
    ("the confidential and trusted names are handed over as plain names", R,
     '        publish = publisher.addresses(f"{tier} names", list(hosts), ips, policy=True)',
     '        publish = publisher.addresses(f"{tier} names", list(hosts), ips)',
     f"{T_RECONCILE}:DerivedNameTests.test_the_confidential_names_keep_their_instances_in_every_setting"),
    ("the trusted names are handed over as plain names", R,
     '        publish = publisher.addresses(f"{tier} names", list(hosts), ips, policy=True)',
     '        publish = publisher.addresses(f"{tier} names", list(hosts), ips, policy=not trusted_only)',
     f"{T_RECONCILE}:DerivedNameTests.test_the_trusted_tier_asks_for_its_own_hosts_and_keeps_its_instances"),
    ("NYTE's confidential name is handed over as a plain name", R,
     '                    f"NYTE {host}", [host], ips, policy=host == NYTE_API_HOSTS[1],',
     '                    f"NYTE {host}", [host], ips, policy=False,',
     f"{T_RECONCILE}:DerivedNameTests.test_each_nyte_name_is_judged_alone"),
    ("a leaving instance keeps its policy names", R,
     "            healthy = [inst for inst in healthy if inst[\"name\"] not in leaving]",
     "            pass",
     f"{T_RECONCILE}:PolicyNameTests.test_an_instance_leaving_its_group_is_in_no_policy_name"),
    ("a tier's instances are probed for its first host alone", R,
     "    for name in hosts:\n        _halt(halted)",
     "    for name in hosts[:1]:\n        _halt(halted)",
     f"{T_RECONCILE}:DerivedNameTests.test_the_confidential_names_keep_their_instances_in_every_setting"),
    ("attest runs a command other than the one that is built", R,
     "                    verifier_command(ip, digest, api_host, confidential_host=confidential_host,\n"
     "                                     require_exporter=require_exporter),",
     "                    verifier_command(ip, digest, api_host, confidential_host=confidential_host,\n"
     "                                     require_exporter=True),",
     f"{T_RECONCILE}:PublisherTests.test_attest_runs_exactly_the_command_that_is_built"),
    ("Q2 the balancer is attested against every accepted image", R,
     "                self.verdict.capable,\n                api_host=host,",
     '                "",\n                api_host=host,',
     f"{T_RECONCILE}:PublisherTests.test_q2_goes_through_the_address_with_the_exporter_binding_required"),
    ("Q1 a target that did not qualify for the name is ignored", R,
     "        if outside:\n            log(",
     "        if False:\n            log(",
     f"{T_RECONCILE}:PublisherTests.test_q1_every_target_must_be_in_the_names_own_qualified_set"),
    ("an ineligible balancer is published anyway", R,
     "        if not self.eligible:\n            return qualified_ips\n        outside",
     "        if False:\n            return qualified_ips\n        outside",
     f"{T_RECONCILE}:PublisherTests.test_an_ineligible_balancer_publishes_the_instance_set_untouched"),
    ("mixed publishes the balancer alone", R,
     '        if self.mode == "only":\n            return [self.verdict.address]',
     "        if True:\n            return [self.verdict.address]",
     f"{T_RECONCILE}:PublishedTests.test_mixed_publishes_the_balancer_beside_the_attested_instances"),
    ("only keeps the instance addresses", R,
     '        if self.mode == "only":\n            return [self.verdict.address]',
     "        if False:\n            return [self.verdict.address]",
     f"{T_RECONCILE}:PublishedTests.test_only_publishes_the_balancer_alone_and_passes_the_floor"),
    ("the floor is dropped when the setting is only", R,
     "\n    below_the_floor = not healthy_ips or (not CANONICAL_GEO and len(healthy_ips) < MIN_HEALTHY)\n",
     '\n    below_the_floor = balancer_mode != "only" and (not healthy_ips or (not CANONICAL_GEO and len(healthy_ips) < MIN_HEALTHY))\n',
     f"{T_RECONCILE}:WithdrawnTests.test_only_keeps_the_floor_when_the_balancer_is_withdrawn"),
    # The address is never printed ------------------------------------------
    ("log lines are not redacted", R,
     '    sys.stderr.write(_redacted(msg) + "\\n")\n',
     '    sys.stderr.write(msg + "\\n")\n',
     f"{T_RECONCILE}:PublishedTests.test_the_address_is_never_printed"),
    ("a log line's newline is a write of its own", R,
     '    sys.stderr.write(_redacted(msg) + "\\n")\n',
     "    print(_redacted(msg), file=sys.stderr)\n",
     f"{T_RECONCILE}:CommandLineTests.test_a_line_is_logged_in_one_write"),
    ("a log line waits for the next", R,
     '    sys.stderr.write(_redacted(msg) + "\\n")\n    sys.stderr.flush()\n',
     '    sys.stderr.write(_redacted(msg) + "\\n")\n',
     f"{T_RECONCILE}:CommandLineTests.test_a_line_is_logged_in_one_write"),
    ("the pass forgets which address to redact", R,
     '            "no address is printed while it is unknown")\n        return\n'
     '    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = address, False\n',
     '            "no address is printed while it is unknown")\n        return\n'
     '    _BALANCER_ADDRESS_UNREAD = False\n',
     f"{T_RECONCILE}:TheWayBackPrintsNoAddressTests.test_only_and_mixed_to_off_above_the_floor_print_no_address"),
    ("an uncaught error prints the address", R,
     "    if _redacted(printed) == printed:\n        return exc\n",
     "    if True:\n        return exc\n",
     f"{T_RECONCILE}:CommandLineTests.test_an_uncaught_error_does_not_print_the_address"),
    ("an uncaught failure's chain is not checked", R,
     "    printed = _printed(exc)\n    if _redacted(printed) == printed:",
     "    printed = _text(exc)\n    if _redacted(printed) == printed:",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_failure_chained_to_one_that_names_the_address_prints_no_address"),
    ("a cancellation while such a failure is handled is not checked", R,
     "    except BaseException as exc:\n        stopped = exc\n",
     "    except Exception as exc:\n        stopped = exc\n",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_cancellation_while_such_a_failure_is_handled_prints_no_address"),
    ("the reconciler's redacted failure chains the original", R,
     "    raise raised from None\n",
     "    raise raised from stopped\n",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_failure_chained_to_one_that_names_the_address_prints_no_address"),
    ("the reconciler's redacted failure loses its kind", R,
     "        replacement = type(exc)(message) if message != text else type(exc)(*exc.args)",
     "        replacement = RuntimeError(message)",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_an_exit_a_note_and_a_changed_drain_print_no_address_and_keep_their_kind"),
    ("the reconciler rebuilds a failure that names no address", R,
     "    if _redacted(printed) == printed:\n        return exc\n",
     "    if False:\n        return exc\n",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_failure_that_names_no_address_is_raised_as_it_was"),
    ("a kind made from other arguments stops the reconciler's redaction", R,
     "    except Exception:  # noqa: BLE001 - a kind made from other arguments\n"
     "        replacement = RuntimeError(message)\n",
     "    except Exception:  # noqa: BLE001 - a kind made from other arguments\n"
     "        raise\n",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_kind_that_cannot_be_made_from_a_message_is_raised_as_a_runtime_error"),
    ("the reconciler raises a replacement that still names the address", R,
     "    if _redacted(_printed(replacement)) != _printed(replacement):\n"
     "        replacement = RuntimeError(message)\n",
     "",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_replacement_that_still_names_it_is_a_runtime_error"),
    ("the reconciler cannot put a failure whose text fails into words", R,
     "        return type(exc).__name__\n",
     "        raise\n",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_a_failure_whose_own_text_fails_keeps_its_kind"),
    ("an error is cut before it is redacted (a read)", R,
     "error={_redacted(last_error)[:500]}",
     "error={last_error[:500]}",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests.test_an_error_cut_short_is_redacted_before_it_is_cut"),
    ("an error is cut before it is redacted (a membership marker)", R,
     "error={_redacted(failure)[:500]}",
     "error={failure[:500]}",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests.test_an_error_cut_short_is_redacted_before_it_is_cut"),
    ("an error is cut before it is redacted (a membership record)", R,
     "error={_redacted(str(exc))[:500]}",
     "error={str(exc)[:500]}",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests.test_an_error_cut_short_is_redacted_before_it_is_cut"),
    ("the status flag prints the address", R,
     '        print("  - " + _redacted(reason))',
     '        print("  - " + reason)',
     f"{T_RECONCILE}:CommandLineTests.test_status_says_why_without_the_address"),
    ("the status flag prints every address while it is unknown", R,
     '        print("  - " + _redacted(reason))',
     '        print("  - " + balancer.redact(reason, _BALANCER_ADDRESS))',
     f"{T_RECONCILE}:CommandLineTests.test_status_says_why_without_the_address"),
    ("the start of the run waits out every retry", R,
     "            attempts=1, deadline=balancer._monotonic() + REDACTION_READ_SECONDS,\n",
     "",
     f"{T_RECONCILE}:TheAddressIsReadOnceABoundedReadTests."
     "test_the_start_reads_once_briefly_and_a_publishing_pass_reuses_it"),
    ("an unexpected failure to read it refuses the run", R,
     "    except Exception as exc:  # noqa: BLE001 - never refuses a run\n",
     "    except (balancer.Unreadable, OSError, ValueError, subprocess.SubprocessError) as exc:\n",
     f"{T_RECONCILE}:TheAddressIsReadOnceABoundedReadTests.test_no_failure_to_read_it_refuses_the_way_back"),
    ("a publishing pass reads the address again", R,
     "only if that short read failed.\n        address = _BALANCER_ADDRESS or balancer.address()",
     "only if that short read failed.\n        address = balancer.address()",
     f"{T_RECONCILE}:TheAddressIsReadOnceABoundedReadTests."
     "test_the_start_reads_once_briefly_and_a_publishing_pass_reuses_it"),
    ("the floor waits out a failed read again", R,
     "        address, unread = verdict.address, \"it could not be read in this run\"\n",
     "        address, unread = verdict.address or balancer.address(), \"it could not be read in this run\"\n",
     f"{T_RECONCILE}:TheAddressIsReadOnceABoundedReadTests."
     "test_below_the_floor_a_failed_read_is_not_waited_out_again"),
    ("the start of the run does not read the address", R,
     "    read_balancer_address()\n\n    if args.start_drain_region:",
     "\n    if args.start_drain_region:",
     f"{T_RECONCILE}:TheWayBackPrintsNoAddressTests.test_only_and_mixed_to_off_below_the_floor_print_no_address"),
    ("flags that do not go together are checked after the read", R,
     "    # Flags that do not go together are refused before anything is read.\n",
     "    read_balancer_address()\n",
     f"{T_RECONCILE}:TheAddressIsReadOnceABoundedReadTests."
     "test_flags_that_do_not_go_together_are_refused_before_anything_is_read"),
    ("the start read leaves the address printable while it runs", R,
     "    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = None, True\n    try:\n        address = balancer.address(",
     "    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = None, False\n    try:\n        address = balancer.address(",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_a_cancellation_during_the_start_read_prints_no_address"),
    ("a run starts with the address printable", R,
     "    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = None, True\n\n    def run() -> int:",
     "    _BALANCER_ADDRESS, _BALANCER_ADDRESS_UNREAD = None, False\n\n    def run() -> int:",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_the_lease_prints_and_raises_no_address"),
    ("the lease is outside the uncaught-failure check", R,
     "        return _without_the_address(run)",
     "        return run()",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_the_lease_prints_and_raises_no_address"),
    ("a module starts with the address printable", R,
     "redacted as if it could not be read.\n_BALANCER_ADDRESS_UNREAD = True\n",
     "redacted as if it could not be read.\n_BALANCER_ADDRESS_UNREAD = False\n",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_a_module_that_never_read_it_prints_no_address"),
    ("the reconciler's check skips a failure's own notes", R,
     '    every exception chained to it."""\n'
     '    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))\n\n\n'
     "def _without_the_address(run):",
     '    every exception chained to it."""\n'
     '    notes = exc.__dict__.pop("__notes__", None)\n    try:\n'
     '        return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))\n'
     "    finally:\n        if notes is not None:\n            exc.__notes__ = notes\n\n\n"
     "def _without_the_address(run):",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests."
     "test_an_exit_a_note_and_a_changed_drain_print_no_address_and_keep_their_kind"),
    ("--regions-only is refused only without a drain flag", R,
     "    if args.regions_only and not args.list_drain_regions:\n",
     "    if args.regions_only and not (args.list_drain_regions or args.set_drain_region or args.clear_drain_region):\n",
     f"{T_RECONCILE}:TheAddressIsReadOnceABoundedReadTests."
     "test_flags_that_do_not_go_together_are_refused_before_anything_is_read"),
    ("the copy's main() raises what stops it in clear", SYNC,
     "        raised = without_address(stopped, _redaction())\n",
     "        raised = stopped\n",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_cancellation_while_the_address_is_read_prints_no_address"),
    ("--withdrawal-only runs outside main()'s check", SYNC,
     "    try:\n        return _run()\n",
     "    if \"--withdrawal-only\" in sys.argv:\n        return withdrawal_only(apply=\"--apply\" in sys.argv)\n    try:\n        return _run()\n",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_cancellation_while_the_address_is_read_prints_no_address"),
    ("the copy prints a delegation failure in clear", SYNC,
     "confidential certificate delegation failed: {printable(exc)}",
     "confidential certificate delegation failed: {exc}",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_the_certificate_delegations_before_the_read_print_no_address"),
    ("an unknown address lets main() raise in clear", SYNC,
     "        raised = without_address(stopped, _redaction())\n",
     "        raised = without_address(stopped, _redaction()) if _redaction() is not None else stopped\n",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_the_certificate_delegations_before_the_read_print_no_address"),
    ("the copy prints every address before the view is read", SYNC,
     "        view = _VIEW[0] if _VIEW else _UNPRINTABLE",
     "        view = _VIEW[0] if _VIEW else BalancerView(None, True)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_a_run_that_never_read_the_balancer_prints_no_address"),
    ("a run keeps an earlier call's view", SYNC,
     "    _VIEW.clear()\n    _WITHDRAWAL_ADDRESS.clear()\n",
     "    _WITHDRAWAL_ADDRESS.clear()\n",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_second_run_in_the_process_starts_knowing_nothing"),
    ("main() forgets the address --withdrawal-only read", SYNC,
     "    _WITHDRAWAL_ADDRESS.append(address)\n",
     "",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_after_the_read_only_the_balancers_address_is_redacted"),
    ("the copy's handler bodies are outside main()'s check", SYNC,
     "    try:\n        return _run()\n    except BaseException as exc:\n",
     "    try:\n        return _run()\n    except Exception as exc:\n",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_cancellation_while_a_failure_is_reported_prints_no_address"),
    ("a run keeps the address an earlier --withdrawal-only read", SYNC,
     "    _VIEW.clear()\n    _WITHDRAWAL_ADDRESS.clear()\n",
     "    _VIEW.clear()\n",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_second_run_in_the_process_starts_knowing_nothing"),
    ("the copy checks what stops it inside the handler", SYNC,
     "    except BaseException as exc:\n        stopped = exc\n    failed: BaseException | None = None\n    try:\n"
     "        raised = without_address(stopped, _redaction())\n",
     "    except BaseException as exc:\n        stopped = exc\n        raised = without_address(stopped, _redaction())\n"
     "    failed: BaseException | None = None\n    try:\n        pass\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the copy's check lets a cancellation of its own through", SYNC,
     "    except BaseException as exc:  # noqa: BLE001 - a cancellation of the check too\n        failed = exc\n",
     "    except Exception as exc:  # noqa: BLE001 - a cancellation of the check too\n        failed = exc\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the copy's failed check raises its own failure", SYNC,
     "        raise value_free(stopped, failed) from None\n",
     "        raise failed\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the copy's failed check raises what stopped the run", SYNC,
     "        raise value_free(stopped, failed) from None\n",
     "        raise stopped\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the copy's cancelled check ends as the stopped run's kind", SYNC,
     "    if isinstance(failed, KeyboardInterrupt) or isinstance(exc, KeyboardInterrupt):\n",
     "    if isinstance(exc, KeyboardInterrupt):\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the copy's exit loses its status when its check fails", SYNC,
     "        return SystemExit(exc.code if exc.code is None or isinstance(exc.code, int) else UNCHECKED_FAILURE)\n",
     "        return SystemExit(1)\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the copy's exit keeps its message when its check fails", SYNC,
     "        return SystemExit(exc.code if exc.code is None or isinstance(exc.code, int) else UNCHECKED_FAILURE)\n",
     "        return SystemExit(exc.code)\n",
     f"{T_ALIASES}:AFailedCheckPrintsNoAddressTests.test_an_exit_whose_message_could_not_be_checked_fails_the_run_saying_so"),
    ("the reconciler checks what stops a run inside the handler", R,
     "    except BaseException as exc:\n        stopped = exc\n    failed: BaseException | None = None\n    try:\n"
     "        raised = _printable(stopped)\n",
     "    except BaseException as exc:\n        stopped = exc\n        raised = _printable(stopped)\n"
     "    failed: BaseException | None = None\n    try:\n        pass\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the reconciler hides the chain of a failure that names no address", R,
     "    if raised is stopped:\n        raise stopped\n    raise raised from None\n",
     "    raise raised from None\n",
     f"{T_RECONCILE}:AnUncaughtFailurePrintsNoAddressTests.test_a_failure_that_names_no_address_is_raised_as_it_was"),
    ("the reconciler's check lets a cancellation of its own through", R,
     "    except BaseException as exc:  # noqa: BLE001 - a cancellation of the check too\n        failed = exc\n",
     "    except Exception as exc:  # noqa: BLE001 - a cancellation of the check too\n        failed = exc\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the reconciler's failed check raises its own failure", R,
     "        raise _value_free(stopped, failed) from None\n",
     "        raise failed\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the reconciler's failed check raises what stopped the run", R,
     "        raise _value_free(stopped, failed) from None\n",
     "        raise stopped\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the reconciler's cancelled check ends as the stopped run's kind", R,
     "    if isinstance(failed, KeyboardInterrupt) or isinstance(exc, KeyboardInterrupt):\n",
     "    if isinstance(exc, KeyboardInterrupt):\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the reconciler's exit loses its status when its check fails", R,
     "        return SystemExit(exc.code if exc.code is None or isinstance(exc.code, int) else UNCHECKED_FAILURE)\n",
     "        return SystemExit(1)\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_cancellation_or_an_error_in_the_check_prints_no_address"),
    ("the reconciler's exit keeps its message when its check fails", R,
     "        return SystemExit(exc.code if exc.code is None or isinstance(exc.code, int) else UNCHECKED_FAILURE)\n",
     "        return SystemExit(exc.code)\n",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_what_is_raised_in_place_keeps_only_the_kind"),
    ("a changed drain whose check failed is another failure", R,
     "    if isinstance(exc, DrainsChangedError):\n        return DrainsChangedError(UNCHECKED_FAILURE)\n",
     "",
     f"{T_RECONCILE}:AFailedCheckPrintsNoAddressTests.test_a_changed_drain_whose_check_failed_is_still_one"),
    ("a setting's refusal quotes its value", R,
     "        return kind(text)\n    except ValueError:\n        pass\n",
     "        return kind(text)\n    except ValueError:\n        raise\n",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_a_setting_that_is_no_number_is_refused_without_its_value"),
    ("a setting's refusal has its value chained to it", R,
     "        pass\n    raise ValueError(f\"{name} must be",
     "        raise ValueError(f\"{name} must be",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_a_setting_that_is_no_number_is_refused_without_its_value"),
    ("a number setting is read as before", R,
     "TTL = _setting(\"QUILL_DNS_TTL\", \"60\", int)",
     "TTL = int(os.environ.get(\"QUILL_DNS_TTL\", \"60\"))",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_every_number_setting_is_read_without_its_value_in_a_refusal"),
    ("the copy's parser prints the refused argument", SYNC,
     "        super().error(_redact(message, None))",
     "        super().error(message)",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_refused_argument_is_printed_redacted"),
    ("the copy uses argparse's own parser", SYNC,
     "    parser = _Parser()",
     "    parser = argparse.ArgumentParser()",
     f"{T_ALIASES}:BeforeTheAddressIsKnownTests.test_a_refused_argument_is_printed_redacted"),
    ("the reconciler's parser prints the refused argument", R,
     "        super().error(_redacted(message))",
     "        super().error(message)",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_a_refused_argument_is_printed_redacted"),
    ("the reconciler uses argparse's own parser", R,
     "    ap = _Parser()",
     "    ap = argparse.ArgumentParser()",
     f"{T_RECONCILE}:BeforeTheReadNothingIsKnownTests.test_a_refused_argument_is_printed_redacted"),
    ("a drain timeout prints the whole canonical record", WAIT,
     'comm -12 "${tmp_dir}/region" "${tmp_dir}/canonical" >&2 || true',
     'cat "${tmp_dir}/canonical" >&2 || true',
     f"{T_DNS}:GeoReaderTests.test_shell_drain_gate_timeout_prints_the_regions_addresses_and_a_count"),
    ("an address that cannot be read lets every address print", R,
     '        return _IPV4_RUN.sub("<address>", text)',
     "        return text",
     f"{T_RECONCILE}:TheWayBackPrintsNoAddressTests.test_a_failed_write_on_the_way_back_prints_no_address"),
    ("a record is printed whole while the address is unknown", R,
     '        return f"<{len(ips)} address(es)>"',
     "        return str(ips)",
     f"{T_RECONCILE}:TheWayBackPrintsNoAddressTests.test_only_and_mixed_to_off_above_the_floor_print_no_address"),
    ("an address that cannot be read stops the way back", R,
     '            "no address is printed while it is unknown")\n        return\n',
     '            "no address is printed while it is unknown")\n        raise\n',
     f"{T_RECONCILE}:TheWayBackPrintsNoAddressTests.test_set_balancer_mode_off_prints_no_address_and_is_never_refused"),
    ("a failed read quotes gcloud", B,
     '                last = f"exit status {result.returncode}"\n'
     '            elif not (result.stdout and result.stdout.strip()):\n',
     '                last = result.stderr\n'
     '            elif not (result.stdout and result.stdout.strip()):\n',
     f"{T_MODULE}:ReadTests.test_a_read_is_retried_and_then_gives_up_without_quoting_gcloud"),
    ("the standing probe says what it found", B,
     "    if spoof_handshake(target, host):\n        print(GENERIC_FAILURE)",
     '    if spoof_handshake(target, host):\n        print("the balancer took a caller PROXY line")',
     f"{T_MODULE}:StandingProbeTests.test_a_completed_handshake_fails_with_one_generic_line"),
    ("the Route 53 copy prints the address", SYNC,
     "    return balancer.redact(str(ips), view.address)",
     "    return str(ips)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_the_balancers_address_is_never_printed"),
    ("the Route 53 copy prints addresses it cannot tell apart", SYNC,
     "        return BalancerView(None, False, after_off)",
     "        return BalancerView(None, True, after_off)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_when_the_address_cannot_be_read_no_address_is_printed_or_trusted_alone"),
    # After an `off` pass: one bounded read, and a failed one still copies ---
    ("with off the copy's address read has no time limit", SYNC,
     "_balancer_address(attempts=1, timeout=REDACTION_READ_SECONDS), True, True)",
     "_balancer_address(attempts=1), True, True)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_with_the_setting_off_the_address_read_has_a_time_limit"),
    ("run_json drops its time limit", SYNC,
     "            text=True,\n            timeout=limit,\n",
     "            text=True,\n",
     f"{T_SYNC}:BalancerInTheSourceTests.test_with_the_setting_off_the_address_read_has_a_time_limit"),
    ("the copy's retries drop their time limit", SYNC,
     "            return run_json(command, timeout=timeout)",
     "            return run_json(command)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_with_the_setting_off_the_address_read_has_a_time_limit"),
    ("with off the Route 53 copy waits out every retry", SYNC,
     "_balancer_address(attempts=1, timeout=REDACTION_READ_SECONDS), True, True)",
     "_balancer_address(timeout=REDACTION_READ_SECONDS), True, True)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_with_the_setting_off_the_address_read_has_a_time_limit"),
    ("a command that runs out of time is raised as it is", SYNC,
     "    except subprocess.TimeoutExpired:\n"
     "        # Not chained, for the reason below: TimeoutExpired names the whole\n"
     "        # command too. A write that ran out of time may still land; the run\n"
     "        # fails, and the withdrawal reads every name again.\n"
     "        raise RuntimeError(f\"{' '.join(command[:3])} did not finish within {limit:g} s\") from None\n",
     "",
     f"{T_SYNC}:BalancerInTheSourceTests.test_with_the_setting_off_the_address_read_has_a_time_limit"),
    ("a command that runs out of time is named whole", SYNC,
     "        raise RuntimeError(f\"{' '.join(command[:3])} did not finish within {limit:g} s\") from None\n",
     "        raise RuntimeError(f\"{' '.join(command)} did not finish within {limit:g} s\") from None\n",
     f"{T_SYNC}:BalancerInTheSourceTests.test_no_command_runs_without_a_time_limit"),
    ("a command given no time limit runs without one", SYNC,
     "    limit = COMMAND_TIMEOUT_SECONDS if timeout is None else timeout\n",
     "    limit = timeout\n",
     f"{T_SYNC}:BalancerInTheSourceTests.test_no_command_runs_without_a_time_limit"),
    ("after an off pass a failed read still refuses the copy", SYNC,
     "    if view.address is None and not view.after_off:\n",
     "    if view.address is None:\n",
     f"{T_SYNC}:BalancerInTheSourceTests.test_after_an_off_pass_the_copy_goes_on_without_the_address"),
    ("a failed read forgets the pass before was off", SYNC,
     "        return BalancerView(None, False, after_off)",
     "        return BalancerView(None, False)",
     f"{T_SYNC}:BalancerInTheSourceTests.test_after_an_off_pass_the_copy_goes_on_without_the_address"),
    ("a pass with the setting on counts as off", SYNC,
     '        return handover().mode == "off"\n',
     '        return bool(handover().mode)\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_after_an_off_pass_the_copy_goes_on_without_the_address"),
    ("no usable handover counts as off", SYNC,
     '        return handover().mode == "off"\n    except ValueError:\n        return False\n',
     '        return handover().mode == "off"\n    except ValueError:\n        return True\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_after_an_off_pass_the_copy_goes_on_without_the_address"),
    ("after an off pass the read retries and does not stop", SYNC,
     "            return BalancerView(_balancer_address(attempts=1, timeout=REDACTION_READ_SECONDS), True, True)\n",
     "            return BalancerView(_balancer_address(), True, True)\n",
     f"{T_SYNC}:BalancerInTheSourceTests.test_in_every_setting_the_address_is_read_once_and_left_out"),
    # The handover says which setting the pass ran under -------------------
    ("a membership is written under no setting it can run under", B,
     '    if mode not in MODES:\n'
     '        raise ValueError("a pass runs under one of the settings (MODES)")\n',
     '',
     f"{T_MODULE}:MembershipTests.test_what_is_written_is_read_back"),
    ("a membership is written as off whatever the setting", B,
     '        "mode": mode,\n',
     '        "mode": "off",\n',
     f"{T_MODULE}:MembershipTests.test_what_is_written_is_read_back"),
    ("a membership is read back as off whatever it says", B,
     "frozenset(drained), mode, tuple(published))",
     'frozenset(drained), "off", tuple(published))',
     f"{T_MODULE}:MembershipTests.test_what_is_written_is_read_back"),
    ("a membership of no setting is read", B,
     "            and isinstance(listed, list) and mode in MODES):\n",
     "            and isinstance(listed, list)):\n",
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("the reconciler hands over off whatever the setting", R,
     "            _hand_over(handed_over, persistent, mode=balancer_mode, drains_moved=drains_moved)\n",
     '            _hand_over(handed_over, persistent, mode="off", drains_moved=drains_moved)\n',
     f"{T_RECONCILE}:MembershipHandoverTests.test_a_pass_with_the_setting_on_hands_over_what_attested"),
    ("the reconciler hands over mixed whatever the setting", R,
     "            balancer.write_membership(addresses, drained, mode=mode, published=_PUBLISHED)\n",
     '            balancer.write_membership(addresses, drained, mode="mixed", published=_PUBLISHED)\n',
     f"{T_RECONCILE}:MembershipHandoverTests.test_every_setting_hands_over_what_it_published_under_its_drains"),
    ("with off below the floor a failed start read is waited out again", R,
     '        address, unread = _BALANCER_ADDRESS, "it could not be read at the start of this run"\n',
     '        try:\n'
     '            address, unread = _BALANCER_ADDRESS or balancer.address(), ""\n'
     '        except balancer.Unreadable as exc:\n'
     '            address, unread = None, str(exc)\n',
     f"{T_RECONCILE}:WithdrawnTests.test_off_below_the_floor_a_failed_start_read_is_not_waited_out_again"),
    # The Route 53 guard ---------------------------------------------------
    ('the Route 53 copy stands in for any single address', SYNC,
     '    if values and all(_same_address(value) == view.address for value in values):',
     '    if len(values) == 1:',
     f"{T_SYNC}:BalancerInTheSourceTests.test_any_other_single_address_is_one_instance_and_refused"),
    ('the Route 53 copy refuses the balancer alone instead of standing in for it', SYNC,
     '        return attested_membership(view.address)\n',
     '        return normalized_ipv4([], minimum=MIN_HEALTHY), drains\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_the_balancer_alone_is_replaced_by_the_attested_membership_handed_over"),
    ('the Route 53 copy copies the balancer alone', SYNC,
     '        return attested_membership(view.address)\n',
     '        return [view.address], drains\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_the_balancer_alone_is_replaced_by_the_attested_membership_handed_over"),
    ('the Route 53 copy keeps the balancer beside instances', SYNC,
     '        return attested_membership(view.address)\n'
     '    kept = [value for value in bound if _same_address(value) != view.address]\n',
     '        return attested_membership(view.address)\n'
     '    kept = list(bound)\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_mixed_copies_the_instances_without_the_balancer"),
    ('the membership stand-in carries drains read now, not those it was computed under', SYNC,
     '        return normalized_ipv4(kept, minimum=MIN_HEALTHY), Drains(found.drained)',
     '        return normalized_ipv4(kept, minimum=MIN_HEALTHY), Drains(current_drains())',
     f"{T_SYNC}:BalancerInTheSourceTests.test_the_membership_carries_the_drains_it_was_computed_under"),
    ('the membership stand-in takes one address', SYNC,
     '        return normalized_ipv4(kept, minimum=MIN_HEALTHY), Drains(found.drained)',
     '        return normalized_ipv4(kept, minimum=1), Drains(found.drained)',
     f"{T_SYNC}:BalancerInTheSourceTests.test_without_a_current_membership_the_balancer_alone_is_refused"),
    ("the membership stand-in keeps the balancer's address", SYNC,
     '    kept = [value for value in found.addresses if _same_address(value) != address]',
     '    kept = list(found.addresses)',
     f"{T_SYNC}:BalancerInTheSourceTests.test_without_a_current_membership_the_balancer_alone_is_refused"),
    ('the copy copies what the pass did not publish', SYNC,
     '    bound = [value for value in values if _same_address(value) in published]',
     '    bound = list(values)',
     f"{T_SYNC}:BalancerInTheSourceTests.test_only_what_the_pass_published_is_copied"),
    ('a source the pass did not publish is copied as it stands', SYNC,
     '    published, drains = published_under(record)\n',
     '    try:\n'
     '        published, drains = published_under(record)\n'
     '    except NoMembership:\n'
     '        published, drains = frozenset(map(_same_address, values)), Drains(current_drains(), record)\n',
     f"{T_SYNC}:WithdrawalTests.test_after_mixed_to_off_below_the_floor_the_record_mixed_left_is_not_copied"),
    ('a pass that published nothing in the record counts as one that published it empty', SYNC,
     '    if published is None:\n'
     '        raise NoMembership(',
     '    if published is None:\n'
     '        published = frozenset()\n'
     '    if False:\n'
     '        raise NoMembership(',
     f"{T_SYNC}:WithdrawalTests.test_after_mixed_to_off_below_the_floor_the_record_mixed_left_is_not_copied"),
    ('no handover stands in for nothing to copy', SYNC,
     '    except balancer.MembershipAbsent as exc:\n'
     '        raise NoMembership(_text(exc)) from None',
     '    except balancer.MembershipAbsent as exc:\n'
     '        return balancer.Membership(None, frozenset(), "only")',
     f"{T_SYNC}:BalancerInTheSourceTests.test_without_a_current_membership_the_balancer_alone_is_refused"),
    ('a handover that cannot be used is taken for a missing one', SYNC,
     '    except ValueError as exc:\n'
     '        raise ValueError(f"what the reconcile pass handed over cannot be used',
     '    except ValueError as exc:\n'
     '        raise NoMembership(f"what the reconcile pass handed over cannot be used',
     f"{T_SYNC}:WithdrawalTests.test_a_source_with_nothing_published_does_not_keep_the_others_from_being_copied"),
    ('a stale membership stands in for the balancer', B,
     '    if age > MEMBERSHIP_MAX_AGE_SECONDS:',
     '    if False:',
     f"{T_SYNC}:BalancerInTheSourceTests.test_without_a_current_membership_the_balancer_alone_is_refused"),
    ('drains that cannot be read pass the drain check', SYNC,
     '        raise DrainsMoved(f"the drain record could not be read, so whether {subject} is still "',
     '        return\n'
     '        raise DrainsMoved(f"the drain record could not be read, so whether {subject} is still "',
     f"{T_SYNC}:DrainsBeforeEveryWriteTests.test_a_drain_record_that_cannot_be_read_before_a_write_stops_it"),
    ('the drain check ignores a changed drain', SYNC,
     '    if current != drains.regions:',
     '    if False:',
     f"{T_SYNC}:DrainsBeforeEveryWriteTests.test_a_drain_set_after_the_pass_stops_every_write"),
    ('the copy writes without checking the drains', SYNC,
     '                        # Stop if a drain was set or cleared since the pass\n'
     '                        # published what this copies: check_drains.\n'
     '                        check_drains(drained)\n',
     '',
     f"{T_SYNC}:DrainsBeforeEveryWriteTests.test_a_drain_set_after_the_pass_stops_every_write"),
    ('the copy checks the drains only for the membership stand-in', SYNC,
     '                        # Stop if a drain was set or cleared since the pass\n'
     '                        # published what this copies: check_drains.\n'
     '                        check_drains(drained)\n',
     '                        if drained.source is None:\n'
     '                            check_drains(drained)\n',
     f"{T_SYNC}:DrainsBeforeEveryWriteTests.test_a_drain_set_during_the_copy_stops_the_next_write_of_any_name"),
    ('a source the pass published nothing current in stops the sources after it', SYNC,
     '            except NoMembership as exc:\n'
     '                unpublished.append(exc)',
     '            except NoMembership as exc:\n'
     '                raise',
     f"{T_SYNC}:WithdrawalTests.test_a_source_with_nothing_published_does_not_keep_the_others_from_being_copied"),
    ('one name that fails stops its siblings in the copy', SYNC,
     '                except Exception as exc:  # noqa: BLE001 - one name never stops its siblings\n'
     '                    failures.append(exc)',
     '                except Exception as exc:  # noqa: BLE001 - one name never stops its siblings\n'
     '                    raise',
     f"{T_ALIASES}:AnyFailedCopyFollowsTheWithdrawalTests.test_a_failure_whose_address_cannot_be_read_says_so"),
    ('a source is copied under drains read now, not those it was published under', SYNC,
     '    return published, Drains(found.drained, record)',
     '    return published, Drains(current_drains(), record)',
     f"{T_SYNC}:DrainsBeforeEveryWriteTests.test_a_drain_set_after_the_pass_stops_every_write"),
    ('a source is copied under no drains', SYNC,
     '    return published, Drains(found.drained, record)',
     '    return published, Drains(frozenset(), record)',
     f"{T_SYNC}:BalancerInTheSourceTests.test_every_source_carries_the_drains_it_was_published_under"),
    ('a policy source carries no drains', SYNC,
     '        return normalized_ipv4(kept, minimum=0), drains',
     '        return normalized_ipv4(kept, minimum=0), Drains(frozenset(), record)',
     f"{T_SYNC}:BalancerInTheSourceTests.test_every_source_carries_the_drains_it_was_published_under"),
    ('the withdrawal checks the drains only when it takes the membership', SYNC,
     '        if drained is not None:\n'
     '            try:\n'
     '                check_drains(drained)',
     '        if False:\n'
     '            try:\n'
     '                check_drains(drained)',
     f"{T_SYNC}:WithdrawalTests.test_a_drain_set_after_the_membership_was_taken_stops_every_write_from_it"),
    ('the Route 53 copy looks for no balancer with the setting off', SYNC,
     '    after_off = _handed_over_off()\n'
     '    try:\n',
     '    after_off = _handed_over_off()\n'
     '    try:\n'
     '        if not any("balancer=" in str(row) for row in _read_json_with_retries(\n'
     '                ["gcloud", "dns", "record-sets", "list", "--project", PROJECT, "--zone", SOURCE_ZONE, "--name", balancer.STATE_RECORD, "--type", "TXT", "--format=json"])):\n'
     '            return BalancerView("192.0.2.255", True)\n',
     f"{T_SYNC}:WithdrawalTests.test_after_mixed_to_off_below_the_floor_the_record_mixed_left_is_not_copied"),
    ('the Route 53 copy trusts a source whose addresses it cannot tell apart', SYNC,
     '    if view.address is None and not view.after_off:\n'
     '        raise ValueError(f"{record} is not copied: {ADDRESS_UNREAD_FOR_COPY}")',
     '    if view.address is None and not view.after_off:\n'
     '        return normalized_ipv4(bound, minimum=MIN_HEALTHY), drains',
     f"{T_SYNC}:BalancerInTheSourceTests.test_when_the_address_cannot_be_read_no_address_is_printed_or_trusted_alone"),
    # Below the floor ------------------------------------------------------
    ("below the floor the balancer's address stays in the last-good records", R,
     '                replaced = canonical_below_the_floor(\n',
     '                replaced = False and canonical_below_the_floor(\n',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_the_balancers_address_leaves_the_last_good_records"),
    ("below the floor the emergency leaves the address published", R,
     "    if mode == \"only\" and not (verdict is not None and verdict.emergency):\n",
     "    if verdict is not None and verdict.emergency:\n        return\n"
     "    if mode == \"only\" and not (verdict is not None and verdict.emergency):\n",
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_the_emergency_takes_the_address_out_too"),
    ("below the floor only the canonical record loses the address", R,
     '    records += [(zone, record, "compatibility mirror") for zone, record in CANONICAL_MIRRORS]\n',
     "",
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_the_balancers_address_leaves_the_last_good_records"),
    ("below the floor only replaces the balancer alone", R,
     "    if mode == \"only\" and not (verdict is not None and verdict.emergency):\n",
     "    if False:\n",
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_only_keeps_the_balancer_alone"),
    ("below the floor off leaves the balancer alone in place", R,
     "    if mode == \"only\" and not (verdict is not None and verdict.emergency):\n",
     "    if mode != \"mixed\" and not (verdict is not None and verdict.emergency):\n",
     f"{T_RECONCILE}:WithdrawnTests.test_only_to_off_below_the_floor_publishes_the_one_instance_that_attests"),
    ("below the floor off leaves the balancer alone in place when it could be replaced", R,
     "            if standing is None:\n                standing = survivors()\n",
     "            if standing is None:\n                standing = ([], None)\n",
     f"{T_RECONCILE}:WithdrawnTests.test_only_to_off_below_the_floor_publishes_the_one_instance_that_attests"),
    ('below the floor mixed empties a record that is the balancer alone', R,
     '        elif alone:\n'
     '            _error(\n',
     '        elif alone:\n'
     '            kept, change = [], f"emptying {label} {record}"\n'
     '        elif False:\n'
     '            _error(\n',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_mixed_keeps_the_balancer_alone_and_says_so"),
    ("below the floor off empties a record that is the balancer alone", R,
     "            kept, unconfirmed = standing\n            if not kept:\n",
     "            kept, unconfirmed = standing\n            if False:\n",
     f"{T_RECONCILE}:WithdrawnTests.test_only_to_off_below_the_floor_with_no_instance_to_publish_keeps_it_and_fails_loudly"),
    ("below the floor stale per-region records stand in for the balancer alone", R,
     "            kept, unconfirmed = standing\n            if not kept:\n",
     "            kept, unconfirmed = standing\n"
     "            kept = kept or sorted({ip for region in sorted(GCP_ENCLAVE_REGIONS) for ip in current_dns_ips(\n"
     "                REGIONAL_ZONE, regional_host(region) + \".\")} - {address})\n"
     "            if not kept:\n",
     f"{T_RECONCILE}:WithdrawnTests.test_only_to_off_below_the_floor_with_no_instance_to_publish_keeps_it_and_fails_loudly"),
    ('below the floor an instance its group is removing stands in', R,
     '                    survivors = sorted({inst["ip"] for inst in staying})',
     '                    survivors = sorted({inst["ip"] for inst in canonical_healthy})',
     f"{T_RECONCILE}:WithdrawnTests.test_only_to_off_below_the_floor_with_no_instance_to_publish_keeps_it_and_fails_loudly"),
    ('below the floor instances stand in though their groups could not be read', R,
     '            unconfirmed.append(f"{inst[\'name\']} (its region\'s group was not read)")',
     '            staying.append(inst)',
     f"{T_RECONCILE}:WithdrawnTests.test_only_to_off_below_the_floor_with_no_instance_to_publish_keeps_it_and_fails_loudly"),
    ('below the floor the last-good instance addresses are dropped with it', R,
     '            kept = sorted(ip for ip in ips if ip != address)\n'
     '            change = (f"withdrawing',
     '            kept = sorted(ip for ip in ips if ip != address)[:1]\n'
     '            change = (f"withdrawing',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_the_balancers_address_leaves_the_last_good_records"),
    ('below the floor a dry run changes the record', R,
     '            if apply:\n'
     '                set_dns_ips(zone, record, kept, **({} if ttl is None else {"ttl": ttl}))\n',
     '            if True:\n'
     '                set_dns_ips(zone, record, kept, **({} if ttl is None else {"ttl": ttl}))\n',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_a_dry_run_and_a_changed_setting_write_nothing"),
    ('below the floor a failed write passes for a failed pass no longer', R,
     '                    sys.exit(BALANCER_EMERGENCY_STATUS)\n'
     '                if floor_cut:',
     '                    sys.exit(BALANCER_EMERGENCY_STATUS)\n'
     '                return 0\n'
     '                if floor_cut:',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_a_write_that_fails_still_fails_the_pass"),
    # The attested membership handed to the Route 53 copy ---------------------
    ('the pass hands over no membership', R,
     '                    handed_over = confirmed\n',
     '                    pass\n',
     f"{T_RECONCILE}:MembershipHandoverTests.test_a_pass_with_the_setting_on_hands_over_what_attested"),
    ('the pass hands over leaving and excluded instances too', R,
     '                confirmed = sorted({inst["ip"] for inst in staying})\n',
     '                confirmed = sorted({inst["ip"] for inst, ok in results if ok})\n',
     f"{T_RECONCILE}:MembershipHandoverTests.test_leaving_drained_and_excluded_instances_are_not_handed_over"),
    ('the pass hands over no drains', R,
     '            _hand_over(handed_over, persistent, mode=balancer_mode, drains_moved=drains_moved)',
     '            _hand_over(handed_over, {}, mode=balancer_mode, drains_moved=drains_moved)',
     f"{T_RECONCILE}:MembershipHandoverTests.test_every_setting_hands_over_what_it_published_under_its_drains"),
    ('a record already correct is not handed over', R,
     '        if apply:\n'
     '            _published(zone, record, healthy_ips)\n'
     '        return',
     '        return',
     f"{T_RECONCILE}:MembershipHandoverTests.test_a_record_already_correct_is_handed_over_as_published"),
    ('a policy record removed or absent is not handed over as empty', R,
     '                _published(zone, record, [])\n'
     '        elif apply:\n'
     '            _published(zone, record, [])',
     '                pass\n'
     '        elif apply:\n'
     '            pass',
     f"{T_RECONCILE}:MembershipHandoverTests.test_every_setting_hands_over_what_it_published_under_its_drains"),
    ('below the floor the fallback write is handed over as published', R,
     '                set_dns_ips(zone, record, kept, **({} if ttl is None else {"ttl": ttl}))\n',
     '                set_dns_ips(zone, record, kept, **({} if ttl is None else {"ttl": ttl}))\n'
     '                _published(zone, record, kept)\n',
     f"{T_RECONCILE}:MembershipHandoverTests.test_below_the_floor_and_after_a_failure_only_what_was_published"),
    ('off reads the groups and hands over a membership', R,
     '                    if args.apply and publisher is not None:\n'
     '                        staying, unconfirmed = staying_instances(listing, canonical_healthy)',
     '                    if args.apply:\n'
     '                        staying, unconfirmed = staying_instances(read_groups(canonical_healthy), canonical_healthy)',
     f"{T_RECONCILE}:MembershipHandoverTests.test_every_setting_hands_over_what_it_published_under_its_drains"),
    ('a dry run hands over a membership', R,
     '        if args.apply:\n'
     '            _hand_over(handed_over, persistent, mode=balancer_mode, drains_moved=drains_moved)',
     '        if True:\n'
     '            _hand_over(handed_over, persistent, mode=balancer_mode, drains_moved=drains_moved)',
     f"{T_RECONCILE}:MembershipHandoverTests.test_a_dry_run_leaves_the_file_as_it_is"),
    ('a handover that cannot be written fails the pass', R,
     '    except OSError as exc:\n'
     '        _error(f"reconcile: nothing was handed to the Route 53 copy',
     '    except ZeroDivisionError as exc:\n'
     '        _error(f"reconcile: nothing was handed to the Route 53 copy',
     f"{T_RECONCILE}:MembershipHandoverTests.test_a_membership_that_cannot_be_written_is_an_error_and_the_pass_goes_on"),
    ('a membership is handed over with fewer than the floor confirmed', R,
     '                        if len(confirmed) >= MIN_HEALTHY:\n'
     '                            handed_over = confirmed',
     '                        if confirmed:\n'
     '                            handed_over = confirmed',
     f"{T_RECONCILE}:MembershipHandoverTests.test_one_confirmed_is_too_few_to_hand_over"),
    ('an instance whose group could not be read is handed over', R,
     '            unconfirmed.append(f"{inst[\'name\']} (its region\'s group was not read)")',
     '            staying.append(inst)',
     f"{T_RECONCILE}:MembershipHandoverTests.test_one_confirmed_is_too_few_to_hand_over"),
    ('an instance its group does not list is handed over', R,
     '            unconfirmed.append(f"{inst[\'name\']} (its group does not list it)")',
     '            staying.append(inst)',
     f"{T_RECONCILE}:MembershipHandoverTests.test_each_instance_handed_over_is_one_its_group_lists_as_staying"),
    ('an instance its group is restarting is handed over', B,
     'STAYING_ACTIONS = frozenset({"NONE", "VERIFYING", "REFRESHING"})',
     'STAYING_ACTIONS = frozenset({"NONE", "VERIFYING", "REFRESHING", "RESTARTING"})',
     f"{T_RECONCILE}:MembershipHandoverTests.test_each_instance_handed_over_is_one_its_group_lists_as_staying"),
    ('an instance its group is verifying is not handed over', B,
     'STAYING_ACTIONS = frozenset({"NONE", "VERIFYING", "REFRESHING"})',
     'STAYING_ACTIONS = frozenset({"NONE", "REFRESHING"})',
     f"{T_RECONCILE}:MembershipHandoverTests.test_each_instance_handed_over_is_one_its_group_lists_as_staying"),
    ('a group that cannot be listed is an empty group', B,
     '        raise Unreadable(f"the instances of {group} could not be listed")',
     '        return {}',
     f"{T_MODULE}:GroupMembersTests.test_an_answer_that_cannot_be_understood_is_never_an_empty_group"),
    ('a health listing that is not a list is no backend', B,
     '        raise Unreadable("the health listing was not a list")',
     '        return {}',
     f"{T_MODULE}:ReadTests.test_health_is_the_balancers_own_list_of_instances"),
    ('an A record that cannot be listed does not hold the address', B,
     '        row = listed(zone, record, "A")\n',
     '        try:\n            row = listed(zone, record, "A")\n        except Unreadable:\n            continue\n',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ('a drain record with no list of values is off', RULE,
     '            raise ValueError("it has no list of values") from None',
     '            return None',
     f"{T_MODULE}:ReadTests.test_a_drain_record_of_another_shape_is_never_off"),
    ('the plain NYTE name is not looked at before a roll', B,
     '                     ("exchange-nytokenexchange-com", "api.nytokenexchange.com."))',
     '                     )',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ('the plain NYTE name is not looked at for the drain flag', R,
     '        records.append((NYTE_API_ZONE, NYTE_API_HOSTS[0] + "."))',
     '        pass',
     f"{T_RECONCILE}:DrainFlagTests.test_whether_a_record_holds_the_balancer_is_read_from_the_records_and_its_address"),
    ('a stale membership is read', B,
     '    if age > MEMBERSHIP_MAX_AGE_SECONDS:',
     '    if age > 100 * MEMBERSHIP_MAX_AGE_SECONDS:',
     f"{T_MODULE}:MembershipTests.test_nothing_current_is_told_apart_from_a_file_that_cannot_be_used"),
    ('a membership from the future is read', B,
     '    if age < -60.0:',
     '    if False:',
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("a membership others can write is read", B,
     "    if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o022:",
     "    if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid():",
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ('a membership of another user is read', B,
     '    if not stat.S_ISREG(status.st_mode) or status.st_uid != os.getuid() or status.st_mode & 0o022:',
     '    if not stat.S_ISREG(status.st_mode) or status.st_mode & 0o022:',
     f"{T_MODULE}:MembershipTests.test_a_link_or_a_file_of_another_user_is_refused_before_a_byte_is_read"),
    ('a linked membership is followed', B,
     '        found = os.lstat(path)\n'
     '        if stat.S_ISLNK(found.st_mode):\n'
     '            raise ValueError("the attested membership file is a link")\n',
     '        found = os.stat(path)\n'
     '        if False:\n'
     '            raise ValueError("the attested membership file is a link")\n',
     f"{T_MODULE}:MembershipTests.test_a_link_or_a_file_of_another_user_is_refused_before_a_byte_is_read"),
    ("a membership of another version is read", B,
     "    if isinstance(version, bool) or version != MEMBERSHIP_VERSION:",
     "    if False:",
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ('a membership without a time is read', B,
     '    if not timed:\n'
     '        raise ValueError("the attested membership has no time")\n',
     '    if not timed:\n'
     '        written = time.time()\n',
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ('a membership of addresses that are not text is read', B,
     '        unique(identity(item) for item in value)\n',
     '        list(value)\n',
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("a membership is written that others can read", B,
     "    descriptor, temporary = tempfile.mkstemp(prefix=f\".{path.name}.\", suffix=\".tmp\", dir=path.parent)\n",
     "    descriptor, temporary = tempfile.mkstemp(prefix=f\".{path.name}.\", suffix=\".tmp\", dir=path.parent)\n"
     "    os.chmod(temporary, 0o666)\n",
     f"{T_MODULE}:MembershipTests.test_what_is_written_is_read_back"),
    ("a membership is written in place", B,
     "    os.replace(temporary, path)",
     "    os.replace(temporary, path.with_name(path.name + \".new\"))",
     f"{T_MODULE}:MembershipTests.test_what_is_written_is_read_back"),
    ('with the setting off the floor leaves the balancer in a record of several', R,
     '        if address is not None and address in ips and not alone:',
     '        if address is not None and address in ips and not alone and mode != "off":',
     f"{T_RECONCILE}:WithdrawnTests.test_mixed_to_off_below_the_floor_takes_the_balancer_out_of_a_mixed_record"),
    # The record is understood where it is read (listed_record): out of the
    # guard, a record that cannot be understood stops the floor's handling.
    ('below the floor a record that cannot be understood stops the rest', R,
     '        try:\n'
     '            current = current_dns_record(zone, record, "A")\n'
     '            # A GEO policy is built from instances only and never holds it.\n',
     '        current = current_dns_record(zone, record, "A")\n'
     '        try:\n'
     '            # A GEO policy is built from instances only and never holds it.\n',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_a_record_that_cannot_be_understood_is_an_error_and_the_rest_goes_on"),
    ('the floor fallback is written at the ordinary time to live', R,
     '            ttl = FLOOR_FALLBACK_TTL\n',
     '            ttl = None\n',
     f"{T_RECONCILE}:WithdrawnTests.test_off_below_the_floor_the_fallback_follows_the_instance_that_attests"),
    ('the floor fallback stays when its instance stops attesting', R,
     '        elif mode == "off" and (alone or marked):',
     '        elif mode == "off" and alone:',
     f"{T_RECONCILE}:WithdrawnTests.test_off_below_the_floor_the_fallback_follows_the_instance_that_attests"),
    ('the floor fallback is never an ordinary record again', R,
     'floor_fallback=bool(current) and current.get("ttl") == FLOOR_FALLBACK_TTL)',
     'floor_fallback=False)',
     f"{T_RECONCILE}:WithdrawnTests.test_above_the_floor_the_fallback_is_an_ordinary_record_again"),
    ('every record at the ordinary time to live is the floor fallback', R,
     'FLOOR_FALLBACK_TTL = TTL - 1 if TTL > 1 else 2',
     'FLOOR_FALLBACK_TTL = TTL',
     f"{T_RECONCILE}:WithdrawnTests.test_off_below_the_floor_the_fallback_follows_the_instance_that_attests"),
    ('with the address unreadable the floor fallback no longer follows the survivors', R,
     '        if mode != "off":\n'
     '            return False\n'
     '        # The floor fallback holds only',
     '        return False\n'
     '        # The floor fallback holds only',
     f"{T_RECONCILE}:WithdrawnTests.test_off_below_the_floor_the_fallback_follows_the_instance_that_attests"),
    # Drains ---------------------------------------------------------------
    ("set records the drain before the region is out", R,
     "    if enabled:\n        drain_balancer_backend(region)\n        # Taking the region out",
     "    if enabled:\n        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, mode))\n"
     "        drain_balancer_backend(region)\n        # Taking the region out",
     f"{T_RECONCILE}:DrainFlagTests.test_set_takes_the_region_out_then_waits_then_records_the_drain"),
    # The record while a flag waits: a set's settle time, a clear's check.
    ("a set writes the record it read before the settle wait", R,
     "        drains = persistent_drains()\n        mode = observed_balancer_mode()\n"
     "        if origin == \"operator\" or drains.get(region) != \"operator\":\n"
     "            drains[region] = origin\n    set_dns_txt(",
     "    set_dns_txt(",
     f"{T_RECONCILE}:DrainFlagTests.test_an_off_set_during_the_settle_wait_is_not_undone"),
    ("a set writes back the setting from before the settle wait", R,
     "        drains = persistent_drains()\n        mode = observed_balancer_mode()\n"
     "        if origin == \"operator\"",
     "        drains = persistent_drains()\n"
     "        if origin == \"operator\"",
     f"{T_RECONCILE}:DrainFlagTests.test_an_off_set_during_the_settle_wait_is_not_undone"),
    ("a set writes back the drains from before the settle wait", R,
     "        drains = persistent_drains()\n        mode = observed_balancer_mode()\n"
     "        if origin == \"operator\"",
     "        persistent_drains()\n        mode = observed_balancer_mode()\n"
     "        if origin == \"operator\"",
     f"{T_RECONCILE}:DrainFlagTests.test_a_drain_recorded_during_the_settle_wait_is_kept"),
    ("a rollout's set takes over an operator's drain recorded during the wait", R,
     "        mode = observed_balancer_mode()\n"
     "        if origin == \"operator\" or drains.get(region) != \"operator\":\n"
     "            drains[region] = origin\n    set_dns_txt(",
     "        mode = observed_balancer_mode()\n"
     "        if True:\n"
     "            drains[region] = origin\n    set_dns_txt(",
     f"{T_RECONCILE}:DrainFlagTests.test_an_operators_drain_of_the_same_region_during_the_wait_stays_the_operators"),
    ("a clear restores capacity without reading the record again", R,
     "        if refusal is None and region in persistent_drains():",
     "        if False:",
     f"{T_RECONCILE}:DrainFlagTests.test_a_drain_recorded_while_a_clear_checks_the_region_keeps_it_out"),
    ("a clear that cannot read the record again restores capacity anyway", R,
     "        if refusal is None and region in persistent_drains():",
     "        if False and region in persistent_drains():",
     f"{T_RECONCILE}:DrainFlagTests.test_a_clear_that_cannot_read_the_record_again_leaves_the_region_out"),
    ("clear puts the region back before the drain is cleared", R,
     "    set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, mode))\n    if not enabled:\n        readmit_balancer_backend(region)\n    return drains",
     "    if not enabled:\n        readmit_balancer_backend(region)\n    set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, mode))\n    return drains",
     f"{T_RECONCILE}:DrainFlagTests.test_clear_records_first_and_then_puts_the_region_back"),
    ("set does not wait for the balancer to stop sending", R,
     "        time.sleep(BALANCER_DRAIN_SETTLE_SECONDS)",
     "        pass",
     f"{T_RECONCILE}:DrainFlagTests.test_set_takes_the_region_out_then_waits_then_records_the_drain"),
    # A drain in two commands, so that two regions wait at the same time.
    ("start waits too", R,
     "        if not wait:\n            return BALANCER_DRAIN_SETTLE_SECONDS\n",
     "",
     f"{T_RECONCILE}:DrainFlagTests.test_start_takes_the_region_out_and_leaves_the_wait_and_the_record_to_others"),
    ("start says there is nothing to wait for", R,
     "        if not wait:\n            return BALANCER_DRAIN_SETTLE_SECONDS\n",
     "        if not wait:\n            return 0.0\n",
     f"{T_RECONCILE}:DrainFlagTests.test_the_start_flag_prints_only_the_seconds_to_wait"),
    ("start waits for a region that was out", R,
     "        time.sleep(BALANCER_DRAIN_SETTLE_SECONDS)\n    return 0.0\n",
     "        time.sleep(BALANCER_DRAIN_SETTLE_SECONDS)\n    return BALANCER_DRAIN_SETTLE_SECONDS\n",
     f"{T_RECONCILE}:DrainFlagTests.test_start_takes_the_region_out_and_leaves_the_wait_and_the_record_to_others"),
    ("start touches the balancer with the setting off", R,
     "        return 0.0\n    return drain_balancer_backend(region, wait=False)\n",
     "        pass\n    return drain_balancer_backend(region, wait=False)\n",
     f"{T_RECONCILE}:DrainFlagTests.test_start_takes_the_region_out_and_leaves_the_wait_and_the_record_to_others"),
    ("start ignores a record that still holds the balancer", R,
     "    if mode == \"off\" and not balancer_engaged(mode):\n        return 0.0\n",
     "    if mode == \"off\":\n        return 0.0\n",
     f"{T_RECONCILE}:DrainFlagTests.test_start_takes_the_region_out_and_leaves_the_wait_and_the_record_to_others"),
    ("start takes any name for a region", R,
     "        raise ValueError(f\"invalid drain region: {region!r}\")\n    persistent_drains()\n    mode",
     "        pass\n    persistent_drains()\n    mode",
     f"{T_RECONCILE}:DrainFlagTests.test_start_takes_the_region_out_and_leaves_the_wait_and_the_record_to_others"),
    ("a failed start is a traceback and not a refusal", R,
     "        except balancer.Unreadable as exc:\n            sys.exit(f\"[FAIL] {args.start_drain_region}",
     "        except KeyError as exc:\n            sys.exit(f\"[FAIL] {args.start_drain_region}",
     f"{T_RECONCILE}:DrainFlagTests.test_the_start_flag_prints_only_the_seconds_to_wait"),
    ("start waits for the reconcile lease", R,
     "        \"--start-drain-region\",\n        \"--set-drain-region\",\n        \"--clear",
     "        \"--set-drain-region\",\n        \"--clear",
     f"{T_RECONCILE}:DrainFlagTests.test_the_start_flag_prints_only_the_seconds_to_wait"),
    ("the regions of a wave wait one after the other", SECONDARY,
     "  rollout_step take_out_of_balancer\n",
     "  :\n",
     f"{T_WAVE}:WorkerTests.test_the_regions_of_a_wave_wait_for_the_balancer_at_the_same_time"),
    ("a region of a wave is drained without the wait", SECONDARY,
     '  interruptible sleep "${settle}"\n',
     "  :\n",
     f"{T_WAVE}:WorkerTests.test_the_regions_of_a_wave_wait_for_the_balancer_at_the_same_time"),
    ("a region of a wave waits with the lock held", SECONDARY,
     '--start-drain-region "${region}"\n    ) 9>',
     '--start-drain-region "${region}" | { read -r wait; sleep "${wait}"; echo 0; }\n    ) 9>',
     f"{T_WAVE}:WorkerTests.test_the_regions_of_a_wave_wait_for_the_balancer_at_the_same_time"),
    ("a peer's failure does not end the wait", SECONDARY,
     '  interruptible sleep "${settle}"\n',
     '  sleep "${settle}"\n',
     f"{T_WAVE}:WorkerTests.test_a_peers_failure_ends_the_wait_for_the_balancer"),
    ("a region that could not be taken out is rolled", SECONDARY,
     '    ) 9>"${lock}"\n  )" || return\n',
     '    ) 9>"${lock}"\n  )" || settle=0\n',
     f"{T_WAVE}:WorkerTests.test_a_region_that_is_not_out_of_the_balancer_is_not_drained_or_rolled"),
    ("any answer is a time to wait", SECONDARY,
     '  if ! [[ "${settle}" =~ ^[0-9]+([.][0-9]+)?$ ]]; then\n',
     "  if false; then\n",
     f"{T_WAVE}:WorkerTests.test_a_region_that_is_not_out_of_the_balancer_is_not_drained_or_rolled"),
    ("a region rolled alone drains in two commands", SECONDARY,
     'if [ -n "${wave_dir}" ]; then\n  rollout_step take_out_of_balancer\n',
     "if true; then\n  rollout_step take_out_of_balancer\n",
     f"{T_WAVE}:WorkerTests.test_standalone_worker_is_unchanged_and_cleans_its_private_lock"),
    # One more pass and copy after a copy that failed.
    ("a failed copy is not tried again", SECONDARY,
     '  if [ "${status}" -ne 0 ]; then\n    failed=',
     "  if false; then\n    failed=",
     f"{T_WAVE}:WorkerTests.test_a_copy_that_fails_once_does_not_fail_the_roll"),
    ("every copy runs twice", SECONDARY,
     '  if [ "${status}" -ne 0 ]; then\n    failed=',
     "  if true; then\n    failed=",
     f"{T_WAVE}:WorkerTests.test_a_copy_that_fails_once_does_not_fail_the_roll"),
    ("a copy that fails twice passes", SECONDARY,
     '    reconcile_dns_once "${1-}" "${failed}" || status=$?\n',
     '    reconcile_dns_once "${1-}" "${failed}" || true\n',
     f"{T_WAVE}:WorkerTests.test_a_copy_that_fails_twice_fails_the_roll"),
    ("a copy is tried again after a peer failed", SECONDARY,
     '      if forward_deadline_passed || { [ "${promoted}" -eq 0 ] && peer_failed; }; then\n',
     "      if forward_deadline_passed; then\n",
     f"{T_WAVE}:WorkerTests.test_a_second_try_is_made_only_if_it_may_start_when_it_has_the_lock"),
    ("a copy is tried again past the deadline", SECONDARY,
     '      if forward_deadline_passed || { [ "${promoted}" -eq 0 ] && peer_failed; }; then\n',
     '      if [ "${promoted}" -eq 0 ] && peer_failed; then\n',
     f"{T_WAVE}:WorkerTests.test_a_second_try_is_made_only_if_it_may_start_when_it_has_the_lock"),
    ("a promoted region's copy is not tried again after a peer failed", SECONDARY,
     '      if forward_deadline_passed || { [ "${promoted}" -eq 0 ] && peer_failed; }; then\n',
     "      if forward_deadline_passed || peer_failed; then\n",
     f"{T_WAVE}:WorkerTests.test_a_second_try_is_made_only_if_it_may_start_when_it_has_the_lock"),
    ("a region stopped before its second try reports a failure of its own", SECONDARY,
     '    if [ "${status}" -ne 0 ]; then check_not_aborted; fi\n',
     "",
     f"{T_WAVE}:WorkerTests.test_a_second_try_is_made_only_if_it_may_start_when_it_has_the_lock"),
    ("each round of the stable wait tries a failed copy again", SECONDARY,
     "    reconcile_dns_once || true\n",
     "    reconcile_dns || true\n",
     f"{T_WAVE}:WorkerTests.test_a_copy_that_fails_while_the_group_rolls_waits_for_the_next_round"),
    ("the second pass forgets that the region is draining", SECONDARY,
     '    reconcile_dns_once "${1-}" "${failed}" || status=$?\n',
     '    reconcile_dns_once "" "${failed}" || status=$?\n',
     f"{T_WAVE}:WorkerTests.test_a_drains_copy_that_twice_had_nothing_to_copy_fails_the_roll"),
    ("set does not take the region out", R,
     "    outcome = balancer.set_capacity(region, 0)\n    if outcome == \"absent\":\n        log(f\"balancer: {region}'s group is not a backend; nothing to take out\")",
     "    outcome = \"unchanged\"\n    if outcome == \"absent\":\n        log(f\"balancer: {region}'s group is not a backend; nothing to take out\")",
     f"{T_RECONCILE}:DrainFlagTests.test_set_takes_the_region_out_then_waits_then_records_the_drain"),
    ("clear re-admits a region without checking its image", R,
     "        refusal = region_balancer_refusal(region)\n        # The check above attests the region",
     "        refusal = None\n        # The check above attests the region",
     f"{T_RECONCILE}:DrainFlagTests.test_clear_leaves_a_region_out_when_it_may_not_take_balancer_traffic"),
    ("clear fails when the region cannot be put back", R,
     "    except (balancer.Unreadable, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:\n        refusal = f\"the check or the change could not finish ({exc})\"",
     "    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:\n        refusal = f\"the check or the change could not finish ({exc})\"",
     f"{T_RECONCILE}:DrainFlagTests.test_clear_survives_a_capacity_that_cannot_be_restored"),
    ("a failed set is a traceback and not a refusal", R,
     "        except balancer.Unreadable as exc:\n            sys.exit(\n                f\"[FAIL] {args.set_drain_region} could not be taken out",
     "        except KeyError as exc:\n            sys.exit(\n                f\"[FAIL] {args.set_drain_region} could not be taken out",
     f"{T_RECONCILE}:DrainFlagTests.test_a_region_that_cannot_be_taken_out_is_not_recorded_as_drained"),
    ("the region check skips the balancer's own member list", R,
     "    if unreached:\n        return f\"the balancer lists",
     "    if False:\n        return f\"the balancer lists",
     f"{T_RECONCILE}:RegionRefusalTests.test_a_region_with_a_target_this_check_could_not_reach_stays_out"),
    ("the region check accepts images from before the floor", R,
     "        if digest in capable\n    ]\n    if not accepted:",
     "        if True\n    ]\n    if not accepted:",
     f"{T_RECONCILE}:RegionRefusalTests.test_a_region_on_an_image_from_before_the_floor_stays_out"),
    ("the region check re-admits an excluded region", R,
     "    if region in canonical_excluded_regions():\n        return \"the region is excluded from canonical traffic\"",
     "    if False:\n        return \"the region is excluded from canonical traffic\"",
     f"{T_RECONCILE}:RegionRefusalTests.test_a_region_with_a_target_this_check_could_not_reach_stays_out"),
    ("a capacity change is not read back", B,
     '                if after and after[0].capacity is not None and after[0].capacity == value:\n                    return "changed"',
     '                if True:\n                    return "changed"',
     f"{T_MODULE}:CapacityTests.test_a_change_that_does_not_read_back_is_a_failure"),
    ("an unknown capacity is taken for the one asked", B,
     "        if backend.capacity is not None and backend.capacity == value:",
     "        if backend.capacity is None or backend.capacity == value:",
     f"{T_MODULE}:CapacityTests.test_an_unknown_capacity_is_never_taken_for_the_one_asked"),
    ("a conflicting writer is not retried", B,
     "    for attempt in range(1, attempts + 1):\n        found = [backend for backend in backends(backend_service()) if backend.region == region]",
     "    for attempt in range(1, 2):\n        found = [backend for backend in backends(backend_service()) if backend.region == region]",
     f"{T_MODULE}:CapacityTests.test_a_conflicting_writer_is_retried_from_a_fresh_read"),
    ("a capacity other than 0 or 1 can be set", B,
     "    if value == 1:\n        return \"1\"\n    raise ValueError(",
     "    if value == 1:\n        return \"1\"\n    return str(value)\n    raise ValueError(",
     f"{T_MODULE}:CapacityTests.test_only_0_and_1_can_be_asked_for"),
    ("a missing capacity reads as 1", B,
     "        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0 <= raw <= 1:\n            capacity = None",
     "        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0 <= raw <= 1:\n            capacity = 1.0",
     f"{T_MODULE}:ReadTests.test_backends_are_regional_groups_with_a_capacity_or_an_unknown_one"),
    # The setting flag -------------------------------------------------------
    ("only is refused again", R,
     "    refusals: list[str] = []\n    rolling = sorted(",
     '    if target == "only":\n        return 1\n    refusals: list[str] = []\n    rolling = sorted(',
     f"{T_RECONCILE}:SetModeTests.test_only_is_held_to_everything_mixed_is_and_needs_no_override"),
    ("only skips the checks mixed has", R,
     "    refusals: list[str] = []\n    rolling = sorted(",
     '    refusals: list[str] = []\n    if target == "only":\n        drains = {}\n    rolling = sorted(',
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("the setting is turned on during a rollout", R,
     "    if rolling:\n        refusals.append(",
     "    if False:\n        refusals.append(",
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("the setting is turned on while Terraform may reset capacity", R,
     "        if not balancer.capacity_is_owned_by_the_rollout(service):\n            refusals.append(",
     "        if False:\n            refusals.append(",
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("the setting is turned on with GEO routing", R,
     '    if CANONICAL_GEO:\n        refusals.append("GEO routing is on',
     '    if False:\n        refusals.append("GEO routing is on',
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("the rollback templates are not checked", R,
     "        refusals += rollback_template_refusals(backends)",
     "        pass",
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("only the newest template is checked", R,
     '            "--sort-by=~creationTimestamp", "--limit", "2",',
     '            "--sort-by=~creationTimestamp", "--limit", "1",',
     f"{T_RECONCILE}:SetModeTests.test_the_two_newest_templates_are_what_a_rollback_would_restore"),
    ("a template with an unmarked image passes", R,
     "            if digest is None or digest not in capable:",
     "            if digest is None:",
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("an unpublishable balancer is set anyway", R,
     "    if not publisher.eligible:\n        log(f\"balancer setting unchanged ({current}): the balancer is not publishable now\")\n        return 1",
     "    if False:\n        log(f\"balancer setting unchanged ({current}): the balancer is not publishable now\")\n        return 1",
     f"{T_RECONCILE}:SetModeTests.test_a_balancer_that_is_not_publishable_now_leaves_the_setting_alone"),
    ("capacities are not brought in line before the setting is turned on", R,
     "            outcome = balancer.set_capacity(backend.region, wanted)",
     '            outcome = "unchanged"',
     f"{T_RECONCILE}:SetModeTests.test_mixed_normalizes_capacities_verifies_and_then_writes"),
    ("a drain set meanwhile is overwritten", R,
     "    try:\n        require_drains_unchanged(drains, mode=current)\n    except DrainsChangedError as exc:",
     "    try:\n        pass\n    except DrainsChangedError as exc:",
     f"{T_RECONCILE}:SetModeTests.test_a_drain_set_while_it_checked_leaves_the_setting_alone"),
    ("off keeps the published version", R,
     "        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains))\n        log(\n            f\"balancer setting: {current} -> off.",
     "        set_dns_txt(DNS_ZONE, DRAIN_RECORD, encode_drain_rrdatas(drains, current))\n        log(\n            f\"balancer setting: {current} -> off.",
     f"{T_RECONCILE}:SetModeTests.test_off_is_never_refused_and_changes_no_capacity"),
    ("the new flags take the reconcile lease", R,
     '        "--set-balancer-mode",\n    }\n    if any(',
     '    }\n    if any(',
     f"{T_RECONCILE}:CommandLineTests.test_the_new_flags_take_no_reconcile_lease"),
    # The probes -------------------------------------------------------------
    ("the spoof probe sends no line", B,
     "            raw.sendall(SPOOF_LINE)",
     "            pass",
     f"{T_MODULE}:ProbeTests.test_a_gateway_that_expects_tls_first_refuses_our_line"),
    ("the spoof line is not a valid PROXY line", B,
     'SPOOF_LINE = b"PROXY TCP4 192.0.2.1 192.0.2.2 12345 443\\r\\n"',
     'SPOOF_LINE = b"PROXY TCP4 192.0.2.1 192.0.2.2 12345 443\\n"',
     f"{T_MODULE}:ProbeTests.test_a_path_that_takes_our_line_for_the_balancers_completes_the_handshake"),
    ("the control handshake accepts any certificate", B,
     "    context = context or ssl.create_default_context()",
     "    context = ssl._create_unverified_context()",
     f"{T_MODULE}:ProbeTests.test_the_control_checks_the_certificate_and_the_spoof_does_not"),
    ("the standing probe passes a completed handshake", B,
     "        print(GENERIC_FAILURE)\n        return 1",
     "        print(GENERIC_FAILURE)\n        return 0",
     f"{T_MODULE}:StandingProbeTests.test_a_completed_handshake_fails_with_one_generic_line"),
    ("the standing probe calls a dead path ok", B,
     "    if not control_handshake(target, host):\n        print(\"inconclusive:",
     "    if False:\n        print(\"inconclusive:",
     f"{T_MODULE}:StandingProbeTests.test_a_path_that_is_down_or_unreadable_is_inconclusive_not_ok"),
    ("the named proxy may omit the line", B,
     "    if proxy.get(\"proxyHeader\") != WRITES_THE_LINE:\n        raise Refused(f\"target TCP proxy {TARGET_PROXY}",
     "    if False:\n        raise Refused(f\"target TCP proxy {TARGET_PROXY}",
     f"{T_MODULE}:ProxyHeaderTests.test_refuses_our_proxy_without_the_line_or_in_front_of_another_service"),
    ("the named proxy may front another service", B,
     '    if not isinstance(service, str) or not service.endswith(f"/global/backendServices/{BACKEND_SERVICE}"):',
     "    if not isinstance(service, str):",
     f"{T_MODULE}:ProxyHeaderTests.test_refuses_our_proxy_without_the_line_or_in_front_of_another_service"),
    ("the deploy's proxy check is not repeated", B,
     "            gate.check()\n            break",
     "            break",
     f"{T_MODULE}:ProxyHeaderTests.test_refuses_what_the_preflight_refuses_after_trying_again"),
    # The capability tag listing: its deadline, its size, no redirect ------------
    ("the tag listing waits past its deadline for headers", B,
     "        ok, value = outcome.get(timeout=left)",
     "        ok, value = outcome.get()",
     f"{T_MODULE}:ListingOverHttpTests.test_status_and_headers_that_trickle_in_are_a_timeout_at_the_deadline"),
    ("the tag listing waits past its deadline for a stuck request", B,
     "        ok, value = outcome.get(timeout=left)",
     "        ok, value = outcome.get()",
     f"{T_MODULE}:ReadTests.test_the_call_ends_at_the_deadline_whatever_the_request_is_doing"),
    ("the tag listing reads an answer of any size", B,
     "                if len(body) > CAPABLE_LISTING_MAX_BYTES:\n",
     "                if False:\n",
     f"{T_MODULE}:ListingOverHttpTests.test_an_answer_over_the_cap_is_refused"),
    ("the tag listing's cap is off by one", B,
     "                if len(body) > CAPABLE_LISTING_MAX_BYTES:\n",
     "                if len(body) >= CAPABLE_LISTING_MAX_BYTES:\n",
     f"{T_MODULE}:ListingOverHttpTests.test_an_answer_over_the_cap_is_refused"),
    ("the tag listing follows a redirect", B,
     "    opener = urllib.request.build_opener(_RefuseRedirects)",
     "    opener = urllib.request.build_opener()",
     f"{T_MODULE}:ListingOverHttpTests.test_a_redirect_is_refused_and_never_followed"),
    *[("the tag listing's worker keeps the process alive", B,
       '    threading.Thread(target=fetch, name="capability-tag-listing", daemon=True).start()',
       '    threading.Thread(target=fetch, name="capability-tag-listing", daemon=False).start()',
       gate) for gate in (
        f"{T_MODULE}:ListingOverHttpTests.test_the_worker_left_behind_is_a_daemon",
        f"{T_MODULE}:ListingOverHttpTests."
        "test_a_server_that_never_finishes_its_headers_cannot_keep_the_process_alive",
    )],
    ("the tag listing's sockets have no timeout", B,
     "        with opener.open(request, timeout=timeout) as response:",
     "        with opener.open(request) as response:",
     f"{T_MODULE}:ListingOverHttpTests.test_a_worker_left_behind_ends_when_a_socket_operation_times_out"),
    ("the tag listing's worker reads a body past the deadline", B,
     "                if _monotonic() >= deadline:\n",
     "                if False:\n",
     f"{T_MODULE}:ListingOverHttpTests.test_the_worker_stops_reading_a_body_at_the_deadline"),
    ("the tag listing leaves an error answer open", B,
     "        exc.close()  # an error status's body is not read\n",
     "        pass\n",
     f"{T_MODULE}:ListingOverHttpTests.test_an_error_answer_is_closed_before_it_is_raised"),
    # The roll -----------------------------------------------------------------
    ("the roll does not check the balancer first", DEPLOY,
     '  python3 "${SCRIPT_DIR}/gcp_gateway_balancer.py" preroll "$REGION" || exit 1',
     "  :",
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_published_balancer_refuses_a_roll_into_a_region_it_still_serves"),
    ("the preroll check passes a region that still takes callers", B,
     "    if found[0].capacity is None or found[0].capacity != 0:\n        print(",
     "    if False:\n        print(",
     f"{T_MODULE}:PrerollTests.test_a_published_balancer_needs_the_region_at_capacity_0"),
    ("the preroll check passes what it cannot read", B,
     '        print(f"balancer preroll check could not read production: {exc}", file=sys.stderr)\n        return 1',
     '        print(f"balancer preroll check could not read production: {exc}", file=sys.stderr)\n        return 0',
     f"{T_MODULE}:PrerollTests.test_what_cannot_be_read_refuses_the_roll"),
    ("the preroll check reads the balancer with the setting off", B,
     '        if mode == "off":\n            held = records_holding(address())\n            if not held:\n                return 0\n',
     '        if mode == "nothing":\n            held = records_holding(address())\n            if not held:\n                return 0\n',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_it_reads_the_setting_and_the_canonical_records_and_nothing_else"),
    ("with the setting off the preroll check passes a record that holds the address", B,
     '            held = records_holding(address())\n            if not held:\n                return 0\n',
     '            held = records_holding(address())\n            if True:\n                return 0\n',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ("a routing policy's addresses are not looked at", B,
     '        if row is not None and address_value in record_ips(row):',
     '        if row is not None and address_value in (row.get("rrdatas") or []):',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ("the preroll check looks at the canonical name only", B,
     "records: tuple[tuple[str, str], ...] = CANONICAL_RECORDS) -> list[str]:",
     "records: tuple[tuple[str, str], ...] = CANONICAL_RECORDS[:1]) -> list[str]:",
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ("a record list that is not a list holds nothing", RULE,
     '    if not isinstance(rows, list):\n        raise ValueError("the answer is not a list of record sets")\n',
     '    if not isinstance(rows, list):\n        rows = []\n',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ("tls on another port is accepted", DEPLOY,
     '  if [ "$mig_tls_port" != "-" ] && [ "$mig_tls_port" != "443" ]; then',
     "  if false; then",
     f"{T_OFF}:NamedPortAndBalancerGuard.test_tls_on_another_port_refuses_before_anything_is_created"),
    ("setting the port drops the group's other ports", DEPLOY,
     '      named_ports="${named_ports},${mig_other_ports}"',
     "      :",
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_without_the_port_gets_it_before_it_is_rolled"),
    ("a missing port is not set", DEPLOY,
     '  if [ "$mig_tls_port" = "-" ]; then\n    # The balancer sends',
     "  if false; then\n    # The balancer sends",
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_without_the_port_gets_it_before_it_is_rolled"),
    ("a set port is not read back", DEPLOY,
     '      --region="$REGION" --named-ports="$named_ports" >/dev/null\n    require_tls_named_port',
     '      --region="$REGION" --named-ports="$named_ports" >/dev/null',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_port_that_does_not_read_back_stops_the_roll"),
    ("a new group gets no named port", DEPLOY,
     '  gc compute instance-groups set-named-ports "$MIG_NAME" \\\n    --region="$REGION" --named-ports=tls:443 >/dev/null\n  require_tls_named_port\nfi',
     "  require_tls_named_port\nfi",
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_new_group_gets_the_port_and_it_is_read_back"),
    ("a failed read of the group rolls anyway", DEPLOY,
     '  echo "could not read whether ${MIG_NAME} exists; refusing to roll" >&2\n  exit 1',
     '  echo "could not read whether ${MIG_NAME} exists; refusing to roll" >&2\n  mig_listing="[]"',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_reads_are_retried_and_one_that_keeps_failing_refuses_before_any_change"),
    ("a read is not retried", DEPLOY,
     '  for attempt in 1 2 3; do\n    # Every read here asks for a value',
     '  for attempt in 3; do\n    # Every read here asks for a value',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_reads_are_retried_and_one_that_keeps_failing_refuses_before_any_change"),
    ("a JSON read is not retried", DEPLOY,
     '  for attempt in 1 2 3; do\n    if "$@" >"$answer" 2>"$errors"',
     '  for attempt in 3; do\n    if "$@" >"$answer" 2>"$errors"',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_reads_are_retried_and_one_that_keeps_failing_refuses_before_any_change"),
    ("an empty group listing is read", DEPLOY,
     ' && output="$(cat "$answer")" && [[ "$output" == *[![:space:]]* ]] \\\n',
     ' && output="$(cat "$answer")" \\\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_listing_that_says_nothing_refuses_before_any_change"),
    ("a blank read is taken as the answer", DEPLOY,
     '    if output="$("$@")" && [[ "$output" == *[![:space:]]* ]]; then\n',
     '    if output="$("$@")"; then\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_reads_are_retried_and_one_that_keeps_failing_refuses_before_any_change"),
    ("a listing that could not reach a region is read", DEPLOY,
     ']] \\\n        && ! grep -q -i -E \'did not succeed|unreachable|partial\' "$errors"; then\n',
     ']]; then\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_the_round_7_reviewers_repros"),
    ("the group listing asks every region", DEPLOY,
     '    --regions="${REGION}" --filter="name=${MIG_NAME}" --format=json)"; then\n',
     '    --filter="name=${MIG_NAME}" --format=json)"; then\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_the_round_8_reviewers_repros"),
    ("a group the listing did not show is rolled", DEPLOY,
     '  if [ "$mig_exists" != 1 ] || [ "$prerolled" != 1 ]; then\n',
     '  if false; then\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_the_round_7_reviewers_repros"),
    # Autoscaled groups ------------------------------------------------------
    ("an autoscaled group is resized", DEPLOY,
     '  if [ "$mig_autoscaled" = 1 ]; then\n    # An autoscaled group\'s size',
     "  if false; then\n    # An autoscaled group's size",
     f"{T_OFF}:AutoscaledGroups.test_the_deploy_script_never_resizes_an_autoscaled_group"),
    ("a grown group keeps the small surge", DEPLOY,
     "    ROLLOUT_SURGE=$((mig_zone_count * surge_per_zone))",
     '    ROLLOUT_SURGE="$MAX_SURGE"',
     f"{T_OFF}:AutoscaledGroups.test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone"),
    ("three VMs in one zone roll in two holds", DEPLOY,
     "    surge_per_zone=3\n",
     "    surge_per_zone=2\n",
     f"{T_OFF}:AutoscaledGroups.test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone"),
    ("a pair keeps a surge of one per zone", DEPLOY,
     '  if [ "$surge_per_zone" -lt 3 ]; then\n',
     "  if false; then\n",
     f"{T_OFF}:AutoscaledGroups.test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone"),
    ("a grown group gets a small group's surge", DEPLOY,
     '  if [ "$surge_per_zone" -lt 3 ]; then\n',
     "  if true; then\n",
     f"{T_OFF}:AutoscaledGroups.test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone"),
    ("the surge falls below MAX_SURGE", DEPLOY,
     '      [ $((mig_zone_count * surge_per_zone)) -gt "$MAX_SURGE" ]; then',
     "      true; then",
     f"{T_OFF}:AutoscaledGroups.test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone"),
    ("the surge grows for a group with no autoscaler", DEPLOY,
     '  if [ "$mig_autoscaled" = 1 ] && [[ "$MAX_SURGE" =~ ^[1-9][0-9]*$ ]] && \\',
     '  if [[ "$MAX_SURGE" =~ ^[1-9][0-9]*$ ]] && \\',
     f"{T_OFF}:AutoscaledGroups.test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone"),
    ("a secondary is drained with its autoscaler running", SECONDARY,
     'if [ -n "${previous_template}" ]; then\n  rollout_step bash tools/gcp-mig-autoscaler.sh suspend',
     "if false; then\n  rollout_step bash tools/gcp-mig-autoscaler.sh suspend",
     f"{T_OFF}:AutoscaledGroups.test_a_roll_suspends_before_the_drain_and_resumes_after_promotion"),
    ("a suspend that fails is ignored", SECONDARY,
     '  rollout_step bash tools/gcp-mig-autoscaler.sh suspend "${region}" "${mig}"',
     '  bash tools/gcp-mig-autoscaler.sh suspend "${region}" "${mig}" || true',
     f"{T_OFF}:AutoscaledGroups.test_a_suspend_that_fails_stops_the_roll_before_the_drain"),
    ("a failed resume fails a promoted region", SECONDARY,
     'bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}" ||\n',
     'bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}" || exit 1 ||\n',
     f"{T_OFF}:AutoscaledGroups.test_a_resume_that_fails_does_not_fail_a_promoted_region"),
    ("a promoted secondary's autoscaler stays off", SECONDARY,
     'bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}" ||\n',
     'true ||\n',
     f"{T_OFF}:AutoscaledGroups.test_a_roll_suspends_before_the_drain_and_resumes_after_promotion"),
    ("a failed suspend stops a rollback", RECOVER,
     '  echo "::warning::${region}: could not suspend the autoscaler of ${mig}; rolling back anyway" >&2\nfi',
     '  echo "::warning::${region}: could not suspend the autoscaler of ${mig}; rolling back anyway" >&2\n  exit 1\nfi',
     f"{T_OFF}:AutoscaledGroups.test_recovery_suspends_first_and_resumes_only_after_it_is_verified"),
    ("a verified recovery leaves the autoscaler off", RECOVER,
     'if ! PROJECT_ID="${project}" bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}"; then',
     "if false; then",
     f"{T_OFF}:AutoscaledGroups.test_recovery_suspends_first_and_resumes_only_after_it_is_verified"),
    ("an existing group keeps its instance redistribution", DEPLOY,
     "      REDISTRIBUTION_ARGS=(--instance-redistribution-type=none)",
     "      REDISTRIBUTION_ARGS=()",
     f"{T_OFF}:InstanceRedistribution.test_a_group_with_redistribution_gets_none_and_it_is_read_back"),
    ("instance redistribution is not read back", DEPLOY,
     '        [ "$redistribution_now" != "NONE" ]; then',
     "        false; then",
     f"{T_OFF}:InstanceRedistribution.test_a_group_that_does_not_read_back_none_is_not_rolled"),
    ("an autoscaled group is asked for a redistribution type", DEPLOY,
     '    if [ "$mig_autoscaled" = 1 ]; then\n      log "WARNING: $MIG_NAME has instance redistribution',
     '    if false; then\n      log "WARNING: $MIG_NAME has instance redistribution',
     f"{T_OFF}:InstanceRedistribution.test_an_autoscaled_group_is_left_as_it_is_and_said"),
    ("the cleanup leaves a cleared region's autoscaler off", CLEANUP,
     '  if ! PROJECT_ID="${project}" bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}"; then',
     "  if false; then",
     f"{T_OFF}:AutoscaledGroups.test_cleanup_resumes_the_autoscaler_of_a_region_it_clears"),
    ("the stockout tool deletes from an autoscaled group", "tools/relieve-mig-stockout.py",
     "    # As relieve does: an attached autoscaler could add back the VM this deletes.\n    if _autoscaled(described):",
     "    # As relieve does: an attached autoscaler could add back the VM this deletes.\n    if False:",
     f"{T_OFF}:StockoutTool.test_both_modes_refuse_an_autoscaled_group_and_say_how_to_detach"),
    ("resume turns scale-in on", AUTOSCALER,
     "STEADY_MODE=ONLY_SCALE_OUT\nSTEADY_FLAG=only-scale-out",
     "STEADY_MODE=ON\nSTEADY_FLAG=on",
     T_AUTOSCALER),
    ("resume turns scale-in on under only", AUTOSCALER,
     '  if [ "${mode}" = "${STEADY_MODE}" ]; then',
     '  if [ "$(python3 "$(dirname "$0")/gcp_gateway_balancer.py" mode)" = only ]; then\n'
     "    STEADY_MODE=ON\n    STEADY_FLAG=on\n  fi\n"
     '  if [ "${mode}" = "${STEADY_MODE}" ]; then',
     T_AUTOSCALER),
    ("a suspend is not read back", AUTOSCALER,
     '  read_back present OFF || fail "autoscaler ${name} does not read back as off"',
     "  :",
     T_AUTOSCALER),
    ("a group with no autoscaler has its setting read", AUTOSCALER,
     '  if [ "${attached}" = none ]; then\n    log "no autoscaler is attached; nothing to resume"\n    return 0\n  fi',
     '  if [ "${attached}" = none ]; then\n    python3 "$(dirname "$0")/gcp_gateway_balancer.py" mode >/dev/null\n    log "no autoscaler is attached; nothing to resume"\n    return 0\n  fi',
     T_AUTOSCALER),
    ("a read of the group is not retried", AUTOSCALER,
     '    if [ "${attempt}" -ge "${READ_ATTEMPTS}" ]; then\n      fail "could not read the group',
     '    if true; then\n      fail "could not read the group',
     T_AUTOSCALER),
    ("detach keeps the autoscaler", AUTOSCALER,
     '  gcloud --project "${PROJECT_ID}" compute instance-groups managed stop-autoscaling "${mig}" \\\n    --region="${region}" --quiet >/dev/null',
     "  :",
     T_AUTOSCALER),
    # The floor's evidence ---------------------------------------------------
    ("an image from before the floor is marked", TAG,
     'case "${ancestry}" in\n  0) ;;\n  1)',
     'case "${ancestry}" in\n  1) ;;\n  0)',
     f"{T_MODULE}:TagScriptTests.test_an_image_from_before_the_floor_is_left_unmarked"),
    ("history that cannot answer reads as older than the floor", TAG,
     '    echo "could not decide whether HEAD descends from ${floor_commit} (git exit ${ancestry}); is the history complete?" >&2\n    exit 1',
     '    echo "could not decide whether HEAD descends from ${floor_commit} (git exit ${ancestry}); is the history complete?" >&2\n    exit 0',
     f"{T_MODULE}:TagScriptTests.test_history_that_cannot_answer_fails_the_build"),
    ("an existing tag is moved to another digest", TAG,
     '          echo "tag ${tag} names ${current}, not ${digest}; refusing to move it" >&2\n          exit 1',
     '          echo "tag ${tag} names ${current}, not ${digest}; refusing to move it" >&2\n          exit 0',
     f"{T_MODULE}:TagScriptTests.test_an_existing_tag_is_kept_only_if_it_names_this_digest"),
    ("a tag that cannot be written passes the build", TAG,
     'echo "could not mark ${digest} after 3 attempts" >&2\nexit 1',
     'echo "could not mark ${digest} after 3 attempts" >&2\nexit 0',
     f"{T_MODULE}:TagScriptTests.test_a_tag_that_cannot_be_written_fails_after_three_attempts"),
    ("the build job no longer marks the image", ROLLOUT,
     '        run: bash tools/tag-proxy-line-image.sh "${IMAGE_REF%:*}" "${DIGEST}" "${SHA}"',
     '        run: echo skipped',
     f"{T_MODULE}:TagScriptTests.test_the_build_job_runs_it_with_the_released_digest"),
    # Wiring -------------------------------------------------------------------
    ("the mode workflow refuses only again", MODE,
     "      - uses: actions/checkout",
     "      - name: Refuse only\n        timeout-minutes: 1\n        if: ${{ inputs.mode == 'only' }}\n"
     "        run: exit 1\n\n      - uses: actions/checkout",
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("a sentence that says only cannot be set comes back", R,
     "  only   the balancer's address alone.\n",
     # Split so that this file does not spell the sentence it puts back.
     "  only   the balancer's address alone; `only` cannot be " "set yet.\n",
     f"{T_RECONCILE}:WiringTests.test_no_doc_workflow_or_tool_says_only_cannot_be_set"),
    ("the mode workflow passes the old override", MODE,
     '--set-balancer-mode "${MODE}"',
     '--set-balancer-mode "${MODE}" --override-' 'only-blockers',
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("the mode workflow can run beside a rollout", MODE,
     "concurrency:\n  group: deploy-enclave-gcp",
     "concurrency:\n  group: set-gateway-balancer-mode",
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("the mode workflow does not set off again after a failure", MODE,
     "        if: ${{ (failure() || cancelled()) && inputs.mode != 'off' && (steps.set.outcome == 'success' || steps.set.outcome == 'cancelled') }}",
     "        if: ${{ false }}",
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("the mode workflow leaves the setting on when it is cancelled", MODE,
     "        if: ${{ (failure() || cancelled()) && inputs.mode != 'off' && (steps.set.outcome == 'success' || steps.set.outcome == 'cancelled') }}",
     "        if: ${{ failure() && inputs.mode != 'off' && steps.set.outcome == 'success' }}",
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("the mode workflow's own limit can end it before it sets off again", MODE,
     "    timeout-minutes: 45\n    steps:",
     "    timeout-minutes: 30\n    steps:",
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("a step of the mode workflow has no limit", MODE,
     "      - name: Reconcile DNS under the new setting\n        timeout-minutes: 5\n",
     "      - name: Reconcile DNS under the new setting\n",
     f"{T_RECONCILE}:WiringTests.test_the_mode_workflow_sets_every_value_alike_and_cannot_run_beside_a_rollout"),
    ("the rollout's test job does not compare the tooling with the one before the balancer", ROLLOUT,
     "          uv run --no-project --with 'PyYAML==6.0.3' python3 tools/test_balancer_off_is_today.py\n",
     "",
     f"{T_RECONCILE}:WiringTests.test_a_rollout_is_triggered_by_and_tests_the_new_tooling"),
    ("the rollout's test job does not test the Route 53 copy", ROLLOUT,
     "          python3 tools/test_sync_route53_balancer.py\n          uv run",
     "          uv run",
     f"{T_RECONCILE}:WiringTests.test_a_rollout_is_triggered_by_and_tests_the_new_tooling"),
    ("the build job's tag step has no limit", ROLLOUT,
     "      - name: Mark the image as reading the balancer's PROXY line\n        timeout-minutes: 5\n",
     "      - name: Mark the image as reading the balancer's PROXY line\n",
     f"{T_MODULE}:TagScriptTests.test_the_build_job_runs_it_with_the_released_digest"),
    ("the standing probe is not run", SCHEDULED,
     "        run: python3 tools/gcp_gateway_balancer.py spoof-probe\n",
     "        run: echo skipped\n",
     f"{T_RECONCILE}:WiringTests.test_the_standing_probe_is_the_last_step_of_the_five_minute_workflow"),
    ("the reconciler's image lacks the balancer module", DOCKER,
     " gcp_gateway_balancer.py check_gcp_balancer_proxy_header.py /app/tools/",
     " check_gcp_balancer_proxy_header.py /app/tools/",
     f"{T_RECONCILE}:WiringTests.test_the_reconciler_image_and_its_deploy_carry_both_modules"),
    ("the stockout workflow does not detach", ".github/workflows/relieve-mig-stockout.yml",
     '        run: bash tools/gcp-mig-autoscaler.sh detach "${REGION}" "${MIG}"',
     '        run: bash tools/gcp-mig-autoscaler.sh mode "${REGION}" "${MIG}"',
     f"{T_OFF}:AutoscaledGroups.test_the_stockout_workflow_detaches_before_the_tool_touches_the_group"),
    # Readiness on the health port (enclave-go) ---------------------------------
    ("a served attestation does not make the gateway ready", HTTPIO,
     "\tmarkAttestationServed()\n",
     "",
     f"{GO_ENCLAVE}:TestOnlyAServedAttestationMakesTheGatewayReady"),
    ("a failed attestation makes the gateway ready", HTTPIO,
     "\tdoc, err := getAttestation(ctx, leafDER, deviceBlob, nonce, channelBinding, nil)\n",
     "\tmarkAttestationServed()\n\tdoc, err := getAttestation(ctx, leafDER, deviceBlob, nonce, channelBinding, nil)\n",
     f"{GO_ENCLAVE}:TestOnlyAServedAttestationMakesTheGatewayReady"),
    ("readiness answers 200 before an attestation", HEALTH,
     "\t\t\tif !ready() {",
     "\t\t\tif false {",
     f"{GO_ENCLAVE}:TestReadinessWaitsForAnAttestationAndDrainsLikeLiveness"),
    ("readiness stays 200 while draining", HEALTH,
     "\t\tif ctx.Err() != nil {\n\t\t\tw.WriteHeader(http.StatusServiceUnavailable)",
     "\t\tif ctx.Err() != nil && r.URL.Path != readinessPath {\n\t\t\tw.WriteHeader(http.StatusServiceUnavailable)",
     f"{GO_ENCLAVE}:TestReadinessWaitsForAnAttestationAndDrainsLikeLiveness"),
    ("the not-ready answer contains the readiness body", HEALTH,
     '_, _ = io.WriteString(w, "starting\\n")',
     '_, _ = io.WriteString(w, "not ready\\n")',
     f"{GO_ENCLAVE}:TestReadinessWaitsForAnAttestationAndDrainsLikeLiveness"),
    ("liveness answers readiness", HEALTH,
     "\t\tif r.URL.Path == readinessPath {",
     "\t\tif true {",
     f"{GO_ENCLAVE}:TestLivenessAnswersEveryOtherPathAsBeforeReadyOrNot"),
    ("the health port reads no latch", HEALTH,
     "\treturn healthHandler(ctx, attestationServed.Load)",
     "\treturn healthHandler(ctx, func() bool { return true })",
     f"{GO_ENCLAVE}:TestTheHealthPortReadsTheProcessWideAttestationLatch"),
    # P4 judges what the balancer sends to (HEALTHY) ---------------------------------
    ("an unhealthy instance that did not attest withdraws", R,
     '            elif state != "HEALTHY":\n                # Not sent to',
     "            elif False:\n                # Not sent to",
     f"{T_RECONCILE}:SentToTests.test_a_new_instance_not_running_yet_keeps_the_balancer_published"),
    ("a running instance not ready to attest withdraws", R,
     '            elif state != "HEALTHY":\n                # Not sent to',
     "            elif False:\n                # Not sent to",
     f"{T_RECONCILE}:SentToTests.test_a_running_instance_not_ready_to_attest_keeps_the_balancer_published"),
    ("a healthy instance that did not attest is not judged", R,
     '            elif state != "HEALTHY":\n                # Not sent to',
     "            elif True:\n                # Not sent to",
     f"{T_RECONCILE}:SentToTests.test_a_healthy_instance_that_fails_attestation_still_withdraws"),
    ("an instance the balancer sends nothing counts toward the minimum", R,
     '                unsent.append(f"{name} in {backend.region}")\n',
     '                unsent.append(f"{name} in {backend.region}")\n                healthy += 1\n',
     f"{T_RECONCILE}:SentToTests.test_the_healthy_minimum_counts_only_healthy_attested_instances"),
    ("an attested instance that is not healthy is no target", R,
     "            if found is not None and found[1]:\n                targets.append(found[0])",
     '            if found is not None and found[1] and state == "HEALTHY":\n                targets.append(found[0])',
     f"{T_RECONCILE}:SentToTests.test_an_attested_instance_is_a_target_whatever_its_health"),
    # Instances a group is removing ----------------------------------------------
    ("a leaving instance is judged like any other", R,
     "            if name in leaving:\n                # Its group",
     "            if False:\n                # Its group",
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_target_does_not_count_toward_the_healthy_floor"),
    ("a leaving instance that attested is a target", R,
     "            if name in leaving:\n                # Its group",
     "            if False:\n                # Its group",
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_instance_still_reported_healthy_must_have_attested"),
    ("a healthy leaving instance need not attest", R,
     '                if state == "HEALTHY" and not (found is not None and found[1]):',
     "                if False:",
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_instance_still_reported_healthy_must_have_attested"),
    ("an unhealthy leaving instance must attest", R,
     '                if state == "HEALTHY" and not (found is not None and found[1]):',
     "                if not (found is not None and found[1]):",
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_instance_no_longer_sent_to_need_not_attest"),
    ("the verdict is not told which instances are leaving", R,
     "evaluate_balancer, results, allowed, canonical_excludes, leaving)",
     "evaluate_balancer, results, allowed, canonical_excludes)",
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_instance_still_reported_healthy_must_have_attested"),
    ("leaving instances keep their names", R,
     "            healthy = [inst for inst in healthy if inst[\"name\"] not in leaving]",
     "            pass",
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_instance_leaves_every_name_the_regional_one_included"),
    ('every inventory group is read', R,
     '    regions = sorted({inst["region"] for inst in instances if inst["region"] in groups})\n'
     '    deadline = _CALL.deadline\n',
     '    regions = sorted(groups)\n'
     '    deadline = _CALL.deadline\n',
     f"{T_RECONCILE}:LeavingTests.test_a_leaving_instance_leaves_every_name_the_regional_one_included"),
    ('the groups are read with the setting off', R,
     '    if balancer_mode != "off":\n'
     '        listing = read_groups(',
     '    if True:\n'
     '        listing = read_groups(',
     f"{T_RECONCILE}:OffIsTheReconcilerFromBeforeTheBalancer.test_every_scenario_is_identical_and_touches_no_balancer"),
    ('a recreated instance is leaving', B,
     'LEAVING_ACTIONS = frozenset({"DELETING", "ABANDONING"})',
     'LEAVING_ACTIONS = frozenset({"DELETING", "ABANDONING", "RECREATING"})',
     f"{T_MODULE}:GroupMembersTests.test_each_instance_with_the_action_its_group_names"),
    ('an instance with no action is listed', B,
     '            actions.append(one_of(entry.get("currentAction"), KNOWN_ACTIONS))\n',
     '            actions.append(entry.get("currentAction"))\n',
     f"{T_MODULE}:GroupMembersTests.test_an_answer_that_cannot_be_understood_is_never_an_empty_group"),
    # The backup domains follow the withdrawal -----------------------------------
    ('the withdrawal copies the source', SYNC,
     '        kept = [ip for ip in current if ip != address]\n',
     '        kept = [ip for ip in record_ips(listed_source(alias.source, "A") or {}) if ip != address]\n',
     f"{T_SYNC}:WithdrawalTests.test_it_never_adds_an_address_or_copies_the_source"),
    ('the withdrawal changes nothing', SYNC,
     '        if not apply:\n'
     '            return True\n',
     '        if True:\n'
     '            return True\n',
     f"{T_SYNC}:WithdrawalTests.test_after_a_failed_pass_the_address_leaves_every_backup_name_and_nothing_else_changes"),
    ('a backup name that is the balancer alone keeps it', SYNC,
     '                kept, drained = union()\n',
     '                kept, drained = [address], None\n',
     f"{T_SYNC}:WithdrawalTests.test_a_name_that_is_the_balancer_alone_gets_the_attested_membership"),
    ('a policy backup name that is the balancer alone gets the attested membership', SYNC,
     '            if alias.source in POLICY_SOURCES:\n'
     '                print(',
     '            if False:\n'
     '                print(',
     f"{T_SYNC}:WithdrawalTests.test_a_policy_name_that_is_the_balancer_alone_never_gets_the_membership"),
    ('a backup name left as the balancer alone passes the run', SYNC,
     '            except NoMembership as exc:\n'
     '                print(f"{alias.name} is the balancer\'s address alone; left in place: "\n'
     '                      f"{balancer.redact(_text(exc), address)}", file=sys.stderr)\n'
     '                return False\n',
     '            except NoMembership as exc:\n'
     '                print(f"{alias.name} is the balancer\'s address alone; left in place: "\n'
     '                      f"{balancer.redact(_text(exc), address)}", file=sys.stderr)\n'
     '                return True\n',
     f"{T_SYNC}:WithdrawalTests.test_a_name_that_is_the_balancer_alone_is_left_when_nothing_can_stand_in"),
    ("the withdrawal-only run never stands in for the balancer alone", SYNC,
     "    return 0 if follow_withdrawal_everywhere(address, apply=apply, union=union) else 1",
     "    return 0 if follow_withdrawal_everywhere(address, apply=apply) else 1",
f"{T_SYNC}:WithdrawalTests.test_a_name_that_is_the_balancer_alone_gets_the_attested_membership"),
    ('a refused copy never stands in for the balancer alone', SYNC,
     '        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)',
     '        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply)',
     f"{T_SYNC}:WithdrawalTests.test_a_refused_ordinary_source_still_gives_a_name_that_is_the_balancer_alone_the_membership"),
    ('a name keeps the address while its source holds it', SYNC,
     '    failed = False\n'
     '    for alias in ALIASES:\n'
     '        if alias.source != source:\n'
     '            continue\n'
     '        try:\n'
     '            if not _withdraw_from(alias, address, apply=apply, union=union):\n',
     '    if address in source_ips(source):\n'
     '        return True\n'
     '    failed = False\n'
     '    for alias in ALIASES:\n'
     '        if alias.source != source:\n'
     '            continue\n'
     '        try:\n'
     '            if not _withdraw_from(alias, address, apply=apply, union=union):\n',
     f"{T_SYNC}:WithdrawalTests.test_a_name_loses_the_address_whatever_its_source_holds"),
    ("the withdrawal acts only under a published setting", SYNC,
     "    union = _once(lambda: attested_membership(address))\n    return 0 if ",
     "    if not any(\"balancer=\" in str(row) for row in _read_json_with_retries(\n"
     "            [\"gcloud\", \"dns\", \"record-sets\", \"list\", \"--project\", PROJECT, \"--zone\", SOURCE_ZONE, \"--name\", balancer.STATE_RECORD, \"--type\", \"TXT\", \"--format=json\"])):\n"
     "        return 0\n    union = _once(lambda: attested_membership(address))\n    return 0 if ",
     f"{T_SYNC}:WithdrawalTests.test_it_acts_in_every_setting_and_never_reads_the_setting"),
    ('the withdrawal prints the address', SYNC,
     '        print(f"{alias.name} {balancer.redact(str(current), address)} -> "',
     '        print(f"{alias.name} {current} -> "',
     f"{T_SYNC}:WithdrawalTests.test_after_a_failed_pass_the_address_leaves_every_backup_name_and_nothing_else_changes"),
    ('the withdrawal writes unconditionally', SYNC,
     '            change_id = apply_alias(alias, kept, decided_from=read)\n',
     '            change_id = apply_alias(alias, kept)\n',
     f"{T_SYNC}:WithdrawalTests.test_a_copy_in_between_is_never_undone"),
    ("the withdrawal's change names only the new set", SYNC,
     '            change_id = apply_alias(alias, kept, decided_from=read)\n',
     '            change_id = apply_alias(alias, kept)\n',
     f"{T_SYNC}:WithdrawalTests.test_its_change_holds_only_on_what_it_read"),
    ('a refused withdrawal gives up at once', SYNC,
     '            print(f"{balancer.redact(_text(exc), address)}; reading it again", file=sys.stderr)\n'
     '            continue\n',
     '            print(f"{balancer.redact(_text(exc), address)}; reading it again", file=sys.stderr)\n'
     '            return False\n',
     f"{T_SYNC}:WithdrawalTests.test_a_copy_in_between_is_never_undone"),
    ('a name that keeps changing passes the run', SYNC,
     '          "it may still hold the balancer\'s address", file=sys.stderr)\n'
     '    return False\n'
     '\n'
     '\n'
     'def withdrawal_only',
     '          "it may still hold the balancer\'s address", file=sys.stderr)\n'
     '    return True\n'
     '\n'
     '\n'
     'def withdrawal_only',
     f"{T_SYNC}:WithdrawalTests.test_a_name_that_keeps_changing_is_left_and_fails_the_run"),
    ('the drains are read only before the first attempt', SYNC,
     '        if drained is not None:\n'
     '            try:\n'
     '                check_drains(drained)',
     '        if drained is not None and _attempt == 0:\n'
     '            try:\n'
     '                check_drains(drained)',
     f"{T_SYNC}:WithdrawalTests.test_a_name_that_is_the_balancer_alone_reads_the_drains_again_before_each_attempt"),
    ('a refused conditional change is not told from a failure', SYNC,
     '        if conditional and "(InvalidChangeBatch)" in _text(exc):\n',
     '        if False:\n',
     f"{T_SYNC}:WithdrawalTests.test_a_copy_in_between_is_never_undone"),
    ('a refused conditional deletion is a plain failure', SYNC,
     '        if conditional and "(InvalidChangeBatch)" in _text(exc):\n',
     '        if False:\n',
     f"{T_SYNC}:PolicyCopyTests.test_a_deletion_deletes_only_the_record_set_it_was_decided_from"),
    ('the conditional change deletes nothing first', SYNC,
     '        changes.append({"Action": "DELETE", "ResourceRecordSet": decided_from})\n',
     '        pass\n',
     f"{T_SYNC}:WithdrawalTests.test_its_change_holds_only_on_what_it_read"),
    ('a deletion deletes a name that changed since it was decided', SYNC,
     '        if conditional and _held(current) != _held(decided_from):\n',
     '        if False:\n',
     f"{T_SYNC}:PolicyCopyTests.test_a_deletion_deletes_only_the_record_set_it_was_decided_from"),
    ("a copy's deletion is not decided from what it read", SYNC,
     '                                     else apply_alias(alias, ips, decided_from=read))\n',
     '                                     else apply_alias(alias, ips))\n',
     f"{T_SYNC}:PolicyCopyTests.test_a_deletion_deletes_only_the_record_set_it_was_decided_from"),
    ('a policy record another writer changed is copied empty', SYNC,
     '        if published and not kept:\n',
     '        if False:\n',
     f"{T_SYNC}:PolicyCopyTests.test_a_record_that_changed_after_the_pass_is_not_copied_and_its_names_keep_what_they_hold"),
    ('a policy record the pass published nothing in is refused', SYNC,
     '        if published and not kept:\n',
     '        if not kept:\n',
     f"{T_SYNC}:PolicyCopyTests.test_after_a_pass_that_published_nothing_in_it_its_names_are_deleted"),
    ('an empty gcloud answer is an empty list', R,
     '                if not (result.stdout and result.stdout.strip()):\n'
     '                    last_error = "the answer was empty"\n'
     '                else:\n'
     '                    try:\n'
     '                        return json.loads(result.stdout)\n',
     '                if False:\n'
     '                    last_error = "the answer was empty"\n'
     '                else:\n'
     '                    try:\n'
     '                        return json.loads(result.stdout or "[]")\n',
     f"{T_DNS}:GcloudReadTests.test_an_empty_answer_is_retried_and_never_read_as_an_empty_list"),
    ('an empty gcloud answer under off says no record holds the balancer', R,
     '                if not (result.stdout and result.stdout.strip()):\n'
     '                    last_error = "the answer was empty"\n'
     '                else:\n'
     '                    try:\n'
     '                        return json.loads(result.stdout)\n',
     '                if False:\n'
     '                    last_error = "the answer was empty"\n'
     '                else:\n'
     '                    try:\n'
     '                        return json.loads(result.stdout or "[]")\n',
     f"{T_RECONCILE}:DrainFlagTests.test_with_the_setting_off_an_answer_that_says_nothing_counts_as_held"),
    ('an empty gcloud answer below the floor is skipped in silence', R,
     '                if not (result.stdout and result.stdout.strip()):\n'
     '                    last_error = "the answer was empty"\n'
     '                else:\n'
     '                    try:\n'
     '                        return json.loads(result.stdout)\n',
     '                if False:\n'
     '                    last_error = "the answer was empty"\n'
     '                else:\n'
     '                    try:\n'
     '                        return json.loads(result.stdout or "[]")\n',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_an_answer_that_says_nothing_is_an_error_for_its_record"),
    ('a record listing that is not a list is read as one', RULE,
     '    if not isinstance(rows, list):\n        raise ValueError("the answer is not a list of record sets")\n',
     '    if not isinstance(rows, list):\n        rows = [rows]\n',
     f"{T_DNS}:GcloudReadTests.test_a_listing_that_is_not_a_list_of_record_sets_cannot_be_read"),
    ('a listing that is not a list under off says no record holds the balancer', RULE,
     '    if not isinstance(rows, list):\n        raise ValueError("the answer is not a list of record sets")\n',
     '    if not isinstance(rows, list):\n        rows = []\n',
     f"{T_RECONCILE}:DrainFlagTests.test_with_the_setting_off_an_answer_that_says_nothing_counts_as_held"),
    ('a listing of something other than record sets is read', RULE,
     '            raise ValueError("the answer holds an entry that is not a record set") from None\n',
     '            continue\n',
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_an_answer_that_says_nothing_is_an_error_for_its_record"),
    ('a membership whose time is not a number is read', B,
     ' and math.isfinite(written)\n',
     '\n',
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("an unlistable record's error names the address", B,
     '        row = listed(zone, record, "A")\n',
     '        try:\n            row = listed(zone, record, "A")\n'
     '        except Unreadable as exc:\n            raise Unreadable(f"{exc} ({address_value})") from None\n',
     f"{T_MODULE}:PrerollTests.test_with_the_setting_off_a_record_that_still_holds_the_address_needs_capacity_0"),
    ("an unreadable record's error says what the balancer read", B,
     '        raise Unreadable(f"the {record_type} record {record} could not be read: {exc}") from None\n',
     '        raise Unreadable(f"the {record_type} record {record} could not be read: {exc} ({rows})") from None\n',
     f"{T_MODULE}:StrictReaderTests"),
    ("an unreadable record's error says what the reconciler read", R,
     '        raise RuntimeError(f"the {record_type} record {record} could not be read: {exc}") from None\n',
     '        raise RuntimeError(f"the {record_type} record {record} could not be read: {exc} ({rows})") from None\n',
     f"{T_DNS}:StrictReaderTests"),
    ("a drain record's error says what it holds, to the balancer", B,
     '    raise ValueError("unsupported drain record payload")\n',
     '    raise ValueError(f"unsupported drain record payload {payload!r}")\n',
     f"{T_MODULE}:StrictReaderTests"),
    ("a drain record's error says what it holds, to the copy", B,
     '    raise ValueError("unsupported drain record payload")\n',
     '    raise ValueError(f"unsupported drain record payload {payload!r}")\n',
     f"{T_ALIASES}:StrictReaderTests"),
    ("a drain record's error says what it holds, to the reconciler", R,
     '            f"{DRAIN_RECORD} has unsupported payload (not shown)"\n',
     '            f"{DRAIN_RECORD} has unsupported payload {payload!r}"\n',
     f"{T_DNS}:StrictReaderTests"),
    ("an unreadable record's error says what the copy read", SYNC,
     '        raise ValueError(f"the {record_type} record {record} could not be read: {exc}") from None\n',
     '        raise ValueError(f"the {record_type} record {record} could not be read: {exc} ({rows})") from None\n',
     f"{T_ALIASES}:StrictReaderTests"),
    ("a failed withdrawal prints the address", SYNC,
     "f\"balancer's address: {balancer.redact(_text(exc), address)}\"",
     "f\"balancer's address: {exc}\"",
     f"{T_SYNC}:WithdrawalTests.test_a_source_whose_names_cannot_be_followed_does_not_stop_the_others"),
    ('a copy that refuses its source leaves the address', SYNC,
     '        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)',
     '        withdrawn = True',
     f"{T_SYNC}:WithdrawalTests.test_a_copy_that_refuses_its_source_still_follows_the_withdrawal"),
    ('a copy that refuses its source follows only the canonical record', SYNC,
     '        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)',
     '        withdrawn = follow_withdrawal(SOURCE_RECORD, address, apply=args.apply, union=union)',
     f"{T_SYNC}:WithdrawalTests.test_a_refusal_at_any_source_follows_every_source"),
    ('a refusal at any source follows only the last source', SYNC,
     '        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)',
     '        withdrawn = follow_withdrawal(ALIASES[-1].source, address, apply=args.apply, union=union)',
     f"{T_SYNC}:WithdrawalTests.test_a_refusal_at_any_source_follows_every_source"),
    ('a refusal that cannot read the address says nothing', SYNC,
     '    elif view is not None and not view.printable:\n'
     '        print(ADDRESS_UNREAD, file=sys.stderr)',
     '    elif False:\n'
     '        print(ADDRESS_UNREAD, file=sys.stderr)',
     f"{T_SYNC}:WithdrawalTests.test_a_refusal_that_cannot_read_the_address_fails_and_says_so"),
    ('a source that fails any other way stops the copy', SYNC,
     '            except Exception as exc:  # noqa: BLE001 - one source never stops the others\n'
     '                failures.append(exc)',
     '            except Exception as exc:  # noqa: BLE001 - one source never stops the others\n'
     '                raise',
     f"{T_SYNC}:WithdrawalTests.test_a_refused_source_does_not_keep_the_sources_after_it_from_being_copied"),
    ('a cancelled copy leaves the address', SYNC,
     '    except BaseException as exc:\n'
     '        # A cancellation (KeyboardInterrupt, SystemExit) part way',
     '    except Exception as exc:\n'
     '        # A cancellation (KeyboardInterrupt, SystemExit) part way',
     f"{T_ALIASES}:AnyFailedCopyFollowsTheWithdrawalTests.test_every_failure_withdraws_the_balancer_from_every_backup_name_in_every_setting"),
    ("a failed command's traceback prints its change batch", SYNC,
     "            f\"{operation} failed with exit {exc.returncode}: {detail}\"\n        ) from None",
     "            f\"{operation} failed with exit {exc.returncode}: {detail}\"\n        ) from exc",
     f"{T_ALIASES}:FailedCommandTracebackTests.test_a_failed_write_never_prints_its_change_batch"),
    ("one source that cannot be followed stops the others", SYNC,
     "            failed = True\n            print(f\"the backup names copied from {source}",
     "            raise\n            print(f\"the backup names copied from {source}",
     f"{T_SYNC}:WithdrawalTests.test_a_source_whose_names_cannot_be_followed_does_not_stop_the_others"),
    ('a refusal with the address unreadable follows a withdrawal of no address', SYNC,
     '    if view is not None and view.address is not None:\n'
     '        address = view.address\n',
     '    if view is not None:\n'
     '        address = view.address\n',
     f"{T_SYNC}:WithdrawalTests.test_a_refusal_that_cannot_read_the_address_fails_and_says_so"),
    ("one backup name that cannot be followed stops its siblings", SYNC,
     "            failed = True\n            print(f\"{alias.name} could not be read or changed",
     "            raise\n            print(f\"{alias.name} could not be read or changed",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run"),
    ("a backup name that cannot be followed passes the run", SYNC,
     "\"it may still hold the balancer's address\", file=sys.stderr)\n    return not failed",
     "\"it may still hold the balancer's address\", file=sys.stderr)\n    return True",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run"),
    ("a source whose backup names failed passes the run", SYNC,
     "            if not follow_withdrawal(source, address, apply=apply, union=union):\n                failed = True",
     "            follow_withdrawal(source, address, apply=apply, union=union)",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run"),
    ("a backup name that cannot be followed prints the address", SYNC,
     "could not be read or changed: {balancer.redact(_text(exc), address)}; \"",
     "could not be read or changed: {exc}; \"",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run"),
    ("the copy's failure is raised again naming the address", SYNC,
     "        raised = without_address(stopped, _redaction())\n",
     "        raised = without_address(stopped, _redaction()) if not _VIEW or _VIEW[0].address is None else stopped\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_the_log_shows_the_failure_redacted_and_the_run_fails"),
    ("the redacted failure chains the original", SYNC,
     "    raise raised from None\n",
     "    raise raised from stopped\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_the_log_shows_the_failure_redacted_and_the_run_fails"),
    ("the redacted failure ends the run as a success", SYNC,
     "        raise stopped\n    raise raised from None\n",
     "        raise stopped\n    return 0\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_the_log_shows_the_failure_redacted_and_the_run_fails"),
    ("an address named only by a chained exception is printed", SYNC,
     "    printed = _printed(exc)\n    if _redact(printed, address) == printed:",
     "    printed = str(exc)\n    if _redact(printed, address) == printed:",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_a_chained_exception_that_names_the_address_is_not_printed"),
    ('one backup name that fails in an unforeseen way stops its siblings', SYNC,
     '        except Exception as exc:  # noqa: BLE001 - one name never stops its siblings\n'
     '            failed = True',
     '        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:\n'
     '            failed = True',
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests.test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run"),
    ('a backup name whose CLI cannot start or finish stops its siblings', SYNC,
     '        except Exception as exc:  # noqa: BLE001 - one name never stops its siblings\n'
     '            failed = True',
     '        except (RuntimeError, ValueError) as exc:\n'
     '            failed = True',
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests.test_a_name_that_keeps_failing_leaves_its_siblings_withdrawn_and_fails_the_run"),
    ('one source that fails in an unforeseen way stops the others', SYNC,
     '        except Exception as exc:  # noqa: BLE001 - one source never stops the others\n'
     '            failed = True',
     '        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:\n'
     '            failed = True',
     f"{T_SYNC}:WithdrawalTests.test_a_source_whose_names_cannot_be_followed_does_not_stop_the_others"),
    # The copy withdraws outside any handler, so a cancellation there carries
    # no failure to redact; one while a failure is reported carries it.
    ("a cancelled withdrawal prints the copy's failure", SYNC,
     "    except BaseException as exc:\n        stopped = exc\n",
     "    except Exception as exc:\n        stopped = exc\n",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_cancellation_while_a_failure_is_reported_is_raised_redacted"),
    ("a redacted cancellation loses its exit status", SYNC,
     "        replacement = type(exc)(message) if message != text else type(exc)(*exc.args)",
     "        replacement = type(exc)(message)",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_cancellation_while_a_failure_is_reported_is_raised_redacted"),
    ("an unreadable address re-raises the failure in clear", SYNC,
     "        raised = without_address(stopped, _redaction())\n",
     "        raised = without_address(stopped, _redaction()) if not _VIEW or _VIEW[0].printable else stopped\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_with_the_address_unreadable_every_address_in_the_failure_is_redacted"),
    ("a kind that cannot be made from a message stops the redaction", SYNC,
     "        replacement = RuntimeError(message)\n",
     "        raise\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests."
     "test_a_kind_that_cannot_be_made_from_a_message_is_raised_as_a_runtime_error"),
    ("the redacted failure loses its frames", SYNC,
     "    return replacement.with_traceback(exc.__traceback__)",
     "    return replacement",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_the_redacted_failure_keeps_the_frames_it_came_through"),
    ("a replacement that still names the address is raised", SYNC,
     "    printed = _printed(replacement)\n    if _redact(printed, address) != printed:\n"
     "        return RuntimeError(message)\n",
     "",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_a_replacement_that_still_names_it_is_a_runtime_error"),
    ("--withdrawal-only prints a failure whose report a cancellation interrupted", SYNC,
     "        raised = without_address(stopped, _redaction())\n",
     "        raised = without_address(stopped, _redaction()) if not _WITHDRAWAL_ADDRESS else stopped\n",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests.test_a_cancellation_while_a_failure_is_reported_is_raised_redacted"),
    ("a cancellation during the withdrawal ends as the copy's failure", SYNC,
     "        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)\n",
     "        try:\n            withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)\n"
     "        except BaseException:\n            withdrawn = False\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_a_cancellation_during_the_withdrawal_is_raised_redacted"),
    ("--withdrawal-only turns a cancellation that names no address into a failed run", SYNC,
     "    return 0 if follow_withdrawal_everywhere(address, apply=apply, union=union) else 1\n",
     "    try:\n        return 0 if follow_withdrawal_everywhere(address, apply=apply, union=union) else 1\n"
     "    except BaseException:\n        return 1\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_a_cancelled_withdrawal_only_that_names_no_address_is_raised_as_it_is"),
    ("a name whose failure cannot be put into words stops its siblings", SYNC,
     "could not be read or changed: {balancer.redact(_text(exc), address)}; \"",
     "could not be read or changed: {balancer.redact(str(exc), address)}; \"",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_name_whose_failure_cannot_be_put_into_words_is_reported_by_its_kind"),
    ("a source whose failure cannot be put into words stops the others", SYNC,
     "f\"balancer's address: {balancer.redact(_text(exc), address)}\"",
     "f\"balancer's address: {balancer.redact(str(exc), address)}\"",
     f"{T_SYNC}:WithdrawalTests.test_a_source_whose_names_cannot_be_followed_does_not_stop_the_others"),
    ("a failure that cannot be put into words stops its redaction", SYNC,
     "    text = _text(exc)\n",
     "    text = str(exc)\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests.test_a_failure_that_cannot_be_put_into_words_is_still_redacted"),
    ("an error that cannot be put into words is not reported", SYNC,
     "        return type(exc).__name__\n",
     "        raise\n",
     f"{T_ALIASES}:OneBackupNameDoesNotStopItsSiblingsTests."
     "test_a_name_whose_failure_cannot_be_put_into_words_is_reported_by_its_kind"),
    ("an unreadable address leaves an address glued to other digits in clear", SYNC,
     r'IPV4_LITERAL = re.compile(r"(?=((?:[0-9]{1,3}\.){3}[0-9]{1,3}))")',
     r'IPV4_LITERAL = re.compile(r"(?<![0-9])(?=((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9]))")',
     f"{T_ALIASES}:RaisedAgainRedactedTests."
     "test_with_the_address_unreadable_every_address_in_the_failure_is_redacted"),
    ("an unreadable address leaves the end of an overlapping address in clear", SYNC,
     "        if spans and start <= spans[-1][1]:\n            spans[-1][1] = max(spans[-1][1], end)\n"
     "        else:\n            spans.append([start, end])\n",
     "        if not spans or start >= spans[-1][1]:\n            spans.append([start, end])\n",
     f"{T_ALIASES}:RaisedAgainRedactedTests."
     "test_with_the_address_unreadable_an_address_next_to_digits_or_dots_is_redacted_whole"),
    ('a failed pass copies to the backup domains', LIB,
     '  else\n'
     '    follow_backup_dns_withdrawal\n'
     '  fi\n',
     '  else\n'
     '    python3 tools/sync-route53-api-aliases.py --apply\n'
     '  fi\n',
     f"{T_OFF}:FailedPassTests.test_the_primary_steps_follow_and_keep_the_passes_status"),
    ('a failed pass copies nothing and follows nothing', LIB,
     '  else\n'
     '    follow_backup_dns_withdrawal\n'
     '  fi\n',
     '  else\n'
     '    :\n'
     '  fi\n',
     f"{T_SYNC}:CallerTests.test_the_five_minute_workflow_copies_after_success_and_follows_a_withdrawal_after_failure"),
    ('a copy that fails after a pass that succeeded is not followed', LIB,
     '    if [ "${copied}" -ne 0 ]; then\n'
     '      follow_backup_dns_withdrawal\n'
     '      status="${copied}"\n',
     '    if [ "${copied}" -ne 0 ]; then\n'
     '      status="${copied}"\n',
     f"{T_OFF}:FailedPassTests.test_a_copy_that_fails_after_a_pass_that_succeeded_is_followed_and_keeps_its_status"),
    ('a copy that fails is not followed in the workflows', LIB,
     '    if [ "${copied}" -ne 0 ]; then\n'
     '      follow_backup_dns_withdrawal\n'
     '      status="${copied}"\n',
     '    if [ "${copied}" -ne 0 ]; then\n'
     '      status="${copied}"\n',
     f"{T_SYNC}:CallerTests.test_a_copy_that_fails_after_a_pass_that_succeeded_is_followed_by_the_withdrawal"),
    ("a copy that fails after a pass that succeeded passes", LIB,
     "      follow_backup_dns_withdrawal\n      status=\"${copied}\"",
     "      follow_backup_dns_withdrawal\n      status=0",
     f"{T_OFF}:FailedPassTests.test_a_copy_that_fails_after_a_pass_that_succeeded_is_followed_and_keeps_its_status"),
    ("a copy that fails after a pass that succeeded fails with the withdrawal's status", LIB,
     "    if [ \"${copied}\" -ne 0 ]; then\n      follow_backup_dns_withdrawal\n",
     "    if [ \"${copied}\" -ne 0 ]; then\n"
     "      python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only || copied=$?\n",
     f"{T_SYNC}:CallerTests.test_a_copy_that_fails_after_a_pass_that_succeeded_is_followed_by_the_withdrawal"),
    ("a copy that succeeds is followed by the withdrawal", LIB,
     "    if [ \"${copied}\" -ne 0 ]; then\n      follow_backup_dns_withdrawal\n",
     "    follow_backup_dns_withdrawal\n    if [ \"${copied}\" -ne 0 ]; then\n",
     f"{T_OFF}:OffIsToday.test_every_scenario_issues_the_fixtures_commands_and_only_adds_listed_reads"),
    ("a membership-only failure copies nothing", LIB,
     "  if [ \"${status}\" -eq 0 ] || [ \"${status}\" -eq \"${RECONCILE_MEMBERSHIP_FAILED_STATUS}\" ]; then\n",
     "  if [ \"${status}\" -eq 0 ]; then\n",
     f"{T_SYNC}:CallerTests.test_entering_only_refuses_a_membership_only_failure"),
    ('a membership-only failure passes entering only after the copy', LIB,
     '      status="${copied}"\n'
     '    fi\n'
     '  else\n',
     '      status="${copied}"\n'
     '    else\n'
     '      status=0\n'
     '    fi\n'
     '  else\n',
     f"{T_SYNC}:CallerTests.test_entering_only_refuses_a_membership_only_failure"),
    ('a membership-only failure stops a rollout step', LIB,
     '    echo "::warning::the gateway membership records were not all reconciled (the reconciler\'s ERROR lines say why); every name customers resolve was, so this goes on" >&2\n'
     '    return 0\n',
     '    echo "::warning::the gateway membership records were not all reconciled (the reconciler\'s ERROR lines say why); every name customers resolve was, so this goes on" >&2\n'
     '    return "${status}"\n',
     f"{T_OFF}:MembershipFailureTests.test_a_rollout_step_copies_and_goes_on"),
    ("every failed pass is a warning", LIB,
     "  if [ \"${status}\" -eq \"${RECONCILE_MEMBERSHIP_FAILED_STATUS}\" ] && \\\n",
     "  if [ \"${status}\" -ne 0 ] && \\\n",
     f"{T_OFF}:MembershipFailureTests.test_a_rollout_step_copies_and_goes_on"),
    ("the flag that refuses a membership-only failure is ignored", LIB,
     "      [ -z \"${strict}\" ]; then\n",
     "      true; then\n",
     f"{T_SYNC}:CallerTests.test_entering_only_refuses_a_membership_only_failure"),
    ("the strict pass never reaches the reconciler", LIB,
     " --apply ${strict:+\"${strict}\"} || status=$?\n",
     " --apply || status=$?\n",
     f"{T_SYNC}:CallerTests.test_entering_only_refuses_a_membership_only_failure"),
    ("every pass is strict", LIB,
     "  if [ \"${1-}\" = \"--fail-on-membership\" ]; then\n    strict=",
     "  if true; then\n    strict=",
     f"{T_SYNC}:CallerTests.test_an_operators_change_goes_on_after_a_membership_only_failure"),
    ("entering only goes on after a membership-only failure", MODE,
     "            reconcile_and_copy_backup_dns --fail-on-membership\n",
     "            reconcile_and_copy_backup_dns\n",
     f"{T_SYNC}:CallerTests.test_entering_only_refuses_a_membership_only_failure"),
    ("every setting refuses a membership-only failure", MODE,
     "          if [ \"${MODE}\" = \"only\" ]; then\n            reconcile_and_copy_backup_dns --fail-on-membership\n",
     "          if true; then\n            reconcile_and_copy_backup_dns --fail-on-membership\n",
     f"{T_SYNC}:CallerTests.test_an_operators_change_goes_on_after_a_membership_only_failure"),
    ("the five-minute workflow fails on a membership-only failure", SCHEDULED,
     "          reconcile_and_copy_backup_dns\n",
     "          reconcile_and_copy_backup_dns --fail-on-membership\n",
     f"{T_SYNC}:CallerTests.test_the_five_minute_workflow_copies_after_success_and_follows_a_withdrawal_after_failure"),
    ("a recovery stops at a membership-only failure", RECOVER,
     "    reconcile_dns_pass\n}",
     "    uv run --script tools/reconcile-enclave-dns.py --apply\n}",
     f"{T_OFF}:MembershipFailureTests.test_a_recovery_restores_and_clears_its_drain"),
    ("the drain cleanup fails on a membership-only failure", CLEANUP,
     "      reconcile_dns_pass; then\n",
     "      uv run --script tools/reconcile-enclave-dns.py --apply; then\n",
     f"{T_OFF}:MembershipFailureTests.test_the_drain_cleanup_clears_and_passes"),
    ("the rollout's canary pass stops at a membership-only failure", ROLLOUT,
     "          reconcile_dns_pass\n\n      - name: Wait for us-central1 synthetic up\n",
     "          uv run --script tools/reconcile-enclave-dns.py --apply\n\n      - name: Wait for us-central1 synthetic up\n",
     f"{T_OFF}:MembershipFailureTests.test_the_rollouts_passes_that_copy_nothing_go_on"),
    ("the rollout's stable wait stops at a membership-only failure", ROLLOUT,
     "              reconcile_dns_pass\n              exit 0\n",
     "              uv run --script tools/reconcile-enclave-dns.py --apply\n              exit 0\n",
     f"{T_OFF}:MembershipFailureTests.test_the_rollouts_passes_that_copy_nothing_go_on"),
    ('a failed pass passes', LIB,
     '  return "${status}"\n'
     '}\n'
     '\n'
     '# The one caller that has always gone on',
     '  return 0\n'
     '}\n'
     '\n'
     '# The one caller that has always gone on',
     f"{T_OFF}:FailedPassTests.test_the_primary_steps_follow_and_keep_the_passes_status"),
    ('a missing membership after the drain lets the roll go on', LIB,
     '  if [ "${status}" -eq "${COPY_NOTHING_HANDED_OVER_STATUS}" ] && [ "${1-}" = draining ]; then',
     '  if false; then',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ("the roll's drain step is not the draining one", SECONDARY,
     'rollout_step reconcile_dns draining\n',
     'rollout_step reconcile_dns\n',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ("the five-minute workflow copies straight after its pass", SCHEDULED,
     "          source tools/enclave-rollout-drain-lib.sh\n          reconcile_and_copy_backup_dns\n",
     "          " + PAIR,
     f"{T_SYNC}:CallerTests.test_the_five_minute_workflow_copies_after_success_and_follows_a_withdrawal_after_failure"),
    ("the way back copies straight after its pass", MODE,
     "--set-balancer-mode off\n          source tools/enclave-rollout-drain-lib.sh\n          reconcile_and_copy_backup_dns\n",
     "--set-balancer-mode off\n          " + PAIR,
     f"{T_SYNC}:CallerTests.test_the_mode_workflows_way_back_does_the_same"),
    ("the rollout's drain copies straight after its pass", ROLLOUT,
     "          reconcile_and_copy_backup_dns\n          bash tools/wait-canonical-drained.sh us-central1\n",
     "          " + PAIR + "          bash tools/wait-canonical-drained.sh us-central1\n",
     f"{T_OFF}:FailedPassTests.test_the_primary_steps_follow_and_keep_the_passes_status"),
    ('a secondary roll copies straight after its pass', SECONDARY,
     '      reconcile_and_copy_backup_dns_going_on "${mode}"\n',
     '      uv run --script tools/reconcile-enclave-dns.py --apply\n'
     '    python3 tools/sync-route53-api-aliases.py --apply\n',
     f"{T_SYNC}:CallerTests.test_every_reconcile_before_a_copy_goes_through_the_shared_function"),
    ('a secondary roll fails on a failed pass', SECONDARY,
     '      reconcile_and_copy_backup_dns_going_on "${mode}"\n',
     '      reconcile_and_copy_backup_dns\n',
     f"{T_OFF}:FailedPassTests.test_a_secondary_roll_goes_on_after_a_failed_pass_as_it_always_did"),
    ("a going-on pass stops at a failed pass", LIB,
     "  uv run --script tools/reconcile-enclave-dns.py --apply || true\n",
     "  uv run --script tools/reconcile-enclave-dns.py --apply || return\n",
     f"{T_OFF}:FailedPassTests.test_a_secondary_roll_goes_on_after_a_failed_pass_as_it_always_did"),
    ("a going-on pass only withdraws after a failure", LIB,
     "|| true\n  python3 tools/sync-route53-api-aliases.py --apply || status=$?\n",
     "|| true\n  python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only || status=$?\n",
     f"{T_OFF}:FailedPassTests.test_a_secondary_roll_goes_on_after_a_failed_pass_as_it_always_did"),
    ("a going-on pass ignores a failed copy", LIB,
     "|| true\n  python3 tools/sync-route53-api-aliases.py --apply || status=$?\n",
     "|| true\n  python3 tools/sync-route53-api-aliases.py --apply || true\n",
     f"{T_OFF}:FailedPassTests.test_a_secondary_roll_fails_where_it_failed_before"),
    ("a failed recovery does not follow the withdrawal", RECOVER,
     "    with_wave_dns_lock reconcile_gcp_dns_and_follow_withdrawal_unlocked || true\n",
     "",
     f"{T_OFF}:FailedPassTests.test_a_recovery_that_fails_follows_on_its_way_out"),
    ("the stockout drain copies straight after its pass", STOCKOUT,
     "          reconcile_and_copy_backup_dns\n          bash tools/wait-canonical-drained.sh",
     "          " + PAIR + "          bash tools/wait-canonical-drained.sh",
     f"{T_SYNC}:CallerTests.test_the_stockout_drain_follows_and_its_final_pass_always_copies"),
    # Round 3: the floor under the B7 emergency, the handover file, the copy's status
    ("below the floor only in the emergency keeps the balancer alone quietly", R,
     "    if mode == \"only\" and not (verdict is not None and verdict.emergency):\n",
     "    if mode == \"only\":\n",
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_only_in_the_emergency_reports_the_balancer_alone"),
    ("below the floor the emergency loses its own status", R,
     "                    sys.exit(BALANCER_EMERGENCY_STATUS)\n",
     "                    pass\n",
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_the_emergency_takes_the_address_out_too"),
    ("below the floor the emergency releases the lease as succeeded", R,
     "                    sys.exit(BALANCER_EMERGENCY_STATUS)\n",
     "                    return BALANCER_EMERGENCY_STATUS\n",
     f"{T_RECONCILE}:WithdrawnTests.test_below_the_floor_the_emergency_takes_the_address_out_too"),
    ('a membership of the version before is read', B,
     '    if isinstance(version, bool) or version != MEMBERSHIP_VERSION:',
     '    if isinstance(version, bool) or version not in (MEMBERSHIP_VERSION - 1, MEMBERSHIP_VERSION):',
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("a membership that is no plain file is opened and read", B,
     "        if not stat.S_ISREG(found.st_mode):\n"
     "            raise ValueError(\"the attested membership file is not a plain file\")\n",
     "",
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("a membership of any size is read", B,
     "        if len(raw) > MEMBERSHIP_MAX_BYTES:\n            raise",
     "        if False:\n            raise",
     f"{T_MODULE}:MembershipTests.test_every_other_file_is_refused"),
    ("a membership is written through a name left for it", B,
     "    descriptor, temporary = tempfile.mkstemp(prefix=f\".{path.name}.\", suffix=\".tmp\", dir=path.parent)\n",
     "    temporary = str(path.with_name(f\"{path.name}.{os.getpid()}.tmp\"))\n"
     "    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n",
     f"{T_MODULE}:MembershipTests.test_a_write_leaves_nothing_behind_and_follows_no_name_left_for_it"),
    ("a drain listing that is not a list reads as no drains", RULE,
     '    if not isinstance(rows, list):\n        raise ValueError("the answer is not a list of record sets")\n',
     '    if not isinstance(rows, list):\n        rows = []\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_a_drain_record_listing_that_says_nothing_is_not_no_drains"),
    ("a drain record without a list of values reads as no drains", RULE,
     '            raise ValueError("it has no list of values") from None',
     '            return None',
     f"{T_SYNC}:BalancerInTheSourceTests.test_a_drain_record_listing_that_says_nothing_is_not_no_drains"),
    ("a drain record the copy cannot read reads as no drains", SYNC,
     '    row = listed_source(balancer.STATE_RECORD, "TXT")\n',
     '    try:\n        row = listed_source(balancer.STATE_RECORD, "TXT")\n    except ValueError:\n        row = None\n',
     f"{T_SYNC}:BalancerInTheSourceTests.test_a_drain_record_listing_that_says_nothing_is_not_no_drains"),
    ('a missing membership fails the copy as any other failure does', SYNC,
     '            if withdrawn and not delegation_failed:\n'
     '                print("nothing more is copied',
     '            if False:\n'
     '                print("nothing more is copied',
     f"{T_ALIASES}:OffLeavesTheBalancerOutTests.test_the_balancer_alone_under_off_is_refused_and_withdrawn"),
    ('a missing membership has its own status though the withdrawal failed', SYNC,
     '            if withdrawn and not delegation_failed:\n'
     '                print("nothing more is copied',
     '            if not delegation_failed:\n'
     '                print("nothing more is copied',
     f"{T_ALIASES}:OffLeavesTheBalancerOutTests.test_only_a_missing_membership_alone_has_its_own_status"),
    ('a missing membership has its own status though a delegation failed', SYNC,
     '            if withdrawn and not delegation_failed:\n'
     '                print("nothing more is copied',
     '            if withdrawn:\n'
     '                print("nothing more is copied',
     f"{T_ALIASES}:OffLeavesTheBalancerOutTests.test_only_a_missing_membership_alone_has_its_own_status"),
    ("every failed copy has the missing membership's status", SYNC,
     '        if first is None:\n'
     '            # Only sources',
     '        if True:\n'
     '            # Only sources',
     f"{T_SYNC}:WithdrawalTests.test_a_copy_that_refuses_its_source_still_follows_the_withdrawal"),
    ('a going-on pass fails on a missing membership', LIB,
     '  if [ "${status}" -eq "${COPY_NOTHING_HANDED_OVER_STATUS}" ]; then\n',
     '  if false; then\n',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ('a going-on pass ignores every failed copy', LIB,
     'and the roll goes on" >&2\n'
     '    return 0\n'
     '  fi\n'
     '  return "${status}"\n'
     '}',
     'and the roll goes on" >&2\n'
     '    return 0\n'
     '  fi\n'
     '  return 0\n'
     '}',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ("a going-on roll takes the reconciler's membership status for the copy's", LIB,
     '  if [ "${status}" -eq "${COPY_NOTHING_HANDED_OVER_STATUS}" ]; then\n',
     '  if [ "${status}" -eq "${RECONCILE_MEMBERSHIP_FAILED_STATUS}" ]; then\n',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ("the draining step takes the reconciler's membership status for the copy's", LIB,
     '  if [ "${status}" -eq "${COPY_NOTHING_HANDED_OVER_STATUS}" ] && [ "${1-}" = draining ]; then',
     '  if [ "${status}" -eq "${RECONCILE_MEMBERSHIP_FAILED_STATUS}" ] && [ "${1-}" = draining ]; then',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ("the copy's own status is the reconciler's membership status", LIB,
     '\n'
     'COPY_NOTHING_HANDED_OVER_STATUS=5\n',
     '\n'
     'COPY_NOTHING_HANDED_OVER_STATUS=4\n',
     f"{T_SYNC}:CallerTests.test_a_secondary_roll_goes_on_when_only_the_membership_was_missing"),
    ("the copy exits with the reconciler's membership status", SYNC,
     'NOTHING_HANDED_OVER_STATUS = 5\n',
     'NOTHING_HANDED_OVER_STATUS = 4\n',
     f"{T_SYNC}:CallerTests.test_the_copys_own_status_is_never_a_reconcile_passs"),
    ('a copy that found nothing handed over passes the step', LIB,
     '    if [ "${copied}" -ne 0 ]; then\n'
     '      follow_backup_dns_withdrawal\n'
     '      status="${copied}"\n',
     '    if [ "${copied}" -ne 0 ] && [ "${copied}" -ne "${COPY_NOTHING_HANDED_OVER_STATUS}" ]; then\n'
     '      follow_backup_dns_withdrawal\n'
     '      status="${copied}"\n',
     f"{T_SYNC}:CallerTests.test_the_five_minute_workflow_copies_after_success_and_follows_a_withdrawal_after_failure"),
    ('the membership takes a partial read of the groups for a whole one', R,
     '        if not listing.unread:\n'
     '            leaving_read = leaving\n',
     '        if True:\n'
     '            leaving_read = leaving\n',
     f"{T_RECONCILE}:MembershipTests.test_a_region_without_canonical_traffic_never_keeps_the_membership_from_being_written"),
    ('the membership reads the groups again after a whole read', R,
     '        if not listing.unread:\n'
     '            leaving_read = leaving\n',
     '        if False:\n'
     '            leaving_read = leaving\n',
     f"{T_RECONCILE}:MembershipTests.test_after_a_whole_read_of_the_groups_the_membership_reads_none_again"),
    ('a group that could not be read is not counted as unread', R,
     '            unread.add(region)\n',
     '            pass\n',
     f"{T_RECONCILE}:MembershipTests.test_a_region_without_canonical_traffic_never_keeps_the_membership_from_being_written"),
    ("the leaving read is not bounded by the membership's deadline", B,
     '        members = group_members(region, group, deadline=deadline)\n',
     '        members = group_members(region, group)\n',
     f"{T_MODULE}:ReadTests.test_a_read_with_a_deadline_never_runs_past_it"),
    ("a group's read is not bounded by its deadline", B,
     '        ["compute", "instance-groups", "managed", "list-instances", group, "--region", region],\n'
     '        deadline=deadline,\n'
     '    )\n'
     '    if not isinstance(listed, list):\n',
     '        ["compute", "instance-groups", "managed", "list-instances", group, "--region", region],\n'
     '    )\n'
     '    if not isinstance(listed, list):\n',
     f"{T_MODULE}:ReadTests.test_a_read_with_a_deadline_never_runs_past_it"),
    ("a recovery's pass and its copy take the wave's lock apart", RECOVER,
     "  with_wave_dns_lock reconcile_gcp_dns_and_sync_backup_dns_unlocked \"$@\"\n",
     "  reconcile_gcp_dns || return $?\n"
     "  with_wave_dns_lock python3 tools/sync-route53-api-aliases.py --apply || echo \"$1\" >&2\n",
     f"{T_RECOVER}:RecoverGCPRegionTests.test_in_a_wave_a_pass_and_the_copy_after_it_hold_the_lock_together"),
    ("a failed recovery's pass and withdrawal take the wave's lock apart", RECOVER,
     "    with_wave_dns_lock reconcile_gcp_dns_and_follow_withdrawal_unlocked || true\n",
     "    reconcile_gcp_dns >/dev/null 2>&1 || true\n    with_wave_dns_lock follow_backup_dns_withdrawal || true\n",
     f"{T_RECOVER}:RecoverGCPRegionTests.test_in_a_wave_a_pass_and_the_copy_after_it_hold_the_lock_together"),
    ("a recovery's failed pass is copied after anyway", RECOVER,
     '  reconcile_gcp_dns_unlocked || status=$?\n'
     '  if [ "${status}" -eq 0 ]; then',
     '  reconcile_gcp_dns_unlocked || true\n'
     '  if [ "${status}" -eq 0 ]; then',
     f"{T_OFF}:FailedPassTests.test_a_recovery_that_fails_follows_on_its_way_out"),
    # The readiness check before the setting can stand -----------------------------
    ("a pass publishes under the liveness check", R,
     "        if not balancer.health_check_requires_readiness(service):\n            reasons.append(READINESS_REFUSAL)",
     "        if False:\n            reasons.append(READINESS_REFUSAL)",
     f"{T_RECONCILE}:WithdrawnTests.test_p2_the_health_check_must_be_the_readiness_answer"),
    ("a pass publishes when the check cannot be read", R,
     "            reasons.append(READINESS_REFUSAL)\n    except balancer.Unreadable as exc:\n        reasons.append(str(exc))",
     "            reasons.append(READINESS_REFUSAL)\n    except balancer.Unreadable as exc:\n        pass",
     f"{T_RECONCILE}:WithdrawnTests.test_p2_the_health_check_must_be_the_readiness_answer"),
    ("the setting is turned on under the liveness check", R,
     "        if not balancer.health_check_requires_readiness(service):\n            refusals.append(READINESS_REFUSAL)",
     "        if False:\n            refusals.append(READINESS_REFUSAL)",
     f"{T_RECONCILE}:SetModeTests.test_mixed_is_refused_and_nothing_changes"),
    ("the readiness check need not require the body", B,
     "        and http.get(\"response\") == READINESS_RESPONSE\n",
     "",
     f"{T_MODULE}:ReadinessCheckTests.test_anything_else_is_not_the_readiness_answer"),
    ("the liveness path counts as the readiness check", B,
     "        and http.get(\"requestPath\") == READINESS_PATH\n",
     "        and http.get(\"requestPath\") in (READINESS_PATH, \"/\")\n",
     f"{T_MODULE}:ReadinessCheckTests.test_anything_else_is_not_the_readiness_answer"),
    ("a check that sends a PROXY header counts as the readiness check", B,
     "        and http.get(\"proxyHeader\", \"NONE\") == \"NONE\"\n",
     "",
     f"{T_MODULE}:ReadinessCheckTests.test_anything_else_is_not_the_readiness_answer"),
    ("two health checks are read as one", B,
     "    if not isinstance(checks, list) or len(checks) != 1 or not isinstance(checks[0], str):",
     "    if not isinstance(checks, list) or len(checks) < 1 or not isinstance(checks[0], str):",
     f"{T_MODULE}:ReadinessCheckTests.test_what_cannot_be_read_raises"),
    ("an attestation without an exporter makes the gateway ready", MAIN,
     "\t\tif leafDER != nil && (err != nil || len(exporter) == 0) {",
     "\t\tif false && leafDER != nil && (err != nil || len(exporter) == 0) {",
     f"{GO_ENCLAVE}:TestOnlyAServedAttestationMakesTheGatewayReady"),
    # The trust page ---------------------------------------------------------
    ("the trust page says the balancer picks an attested gateway", TRUST,
     "It relays the TCP connection to a gateway instance, which a client verifies",
     "It relays the TCP connection to an attested gateway, which a client verifies",
     f"{T_TRUST}:TrustArtifactTests.test_both_static_pages_say_an_api_name_may_resolve_to_the_tcp_proxy"),
    ("the trust page does not say a name may resolve to the balancer", TRUST,
     "        <p>An API name may resolve to Google Cloud&rsquo;s TCP proxy load balancer.",
     "        <p>An API name resolves to Google Cloud&rsquo;s TCP proxy load balancer.",
     f"{T_TRUST}:TrustArtifactTests.test_both_static_pages_say_an_api_name_may_resolve_to_the_tcp_proxy"),
    # The membership records: the phase's deadline, what pages, the retries ------
    ("the membership change request waits past the deadline for its answer", R,
     "        ok, value = outcome.get(timeout=left)\n",
     "        ok, value = outcome.get()\n",
     f"{T_DNS}:MembershipRecordTests.test_a_change_request_whose_answer_trickles_in_ends_at_the_deadline"),
    ("the membership change request's worker reads a body past the deadline", R,
     '            if balancer._monotonic() >= deadline:\n'
     '                raise DeadlineExceeded(f"{phase} reached its deadline")\n'
     '            chunk = response.read1(',
     '            chunk = response.read1(',
     f"{T_DNS}:MembershipRecordTests.test_a_change_request_answer_past_the_deadline_fails_the_membership_by_it"),
    ("the membership change request takes a body cut short for a whole one", R,
     "        if response.length:\n            raise http.client.IncompleteRead(bytes(body), response.length)\n",
     "",
     f"{T_DNS}:MembershipRecordTests.test_a_change_request_under_the_deadline_reads_its_whole_answer"),
    ("a groups read the deadline cut short may wait", R,
     "    except balancer.DeadlineReached as exc:\n        raise DeadlineExceeded(f\"the membership phase",
     "    except ZeroDivisionError as exc:\n        raise DeadlineExceeded(f\"the membership phase",
     f"{T_DNS}:MembershipRecordTests.test_a_groups_read_the_deadline_cuts_short_fails_the_pass_whatever_the_marker"),
    ("a backoff the deadline cuts off is a read that failed", B,
     'raise DeadlineReached(f"{described} reached its deadline after {attempt} attempts ({last})")',
     'raise Unreadable(f"{described} reached its deadline after {attempt} attempts ({last})")',
     f"{T_DNS}:MembershipRecordTests.test_a_groups_read_the_deadline_cuts_short_fails_the_pass_whatever_the_marker"),
    ("an attempt the deadline forbids is a read that failed", B,
     'raise DeadlineReached(f"{described} reached its deadline after {attempt - 1} attempts ({last})")',
     'raise Unreadable(f"{described} reached its deadline after {attempt - 1} attempts ({last})")',
     f"{T_DNS}:MembershipRecordTests.test_a_groups_read_the_deadline_cuts_short_fails_the_pass_whatever_the_marker"),
    ("an unreadable membership record's marker is not checked against the set", R,
     "may_wait=may_wait, ips=ips)\n                continue\n",
     "may_wait=may_wait)\n                continue\n",
     f"{T_DNS}:MembershipRecordTests.test_an_unreadable_record_whose_marker_names_another_set_fails_the_pass"),
    ("a membership conflict is also retried inside each attempt", R,
     "replace_dns_record(zone, desired, conflict_rereads=0)",
     "replace_dns_record(zone, desired)",
     f"{T_DNS}:MembershipRecordTests.test_a_conflict_on_a_membership_write_is_one_change_request_an_attempt"),
    # Round 8: each address field of a GEO item read by itself, no whitespace
    # around an address, VM names by zone, a CNAME's TTL, capacities from 0
    # to 1, named ports by name and port, record sets compared as Route 53 does
    ("a GEO item's null targets beside rrdatas read as none", RULE,
     '        if "healthCheckedTargets" in item:\n            targets = item["healthCheckedTargets"]\n',
     '        if item.get("healthCheckedTargets") is not None:\n            targets = item["healthCheckedTargets"]\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a GEO item's empty endpoints beside rrdatas read as none", RULE,
     '            values += _values(targets["externalEndpoints"])\n',
     '            values += _values(targets["externalEndpoints"]) if targets["externalEndpoints"] else []\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a GEO item's empty rrdatas beside endpoints read as none", RULE,
     '            values += _values(item["rrdatas"])\n',
     '            values += _values(item["rrdatas"]) if item["rrdatas"] else []\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a GEO item's targets without endpoints beside rrdatas read as none", RULE,
     '                    or set(targets) - {"externalEndpoints", "kind"}\n'
     '                    or "externalEndpoints" not in targets):\n'
     '                raise ValueError("invalid GEO external endpoints")\n'
     '            values += _values(targets["externalEndpoints"])\n',
     '                    or set(targets) - {"externalEndpoints", "kind"}):\n'
     '                raise ValueError("invalid GEO external endpoints")\n'
     '            values += (_values(targets["externalEndpoints"]) if "externalEndpoints" in targets else [])\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a GEO item without either address field reads as none", RULE,
     '        if "healthCheckedTargets" not in item and "rrdatas" not in item:\n'
     '            raise ValueError("missing GEO targets")\n',
     '',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a GEO record's rrdatas of its own are not looked at", RULE,
     '    if "rrdatas" in record:\n'
     '        raise ValueError("a record with a routing policy lists rrdatas of its own")\n',
     '',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("an address with whitespace around it is read", RULE,
     '    if any(address != address.strip() for address in addresses):\n',
     '    if False:\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a static record's addresses are read with whitespace around them", RULE,
     '        return _bare(_values(record.get("rrdatas")))\n',
     '        return _values(record.get("rrdatas"))\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a GEO record's addresses are read with whitespace around them", RULE,
     '    return _bare(addresses)\n',
     '    return addresses\n',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("a listed A record's addresses are not looked at for whitespace", RULE,
     '        if record_type == "A":\n'
     '            # Raises for an address with whitespace around it.\n'
     '            record_ips(record)\n',
     '',
     f"{T_DNS}:StrictReaderTests.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent"),
    ("an instance name is unique over every zone", R,
     '        unique(places)\n',
     '        unique(name for _zone, name in places)\n',
     f"{T_DNS}:StrictReaderTests.test_an_instance_listing_that_says_nothing_is_not_an_empty_fleet"),
    ("a CNAME's negative TTL is written", R,
     ' or cname_ttl < 0:\n',
     ':\n',
     f"{T_DNS}:StrictReaderTests.test_a_cname_that_says_nothing_is_neither_replaced_nor_overwritten"),
    ("a CNAME's TTL of 0 becomes TTL", R,
     '    cname_ttl = cname.get("ttl", TTL)\n',
     '    cname_ttl = cname.get("ttl") or TTL\n',
     f"{T_DNS}:StrictReaderTests.test_a_cname_that_says_nothing_is_neither_replaced_nor_overwritten"),
    ("a capacity above 1 is read", B,
     ' or not 0 <= raw <= 1:\n',
     ' or not 0 <= raw:\n',
     f"{T_MODULE}:ReadTests.test_backends_are_regional_groups_with_a_capacity_or_an_unknown_one"),
    ("a capacity below 0 is read", B,
     ' or not 0 <= raw <= 1:\n',
     ' or not raw <= 1:\n',
     f"{T_MODULE}:ReadTests.test_backends_are_regional_groups_with_a_capacity_or_an_unknown_one"),
    ("a capacity neither above 0 nor 0 is a region out of the balancer", R,
     '        elif backend.capacity == 0:\n',
     '        elif True:\n',
     f"{T_RECONCILE}:WithdrawnTests.test_p3_backends_must_be_inventory_groups_with_a_readable_capacity"),
    ("the named port tls may name two ports", DEPLOY,
     'if len(tls) > 1:\n',
     'if False:\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_listing_that_says_nothing_refuses_before_any_change"),
    ("a named port of 0 is read", DEPLOY,
     ' and 1 <= value <= 65535\n',
     ' and 0 <= value <= 65535\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_listing_that_says_nothing_refuses_before_any_change"),
    ("a named port above 65535 is read", DEPLOY,
     ' and 1 <= value <= 65535\n',
     ' and 1 <= value\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_listing_that_says_nothing_refuses_before_any_change"),
    ("named ports are unique by name", DEPLOY,
     '    ports = unique((identity(p.get("name")), p["port"]) for p in listed_ports)\n',
     '    ports = [(identity(p.get("name")), p["port"]) for p in listed_ports]\n'
     '    unique(name for name, _port in ports)\n',
     f"{T_OFF}:NamedPortAndBalancerGuard.test_a_group_listing_that_says_nothing_refuses_before_any_change"),
    ("a deletion compares a record set's values in order", SYNC,
     '        if conditional and _held(current) != _held(decided_from):\n',
     '        if conditional and current != decided_from:\n',
     f"{T_SYNC}:PolicyCopyTests.test_a_deletion_reads_the_values_of_a_record_set_as_a_set"),
    ("a deletion compares only a record set's values", SYNC,
     '    return {**row, "ResourceRecords": sorted(',
     '    return {"ResourceRecords": sorted(',
     f"{T_SYNC}:PolicyCopyTests.test_a_deletion_reads_the_values_of_a_record_set_as_a_set"),
    # What counts as a kill (review, round 11) --------------------------------
    ("a mutant runs without the watch", CHECKER,
     '                 "BALANCER_MUTANT_WATCH": json.dumps(spec),\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_name_that_is_not_defined_is_build_broken_even_where_it_is_caught"),
    ("the processes a test starts run without the watch", CHECKER,
     '            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": path,\n',
     '            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1",\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_name_that_is_not_defined_is_build_broken_even_where_it_is_caught"),
    ("a name that is not defined is not written down", CHECKER,
     '        if not (isinstance(exc, (NameError, ImportError))\n',
     '        if not (isinstance(exc, ImportError)\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_name_that_is_not_defined_is_build_broken_even_where_it_is_caught"),
    ("a call that does not fit its function is not written down", CHECKER,
     '                or (isinstance(exc, TypeError) and calls.search(text))\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_call_that_does_not_fit_its_function_is_build_broken"),
    ("what the untouched copy raised too is held against the mutant", CHECKER,
     '                         for site in _added(mutant["watched"], baseline["watched"], change)}\n',
     '                         for site in mutant["watched"]}\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_kill_on_an_assertion_or_on_an_error_its_change_raises_is_a_kill"),
    ("a command not found is a kill", CHECKER,
     '                        | (set(mutant["shell"]) - set(baseline["shell"])))\n',
     '                        )\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_command_not_found_is_build_broken"),
    ("a kill does not say how its test failed", CHECKER,
     '        how = ("an assertion" if failures and not errors else "an error" if errors and not failures\n',
     '        how = ("an error" if failures and not errors else "an assertion" if errors and not failures\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_kill_on_an_assertion_or_on_an_error_its_change_raises_is_a_kill"),
    # What counts as a kill, and what a sweep is (review, round 12) ----------
    ("an error the untouched copy raised anywhere is held for the mutant's", CHECKER,
     '        if (site["file"], line, site["kind"], site["text"]) not in held:\n',
     '        if not any((kind, text) == (site["kind"], site["text"]) for _file, _line, kind, text in held):\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_name_left_undefined_below_the_change_is_build_broken_where_the_untouched_copy_raises_it_elsewhere"),
    ("a line after the change is held to the line it is on now", CHECKER,
     '                else line - (change["new"] - change["old"])\n',
     '                else line\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_mutant_that_moves_lines_is_held_to_what_was_raised_where_the_lines_were"),
    ("an error is written down again in each caller it reaches", CHECKER,
     '            if origin(raised_from.tb_frame.f_code) is not None:\n                return\n',
     '            if False:\n                return\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_call_that_does_not_fit_its_function_is_build_broken"),
    ("a program run as python3 -c is not watched", CHECKER,
     '                origins[code] = program()\n',
     '                origins[code] = None\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_python_program_of_a_script_is_watched_at_its_line_in_the_script"),
    ("a file a test copies into a folder of its own is not watched", CHECKER,
     '                                 else copied(path) if path.startswith(temp) else None)\n',
     '                                 else None)\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_file_a_test_copies_into_a_folder_of_its_own_is_watched_where_it_came_from"),
    ("the sitecustomize the watch stands in front of does not run", CHECKER,
     '\n_watch()\n_next_sitecustomize()\n',
     '\n_watch()\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_the_sitecustomize_the_watch_stands_in_front_of_still_runs"),
    ("an interpreter without sys.monitoring is not watched", CHECKER,
     '    _sys.settrace(called)\n    threading.settrace(called)\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_an_interpreter_without_sys_monitoring_is_watched_by_settrace"),
    ("a builtin called with arguments that do not fit is a kill", CHECKER,
     '    r"takes (?:no|exactly (?:one|\\d+)|at (?:least|most) \\d+) (?:positional |keyword )?arguments? \\(\\d+ given\\)",\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_builtin_called_with_arguments_that_do_not_fit_is_build_broken"),
    ("a call that does not fit (a keyword too many) is a kill", CHECKER,
     '    r"takes (?:no|exactly (?:one|\\d+)|at (?:least|most) \\d+) (?:positional |keyword )?arguments? \\(\\d+ given\\)",\n',
     '    r"takes (?:no|exactly (?:one|\\d+)|at (?:least|most) \\d+) (?:positional )?arguments? \\(\\d+ given\\)",\n',
     f"{T_CHECKER}:CallsThatDoNotFit.test_an_argument_given_twice_or_a_keyword_too_many_says_so_too"),
    ("a call that does not fit (an argument by name and by position) is a kill", CHECKER,
     '    r"argument for \\S+ given by name \\([^)]+\\) and position \\(\\d+\\)",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_an_argument_given_twice_or_a_keyword_too_many_says_so_too"),
    ("a module not found where no watch runs is a kill", CHECKER,
     '    if any(kind in output for kind in ("SyntaxError", "ImportError", "ModuleNotFoundError", "IndentationError")):\n',
     '    if any(kind in output for kind in ("SyntaxError", "ImportError", "IndentationError")):\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_module_not_found_where_no_watch_runs_is_build_broken"),
    ("an environment made from nothing may leave the watch out", CHECKER,
     '            if not any(value in ("WATCH", "os.environ") for value in spread):\n',
     '            if False:\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_environment_a_gate_makes_from_nothing_carries_the_watch"),
    ("the balancer harness starts its processes without the watch", T_OFF,
     '            **WATCH, "PATH": self.path,',
     '            "PATH": self.path,',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_environment_a_gate_makes_from_nothing_carries_the_watch"),
    ("the old reconciler runs without the watch", T_RECONCILE,
     '                env={**WATCH, "PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": directory, "CALLS": str(calls),\n',
     '                env={"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": directory, "CALLS": str(calls),\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_environment_a_gate_makes_from_nothing_carries_the_watch"),
    ("a sweep takes a blank value stripped for a leaf too", CHECKER,
     '    counterparts = [good] if leaves else []\n    return containers, leaves, counterparts\n',
     '    counterparts = [good] if leaves else []\n'
     '    if leaves and isinstance(leaves[0], str):\n'
     '        leaves.append(leaves[0].strip().strip(\'"\'))\n'
     '        counterparts.append(good.strip().strip(\'"\') if isinstance(good, str) else good)\n'
     '    return containers, leaves, counterparts\n',
     f"{T_CHECKER}:SweptMeansRun.test_a_value_shape_is_handed_as_it_is_never_stripped"),
    ("a value handed in place of one good value is a shape for each shape it equals", CHECKER,
     '        refused = _matched(refusals)\n',
     '        refused = len({ident for ident, _call in refusals})\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_value_handed_for_every_shape_is_one_shape_handed"),
    # What counts as a kill, and what a sweep is (review, round 13) ----------
    ("a call counts once for each subtest it runs in", CHECKER,
     '                call = " ".join(sorted({*record["parts"], *leaves}))\n',
     '                call = " ".join(sorted({*record["parts"], *leaves, *record["subtests"]}))\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a call counts once for an answer and once for a name", CHECKER,
     '                refusals |= {(ident, call) for ident in shapes}\n',
     '                refusals |= {(ident, f"{call} {ident in record[\'handed\']}") for ident in shapes}\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a call counts by the names it was handed alone", CHECKER,
     '                call = " ".join(sorted({*record["parts"], *leaves}))\n',
     '                call = " ".join(sorted({*leaves}))\n',
     f"{T_CHECKER}:SweptMeansRun.test_values_of_their_own_are_shapes_handed"),
    ("a call counts by the answers it was handed alone", CHECKER,
     '                call = " ".join(sorted({*record["parts"], *leaves}))\n',
     '                call = " ".join(sorted({*record["parts"]}))\n',
     f"{T_CHECKER}:SweptMeansRun.test_values_of_their_own_are_shapes_handed"),
    ("a name counts by the parameter it is in", CHECKER,
     '                leaves = {":".join(held) for name, held in record["slots"].items() if (name, tuple(held)) in leaf_held}\n',
     '                leaves = {":".join([name, *held]) for name, held in record["slots"].items() if (name, tuple(held)) in leaf_held}\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a call counts by every parameter", CHECKER,
     '                leaves = {":".join(held) for name, held in record["slots"].items() if (name, tuple(held)) in leaf_held}\n',
     '                leaves = {":".join(held) for name, held in record["slots"].items() if leaf_held}\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a call handed many shapes counts for each", CHECKER,
     '    return sum(assign(call, set()) for call in shapes_of)\n',
     '    return len({ident for ident, _call in delivered})\n',
     f"{T_CHECKER}:SweptMeansRun.test_a_shape_counts_once_and_so_does_a_call"),
    ("a shape counts once for each call it was handed in", CHECKER,
     '    return sum(assign(call, set()) for call in shapes_of)\n',
     '    return len(shapes_of)\n',
     f"{T_CHECKER}:SweptMeansRun.test_a_shape_counts_once_and_so_does_a_call"),
    ("a call keeps the first shape it could stand for", CHECKER,
     '                if ident not in owner or assign(owner[ident], seen):\n',
     '                if ident not in owner:\n',
     f"{T_CHECKER}:SweptMeansRun.test_a_shape_counts_once_and_so_does_a_call"),
    ("a call counts by everything it holds", CHECKER,
     '        record["parts"] = sorted(record["parts"] & made)\n',
     '        record["parts"] = sorted(record["parts"])\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a call counts by what the makers had made by then", CHECKER,
     '                record["parts"].update(*map(_parts, around))\n',
     '                record["parts"].update(*map(_parts, around))\n'
     '                record["parts"] &= {_shape_id(node) for found in marks.values() for _ident, nodes, _leaves in found\n'
     '                                    for node in nodes}\n',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a call counts by the reader's own arguments alone", CHECKER,
     '                around, caller = list(arguments.values()), frame.f_back\n',
     '                around, caller = list(arguments.values()), None\n',
     f"{T_CHECKER}:SweptMeansRun.test_values_of_their_own_are_shapes_handed"),
    ("a call counts by nothing returned into it", CHECKER,
     '                        record["parts"].update(_parts(value))\n',
     '                        record["parts"].update(())\n',
     f"{T_CHECKER}:SweptMeansRun.test_what_a_fake_makes_and_drops_is_handed_to_no_reader"),
    ("a call counts by what is returned into it until it is handed a shape", CHECKER,
     '                    if id(frame) in inside:\n'
     '                        record["parts"]',
     '                    if id(frame) in inside and not record["handed"]:\n'
     '                        record["parts"]',
     f"{T_CHECKER}:SweptMeansRun.test_one_constant_is_one_value_handed_whatever_it_stands_in_for"),
    ("a changed line is held to every line its change replaced", CHECKER,
     '                was[j] = [i1 + j - j1]\n',
     '                was[j] = list(range(i1, i2))\n',
     f"{T_CHECKER}:LinesOfAMutant.test_every_line_of_a_mutant_is_held_to_its_own_line_alone"),
    ("an added line is held to the line it was added at", CHECKER,
     '            else:\n                was[j] = list(range(i1, i2))\n',
     '            else:\n                was[j] = list(range(i1, i2)) or [i1]\n',
     f"{T_CHECKER}:LinesOfAMutant.test_every_line_of_a_mutant_is_held_to_its_own_line_alone"),
    ("a line the change leaves as it was is held to any of the change's lines", CHECKER,
     '                kept[j] = i1 + j - j1\n',
     '                was[j] = list(range(len(before)))\n',
     f"{T_CHECKER}:LinesOfAMutant.test_an_anchors_unchanged_lines_are_held_each_to_its_own_line"),
    ("a line the change joins to the one before is the line it was", CHECKER,
     '    if (original[begin:start] + new).rpartition("\\n")[2] and stop == end and stop < len(original):\n',
     '    if False and stop == end and stop < len(original):\n',
     f"{T_CHECKER}:LinesOfAMutant.test_every_line_of_a_mutant_is_held_to_its_own_line_alone"),
    ("the change's block starts where the change does", CHECKER,
     '    begin = original.rfind("\\n", 0, start) + 1\n',
     '    begin = start\n',
     f"{T_CHECKER}:LinesOfAMutant.test_every_line_of_a_mutant_is_held_to_its_own_line_alone"),
    ("a changed line is held to any line that raised its error", CHECKER,
     '                if not any((site["file"], change["first"] + was, site["kind"], site["text"]) in held\n                           for was in change["was"][place]):\n',
     '                if not any((kind, text) == (site["kind"], site["text"]) for _file, _line, kind, text in held):\n',
     f"{T_CHECKER}:LinesOfAMutant.test_a_crash_the_untouched_copy_raised_on_another_line_is_new"),
    ("a line the change leaves as it was is held where it is now", CHECKER,
     '            line = change["first"] + change["kept"][place] if place in change["kept"] \\\n',
     '            line = line if place in change["kept"] \\\n',
     f"{T_CHECKER}:LinesOfAMutant.test_an_anchors_unchanged_lines_are_held_each_to_its_own_line"),
    ("the sitecustomize behind the watch is not the one imported", CHECKER,
     '        _sys.modules["sitecustomize"] = module\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_the_sitecustomize_the_watch_stands_in_front_of_is_the_one_imported"),
    ("a program this checker quotes is the checker's", CHECKER,
     '\n                                                  or _os.path.basename(path) == "check_balancer_mutations.py",\n',
     ',\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_a_program_this_checker_quotes_too_is_the_scripts"),
    ("a WATCH may leave out what it carries", CHECKER,
     '                    and ast.dump(node.value) != ast.dump(ast.parse(WATCH_DEFINITION, mode="eval").body)):\n',
     '                    and False):\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_environment_a_gate_makes_from_nothing_carries_the_watch"),
    ("a gate's process writes bytecode", CHECKER,
     '            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": path,\n',
     '            env={**os.environ, "PYTHONPATH": path,\n',
     f"{T_CHECKER}:MutantsThatCannotRun.test_no_process_a_gate_starts_writes_bytecode"),
    ("a call that does not fit (missing arguments) is a kill", CHECKER,
     '    r"missing \\d+ required (?:positional|keyword-only) arguments?",\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_message_of_a_call_that_does_not_fit_is_one"),
    ("a call that does not fit (too many arguments for a def) is a kill", CHECKER,
     '    r"takes (?:from \\d+ to )?\\d+ positional arguments? but \\d+ (?:was|were) given",\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_message_of_a_call_that_does_not_fit_is_one"),
    ("a call that does not fit (a keyword a function has none of) is a kill", CHECKER,
     '    r"got an unexpected keyword argument",\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_message_of_a_call_that_does_not_fit_is_one"),
    ("a call that does not fit (an argument given twice) is a kill", CHECKER,
     '    r"got multiple values for argument",\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_message_of_a_call_that_does_not_fit_is_one"),
    ("a call that does not fit (a positional-only argument by keyword) is a kill", CHECKER,
     '    r"positional-only arguments? passed as keyword",\n',
     '',
     f"{T_CHECKER}:MutantsThatCannotRun.test_every_message_of_a_call_that_does_not_fit_is_one"),
    ("a call that does not fit (no arguments taken) is a kill", CHECKER,
     '    r"takes no (?:positional |keyword )?arguments",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_a_builtin_whose_signature_is_not_told_says_so_too"),
    ("a call that does not fit (one count of arguments or another) is a kill", CHECKER,
     '    r"takes \\d+ or \\d+ arguments",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_a_builtin_whose_signature_is_not_told_says_so_too"),
    ("a call that does not fit (a count expected) is a kill", CHECKER,
     '    r"expected (?:at (?:least|most) )?\\d+ arguments?, got \\d+",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_every_builtin_call_that_does_not_fit_says_so"),
    ("a call that does not fit (a missing argument) is a kill", CHECKER,
     '    r"missing required argument",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_every_builtin_call_that_does_not_fit_says_so"),
    ("a call that does not fit (a method without its object) is a kill", CHECKER,
     '    r"unbound method \\S+ needs an argument",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_a_builtin_whose_signature_is_not_told_says_so_too"),
    ("a call that does not fit (at least so many arguments) is a kill", CHECKER,
     '    r"must have at least (?:one|two|\\d+) arguments?",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_a_builtin_whose_signature_is_not_told_says_so_too"),
    ("a call that does not fit (a keyword a builtin has none of) is a kill", CHECKER,
     '    r"is an invalid keyword argument for",\n',
     '',
     f"{T_CHECKER}:CallsThatDoNotFit.test_a_builtin_whose_signature_is_not_told_says_so_too"),
    # Where the membership falls in a pass (PassOrderTests) -------------------
    ("every pass writes the membership first", R,
     MEMBERSHIP_FIRST, "    membership_first = not CANONICAL_GEO and not below_the_floor\n",
     f"{T_DNS}:PassOrderTests.test_outside_the_job_a_pass_has_the_order_the_time_and_the_exit_it_always_had"),
    ("no pass writes the membership first", R,
     MEMBERSHIP_FIRST, "    membership_first = False\n",
     f"{T_DNS}:PassOrderTests.test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names"),
    ("the job writes the membership below the floor too", R,
     MEMBERSHIP_FIRST, "    membership_first = started is not None and not CANONICAL_GEO\n",
     f"{T_DNS}:PassOrderTests.test_below_the_floor_the_membership_and_canonical_names_keep_their_values"),
    ("the job writes the membership first under GEO routing too", R,
     MEMBERSHIP_FIRST, "    membership_first = started is not None and not below_the_floor\n",
     f"{T_DNS}:PassOrderTests.test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names"),
    ("the early membership is never written", R,
     EARLY_MEMBERSHIP, "",
     f"{T_DNS}:PassOrderTests.test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names"),
    ("a Trusted name is written before the membership", R,
     EARLY_MEMBERSHIP,
     "            reconcile_trusted(canonical_healthy, trusted, apply=args.apply, **with_publisher())\n"
     + EARLY_MEMBERSHIP,
     f"{T_DNS}:PassOrderTests.test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names"),
    ("the membership is written between the NYTE and confidential names", R,
     '                    log(f"reconcile: NYTE membership update failed: {exc}")\n',
     '                    log(f"reconcile: NYTE membership update failed: {exc}")\n'
     "                membership()\n",
     f"{T_DNS}:PassOrderTests.test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names"),
    ("the late membership is never written", R,
     LATE_MEMBERSHIP, "",
     f"{T_DNS}:PassOrderTests.test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names"),
    ("the late membership is written in every pass", R,
     LATE_MEMBERSHIP, "                    if True:\n                        membership()\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("a workflow's membership phase has its 45 s however late it starts", R,
     "deadline=membership_deadline(run_started),", "deadline=membership_deadline(balancer._monotonic()),",
     f"{T_DNS}:PassOrderTests.test_outside_the_job_a_pass_has_the_order_the_time_and_the_exit_it_always_had"),
    ("the membership's failures are not the pass's", R,
     "            failed=membership_failed,\n", "",
     f"{T_DNS}:PassOrderTests.test_a_membership_phase_cut_at_its_deadline_leaves_the_derived_names_their_time"),
    ("the membership's failures are the pass's only once the phase ends", R,
     "            failed=membership_failed,\n        )\n",
     "            failed=(found := []),\n        )\n        membership_failed.extend(found)\n",
     f"{T_DNS}:PassOrderTests.test_a_membership_phase_that_stops_the_pass_still_prints_what_had_failed"),
    ("the GEO membership comes before its zone checks", R,
     "                    if CANONICAL_GEO and not geo_degraded:\n                        verify_geo_zones(canonical_healthy)\n\n"
     + LATE_MEMBERSHIP,
     LATE_MEMBERSHIP
     + "\n                    if CANONICAL_GEO and not geo_degraded:\n                        verify_geo_zones(canonical_healthy)\n",
     f"{T_DNS}:PassOrderTests.test_with_geo_the_membership_follows_the_health_check_and_the_zone_checks"),
    # The derived names' and the canonical phase's deadlines -----------------
    ("the derived names have no deadline", R,
     '            with _calls_until(derived_deadline(started), phase="the derived phase"):\n',
     "            with contextlib.nullcontext():\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("the canonical phase has no deadline", R,
     '\n                with _calls_until(canonical_deadline(started), phase="the canonical phase"):\n',
     "\n                with contextlib.nullcontext():\n",
     f"{T_DNS}:PassOrderTests.test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records"),
    ("the derived names have until 130 s in", R,
     "DERIVED_RESERVED_SECONDS = 40.0\n", "DERIVED_RESERVED_SECONDS = 50.0\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("the canonical phase has until 165 s in", R,
     "CANONICAL_RESERVED_SECONDS = 25.0\n", "CANONICAL_RESERVED_SECONDS = 15.0\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("the job's timeout is taken for 190 s", R,
     "RECONCILE_JOB_SECONDS = 180.0\n", "RECONCILE_JOB_SECONDS = 190.0\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("a phase's name outlives it", R,
     "        _CALL.deadline, _CALL.phase = previous\n", "        _CALL.deadline = previous[0]\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("a deadline names the membership phase whatever the phase", R,
     '    return DeadlineExceeded(f"{_CALL.phase} reached its deadline")\n',
     '    return DeadlineExceeded("the membership phase reached its deadline")\n',
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_probe_the_deadline_cuts_short_raises_and_says_nothing_of_the_instance"),
    ("a probe the deadline cuts short fails its instance", R,
     "    except (subprocess.TimeoutExpired, OSError) as e:\n",
     "    except (subprocess.TimeoutExpired, OSError, DeadlineExceeded) as e:\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_probe_the_deadline_cuts_short_raises_and_says_nothing_of_the_instance"),
    ("a run the deadline cuts short reads as its own timeout", R,
     "        if own is None or left < own:\n            raise _deadline_reached() from None\n        raise\n",
     "        raise\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_probe_the_deadline_cuts_short_raises_and_says_nothing_of_the_instance"),
    ("a derived name cut short prints no [FAIL] line", R,
     "    if derived_cut:\n", "    if False:\n",
     f"{T_DNS}:PassOrderTests.test_a_cut_membership_and_a_slow_derived_phase_still_end_the_pass_in_time"),
    ("a canonical phase cut short fails nothing", R,
     "                canonical_cut = True\n", "                canonical_cut = False\n",
     f"{T_DNS}:PassOrderTests.test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records"),
    ("a cut canonical phase leaves the membership's line saying it was reconciled", R,
     '+ (" and were reconciled as usual" if canonical_reconciled else ""))\n',
     '+ " and were reconciled as usual")\n',
     f"{T_DNS}:PassOrderTests.test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records"),
    ("a cut canonical phase with a failed membership exits as the membership alone", R,
     "    failed = confidential_failed or geo_degraded or canonical_cut or regional_unknown\n",
     "    failed = confidential_failed or geo_degraded or regional_unknown\n",
     f"{T_DNS}:PassOrderTests.test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records"),
    ("a GEO health check the deadline cuts short is an invalid one", R,
     "                        except DeadlineExceeded:\n"
     "                            # Cut short by the phase's deadline: it says nothing of\n"
     "                            # the check, so no record is made flat for it.\n"
     "                            raise\n", "",
     f"{T_DNS}:PassOrderTests.test_with_geo_a_health_check_the_deadline_cuts_short_is_not_an_invalid_one"),
    ("a canonical phase cut short ends the run uncaught", R,
     "            except DeadlineExceeded as exc:\n                canonical_cut = True\n",
     "            except ZeroDivisionError as exc:\n                canonical_cut = True\n",
     f"{T_DNS}:PassOrderTests.test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records"),
    ("a read whose last attempt the deadline cuts short is a read that failed", R,
     "    if cut:\n        # The last attempt was cut short", "    if False:\n        # The last attempt was cut short",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_read_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded"),
    ("a read's own timeout counts as the deadline", R,
     "cut = isinstance(exc, subprocess.TimeoutExpired) and timeout < GCLOUD_TIMEOUT_SECONDS",
     "cut = isinstance(exc, subprocess.TimeoutExpired)",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_read_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded"),
    ("a DNS write in a phase is not bounded by it", R,
     '        return _run_by_the_deadline(\n            ["gcloud", "dns", "record-sets", verb, record,',
     '        return subprocess.run(\n            ["gcloud", "dns", "record-sets", verb, record,',
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_dns_write_in_a_phase_gets_what_is_left_of_it_and_none_outside_one"),
    ("a NYTE delete in a phase is not bounded by it", R,
     '                _run_by_the_deadline(\n                    ["gcloud", "dns", "record-sets", "delete", record, "--zone", NYTE_API_ZONE,',
     '                subprocess.run(\n                    ["gcloud", "dns", "record-sets", "delete", record, "--zone", NYTE_API_ZONE,',
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_delete_in_a_phase_gets_what_is_left_of_it"),
    ("a confidential delete in a phase is not bounded by it", R,
     '                _run_by_the_deadline(\n                    ["gcloud", "dns", "record-sets", "delete", record, "--zone", zone,',
     '                subprocess.run(\n                    ["gcloud", "dns", "record-sets", "delete", record, "--zone", zone,',
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_delete_in_a_phase_gets_what_is_left_of_it"),
    ("a cold CNAME's promotion in a phase is not bounded by it", R,
     '            result = _run_by_the_deadline(\n                [\n                    "gcloud", "dns", "record-sets", "transaction",',
     '            result = subprocess.run(\n                [\n                    "gcloud", "dns", "record-sets", "transaction",',
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_cold_cname_promotion_the_deadline_cuts_short_is_not_taken_for_a_lost_race"),
    ("a promotion the deadline cut short is read again as a lost race", R,
     "        except DeadlineExceeded:\n            # Cut short by the phase's deadline",
     "        except ZeroDivisionError:\n            # Cut short by the phase's deadline",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_cold_cname_promotion_the_deadline_cuts_short_is_not_taken_for_a_lost_race"),
    ("the change token in a phase is not bounded by it", R,
     '    token = _run_by_the_deadline(\n        ["gcloud", "auth", "print-access-token", "--project", PROJECT],',
     '    token = subprocess.run(\n        ["gcloud", "auth", "print-access-token", "--project", PROJECT],',
     f"{T_DNS}:PhaseDeadlineCallTests.test_the_change_token_in_a_phase_gets_what_is_left_of_it"),
    # The job's deadlines are the job's alone --------------------------------
    ("a workflow's pass has the job's deadlines", R,
     '    if not os.environ.get("CLOUD_RUN_EXECUTION"):\n        return None\n', "",
     f"{T_DNS}:PassOrderTests.test_outside_the_job_a_pass_has_the_order_the_time_and_the_exit_it_always_had"),
    ("the job's pass has no deadlines", R,
     '    if not os.environ.get("CLOUD_RUN_EXECUTION"):\n', "    if True:\n",
     f"{T_DNS}:PassOrderTests.test_each_phase_has_its_own_deadline_and_none_outlives_it"),
    ("the lease's bucket makes a run the job", R,
     '    if not os.environ.get("CLOUD_RUN_EXECUTION"):\n',
     '    if not (os.environ.get("CLOUD_RUN_EXECUTION") or os.environ.get("QUILL_RECONCILE_LOCK_BUCKET")):\n',
     f"{T_DNS}:PassOrderTests.test_only_an_execution_of_the_job_counts_from_its_start"),
    # The release of the job's lease (LeaseReleaseTests) -----------------------
    ("the release of the job's lease has no deadline", R,
     "    generation = release() if deadline is None else _answer_by(",
     "    generation = release() if True else _answer_by(",
     f"{T_DNS}:LeaseReleaseTests.test_a_release_that_trickles_in_is_cut_at_its_deadline_after_the_fail_lines"),
    ("the release's token is fetched outside its deadline", R,
     "    def release() -> int | None:\n        token = _storage_access_token()\n",
     "    token = _storage_access_token()\n\n    def release() -> int | None:\n",
     f"{T_DNS}:LeaseReleaseTests.test_a_release_that_trickles_in_is_cut_at_its_deadline_after_the_fail_lines"),
    ("a release abandoned while it fetched its token still writes", R,
     "        if deadline is not None and balancer._monotonic() >= deadline:\n", "        if False:\n",
     f"{T_DNS}:LeaseReleaseTests.test_a_release_abandoned_while_it_fetched_its_token_writes_nothing"),
    ("the release has until 175 s in", R,
     "CLEANUP_RESERVED_SECONDS = 15.0\n", "CLEANUP_RESERVED_SECONDS = 5.0\n",
     f"{T_DNS}:LeaseReleaseTests.test_the_release_ends_fifteen_seconds_before_the_jobs_timeout"),
    ("a release that begins past its deadline is not tried", R,
     "               balancer._monotonic() + CLEANUP_MINIMUM_SECONDS)\n", "               0.0)\n",
     f"{T_DNS}:LeaseReleaseTests.test_a_prompt_release_is_made_and_follows_the_fail_lines"),
    ("a release outside the job has the job's deadline", R,
     "    started = job_started()\n    deadline = None",
     "    started = job_started() or balancer._monotonic()\n    deadline = None",
     f"{T_DNS}:LeaseReleaseTests.test_outside_the_job_the_release_is_what_it_always_was"),
    # What a pass that stops says ----------------------------------------------
    ("a pass that stops after a cut prints no [FAIL] line", R,
     "    finally:\n        # Surface failures to monitoring", "    else:\n        # Surface failures to monitoring",
     f"{T_DNS}:PassOrderTests.test_a_pass_that_stops_after_a_cut_still_prints_its_fail_lines"),
    ("a pass that stops before the canonical names says they were reconciled", R,
     '(" and were reconciled as usual" if canonical_reconciled else "")',
     '("" if canonical_cut else " and were reconciled as usual")',
     f"{T_DNS}:PassOrderTests.test_a_pass_that_stops_after_a_cut_still_prints_its_fail_lines"),
    # A socket's timeout, or a marker write's, that is the deadline ---------------
    ("a change request's timeout before the headers is not the deadline", R,
     "        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc\n", "        reason = exc\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_change_request_whose_socket_timeout_is_the_deadline_raises_deadline_exceeded"),
    ("a change request's timeout after the headers is not the deadline", R,
     "    except (TimeoutError, urllib.error.URLError) as exc:\n", "    except urllib.error.URLError as exc:\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_change_request_whose_socket_timeout_is_the_deadline_raises_deadline_exceeded"),
    ("a change request's own timeout is the deadline", R,
     "        if timeout < GCLOUD_TIMEOUT_SECONDS and isinstance(reason, TimeoutError):\n",
     "        if isinstance(reason, TimeoutError):\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_change_request_whose_socket_timeout_is_the_deadline_raises_deadline_exceeded"),
    ("a change request refused near the deadline is the deadline", R,
     "        if timeout < GCLOUD_TIMEOUT_SECONDS and isinstance(reason, TimeoutError):\n",
     "        if timeout < GCLOUD_TIMEOUT_SECONDS:\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_change_request_whose_socket_timeout_is_the_deadline_raises_deadline_exceeded"),
    ("a marker write the deadline cuts short is one that failed", R,
     '            p = _run_by_the_deadline(\n                ["gcloud", "dns", "record-sets", verb, record,\n'
     '                 "--zone", zone, "--project", PROJECT,\n'
     '                 "--type", "TXT", "--ttl", str(TTL), "--rrdatas", value],\n'
     "                capture_output=True, text=True, timeout=GCLOUD_TIMEOUT_SECONDS)\n",
     '            p = subprocess.run(\n                ["gcloud", "dns", "record-sets", verb, record,\n'
     '                 "--zone", zone, "--project", PROJECT,\n'
     '                 "--type", "TXT", "--ttl", str(TTL), "--rrdatas", value],\n'
     "                capture_output=True, text=True, timeout=_bounded(GCLOUD_TIMEOUT_SECONDS))\n",
     f"{T_DNS}:PhaseDeadlineCallTests.test_a_marker_write_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded"),
    # What runs beside the phases, by their deadlines -------------------------------
    ("a phase's deadline is every thread's", R,
     "class _CallBounds(threading.local):\n", "class _CallBounds:\n",
     f"{T_DNS}:PhaseThreadTests.test_a_deadline_is_the_threads_that_set_it_and_is_handed_on"),
    ("the first round's probes in a phase have no deadline", R,
     '_bounded_as_here(lambda instance: (instance, attest(instance["ip"], digest)))',
     '(lambda instance: (instance, attest(instance["ip"], digest)))',
     f"{T_DNS}:PhaseThreadTests.test_every_probe_a_phase_spreads_over_threads_is_bounded_by_it"),
    ("the NYTE probes in a phase have no deadline", R,
     "_bounded_as_here(lambda ip: _nyte_instance(ip, digest))", "(lambda ip: _nyte_instance(ip, digest))",
     f"{T_DNS}:PhaseThreadTests.test_every_probe_a_phase_spreads_over_threads_is_bounded_by_it"),
    ("the policy probes in a phase have no deadline", R,
     "_bounded_as_here(lambda ip: _policy_instance(ip, digest, hosts))",
     "(lambda ip: _policy_instance(ip, digest, hosts))",
     f"{T_DNS}:PhaseThreadTests.test_every_probe_a_phase_spreads_over_threads_is_bounded_by_it"),
    ("the regional probes in a phase have no deadline", R,
     "ex.map(_bounded_as_here(probe), regional_candidates)", "ex.map(probe, regional_candidates)",
     f"{T_DNS}:PhaseThreadTests.test_every_probe_a_phase_spreads_over_threads_is_bounded_by_it"),
    ("the regional records' reads have no deadline", R,
     "executor.submit(_bounded_as_here(held), region)", "executor.submit(held, region)",
     f"{T_DNS}:PhaseThreadTests.test_every_regional_record_is_read_by_the_phases_deadline"),
    ("the delegations have no deadline", R,
     '        _call_until, derived_deadline(started), "the derived phase", provision_delegations, apply=args.apply)\n',
     "        provision_delegations, apply=args.apply)\n",
     f"{T_DNS}:DelegationOverlapTests."
     "test_in_the_job_the_delegations_end_by_the_derived_names_deadline_and_outside_it_have_none"),
    ("a listed delegation is created past the deadline", R,
     '            _run_by_the_deadline(\n                ["gcloud", "dns", "record-sets", "create", record, "--zone", zone,\n'
     '                 "--project", PROJECT, "--type", "CNAME"',
     '            subprocess.run(\n                ["gcloud", "dns", "record-sets", "create", record, "--zone", zone,\n'
     '                 "--project", PROJECT, "--type", "CNAME"',
     f"{T_DNS}:DelegationOverlapTests.test_past_their_deadline_no_delegation_is_created"),
    ("the confidential delegation is created past the deadline", R,
     '        _run_by_the_deadline(\n            ["gcloud", "dns", "record-sets", "update" if current else "create", record,\n',
     '        subprocess.run(\n            ["gcloud", "dns", "record-sets", "update" if current else "create", record,\n',
     f"{T_DNS}:DelegationOverlapTests.test_past_their_deadline_no_delegation_is_created"),
    ("the balancer's check is waited for past the canonical deadline", R,
     "        if ends is not None:\n            check = functools.partial(_answer_by",
     "        if False:\n            check = functools.partial(_answer_by",
     f"{T_RECONCILE}:CheckDeadlineTests.test_only_the_jobs_check_has_a_deadline_and_runs_where_it_can_be_left_behind"),
    ("the balancer check's probes have no deadline", R,
     'functools.partial(_call_until, ends, "the balancer\'s check",',
     'functools.partial(_call_until, None, "the balancer\'s check",',
     f"{T_RECONCILE}:CheckDeadlineTests.test_only_the_jobs_check_has_a_deadline_and_runs_where_it_can_be_left_behind"),
    ("the derived names wait for the balancer's check past their deadline", R,
     "BalancerPublisher(balancer_mode, _answer_of(checked))", "BalancerPublisher(balancer_mode, checked.result())",
     f"{T_RECONCILE}:CheckDeadlineTests.test_a_check_late_for_the_derived_names_still_decides_the_canonical_ones"),
    ("below the floor a check cut short ends the run uncaught", R,
     "                except DeadlineExceeded as exc:\n                    floor_cut = True\n",
     "                except ZeroDivisionError as exc:\n                    floor_cut = True\n",
     f"{T_RECONCILE}:CheckDeadlineTests.test_below_the_floor_a_check_that_hangs_takes_the_address_out_of_no_record"),
    ("below the floor the probe through the balancer has no deadline", R,
     '                    with _calls_until(canonical_deadline(started), phase="the floor phase"):\n'
     "                        # The balancer's verdict, if the derived phase ended without it.\n"
     "                        with_publisher()\n",
     "                    with_publisher()\n"
     '                    with _calls_until(canonical_deadline(started), phase="the floor phase"):\n',
     f"{T_RECONCILE}:CheckDeadlineTests."
     "test_below_the_floor_the_probe_through_the_balancer_ends_by_the_canonical_deadline"),
    ("the probes started ahead have no deadline", R,
     '            _call_until(self.deadline, "the derived phase", self._probe_tiers, ip)\n',
     "            self._probe_tiers(ip)\n",
     f"{T_DNS}:DerivedProbeTests.test_the_derived_steps_have_the_jobs_deadline_and_outside_the_job_none"),
    ("the derived steps wait past their deadline", R,
     "                                   unread=unread_groups, deadline=derived_deadline(started))\n",
     "                                   unread=unread_groups, deadline=None)\n",
     f"{T_DNS}:DerivedProbeTests.test_the_derived_steps_have_the_jobs_deadline_and_outside_the_job_none"),
    ("a read of who is staying that the deadline cuts short is one that failed", R,
     "            if phase_ends is None:\n                raise StayingUnknown(\n",
     "            if True:\n                raise StayingUnknown(\n",
     f"{T_DNS}:StayingTests.test_a_read_that_fails_or_runs_out_of_time_is_not_an_answer"),
    ("outside the job a slow read of who is staying is a phase that ended", R,
     "            if phase_ends is None:\n                raise StayingUnknown(\n",
     "            if False:\n                raise StayingUnknown(\n",
     f"{T_DNS}:StayingTests.test_a_read_that_fails_or_runs_out_of_time_is_not_an_answer"),
    ("outside the job the read of who is staying has all the time it likes", R,
     "    deadline = balancer._monotonic() + STAYING_READ_SECONDS if phase_ends is None else phase_ends\n",
     "    deadline = phase_ends\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_the_read_has_ten_seconds_in_all"),
    ("in the job too the read of who is staying has ten seconds", R,
     "    deadline = balancer._monotonic() + STAYING_READ_SECONDS if phase_ends is None else phase_ends\n",
     "    deadline = balancer._monotonic() + STAYING_READ_SECONDS\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_the_read_has_ten_seconds_in_all"),
    ("outside the job the list alone has all the time it likes", R,
     "            with _calls_until(deadline, _CALL.phase):\n                listed = _running_instances()\n",
     "            with _calls_until(phase_ends, _CALL.phase):\n                listed = _running_instances()\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_the_read_has_ten_seconds_in_all"),
    *[("the list read again is read by no rule", R,
       "                listed = _running_instances()\n",
       '                listed = [{"name": row.get("name"), "ip": next((\n'
       '                    config.get("natIP") for nic in row.get("networkInterfaces") or []\n'
       '                    for config in nic.get("accessConfigs") or []), None)} for row in _running_enclave_rows()]\n',
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_list_read_again_that_cannot_be_understood_takes_nobody_out",
        f"{T_DNS}:StrictReaderTests.test_an_instance_listing_that_says_nothing_finds_no_instance_gone",
    )],
    ("a list read again waits for the groups", R,
     "            with _calls_until(deadline, _CALL.phase):\n                listed = _running_instances()\n",
     "            if leaving is not None:\n"
     "                leaving.exception()\n"
     "            with _calls_until(deadline, _CALL.phase):\n                listed = _running_instances()\n",
     f"{T_DNS}:StayingTests.test_the_running_instances_and_every_group_are_read_beside_each_other"),
    ("with the setting on no group is read again", R,
     "    asked = [inst for inst in instances if inst[\"region\"] not in failed] if mode != \"off\" else []\n",
     "    asked: list[dict] = []\n",
     f"{T_DNS}:StayingTests.test_with_the_setting_on_an_instance_its_group_is_deleting_is_not_staying"),
    ("with the setting off the groups are read again", R,
     "    asked = [inst for inst in instances if inst[\"region\"] not in failed] if mode != \"off\" else []\n",
     "    asked = [inst for inst in instances if inst[\"region\"] not in failed]\n",
     f"{T_DNS}:StayingTests.test_with_the_setting_off_the_running_instances_are_listed_and_no_group_is_read"),
    *[("a group that cannot be read again is a read that failed", R,
       "        failed.update(listing.unread)\n",
       "        failed.update(listing.unread)\n"
       "        if listing.unread:\n"
       "            raise RuntimeError(\"a group could not be read\")\n",
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_group_that_cannot_be_read_leaves_nothing_of_its_own_region_out",
        f"{T_DNS}:StrictReaderTests."
        "test_a_group_listing_that_says_nothing_judges_none_of_its_own_region_and_every_other",
        f"{T_RECONCILE}:StayingTests.test_a_group_that_cannot_be_read_changes_no_name",
    )],
    *[("beside a group that cannot be read again no other region is judged", R,
       "        return leaving_instances(listing)\n",
       "        return leaving_instances(listing) if not failed else frozenset()\n",
       gate) for gate in (
        f"{T_DNS}:StrictReaderTests."
        "test_a_group_listing_that_says_nothing_judges_none_of_its_own_region_and_every_other",
        f"{T_RECONCILE}:StayingTests."
        "test_beside_a_group_that_cannot_be_read_an_instance_leaving_another_is_left_out",
    )],
    *[("a group that cannot be read again leaves its whole region out", R,
       'if (inst["name"], inst["ip"]) in running and inst["name"] not in gone)\n',
       'if (inst["name"], inst["ip"]) in running and inst["name"] not in gone\n'
       '                     and inst["region"] not in failed)\n',
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_group_that_cannot_be_read_leaves_nothing_of_its_own_region_out",
        f"{T_RECONCILE}:StayingTests.test_a_group_that_cannot_be_read_changes_no_name",
    )],
    *[("a group that cannot be read again is said to confirm nobody", R,
       "        listing = read_groups(asked, again=True)\n", "        listing = read_groups(asked)\n",
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_group_that_cannot_be_read_leaves_nothing_of_its_own_region_out",
        f"{T_RECONCILE}:StayingTests.test_a_group_that_cannot_be_read_changes_no_name",
    )],
    ("a group the pass's first read could not is not said to confirm nobody", R,
     '                    f"no more of {region} is left out as leaving this pass" if again else\n',
     '                    f"no more of {region} is left out as leaving this pass" if True else\n',
     f"{T_RECONCILE}:StayingTests.test_a_group_that_cannot_be_read_changes_no_name"),
    *[("a group that cannot be read is read again for every name", R,
       "        failed.update(listing.unread)\n", "",
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_group_that_cannot_be_read_leaves_nothing_of_its_own_region_out",
        f"{T_RECONCILE}:DeadlineTests.test_a_group_that_never_answers_is_read_once_and_every_name_is_written",
    )],
    *[("a group the pass's first read could not is read again", R,
       "    unread_groups = set(listing.unread)\n", "    unread_groups: set[str] = set()\n",
       gate) for gate in (
        f"{T_RECONCILE}:StayingTests.test_a_group_that_cannot_be_read_changes_no_name",
        f"{T_RECONCILE}:DeadlineTests.test_a_group_that_never_answers_is_read_once_and_every_name_is_written",
    )],
    ("the derived names read again a group the pass could not", R,
     "                                   unread=unread_groups, deadline=derived_deadline(started))\n",
     "                                   deadline=derived_deadline(started))\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_group_that_never_answers_is_read_once_and_every_name_is_written"),
    ("each derived name reads again a group the last could not", R,
     "            staying = instances_staying(left, self.mode, self._unread)\n",
     "            staying = instances_staying(left, self.mode)\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_group_that_never_answers_is_read_once_and_every_name_is_written"),
    ("the regional names read again a group the pass could not", R,
     "staying=lambda: staying_addresses(passing, balancer_mode, unread_groups),",
     "staying=lambda: staying_addresses(passing, balancer_mode),",
     f"{T_RECONCILE}:DeadlineTests.test_a_group_that_never_answers_is_read_once_and_every_name_is_written"),
    ("the regional names' read forgets the groups the pass could not read", R,
     "    names = instances_staying(instances, mode, unread)\n",
     "    names = instances_staying(instances, mode)\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_group_that_never_answers_is_read_once_and_every_name_is_written"),
    ("a group the deadline cuts short is remembered as one that cannot be read", R,
     "        if isinstance(exc, DeadlineExceeded):\n            if phase_ends is None:\n",
     "        if isinstance(exc, DeadlineExceeded):\n"
     '            failed.update(inst["region"] for inst in asked)\n'
     "            if phase_ends is None:\n",
     f"{T_DNS}:StayingTests.test_a_read_that_fails_or_runs_out_of_time_is_not_an_answer"),
    *[("a group the read's deadline cuts short is one that cannot be read", R,
       "            except balancer.DeadlineReached as exc:\n"
       '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n',
       "",
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_read_that_fails_or_runs_out_of_time_is_not_an_answer",
        f"{T_DNS}:StayingTests.test_a_groups_own_retries_end_by_the_reads_deadline",
    )],
    *[(name, R, "executor.submit(_call_until, deadline, _CALL.phase, leaving_now) if asked else None",
       f"executor.submit(_call_until, {given}, _CALL.phase, leaving_now) if asked else None",
       f"{T_DNS}:StayingTests.{gate}") for name, given in (
        ("outside the job the groups alone have all the time they like", "phase_ends"),
        ("the groups read again have all the time they like", "None"),
    ) for gate in (
        "test_outside_the_job_the_read_has_ten_seconds_in_all",
        "test_a_groups_own_retries_end_by_the_reads_deadline",
    )],
    # Two reads side by side: what one of them raised is not lost with the other's ---
    *[("a list that fails hides the groups' deadline", R,
       "        if leaving is not None:\n            try:\n                gone = leaving.result()\n",
       "        if leaving is not None and not errors:\n            try:\n                gone = leaving.result()\n",
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_deadline_that_either_read_reached_comes_before_whatever_the_other_did",
        f"{T_RECONCILE}:StayingTests.test_a_group_cut_short_beside_a_list_that_fails_ends_its_phase",
    )],
    *[("a list that fails comes before the groups' deadline", R,
       "    for exc in errors:\n        if isinstance(exc, DeadlineExceeded):\n",
       "    for exc in errors[:1]:\n        if isinstance(exc, DeadlineExceeded):\n",
       gate) for gate in (
        f"{T_DNS}:StayingTests.test_a_deadline_that_either_read_reached_comes_before_whatever_the_other_did",
        f"{T_RECONCILE}:StayingTests.test_a_group_cut_short_beside_a_list_that_fails_ends_its_phase",
    )],
    ("the groups' failure comes before the list's deadline", R,
     "    for exc in errors:\n        if isinstance(exc, DeadlineExceeded):\n",
     "    for exc in errors[-1:]:\n        if isinstance(exc, DeadlineExceeded):\n",
     f"{T_DNS}:StayingTests.test_a_deadline_that_either_read_reached_comes_before_whatever_the_other_did"),
    ("a group's deadline alone is no deadline", R,
     "            try:\n                gone = leaving.result()\n            except _READ_ERRORS as exc:\n"
     "                errors.append(exc)\n",
     "            try:\n                gone = leaving.result()\n            except _READ_ERRORS as exc:\n"
     "                errors.append(ValueError(str(exc)))\n",
     f"{T_DNS}:StayingTests.test_a_deadline_that_either_read_reached_comes_before_whatever_the_other_did"),
    ("of two reads that failed one is said", R,
     "            f\"({'; '.join(map(str, errors))})\"\n", '            f"({errors[0]})"\n',
     f"{T_DNS}:StayingTests.test_a_deadline_that_either_read_reached_comes_before_whatever_the_other_did"),
    # What a regional round raises, and what it writes whatever that is.
    *[("a failed read of who is staying hides a regional record's deadline", R,
       "    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unread, *unwritten]\n",
       "    failed: list[BaseException] = [unknown] if unknown is not None else [*unread, *unwritten]\n",
       gate) for gate in (
        f"{T_DNS}:RegionalDeadlineTests."
        "test_a_deadline_that_any_read_before_the_writes_reached_comes_before_whatever_another_raised",
        f"{T_DNS}:RegionalDeadlineTests."
        "test_in_the_job_a_regional_record_cut_short_beside_a_failed_read_is_the_phases_deadline",
    )],
    ("a regional record that fails hides that who is staying could not be read", R,
     "    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unread, *unwritten]\n",
     "    failed: list[BaseException] = [*unread, unknown] if unknown is not None else [*unread, *unwritten]\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_deadline_that_any_read_before_the_writes_reached_comes_before_whatever_another_raised"),
    ("regional names are written when who is staying could not be read", R,
     "        for region in regions if unknown is None else []:\n",
     "        for region in regions:\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_deadline_that_any_read_before_the_writes_reached_comes_before_whatever_another_raised"),
    ("a region is written before who is staying is known", R,
     "        if staying is not None:\n"
     "            try:\n"
     "                live = staying()\n",
     "        publish(regions[0], [])\n"
     "        if staying is not None:\n"
     "            try:\n"
     "                live = staying()\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_deadline_that_any_read_before_the_writes_reached_comes_before_whatever_another_raised"),
    ("every regional record is waited for before any is written", R,
     "        for region in regions if unknown is None else []:\n",
     "        concurrent.futures.wait(current.values())\n"
     "        for region in regions if unknown is None else []:\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_read_that_runs_to_the_deadline_holds_up_no_region_before_it"),
    *[("a regional record's deadline waits for its turn", R,
       "        raise next((exc for exc in failed if isinstance(exc, DeadlineExceeded)), failed[0])\n",
       "        raise failed[0]\n",
       gate) for gate in (
        f"{T_DNS}:RegionalDeadlineTests."
        "test_a_deadline_that_any_read_before_the_writes_reached_comes_before_whatever_another_raised",
        f"{T_DNS}:RegionalDeadlineTests."
        "test_in_the_job_a_regional_record_cut_short_beside_a_failed_read_is_the_phases_deadline",
        f"{T_DNS}:RegionalDeadlineTests."
        "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised",
    )],
    ("only the first regional record's deadline is looked for", R,
     "    unread = [error for answer in current.values()\n"
     "              if not answer.cancelled() and (error := answer.exception()) is not None]\n",
     "    unread = [error for answer in list(current.values())[:1]\n"
     "              if not answer.cancelled() and (error := answer.exception()) is not None]\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised"),
    *[("a deadline that one regional record's read reached stops every regional write", R,
       "        for region in regions if unknown is None else []:\n",
       "        cut = any(isinstance(answer.exception(), DeadlineExceeded) for answer in current.values())\n"
       "        for region in regions if unknown is None and not cut else []:\n",
       gate) for gate in (
        f"{T_DNS}:RegionalDeadlineTests."
        "test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read",
        f"{T_DNS}:RegionalDeadlineTests."
        "test_in_the_job_a_stale_address_leaves_its_region_while_anothers_read_reaches_the_deadline",
    )],
    ("a regional record that was not read stops every regional write", R,
     "        for region in regions if unknown is None else []:\n",
     "        cut = any(answer.exception() is not None for answer in current.values())\n"
     "        for region in regions if unknown is None and not cut else []:\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read"),
    *[("a regional record that was not read stops the writes after it", R,
       "                log(f\"  regional {record}: left as it is, unread: {_text(error)}\")\n"
       "                continue\n",
       "                log(f\"  regional {record}: left as it is, unread: {_text(error)}\")\n"
       "                break\n",
       gate) for gate in (
        f"{T_DNS}:RegionalDeadlineTests."
        "test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read",
        f"{T_DNS}:RegionalDeadlineTests."
        "test_the_regions_after_a_slow_read_that_fails_are_written_in_the_time_it_leaves",
    )],
    ("a regional record that was not read is written as if it held nothing", R,
     "                log(f\"  regional {record}: left as it is, unread: {_text(error)}\")\n"
     "                continue\n"
     "            try:\n"
     "                publish(region, current[region].result())\n",
     "                log(f\"  regional {record}: left as it is, unread: {_text(error)}\")\n"
     "            try:\n"
     "                publish(region, [] if error is not None else current[region].result())\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read"),
    ("a regional record that was not read fails no pass", R,
     "    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unread, *unwritten]\n",
     "    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unwritten]\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read"),
    ("a regional record that was not read is not said", R,
     "                log(f\"  regional {record}: left as it is, unread: {_text(error)}\")\n"
     "                continue\n",
     "                continue\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read"),
    ("a regional write that fails stops none after it", R,
     "                unwritten.append(exc)\n"
     "                break\n",
     "                unwritten.append(exc)\n"
     "                continue\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised"),
    ("a regional write that fails fails no pass", R,
     "                unwritten.append(exc)\n"
     "                break\n",
     "                break\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised"),
    ("a regional write that fails comes before a record that was not read", R,
     "    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unread, *unwritten]\n",
     "    failed: list[BaseException] = [unknown, *unread] if unknown is not None else [*unwritten, *unread]\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised"),
    ("a regional write that fails beside a deadline is not said", R,
     "                log(f\"  regional {record}: its write failed, and stops those after it: {_text(exc)}\")\n",
     "",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised"),
    ("drains that changed before a regional write are a write that failed", R,
     "            except DrainsChangedError:\n"
     "                raise\n"
     "            except Exception as exc:  # noqa: BLE001 - raised below\n",
     "            except Exception as exc:  # noqa: BLE001 - raised below\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised"),
    ("a pass stopped before its balancer check began makes none", R,
     '        checked = _background("balancer-check", finish=True).submit(check)\n',
     '        checked = _background("balancer-check").submit(check)\n',
     f"{T_RECONCILE}:CheckDeadlineTests.test_the_b7_alarm_is_raised_whatever_becomes_of_the_rest_of_the_check"),
    ("a balancer check begun as the run ends is waited for past its deadline", R,
     "        if ends is not None:\n            check = functools.partial(_answer_by, ends, check,",
     "        if False:\n            check = functools.partial(_answer_by, ends, check,",
     f"{T_RECONCILE}:CheckDeadlineTests."
     "test_a_check_not_begun_as_the_pass_ends_holds_up_the_release_until_its_deadline_at_most"),
    ("outside the job the read of who is staying has thirty seconds", R,
     "STAYING_READ_SECONDS = 10.0\n", "STAYING_READ_SECONDS = 30.0\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_the_read_has_ten_seconds_in_all"),
    ("outside the job a failed read of who is staying fails the derived names", R,
     "                if probed.probes.deadline is not None:  # the job, which alone gives them one\n                    raise\n",
     "                if True:\n                    raise\n",
     f"{T_DNS}:StayingTests."
     "test_outside_the_job_when_the_list_cannot_be_read_again_every_name_is_written_as_before"),
    ("in the job a failed read of who is staying probes the derived names again", R,
     "                if probed.probes.deadline is not None:  # the job, which alone gives them one\n                    raise\n",
     "                if False:\n                    raise\n",
     f"{T_DNS}:StayingTests."
     "test_in_the_job_when_the_list_cannot_be_read_again_the_derived_names_keep_what_they_hold"),
    ("probes started ahead and not used go on beside each step's own", R,
     "            probed.probes.stop()\n            gone = probed.probes.dropped()\n",
     "            gone = probed.probes.dropped()\n",
     f"{T_DNS}:DerivedProbeTests.test_outside_the_job_a_failed_read_stops_the_probes_started_ahead"),
    ("a failed read brings back the derived names' instances found gone", R,
     "            gone = probed.probes.dropped()\n            healthy",
     "            gone = frozenset()\n            healthy",
     f"{T_DNS}:StayingTests.test_outside_the_job_whoever_a_read_found_gone_stays_out_when_a_later_one_fails"),
    ("a pass with no derived name to probe starts threads for none", R,
     "    if not tiers:\n        return {}\n", "",
     f"{T_DNS}:DerivedProbeTests.test_with_no_tier_to_probe_nothing_is_started"),
    ("the regional probes have no deadline", R,
     '            _call_until, canonical_deadline(started), "the canonical phase",\n            probe_regional_after,',
     '            _call_until, None, "the canonical phase",\n            probe_regional_after,',
     f"{T_DNS}:RegionalDeadlineTests.test_only_the_cloud_run_job_gives_the_regional_probes_a_deadline"),
    ("the regional probes wait for the derived ones past their deadline", R,
     "        ahead.wait_ended(_CALL.deadline)\n", "        ahead.wait_ended(None)\n",
     f"{T_DNS}:ProbesAheadThroughTheLimiterTests."
     "test_the_regional_probes_wait_for_the_derived_ones_until_their_deadline_at_most"),
    ("the regional probes do not wait for the derived ones", R,
     "        ahead.wait_ended(_CALL.deadline)\n", "",
     f"{T_DNS}:ProbesAheadThroughTheLimiterTests."
     "test_the_regional_probes_wait_for_the_derived_ones_and_skip_who_they_dropped"),
    ("the regional names kept for want of who is staying fail no pass", R,
     "    failed = confidential_failed or geo_degraded or canonical_cut or regional_unknown\n",
     "    failed = confidential_failed or geo_degraded or canonical_cut\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_in_the_job_a_regional_name_kept_for_want_of_who_is_staying_fails_the_pass_and_pages_nobody"),
    ("a failed read of who is staying ends the pass uncaught", R,
     "                        except StayingUnknown as exc:\n                            if started is not None:\n",
     "                        except ZeroDivisionError as exc:\n                            if started is not None:\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_in_the_job_a_regional_name_kept_for_want_of_who_is_staying_fails_the_pass_and_pages_nobody"),
    ("in the job a failed read of who is staying probes the regional names again", R,
     "                            if started is not None:\n                                regional_unknown = True\n",
     "                            if False:\n                                regional_unknown = True\n",
     f"{T_DNS}:RegionalDeadlineTests."
     "test_in_the_job_a_regional_name_kept_for_want_of_who_is_staying_fails_the_pass_and_pages_nobody"),
    ("outside the job a failed read of who is staying keeps the regional names", R,
     "                            if started is not None:\n                                regional_unknown = True\n",
     "                            if True:\n                                regional_unknown = True\n",
     f"{T_DNS}:StayingTests."
     "test_outside_the_job_regional_names_whose_read_fails_are_probed_where_they_are_written"),
    ("regional names whose read failed are written from the probes started ahead", R,
     "                                    attest_regional_instances(\n"
     '                                        [inst for inst in healthy if inst["ip"] not in gone], digest),\n',
     "                                    regional_attested(regional_results),\n",
     f"{T_DNS}:StayingTests."
     "test_outside_the_job_regional_names_whose_read_fails_are_probed_where_they_are_written"),
    ("a failed read brings back the regional names' instances found gone", R,
     '                                        [inst for inst in healthy if inst["ip"] not in gone], digest),\n',
     "                                        healthy, digest),\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_whoever_a_read_found_gone_stays_out_when_a_later_one_fails"),
    ("after a failed derived read the regional names are probed ahead all the same", R,
     "        ahead.check_used()\n        gone = ahead.dropped()\n", "        gone = ahead.dropped()\n",
     f"{T_DNS}:ProbesAheadThroughTheLimiterTests."
     "test_outside_the_job_after_a_failed_derived_read_no_regional_probe_starts_ahead"),
    ("after a failed derived read who is staying is read again for the regional names", R,
     "                            if ahead is not None:\n                                ahead.check_used()\n", "",
     f"{T_DNS}:StayingTests."
     "test_outside_the_job_a_read_that_failed_for_the_last_derived_name_is_not_made_for_the_regional_ones"),
    ("in the job too a failed derived read is not made again for the regional names", R,
     "        if self.deadline is None:\n            self._check_known()\n", "        self._check_known()\n",
     f"{T_DNS}:StayingTests."
     "test_in_the_job_when_the_list_cannot_be_read_again_the_derived_names_keep_what_they_hold"),
    ("a failed read of who is staying is made again for every name", R,
     "            with self._lock:\n                self._unknown = exc\n            raise\n", "            raise\n",
     f"{T_DNS}:DerivedProbeTests."
     "test_in_the_job_a_failed_read_of_who_is_staying_ends_every_later_step_without_another"),
    ("after a failed read of who is staying a later step waits for answers it will not read", R,
     "        # What it waited for would not be read.\n        self._check_known()\n", "",
     f"{T_DNS}:DerivedProbeTests.test_in_the_job_after_a_failed_read_a_later_step_waits_for_none_of_its_answers"),
    ("a failed read of who is staying is kept without the lock", R,
     "            with self._lock:\n                self._unknown = exc\n            raise\n",
     "            self._unknown = exc\n            raise\n",
     f"{T_DNS}:DerivedProbeTests.test_a_failed_read_of_who_is_staying_is_kept_and_asked_for_under_the_lock"),
    ("a failed read of who is staying is asked for without the lock", R,
     "        with self._lock:\n            unknown = self._unknown\n",
     "        unknown = self._unknown\n",
     f"{T_DNS}:DerivedProbeTests.test_a_failed_read_of_who_is_staying_is_kept_and_asked_for_under_the_lock"),
    ("regional names probed again lose a drained region's cold name", R,
     "                                    args.apply,\n"
     "                                    drained_regions=persistent_excludes,\n                                )\n",
     "                                    args.apply,\n                                )\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_regional_names_probed_again_are_written_by_the_same_rules"),
    ("regional names probed again are written in a dry run", R,
     "                                    args.apply,\n"
     "                                    drained_regions=persistent_excludes,\n                                )\n",
     "                                    True,\n"
     "                                    drained_regions=persistent_excludes,\n                                )\n",
     f"{T_DNS}:StayingTests.test_outside_the_job_regional_names_probed_again_are_written_by_the_same_rules"),
    # Where the pass's deadlines meet the balancer (DeadlineTests) ------------
    ("the floor phase has no deadline in the job", R,
     '                    with _calls_until(canonical_deadline(started), phase="the floor phase"):\n',
     '                    with _calls_until(None, phase="the floor phase"):\n',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_job_has_until_the_canonical_names_deadline_and_no_other_pass_has_one"),
    ("a floor lost as the derived names end has no deadline in the job", R,
     '                    with _calls_until(canonical_deadline(started), phase="the floor phase"):\n',
     '                    with _calls_until(None, phase="the floor phase"):\n',
     f"{T_RECONCILE}:DeadlineTests.test_a_floor_lost_as_the_derived_names_end_is_handled_within_the_job"),
    ("the floor phase has a deadline in every pass", R,
     '                    with _calls_until(canonical_deadline(started), phase="the floor phase"):\n',
     '                    with _calls_until(canonical_deadline(run_started), phase="the floor phase"):\n',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_job_has_until_the_canonical_names_deadline_and_no_other_pass_has_one"),
    ("the floor phase ends with the derived names", R,
     '                    with _calls_until(canonical_deadline(started), phase="the floor phase"):\n',
     '                    with _calls_until(derived_deadline(started), phase="the floor phase"):\n',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_after_derived_names_cut_short_the_fallback_is_still_published"),
    ("below the floor a read the deadline cuts short is a record that could not be read", R,
     "            ips = record_ips(current)\n        except DeadlineExceeded:\n            raise\n",
     "            ips = record_ips(current)\n",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_what_the_deadline_cuts_short_says_nothing"),
    ("below the floor a write the deadline cuts short is one that failed", R,
     '(pass --apply to change DNS)")\n        except DeadlineExceeded:\n            raise\n'
     "        except (OSError,",
     '(pass --apply to change DNS)")\n        except (OSError,',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_what_the_deadline_cuts_short_says_nothing"),
    ("below the floor a group the deadline cuts short is one that could not be read", R,
     "            except balancer.DeadlineReached as exc:\n"
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n'
     "            except (balancer.Unreadable, ValueError) as exc:\n",
     "            except (balancer.Unreadable, ValueError) as exc:\n",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_a_group_read_cut_short_takes_no_instance_out_of_the_fallback"),
    ("a group that could not be read ends its phase", R,
     "            except balancer.DeadlineReached as exc:\n"
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n',
     "            except balancer.Unreadable as exc:\n"
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_a_group_read_cut_short_takes_no_instance_out_of_the_fallback"),
    ("a group whose next attempt the phase leaves no time for is one that could not be read", R,
     "            except balancer.DeadlineReached as exc:\n"
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n',
     "            except balancer.DeadlineReached as exc:\n"
     "                if balancer._monotonic() < _CALL.deadline:\n"
     "                    unread.add(region)\n"
     "                    continue\n"
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_groups_take_as_long_as_the_slowest_and_have_the_whole_phase"),
    ("a group the deadline cuts short after the others answered is one that could not be read", R,
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n'
     "            except (balancer.Unreadable, ValueError) as exc:\n",
     "                if read:\n"
     "                    unread.add(region)\n"
     "                    continue\n"
     '                raise DeadlineExceeded(f"{_deadline_reached()}: {exc}") from exc\n'
     "            except (balancer.Unreadable, ValueError) as exc:\n",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_groups_take_as_long_as_the_slowest_and_have_the_whole_phase"),
    ("the groups' reads outlive the phase they are read in", R,
     "    deadline = _CALL.deadline\n    actions: ",
     "    deadline = None\n    actions: ",
     f"{T_RECONCILE}:DeadlineTests.test_the_groups_take_as_long_as_the_slowest_of_them"),
    ("a group's read is not given the phase's deadline", R,
     "        answers = [pool.submit(balancer.group_members, region, groups[region], deadline=deadline)\n",
     "        answers = [pool.submit(balancer.group_members, region, groups[region], deadline=None)\n",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_groups_take_as_long_as_the_slowest_and_have_the_whole_phase"),
    ("the groups are read one after the other", R,
     'max_workers=max(1, len(regions)), thread_name_prefix="groups"',
     'max_workers=1, thread_name_prefix="groups"',
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_groups_that_never_answer_take_no_longer_than_one"),
    ("one group of four waits for another's read", R,
     'max_workers=max(1, len(regions)), thread_name_prefix="groups"',
     'max_workers=max(1, min(3, len(regions))), thread_name_prefix="groups"',
     f"{T_RECONCILE}:GroupReadTests.test_whichever_answers_first_they_are_taken_in_the_regions_order"),
    ("a pass with no instance in a group fails", R,
     'max_workers=max(1, len(regions)), thread_name_prefix="groups"',
     'max_workers=len(regions), thread_name_prefix="groups"',
     f"{T_RECONCILE}:GroupReadTests.test_with_no_instance_in_a_group_none_is_read"),
    ("a group's answer is taken as it comes", R,
     "        for region, answer in zip(regions, answers):\n",
     "        for answer in concurrent.futures.as_completed(answers):\n"
     "            region = regions[answers.index(answer)]\n",
     f"{T_RECONCILE}:GroupReadTests.test_whichever_answers_first_they_are_taken_in_the_regions_order"),
    ("the groups' answers are taken in another order", R,
     "        for region, answer in zip(regions, answers):\n",
     "        for region, answer in reversed(list(zip(regions, answers))):\n",
     f"{T_RECONCILE}:GroupReadTests.test_whichever_answers_first_they_are_taken_in_the_regions_order"),
    ("a group answers for another's region", R,
     "        for region, answer in zip(regions, answers):\n",
     "        for region, answer in zip(regions, reversed(answers)):\n",
     f"{T_RECONCILE}:GroupReadTests.test_real_commands_at_once_each_answer_for_themselves_and_none_is_left_running"),
    ("a failed pass leaves its groups' reads running", R,
     "    with concurrent.futures.ThreadPoolExecutor("
     'max_workers=max(1, len(regions)), thread_name_prefix="groups") as pool:\n',
     "    pool = concurrent.futures.ThreadPoolExecutor("
     'max_workers=max(1, len(regions)), thread_name_prefix="groups")\n'
     "    if True:\n",
     f"{T_RECONCILE}:GroupReadTests.test_what_one_read_raises_is_raised_once_every_other_read_has_ended"),
    ("a Ctrl-C leaves the groups' reads running", R,
     "    with concurrent.futures.ThreadPoolExecutor("
     'max_workers=max(1, len(regions)), thread_name_prefix="groups") as pool:\n',
     "    pool = concurrent.futures.ThreadPoolExecutor("
     'max_workers=max(1, len(regions)), thread_name_prefix="groups")\n'
     "    if True:\n",
     f"{T_RECONCILE}:GroupReadTests.test_a_ctrl_c_is_raised_once_every_read_has_ended"),
    ("a Ctrl-C while the pool ends leaves the groups' reads running", R,
     "                   for region in regions]\n"
     "        for region, answer in zip(regions, answers):\n",
     "                   for region in regions]\n"
     "    if True:\n"
     "        for region, answer in zip(regions, answers):\n",
     f"{T_RECONCILE}:GroupReadTests.test_a_ctrl_c_is_raised_once_every_read_has_ended"),
    ("what a group's read was not to raise is a group that could not be read", R,
     "            except (balancer.Unreadable, ValueError) as exc:\n"
     '                log(f"reconcile: the instances of',
     "            except Exception as exc:\n"
     '                log(f"reconcile: the instances of',
     f"{T_RECONCILE}:GroupReadTests.test_what_one_read_raises_is_raised_once_every_other_read_has_ended"),
    ("a group's read that is stopped is a group that could not be read", R,
     "            except (balancer.Unreadable, ValueError) as exc:\n"
     '                log(f"reconcile: the instances of',
     "            except (balancer.Unreadable, ValueError, KeyboardInterrupt, SystemExit) as exc:\n"
     '                log(f"reconcile: the instances of',
     f"{T_RECONCILE}:GroupReadTests.test_what_one_read_raises_is_raised_once_every_other_read_has_ended"),
    ("a floor phase cut short is said to keep the last-good record", R,
     "                if floor_cut:\n                    sys.exit(",
     "                if False:\n                    sys.exit(",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_what_the_deadline_cuts_short_says_nothing"),
    ("a floor phase cut short stops the pass with no line of its own", R,
     "                    floor_cut = True\n",
     "                    raise\n",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_emergency_keeps_its_status_when_it_is_cut_short"),
    ("a floor phase cut short hides the B7 emergency", R,
     "                if publisher is not None and publisher.verdict.emergency:\n"
     "                    # The floor fails the pass as it always has; the B7\n",
     "                if not floor_cut and publisher is not None and publisher.verdict.emergency:\n"
     "                    # The floor fails the pass as it always has; the B7\n",
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_emergency_keeps_its_status_when_it_is_cut_short"),
    ("the B7 emergency says what a floor phase cut short left in place", R,
     '(the ERROR line above)" if floor_cut\n',
     '(the ERROR line above)" if False\n',
     f"{T_RECONCILE}:DeadlineTests.test_below_the_floor_the_emergency_keeps_its_status_when_it_is_cut_short"),
    ("a policy name is handed over as removed before its record is", R,
     '            log(f"reconcile: {tier}-only {record} has no qualified instances; removing A record")\n',
     '            log(f"reconcile: {tier}-only {record} has no qualified instances; removing A record")\n'
     "            _published(zone, record, [])\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_policy_name_the_deadline_cuts_short_is_no_removal_handed_over"),
    ("a policy name is handed over as removed before its record is read", R,
     '    for zone, name in zones:\n        record = name + "."\n        if ips:\n',
     '    for zone, name in zones:\n        record = name + "."\n'
     "        if apply and not ips:\n            _published(zone, record, [])\n        if ips:\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_policy_name_the_deadline_cuts_short_is_no_removal_handed_over"),
    ("policy names cut short are handed over as removed", R,
     "    eligible = _probe_results(probed, healthy, digest, hosts,\n",
     "    if apply:\n        for zone, name in zones:\n            _published(zone, name + \".\", [])\n"
     "    eligible = _probe_results(probed, healthy, digest, hosts,\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_policy_name_the_deadline_cuts_short_is_no_removal_handed_over"),
    ("a check through the balancer cut short is one that failed", R,
     "            self._through[host] = attest(\n"
     "                self.verdict.address,\n"
     "                self.verdict.capable,\n"
     "                api_host=host,\n"
     "                require_exporter=True,\n"
     "            )\n",
     "            try:\n"
     "                self._through[host] = attest(\n"
     "                    self.verdict.address,\n"
     "                    self.verdict.capable,\n"
     "                    api_host=host,\n"
     "                    require_exporter=True,\n"
     "                )\n"
     "            except DeadlineExceeded:\n"
     "                return False\n",
     f"{T_RECONCILE}:DeadlineTests.test_nytes_check_through_the_balancer_cut_short_is_not_one_that_failed"),
    ("a membership phase cut short hands nothing over", R,
     "                    if args.apply and publisher is not None:\n"
     "                        staying, unconfirmed = staying_instances(listing, canonical_healthy)",
     "                    if args.apply and publisher is not None and not membership_failed:\n"
     "                        staying, unconfirmed = staying_instances(listing, canonical_healthy)",
     f"{T_RECONCILE}:DeadlineTests.test_a_membership_phase_cut_short_changes_nothing_handed_over_in_either_order"),
    ("an instance found gone since the first round is handed to the Route 53 copy", R,
     "                        staying, unconfirmed = staying_instances(listing, canonical_healthy)\n"
     "                        if unconfirmed:\n"
     '                            _warn(f"reconcile: left out',
     "                        staying, unconfirmed = staying_instances(listing, [inst for inst, ok in results if ok])\n"
     "                        if unconfirmed:\n"
     '                            _warn(f"reconcile: left out',
     f"{T_RECONCILE}:StayingTests.test_an_instance_that_begins_leaving_after_its_probes_started_is_in_no_derived_name"),
    ("a canonical phase cut short hands a membership over", R,
     "                canonical_cut = True\n",
     "                canonical_cut = True\n                handed_over = healthy_ips\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_canonical_phase_cut_short_hands_over_what_it_had_published"),
    ("a canonical phase cut short hands no membership over", R,
     "                canonical_cut = True\n",
     "                canonical_cut = True\n                handed_over = None\n",
     f"{T_RECONCILE}:DeadlineTests.test_a_canonical_phase_cut_short_hands_over_what_it_had_published"),
    ("a drain re-check cut short is a drain that changed", R,
     "    current = persistent_drains()\n    if current != snapshot:\n",
     "    try:\n        current = persistent_drains()\n    except DeadlineExceeded as exc:\n"
     '        raise DrainsChangedError("the drains could not be read") from exc\n    if current != snapshot:\n',
     f"{T_RECONCILE}:DeadlineTests.test_a_canonical_phase_cut_short_hands_over_what_it_had_published"),
    ("what a pass published is handed over before what failed is said", R,
     "        # Surface failures to monitoring, but only after ordinary DNS is reconciled,\n",
     "        if args.apply:\n"
     "            _hand_over(handed_over, persistent, mode=balancer_mode, drains_moved=drains_moved)\n"
     "        # Surface failures to monitoring, but only after ordinary DNS is reconciled,\n",
     f"{T_RECONCILE}:DeadlineTests.test_what_failed_is_said_before_anything_is_handed_over"),
    ("a release that fails takes a failed pass's exit", R,
     '            log(f"reconcile: failed to close failed lease: {exc}")\n',
     '            log(f"reconcile: failed to close failed lease: {exc}")\n            raise\n',
     f"{T_RECONCILE}:DeadlineTests.test_a_release_cut_short_leaves_the_floor_and_the_emergency_their_exits"),
    ("above the floor a release that fails takes the emergency's status", R,
     "        if status != BALANCER_EMERGENCY_STATUS:\n            raise\n",
     "        if True:\n            raise\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status"),
    ("a pass's status is not kept over its release", R,
     "            status = _without_the_address(_main_unlocked)\n",
     "            return _without_the_address(_main_unlocked)\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status"),
    ("only a release its deadline cut short leaves the emergency its status", R,
     "    except Exception as exc:\n        # A pass that found the B7 emergency",
     "    except DeadlineExceeded as exc:\n        # A pass that found the B7 emergency",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status"),
    ("only a release that its deadline did not cut short leaves the emergency its status", R,
     "        if status != BALANCER_EMERGENCY_STATUS:\n            raise\n",
     "        if status != BALANCER_EMERGENCY_STATUS or isinstance(exc, DeadlineExceeded):\n            raise\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status"),
    ("a release that fails after the emergency prints the address", R,
     '        log(f"reconcile: failed to release the lease: {exc}")\n',
     '        print(f"reconcile: failed to release the lease: {exc}", file=sys.stderr)\n',
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status"),
    ("a release that fails after the emergency says nothing", R,
     '        log(f"reconcile: failed to release the lease: {exc}")\n',
     "        pass\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_that_fails_leaves_the_emergency_its_status"),
    ("a release cut short after a pass that succeeded is passed over", R,
     "        if status != BALANCER_EMERGENCY_STATUS:\n            raise\n",
     "        if status not in (0, BALANCER_EMERGENCY_STATUS):\n            raise\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_cut_short_is_how_any_other_pass_ends"),
    ("a release cut short after a pass that failed is passed over", R,
     "        if status != BALANCER_EMERGENCY_STATUS:\n            raise\n",
     "        if status not in (1, BALANCER_EMERGENCY_STATUS):\n            raise\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_cut_short_is_how_any_other_pass_ends"),
    ("a release cut short after a pass whose membership failed is passed over", R,
     "        if status != BALANCER_EMERGENCY_STATUS:\n            raise\n",
     "        if status not in (MEMBERSHIP_FAILED_STATUS, BALANCER_EMERGENCY_STATUS):\n            raise\n",
     f"{T_RECONCILE}:DeadlineTests.test_above_the_floor_a_release_cut_short_is_how_any_other_pass_ends"),
    ("a cancellation during the release after the emergency is passed over", R,
     "    except Exception as exc:\n        # A pass that found the B7 emergency",
     "    except BaseException as exc:\n        # A pass that found the B7 emergency",
     f"{T_RECONCILE}:DeadlineTests.test_a_cancellation_during_the_release_is_one_after_the_emergency_too"),
    ("an attempt the deadline cut short speaks for the ones after it", B,
     "        cut = False\n        timeout = READ_TIMEOUT_SECONDS\n",
     "        timeout = READ_TIMEOUT_SECONDS\n",
     f"{T_MODULE}:StrictReaderTests.test_the_last_attempt_alone_says_whether_the_deadline_cut_the_read_short"),
    ("the last attempt a deadline cuts short is a read that failed", B,
     "    if cut:\n        # The last attempt: there is no backoff after it to say so.\n",
     "    if False:\n        # The last attempt: there is no backoff after it to say so.\n",
     f"{T_MODULE}:ReadTests.test_a_read_with_a_deadline_never_runs_past_it"),
    ("a last attempt of its whole length is one the deadline cut short", B,
     "            cut = isinstance(exc, subprocess.TimeoutExpired) and timeout < READ_TIMEOUT_SECONDS\n",
     "            cut = isinstance(exc, subprocess.TimeoutExpired)\n",
     f"{T_MODULE}:ReadTests.test_a_read_with_a_deadline_never_runs_past_it"),
]


# Generated mutants -----------------------------------------------------------
#
# Every function that reads gcloud's or the aws CLI's answers, or reads a DNS
# record, the drain and mode record, the handed-over membership or a
# backend's capacity, by file, with the strict-reader tests that must kill
# every mutant made from it (malformed_answers.py, StrictReaderTests). In
# each, mechanically:
#   - every type check (an isinstance call) is made to pass: `(... or True)`;
#   - every default a missing field is read as (a literal second argument of
#     `.get`) is dropped;
#   - every literal an empty answer falls back to (`or ""`, `or "{}"`,
#     `or "null"`, `or "[]"`, `or []`, `or {}`) is dropped;
#   - every check of the value rule (cloud_dns_records) is made to let
#     through what it stops, and nothing else: a blank name (identity), an
#     empty list (members), a key listed twice (unique) and a state or
#     action it does not know (one_of). Its type check is kept, so only an
#     answer of the value shape it stops (malformed_answers.value_shapes)
#     can kill the mutant.
# A reader that skips an entry it cannot understand (an `if` on an
# isinstance call whose body is only `continue`, or an isinstance call in a
# comprehension's filter) is refused outright: the skip is the defect, and
# no mutant of it would say so. Functions that only pass a reader's answer
# on (balancer_engaged, preroll, the copy's main) are tested through it, by
# the same tests, and hold nothing of their own to mutate.
READERS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (RULE, f"{T_DNS}:StrictReaderTests", (
        "identity", "members", "unique", "one_of", "_values", "record_ips", "listed_record",
        "listed_record_ips")),
    (R, f"{T_DNS}:StrictReaderTests", (
        "gcloud_json", "_access_configs", "_running_instances", "discover_instances", "instances_staying",
        "current_dns_record", "current_dns_ips",
        "current_dns_txt", "parse_drain_record", "_template_names",
        "persistent_drains", "records_holding_the_balancer", "verify_geo_zones", "replace_cname_with_ips",
        "submit_dns_change", "membership_marker", "membership_marker_age", "_template_image_digest",
        "rollback_template_refusals", "provision_challenge_delegations",
        "provision_confidential_challenge_delegation")),
    (B, f"{T_MODULE}:StrictReaderTests", (
        "gcloud_json", "state_drains", "listed", "current_mode", "address", "_ipv4", "records_holding",
        "backend_service",
        "backends", "health", "health_check_requires_readiness", "group_members", "require_proxies_write_the_line",
        "_access_token", "_capability_tag_digests", "set_capacity", "preroll")),
    # The membership a pass hands the copy: a file of its own, not an answer.
    (B, f"{T_MODULE}:MembershipTests", ("_strings", "read_membership")),
    (SYNC, f"{T_ALIASES}:StrictReaderTests", (
        "run_json", "_read_json_with_retries", "listed_source", "current_drains", "_balancer_address",
        "source_copy", "current_alias_record", "_record_values", "alias_ips", "apply_alias",
        "provision_confidential_challenge_delegations")),
)
# Readers written in Python inside a shell script: (file, the text that
# opens the program, the text that closes it, its name, its test).
EMBEDDED_READERS = (
    (DEPLOY, "mig_facts=\"$(python3 -c '\n", "\n' \"$MIG_NAME\" \"$REGION\"", "mig_facts",
     f"{T_OFF}:NamedPortAndBalancerGuard"),
)
_FALLBACKS = ("", "{}", "null", "[]")
# The value rule's checks (cloud_dns_records), and what each is made into:
# the same type check, without the value check.
_VALUE_RULE = {
    "identity": ("a blank name passes", "({0} if isinstance({0}, str) else identity({args}))"),
    "members": ("an empty list passes", "({0} if isinstance({0}, list) else members({args}))"),
    "unique": ("a key listed twice passes", "list({0})"),
    "one_of": ("an unknown state passes", "({0} if isinstance({0}, str) else one_of({args}))"),
}


def _literal(node: ast.AST) -> bool:
    return (isinstance(node, (ast.List, ast.Dict, ast.Tuple))
            or (isinstance(node, ast.Constant) and node.value is not None))


def _fallback(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Dict)):
        return not (node.elts if isinstance(node, ast.List) else node.keys)
    return isinstance(node, ast.Constant) and node.value in _FALLBACKS


def _has_isinstance(node: ast.AST) -> bool:
    return any(isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id == "isinstance"
               for inner in ast.walk(node))


class SkipsWhatItCannotRead(Exception):
    """A reader skips an entry it cannot understand."""


def _sites(function: ast.AST, segment) -> list[tuple[str, ast.AST, str]]:
    """(kind, node, replacement) for every mutation of one reader."""
    found: list[tuple[str, ast.AST, str]] = []
    for node in ast.walk(function):
        if isinstance(node, ast.If) and _has_isinstance(node.test) and all(
                isinstance(statement, ast.Continue) for statement in node.body):
            raise SkipsWhatItCannotRead(f"{function.name} skips what it cannot read at line {node.lineno}")
        if isinstance(node, ast.comprehension) and any(_has_isinstance(test) for test in node.ifs):
            # A comprehension carries no line of its own; its filter does.
            line = next(test.lineno for test in node.ifs if _has_isinstance(test))
            raise SkipsWhatItCannotRead(f"{function.name} filters out what it cannot read at line {line}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "isinstance":
            found.append(("type check passes", node, f"({segment(node)} or True)"))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get"
              and len(node.args) == 2 and not node.keywords and _literal(node.args[1])):
            found.append(("default dropped", node, f"{segment(node.func)}({segment(node.args[0])})"))
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and _fallback(node.values[-1]):
            kept = " or ".join(segment(value) for value in node.values[:-1])
            found.append(("fallback dropped", node, f"({kept})" if len(node.values) > 2 else kept))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _VALUE_RULE
              and node.args and not node.keywords and function.name != node.func.id):
            kind, form = _VALUE_RULE[node.func.id]
            first = segment(node.args[0])
            if isinstance(node.args[0], ast.GeneratorExp):
                first = f"({first})" if not first.startswith("(") else first
            found.append((kind, node, form.format(first, args=", ".join(segment(arg) for arg in node.args))))
    return found


def _anchor(text: str, start: int, end: int, replacement: str, bounds: tuple[int, int]) -> tuple[str, str]:
    """The smallest run of whole lines around [start, end) inside `bounds`
    that occurs once in `text` and touches no cleanup, and that run mutated."""
    first = text.rfind("\n", 0, start) + 1
    last = text.find("\n", end)
    last = len(text) if last < 0 else last
    for grow in range(0, 40):
        for up in range(grow, -1, -1):
            down = grow - up
            low, high = first, last
            for _ in range(up):
                low = text.rfind("\n", 0, max(low - 1, 0)) + 1
            for _ in range(down):
                following = text.find("\n", high + 1)
                high = len(text) if following < 0 else following
            if low < bounds[0] or high > bounds[1]:
                continue
            old = text[low:high]
            new = old[:start - low] + replacement + old[end - low:]
            if text.count(old) == 1 and not CLEANUP_PATTERN.search(old) and not CLEANUP_PATTERN.search(new):
                return old, new
    raise ValueError(f"no anchor for {text[start:end]!r}")


def _mutations_of(relative: str, text: str, offset: int, tree: ast.AST, names: tuple[str, ...], test: str,
                  bounds: tuple[int, int] | None = None) -> list[tuple[str, str, str, str, str]]:
    source = text[offset:] if bounds is None else text[offset:bounds[1]]
    lines = source.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))

    def at(lineno: int, column: int) -> int:
        # ast columns count UTF-8 bytes.
        line = lines[lineno - 1]
        return offset + starts[lineno - 1] + len(line.encode()[:column].decode())

    def segment(node: ast.AST) -> str:
        return text[at(node.lineno, node.col_offset):at(node.end_lineno, node.end_col_offset)]

    functions = {node.name: node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.Module))
                 and hasattr(node, "name")}
    mutations = []
    for name in names:
        function = functions.get(name) if name in functions else (tree if name == "<program>" else None)
        if function is None:
            raise ValueError(f"{relative}: no reader {name}")
        if function is tree:
            limits = (offset, len(text) if bounds is None else bounds[1])
            function.name = name  # type: ignore[attr-defined]
            label = name
        else:
            limits = (at(function.lineno, 0), at(function.end_lineno, function.end_col_offset))
            label = name
        for kind, node, replacement in _sites(function, segment):
            start, end = at(node.lineno, node.col_offset), at(node.end_lineno, node.end_col_offset)
            old, new = _anchor(text, start, end, replacement, limits)
            where = node.lineno - getattr(function, "lineno", 1)
            mutations.append((f"generated {Path(relative).name} {label} +{where}: {kind}: {segment(node)[:70]}",
                              relative, old, new, test))
    return mutations


def generated_mutations(root: Path = ROOT) -> list[tuple[str, str, str, str, str]]:
    """The mechanical mutants of every reader (READERS, EMBEDDED_READERS)."""
    mutations: list[tuple[str, str, str, str, str]] = []
    for relative, test, names in READERS:
        text = (root / relative).read_text()
        mutations += _mutations_of(relative, text, 0, ast.parse(text), names, test)
    for relative, opening, closing, name, test in EMBEDDED_READERS:
        text = (root / relative).read_text()
        start = text.index(opening) + len(opening)
        end = text.index(closing, start)
        tree = ast.parse(text[start:end])
        mutations += _mutations_of(relative, text, start, tree, ("<program>",), test, bounds=(start, end))
        mutations = [(entry[0].replace("<program>", name), *entry[1:]) for entry in mutations]
    names = [entry[0] for entry in mutations]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f"generated mutants share a name: {duplicates}")
    return mutations


MUTATIONS += generated_mutations()


# What a test of the value rule feeds a reader (malformed_answers).
_SHAPE_MAKERS = frozenset({"value_shapes", "cloud_dns_listings", "route53_listings", "drain_payloads"})
# The makers whose answers the sweep trace follows to a reader (_trace_sweep).
# The listings make their value-rule answers with value_shapes, so those are
# followed all the same; their other labels ("null", "an empty answer") are
# what a test's own answer can be labelled too, and are not.
_TRACED_MAKERS = frozenset({"value_shapes", "drain_payloads"})
# What a reader that refuses by its answer, not by raising, returns when it
# refuses (malformed_answers.REFUSALS).
_REFUSED_BY = {
    "None": lambda value: value is None,
    "False": lambda value: value is False,
    "a nonzero status": lambda value: isinstance(value, int) and not isinstance(value, bool) and value != 0,
    "refusals": lambda value: isinstance(value, list) and bool(value),
}
# sys.monitoring's tool slot the sweep trace takes (any free one).
_TRACE_TOOL = 4


def _shape_marks(good: object, answer: object) -> tuple[list, list, list]:
    """What holds a value shape (malformed_answers.value_shapes) of `good`:
    the containers from `answer` down to the value that differs from
    `good` (each holds that value), and, as its leaf, that value as it is,
    unless it is a container that holds something; and the value of `good`
    the leaf stands in for (its counterpart). The leaf is the value as it
    is, never stripped: a blank value stripped is the empty one, which is
    another shape's (review, round 12)."""
    chain = [answer]
    while (isinstance(good, (dict, list)) and type(good) is type(answer) and len(good) == len(answer)
           and (not isinstance(good, dict) or set(good) == set(answer))):
        steps = list(good) if isinstance(good, dict) else range(len(good))
        differing = [step for step in steps if good[step] != answer[step]]
        if len(differing) != 1:
            break
        good, answer = good[differing[0]], answer[differing[0]]
        chain.append(answer)
    containers = [node for node in chain if isinstance(node, (dict, list)) and node]
    leaves = [] if isinstance(chain[-1], (dict, list)) and chain[-1] else [chain[-1]]
    counterparts = [good] if leaves else []
    return containers, leaves, counterparts


def _payload_marks(text: str) -> tuple[list, list, list]:
    """What holds a drain payload (malformed_answers.drain_payloads): the
    listing and each of its rows and value lists, and, as leaves, the
    listing's text and each value, as it is and as a drain record is read
    (stripped, unquoted). A payload is no change of one good answer, so its
    leaves stand in for no value of one (no counterparts)."""
    listing = json.loads(text)
    rows = [row for row in listing if isinstance(row, dict)] if isinstance(listing, list) else []
    lists = [row["rrdatas"] for row in rows if isinstance(row.get("rrdatas"), list) and row["rrdatas"]]
    values = [value for found in lists for value in found if isinstance(value, str)]
    leaves = [text, *values, *(value.strip().strip('"') for value in values)]
    return [listing, *rows, *lists], leaves, [_NO_COUNTERPART] * len(leaves)


# A leaf that stands in for no value of a good answer (_payload_marks).
_NO_COUNTERPART = object()


def _shape_id(answer: object) -> str:
    """One shape's id: a digest of what it says, so that the same answer
    made twice (a maker run twice, or two labels for one answer) is one
    shape (review, round 11)."""
    try:
        said = answer if isinstance(answer, str) else json.dumps(answer, sort_keys=True, default=repr)
    except (TypeError, ValueError, RecursionError):
        said = repr(answer)
    return hashlib.sha256(f"{type(answer).__name__}:{said}".encode("utf-8", "backslashreplace")).hexdigest()[:20]


def _same(value: object, mark: object) -> bool:
    try:
        return type(value) is type(mark) and bool(value == mark)
    except Exception:  # noqa: BLE001 - an object whose == fails is no mark
        return False


# The iterators over a sequence, which say what they walk (__reduce__).
_SEQUENCE_ITERATORS = (type(iter([])), type(iter(())))


def _inside(value: object) -> tuple:
    """What `value` holds: a dict's values, a list's or a tuple's entries,
    what a generator not yet run walks (its frame's locals: a generator
    expression's iterator), and the sequence an iterator over one walks.
    Nothing is consumed."""
    if isinstance(value, dict):
        return tuple(value.values())
    if isinstance(value, (list, tuple)):
        return tuple(value)
    if isinstance(value, types.GeneratorType) and value.gi_frame is not None:
        return tuple(value.gi_frame.f_locals.values())
    if isinstance(value, _SEQUENCE_ITERATORS):
        reduced = value.__reduce__()
        return tuple(reduced[1]) if len(reduced) > 1 else ()
    return ()


def _holds(value: object, containers: list, depth: int = 0) -> bool:
    """Is `value`, or a value inside it (_inside), one of `containers`? Text
    that is JSON is read as what it says."""
    if isinstance(value, str):
        if not containers or value[:64].lstrip()[:1] not in ("[", "{") or len(value) > 1_000_000:
            return False
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return False
    if isinstance(value, (dict, list)) and value and any(_same(value, mark) for mark in containers):
        return True
    return depth < 8 and any(_holds(item, containers, depth + 1) for item in _inside(value))


def _held_by(value: object, candidates: list) -> list:
    """The candidate shapes (each (its id, containers, leaves)) one of whose
    containers `value` holds (_holds), by id."""
    return [ident for ident, containers, _leaves in candidates if _holds(value, containers)]


def _slot(value: object) -> list | None:
    """What stands for a value a leaf or its counterpart can be (_shape_marks:
    text, a number, None, or a dict, list or tuple), to tell whether two
    calls held the same one in a parameter: its kind and a digest of its
    repr. None for any other value, and for one whose repr is too long to
    take."""
    if value is not None and not isinstance(value, (str, bytes, int, float, dict, list, tuple)):
        return None
    try:
        shown = repr(value)
    except Exception:  # noqa: BLE001 - a value whose repr fails stands for nothing
        return None
    if len(shown) > 100_000:
        return None
    return [type(value).__name__, hashlib.sha256(shown.encode("utf-8", "backslashreplace")).hexdigest()[:20]]


def _parts(value: object, depth: int = 0) -> frozenset:
    """Each dict and list that holds something in `value` (itself, and what
    it holds: _inside), by what it says (_shape_id). Text that is JSON is
    read as what it says."""
    if isinstance(value, str):
        if value[:64].lstrip()[:1] not in ("[", "{") or len(value) > 1_000_000:
            return frozenset()
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return frozenset()
    found = {_shape_id(value)} if isinstance(value, (dict, list)) and value else set()
    if depth < 8:
        found.update(*(_parts(item, depth + 1) for item in _inside(value)))
    return frozenset(found)


def _trace_sweep(spec: dict) -> dict:
    """Run one test with every reader in spec["readers"] watched (sys.monitoring):
    each call's outcome, what it returned (as _REFUSED_BY reads it), the
    subtests it ran in, whether it was handed an answer a traced shape maker
    (_TRACED_MAKERS) made for one of those subtests, and, for a text reader,
    the answers its command runner gave it (its `result`'s stdout, when that
    command succeeded, and that of a text reader it called). Runs in its own
    process (check_every_reader_is_swept).

    A reader is handed a shape when one of its arguments holds it (the shape
    or a value inside it, its JSON text included, or what a generator it is
    handed walks), or when what holds it is returned into a frame of the
    code under test (the checkout's own modules, not a test, not
    malformed_answers) that runs inside the reader's call: the reader itself,
    or what it called (a command runner that parses the JSON, a mock's
    answer to it, a file it reads). A value goes up one caller at a time, so
    what a test's own fake makes on the way and drops (json.dumps(shape),
    and then "{}") reaches no reader (review, round 10).

    The value that makes it a shape, a leaf ("" or [] say), handed as an
    argument of its own, is kept apart with the parameter it was handed in
    and the good value it stands in for (`leaves`), and every call keeps
    what each parameter that can hold a leaf held (`slots`): a parameter
    that holds the same where it was handed no shape, a default or a
    constant, is no shape handed, and nor is one that never holds the good
    value on a good call: it is not where the reader reads that value
    (_swept_problems). Each shape is one by what it says (_shape_id). The
    shape reaches the reader, not only the subtest's label.

    Each call keeps what it was made of (`parts`): every container the makers
    made in the test (_parts) that its own arguments hold, or the frames of
    the code under test it was called in, or what is returned into it. It is
    told apart from another call by that, and by the leaves it was handed
    (_swept_problems), never by the subtest it ran in: so the same value the
    code under test takes from each of several answers ({"accessConfigs": []}
    of each interface, [] of each list) is refused once for each answer; and
    one call a test makes in every subtest is refused once, however many
    shapes its values hold or equal, in however many parameters, with
    whatever else beside them (a label, a list of every value so far), and
    whatever the code under test keeps of them (review, round 13)."""
    import contextlib
    import unittest
    import unittest.case

    root = Path(spec["root"]).resolve()
    sys.path.insert(0, str(root / "tools"))
    # Not the code under test: the suites, the shape makers, this file.
    not_under_test = {os.path.realpath(root / spec["suite"]), os.path.realpath(root / "tools/malformed_answers.py"),
                      os.path.realpath(__file__)}
    under_test: dict[object, bool] = {}

    def tested(code) -> bool:
        if code not in under_test:
            path = os.path.realpath(code.co_filename)
            under_test[code] = (path.startswith(str(root) + os.sep) and path not in not_under_test
                                and not os.path.basename(path).startswith("test_"))
        return under_test[code]
    wanted = {}
    for reader in spec["readers"]:
        relative, _, name = reader.partition(":")
        wanted[(os.path.realpath(root / relative), name)] = reader
    makers = {(os.path.realpath(root / "tools/malformed_answers.py"), name) for name in _TRACED_MAKERS}
    calls: dict[str, list[dict]] = {reader: [] for reader in spec["readers"]}
    # label -> the marks (_shape_marks, _payload_marks) of each answer made
    # with that label, by what it says (_shape_id): (id, containers, the
    # leaves, each with its counterpart).
    marks: dict[str, list[tuple[str, list, list]]] = {}
    subtests: list[list[str]] = []
    # (code, reader, record, the candidate shapes of its subtests, its frame)
    running: list[tuple[object, str, dict, list, object]] = []
    roles: dict[object, str | None] = {}
    chosen: dict[tuple, list] = {}
    monitoring = sys.monitoring

    def role(code) -> str | None:
        if code not in roles:
            key = (os.path.realpath(code.co_filename), code.co_qualname)
            roles[code] = wanted.get(key) or ("<maker>" if key in makers else None)
        return roles[code]

    def candidates(values: list[str]) -> list:
        key = (tuple(values), len(marks), sum(len(found) for found in marks.values()))
        if key not in chosen:
            chosen[key] = [found for label, made in marks.items()
                           if any(value.endswith(label) for value in values) for found in made]
        return chosen[key]

    def watched() -> list[tuple[dict, list, object]]:
        return [(record, shapes, frame) for _code, _who, record, shapes, frame in running if shapes]

    def started(code, offset):
        who = role(code)
        if who is None:
            return monitoring.DISABLE
        if who != "<maker>":
            values = [value for level in subtests for value in level]
            shapes = candidates(values)
            frame = sys._getframe(1)
            arguments = dict(frame.f_locals)
            record = {"subtests": values, "answers": [], "traced": bool(shapes), "handed": set(), "leaves": {},
                      "parts": set(),
                      "slots": {name: found for name, value in arguments.items()
                                if (found := _slot(value)) is not None}}
            if shapes:
                around, caller = list(arguments.values()), frame.f_back
                while caller is not None and tested(caller.f_code):
                    around.extend(caller.f_locals.values())
                    caller = caller.f_back
                record["parts"].update(*map(_parts, around))
                for value in arguments.values():
                    record["handed"].update(_held_by(value, shapes))
                for name, value in arguments.items():
                    # Each shape whose leaf it is, with what the good call
                    # holds there instead (None: anything).
                    matched = [[ident, None if counterpart is _NO_COUNTERPART else _slot(counterpart) or []]
                               for ident, _containers, leaves in shapes
                               for leaf, counterpart in leaves if _same(value, leaf)]
                    if matched:
                        record["leaves"][name] = matched
                # What it calls returns hands it values too: watch every
                # return again while it runs.
                monitoring.restart_events()
            running.append((code, who, record, shapes, frame))
        return None

    def finished(code, who: str, outcome: str, value: object, frame) -> None:
        for index in range(len(running) - 1, -1, -1):
            if running[index][0] is code:
                _code, _who, record, _shapes, _frame = running.pop(index)
                break
        else:
            return
        record["outcome"] = outcome
        record["returned"] = sorted(kind for kind, refused in _REFUSED_BY.items()
                                    if outcome == "returned" and refused(value))
        # Only what a command that succeeded printed: an empty answer from
        # one that failed is a failure, which any reader refuses.
        result = frame.f_locals.get("result")
        stdout = getattr(result, "stdout", None)
        if isinstance(stdout, str) and getattr(result, "returncode", None) == 0:
            record["answers"].append(stdout)
        # What a text reader's runner gave it is what the text readers that
        # called it were given too.
        for _code, _who, outer, _shapes, _frame in running:
            outer["answers"].extend(record["answers"])
        calls[who].append(record)

    def take(name: str, frame, made) -> None:
        for label, answer in made:
            containers, leaves, counterparts = (_shape_marks(frame.f_locals.get("good"), answer)
                                                if name == "value_shapes" else _payload_marks(answer))
            marks.setdefault(label, []).append((_shape_id(answer), containers, list(zip(leaves, counterparts))))

    def returned(code, offset, value):
        who = role(code)
        if who == "<maker>":
            take(code.co_name, sys._getframe(1), value)
            return None
        if who is not None:
            finished(code, who, "returned", value, sys._getframe(1))
        # What it returned hands the shape to a reader only if it returns
        # into the code under test, inside that reader's call: a test's own
        # fake that gets it and drops it hands it to no one.
        handing = watched()
        if handing and isinstance(value, (dict, list, tuple, str)):
            into = sys._getframe(1).f_back
            if into is not None and tested(into.f_code):
                inside: set[int] = set()
                while into is not None:
                    inside.add(id(into))
                    into = into.f_back
                for record, shapes, frame in handing:
                    if id(frame) in inside:
                        record["parts"].update(_parts(value))
                        record["handed"].update(_held_by(value, shapes))
        if who is None and not handing:
            return monitoring.DISABLE
        return None

    def unwound(code, offset, exc):
        who = role(code)
        if who is not None and who != "<maker>":
            finished(code, who, "raised", exc, sys._getframe(1))

    original = unittest.case.TestCase.subTest

    @contextlib.contextmanager
    def watched_subtest(self, msg=unittest.case._subtest_msg_sentinel, **params):
        level = [str(value) for value in params.values()]
        if msg is not unittest.case._subtest_msg_sentinel:
            level.append(str(msg))
        subtests.append(level)
        try:
            with original(self, msg, **params):
                yield
        finally:
            subtests.pop()

    unittest.case.TestCase.subTest = watched_subtest
    suite_path = root / spec["suite"]
    import importlib.util
    module_spec = importlib.util.spec_from_file_location(suite_path.stem, suite_path)
    assert module_spec is not None and module_spec.loader is not None
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[suite_path.stem] = module
    events = monitoring.events
    monitoring.use_tool_id(_TRACE_TOOL, "check_every_reader_is_swept")
    monitoring.register_callback(_TRACE_TOOL, events.PY_START, started)
    monitoring.register_callback(_TRACE_TOOL, events.PY_RETURN, returned)
    monitoring.register_callback(_TRACE_TOOL, events.PY_UNWIND, unwound)
    monitoring.set_events(_TRACE_TOOL, events.PY_START | events.PY_RETURN | events.PY_UNWIND)
    try:
        module_spec.loader.exec_module(module)
        test = unittest.defaultTestLoader.loadTestsFromName(spec["test"], module)
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(test)
    finally:
        monitoring.set_events(_TRACE_TOOL, 0)
        monitoring.free_tool_id(_TRACE_TOOL)
    # Of what each call was made of, what the makers made in the whole test.
    made = {_shape_id(container) for found in marks.values() for _ident, containers, _leaves in found
            for container in containers}
    for record in (record for found in calls.values() for record in found):
        record["parts"] = sorted(record["parts"] & made)
        record["handed"] = sorted(record["handed"])
    return {"passed": result.wasSuccessful() and result.testsRun == 1, "calls": calls}


def _refused(record: dict, refusal: str | None) -> bool:
    return record["outcome"] == "raised" or (refusal is not None and refusal in record["returned"])


def _matched(delivered: set) -> int:
    """How many shapes were refused each in a call of its own: the largest
    matching of the calls, each by what it was handed (_swept_problems), to
    the shapes each was handed (Kuhn's augmenting paths). A call handed many
    counts once (review, round 13)."""
    shapes_of: dict[str, list[str]] = {}
    for ident, call in sorted(delivered):
        shapes_of.setdefault(call, []).append(ident)
    owner: dict[str, str] = {}

    def assign(call: str, seen: set) -> bool:
        for ident in shapes_of[call]:
            if ident not in seen:
                seen.add(ident)
                if ident not in owner or assign(owner[ident], seen):
                    owner[ident] = call
                    return True
        return False
    return sum(assign(call, set()) for call in shapes_of)


def _swept_problems(reader: str, kind: str, test: str, trace: dict, refusal: str | None) -> list[str]:
    """What the trace of `test` says is missing for `reader`: that it was
    handed the answers it is swept by and refused them, and read a good one."""
    if not trace["passed"]:
        return [f"{reader}: {test} does not pass"]
    calls = trace["calls"][reader]
    if not calls:
        return [f"{reader}: {test} never calls it"]
    problems = []
    good = [record for record in calls if not _refused(record, refusal)]
    if not good:
        problems.append(f"{reader}: {test} never has it read a good answer")
    if kind == "shapes":
        # The shapes it refused, each by what it says (_shape_id, so a
        # maker run twice adds none): each whose container reached it, and
        # each whose leaf ("" or [] say) it was handed in a parameter that
        # never held that value where it was handed no shape (on a good
        # call, or in a subtest whose shapes it does not make) and that
        # held, on a good call, the good value the leaf stands in for. A
        # parameter that holds the leaf whatever the subtest (a default, a
        # constant: `prefix=""`, `[]`), or that is not where the reader
        # reads that value, was handed nothing by the sweep (review, rounds
        # 10 and 11). At least two, each in a call of its own: one value
        # counts once, whatever shapes it holds or equals and whatever good
        # value it stands in for, and so do all the values of one call
        # (review, rounds 12 and 13).
        good_held = {(name, tuple(held)) for record in calls if not _refused(record, refusal)
                     for name, held in record["slots"].items()}
        apart = good_held | {(name, tuple(held)) for record in calls for name, held in record["slots"].items()
                             if record["traced"] and name not in record["leaves"]}
        # The shapes each call was handed, and the parameters that were
        # handed a leaf of one.
        delivered, leaf_held = [set(record["handed"]) for record in calls], set()
        for record, shapes in zip(calls, delivered):
            for name, matched in record["leaves"].items():
                held = record["slots"].get(name)
                if held is None or (name, tuple(held)) in apart:
                    continue
                as_leaf = {ident for ident, counterpart in matched
                           if counterpart is None or (name, tuple(counterpart)) in good_held}
                shapes.update(as_leaf)
                if as_leaf:
                    leaf_held.add((name, tuple(held)))
        # A call is told apart by everything it was handed that a maker made,
        # whatever the subtest: what it was made of (_trace_sweep), and each
        # leaf in a parameter that some subtest handed it in.
        refusals = set()
        for record, shapes in zip(calls, delivered):
            if _refused(record, refusal):
                leaves = {":".join(held) for name, held in record["slots"].items() if (name, tuple(held)) in leaf_held}
                call = " ".join(sorted({*record["parts"], *leaves}))
                refusals |= {(ident, call) for ident in shapes}
        handed = sum(map(bool, delivered))
        refused = _matched(refusals)
        if refused < 2:
            problems.append(f"{reader}: {test} never has it refuse an answer a value shape maker made "
                            f"and handed it, two at least ({len(calls)} calls, {handed} handed such an "
                            f"answer, {refused} refused)")
    else:
        refused = [record for record in calls if _refused(record, refusal)]
        if not any("" in record["answers"] for record in refused):
            problems.append(f"{reader}: {test} never has it refuse an empty answer")
        if not any(any(text and not text.strip() for text in record["answers"]) for record in refused):
            problems.append(f"{reader}: {test} never has it refuse a blank answer")
    return problems


def check_every_reader_is_swept(root: Path = ROOT, *, swept: dict | None = None, gates: dict | None = None,
                                refusals: dict | None = None) -> list[str]:
    """What keeps a reader from being fed every answer one value away from a
    good one (malformed_answers.SWEPT): a reader missing there, one named
    there that is no reader, a test that is not there, not in the reader's
    gate (so that it runs against every mutant of the reader), or does not
    run the reader on what it is swept by.

    The last is seen, not read from the test's text: each test is run with
    its readers watched (_trace_sweep). A test of the value shapes must hand
    its reader an answer a traced shape maker made for the subtest it runs
    in (_TRACED_MAKERS; the listings' value-rule answers are value_shapes'),
    and have it refuse that answer (raise, or answer as
    malformed_answers.REFUSALS says it refuses): a subtest's label alone is
    not the answer. A test of a text reader must have it refuse an empty
    answer and a blank one from a command runner whose command succeeded.
    Each must also have it read a good answer.
    A reader written in Python inside a shell script runs where no trace
    sees it; its test must be in its gate and make value shapes, and the
    value-rule mutants of its program, run against that gate, show the rest.
    """
    sys.path.insert(0, str(root / "tools"))
    try:
        import malformed_answers
    finally:
        sys.path.remove(str(root / "tools"))
    swept = malformed_answers.SWEPT if swept is None else swept
    refusals = malformed_answers.REFUSALS if refusals is None else refusals
    if gates is None:
        gates = {f"{relative}:{name}": test for relative, test, names in READERS for name in names}
        gates |= {f"{relative}:{name}": test for relative, _opening, _closing, name, test in EMBEDDED_READERS}
    embedded = {f"{relative}:{name}" for relative, _opening, _closing, name, _test in EMBEDDED_READERS}
    problems = [f"{reader}: not in malformed_answers.SWEPT" for reader in sorted(set(gates) - set(swept))]
    problems += [f"{reader}: in malformed_answers.SWEPT, but no reader" for reader in sorted(set(swept) - set(gates))]
    problems += [f"{reader}: in malformed_answers.REFUSALS, but not swept" for reader in sorted(set(refusals) - set(swept))]
    problems += [f"{reader}: refuses by {refusal!r}, which is not a way to refuse"
                 for reader, refusal in sorted(refusals.items()) if refusal not in _REFUSED_BY]
    traced: dict[str, dict[str, str]] = {}
    for reader, (kind, test) in sorted(swept.items()):
        if kind not in ("shapes", "text"):
            problems.append(f"{reader}: {kind!r} is not a way to sweep a reader")
            continue
        suite, _, qualified = test.partition(":")
        class_name, _, method = qualified.partition(".")
        path = root / suite
        tree = ast.parse(path.read_text()) if path.is_file() else ast.Module(body=[], type_ignores=[])
        found = [node for cls in tree.body if isinstance(cls, ast.ClassDef) and cls.name == class_name
                 for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method]
        if len(found) != 1:
            problems.append(f"{reader}: {test} is not a test")
            continue
        if reader in gates and f"{suite}:{class_name}" != gates[reader]:
            problems.append(f"{reader}: {test} is not in its gate, {gates[reader]}")
        if reader in embedded:
            names = {node.id for node in ast.walk(found[0]) if isinstance(node, ast.Name)}
            if kind != "shapes" or not names & _SHAPE_MAKERS:
                problems.append(f"{reader}: {test} makes it no value shapes")
            continue
        traced.setdefault(test, {})[reader] = kind
    for test, readers in sorted(traced.items()):
        suite, _, qualified = test.partition(":")
        with tempfile.TemporaryDirectory(prefix="sweep-trace-") as directory:
            spec_file, out_file = Path(directory) / "spec.json", Path(directory) / "trace.json"
            spec_file.write_text(json.dumps({"root": str(root), "suite": suite, "test": qualified,
                                             "readers": sorted(readers), "out": str(out_file)}))
            scratch = Path(directory) / "tmp"
            scratch.mkdir()
            completed = subprocess.run(  # noqa: S603 - this file, on a test of the checkout
                [sys.executable, str(Path(__file__).resolve()), "--trace-sweep", str(spec_file)],
                cwd=root, capture_output=True, text=True, timeout=900, check=False,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(scratch),
                     "RUNNER_TEMP": str(scratch)})
            if completed.returncode != 0 or not out_file.is_file():
                problems += [f"{reader}: {test} could not be traced ({completed.stderr.strip()[-300:]})"
                             for reader in sorted(readers)]
                continue
            trace = json.loads(out_file.read_text())
        for reader, kind in sorted(readers.items()):
            problems += _swept_problems(reader, kind, test, trace, refusals.get(reader))
    return problems


# What each gate suite hands every environment it makes from nothing
# (check_fresh_environments): the run's watch, and its PYTHONDONTWRITEBYTECODE
# whenever that is set.
WATCH_DEFINITION = ('{key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE") '
                    'if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}')


def check_fresh_environments(root: Path = ROOT, mutations: list | None = None) -> list[str]:
    """The environments a gate's Python suite makes from nothing (a dict
    that names PATH, or one handed to a process as `env`; not one that
    updates another, os.environ.copy() say) without the mutation run's
    watch in them (`**WATCH`, all of os.environ, or a watch of its own),
    and the interpreters they start isolated from the environment (-I,
    -E): what those start would run unwatched (_WATCH; review, round 12).
    And a WATCH that is not WATCH_DEFINITION: one that leaves out the
    watch, or the run's PYTHONDONTWRITEBYTECODE, so that what it starts
    writes bytecode into the copy or the watch (review, round 13)."""
    suites = sorted({test.partition(":")[0] for *_rest, test in (MUTATIONS if mutations is None else mutations)
                     if test.partition(":")[0].endswith(".py")})
    problems = []
    for suite in suites:
        tree = ast.parse((root / suite).read_text())
        handed = {id(keyword.value) for node in ast.walk(tree) if isinstance(node, ast.Call)
                  for keyword in node.keywords if keyword.arg == "env"}
        updates = {id(argument) for node in ast.walk(tree) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and node.func.attr == "update" for argument in node.args}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            keys = {key.value for key in node.keys if isinstance(key, ast.Constant)}
            if not ("PATH" in keys or id(node) in handed) or id(node) in updates or "BALANCER_MUTANT_WATCH" in keys:
                continue
            spread = [ast.unparse(value) for key, value in zip(node.keys, node.values) if key is None]
            if not any(value in ("WATCH", "os.environ") for value in spread):
                problems.append(f"{suite}:{node.lineno}: an environment made from nothing, without **WATCH")
        for node in tree.body:
            if (isinstance(node, ast.Assign) and [ast.unparse(target) for target in node.targets] == ["WATCH"]
                    and ast.dump(node.value) != ast.dump(ast.parse(WATCH_DEFINITION, mode="eval").body)):
                problems.append(f"{suite}:{node.lineno}: a WATCH that is not WATCH_DEFINITION")
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)) and any(ast.unparse(item) == "sys.executable"
                                                               for item in node.elts):
                if any(isinstance(item, ast.Constant) and item.value in ("-I", "-E") for item in node.elts):
                    problems.append(f"{suite}:{node.lineno}: an interpreter that ignores the environment")
    return problems


def check_mutations_touch_no_cleanup() -> list[str]:
    """The mutations whose anchor or change touches a cleanup (CLEANUP_PATTERN)."""
    return [name for name, _relative, old, new, _test in MUTATIONS
            if CLEANUP_PATTERN.search(old) or CLEANUP_PATTERN.search(new)]


# Every gate of a mutation run runs under this watch (a sitecustomize of the
# run's own, on the path of every process a test starts: the gates forward
# it, check_fresh_environments): each Python exception raised in the copy's
# code, even one the code catches, that says the code cannot run as written
# is written down with where it was raised. A mutant whose test fails on one
# it added never did what it was written to do: it is build-broken, not
# killed (review, round 11: a mutant that called Membership without its
# setting, and one that named a list the function does not have, each
# "killed" only by the error). Where it was raised is the copy's file and
# line (for a `python3 -c` program, or a file a test copied from the copy
# into a temporary folder of its own, where its text is in the copy), so
# that the same error raised elsewhere by the untouched copy does not hide
# it (round 12). Another sitecustomize on the path still runs (a Homebrew
# Python's own). An interpreter without sys.monitoring (before 3.12) is
# watched by sys.settrace.
_WATCH_TOOL = 3
_WATCH = r"""
import json as _json, os as _os, re as _re, sys as _sys


def _watch():
    spec = _os.environ.get("BALANCER_MUTANT_WATCH")
    if not spec:
        return
    spec = _json.loads(spec)
    # What runs between a mutant and the untouched copy is never stale.
    _sys.dont_write_bytecode = True
    top, root, temp, out = spec["top"], spec["root"], spec["temp"], spec["out"]
    calls = _re.compile(spec["calls"])
    attributes = _re.compile(spec["attributes"])
    origins, programs, seen, contents = {}, [], set(), {}

    def found_in_copy(text, named=None):
        # The file of the copy that holds `text` (one named `named` first),
        # and the line before it.
        if not contents:
            for folder in ("tools", ".github"):
                for here, _dirs, files in _os.walk(_os.path.join(top, folder)):
                    for name in files:
                        if name.endswith((".sh", ".bash", ".py", ".yml", ".yaml")):
                            path = _os.path.join(here, name)
                            try:
                                with open(path, encoding="utf-8", errors="replace") as handle:
                                    contents[path] = handle.read()
                            except OSError:
                                pass
        # The code under test before its tests and this checker, whose
        # mutants quote it.
        order = sorted(contents, key=lambda path: (_os.path.basename(path) != named,
                                                  _os.path.basename(path).startswith("test_") or "/tests/" in path
                                                  or _os.path.basename(path) == "check_balancer_mutations.py",
                                                  path))
        for path in order:
            at = contents[path].find(text)
            if at >= 0:
                return _os.path.relpath(path, top), contents[path].count("\n", 0, at)
        return None

    def copied(path):
        # A file a test made from one of the copy's, in its own temporary
        # folder (deploy_mig_command, OldCodeLockoutTests): where its text is.
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            return None
        return found_in_copy(text, _os.path.basename(path)) if text.strip() else None

    def program():
        # A `python3 -c` program: where its text is in the copy; or, run
        # from inside the copy, the program itself.
        if not programs:
            argv = list(getattr(_sys, "orig_argv", ()))
            text = argv[argv.index("-c") + 1] if "-c" in argv[:-1] else ""
            place = found_in_copy(text) if text.strip() else None
            if place is None and _os.path.join(_os.path.realpath(_os.getcwd()), "").startswith(top):
                place = ("<string>", 0)
            programs.append(place)
        return programs[0]

    def origin(code):
        if code not in origins:
            name = code.co_filename
            if name == "<string>":
                origins[code] = program()
            elif name.startswith("<") or not _os.path.isabs(name):
                origins[code] = None
            else:
                path = _os.path.realpath(name)
                origins[code] = ((_os.path.relpath(path, top), 0) if path.startswith(root)
                                 else copied(path) if path.startswith(temp) else None)
        return origins[code]

    def record(code, line, exc, raised_from):
        try:
            text = str(exc)
        except Exception:
            return
        if not (isinstance(exc, (NameError, ImportError))
                or (isinstance(exc, TypeError) and calls.search(text))
                or (isinstance(exc, AttributeError) and attributes.search(text))):
            return
        place = origin(code)
        if place is None:
            return
        # Once, where it was raised: not again in each caller it reaches.
        while raised_from is not None:
            if origin(raised_from.tb_frame.f_code) is not None:
                return
            raised_from = raised_from.tb_next
        site = {"file": place[0], "line": place[1] + (line or 0), "kind": type(exc).__name__,
                "text": text.replace("\n", " ")[:300]}
        key = (site["file"], site["line"], site["kind"], site["text"])
        if key in seen:
            return
        seen.add(key)
        try:
            with open(out, "a", encoding="utf-8") as handle:
                handle.write(_json.dumps(site, sort_keys=True) + "\n")
        except OSError:
            pass

    monitoring = getattr(_sys, "monitoring", None)
    if monitoring is not None and not spec.get("settrace"):
        tool = spec["tool"]
        try:
            monitoring.use_tool_id(tool, "balancer mutation watch")
        except ValueError:
            return

        def raised(code, offset, exc):
            line = None
            for start, end, number in code.co_lines():
                if start <= offset < end:
                    line = number
            trace = exc.__traceback__
            record(code, line, exc, trace.tb_next if trace is not None else None)

        monitoring.register_callback(tool, monitoring.events.RAISE, raised)
        monitoring.set_events(tool, monitoring.events.RAISE)
        return

    def local(frame, event, arg):
        if event == "exception":
            record(frame.f_code, frame.f_lineno, arg[1], arg[2].tb_next if arg[2] is not None else None)
        return local

    def called(frame, event, arg):
        if origin(frame.f_code) is None:
            return None
        frame.f_trace_lines = False
        return local

    import threading
    _sys.settrace(called)
    threading.settrace(called)


def _next_sitecustomize():
    # The sitecustomize this one stands in front of, if there is one.
    import importlib.machinery, importlib.util
    here = _os.path.dirname(_os.path.realpath(__file__))
    rest = [entry for entry in _sys.path if _os.path.realpath(entry or _os.curdir) != here]
    found = importlib.machinery.PathFinder.find_spec("sitecustomize", rest)
    if found is not None and found.loader is not None:
        # It is the sitecustomize from here on: `import sitecustomize` gets
        # it, as it would with no watch in front of it.
        module = importlib.util.module_from_spec(found)
        _sys.modules["sitecustomize"] = module
        found.loader.exec_module(module)


_watch()
_next_sitecustomize()
del _watch, _next_sitecustomize
"""
# A TypeError of a call that does not fit its function (a def's, or a
# builtin's: len(), len(1, 2), isinstance(1), {}.get(), object(1),
# str.join(), map(), type(), enumerate(x=1)), and an AttributeError of a
# name a module or class does not have. Every message this interpreter
# gives for a call its signature refuses, of every builtin and every
# method of the builtin types, is one of these
# (test_check_balancer_mutations), and none it gives for a value of the
# wrong kind is (review, rounds 12 to 14).
_UNFIT_CALL = "|".join((
    r"missing \d+ required (?:positional|keyword-only) arguments?",
    r"takes (?:from \d+ to )?\d+ positional arguments? but \d+ (?:was|were) given",
    r"got an unexpected keyword argument",
    r"got multiple values for argument",
    r"positional-only arguments? passed as keyword",
    r"takes (?:no|exactly (?:one|\d+)|at (?:least|most) \d+) (?:positional |keyword )?arguments? \(\d+ given\)",
    r"argument for \S+ given by name \([^)]+\) and position \(\d+\)",
    r"takes no (?:positional |keyword )?arguments",
    r"takes \d+ or \d+ arguments",
    r"expected (?:at (?:least|most) )?\d+ arguments?, got \d+",
    r"missing required argument",
    r"unbound method \S+ needs an argument",
    r"must have at least (?:one|two|\d+) arguments?",
    r"is an invalid keyword argument for",
))
_NO_SUCH_ATTRIBUTE = r"^(?:module|type object) '[^']+' has no attribute "
# What a shell prints for a script that cannot run as written.
_SHELL_UNRUNNABLE = re.compile(r"command not found|bad substitution|unbound variable")


def _unittest_counts(output: str) -> dict[str, int]:
    """unittest's failures and errors, from its last summary line."""
    found = re.findall(r"^FAILED \(([^)]*)\)$", output, flags=re.MULTILINE)
    counts = {"failures": 0, "errors": 0}
    for part in (found[-1].split(", ") if found else []):
        key, _, value = part.partition("=")
        if key in counts and value.isdigit():
            counts[key] = int(value)
    return counts


def _errors_raised(output: str) -> list[str]:
    """The kind of exception each of unittest's ERROR reports ends on."""
    kinds: set[str] = set()
    lines = output.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("ERROR: "):
            continue
        last = None
        for later in lines[index + 1:]:
            if later.startswith(("=" * 70, "-" * 70)) and last is not None:
                break
            match = re.match(r"^([A-Za-z_][\w.]*)(?::|$)", later)
            if match and not later.startswith(("Traceback", "ERROR", "FAIL")):
                last = match.group(1)
        if last:
            kinds.add(last.rsplit(".", 1)[-1])
    return sorted(kinds)


def _shell_unrunnable(output: str) -> set[str]:
    return {re.sub(r"\bline \d+\b", "line N", line.strip()) for line in output.splitlines()
            if _SHELL_UNRUNNABLE.search(line)}


def _watched(seen: Path) -> list[dict]:
    """What the watch wrote down, once each, in order."""
    lines = seen.read_text(encoding="utf-8").splitlines() if seen.exists() else []
    sites = {json.dumps(json.loads(line), sort_keys=True) for line in lines if line.strip()}
    return [json.loads(site) for site in sorted(sites)]


def run_gate(copy: Path, test: str, scratch: dict[str, Path], watch: Path) -> dict:
    """Run one test on `copy` under the watch (_WATCH, in `watch`): its result
    ("survived", "red" or "build-broken"), how a Python suite failed (its
    unittest failures and errors, and the kinds of the errors), what the
    watch saw raised, and the shell lines of a script that cannot run."""
    suite, _, case = test.partition(":")
    cwd = copy
    if suite == "go":
        package, _, name = case.partition(":")
        command = ["go", "test", "-count=1", "-tags", "cloud_gcp,llm_multi", "-run", f"^{name}$", package]
        cwd = copy / "enclave-go"
    elif suite.endswith(".sh"):
        command = ["/bin/bash", suite]
    else:
        command = [sys.executable, suite, *([case] if case else [])]
    watch.mkdir(exist_ok=True)
    (watch / "sitecustomize.py").write_text(_WATCH)
    # No bytecode another run left (one that ran without the watch, which
    # writes none) stands in for the code as it is now.
    for folder in ("tools", ".github"):
        for cache in sorted((copy / folder).rglob("__pycache__"), reverse=True):
            if cache.is_dir() and not cache.is_symlink() and copy.resolve() in cache.resolve().parents:
                shutil.rmtree(cache)
    seen = watch / "raised.jsonl"
    seen.unlink(missing_ok=True)
    spec = {"top": os.path.realpath(copy) + os.sep, "root": os.path.realpath(copy / "tools") + os.sep,
            "temp": os.path.realpath(scratch["TMPDIR"]) + os.sep, "out": str(seen), "tool": _WATCH_TOOL,
            "calls": _UNFIT_CALL, "attributes": _NO_SUCH_ATTRIBUTE}
    path = os.pathsep.join(part for part in (str(watch), os.environ.get("PYTHONPATH", "")) if part)
    details: dict = {"result": "build-broken", "failures": 0, "errors": 0, "raised": [], "watched": [],
                     "shell": []}
    try:
        completed = subprocess.run(  # noqa: S603 - fixed test command on the copy
            command, cwd=cwd,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": path,
                 "BALANCER_MUTANT_WATCH": json.dumps(spec),
                 **{key: str(value) for key, value in scratch.items()}},
            capture_output=True, text=True, timeout=600, check=False,
        )
    except subprocess.TimeoutExpired:
        return details
    output = completed.stdout + completed.stderr
    details.update(_unittest_counts(output))
    details["raised"] = _errors_raised(output)
    details["watched"] = _watched(seen)
    details["shell"] = sorted(_shell_unrunnable(output))
    if any(kind in output for kind in ("SyntaxError", "ImportError", "ModuleNotFoundError", "IndentationError")):
        return details
    if suite == "go" and ("[build failed]" in output or "[setup failed]" in output):
        return details
    if suite == "go" and completed.returncode == 0 and "no tests to run" in output:
        return details
    details["result"] = "survived" if completed.returncode == 0 else "red"
    return details


def _lines(text: str) -> list[str]:
    """The lines of `text`, each without its newline."""
    return text.split("\n")[:-1] if text.endswith("\n") else text.split("\n") if text else []


def change_of(original: str, old: str, new: str, relative: str) -> dict:
    """Where a mutant changes its file, line by line. The block is the lines
    from the one the change starts on to the one it ends on, whole: `first`
    is its first line, `old` and `new` how many lines it is in the file and
    in the mutant. A line of the block the change leaves as it was (one of
    an anchor's lines around what it changes) is the line it was (`kept`,
    by its place in the block); a line it changed stands in for the lines
    of the file its own hunk replaced (`was`): in a hunk that writes as many
    lines as it replaces, the one in the same place; in one that does not,
    each line it replaced; for a line it only adds, none. A line after the
    block is the line it was, moved by the lines the change adds or takes
    away (review, round 13)."""
    start = original.index(old)
    end = start + len(old)
    begin = original.rfind("\n", 0, start) + 1
    stop = end if old.endswith("\n") else (original.find("\n", end) + 1 or len(original))
    # A change that leaves its last line open joins the next line to it.
    if (original[begin:start] + new).rpartition("\n")[2] and stop == end and stop < len(original):
        stop = original.find("\n", stop) + 1 or len(original)
    before = _lines(original[begin:stop])
    after = _lines(original[begin:start] + new + original[end:stop])
    kept: dict[int, int] = {}
    was: dict[int, list[int]] = {}
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        for j in range(j1, j2):
            if tag == "equal":
                kept[j] = i1 + j - j1
            elif tag == "replace" and i2 - i1 == j2 - j1:
                was[j] = [i1 + j - j1]
            else:
                was[j] = list(range(i1, i2))
    return {"file": relative, "first": original.count("\n", 0, begin) + 1, "old": len(before), "new": len(after),
            "kept": kept, "was": was}


def _added(mutant: list[dict], baseline: list[dict], change: dict | None) -> list[dict]:
    """What the watch wrote down for a mutant where the untouched copy raised
    no such error: the same error, in the same file, at the line the
    mutant's line is in the file (change_of): a line the change left as it
    was at its own line, each by itself; a line it changed at the lines it
    stands in for, and nowhere else (review, rounds 12 and 13)."""
    held = {(site["file"], site["line"], site["kind"], site["text"]) for site in baseline}
    added = []
    for site in mutant:
        line = site["line"]
        if change is not None and site["file"] == change["file"] and line >= change["first"]:
            place = line - change["first"]
            if place in change["was"]:
                if not any((site["file"], change["first"] + was, site["kind"], site["text"]) in held
                           for was in change["was"][place]):
                    added.append(site)
                continue
            line = change["first"] + change["kept"][place] if place in change["kept"] \
                else line - (change["new"] - change["old"])
        if (site["file"], line, site["kind"], site["text"]) not in held:
            added.append(site)
    return added


def judged(mutant: dict, baseline: dict, change: dict | None = None) -> dict:
    """A mutant's run against its test's run on the untouched copy: one that
    raised what says its code cannot run (run_gate) where the test did not
    (_added; `change`, change_of, says which lines the mutant moved) is
    build-broken whatever its test said; and how a kill failed."""
    unrunnable = sorted({f"{site['kind']}: {site['text']} ({site['file']}:{site['line']})"
                         for site in _added(mutant["watched"], baseline["watched"], change)}
                        | (set(mutant["shell"]) - set(baseline["shell"])))
    result = "build-broken" if unrunnable and mutant["result"] != "build-broken" else mutant["result"]
    how = None
    if result == "red":
        failures, errors = mutant["failures"], mutant["errors"]
        how = ("an assertion" if failures and not errors else "an error" if errors and not failures
               else "both" if failures else "its exit status")
    return {"result": result, "how": how, "raised": mutant["raised"], "unrunnable": unrunnable}


def main(names: set[str]) -> int:
    touching = check_mutations_touch_no_cleanup()
    if touching:
        print(f"refused: these mutations touch a cleanup: {touching}", file=sys.stderr)
        return 2
    unwatched = check_fresh_environments()
    if unwatched:
        print("refused: what these start would run without the watch:", *unwatched, sep="\n  ", file=sys.stderr)
        return 2
    unswept = check_every_reader_is_swept()
    if unswept:
        print("refused: these readers are not swept by the value shapes:", *unswept, sep="\n  ", file=sys.stderr)
        return 2
    results = []
    with tempfile.TemporaryDirectory(prefix="balancer-mutations-") as directory:
        copy = Path(directory) / "repo"
        copy.mkdir()
        # Every test runs with its temporary folders inside this one, never
        # the caller's.
        scratch = {"TMPDIR": Path(directory) / "tmp", "RUNNER_TEMP": Path(directory) / "runner-temp"}
        for folder in scratch.values():
            folder.mkdir()
        shutil.copytree(ROOT / "tools", copy / "tools", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / ".github", copy / ".github")
        # The trust page tests read the published page; the readiness answer
        # is the gateway's own Go code, tested in place.
        shutil.copytree(ROOT / "trust-page", copy / "trust-page")
        shutil.copytree(ROOT / "enclave-go", copy / "enclave-go",
                        ignore=shutil.ignore_patterns("node_modules", "target"))
        watch = Path(directory) / "watch"
        baselines: dict[str, dict] = {}

        def run(test: str) -> dict:
            return run_gate(copy, test, scratch, watch)

        for name, relative, old, new, test in MUTATIONS:
            if names and name not in names:
                continue
            path = copy / relative
            original = path.read_text()
            assert original.count(old) == 1, f"{name}: anchor found {original.count(old)} times"
            if test not in baselines:
                baselines[test] = run(test)
                assert baselines[test]["result"] == "survived", f"baseline failed: {name} ({test})"
            try:
                path.write_text(original.replace(old, new))
                if path.suffix == ".py":
                    compile(path.read_text(), str(path), "exec")
                elif path.suffix == ".sh":
                    subprocess.run(["/bin/bash", "-n", str(path)], check=True, capture_output=True)
                verdict = judged(run(test), baselines[test], change_of(original, old, new, relative))
            except (SyntaxError, subprocess.CalledProcessError):
                verdict = {"result": "build-broken", "how": None, "raised": [], "unrunnable": ["does not compile"]}
            finally:
                path.write_text(original)
            results.append({"mutation": name, **verdict, "gate": test})
            print(json.dumps(results[-1]), flush=True)
        for test in sorted(baselines):
            assert run(test)["result"] == "survived", f"restore failed: {test}"
    killed = sum(r["result"] == "red" for r in results)
    print(f"{killed}/{len(results)} mutants killed")
    hows: dict[str, int] = {}
    for result in results:
        if result["result"] == "red":
            hows[result["how"]] = hows.get(result["how"], 0) + 1
    print("killed on " + ", ".join(f"{how}: {count}" for how, count in sorted(hows.items())))
    for result in results:
        if result["result"] != "red":
            print(f"NOT KILLED ({result['result']}): {result['mutation']} {result['unrunnable']}")
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--trace-sweep"]:
        _spec = json.loads(Path(sys.argv[2]).read_text())
        Path(_spec["out"]).write_text(json.dumps(_trace_sweep(_spec)))
        raise SystemExit(0)
    raise SystemExit(main(set(sys.argv[1:])))
