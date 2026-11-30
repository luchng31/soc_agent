"""WAF adapter tests: mapping, entities, dedup, severity, enums, rejection."""

from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from adapters.waf import (
    AdapterError,
    alert_id_for,
    dedup_key_for,
    event_to_alert,
    extract_entities,
    load_alerts,
    main,
    normalize_timestamp,
    severity_for,
    validate_alert_contract,
    write_alerts,
)
from app_bare.evidence import SOURCE_GROUP_BY_TYPE
from app_bare.server import (
    ENTITY_ROLES,
    ENTITY_TYPES,
    SEVERITIES,
    SOURCE_TYPES,
    TAINTS,
)

BASE_DIR = Path(__file__).resolve().parents[1]
SAMPLE = BASE_DIR / "adapters" / "fixtures" / "waf_sample.jsonl"
BAD = BASE_DIR / "adapters" / "fixtures" / "waf_bad.jsonl"


def make_alert(**overrides):
    event = {
        "timestamp": "2026-11-05T01:00:00Z",
        "client_ip": "203.0.113.9",
        "method": "GET",
        "uri": "/login?next=/admin",
        "status": 200,
        "rule": "sqli_union_select",
        "action": "block",
        "host": "portal.example.test",
        "user": "alice",
    }
    event.update(overrides)
    return event_to_alert(event, line_number=1, input_name="sample.jsonl")


class WafFieldMappingTest(unittest.TestCase):
    def test_alias_fields_map_into_frozen_alert_contract(self) -> None:
        event = {
            "ts": "2026-11-05T01:01:00Z",
            "remote_addr": "203.0.113.9",
            "method": "GET",
            "url": "/search?q=%3Cscript%3E",
            "status_code": 200,
            "rule_id": "xss_reflected",
            "rule_msg": "XSS reflected script detected",
            "action": "monitor",
            "host": "portal.example.test",
            "user": "bob",
        }
        alert = event_to_alert(event, line_number=7, input_name="waf.log")
        self.assertEqual(alert["source"], "waf")
        self.assertEqual(alert["source_type"], "waf")
        self.assertEqual(alert["rule_id"], "xss_reflected")
        self.assertEqual(alert["observed_at"], "2026-11-05T01:01:00.000Z")
        self.assertEqual(alert["raw_ref"], "waflog://waf.log#7")
        self.assertEqual(alert["labels"], {"sensor": "waf", "action": "monitor"})
        self.assertEqual(alert["taint"], "trusted")
        self.assertIn("GET", alert["title"])
        self.assertIn("/search?q=%3Cscript%3E", alert["title"])
        self.assertEqual(alert["description"], "/search?q=<script> -> HTTP 200")
        self.assertEqual(alert["severity"], "medium")

    def test_minimal_event_defaults_to_allow_no_rule_and_low(self) -> None:
        alert = make_alert(rule=None, action=None, status=None, host=None, user=None)
        self.assertEqual(alert["rule_id"], "no_rule")
        self.assertEqual(alert["severity"], "low")
        self.assertEqual(alert["labels"]["action"], "allow")
        self.assertEqual(alert["description"], "/login?next=/admin -> HTTP unknown")
        self.assertIn("no rule", alert["title"])

    def test_raw_ref_source_and_taint_overrides(self) -> None:
        event = {
            "observed_at": "2026-11-05T01:00:00Z",
            "src_ip": "203.0.113.9",
            "path": "/x",
        }
        alert = event_to_alert(
            event,
            line_number=3,
            input_name="ignored.jsonl",
            source="waf-prod",
            taint="untrusted",
            raw_ref_base="s3://logs/waf",
        )
        self.assertEqual(alert["source"], "waf-prod")
        self.assertEqual(alert["taint"], "untrusted")
        self.assertEqual(alert["raw_ref"], "s3://logs/waf#3")


class WafTimestampTest(unittest.TestCase):
    def test_epoch_seconds_and_milliseconds_agree(self) -> None:
        self.assertEqual(
            normalize_timestamp(1793840460), "2026-11-05T01:01:00.000Z"
        )
        self.assertEqual(
            normalize_timestamp(1793840460000), "2026-11-05T01:01:00.000Z"
        )

    def test_offset_and_naive_iso_normalize_to_utc_z(self) -> None:
        self.assertEqual(
            normalize_timestamp("2026-11-05T03:01:00+02:00"),
            "2026-11-05T01:01:00.000Z",
        )
        self.assertEqual(
            normalize_timestamp("2026-11-05T01:01:00"),
            "2026-11-05T01:01:00.000Z",
        )

    def test_invalid_timestamp_is_rejected(self) -> None:
        with self.assertRaises(AdapterError):
            normalize_timestamp("not-a-time")


class WafEntityTest(unittest.TestCase):
    def test_entities_are_ip_host_user_in_that_order(self) -> None:
        event = {
            "src_ip": "203.0.113.9",
            "host": "portal.example.test",
            "user": "alice",
        }
        entities = extract_entities(event, "203.0.113.9")
        self.assertEqual(
            entities,
            [
                {"type": "ip", "value": "203.0.113.9", "role": "source"},
                {"type": "host", "value": "portal.example.test", "role": "target"},
                {"type": "user", "value": "alice", "role": "actor"},
            ],
        )

    def test_ip_literal_host_is_not_emitted_as_host_entity(self) -> None:
        for host in ("203.0.113.9", "203.0.113.9:8443", "[2001:db8::1]"):
            with self.subTest(host=host):
                entities = extract_entities(
                    {"src_ip": "203.0.113.9", "host": host}, "203.0.113.9"
                )
                self.assertEqual([item["type"] for item in entities], ["ip"])

    def test_blank_host_and_user_are_omitted(self) -> None:
        entities = extract_entities(
            {"src_ip": "203.0.113.9", "host": "", "user": "   "},
            "203.0.113.9",
        )
        self.assertEqual(entities, [{"type": "ip", "value": "203.0.113.9", "role": "source"}])

    def test_every_entity_value_is_non_empty(self) -> None:
        for alert in load_alerts(SAMPLE):
            for entity in alert["entities"]:
                self.assertTrue(entity["value"].strip(), alert["alert_id"])


class WafDedupTest(unittest.TestCase):
    def test_dedup_key_and_alert_id_are_deterministic(self) -> None:
        first = make_alert()
        second = make_alert()
        self.assertEqual(first["dedup_key"], second["dedup_key"])
        self.assertEqual(first["alert_id"], second["alert_id"])

    def test_dedup_key_shape_and_method_path_sensitivity(self) -> None:
        alert = make_alert()
        prefix = "waf:sqli_union_select:203.0.113.9:2026-11-05T01:00:00.000Z:"
        self.assertTrue(alert["dedup_key"].startswith(prefix))
        self.assertEqual(len(alert["dedup_key"]), len(prefix) + 8)
        changed = make_alert(method="POST")
        self.assertNotEqual(alert["dedup_key"], changed["dedup_key"])
        self.assertEqual(
            alert["alert_id"],
            alert_id_for(
                dedup_key_for(
                    "sqli_union_select",
                    "203.0.113.9",
                    "2026-11-05T01:00:00.000Z",
                    "GET",
                    "/login?next=/admin",
                )
            ),
        )

    def test_fixture_dedup_proof_duplicate_lines_share_a_key(self) -> None:
        alerts = load_alerts(SAMPLE)
        self.assertEqual(len(alerts), 6)
        self.assertEqual(alerts[0]["dedup_key"], alerts[4]["dedup_key"])
        self.assertEqual(alerts[0]["alert_id"], alerts[4]["alert_id"])
        self.assertEqual(len({alert["dedup_key"] for alert in alerts}), 5)


class WafSeverityTest(unittest.TestCase):
    def test_severity_matrix(self) -> None:
        cases = [
            (("block", 200, ""), "high"),
            (("deny", 403, ""), "high"),
            (("block", 500, ""), "critical"),
            (("deny", 503, ""), "critical"),
            (("monitor", 200, "XSS reflected script detected"), "medium"),
            (("allow", 200, "SQL injection attempt"), "medium"),
            (("monitor", 200, "rate limit exceeded"), "low"),
            (("allow", 503, "upstream timeout"), "low"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(severity_for(*args), expected)

    def test_default_severity_replaces_low_only_for_non_attacks(self) -> None:
        self.assertEqual(
            severity_for("allow", 200, "", default_severity="medium"), "medium"
        )
        self.assertEqual(
            severity_for("block", 200, "", default_severity="low"), "high"
        )
        with self.assertRaises(AdapterError):
            severity_for("allow", 200, "", default_severity="urgent")


class WafEnumContractTest(unittest.TestCase):
    def test_waf_enum_is_declared_everywhere_that_matters(self) -> None:
        self.assertIn("waf", SOURCE_TYPES)
        self.assertEqual(SOURCE_GROUP_BY_TYPE["waf"], "waf")
        self.assertEqual(set(SOURCE_GROUP_BY_TYPE), SOURCE_TYPES)

    def test_every_emitted_value_belongs_to_the_server_enums(self) -> None:
        for alert in load_alerts(SAMPLE):
            self.assertIn(alert["source_type"], SOURCE_TYPES)
            self.assertIn(alert["severity"], SEVERITIES)
            self.assertIn(alert["taint"], TAINTS)
            for entity in alert["entities"]:
                self.assertIn(entity["type"], ENTITY_TYPES)
                self.assertIn(entity["role"], ENTITY_ROLES)

    def test_contract_validator_rejects_tampered_alerts(self) -> None:
        alert = make_alert()
        for field, value in (
            ("source_type", "siem"),
            ("severity", "urgent"),
            ("taint", "unknown"),
        ):
            with self.subTest(field=field):
                tampered = copy.deepcopy(alert)
                tampered[field] = value
                with self.assertRaises(AdapterError):
                    validate_alert_contract(tampered)

        for entity_field, value in (("type", "dns"), ("role", "owner")):
            with self.subTest(entity_field=entity_field):
                tampered = copy.deepcopy(alert)
                tampered["entities"][0][entity_field] = value
                with self.assertRaises(AdapterError):
                    validate_alert_contract(tampered)


class WafMalformedInputTest(unittest.TestCase):
    def test_invalid_json_reports_the_exact_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mixed.jsonl"
            path.write_text(
                json.dumps({"timestamp": "2026-11-05T01:00:00Z", "src_ip": "1.1.1.1"})
                + "\n"
                + "{not json\n",
                encoding="utf-8",
            )
            with self.assertRaises(AdapterError) as caught:
                load_alerts(path)
            message = str(caught.exception)
            self.assertIn("line 2", message)
            self.assertIn("invalid JSON", message)

    def test_missing_src_ip_and_timestamp_name_the_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.jsonl"
            path.write_text(
                json.dumps({"timestamp": "2026-11-05T01:00:00Z"}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(AdapterError) as caught:
                load_alerts(path)
            self.assertIn("line 1", str(caught.exception))
            self.assertIn("src_ip", str(caught.exception))

            path.write_text(
                json.dumps({"src_ip": "203.0.113.9"}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(AdapterError) as caught:
                load_alerts(path)
            self.assertIn("line 1", str(caught.exception))
            self.assertIn("timestamp", str(caught.exception))

    def test_bad_fixture_fails_before_writing_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "never.jsonl"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(["--in", str(BAD), "--out", str(out)])
            self.assertEqual(code, 1)
            self.assertIn("line 1", stderr.getvalue())
            self.assertIn("invalid JSON", stderr.getvalue())
            self.assertFalse(out.exists())

    def test_load_is_all_or_nothing_and_write_is_byte_stable(self) -> None:
        alerts = load_alerts(SAMPLE)
        self.assertEqual(alerts, load_alerts(SAMPLE))
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.jsonl"
            second = Path(tmp) / "b.jsonl"
            write_alerts(first, alerts)
            write_alerts(second, load_alerts(SAMPLE))
            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(len(first.read_text(encoding="utf-8").splitlines()), 6)


if __name__ == "__main__":
    unittest.main()
