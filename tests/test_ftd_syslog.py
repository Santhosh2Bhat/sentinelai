import asyncio
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import httpx

from sentinelai.api import app
from sentinelai.records import MAX_BYTES, MAX_RECORDS, ExportTooLarge, InputError, parse_log
from sentinelai.triage import ConnectionReason, ConnectionResult, SnortResult, investigate


PROJECT = Path(__file__).resolve().parents[1]
FORMAT = "ftd-syslog"
DEVICE = "11111111-1111-4111-8111-111111111111"
SID = 1_000_001
COUNTER = 18_446_744_073_709_551_615
FIRST_PACKET = "2026-12-03T10:00:59Z"
EVENT_TIME = "2026-12-03T15:31:02+05:30"
SIGNATURE = 'Synthetic "TLS" example, SID: 77, InlineResult: Block'
WINDOW = {"start": "2026-12-03T10:01:01Z", "end": "2026-12-03T10:05:00Z"}


def identity(*, device=DEVICE, instance=0, first_packet=FIRST_PACKET, counter=COUNTER):
    return (f"DeviceUUID: {device}, InstanceID: {instance}, "
            f"FirstPacketSecond: {first_packet}, ConnectionID: {counter}")


def line(event_id, fields, timestamp=EVENT_TIME):
    return f"<165>{timestamp} ftd-lab %FTD-6-{event_id}: {fields}"


INTRUSION = line(
    430001,
    identity() + f", SID: {SID}, Message: {json.dumps(SIGNATURE)}, InlineResult: Would block"
    ", SrcIP: 192.0.2.7, DstIP: 2001:db8::15, SrcPort: 0, DstPort: 443, Protocol: tcp",
)
START = line(430002, identity() + ", AccessControlRuleAction: Allow", "2026-12-03T10:01:00Z")
END = line(
    430003,
    identity(first_packet="2026-12-03T15:30:59+05:30")
    + ", AccessControlRuleAction: Allow, AccessControlRuleReason: Default Action",
    "2026-12-03T10:06:08Z",
)
EXPORT = "\ufeff\r\n" + INTRUSION + "\r\n\r\n" + START + "\r\n" + END + "\r\n"


class FtdSyslogImportTests(unittest.TestCase):
    def test_maps_supported_events_and_correlates_using_all_four_identity_fields(self):
        neighbors = (
            identity(device="22222222-2222-4222-8222-222222222222"),
            identity(instance=1),
            identity(first_packet="2026-12-03T10:00:58Z"),
            identity(counter=COUNTER - 1),
        )
        export = EXPORT + "\n".join(line(430003, nearby + ", AccessControlRuleAction: Block") for nearby in neighbors)
        records = parse_log(export.encode(), input_format=FORMAT)
        alert, start, end = records[:3]

        self.assertEqual([(item.id, item.location, item.record.event_type) for item in records[:3]], [
            ("r001", "line 2", "intrusion"), ("r002", "line 4", "connection_start"), ("r003", "line 5", "connection_end"),
        ])
        self.assertEqual((alert.record.device_uuid, alert.record.connection_instance_id, alert.record.connection_counter),
                         (DEVICE, 0, COUNTER))
        self.assertEqual(alert.record.timestamp, datetime(2026, 12, 3, 10, 1, 2, tzinfo=UTC))
        self.assertEqual(alert.record.first_packet_time, datetime(2026, 12, 3, 10, 0, 59, tzinfo=UTC))
        self.assertEqual(alert.record.signature, SIGNATURE)
        self.assertEqual((alert.record.sid, alert.record.inline_result), (SID, "Would block"))
        self.assertEqual((str(alert.record.source_ip), str(alert.record.destination_ip)), ("192.0.2.7", "2001:db8::15"))
        self.assertEqual((alert.record.source_port, alert.record.destination_port, alert.record.protocol), (0, 443, "tcp"))
        self.assertEqual((start.record.action, end.record.action, end.record.reason), ("Allow", "Allow", "Default Action"))

        triage = investigate(records, "r001")

        self.assertEqual(triage.snort_result, SnortResult.WOULD_BLOCK)
        self.assertEqual(triage.connection.outcome, ConnectionResult.ALLOWED)
        self.assertEqual(triage.connection.evidence_ids, ("r003",))
        self.assertEqual([record.id for record in triage.related], ["r002", "r003"])

    def test_omitted_and_legacy_values_remain_unknown(self):
        intrusion = line(430001, identity() + f", SID: {SID}, InlineResult: Dropped")
        end_without_action = line(430003, identity())
        records = parse_log(f"{intrusion}\n{end_without_action}".encode(), input_format=FORMAT)
        triage = investigate(records, "r001")

        self.assertEqual(records[0].record.inline_result, "Dropped")
        self.assertIsNone(records[0].record.source_ip)
        self.assertIsNone(records[1].record.action)
        self.assertEqual(triage.snort_result, SnortResult.UNKNOWN)
        self.assertEqual(triage.connection.outcome, ConnectionResult.UNKNOWN)
        self.assertEqual(triage.connection.reason, ConnectionReason.MISSING_OR_UNSUPPORTED_ACTION)

        no_first_packet = line(430001, f"DeviceUUID: {DEVICE}, InstanceID: 0, ConnectionID: {COUNTER}, SID: {SID}")
        records = parse_log(f"{no_first_packet}\n{END}".encode(), input_format=FORMAT)
        self.assertIsNone(records[0].record.first_packet_time)
        self.assertIsNone(records[0].record.inline_result)
        self.assertEqual(investigate(records, "r001").connection.reason, ConnectionReason.MISSING_IDENTITY)

    def test_rejects_unsupported_or_untrustworthy_records_without_echoing_values(self):
        marker = "private-synthetic-syslog-value"
        examples = (
            ("duplicate", line(430001, f"SID: {SID}, SID: {marker}")),
            ("unfinished quote", line(430001, f'Message: "{marker}')),
            ("unsupported event", line(430004, f"Message: {marker}")),
            ("missing header zone", line(430001, identity() + f", Message: {marker}", "2026-12-03T10:01:02")),
            ("legacy clock", line(430001, identity() + f", Message: {marker}", "Dec 3 10:01:02")),
            ("multiple header clocks", line(430001, f"Message: {marker}", f"{EVENT_TIME} collector {FIRST_PACKET}")),
            ("missing first packet zone", line(430001, identity(first_packet=FIRST_PACKET[:-1]) + f", Message: {marker}")),
            ("counter overflow", line(430001, identity(counter=COUNTER + 1) + f", Message: {marker}")),
        )
        for reason, invalid in examples:
            with self.subTest(reason=reason):
                with self.assertRaises(InputError) as caught:
                    parse_log(f"\n{invalid}".encode(), input_format=FORMAT)
                self.assertIn("line 2", str(caught.exception))
                self.assertNotIn(marker, str(caught.exception))

    def test_preserves_import_byte_and_record_limits(self):
        self.assertEqual(len(parse_log((INTRUSION + "\n").encode() * MAX_RECORDS, input_format=FORMAT)), MAX_RECORDS)
        with self.assertRaises(InputError):
            parse_log((INTRUSION + "\n").encode() * (MAX_RECORDS + 1), input_format=FORMAT)
        with self.assertRaises(ExportTooLarge):
            parse_log(b"x" * (MAX_BYTES + 1), input_format=FORMAT)


class FtdSyslogIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_cli_and_api_match_for_explicit_syslog_without_changing_default_parser(self):
        checklist_path = PROJECT / "examples/policy-checklist.json"
        payload = {
            "checklist": json.loads(checklist_path.read_bytes()), "export": EXPORT, "window": WINDOW,
            "input_format": FORMAT,
        }
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/v1/checklist-runs?include_evidence=true", json=payload)
            selectors = await client.post("/v1/checklist-selectors", json={"export": EXPORT, "input_format": FORMAT})
            unchanged_default = await client.post(
                "/v1/checklist-runs", json={key: value for key, value in payload.items() if key != "input_format"},
            )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(selectors.status_code, 200, selectors.text)
        self.assertEqual(selectors.json()["selectors"], [{"device_uuid": DEVICE, "sid": str(SID), "signature": SIGNATURE}])
        self.assertEqual(unchanged_default.status_code, 422)

        with tempfile.TemporaryDirectory() as directory:
            export = Path(directory) / "firewall.log"
            export.write_bytes(EXPORT.encode())
            cli = await asyncio.to_thread(
                subprocess.run,
                [sys.executable, "-B", "-m", "sentinelai", "checklist", "--checklist", str(checklist_path),
                 "--file", str(export), "--input-format", FORMAT, "--start", WINDOW["start"], "--end", WINDOW["end"],
                 "--json"],
                cwd=PROJECT, capture_output=True, text=True, timeout=10,
            )
        self.assertEqual(cli.returncode, 1, cli.stderr)
        data = response.json()
        self.assertEqual(data["report"], json.loads(cli.stdout))
        branch = data["report"]["cases"][0]
        self.assertEqual(branch["status"], "mismatch")
        self.assertEqual(branch["evidence"], [{"id": "r001", "location": "line 2"}, {"id": "r003", "location": "line 5"}])
        self.assertEqual(set(data["source_records"]), {"r001", "r003"})
        self.assertEqual(json.loads(data["source_records"]["r001"])["signature"], SIGNATURE)
