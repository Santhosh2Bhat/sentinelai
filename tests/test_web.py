import asyncio
import json
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

import httpx

from sentinelai.api import app
from sentinelai.demo import build_demo


REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "examples"
STYLESHEET = "/assets/dashboard.css"
SCRIPT = "/assets/dashboard.js"
RUN_PATH = "/v1/checklist-runs"
START = "2026-12-03T10:00:00Z"
END = "2026-12-03T10:05:00Z"


class DashboardAssets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stylesheets = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "script":
            self.scripts.append(attributes.get("src"))
        if tag == "link" and "stylesheet" in (attributes.get("rel") or "").lower().split():
            self.stylesheets.append(attributes.get("href"))


class DashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)

    def assert_no_store(self, response):
        directives = response.headers.get("cache-control", "").lower().split(",")
        self.assertIn("no-store", {directive.strip() for directive in directives})

    async def test_dashboard_serves_local_assets_under_restrictive_headers(self):
        response = await self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"].partition(";")[0], "text/html")
        self.assert_no_store(response)
        csp = {}
        for part in response.headers["content-security-policy"].lower().split(";"):
            tokens = part.split()
            if tokens:
                csp.setdefault(tokens[0], tokens[1:])
        for directive, element_directive in (
            ("script-src", "script-src-elem"), ("style-src", "style-src-elem"), ("connect-src", "connect-src"),
        ):
            with self.subTest(directive=directive):
                sources = csp.get(element_directive, csp.get(directive, csp.get("default-src")))
                self.assertEqual(sources, ["'self'"])
        self.assertEqual(csp.get("object-src", csp.get("default-src")), ["'none'"])
        self.assertEqual(csp.get("frame-ancestors"), ["'none'"])

        assets = DashboardAssets()
        assets.feed(response.text)
        self.assertIn(STYLESHEET, assets.stylesheets)
        self.assertIn(SCRIPT, assets.scripts)
        for source in assets.stylesheets + assets.scripts:
            self.assertTrue(source and source.startswith("/") and not source.startswith("//"), source)

        for path, media_types in (
            (STYLESHEET, {"text/css"}),
            (SCRIPT, {"text/javascript", "application/javascript"}),
        ):
            with self.subTest(path=path):
                asset = await self.client.get(path)
                self.assertEqual(asset.status_code, 200)
                self.assertIn(asset.headers["content-type"].partition(";")[0], media_types)
                self.assertTrue(asset.content)

    async def test_branch_rollout_sample_runs_with_citations(self):
        sample = await self.client.get("/v1/samples/branch-rollout")

        self.assertEqual(sample.status_code, 200)
        self.assert_no_store(sample)
        payload = sample.json()
        self.assertEqual(payload, {
            "checklist": json.loads((EXAMPLES / "policy-checklist.json").read_bytes()),
            "window": {"start": START, "end": END},
            "export": (EXAMPLES / "policy-run.jsonl").read_bytes().decode("utf-8"),
        })

        run = await self.client.post(RUN_PATH, json=payload)

        self.assertEqual(run.status_code, 200, run.text)
        self.assert_no_store(run)
        report = run.json()
        self.assertEqual(report["checklist_id"], "branch-rollout")
        self.assertEqual(
            [
                (case["case_id"], case["status"], [(ref["id"], ref["location"]) for ref in case["evidence"]])
                for case in report["cases"]
            ],
            [
                ("branch-a-prevention", "mismatch", [("r001", "line 1"), ("r002", "line 2")]),
                ("pilot-detection", "pass", [("r003", "line 3"), ("r004", "line 4")]),
                ("branch-b-prevention", "inconclusive", []),
            ],
        )

    async def test_public_demo_is_a_static_replay_of_the_sample_api(self):
        sample = await self.client.get("/v1/samples/branch-rollout")
        run = await self.client.post(f"{RUN_PATH}?include_evidence=true", json=sample.json())

        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "sentinelai"
            await asyncio.to_thread(
                subprocess.run,
                [sys.executable, "-m", "sentinelai", "build-demo", "--output", str(output)],
                cwd=REPO, capture_output=True, text=True, check=True, timeout=10,
            )
            files = {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}
            self.assertEqual(files, {"index.html", "sample-report.json", ".nojekyll",
                                     "assets/dashboard.css", "assets/dashboard.js", "investigation.html",
                                     "adaptive-replays.json", "assets/investigation.css", "assets/investigation.js"})
            html = (output / "index.html").read_text(encoding="utf-8")
            self.assertIn('<body data-mode="static">', html)
            self.assertIn("form-action 'none'", html)
            self.assertIn('href="./"', html)
            self.assertNotIn("<form", html)
            self.assertNotIn('type="file"', html)
            self.assertNotIn('href="/docs"', html)
            assets = DashboardAssets()
            assets.feed(html)
            self.assertEqual(assets.stylesheets, ["./assets/dashboard.css"])
            self.assertEqual(assets.scripts, ["./assets/dashboard.js"])
            self.assertEqual(json.loads((output / "sample-report.json").read_bytes()), run.json())

    def test_public_demo_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "site"
            output.mkdir()
            existing = output / "index.html"
            existing.write_text("Existing site", encoding="utf-8")
            destinations = [output, existing]
            link = Path(scratch) / "link"
            try:
                link.symlink_to(output, target_is_directory=True)
            except OSError:
                pass
            else:
                destinations.append(link)

            for destination in destinations:
                with self.subTest(destination=destination.name), self.assertRaises(FileExistsError):
                    build_demo(destination)
            self.assertEqual(list(output.iterdir()), [existing])
            self.assertEqual(existing.read_text(encoding="utf-8"), "Existing site")
            if link in destinations:
                self.assertTrue(link.is_symlink())

    async def test_custom_array_upload_matches_cli_and_preserves_uint64_identity(self):
        largest_uint64 = (1 << 64) - 1
        checklist = {"schema_version": "1", "id": "custom-run", "cases": [{
            "id": "packet-drop",
            "device_uuid": "device-a",
            "sid": largest_uint64,
            "expected_snort": "drop",
            "expected_connection": "allowed",
        }]}
        connection = {
            "device_uuid": "device-a",
            "first_packet_time": "2026-12-03T10:01:00Z",
            "connection_instance_id": 1,
            "connection_counter": largest_uint64,
        }
        intrusion = {
            **connection,
            "event_type": "intrusion",
            "timestamp": "2026-12-03T10:01:01Z",
            "sid": largest_uint64,
            "inline_result": "Drop",
        }
        end = {
            **connection,
            "event_type": "connection_end",
            "timestamp": "2026-12-03T10:05:01Z",
            "action": "Allow",
        }
        distractor = {**end, "connection_counter": largest_uint64 - 1, "action": "Block"}
        with tempfile.TemporaryDirectory() as directory:
            checklist_path = Path(directory) / "checklist.json"
            export_path = Path(directory) / "events.json"
            checklist_path.write_text(json.dumps(checklist, indent=2), encoding="utf-8")
            export_path.write_text(json.dumps([intrusion, distractor, end], indent=2), encoding="utf-8")
            payload = {
                "checklist": checklist_path.read_bytes().decode("utf-8"),
                "window": {"start": START, "end": END},
                "export": export_path.read_bytes().decode("utf-8"),
            }
            cli = await asyncio.to_thread(
                subprocess.run,
                [
                    sys.executable, "-m", "sentinelai", "checklist",
                    "--checklist", str(checklist_path), "--file", str(export_path),
                    "--start", START, "--end", END, "--json",
                ],
                cwd=REPO, capture_output=True, text=True, timeout=10,
            )

        self.assertEqual(cli.returncode, 0, cli.stderr)
        expected = json.loads(cli.stdout)
        default = await self.client.post(RUN_PATH, json=payload)
        self.assertEqual(default.status_code, 200, default.text)
        self.assert_no_store(default)
        self.assertEqual(default.json(), expected)

        expanded = await self.client.post(RUN_PATH, params={"include_evidence": "true"}, json=payload)
        self.assertEqual(expanded.status_code, 200, expanded.text)
        self.assert_no_store(expanded)
        data = expanded.json()
        self.assertEqual(data["report"], expected)
        self.assertEqual(data["report"]["cases"][0]["evidence"], [
            {"id": "r001", "location": "record 1"}, {"id": "r003", "location": "record 3"},
        ])
        self.assertEqual(set(data["source_records"]), {"r001", "r003"})
        for evidence_id, submitted in (("r001", intrusion), ("r003", end)):
            with self.subTest(evidence_id=evidence_id):
                validated = json.loads(data["source_records"][evidence_id])
                self.assertEqual({key: validated[key] for key in submitted}, submitted)

    async def test_single_record_export_preserves_record_reference(self):
        checklist = json.loads((EXAMPLES / "policy-checklist.json").read_bytes())
        checklist["cases"] = [{**checklist["cases"][0], "expected_connection": None}]
        intrusion = (EXAMPLES / "policy-run.jsonl").read_text(encoding="utf-8").splitlines()[0]
        response = await self.client.post(RUN_PATH, params={"include_evidence": "true"}, json={
            "checklist": json.dumps(checklist), "window": {"start": START, "end": END}, "export": intrusion,
        })

        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data["report"]["cases"][0]["evidence"], [{"id": "r001", "location": "record 1"}])
        self.assertEqual(set(data["source_records"]), {"r001"})
        self.assertEqual(json.loads(data["source_records"]["r001"])["inline_result"], "Would block")

    async def test_rejects_invalid_or_oversized_raw_checklist(self):
        marker = "synthetic-submitted-checklist-value"
        checklist = (EXAMPLES / "policy-checklist.json").read_text(encoding="utf-8")
        valid_payload = {
            "window": {"start": START, "end": END},
            "export": (EXAMPLES / "policy-run.jsonl").read_text(encoding="utf-8"),
        }
        cases = (
            ("invalid JSON", '{"id":"' + marker, 422),
            ("duplicate ID key", '{"id":"' + marker + '",' + checklist.lstrip()[1:], 422),
            ("1 MiB UTF-8 limit", json.dumps({"id": marker + "é" * (1 << 19)}, ensure_ascii=False), 413),
        )
        for scenario, raw, status in cases:
            with self.subTest(scenario=scenario):
                response = await self.client.post(RUN_PATH, json={**valid_payload, "checklist": raw})

                self.assertEqual(response.status_code, status, response.text)
                self.assertNotIn(marker, response.text)
