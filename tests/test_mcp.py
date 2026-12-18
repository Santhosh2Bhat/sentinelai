import asyncio
import sys
import unittest
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.types import TextContent


REPO = Path(__file__).resolve().parents[1]


class EvidenceMCPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = Client(
            StdioServerParameters(
                command=sys.executable,
                args=[
                    "-B", "-m", "sentinelai", "mcp",
                    "--checklist", "examples/policy-checklist.json",
                    "--file", "examples/policy-run.jsonl",
                    "--start", "2026-12-03T10:00:00Z",
                    "--end", "2026-12-03T10:05:00Z",
                    "--case-id", "branch-a-prevention",
                ],
                cwd=REPO,
            ),
            read_timeout_seconds=5,
            cache=None,
        )

    async def test_discovers_read_only_tool_and_reads_cited_records(self):
        async with asyncio.timeout(20), self.client as client:
            listing = await client.list_tools()
            self.assertEqual([tool.name for tool in listing.tools], ["read_evidence"])
            tool = listing.tools[0]
            self.assertIsNotNone(tool.annotations)
            self.assertIs(tool.annotations.read_only_hint, True)
            self.assertIs(tool.input_schema["additionalProperties"], False)
            self.assertEqual(tool.input_schema["required"], ["record_id"])
            self.assertEqual(tool.input_schema["properties"]["record_id"]["type"], "string")
            self.assertIsNotNone(tool.output_schema)
            self.assertEqual(set(tool.output_schema["properties"]), {"record_id", "event_type", "comparisons"})

            for record_id, event_type, field, expected, observed in (
                ("r001", "intrusion", "snort_result", "block", "would_block"),
                ("r002", "connection_end", "connection_result", "blocked", "allowed"),
            ):
                with self.subTest(record_id=record_id):
                    result = await client.call_tool(tool.name, {"record_id": record_id})
                    self.assertFalse(result.is_error)
                    self.assertEqual(result.structured_content, {
                        "record_id": record_id,
                        "event_type": event_type,
                        "comparisons": [{
                            "field": field,
                            "expected": expected,
                            "observed": observed,
                            "status": "mismatch",
                            "evidence_ids": [record_id],
                        }],
                    })

    async def test_rejects_cross_case_and_invalid_reads_without_disclosing_data(self):
        async with asyncio.timeout(20), self.client as client:
            for arguments in (
                {"record_id": "r003"},
                {"record_id": "r999"},
                {"record_id": 1},
                {"record_id": "r001", "case_id": "pilot-detection"},
                {"record_id": "../examples/policy-run.jsonl"},
                {},
            ):
                with self.subTest(arguments=arguments):
                    result = await client.call_tool("read_evidence", arguments)
                    self.assertTrue(result.is_error)
                    self.assertIsNone(result.structured_content)
                    self.assertEqual(result.content, [TextContent(type="text", text="Evidence lookup rejected.")])
