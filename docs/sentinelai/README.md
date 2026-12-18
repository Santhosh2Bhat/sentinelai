# SentinelAI

After Cisco Secure Firewall Threat Defense (FTD) records a Snort 3 intrusion event, an analyst has to work out what the IPS recorded and what happened to the associated connection. SentinelAI prepares a short handoff that keeps those two observations separate, cites their source records, and suggests the next check.

## Run the baseline

Run these commands from the repository root with Python 3.11 or later. SentinelAI uses Pydantic and the Python standard library for the offline baseline.

```bash
python3 -m pip install -r requirements.txt
python3 -m sentinelai list
python3 -m sentinelai alerts --file examples/sentinelai-alerts.jsonl
python3 -m sentinelai triage --case ftd-would-drop
python3 -m sentinelai triage --case ftd-drop
python3 -m sentinelai triage --case ftd-block
python3 -m sentinelai eval
```

Compare how the report explains a simulated drop, an actual packet drop, and a block. All bundled cases are synthetic. They illustrate Cisco's documented semantics and run locally without a firewall connection or model API key.

### Import a file

The default importer accepts normalized FTD events as a single JSON object, a JSON array, or UTF-8 JSON Lines. [The example file](../../examples/sentinelai-alerts.jsonl) shows the project schema. Select `--input-format ftd-syslog` to import single-line Cisco `%FTD` messages with an ISO timestamp and timezone at the start of the header. The supported message IDs are `430001` for intrusion, `430002` for connection start, and `430003` for connection end. Original physical line numbers become the evidence locations. [Cisco security-event syslog fields](https://www.cisco.com/c/en/us/td/docs/security/firepower/Syslogs/fptd_syslog_guide/security-event-syslog-messages.html)

The syslog importer maps `DeviceUUID`, `FirstPacketSecond`, `InstanceID`, and `ConnectionID` to the existing connection identity. The header timestamp selects intrusions within the test window. `FirstPacketSecond` identifies the connection. `InlineResult` and `AccessControlRuleAction` retain their supplied labels, and unsupported labels produce an unknown result. Commas delimit unquoted fields. Values containing commas require JSON-style double quotes. Duplicate keys and malformed field boundaries produce an input error with the source line. Legacy headers and FMC CSV files require normalization before import.

| Fields | Meaning |
|---|---|
| `event_type`, `timestamp` | Required. Use `intrusion`, `connection_start`, or `connection_end` and an ISO 8601 timestamp with a timezone. |
| `device_uuid`, `first_packet_time`, `connection_instance_id`, `connection_counter` | Connection identity. Provide all four fields for correlation. `first_packet_time` uses the same timestamp format. Instance ID and counter are JSON integers. |
| `sid`, `signature`, `inline_result` | Intrusion record fields. `sid` is a JSON integer. `inline_result` uses FMC 7.2+ Snort 3 labels. |
| `action`, `reason` | Connection record fields. The end record supplies the reported connection action. |
| `source_ip`, `source_port`, `destination_ip`, `destination_port`, `protocol` | Optional traffic context. |

```bash
python3 -m sentinelai alerts --file examples/sentinelai-alerts.jsonl --sid 1000001
python3 -m sentinelai triage --file examples/sentinelai-alerts.jsonl --alert r001
python3 -m sentinelai triage --file examples/sentinelai-alerts.jsonl --alert r001 --json
```

Run `alerts` to find the record ID, or add `--sid` followed by a numeric Snort signature ID to filter the listing. Use `--alert` to select the intrusion in a multi-record file. The synthetic `r001` reports `Would drop` and its matching connection end reports `Allow`. The report cites both events and keeps them separate. The importer handles up to 1 MiB and 500 records and reports input errors with a field and source location where it can.

## Code walkthrough

Follow `branch-a-prevention` from the input files to the `MISMATCH` in the report. Run this from the repository root:

```bash
python3 -m sentinelai checklist --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z
```

| Input | What to look for |
|---|---|
| [Checklist entry](../../examples/policy-checklist.json#L6) | The operator expects `block` and `blocked` for device `11111111-1111-4111-8111-111111111111` and SID `1000001`. |
| [Intrusion record](../../examples/policy-run.jsonl#L1) | At `10:01:02Z`, the same device and SID logged `Would block`. |
| [Connection end record](../../examples/policy-run.jsonl#L2) | At `10:01:08Z`, the same connection logged `Allow`. |

### 1. Load and validate the run

`main()` handles the command-line arguments. The `checklist` branch creates a `RunWindow`, loads both files, and passes them to `run_checklist()`. `RunWindow` requires timezone-aware timestamps with the start earlier than the end. [CLI entry point](../../sentinelai/__main__.py#L138) · [Run window model](../../sentinelai/checklist.py#L58)

`load_checklist()` validates the versioned JSON into `Checklist` and `ChecklistCase` models. Cases must have unique IDs and unique device/SID pairs. `ChecklistCase` uses the same `validate_expected_results()` function as the single-event policy check. It requires at least one concrete expected outcome, such as `block` or `allowed`. [Checklist loader](../../sentinelai/checklist.py#L118) · [Expectation validation](../../sentinelai/policy.py#L33)

### 2. Convert export rows into evidence

For the export, the call sequence is `load_log()` → `parse_log()` → `decode_records()` → `validate_records()`. The parser enforces the byte limit, recognizes a JSON object, array, or JSON Lines, and preserves the source position. Pydantic turns each row into an `FtdEvent`. The `Evidence` object wraps that event with its ID and source location. Branch A's two rows become `Evidence` objects with `r001, line 1` and `r002, line 2`. [Parser](../../sentinelai/records.py#L131) · [Evidence assignment](../../sentinelai/records.py#L116)

### 3. Select an intrusion for each checklist case

`run_checklist()` builds `intrusion_ids`, a dictionary keyed by `(device_uuid.casefold(), sid)`. It adds intrusion records whose timestamps satisfy `window.start <= event.timestamp < window.end`. The Branch A lookup produces `candidates = ["r001"]`. A case with no candidates is `INCONCLUSIVE` with reason `no_intrusion`. With multiple candidates, the reason is `multiple_intrusions`, and the report cites the candidate records. [Checklist runner](../../sentinelai/checklist.py#L123)

All three examples use the same SID. The device disambiguates Branch A from the Detection pilot. Branch B has a different device UUID and yields an empty candidate list in this export.

### 4. Establish what the selected event and connection say

`investigate()` takes the selected ID and the full export. For Snort, it normalizes the intrusion's `inline_result` and maps `Would block` to `SnortResult.WOULD_BLOCK`. For the connection, `connection_key()` builds an identity from device UUID, **first-packet time**, connection instance ID, and connection counter. Both Branch A rows share the first-packet time `10:01:00Z` even though their event timestamps differ. `related_evidence()` uses that key, counts duplicate records, and sorts the related events by time. [Investigation](../../sentinelai/triage.py#L203) · [Connection identity and matching](../../sentinelai/triage.py#L110)

`assess_connection()` reads the matched end records. It maps `Allow` on `r002` to `ConnectionResult.ALLOWED`. A start record supplies context, a missing end leaves the final action `UNKNOWN`, and conflicting allow and block end actions produce `NEEDS_REVIEW`. The lookup scans the supplied export, so a matching end event can occur after the intrusion selection window. The pilot demonstrates this with its end event at `10:05:03Z`. [Connection assessment](../../sentinelai/triage.py#L138) · [Pilot end record](../../examples/policy-run.jsonl#L4)

### 5. Calculate and print the verdict

`check_policy()` compares expected and observed results for each requested field and returns a `PolicyCheck` with the comparisons and their evidence IDs. For Branch A, `block` versus `would_block` cites `r001`, and `blocked` versus `allowed` cites `r002`. Both are mismatches. Overall, any proven mismatch takes priority, then any inconclusive comparison, then pass. [Policy comparison](../../sentinelai/policy.py#L61)

The runner creates a `CaseResult` with the source references and next check. It preserves checklist order and includes the run window, the input schema version, and a SHA-256 fingerprint of the validated checklist in the JSON report. The fingerprint identifies the checklist content used for the run. The CLI renders the report as text or JSON and returns exit code `1` for this sample because it contains a mismatch and an inconclusive case. [Report assembly](../../sentinelai/checklist.py#L153) · [Text output](../../sentinelai/__main__.py#L68)

### 6. Follow the API to the same code

In `api.py`, `RunRequest` defines the checklist, run window, and export text. The route adapter checks the content type and enforces the body cap as chunks arrive. `verify_checklist()` encodes the export text as UTF-8, calls the same `parse_log()` function, and returns the result of `run_checklist()`. The request keeps the original export text so JSON Lines source positions survive. Branch A's `MISMATCH` is a finding in an HTTP `200` response because the run completed. [Request validation and size limit](../../sentinelai/api.py#L102) · [API handler](../../sentinelai/api.py#L216)

### Step through Branch A in the debugger

```bash
python3 -m pdb -m sentinelai checklist --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z
```

In `run_checklist()`, break on `report = investigate(...)` and then on `evidence_ids = [report.intrusion.id]`, the first statement after `check_policy()`. Inspect the candidate at the first breakpoint and the findings and verdict at the second.

```text
(Pdb) b sentinelai/checklist.py:147
(Pdb) b sentinelai/checklist.py:150
(Pdb) c
(Pdb) p candidates
['r001']
(Pdb) c
(Pdb) p report.snort_result.value
'would_block'
(Pdb) p report.connection.outcome.value
'allowed'
(Pdb) p check.status.value
'mismatch'
(Pdb) q
```

### Read the tests alongside the code

| What to verify | Test or evaluation |
|---|---|
| A packet drop and an allowed connection can both satisfy a check. | [`test_policy.py`](../../tests/test_policy.py#L19) |
| Old records and wrong devices cannot satisfy the selector. An end event after the run window can still supply connection evidence. | [`test_checklist.py`](../../tests/test_checklist.py#L60) |
| The same inputs produce the same full JSON from the CLI and the API. | [`test_api.py`](../../tests/test_api.py#L40) |
| Baseline findings and evidence IDs match a separate answer key for 16 synthetic cases. | [Evaluator](../../sentinelai/cases.py#L47) · [Answer key](../../sentinelai/fixtures/answers.json) |

Use `python3 -m sentinelai eval --json` to see the expected and actual values for the bundled baseline cases. [Install and run the tests](../../README.md#run-the-investigation-screen-and-api-locally)

## Call the checklist API

Start the local server from the repository root. [Startup command](../../README.md#run-the-investigation-screen-and-api-locally)

Run this in a second terminal to submit the bundled checklist and export:

```bash
python3 - <<'PY'
import json
from pathlib import Path
from urllib.request import Request, urlopen

payload = {
    "checklist": json.loads(Path("examples/policy-checklist.json").read_text(encoding="utf-8")),
    "window": {"start": "2026-12-03T10:00:00Z", "end": "2026-12-03T10:05:00Z"},
    "export": Path("examples/policy-run.jsonl").read_text(encoding="utf-8"),
}
request = Request(
    "http://127.0.0.1:8000/v1/checklist-runs",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urlopen(request, timeout=10) as response:
    print(json.dumps(json.load(response), indent=2))
PY
```

The API takes the export as text inside the request. This preserves JSON Lines line numbers and lets the CLI and API share the same parser. Each call computes and returns a report using request-local data. The OpenAPI schema is available at `/openapi.json`.

| HTTP status | Meaning |
|---|---|
| `200` | The run completed. Each case has its own pass, mismatch, or inconclusive verdict in the report. |
| `400` | Malformed request JSON, including duplicate fields. |
| `413` | More than 8 MiB in the HTTP body or 1 MiB in the embedded export. |
| `415` | The request must use `Content-Type: application/json`. |
| `422` | The checklist, test window, or export failed validation. The export supports up to 500 records and the checklist supports up to 200 cases. |

**Interview question.** Why does a policy mismatch return HTTP `200`? The API successfully completed the requested run. The mismatch is a finding in that run, and the report includes the records the caller needs to inspect.

## Where to go next

- [Full architecture and workflow](ARCHITECTURE.md) covers the local baseline, optional agent, evaluation, and public demo.
- [Phases and learning path](PLAN.md) has the December schedule, each subphase, and an exercise to check your understanding.
- [Interview question bank](INTERVIEW.md) covers firewall semantics, design decisions, agent evaluation, reliability, deployment, and the January demo.
