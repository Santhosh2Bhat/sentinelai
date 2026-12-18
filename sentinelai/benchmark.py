import json
import socket
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
from math import ceil
from threading import Thread
from time import monotonic, perf_counter, sleep

import uvicorn

from sentinelai.api import app, load_branch_rollout
from sentinelai.records import MAX_BYTES, MAX_RECORDS, InputError


_LOOPBACK = "127.0.0.1"
_ROUTE = "/v1/checklist-runs?include_evidence=true"
_MARKER = "SENTINELAI-BENCHMARK-REQUEST"
_HEADERS = {"Content-Type": "application/json", "Accept": "application/json", "Connection": "close"}
_EVIDENCE = {
    "branch-a-prevention": ("r001", "r002"),
    "pilot-detection": ("r003", "r004"),
    "branch-b-prevention": (),
}


def _benchmark_bodies() -> tuple[tuple[bytes, bytes], bytes]:
    checklist, window, export = load_branch_rollout()
    branch, connection, *pilot = (json.loads(line) for line in export.splitlines() if line.strip())
    filler_count = MAX_RECORDS - 2 - len(pilot)
    unrelated = [
        {**connection, "device_uuid": "00000000-0000-4000-8000-000000000001", "connection_counter": counter}
        for counter in range(filler_count + 1)
    ]

    def body(inline_result: str, action: str, filler: list[dict]) -> bytes:
        records = [
            {**branch, "inline_result": inline_result, "signature": _MARKER},
            {**connection, "action": action, "reason": _MARKER},
            *pilot,
            *filler,
        ]
        return json.dumps({
            "checklist": checklist.model_dump(mode="json"),
            "window": window.model_dump(mode="json"),
            "export": "\n".join(json.dumps(record, separators=(",", ":")) for record in records),
        }, separators=(",", ":")).encode("utf-8")

    return (
        (body("Would block", "Allow", unrelated[:-1]), body("Block", "Block", unrelated[:-1])),
        body("Would block", "Allow", unrelated),
    )


@contextmanager
def _local_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind((_LOOPBACK, 0))
        except OSError:
            raise InputError("Could not bind a loopback socket for the API benchmark.") from None
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(
            app, host=_LOOPBACK, port=port, loop="asyncio", http="h11", ws="none", lifespan="off",
            proxy_headers=False, log_config=None, log_level="critical", access_log=False,
            timeout_graceful_shutdown=3,
        ))

        def serve() -> None:
            try:
                server.run(sockets=[listener])
            except (Exception, SystemExit):
                # Report startup and transport failures without forwarding server internals.
                return

        thread = Thread(target=serve, name="sentinelai-api-benchmark", daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 5
            while not server.started and thread.is_alive() and monotonic() < deadline:
                sleep(0.01)
            if not server.started or not thread.is_alive():
                raise InputError("The loopback API benchmark server failed to start.")
            yield port
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            if thread.is_alive():
                server.force_exit = True
                raise InputError("The loopback API benchmark server failed to stop.")


def _post(port: int, body: bytes) -> tuple[int, bytes]:
    with closing(HTTPConnection(_LOOPBACK, port, timeout=10)) as connection:
        connection.request("POST", _ROUTE, body=body, headers=_HEADERS)
        with closing(connection.getresponse()) as response:
            return response.status, response.read(MAX_BYTES + 1)


def _check_result(raw: bytes, marker: str, enforced: bool) -> bool:
    response = json.loads(raw)
    cases = response["report"]["cases"]
    outcomes = {case["case_id"]: case["status"] for case in cases}
    evidence = {case["case_id"]: tuple(reference["id"] for reference in case["evidence"]) for case in cases}
    source = response["source_records"]
    intrusion = json.loads(source["r001"])
    connection = json.loads(source["r002"])
    return (
        len(cases) == len(_EVIDENCE)
        and outcomes == {
            "branch-a-prevention": "pass" if enforced else "mismatch",
            "pilot-detection": "pass", "branch-b-prevention": "inconclusive",
        }
        and evidence == _EVIDENCE
        and source.keys() == {"r001", "r002", "r003", "r004"}
        and intrusion["signature"] == marker
        and intrusion["inline_result"] == ("Block" if enforced else "Would block")
        and connection["reason"] == marker
        and connection["action"] == ("Block" if enforced else "Allow")
    )


def _attempt(port: int, template: bytes, index: int, enforced: bool) -> tuple[float, str | None]:
    marker = f"benchmark-request-{index:04d}"
    body = template.replace(_MARKER.encode("ascii"), marker.encode("ascii"))
    started = perf_counter()
    try:
        status, raw = _post(port, body)
    except TimeoutError:
        return (perf_counter() - started) * 1000, "request_timeout"
    except (HTTPException, OSError):
        return (perf_counter() - started) * 1000, "transport_error"
    latency_ms = (perf_counter() - started) * 1000
    if status != 200:
        return latency_ms, f"http_{status}"
    try:
        valid = len(raw) <= MAX_BYTES and _check_result(raw, marker, enforced)
    except (KeyError, TypeError, ValueError, RecursionError):
        valid = False
    return latency_ms, None if valid else "unexpected_report"


def run_api_benchmark(requests: int = 120, concurrency: int = 8) -> dict:
    """Measure the local checklist API with bounded, synthetic evidence."""
    if type(requests) is not int or not 1 <= requests <= 1000:
        raise InputError("Use between 1 and 1000 benchmark requests.")
    if type(concurrency) is not int or not 1 <= concurrency <= 32:
        raise InputError("Use benchmark concurrency between 1 and 32.")
    bodies, oversized = _benchmark_bodies()
    with _local_server() as port:
        for index, template in enumerate(bodies):
            _, warmup_error = _attempt(port, template, requests + index + 1, bool(index))
            if warmup_error is not None:
                raise InputError(f"The loopback API benchmark warmup failed ({warmup_error}).")

        def measure(index: int) -> tuple[float, str | None]:
            return _attempt(port, bodies[index % 2], index, bool(index % 2))

        started = perf_counter()
        with ThreadPoolExecutor(max_workers=min(requests, concurrency)) as workers:
            results = list(workers.map(measure, range(requests)))
        elapsed = perf_counter() - started

        try:
            rejected_status, _ = _post(port, oversized)
        except (HTTPException, OSError):
            rejected_status = None
        _, follow_up_error = _attempt(port, bodies[0], requests, False)

    latencies = sorted(latency for latency, _ in results)
    failures = Counter(error for _, error in results if error is not None)
    failed = sum(failures.values())
    return {
        "requests": requests, "concurrency": concurrency, "records_per_request": MAX_RECORDS,
        "successful": requests - failed, "failed": failed, "failure_counts": dict(failures),
        "elapsed_seconds": round(elapsed, 3), "requests_per_second": round(requests / elapsed, 2),
        "p50_ms": round(latencies[ceil(0.50 * requests) - 1], 2),
        "p95_ms": round(latencies[ceil(0.95 * requests) - 1], 2),
        "max_ms": round(latencies[-1], 2),
        "recovery": {
            "oversized_status": rejected_status, "valid_run_passed": follow_up_error is None,
            "passed": rejected_status == 422 and follow_up_error is None,
        },
    }
