from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.routing import APIRoute
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinelai.checklist import (
    MAX_CHECKLIST_CASES, Checklist, ChecklistCase, ChecklistRun, ChecklistTooLarge, RunWindow,
    load_checklist, parse_checklist, run_checklist,
)
from sentinelai.policy import EXPECTED_CONNECTION, EXPECTED_SNORT
from sentinelai.records import MAX_BYTES, Evidence, ExportTooLarge, InputError, LogFormat, decode_json, parse_log
from sentinelai.review import ReviewDecision, ReviewRecord, build_review
from sentinelai.triage import ConnectionResult, SnortResult


# The outer JSON can escape characters in the embedded export and checklist.
MAX_REQUEST_BYTES = 8 * MAX_BYTES
WEB_DIR = Path(__file__).resolve().parent / "web"
EXAMPLES_DIR = WEB_DIR.parent.parent / "examples"
DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; object-src 'none'"
)


class ExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    export: Annotated[str, Field(strict=True, description="FTD event export as UTF-8 text, up to 1 MiB.")]
    input_format: LogFormat = "normalized"


class RunRequest(ExportRequest):
    checklist: Checklist | Annotated[str, Field(strict=True, description="Original UTF-8 checklist JSON, up to 1 MiB.")]
    window: RunWindow


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report: Annotated[str, Field(strict=True, min_length=1, description="The exact UTF-8 source report JSON text.")]
    case_id: Annotated[str, Field(strict=True, min_length=1, max_length=80)]
    reviewer: Annotated[str, Field(strict=True, min_length=1, max_length=120)]
    decision: ReviewDecision
    note: Annotated[str, Field(strict=True, max_length=2000)] | None = None
    next_check: Annotated[str, Field(strict=True, max_length=512)] | None = None


class ChecklistSelector(BaseModel):
    device_uuid: str
    sid: str
    signature: str | None


class SelectorOptions(BaseModel):
    selectors: tuple[ChecklistSelector, ...]
    expected_snort: tuple[SnortResult, ...] = EXPECTED_SNORT
    expected_connection: tuple[ConnectionResult, ...] = EXPECTED_CONNECTION


class ChecklistDraftCase(ChecklistCase):
    @field_validator("sid", mode="before", json_schema_input_type=int | str)
    @classmethod
    def parse_sid(cls, value: Any) -> Any:
        # Browsers send decimal text so a 64-bit identifier retains every digit.
        if isinstance(value, str) and len(value) <= 20 and value.isascii() and value.isdecimal():
            return int(value)
        return value


class ChecklistDraft(Checklist):
    schema_version: Literal["1"] = "1"
    cases: Annotated[tuple[ChecklistDraftCase, ...], Field(min_length=1, max_length=MAX_CHECKLIST_CASES)]


class ErrorResponse(BaseModel):
    detail: str


class RunWithEvidence(BaseModel):
    report: ChecklistRun
    source_records: dict[str, str]


def with_source_records(report: ChecklistRun, records: tuple[Evidence, ...]) -> RunWithEvidence:
    cited_ids = {reference.id for case in report.cases for reference in case.evidence}
    return RunWithEvidence(
        report=report,
        source_records={
            item.id: item.record.model_dump_json(indent=2, exclude_unset=True)
            for item in records if item.id in cited_ids
        },
    )


class BoundedJSONRequest(Request):
    async def body(self) -> bytes:
        if not hasattr(self, "_body"):
            data = bytearray()
            async for chunk in self.stream():
                if len(data) + len(chunk) > MAX_REQUEST_BYTES:
                    raise HTTPException(413, "The request body exceeds the 8 MiB limit")
                data.extend(chunk)
            self._body = bytes(data)
        return self._body

    async def json(self) -> Any:
        raw = await self.body()
        try:
            return decode_json(raw.decode("utf-8"))
        except InputError as error:
            raise HTTPException(400, str(error)) from error
        except (ValueError, RecursionError) as error:
            raise HTTPException(400, "Use a valid UTF-8 JSON request") from error


class JSONRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        handle = super().get_route_handler()

        async def handle_json(request: Request) -> Response:
            content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
            if content_type != "application/json":
                raise HTTPException(415, "Use Content-Type: application/json")
            return await handle(BoundedJSONRequest(request.scope, request.receive))

        return handle_json


app = FastAPI(title="SentinelAI", version="1.0.0", description="Verify a saved checklist against normalized FTD evidence.")
checklist_routes = APIRouter(route_class=JSONRoute)


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html", headers={
        "Cache-Control": "no-store",
        "Content-Security-Policy": f"{DASHBOARD_CSP}; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/investigation.html", include_in_schema=False)
def policy_investigation_page() -> FileResponse:
    return FileResponse(WEB_DIR / "investigation.html", headers={
        "Cache-Control": "no-store",
        "Content-Security-Policy": f"{DASHBOARD_CSP}; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
    })


@app.get("/adaptive-replays.json", include_in_schema=False)
def policy_investigation_replays() -> Response:
    from sentinelai.policy_replay import load_replays
    return Response(load_replays().model_dump_json(), media_type="application/json", headers={
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })


def load_branch_rollout() -> tuple[Checklist, RunWindow, str]:
    return (
        load_checklist(EXAMPLES_DIR / "policy-checklist.json"),
        RunWindow(start="2026-12-03T10:00:00Z", end="2026-12-03T10:05:00Z"),
        (EXAMPLES_DIR / "policy-run.jsonl").read_text(encoding="utf-8"),
    )


@app.get("/v1/samples/branch-rollout", include_in_schema=False, response_model_exclude={"input_format"})
def branch_rollout_sample(response: Response) -> RunRequest:
    response.headers["Cache-Control"] = "no-store"
    checklist, window, export = load_branch_rollout()
    return RunRequest(checklist=checklist, window=window, export=export)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, error: RequestValidationError) -> JSONResponse:
    # FastAPI's default validation response can contain the submitted data.
    issue = error.errors()[0]
    location = issue["loc"][:-1] if issue["type"] == "extra_forbidden" else issue["loc"]
    field = ".".join(str(part) for part in location)
    return JSONResponse(status_code=422, content={"detail": f"{field}: {issue['msg']}"})


def read_export(text: str, input_format: LogFormat = "normalized") -> tuple[Evidence, ...]:
    try:
        return parse_log(text.encode("utf-8"), input_format=input_format)
    except UnicodeEncodeError as error:
        raise HTTPException(422, "Use a UTF-8 export") from error
    except ExportTooLarge as error:
        raise HTTPException(413, str(error)) from error
    except InputError as error:
        raise HTTPException(422, str(error)) from error


@checklist_routes.post("/v1/checklist-selectors", include_in_schema=False)
def checklist_selectors(payload: ExportRequest, response: Response) -> SelectorOptions:
    selectors: dict[tuple[str, int], ChecklistSelector] = {}
    for item in read_export(payload.export, payload.input_format):
        event = item.record
        if event.event_type != "intrusion" or event.device_uuid is None or event.sid is None:
            continue
        device = event.device_uuid.casefold()
        key = (device, event.sid)
        if key not in selectors:
            selectors[key] = ChecklistSelector(device_uuid=device, sid=str(event.sid), signature=event.signature)

    response.headers["Cache-Control"] = "no-store"
    return SelectorOptions(selectors=tuple(selectors.values()))


@checklist_routes.post("/v1/checklists", include_in_schema=False)
def download_checklist(checklist: ChecklistDraft, response: Response) -> Checklist:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = f'attachment; filename="{checklist.id}.json"'
    return checklist


@checklist_routes.post(
    "/v1/checklist-runs",
    responses={
        400: {"model": ErrorResponse, "description": "Malformed JSON"},
        413: {"model": ErrorResponse, "description": "Request or export too large"},
        415: {"model": ErrorResponse, "description": "Unsupported Content-Type"},
        422: {"model": ErrorResponse, "description": "Invalid checklist, window, or export"},
    },
)
def verify_checklist(
    payload: RunRequest,
    response: Response,
    include_evidence: Annotated[bool, Query(description="Return the cited normalized records alongside the report.")] = False,
) -> ChecklistRun | RunWithEvidence:
    try:
        checklist = payload.checklist
        if isinstance(checklist, str):
            checklist = parse_checklist(checklist.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise HTTPException(422, "Use a UTF-8 checklist") from error
    except ChecklistTooLarge as error:
        raise HTTPException(413, str(error)) from error
    except InputError as error:
        raise HTTPException(422, str(error)) from error
    records = read_export(payload.export, payload.input_format)
    report = run_checklist(checklist, records, payload.window)
    response.headers["Cache-Control"] = "no-store"
    if not include_evidence:
        return report

    return with_source_records(report, records)


@checklist_routes.post(
    "/v1/reviews",
    responses={
        400: {"model": ErrorResponse, "description": "Malformed JSON"},
        413: {"model": ErrorResponse, "description": "Request too large"},
        415: {"model": ErrorResponse, "description": "Unsupported Content-Type"},
        422: {"model": ErrorResponse, "description": "Invalid report or review"},
    },
)
def review_handoff(payload: ReviewRequest, response: Response) -> ReviewRecord:
    try:
        report = payload.report.encode("utf-8")
        review = build_review(
            report, case_id=payload.case_id, reviewer=payload.reviewer, decision=payload.decision,
            note=payload.note, next_check=payload.next_check,
        )
    except UnicodeEncodeError:
        raise HTTPException(422, "Use a UTF-8 JSON report") from None
    except InputError as error:
        raise HTTPException(422, str(error)) from error
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = 'attachment; filename="sentinelai-review.json"'
    return review


app.include_router(checklist_routes)
app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="dashboard_assets")
