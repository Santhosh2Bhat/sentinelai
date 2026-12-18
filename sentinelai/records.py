import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, BeforeValidator, ConfigDict, Field, IPvAnyAddress, ValidationError


MAX_BYTES = 1_048_576
MAX_RECORDS = 500
LogFormat = Literal["normalized", "ftd-syslog"]
WireText = Annotated[str, Field(strict=True, min_length=1, max_length=512)]
Port = Annotated[int, Field(strict=True, ge=0, le=65535)]
Identifier = Annotated[int, Field(strict=True, ge=0, le=(2**64) - 1)]


def require_wire_string(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Use a JSON string")
    return value


def parse_wire_timestamp(value: Any) -> datetime:
    text = require_wire_string(value)
    try:
        return datetime.fromisoformat(text)
    except ValueError as error:
        raise ValueError("Use an ISO 8601 date and time with a timezone offset") from error


WireTimestamp = Annotated[AwareDatetime, BeforeValidator(parse_wire_timestamp)]
WireIP = Annotated[IPvAnyAddress, BeforeValidator(require_wire_string)]


class FtdEvent(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    timestamp: WireTimestamp
    event_type: Literal["intrusion", "connection_start", "connection_end"]
    device_uuid: WireText | None = None
    first_packet_time: WireTimestamp | None = None
    connection_instance_id: Identifier | None = None
    connection_counter: Identifier | None = None
    source_ip: WireIP | None = None
    source_port: Port | None = None
    destination_ip: WireIP | None = None
    destination_port: Port | None = None
    protocol: WireText | None = None
    sid: Identifier | None = None
    signature: WireText | None = None
    inline_result: WireText | None = None
    action: WireText | None = None
    reason: WireText | None = None


@dataclass(frozen=True)
class Evidence:
    id: str
    location: str
    record: FtdEvent


class InputError(ValueError):
    """An issue a user can fix in the input file or selection."""


class ExportTooLarge(InputError):
    """The normalized event export exceeds the import limit."""


def reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in pairs:
        if key in fields:
            raise InputError("Duplicate JSON field")
        fields[key] = value
    return fields


def reject_constant(value: str) -> None:
    raise InputError(f"{value} is not a valid JSON value")


def decode_json(text: str) -> Any:
    return json.loads(text, object_pairs_hook=reject_duplicate_fields, parse_constant=reject_constant)


def decode_records(text: str) -> list[tuple[str, Any]]:
    try:
        decoded = decode_json(text)
    except json.JSONDecodeError as error:
        # A valid first record followed by more content is the JSON Lines form.
        if error.msg != "Extra data":
            raise InputError(f"Invalid JSON at line {error.lineno}, column {error.colno}") from error
        rows = []
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                rows.append((f"line {number}", decode_json(line)))
            except (ValueError, RecursionError) as line_error:
                raise InputError(f"Invalid JSON record at line {number}") from line_error
        return rows
    except RecursionError as error:
        raise InputError("JSON nesting is too deep") from error
    except InputError:
        raise
    except ValueError as error:
        raise InputError("JSON contains a number beyond the supported range") from error

    records = decoded if isinstance(decoded, list) else [decoded]
    return [(f"record {index}", row) for index, row in enumerate(records, start=1)]


def validate_records(rows: list[tuple[str, Any]]) -> tuple[Evidence, ...]:
    if not 1 <= len(rows) <= MAX_RECORDS:
        raise InputError(f"Provide between 1 and {MAX_RECORDS} normalized FTD events")
    result = []
    for index, (location, row) in enumerate(rows, start=1):
        try:
            record = FtdEvent.model_validate(row)
        except ValidationError as error:
            issue = error.errors(include_input=False, include_context=False)[0]
            field = ".".join(str(part) for part in issue["loc"]) or "record"
            raise InputError(f"{location}, {field}: {issue['msg']}") from error
        result.append(Evidence(f"r{index:03d}", location, record))
    return tuple(result)


def parse_log(raw: bytes, *, input_format: LogFormat = "normalized") -> tuple[Evidence, ...]:
    if len(raw) > MAX_BYTES:
        raise ExportTooLarge("The file exceeds the 1 MiB import limit")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise InputError("Use a UTF-8 event file") from error
    if input_format == "ftd-syslog":
        from sentinelai.ftd_syslog import decode_ftd_syslog

        return validate_records(decode_ftd_syslog(text))
    if input_format != "normalized":
        raise InputError("Choose normalized or ftd-syslog as the input format")
    return validate_records(decode_records(text))


def load_log(path: Path, *, input_format: LogFormat = "normalized") -> tuple[Evidence, ...]:
    with path.open("rb") as file:
        return parse_log(file.read(MAX_BYTES + 1), input_format=input_format)
