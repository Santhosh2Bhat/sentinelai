"""Bounded, typed policy exports. These files are evidence, never instructions."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinelai.records import MAX_BYTES, Identifier, InputError, WireTimestamp, decode_json


SafeIdentifier = Annotated[str, Field(
    strict=True, min_length=1, max_length=128, pattern=r"\A[A-Za-z0-9][A-Za-z0-9._:-]*\z",
)]
Revision = Annotated[str, Field(
    strict=True, min_length=1, max_length=80, pattern=r"\A[A-Za-z0-9][A-Za-z0-9._:-]*\z",
)]
ArtifactID = Annotated[str, Field(strict=True, pattern=r"\A[pd][0-9]{3}\z")]
SourceLabel = Annotated[str, Field(
    strict=True, min_length=1, max_length=120, pattern=r"\A[A-Za-z0-9][A-Za-z0-9 ._:/()-]*\z",
)]


class PolicySnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Annotated[str, Field(strict=True, pattern=r"\Ap[0-9]{3}\z")]
    device_uuid: SafeIdentifier
    sid: Identifier
    revision: Revision
    captured_at: WireTimestamp
    valid_from: WireTimestamp
    valid_until: WireTimestamp | None
    inspection_mode: Literal["detection", "prevention"]
    rule_action: Literal["block", "drop", "reject", "alert"]
    source_label: SourceLabel

    @model_validator(mode="after")
    def validate_times(self) -> Self:
        if self.valid_until is not None and self.valid_from >= self.valid_until:
            raise ValueError("Snapshot validity must be a nonempty interval")
        if self.captured_at < self.valid_from:
            raise ValueError("A snapshot cannot be captured before it becomes valid")
        return self


class DeploymentEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    effective_from: WireTimestamp
    revision: Revision


class DeploymentHistory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: Annotated[str, Field(strict=True, pattern=r"\Ad[0-9]{3}\z")]
    device_uuid: SafeIdentifier
    entries: Annotated[tuple[DeploymentEntry, ...], Field(min_length=1, max_length=256)]
    source_label: SourceLabel

    @model_validator(mode="after")
    def validate_order(self) -> Self:
        times = [entry.effective_from for entry in self.entries]
        if any(left >= right for left, right in zip(times, times[1:])):
            raise ValueError("Deployment entries must have strictly increasing effective times")
        return self


class PolicyContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal["1"] = "1"
    snapshots: Annotated[tuple[PolicySnapshot, ...], Field(max_length=128)] = ()
    histories: Annotated[tuple[DeploymentHistory, ...], Field(max_length=128)] = ()
    unavailable_ids: Annotated[tuple[ArtifactID, ...], Field(max_length=256)] = ()

    @model_validator(mode="after")
    def validate_ids(self) -> Self:
        ids = [artifact.id for artifact in (*self.snapshots, *self.histories)]
        if len(ids) != len(set(ids)):
            raise ValueError("Policy artifact IDs must be unique")
        if len(self.unavailable_ids) != len(set(self.unavailable_ids)):
            raise ValueError("Unavailable IDs must be unique")
        if not set(self.unavailable_ids).issubset(ids):
            raise ValueError("Unavailable IDs must identify declared policy artifacts")
        return self


def load_policy_context(path: Path) -> PolicyContext:
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise InputError("The policy context exceeds the 1 MiB import limit")
    try:
        return PolicyContext.model_validate(decode_json(raw.decode("utf-8-sig")))
    except (ValueError, RecursionError) as error:
        # Never echo untrusted source values or filesystem paths into a model or log.
        raise InputError("Use a bounded UTF-8 policy context with valid typed fields") from None
