"""Durable adaptive runs with expiring, compare-and-swap worker leases.

A model attempt is committed *before* inference. If its response was not
committed, recovery requires an operator acknowledgement: the journal cannot
determine whether the provider performed or charged for that request.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import stat
import time
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinelai.records import InputError, decode_json


MAX_STATE_BYTES = 1_048_576
MAX_JOURNAL_BYTES = 16 * MAX_STATE_BYTES
MAX_ATTEMPTS = 1_000
MAX_AUDIT_RECORDS = 1_000
MAX_LEASE_SECONDS = 86_400
_MAX_PAYLOAD_BYTES = 2 * MAX_STATE_BYTES
_APPLICATION_ID = 0x53414941
_UNAVAILABLE = "The adaptive run journal is unavailable or invalid."
_STATUSES = {"ready", "running", "completed", "needs_reconciliation"}
_SCHEMA = """CREATE TABLE adaptive_run (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    run_id TEXT NOT NULL,
    context_sha256 TEXT NOT NULL,
    model_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ready', 'running', 'completed', 'needs_reconciliation')),
    version INTEGER NOT NULL CHECK (version >= 0),
    lease_token TEXT,
    lease_expires_at REAL,
    lease_seconds REAL,
    payload TEXT NOT NULL
)"""
_SELECT = (
    "SELECT run_id, context_sha256, model_name, status, version, lease_token, "
    "lease_expires_at, lease_seconds, payload FROM adaptive_run WHERE id = 1 "
    "AND typeof(payload) = 'text' AND length(CAST(payload AS BLOB)) BETWEEN 1 AND ?"
)


class LeaseConflict(InputError):
    """Another worker owns the run, or this worker's lease is stale."""


class ReconciliationRequired(InputError):
    """A model request may have run without a durably recorded response."""


@dataclass(frozen=True)
class Snapshot:
    run_id: str
    context_sha256: str
    model_name: str
    status: str
    version: int
    state: dict[str, Any] = field(repr=False)
    result: dict[str, Any] | None = field(repr=False)
    pending_attempt_id: str | None
    attempts: tuple[dict[str, Any], ...]
    audit: tuple[dict[str, Any], ...] = field(repr=False)
    lease_expires_at: float | None

    def metadata(self) -> dict[str, Any]:
        """Safe status output: no state, result, lease secret, or operator note."""
        return {
            "run_id": self.run_id,
            "context_sha256": self.context_sha256,
            "model_name": self.model_name,
            "status": self.status,
            "version": self.version,
            "lease_expires_at": self.lease_expires_at,
            "pending_attempt_id": self.pending_attempt_id,
            "attempts": [dict(attempt) for attempt in self.attempts],
            "unknown_usage_attempts": sum(attempt["usage_status"] != "reported" for attempt in self.attempts),
            "uncertain_outcome_attempts": sum(attempt["status"] in {"pending", "unknown"} for attempt in self.attempts),
            "reconciliation_count": len(self.audit),
        }


@dataclass
class Lease:
    token: str | None = field(repr=False)
    snapshot: Snapshot
    lease_seconds: float = field(repr=False)


def _fingerprint(value: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise InputError("The adaptive run context fingerprint must be a SHA-256 digest.")


def _uuid(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _number(value: Any) -> bool:
    return isinstance(value, (float, int)) and not isinstance(value, bool) and math.isfinite(value)


def _now(value: float | None) -> float:
    value = time.time() if value is None else value
    if not _number(value) or value < 0:
        raise InputError("Use a finite, nonnegative journal timestamp.")
    return float(value)


def _duration(value: float) -> float:
    if not _number(value) or not 0 < value <= MAX_LEASE_SECONDS:
        raise InputError("Use a lease duration greater than zero and at most one day.")
    return float(value)


def _json(value: Any, *, limit: int = MAX_STATE_BYTES) -> str:
    def validate(item: Any, depth: int = 0) -> None:
        if depth > 40:
            raise ValueError
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError
                validate(child, depth + 1)
        elif isinstance(item, list):
            for child in item:
                validate(child, depth + 1)
        elif item is not None and not isinstance(item, (str, bool, int, float)):
            raise ValueError

    try:
        validate(value)
        payload = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        if len(payload) > limit:
            raise ValueError
        return payload
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise InputError("The adaptive run state must be bounded, valid JSON.") from None


def _state(value: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError("The adaptive run state must be a JSON object.")
    return decode_json(_json(value))


def _regular(path: Path, owner: os.stat_result | None = None) -> os.stat_result:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_uid != os.getuid()
        or info.st_size > MAX_JOURNAL_BYTES
        or (owner is not None and not os.path.samestat(info, owner))
    ):
        raise InputError(_UNAVAILABLE)
    return info


class RunJournal:
    def __init__(self, path: str | Path):
        try:
            supplied = Path(path).absolute()
            # Resolve the selected directory once, without following the final
            # filename. Later connections remain anchored to this directory.
            self.path = supplied.parent.resolve(strict=True) / supplied.name
            self._parent = self.path.parent.stat()
        except (OSError, ValueError, TypeError):
            raise InputError(_UNAVAILABLE) from None
        self._owner: os.stat_result | None = None

    @contextmanager
    def _connect(self, *, write: bool = False, creating: bool = False) -> Iterator[sqlite3.Connection]:
        try:
            if not os.path.samestat(self.path.parent.stat(), self._parent):
                raise InputError(_UNAVAILABLE)
            initial = _regular(self.path, self._owner)
            # SQLite may read a rollback journal after a crash. Do not allow
            # another file type, link, or public sidecar to reach its parser.
            for suffix in ("-journal", "-wal", "-shm"):
                sidecar = Path(str(self.path) + suffix)
                try:
                    _regular(sidecar)
                except FileNotFoundError:
                    continue
                if suffix != "-journal":
                    raise InputError(_UNAVAILABLE)
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)) as connection:
                _regular(self.path, initial)
                connection.execute("PRAGMA trusted_schema = OFF")
                if connection.execute("PRAGMA trusted_schema").fetchone() != (0,):
                    raise InputError(_UNAVAILABLE)
                connection.execute("PRAGMA synchronous = FULL")
                connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_PAYLOAD_BYTES + 65_536)
                if connection.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                    raise InputError(_UNAVAILABLE)
                if not creating:
                    if connection.execute("PRAGMA application_id").fetchone() != (_APPLICATION_ID,):
                        raise InputError(_UNAVAILABLE)
                    if connection.execute("PRAGMA user_version").fetchone() != (1,):
                        raise InputError(_UNAVAILABLE)
                    objects = connection.execute(
                        "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                    if objects != [("table", "adaptive_run", _SCHEMA)]:
                        raise InputError(_UNAVAILABLE)
                connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:
                    yield connection
                    _regular(self.path, initial)
                    connection.commit()
                except BaseException:
                    connection.rollback()
                    raise
            self._owner = initial
        except (OSError, sqlite3.Error, ValueError) as error:
            if isinstance(error, InputError):
                raise
            raise InputError(_UNAVAILABLE) from None

    def create(self, context_sha256: str, state: dict[str, Any], model_name: str) -> Snapshot:
        _fingerprint(context_sha256)
        state = _state(state)
        if (
            not isinstance(model_name, str)
            or not 1 <= len(model_name) <= 512
            or any(ord(character) < 32 or ord(character) == 127 for character in model_name)
        ):
            raise InputError("Use a valid model name for the adaptive run.")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except FileExistsError:
            raise InputError("Choose a new adaptive run path. That path is already occupied.") from None
        except (OSError, ValueError):
            raise InputError("The adaptive run journal could not be created.") from None
        owner = None
        saved = False
        try:
            os.fchmod(descriptor, 0o600)
            owner = os.fstat(descriptor)
            self._owner = owner
            run_id = str(uuid.uuid4())
            payload = _json({"state": state, "result": None, "pending_attempt_id": None, "attempts": [], "audit": []}, limit=_MAX_PAYLOAD_BYTES)
            with self._connect(write=True, creating=True) as connection:
                connection.execute(_SCHEMA)
                connection.execute("PRAGMA application_id = 1396787521")
                connection.execute("PRAGMA user_version = 1")
                connection.execute(
                    "INSERT INTO adaptive_run VALUES (1, ?, ?, ?, 'ready', 0, NULL, NULL, NULL, ?)",
                    (run_id, context_sha256, model_name, payload),
                )
                snapshot, _, _ = self._read(connection)
            saved = True
            # Persist the directory entry as well as SQLite's FULL commit.
            directory = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return snapshot
        except OSError:
            raise InputError("The adaptive run journal could not be created.") from None
        finally:
            os.close(descriptor)
            if not saved and owner is not None:
                try:
                    if os.path.samestat(self.path.lstat(), owner):
                        self.path.unlink()
                except FileNotFoundError:
                    pass

    @staticmethod
    def _read(connection: sqlite3.Connection) -> tuple[Snapshot, str | None, float | None]:
        row = connection.execute(_SELECT, (_MAX_PAYLOAD_BYTES,)).fetchone()
        if row is None:
            raise InputError(_UNAVAILABLE)
        run_id, fingerprint, model, status, version, token, expires, seconds, raw = row
        try:
            payload = decode_json(raw)
            if not isinstance(payload, dict) or set(payload) != {"state", "result", "pending_attempt_id", "attempts", "audit"}:
                raise ValueError
            _fingerprint(fingerprint)
            _state(payload["state"])
            if payload["result"] is not None:
                _state(payload["result"])
            attempts, audit, pending = payload["attempts"], payload["audit"], payload["pending_attempt_id"]
            if not _uuid(run_id) or status not in _STATUSES or type(version) is not int or version < 0:
                raise ValueError
            if not isinstance(model, str) or not 1 <= len(model) <= 512:
                raise ValueError
            if not isinstance(attempts, list) or len(attempts) > MAX_ATTEMPTS or not isinstance(audit, list) or len(audit) > MAX_AUDIT_RECORDS:
                raise ValueError
            ids = set()
            for attempt in attempts:
                if (
                    not isinstance(attempt, dict)
                    or set(attempt) != {"attempt_id", "status", "started_at", "finished_at", "usage_status"}
                    or not _uuid(attempt["attempt_id"])
                    or attempt["attempt_id"] in ids
                    or attempt["status"] not in {"pending", "completed", "unknown"}
                    or not _number(attempt["started_at"])
                    or (attempt["finished_at"] is not None and not _number(attempt["finished_at"]))
                    or attempt["usage_status"] not in (
                        {"reported", "unknown", "recorded_in_state"}
                        if attempt["status"] == "completed" else {"unknown"}
                    )
                ):
                    raise ValueError
                ids.add(attempt["attempt_id"])
            pending_ids = [attempt["attempt_id"] for attempt in attempts if attempt["status"] == "pending"]
            if pending_ids != ([] if pending is None else [pending]):
                raise ValueError
            for record in audit:
                if (
                    not isinstance(record, dict)
                    or set(record) != {"attempt_id", "at", "note", "acknowledge_possible_repeat"}
                    or record["attempt_id"] not in ids
                    or not _number(record["at"])
                    or not isinstance(record["note"], str)
                    or not 1 <= len(record["note"]) <= 1024
                    or record["acknowledge_possible_repeat"] is not True
                ):
                    raise ValueError
            if status == "running":
                if not _uuid(token) or not _number(expires) or not _number(seconds) or not 0 < seconds <= MAX_LEASE_SECONDS:
                    raise ValueError
            elif token is not None or expires is not None or seconds is not None:
                raise ValueError
            if status in {"ready", "completed"} and pending is not None:
                raise ValueError
            if status == "needs_reconciliation" and pending is None:
                raise ValueError
            snapshot = Snapshot(run_id, fingerprint, model, status, version, payload["state"], payload["result"], pending, tuple(attempts), tuple(audit), expires)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise InputError(_UNAVAILABLE) from None
        return snapshot, token, seconds

    @staticmethod
    def _payload(snapshot: Snapshot, **changes: Any) -> str:
        payload = {
            "state": snapshot.state,
            "result": snapshot.result,
            "pending_attempt_id": snapshot.pending_attempt_id,
            "attempts": list(snapshot.attempts),
            "audit": list(snapshot.audit),
        }
        payload.update(changes)
        return _json(payload, limit=_MAX_PAYLOAD_BYTES)

    @staticmethod
    def _write(connection: sqlite3.Connection, previous: Snapshot, old_token: str | None, *, status: str, token: str | None, expires: float | None, seconds: float | None, payload: str) -> Snapshot:
        update = connection.execute(
            "UPDATE adaptive_run SET status = ?, version = version + 1, lease_token = ?, "
            "lease_expires_at = ?, lease_seconds = ?, payload = ? WHERE id = 1 "
            "AND run_id = ? AND context_sha256 = ? AND status = ? AND version = ? AND lease_token IS ?",
            (status, token, expires, seconds, payload, previous.run_id, previous.context_sha256, previous.status, previous.version, old_token),
        )
        if update.rowcount != 1:
            raise LeaseConflict("The adaptive run lease changed. Reload the run before continuing.")
        return RunJournal._read(connection)[0]

    def read(self, context_sha256: str | None = None) -> Snapshot:
        if context_sha256 is not None:
            _fingerprint(context_sha256)
        with self._connect() as connection:
            snapshot = self._read(connection)[0]
            self._check_context(snapshot, context_sha256)
            return snapshot

    @staticmethod
    def _check_context(snapshot: Snapshot, fingerprint: str | None) -> None:
        if fingerprint is not None and snapshot.context_sha256 != fingerprint:
            raise InputError("The adaptive run context differs from the saved run.")

    def claim(self, context_sha256: str, lease_seconds: float = 300, *, now: float | None = None) -> Lease:
        _fingerprint(context_sha256)
        seconds = _duration(lease_seconds)
        _now(now)
        uncertain = False
        with self._connect(write=True) as connection:
            at = _now(now)
            snapshot, old_token, _ = self._read(connection)
            self._check_context(snapshot, context_sha256)
            if snapshot.status == "completed":
                return Lease(None, snapshot, seconds)
            if snapshot.status == "running" and snapshot.lease_expires_at > at:
                raise LeaseConflict("The adaptive run is already leased by another worker.")
            if snapshot.status == "needs_reconciliation":
                uncertain = True
            elif snapshot.pending_attempt_id is not None:
                snapshot = self._write(connection, snapshot, old_token, status="needs_reconciliation", token=None, expires=None, seconds=None, payload=self._payload(snapshot))
                uncertain = True
            else:
                token = str(uuid.uuid4())
                snapshot = self._write(connection, snapshot, old_token, status="running", token=token, expires=at + seconds, seconds=seconds, payload=self._payload(snapshot))
        if uncertain:
            raise ReconciliationRequired("A model attempt has an uncertain outcome. Explicit reconciliation is required before a possible repeat.")
        return Lease(token, snapshot, seconds)

    @contextmanager
    def _owned(self, lease: Lease, now: float | None) -> Iterator[tuple[sqlite3.Connection, Snapshot, float, float]]:
        _now(now)
        if not isinstance(lease, Lease):
            raise LeaseConflict("Use the current adaptive run lease.")
        with self._connect(write=True) as connection:
            at = _now(now)
            snapshot, token, seconds = self._read(connection)
            if (
                snapshot.status != "running"
                or token != lease.token
                or snapshot.run_id != lease.snapshot.run_id
                or snapshot.context_sha256 != lease.snapshot.context_sha256
                or snapshot.version != lease.snapshot.version
                or snapshot.lease_expires_at <= at
            ):
                raise LeaseConflict("The adaptive run lease expired or changed. Reload the run before continuing.")
            yield connection, snapshot, at, seconds

    def _update_owned(self, connection: sqlite3.Connection, lease: Lease, snapshot: Snapshot, at: float, seconds: float, **changes: Any) -> Snapshot:
        return self._write(connection, snapshot, lease.token, status="running", token=lease.token, expires=at + seconds, seconds=seconds, payload=self._payload(snapshot, **changes))

    def renew(self, lease: Lease, *, now: float | None = None) -> Snapshot:
        with self._owned(lease, now) as (connection, snapshot, at, seconds):
            updated = self._update_owned(connection, lease, snapshot, at, seconds)
        lease.snapshot = updated
        return updated

    def begin_model(self, lease: Lease, state: dict[str, Any], *, now: float | None = None) -> str:
        state = _state(state)
        with self._owned(lease, now) as (connection, snapshot, at, seconds):
            if snapshot.pending_attempt_id is not None:
                raise ReconciliationRequired("Finish the pending model attempt before starting another.")
            if len(snapshot.attempts) >= MAX_ATTEMPTS:
                raise InputError("The adaptive run model attempt limit has been reached.")
            attempt_id = str(uuid.uuid4())
            attempt = {"attempt_id": attempt_id, "status": "pending", "started_at": at, "finished_at": None, "usage_status": "unknown"}
            updated = self._update_owned(connection, lease, snapshot, at, seconds, state=state, pending_attempt_id=attempt_id, attempts=[*snapshot.attempts, attempt])
        lease.snapshot = updated
        return attempt_id

    def finish_model(self, lease: Lease, attempt_id: str, state: dict[str, Any], *, usage_reported: bool = False, now: float | None = None) -> Snapshot:
        """Commit the outcome separately from whether provider usage was reported."""
        if type(usage_reported) is not bool:
            raise InputError("Specify whether model token usage was reported with a boolean.")
        state = _state(state)
        with self._owned(lease, now) as (connection, snapshot, at, seconds):
            if snapshot.pending_attempt_id != attempt_id or attempt_id is None:
                raise LeaseConflict("The model attempt is not the pending attempt for this lease.")
            attempts = [dict(attempt) for attempt in snapshot.attempts]
            attempts[-1].update(status="completed", finished_at=at, usage_status="reported" if usage_reported else "unknown")
            updated = self._update_owned(connection, lease, snapshot, at, seconds, state=state, pending_attempt_id=None, attempts=attempts)
        lease.snapshot = updated
        return updated

    def save(self, lease: Lease, state: dict[str, Any], *, now: float | None = None) -> Snapshot:
        state = _state(state)
        with self._owned(lease, now) as (connection, snapshot, at, seconds):
            if snapshot.pending_attempt_id is not None:
                raise ReconciliationRequired("Record the model response before saving a tool step.")
            updated = self._update_owned(connection, lease, snapshot, at, seconds, state=state)
        lease.snapshot = updated
        return updated

    def finish(self, lease: Lease, state: dict[str, Any], result: dict[str, Any] | None = None, *, now: float | None = None) -> Snapshot:
        state = _state(state)
        result = None if result is None else _state(result)
        with self._owned(lease, now) as (connection, snapshot, at, seconds):
            if snapshot.pending_attempt_id is not None:
                raise ReconciliationRequired("Record the pending model response before completing the run.")
            updated = self._write(connection, snapshot, lease.token, status="completed", token=None, expires=None, seconds=None, payload=self._payload(snapshot, state=state, result=result))
        lease.snapshot = updated
        lease.token = None
        return updated

    def reconcile(self, context_sha256: str, note: str, acknowledge_possible_repeat: bool = False, *, now: float | None = None) -> Snapshot:
        _fingerprint(context_sha256)
        _now(now)
        if (
            acknowledge_possible_repeat is not True
            or not isinstance(note, str)
            or not 1 <= len(note.strip()) <= 1024
            or any(ord(character) < 32 or ord(character) == 127 for character in note)
        ):
            raise InputError("Reconciliation requires a nonempty note and explicit acknowledgement of a possible repeated model charge.")
        with self._connect(write=True) as connection:
            at = _now(now)
            snapshot, token, _ = self._read(connection)
            self._check_context(snapshot, context_sha256)
            if snapshot.status == "running" and snapshot.lease_expires_at > at:
                raise LeaseConflict("The adaptive run is still leased. Reconciliation cannot interrupt its worker.")
            if snapshot.status not in {"running", "needs_reconciliation"} or snapshot.pending_attempt_id is None:
                raise InputError("The adaptive run has no uncertain model attempt to reconcile.")
            if len(snapshot.audit) >= MAX_AUDIT_RECORDS:
                raise InputError("The adaptive run reconciliation audit limit has been reached.")
            attempts = [dict(attempt) for attempt in snapshot.attempts]
            attempts[-1].update(status="unknown", finished_at=at)
            record = {"attempt_id": snapshot.pending_attempt_id, "at": at, "note": note.strip(), "acknowledge_possible_repeat": True}
            return self._write(connection, snapshot, token, status="ready", token=None, expires=None, seconds=None, payload=self._payload(snapshot, pending_attempt_id=None, attempts=attempts, audit=[*snapshot.audit, record]))


class JournalSession:
    """Bind the engine's state persistence hooks to one current worker lease."""

    def __init__(self, journal: RunJournal, lease: Lease):
        self.journal = journal
        self.lease = lease
        self._attempt_id: str | None = None

    @property
    def run_id(self) -> str:
        return self.lease.snapshot.run_id

    @property
    def cached_result(self) -> dict[str, Any] | None:
        return self.lease.snapshot.result

    def load_state(self) -> dict[str, Any]:
        return _state(self.lease.snapshot.state)

    def before_model(self, state: dict[str, Any]) -> str:
        self._attempt_id = self.journal.begin_model(self.lease, state)
        return self._attempt_id

    def after_model(self, state: dict[str, Any]) -> None:
        if self._attempt_id is None:
            raise LeaseConflict("No model attempt is pending in this session.")

        def model_steps(value: Any) -> list[dict[str, Any]]:
            steps = value.get("steps") if isinstance(value, dict) else None
            return [step for step in steps if isinstance(step, dict) and step.get("name") == "model_call"] if isinstance(steps, list) else []

        previous = model_steps(self.lease.snapshot.state)
        current = model_steps(state)
        # Only the new request's step can establish usage coverage. A previous
        # call's reported usage must not cover a response with no new usage.
        usage = current[-1].get("usage") if len(current) > len(previous) else None
        reported = isinstance(usage, dict) and all(
            type(usage.get(key)) is int and usage[key] >= 0 for key in ("input_tokens", "output_tokens")
        )
        self.journal.finish_model(self.lease, self._attempt_id, state, usage_reported=reported)
        self._attempt_id = None

    def save_state(self, state: dict[str, Any]) -> None:
        self.journal.save(self.lease, state)

    def finish(self, state: dict[str, Any], result: dict[str, Any]) -> None:
        self.journal.finish(self.lease, state, result)

    finish_state = finish
