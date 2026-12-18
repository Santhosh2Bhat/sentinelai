import os
import sqlite3
import stat
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from sentinelai.records import InputError, decode_json


MAX_CHECKPOINT_BYTES = 32 * 1024
_UNAVAILABLE = "The checkpoint is unavailable, invalid, or no longer ready for this operation."
_SCHEMA = """
CREATE TABLE checkpoint (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    status TEXT NOT NULL CHECK (status IN ('ready', 'claimed', 'finished')),
    payload TEXT NOT NULL
)
"""


def _validate_payload(payload: str) -> None:
    if not isinstance(payload, str) or len(payload) > MAX_CHECKPOINT_BYTES:
        raise InputError(_UNAVAILABLE)
    try:
        valid = len(payload.encode("utf-8")) <= MAX_CHECKPOINT_BYTES and isinstance(decode_json(payload), dict)
    except (ValueError, RecursionError):
        raise InputError(_UNAVAILABLE) from None
    if not valid:
        raise InputError(_UNAVAILABLE)


@contextmanager
def _connect(path: Path, *, owner: os.stat_result | None = None) -> Iterator[sqlite3.Connection]:
    try:
        initial = path.lstat()
        if not stat.S_ISREG(initial.st_mode) or (owner is not None and not os.path.samestat(initial, owner)):
            raise InputError(_UNAVAILABLE)
        with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True)) as connection:
            if not os.path.samestat(initial, path.lstat()):
                raise InputError(_UNAVAILABLE)
            connection.execute("PRAGMA trusted_schema = OFF")
            if connection.execute("PRAGMA trusted_schema").fetchone() != (0,):
                raise InputError(_UNAVAILABLE)
            with connection:
                yield connection
    except (OSError, sqlite3.Error, ValueError):
        raise InputError(_UNAVAILABLE) from None


def _discard_uncommitted(path: Path, owner: os.stat_result) -> None:
    try:
        if os.path.samestat(path.lstat(), owner):
            path.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        raise InputError("Could not remove the uncommitted checkpoint.") from None


@contextmanager
def new_checkpoint(path: Path) -> Iterator[Callable[[str], None]]:
    """Reserve a new file and retain it only after a successful save."""
    path = path.absolute()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        raise InputError("Choose a new checkpoint path. That path is already occupied.") from None
    except (OSError, ValueError):
        raise InputError("The checkpoint file could not be created.") from None

    owner = None
    active = True
    saved = False
    try:
        try:
            owner = os.fstat(descriptor)
            if hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
        except OSError:
            raise InputError("The checkpoint file could not be created.") from None
        with _connect(path, owner=owner) as connection:
            connection.execute(_SCHEMA)

        def save(payload: str) -> None:
            nonlocal saved
            if not active:
                raise InputError("The checkpoint creation context has ended.")
            if saved:
                raise InputError("The checkpoint has already been saved.")
            _validate_payload(payload)
            with _connect(path, owner=owner) as connection:
                connection.execute(
                    "INSERT INTO checkpoint (id, status, payload) VALUES (1, 'ready', ?)", (payload,),
                )
            saved = True

        yield save
    finally:
        active = False
        try:
            os.close(descriptor)
        finally:
            if not saved and owner is not None:
                _discard_uncommitted(path, owner)


def read_checkpoint(path: Path) -> str:
    with _connect(path) as connection:
        row = connection.execute(
            "SELECT payload FROM checkpoint WHERE id = 1 AND status = 'ready' "
            "AND typeof(payload) = 'text' AND length(CAST(payload AS BLOB)) BETWEEN 1 AND ?",
            (MAX_CHECKPOINT_BYTES,),
        ).fetchone()
    if row is None:
        raise InputError(_UNAVAILABLE)
    payload = row[0]
    _validate_payload(payload)
    return payload


def _transition(path: Path, payload: str, previous: str, target: str) -> None:
    _validate_payload(payload)
    with _connect(path) as connection:
        update = connection.execute(
            "UPDATE checkpoint SET status = ? WHERE id = 1 AND status = ? AND payload = ?",
            (target, previous, payload),
        )
        if update.rowcount != 1:
            raise InputError(_UNAVAILABLE)


def claim_checkpoint(path: Path, payload: str) -> None:
    """Claim the exact ready payload once before model inference."""
    _transition(path, payload, "ready", "claimed")


def finish_checkpoint(path: Path, payload: str) -> None:
    """Mark the exact claimed payload as finished."""
    _transition(path, payload, "claimed", "finished")
