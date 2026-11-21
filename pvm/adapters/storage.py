"""Local SQLAlchemy unit of work and OS-level writer lock."""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, BinaryIO, cast

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import URL, Connection, create_engine, event, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.pool import NullPool

from pvm.adapters.sqlite_schema import workflow_documents

Document = dict[str, Any]
_DATABASE_NAME = "workspace.sqlite3"
_LOCK_NAME = ".writer.lock"
_BUSY_TIMEOUT_MS = 5_000


class WorkspaceBusyError(RuntimeError):
    """Another writer owns the workspace lock."""


class WorkspaceSchemaError(RuntimeError):
    """The workspace schema cannot safely be opened or initialized."""


class Repository:
    """JSON records for local orchestration within one database transaction."""

    def __init__(self, connection: Connection) -> None:
        self._connection = connection

    def get(self, kind: str, key: str) -> Document | None:
        documents = workflow_documents.c
        value = self._connection.scalar(
            select(documents.value_json).where(documents.kind == kind, documents.key == key)
        )
        return _decode_document(value) if value is not None else None

    def put(self, kind: str, key: str, value: Document) -> None:
        document = insert(workflow_documents).values(
            kind=kind, key=key,
            value_json=json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True),
        )
        self._connection.execute(
            document.on_conflict_do_update(
                index_elements=[workflow_documents.c.kind, workflow_documents.c.key],
                set_={"value_json": document.excluded.value_json},
            )
        )

    def list(self, kind: str) -> list[Document]:
        documents = workflow_documents.c
        values = self._connection.scalars(
            select(documents.value_json).where(documents.kind == kind).order_by(documents.key)
        )
        return [_decode_document(value) for value in values]

    def delete(self, kind: str, key: str) -> None:
        documents = workflow_documents.c
        self._connection.execute(
            workflow_documents.delete().where(documents.kind == kind, documents.key == key)
        )


def _decode_document(value: str) -> Document:
    return cast(Document, json.loads(value))


class ReadOnlyRepository:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def get(self, kind: str, key: str) -> Document | None:
        row = self._connection.execute(
            "SELECT value_json FROM workflow_documents WHERE kind = ? AND key = ?", (kind, key),
        ).fetchone()
        return _decode_document(row[0]) if row else None

    def list(self, kind: str) -> list[Document]:
        rows = self._connection.execute(
            "SELECT value_json FROM workflow_documents WHERE kind = ? ORDER BY key", (kind,),
        )
        return [_decode_document(value) for (value,) in rows]


def _configure_sqlite(connection: sqlite3.Connection, _record: object) -> None:
    # Explicit BEGIN covers DDL as well as DML in sqlite3's legacy mode.
    connection.isolation_level = None
    with closing(connection.cursor()) as cursor:
        cursor.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("PRAGMA journal_mode")
        if cursor.fetchone()[0] != "wal":
            cursor.execute("PRAGMA journal_mode = WAL")
            if cursor.fetchone()[0] != "wal":
                raise WorkspaceSchemaError("Workspace requires local SQLite WAL support")
        cursor.execute("PRAGMA synchronous = FULL")


def _begin_sqlite_transaction(connection: Connection) -> None:
    connection.exec_driver_sql("BEGIN")


def _acquire_file_lock(handle: BinaryIO) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
            raise WorkspaceBusyError("Another writer owns the workspace lock") from exc
        raise


class Workspace:
    """Own the database and persistent lock file for a local workspace."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self.database = self.root / _DATABASE_NAME
        self._engine = create_engine(
            URL.create("sqlite", database=str(self.database)), poolclass=NullPool
        )
        event.listen(self._engine, "connect", _configure_sqlite)
        event.listen(self._engine, "begin", _begin_sqlite_transaction)

    def _migration_config(self) -> Config:
        config = Config()
        migrations = Path(__file__).with_name("migrations")
        config.set_main_option("script_location", str(migrations).replace("%", "%%"))
        return config

    def validate_schema(self) -> None:
        expected = tuple(ScriptDirectory.from_config(self._migration_config()).get_heads())
        if not self._schema_is_current(expected):
            raise WorkspaceSchemaError("Workspace database is not initialized.")

    @contextmanager
    def reader(self) -> Iterator[ReadOnlyRepository]:
        """Read a consistent snapshot without configuring or mutating the database."""
        source_uri = f"{self.database.as_uri()}?mode=ro"
        with closing(sqlite3.connect(source_uri, uri=True)) as connection:
            connection.execute("BEGIN")
            yield ReadOnlyRepository(connection)

    def initialize(self) -> None:
        config = self._migration_config()
        expected = tuple(ScriptDirectory.from_config(config).get_heads())

        if self._schema_is_current(expected):
            return

        with self.writer():
            if self._schema_is_current(expected):
                return
            with self._engine.begin() as connection:
                config.attributes["connection"] = connection
                command.upgrade(config, "head")

    def _schema_is_current(self, expected: tuple[str, ...]) -> bool:
        if not self.database.exists():
            return False
        # Check existing databases without switching their journal mode first.
        source_uri = f"{self.database.as_uri()}?mode=ro"
        with closing(sqlite3.connect(source_uri, uri=True)) as connection:
            objects = connection.execute(
                "SELECT type, name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'"
            ).fetchall()
            if not objects:
                return False
            if ("table", "alembic_version") in objects:
                versions = connection.execute(
                    "SELECT version_num FROM alembic_version ORDER BY version_num"
                ).fetchall()
                if tuple(row[0] for row in versions) == expected:
                    return True
        raise WorkspaceSchemaError(
            "Workspace database has an unexpected schema revision. "
            "Validate an isolated copy before upgrading."
        )

    @contextmanager
    def writer(self) -> Iterator[None]:
        """Fail immediately when another process or thread owns the writer lock."""
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(self.root / _LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(descriptor, "r+b") as handle:
            _acquire_file_lock(handle)
            # Closing releases the OS lock. The file stays in place so contenders
            # continue locking the same file even when the preceding writer exits.
            yield

    @contextmanager
    def transaction(self) -> Iterator[Repository]:
        """Commit on normal exit and roll back on any exception."""
        with self._engine.begin() as connection:
            yield Repository(connection)

    def inspect_snapshot(self, path: Path) -> dict:
        """Validate a candidate database without opening it for writes."""
        path = Path(path).resolve(strict=True)
        expected = tuple(ScriptDirectory.from_config(self._migration_config()).get_heads())
        if path == self.database:
            raise WorkspaceSchemaError("Candidate must be separate from the active database.")
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
            if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise WorkspaceSchemaError("Candidate failed SQLite integrity check.")
            if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise WorkspaceSchemaError("Candidate contains broken foreign keys.")
            revisions = tuple(
                row[0] for row in connection.execute("SELECT version_num FROM alembic_version ORDER BY version_num")
            )
            if revisions != expected:
                raise WorkspaceSchemaError("Candidate schema does not match this release.")
            records = connection.execute("SELECT count(*) FROM workflow_documents").fetchone()[0]
            writer = connection.execute(
                "SELECT json_extract(value_json, '$.device'), json_extract(value_json, '$.epoch') "
                "FROM workflow_documents WHERE kind = 'workspace' AND key = 'authority' "
                "AND json_type(value_json, '$.device') = 'text' AND json_type(value_json, '$.epoch') = 'integer'"
            ).fetchone()
            unresolved = connection.execute(
                "SELECT EXISTS(SELECT 1 FROM workflow_documents "
                "WHERE (kind = 'job' AND json_extract(value_json, '$.state') IN ('running', 'paused')) "
                "OR (kind = 'migration' AND json_extract(value_json, '$.state') = 'paused'))"
            ).fetchone()[0]
        return {
            "schema": list(revisions), "records": records, "state": "inspected",
            "writer_device": writer[0] if writer else None,
            "writer_epoch": writer[1] if writer else None,
            "unresolved_operations": bool(unresolved),
        }

    def backup_database(self, target: Path) -> None:
        """Publish a validated SQLite snapshot at a new path.

        The caller holds the workspace writer lock when coordinating a checkpoint
        with other artifacts. The bundle layer is responsible for encryption.
        """
        self.validate_schema()
        target = Path(target).absolute()
        if target.exists():
            raise FileExistsError(target)
        descriptor, temporary_path = tempfile.mkstemp(prefix=".pvm-snapshot-", dir=target.parent)
        os.close(descriptor)
        temporary = Path(temporary_path)
        try:
            source_uri = f"{self.database.as_uri()}?mode=ro"
            with (
                closing(sqlite3.connect(source_uri, uri=True)) as source,
                closing(sqlite3.connect(temporary)) as snapshot,
            ):
                source.backup(snapshot)
                snapshot.execute("PRAGMA journal_mode = DELETE")
                if snapshot.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise WorkspaceSchemaError("SQLite snapshot failed its integrity check")
                if snapshot.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise WorkspaceSchemaError("SQLite snapshot contains broken foreign keys")
                if snapshot.execute("SELECT version_num FROM alembic_version").fetchone() is None:
                    raise WorkspaceSchemaError("SQLite snapshot is missing its Alembic revision")
            os.link(temporary, target)
        finally:
            temporary.unlink()
