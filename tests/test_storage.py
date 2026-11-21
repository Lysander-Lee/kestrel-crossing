import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from pvm.adapters.storage import Workspace, WorkspaceSchemaError


def test_writer_lock_rejects_a_second_cli_process_then_releases(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path / "workspace")
    workspace.initialize()

    def initialize() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable, "-B", "-m", "pvm",
                "--workspace", str(workspace.root), "--device", "device-fixture", "init",
            ],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    with workspace.writer():
        blocked = initialize()
    assert blocked.returncode == 2
    assert "writer owns the workspace lock" in blocked.stderr

    completed = initialize()
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"device": "device-fixture", "epoch": 1}


def test_snapshot_contains_committed_rows_and_excludes_uncommitted_work(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path / "workspace")
    workspace.initialize()
    snapshot_path = tmp_path / "snapshot.sqlite3"
    committed = {"revision": 1}
    uncommitted = {"revision": 2}

    with workspace.writer():
        with workspace.transaction() as repo:
            repo.put("desired", "node-fixture", committed)
        with workspace.transaction() as repo:
            repo.put("desired", "node-fixture", uncommitted)
            workspace.backup_database(snapshot_path)
        with pytest.raises(FileExistsError):
            workspace.backup_database(snapshot_path)

    with workspace.transaction() as repo:
        assert repo.get("desired", "node-fixture") == uncommitted

    with closing(sqlite3.connect(snapshot_path)) as snapshot:
        assert snapshot.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert snapshot.execute("PRAGMA foreign_key_check").fetchall() == []
        assert snapshot.execute("SELECT version_num FROM alembic_version").fetchone() is not None
        assert snapshot.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        value = snapshot.execute(
            "SELECT value_json FROM workflow_documents WHERE kind = ? AND key = ?",
            ("desired", "node-fixture"),
        ).fetchone()
        assert value is not None
        assert json.loads(value[0]) == committed


def test_snapshot_rejects_database_with_broken_foreign_key(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path / "workspace")
    workspace.initialize()
    snapshot_path = tmp_path / "snapshot.sqlite3"

    with workspace.writer():
        with closing(sqlite3.connect(workspace.database)) as source, source:
            source.execute("PRAGMA foreign_keys = OFF")
            source.execute(
                "INSERT INTO providers (id, kind, alias, status, created_at, credential_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                ("provider-fixture", "fake", "fake", "active", "2026-01-01", "missing-credential"),
            )
        with pytest.raises(WorkspaceSchemaError, match="broken foreign keys"):
            workspace.backup_database(snapshot_path)

    assert not snapshot_path.exists()
    assert list(tmp_path.glob(".pvm-snapshot-*")) == []
