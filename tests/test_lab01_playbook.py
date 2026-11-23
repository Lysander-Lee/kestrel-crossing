import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK = PROJECT_ROOT / "ansible" / "lab01" / "playbook.yml"
RESOURCE_FILES = {"wg0.conf", "pvm-lab01.nft", "package-state", "service-state"}
MANAGED_FILES = RESOURCE_FILES | {"applied-revision"}


@pytest.fixture(scope="module")
def ansible_playbook():
    if os.name != "posix":
        pytest.skip("Use a Linux or WSL Ansible controller to run the LAB-01 fixture")

    executable = Path(sys.executable).with_name("ansible-playbook")
    if executable.is_file():
        return str(executable)

    executable_on_path = shutil.which("ansible-playbook")
    if executable_on_path is None:
        pytest.skip("The LAB-01 fixture requires ansible-core on the local controller")
    return executable_on_path


@pytest.fixture
def lab_fixture():
    with tempfile.TemporaryDirectory(prefix="pvm-lab01-", dir="/tmp") as folder:
        yield Path(folder)


def run_playbook(ansible_playbook, *, check_mode=False, start_at_task=None, **variables):
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith("ANSIBLE_")
    }
    environment.update(
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_STDOUT_CALLBACK="default",
    )
    arguments = [ansible_playbook, "-i", "localhost,", str(PLAYBOOK), "-e", json.dumps(variables)]
    if check_mode:
        arguments.append("--check")
    if start_at_task is not None:
        arguments.extend(["--start-at-task", start_at_task])
    with tempfile.NamedTemporaryFile(suffix=".cfg") as config:
        environment["ANSIBLE_CONFIG"] = config.name
        return subprocess.run(
            arguments,
            cwd=PROJECT_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )


def assert_success(result, *, unchanged=False):
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    recap = re.search(r"^localhost\s*:\s*ok=\d+\s+changed=(\d+)", output, re.MULTILINE)
    assert recap is not None, output
    assert (int(recap[1]) == 0) is unchanged, output


def assert_rejected(result):
    output = result.stdout + result.stderr
    assert result.returncode != 0 and "failed=1" in output, output


def file_snapshot(directory):
    return {
        path.name: (path.read_bytes(), stat.S_IMODE(path.stat().st_mode), path.stat().st_mtime_ns)
        for path in directory.iterdir()
    }


def file_contents_and_modes(directory):
    return {name: contents[:2] for name, contents in file_snapshot(directory).items()}


def test_missing_fixture_and_non_offline_scope_are_rejected(ansible_playbook, lab_fixture):
    assert_rejected(run_playbook(ansible_playbook, lab01_action="install"))
    assert_rejected(
        run_playbook(
            ansible_playbook,
            lab01_action="install",
            lab01_scope="live",
            lab01_fixture_dir=str(lab_fixture),
        )
    )
    assert not list(lab_fixture.iterdir())


def test_start_at_task_cannot_bypass_local_connection_guard(ansible_playbook, lab_fixture):
    result = run_playbook(
        ansible_playbook,
        start_at_task="Reconcile the simulated WireGuard tunnel",
        ansible_connection="ssh",
        lab01_action="install",
        lab01_fixture_dir=str(lab_fixture),
    )
    assert_success(result, unchanged=True)
    assert "skipping: [localhost]" in result.stdout
    assert not list(lab_fixture.iterdir())


def test_install_verify_and_uninstall_converge(ansible_playbook, lab_fixture):
    variables = {"lab01_fixture_dir": str(lab_fixture), "lab01_revision": "lab01-acceptance"}
    sentinel = lab_fixture / "unrelated.conf"
    sentinel.write_text("unmanaged\n", encoding="utf-8")

    assert_success(run_playbook(ansible_playbook, lab01_action="install", **variables))
    installed = file_snapshot(lab_fixture)
    assert installed.keys() == MANAGED_FILES | {sentinel.name}
    assert installed["wg0.conf"][1] == 0o600
    revision = json.loads(installed["applied-revision"][0])
    assert revision["revision"] == "lab01-acceptance"
    assert revision["files"].keys() == RESOURCE_FILES
    assert json.loads(installed["package-state"][0]) == {"wireguard-tools": "present"}
    assert json.loads(installed["service-state"][0]) == {
        "unit": "wg-quick@wg0.service",
        "active": True,
        "enabled": True,
    }

    assert_success(run_playbook(ansible_playbook, lab01_action="install", **variables), unchanged=True)
    assert_success(run_playbook(ansible_playbook, lab01_action="verify", **variables), unchanged=True)
    assert file_snapshot(lab_fixture) == installed

    assert_success(run_playbook(ansible_playbook, lab01_action="uninstall", **variables))
    assert_success(run_playbook(ansible_playbook, lab01_action="uninstall", **variables), unchanged=True)
    assert file_snapshot(lab_fixture) == {sentinel.name: installed[sentinel.name]}


def test_check_mode_predicts_without_writing(ansible_playbook, lab_fixture):
    variables = {"lab01_fixture_dir": str(lab_fixture)}
    assert_success(run_playbook(ansible_playbook, lab01_action="install", check_mode=True, **variables))
    assert not list(lab_fixture.iterdir())

    assert_success(run_playbook(ansible_playbook, lab01_action="install", **variables))
    installed = file_snapshot(lab_fixture)
    assert_success(run_playbook(ansible_playbook, lab01_action="install", check_mode=True, **variables), unchanged=True)
    assert_success(run_playbook(ansible_playbook, lab01_action="uninstall", check_mode=True, **variables))
    assert file_snapshot(lab_fixture) == installed


def test_known_update_failure_restores_previous_revision(ansible_playbook, lab_fixture):
    variables = {"lab01_fixture_dir": str(lab_fixture), "lab01_action": "install"}
    assert_success(run_playbook(ansible_playbook, lab01_revision="lab01-before", **variables))
    previous = file_contents_and_modes(lab_fixture)

    failed = run_playbook(
        ansible_playbook,
        lab01_revision="lab01-after",
        lab01_peer_address="192.0.2.3/32",
        lab01_fixture_failure="start",
        **variables,
    )
    assert_rejected(failed)
    assert file_contents_and_modes(lab_fixture) == previous
    assert_success(
        run_playbook(
            ansible_playbook,
            lab01_revision="lab01-before",
            lab01_fixture_dir=str(lab_fixture),
            lab01_action="verify",
        ),
        unchanged=True,
    )


def test_known_first_install_failure_leaves_no_managed_files(ansible_playbook, lab_fixture):
    assert_rejected(
        run_playbook(
            ansible_playbook,
            lab01_action="install",
            lab01_fixture_dir=str(lab_fixture),
            lab01_fixture_failure="start",
        )
    )
    assert not list(lab_fixture.iterdir())


def test_changed_configuration_blocks_verify_and_uninstall(ansible_playbook, lab_fixture):
    variables = {"lab01_fixture_dir": str(lab_fixture)}
    assert_success(run_playbook(ansible_playbook, lab01_action="install", **variables))
    with (lab_fixture / "wg0.conf").open("a", encoding="utf-8") as config:
        config.write("# Unmanaged edit\n")
    drifted = file_snapshot(lab_fixture)

    for action in ("verify", "uninstall"):
        assert_rejected(run_playbook(ansible_playbook, lab01_action=action, **variables))
        assert file_snapshot(lab_fixture) == drifted


def test_unknown_result_blocks_retry_verify_and_uninstall(ansible_playbook, lab_fixture):
    variables = {"lab01_fixture_dir": str(lab_fixture), "lab01_revision": "lab01-uncertain"}
    assert_rejected(
        run_playbook(ansible_playbook, lab01_action="install", lab01_fixture_failure="unknown", **variables)
    )
    pending = file_snapshot(lab_fixture)
    journal = json.loads(pending["pending-operation"][0])
    assert journal["before"] == {}
    assert journal["desired"].keys() == RESOURCE_FILES

    for action in ("install", "verify", "uninstall"):
        assert_rejected(run_playbook(ansible_playbook, lab01_action=action, **variables))
        assert file_snapshot(lab_fixture) == pending
