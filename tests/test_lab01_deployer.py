import base64
import json
import os
import shutil
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from pvm.adapters.lab01_runner import Lab01Runner
from pvm.lab01 import Journal, Lab01Error, approve_plan, build_plan, execute_plan


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEPLOY_PLAYBOOK = PROJECT_ROOT / "ansible" / "lab01" / "deploy.yml"
NOW = 1_800_000_000
IMPLEMENTATION_DIGEST = "a" * 64
SYNTHETIC_SECRET = bytes(range(1, 33))


@pytest.fixture
def lab_spec():
    key_type = b"ssh-ed25519"
    host_key = len(key_type).to_bytes(4, "big") + key_type + (32).to_bytes(4, "big") + b"\x03" * 32
    return {
        "instance_id": "123",
        "endpoint": "203.0.113.1",
        "ssh_user": "labuser",
        "host_key": "ssh-ed25519 " + base64.b64encode(host_key).decode("ascii"),
        "source_cidr": "203.0.113.44/32",
        "server_address": "192.0.2.1/24",
        "peer_address": "192.0.2.2/32",
        "server_public_key": base64.b64encode(b"\x01" * 32).decode("ascii"),
        "peer_public_key": base64.b64encode(b"\x02" * 32).decode("ascii"),
        "revision": "v1",
        "secret_ref": {
            "logical_key_id": "node",
            "version": 1,
            "kind": "wireguard-private-key",
            "fingerprint": None,
            "custody": "local",
        },
    }


@pytest.fixture
def observation(lab_spec):
    return {
        "observed_at": NOW,
        "cloud": {
            "id": lab_spec["instance_id"],
            "endpoint": lab_spec["endpoint"],
            "can_ip_forward": False,
            "network": "default",
            "subnet": "default",
        },
        "guest": {"instance_id": lab_spec["instance_id"], "state": "absent"},
    }


class Runner:
    implementation_digest = IMPLEMENTATION_DIGEST

    def __init__(self, observation, *, lose_reply=False):
        self.observation = {name: deepcopy(observation[name]) for name in ("cloud", "guest")}
        self.lose_reply = lose_reply
        self.calls = []
        self.mutations = 0

    def observe(self, spec):
        self.calls.append("observe")
        assert spec["instance_id"] == self.observation["cloud"]["id"]
        return deepcopy(self.observation)

    def mutate(self, plan, secret_bytes):
        self.calls.append("mutate")
        self.mutations += 1
        assert secret_bytes == SYNTHETIC_SECRET
        self.observation["guest"]["state"] = "active"
        if self.lose_reply:
            raise TimeoutError("synthetic runner acknowledgement was lost")
        return {"status": "applied", "baseline": deepcopy(self.observation["guest"])}


def proposed_install(lab_spec, observation):
    return build_plan(lab_spec, observation, "install", now=NOW, implementation_digest=IMPLEMENTATION_DIGEST)


def reject_secret_lookup(_):
    pytest.fail("A failed approval or preflight must not resolve the node private key")


def registered_approval(plan, journal, *, now=NOW + 1):
    approval = approve_plan(plan, plan["digest"], now=now)
    journal.record_approval(plan, approval)
    return approval


def test_plan_digest_and_approval_are_bound_to_target(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    assert proposed_install(deepcopy(lab_spec), deepcopy(observation))["digest"] == plan["digest"]
    with pytest.raises(Lab01Error):
        approve_plan(plan, "0" * 64, now=NOW + 1)
    journal = Journal(tmp_path / "journal.db")
    approval = registered_approval(plan, journal)

    other_spec = {**lab_spec, "instance_id": "456"}
    other_observation = deepcopy(observation)
    other_observation["cloud"]["id"] = "456"
    other_observation["guest"]["instance_id"] = "456"
    other_plan = proposed_install(other_spec, other_observation)
    assert other_plan["digest"] != plan["digest"]

    runner = Runner(other_observation)
    with pytest.raises(Lab01Error):
        execute_plan(
            other_plan, approval, runner, journal, reject_secret_lookup,
            clock=lambda: NOW + 2,
        )
    assert runner.calls == []


def test_expired_approval_prevents_secret_lookup_and_mutation(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    journal = Journal(tmp_path / "journal.db")
    approval = registered_approval(plan, journal)
    runner = Runner(observation)
    with pytest.raises(Lab01Error):
        execute_plan(
            plan, approval, runner, journal, reject_secret_lookup,
            clock=lambda: approval["expires_at"],
        )
    assert runner.calls == []


def test_valid_approval_document_without_journal_record_cannot_dispatch(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    approval = approve_plan(plan, plan["digest"], now=NOW + 1)
    runner = Runner(observation)
    with pytest.raises(Lab01Error):
        execute_plan(
            plan, approval, runner, Journal(tmp_path / "new-journal.db"), reject_secret_lookup,
            clock=lambda: NOW + 2,
        )
    assert runner.calls == []


def test_expiry_during_reobservation_prevents_dispatch(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    journal = Journal(tmp_path / "journal.db")
    approval = registered_approval(plan, journal)
    now = NOW + 2

    class SlowRunner(Runner):
        def observe(self, spec):
            nonlocal now
            now = approval["expires_at"]
            return super().observe(spec)

    runner = SlowRunner(observation)
    with pytest.raises(Lab01Error):
        execute_plan(
            plan, approval, runner, journal, reject_secret_lookup,
            clock=lambda: now,
        )
    assert runner.calls == ["observe"]


def test_expiry_while_reserving_dispatch_does_not_leave_unknown_state(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    now = NOW + 2

    class WaitingJournal(Journal):
        def begin(self, plan, approval):
            super().begin(plan, approval)
            nonlocal now
            now = approval["expires_at"]

    journal = WaitingJournal(tmp_path / "journal.db")
    approval = registered_approval(plan, journal)
    runner = Runner(observation)
    with pytest.raises(Lab01Error, match="expired before dispatch"):
        execute_plan(plan, approval, runner, journal, lambda _: SYNTHETIC_SECRET, clock=lambda: now)
    assert runner.calls == ["observe"]
    assert journal.status(lab_spec["instance_id"]) == {plan["digest"]: "expired"}


def test_guest_pending_is_observable_but_cannot_produce_a_plan(lab_spec, observation):
    observation["guest"]["pending"] = True
    with pytest.raises(Lab01Error, match="unresolved LAB-01 operation"):
        proposed_install(lab_spec, observation)


@pytest.mark.parametrize("drift", ["cloud", "guest"])
def test_observed_drift_prevents_secret_lookup_and_mutation(lab_spec, observation, tmp_path, drift):
    plan = proposed_install(lab_spec, observation)
    journal = Journal(tmp_path / "journal.db")
    approval = registered_approval(plan, journal)
    runner = Runner(observation)
    if drift == "cloud":
        runner.observation["cloud"]["can_ip_forward"] = True
    else:
        runner.observation["guest"]["state"] = "unexpected existing state"
    with pytest.raises(Lab01Error):
        execute_plan(
            plan, approval, runner, journal, reject_secret_lookup,
            clock=lambda: NOW + 2,
        )
    assert runner.calls == ["observe"]


def test_approved_install_resolves_secret_after_observe_and_rechecks_post_state(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    journal_path = tmp_path / "journal.db"
    journal = Journal(journal_path)
    approval = registered_approval(plan, journal)
    runner = Runner(observation)

    def resolve(reference):
        assert runner.calls == ["observe"]
        assert reference == lab_spec["secret_ref"]
        return SYNTHETIC_SECRET

    status = execute_plan(plan, approval, runner, journal, resolve, clock=lambda: NOW + 2)
    assert status == "applied"
    assert runner.calls == ["observe", "mutate", "observe"]
    encoded_secret = base64.b64encode(SYNTHETIC_SECRET)
    assert encoded_secret not in json.dumps({"plan": plan, "approval": approval}).encode()
    for journal_file in tmp_path.glob("journal.db*"):
        assert SYNTHETIC_SECRET not in journal_file.read_bytes()
        assert encoded_secret not in journal_file.read_bytes()


def test_lost_mutation_ack_blocks_retry_after_journal_reopen(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    runner = Runner(observation, lose_reply=True)
    journal_path = tmp_path / "journal.db"
    journal = Journal(journal_path)
    approval = registered_approval(plan, journal)

    with pytest.raises(Lab01Error):
        execute_plan(
            plan, approval, runner, journal, lambda _: SYNTHETIC_SECRET,
            clock=lambda: NOW + 2,
        )
    assert runner.mutations == 1

    next_observation = {"observed_at": NOW, **runner.observe(lab_spec)}
    next_plan = proposed_install({**lab_spec, "revision": "v2"}, next_observation)
    reopened_journal = Journal(journal_path)
    next_approval = approve_plan(next_plan, next_plan["digest"], now=NOW + 3)
    with pytest.raises(Lab01Error, match="manual reconciliation"):
        reopened_journal.record_approval(next_plan, next_approval)
    with pytest.raises(Lab01Error, match="manual reconciliation"):
        execute_plan(
            plan, approval, runner, reopened_journal, reject_secret_lookup,
            clock=lambda: NOW + 4,
        )
    assert runner.mutations == 1


def test_receipt_mismatch_leaves_target_paused(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    journal_path = tmp_path / "journal.db"
    journal = Journal(journal_path)
    approval = registered_approval(plan, journal)

    class InconsistentRunner(Runner):
        def mutate(self, plan, secret_bytes):
            outcome = super().mutate(plan, secret_bytes)
            outcome["baseline"]["state"] = "unexpected"
            return outcome

    runner = InconsistentRunner(observation)
    with pytest.raises(Lab01Error):
        execute_plan(
            plan, approval, runner, journal, lambda _: SYNTHETIC_SECRET,
            clock=lambda: NOW + 2,
        )
    assert runner.calls == ["observe", "mutate", "observe"]
    with pytest.raises(Lab01Error, match="manual reconciliation"):
        Journal(journal_path).assert_available(plan, approval)


def test_rollback_with_residual_package_remains_pending(lab_spec, observation, tmp_path):
    plan = proposed_install(lab_spec, observation)
    journal = Journal(tmp_path / "journal.db")
    approval = registered_approval(plan, journal)

    class PartialRollbackRunner(Runner):
        def mutate(self, plan, secret_bytes):
            self.calls.append("mutate")
            self.observation["guest"]["wireguard_tools"] = "left-installed"
            return {"status": "rolled_back", "baseline": deepcopy(self.observation["guest"])}

    runner = PartialRollbackRunner(observation)
    with pytest.raises(Lab01Error, match="outcome is unknown"):
        execute_plan(plan, approval, runner, journal, lambda _: SYNTHETIC_SECRET, clock=lambda: NOW + 2)
    assert journal.status(lab_spec["instance_id"]) == {plan["digest"]: "pending"}


@pytest.mark.skipif(sys.platform != "linux", reason="CLI fixture uses a POSIX executable")
def test_cli_reports_runner_preflight_failure_without_traceback(lab_spec, tmp_path):
    workspace = tmp_path / "operator"
    workspace.mkdir(mode=0o700)
    (workspace / "lab01-spec.json").write_text(json.dumps(lab_spec), encoding="utf-8")
    fake_gcloud = tmp_path / "gcloud"
    fake_gcloud.write_text("#!/bin/sh\nprintf synthetic-cloud-error >&2\nexit 1\n", encoding="utf-8")
    fake_gcloud.chmod(0o700)
    result = subprocess.run(
        [sys.executable, "-m", "pvm.lab01", "--workspace", str(workspace), "observe",
         "--identity-file", str(tmp_path / "unused")],
        cwd=PROJECT_ROOT, env={**os.environ, "HOME": str(tmp_path), "PATH": str(tmp_path)},
        capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 1
    assert result.stderr.strip() == "Could not verify the scoped GCE instance and public endpoint."
    assert not (workspace / "lab01-observation.json").exists()


def test_broker_keeps_secret_in_anonymous_fd_and_pins_ssh(lab_spec, observation, tmp_path):
    if sys.platform != "linux" or not hasattr(os, "memfd_create") or not Path("/dev/shm").is_dir():
        pytest.skip("The local broker requires Linux with memfd and tmpfs")

    fake_identity = tmp_path / "fixture-identity"
    fake_identity.write_text("Synthetic placeholder only\n", encoding="utf-8")
    fake_identity.chmod(0o600)

    fake_ansible = tmp_path / "fake-ansible-playbook"
    fake_ansible.write_text(
        """#!/usr/bin/python3
import base64
import json
import os
import sys
from pathlib import Path

secret = base64.b64encode(bytes(range(1, 33))).decode()
assert not any(secret in arg for arg in sys.argv)
assert not any(secret in val for val in os.environ.values())
extra_vars = sys.argv[sys.argv.index('--extra-vars') + 1]
with open(extra_vars[1:], encoding='utf-8') as fd:
    request = json.load(fd)
assert 'lab01_private_key' not in request
assert secret not in json.dumps(request)
secret_path = request['lab01_private_key_fd']
assert secret_path.startswith('/proc/')
assert os.readlink(secret_path).startswith('/memfd:')
assert Path(secret_path).read_text() == secret
inventory_path = Path(sys.argv[sys.argv.index('-i') + 1])
host = json.loads(inventory_path.read_text())['all']['hosts']['vpn-lab-01']
assert host['ansible_host'] == '203.0.113.1'
assert 'StrictHostKeyChecking=yes' in host['ansible_ssh_args']
assert 'HostKeyAlias=pvm-lab01-123' in host['ansible_ssh_args']
assert 'HostKeyAlgorithms=ssh-ed25519' in host['ansible_ssh_args']
assert 'pvm-lab01-123 ssh-ed25519 ' in (inventory_path.parent / 'known_hosts').read_text()
print(json.dumps({'status': 'applied', 'baseline': {'instance_id': '123', 'state': 'active'}}))
""",
        encoding="utf-8",
    )
    fake_ansible.chmod(0o700)
    runner = Lab01Runner(str(fake_identity), ansible=str(fake_ansible))
    plan = build_plan(lab_spec, observation, "install", now=NOW, implementation_digest=runner.implementation_digest)
    assert runner.mutate(plan, SYNTHETIC_SECRET) == {
        "status": "applied",
        "baseline": {"instance_id": "123", "state": "active"},
    }


@pytest.fixture
def ansible_executable():
    if os.name != "posix":
        pytest.skip("Use a Linux or WSL Ansible controller")
    executable = Path(sys.executable).with_name("ansible-playbook")
    if not executable.is_file():
        executable = shutil.which("ansible-playbook")
        if executable is None:
            pytest.skip("Ansible Core is required for the playbook syntax check")
    return str(executable)


def test_ansible_reads_broker_fd_and_returns_only_the_public_receipt(
    lab_spec, observation, tmp_path, monkeypatch, ansible_executable,
):
    if sys.platform != "linux" or not hasattr(os, "memfd_create") or not Path("/dev/shm").is_dir():
        pytest.skip("The local broker requires Linux with memfd and tmpfs")

    fake_identity = tmp_path / "fixture-identity"
    fake_identity.write_text("Synthetic placeholder only\n", encoding="utf-8")
    fake_identity.chmod(0o600)
    runner = Lab01Runner(str(fake_identity), ansible=ansible_executable)
    verify_playbook = """---
- hosts: all
  gather_facts: false
  tasks:
    - name: Validate the synthetic secret delivered by the local broker
      ansible.builtin.assert:
        that:
          - lookup('pvm_lab01_secret', lab01_private_key_fd) | b64decode | length == 32
      no_log: true
    - name: Publish only the synthetic public receipt
      ansible.builtin.set_stats:
        data:
          lab01_result:
            status: applied
            baseline:
              instance_id: "123"
              state: active
"""
    monkeypatch.setattr(runner, "_bundle", lambda: {"deploy.yml": verify_playbook})
    plan = build_plan(lab_spec, observation, "install", now=NOW, implementation_digest=runner.implementation_digest)
    assert runner.mutate(plan, SYNTHETIC_SECRET) == {
        "status": "applied",
        "baseline": {"instance_id": "123", "state": "active"},
    }


@pytest.fixture
def ansible_deployer(tmp_path, ansible_executable):

    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\n", encoding="utf-8")
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith("ANSIBLE_")
    }
    environment.update(
        ANSIBLE_CONFIG=str(config),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_SSH_EXECUTABLE=os.devnull,
        ANSIBLE_BECOME_EXE=os.devnull,
    )
    def run(*options):
        return subprocess.run(
            [ansible_executable, "-i", "localhost,", str(DEPLOY_PLAYBOOK), *options],
            cwd=PROJECT_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    return run


def test_deploy_playbook_syntax(ansible_deployer):
    result = ansible_deployer("--syntax-check")
    assert result.returncode == 0, result.stdout + result.stderr


def test_deploy_playbook_rejects_unbound_inventory_before_connection(ansible_deployer):
    result = ansible_deployer()
    output = result.stdout + result.stderr
    assert result.returncode != 0 and "failed=1" in output, output
    assert "LAB-01 requires its single approved SSH inventory" in output
    assert "unreachable=0" in output


def test_start_at_task_cannot_bypass_deploy_playbooks_boundary(ansible_deployer):
    result = ansible_deployer(
        "--start-at-task",
        "Read or reconcile LAB-01",
        "-e",
        json.dumps({"ansible_connection": "ssh", "lab01_action": "observe"}),
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "skipping: [localhost]" in output
    assert "changed=0" in output and "unreachable=0" in output


def test_lab01_live_observe_tolerates_empty_iproute2_wireguard_link_objects(monkeypatch, tmp_path):
    import importlib.util
    import types

    fake_ansible = types.ModuleType("ansible")
    fake_mu = types.ModuleType("ansible.module_utils")
    fake_basic = types.ModuleType("ansible.module_utils.basic")
    fake_basic.AnsibleModule = object
    monkeypatch.setitem(sys.modules, "ansible", fake_ansible)
    monkeypatch.setitem(sys.modules, "ansible.module_utils", fake_mu)
    monkeypatch.setitem(sys.modules, "ansible.module_utils.basic", fake_basic)

    module_path = PROJECT_ROOT / "ansible" / "lab01" / "library" / "lab01_live.py"
    spec = importlib.util.spec_from_file_location("lab01_live_regression", module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    forwarding = tmp_path / "ip_forward"
    forwarding.write_text("0\n", encoding="ascii")
    monkeypatch.setattr(mod, "FORWARDING", forwarding)
    monkeypatch.setattr(mod, "FILES", ())
    monkeypatch.setattr(mod, "PENDING", tmp_path / "pending.json")
    monkeypatch.setattr(mod, "stable_id", lambda: "123")
    monkeypatch.setattr(mod, "nft_observation", lambda: ("a" * 64, None))
    monkeypatch.setattr(mod, "observed_owner", lambda expected_id: None)
    monkeypatch.setattr(mod, "ufw_is_enabled", lambda: False)
    monkeypatch.setattr(mod, "unit_state", lambda name: {
        "ActiveState": "inactive", "UnitFileState": "disabled",
        "LoadState": "loaded", "FragmentPath": "", "DropInPaths": "",
    })
    monkeypatch.setattr(
        mod, "package_version",
        lambda name: "1.0.20210914-1ubuntu4" if name == "wireguard-tools" else "1.0.9-1ubuntu0.1",
    )
    monkeypatch.setattr(mod.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"})

    def fake_run(*args, **kwargs):
        if args == (mod.IP, "-j", "-4", "route", "show", "table", "all"):
            return "[]"
        if args == (mod.IP, "-j", "link", "show"):
            return "[{}, {}]"
        if args == (mod.IP, "-j", "link", "show", "type", "wireguard"):
            return "[{}, {}]"
        if args == (mod.IP, "-j", "-4", "address", "show"):
            return "[]"
        if args[:2] == ("/usr/sbin/modinfo", "-F"):
            return "/lib/modules/7.0.0-1017-gcp/kernel/drivers/net/wireguard/wireguard.ko.zst"
        if args[:1] == ("/usr/bin/ss",):
            return ""
        raise AssertionError(f"Unexpected command: {args}")

    monkeypatch.setattr(mod, "run", fake_run)
    result = mod.observe("123")
    assert result["wireguard_tools"] == "1.0.20210914-1ubuntu4"
    assert result["wg0_exists"] is False
    assert result["wg0_public_key"] == ""


def test_round2_ipv4_egress_spec_validation_and_nftables_rules(lab_spec, monkeypatch):
    import importlib.util
    import types

    from pvm.lab01 import validate_spec

    egress_spec = {
        **lab_spec,
        "server_address": "10.200.0.1/24",
        "peer_address": "10.200.0.2/32",
        "ipv4_egress": True,
    }
    validate_spec(egress_spec)
    with pytest.raises(Lab01Error):
        validate_spec({**lab_spec, "ipv4_egress": "yes"})

    fake_ansible = types.ModuleType("ansible")
    fake_mu = types.ModuleType("ansible.module_utils")
    fake_basic = types.ModuleType("ansible.module_utils.basic")
    fake_basic.AnsibleModule = object
    monkeypatch.setitem(sys.modules, "ansible", fake_ansible)
    monkeypatch.setitem(sys.modules, "ansible.module_utils", fake_mu)
    monkeypatch.setitem(sys.modules, "ansible.module_utils.basic", fake_basic)

    module_path = PROJECT_ROOT / "ansible" / "lab01" / "library" / "lab01_live.py"
    spec = importlib.util.spec_from_file_location("lab01_live_egress_test", module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    desired = mod.desired_config(egress_spec)
    assert desired["ipv4_egress"] is True
    rules = mod.render_rules(desired).decode("utf-8")
    assert "chain postrouting" in rules
    assert 'oifname "ens4" ip saddr 10.200.0.2/32 masquerade' in rules
    assert "169.254.0.0/16" in rules
    assert "10.0.0.0/8" in rules
    assert 'iifname "wg0" meta nfproto != ipv4 drop' in rules


def test_render_clash_profile_produces_standalone_wireguard_yaml(lab_spec):
    from pvm.lab01 import render_clash_profile

    yaml_text = render_clash_profile(lab_spec, SYNTHETIC_SECRET)
    assert "type: wireguard" in yaml_text
    assert f"server: {lab_spec['endpoint']}" in yaml_text
    assert "port: 51820" in yaml_text
    assert "ip: 192.0.2.2" in yaml_text
    assert f'public-key: "{lab_spec["server_public_key"]}"' in yaml_text
    assert 'name: "Personal VPN"' in yaml_text
    assert "GEOIP,CN,DIRECT" in yaml_text
    assert "MATCH,Personal VPN" in yaml_text
