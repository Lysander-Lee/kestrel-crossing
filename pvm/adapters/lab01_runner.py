"""GCE read-only discovery and pinned SSH dispatch for LAB-01."""

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from ..lab01 import TARGET, Lab01Error, canonical, digest


_BROKER = r'''
import base64
import json
import os
import resource
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
request = json.load(sys.stdin)
identity = request["identity_file"]
if not identity.startswith("/") or identity.startswith("/mnt/"):
    raise SystemExit(2)
identity_path = Path(identity).resolve(strict=True)
info = identity_path.stat()
if (str(identity_path).startswith("/mnt/") or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid() or info.st_mode & 0o077):
    raise SystemExit(2)
runner = Path(request["ansible"])
if not runner.is_absolute() or not runner.is_file():
    raise SystemExit(2)

with tempfile.TemporaryDirectory(prefix="pvm-lab01-", dir="/dev/shm") as directory, \
        os.fdopen(os.memfd_create("pvm-lab01-key", os.MFD_CLOEXEC), "wb") as key_stream:
    root = Path(directory)
    for name, source in request["bundle"].items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    (root / "callbacks").mkdir()
    (root / "callbacks" / "pvm_lab01.py").write_text(request["callback"], encoding="utf-8")
    (root / "lookups").mkdir()
    (root / "lookups" / "pvm_lab01_secret.py").write_text(request["lookup"], encoding="utf-8")
    target = request["target"]
    host_alias = "pvm-lab01-" + request["instance_id"]
    known_hosts = root / "known_hosts"
    known_hosts.write_text(host_alias + " " + target["host_key"] + "\n", encoding="ascii")
    ssh_args = shlex.join([
        "-F", "/dev/null", "-o", "StrictHostKeyChecking=yes",
        "-o", "UserKnownHostsFile=" + str(known_hosts), "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "HostKeyAlias=" + host_alias, "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
        "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no",
        "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
    ])
    inventory = {"all": {"hosts": {"vpn-lab-01": {
        "ansible_connection": "ssh", "ansible_host": target["endpoint"],
        "ansible_user": target["ssh_user"], "ansible_ssh_private_key_file": str(identity_path),
        "ansible_python_interpreter": "/usr/bin/python3", "ansible_ssh_args": ssh_args,
    }}}}
    inventory_path = root / "inventory.json"
    variables_path = root / "variables.json"
    inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
    variables = request["variables"]
    key = variables.pop("lab01_private_key", None)
    if key is not None:
        raw = base64.b64decode(key, validate=True)
        if len(raw) != 32 or not any(raw):
            raise SystemExit(2)
        os.fchmod(key_stream.fileno(), 0o600)
        key_stream.write(key.encode("ascii"))
        key_stream.flush()
        variables["lab01_private_key_fd"] = "/proc/" + str(os.getpid()) + "/fd/" + str(key_stream.fileno())
        del raw, key
    variables_path.write_text(json.dumps(variables), encoding="utf-8")
    config = root / "ansible.cfg"
    config.write_text("[defaults]\nretry_files_enabled = False\n[ssh_connection]\npipelining = True\n", encoding="ascii")
    env = {
        "PATH": "/usr/bin:/bin", "HOME": directory, "TMPDIR": directory,
        "LANG": "C.UTF-8", "ANSIBLE_CONFIG": str(config), "ANSIBLE_HOST_KEY_CHECKING": "True",
        "ANSIBLE_LOCAL_TEMP": str(root / "ansible-tmp"), "ANSIBLE_NOCOLOR": "True",
        "ANSIBLE_STDOUT_CALLBACK": "pvm_lab01", "ANSIBLE_CALLBACK_PLUGINS": str(root / "callbacks"),
        "ANSIBLE_LOOKUP_PLUGINS": str(root / "lookups"),
        "PYTHONDONTWRITEBYTECODE": "1", "PVM_LAB01_BROKER": "1",
    }
    child = subprocess.Popen([
        str(runner), "-i", str(inventory_path), str(root / "deploy.yml"),
        "--extra-vars", "@" + str(variables_path),
    ], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
       start_new_session=True)
    try:
        stdout, _ = child.communicate(timeout=300)
    except subprocess.TimeoutExpired:
        import signal
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.communicate(timeout=10)
        raise SystemExit(3)
    if child.returncode or len(stdout) > 65536:
        raise SystemExit(4)
    print(stdout.decode("utf-8").strip())
'''

_CALLBACK = '''
import json
from ansible.plugins.callback import CallbackBase

class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "pvm_lab01"

    def v2_runner_on_ok(self, result):
        value = result._result.get("ansible_stats", {}).get("data", {}).get("lab01_result")
        if isinstance(value, dict) and set(value) == {"status", "baseline"}:
            self._display.display(json.dumps(value, ensure_ascii=True, separators=(",", ":")))
'''

_LOOKUP = r'''
import base64
import re
from pathlib import Path

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase

class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        if len(terms) != 1 or not re.fullmatch(r"/proc/[1-9][0-9]*/fd/[0-9]+", terms[0]):
            raise AnsibleError("Missing LAB-01 secret descriptor.")
        try:
            with Path(terms[0]).open("rb") as stream:
                key = stream.read(45)
            raw = base64.b64decode(key, validate=True)
            if len(key) != 44 or len(raw) != 32 or not any(raw):
                raise ValueError
            return [key.decode("ascii")]
        except (OSError, ValueError):
            raise AnsibleError("LAB-01 secret descriptor could not be read.") from None
'''


class Lab01Runner:
    def __init__(self, identity_file=None, *, ansible="/usr/bin/ansible-playbook"):
        self.identity_file = identity_file
        self.ansible = ansible
        self.root = Path(__file__).resolve().parents[2] / "ansible" / "lab01"

    def _bundle(self):
        files = [self.root / "deploy.yml", self.root / "library" / "lab01_live.py"]
        for folder in ("tasks", "templates"):
            files.extend(sorted(p for p in (self.root / folder).rglob("*") if p.is_file()
                                and (folder == "tasks" or p.name.startswith("live_"))))
        return {path.relative_to(self.root).as_posix(): path.read_text(encoding="utf-8") for path in files}

    def _bundle_digest(self, bundle):
        application = Path(__file__).resolve().parent.parent / "lab01.py"
        return digest({
            "ansible": bundle, "broker": _BROKER, "callback": _CALLBACK, "lookup": _LOOKUP,
            "ansible_executable": self.ansible,
            "controller": application.read_text(encoding="utf-8"),
            "runner": Path(__file__).read_text(encoding="utf-8"),
        })

    @property
    def implementation_digest(self):
        return self._bundle_digest(self._bundle())

    @staticmethod
    def _cloud():
        executable = shutil.which("gcloud.cmd" if sys.platform == "win32" else "gcloud")
        if not executable:
            raise Lab01Error("Google Cloud CLI is unavailable.")
        try:
            result = subprocess.run([
                executable, "compute", "instances", "describe", TARGET["name"],
                f'--zone={TARGET["zone"]}', f'--project={TARGET["project"]}', "--quiet",
                "--format=json(id,status,canIpForward,networkInterfaces)",
            ], capture_output=True, check=True, timeout=25)
            data = json.loads(result.stdout)
            nic, = data["networkInterfaces"]
            access_config, = nic["accessConfigs"]
            if (data["status"] != "RUNNING" or nic["name"] != "nic0" or nic["stackType"] != "IPV4_ONLY"
                    or access_config["type"] != "ONE_TO_ONE_NAT"):
                raise ValueError
            return {
                "id": str(data["id"]), "endpoint": access_config["natIP"],
                "can_ip_forward": data["canIpForward"], "network": nic["network"].rsplit("/", 1)[-1],
                "subnet": nic["subnetwork"].rsplit("/", 1)[-1],
            }
        except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
            raise Lab01Error("Could not verify the scoped GCE instance and public endpoint.") from None

    def _guest(self, spec, variables, *, expected_implementation=None):
        if not self.identity_file:
            raise Lab01Error("The path of an existing WSL SSH credential is required.")
        bundle = self._bundle()
        if expected_implementation is not None and self._bundle_digest(bundle) != expected_implementation:
            raise Lab01Error("Deployment implementation changed before runner dispatch.")
        payload = {
            "bundle": bundle, "callback": _CALLBACK, "lookup": _LOOKUP,
            "identity_file": self.identity_file, "ansible": self.ansible,
            "instance_id": spec["instance_id"],
            "target": {key: spec[key] for key in ("endpoint", "ssh_user", "host_key")},
            "variables": variables,
        }
        if sys.platform == "win32":
            wsl = shutil.which("wsl.exe")
            if not wsl:
                raise Lab01Error("The configured WSL runner is unavailable.")
            args = [wsl, "--distribution", "Ubuntu", "--exec", "/usr/bin/python3"]
        elif sys.platform == "linux":
            args = [sys.executable]
        else:
            raise Lab01Error("The LAB-01 runner requires Linux or Windows with WSL.")
        try:
            result = subprocess.run([
                *args, "-c", "import base64,sys;exec(base64.b64decode(sys.argv[1]))",
                base64.b64encode(_BROKER.encode()).decode(),
            ], input=canonical(payload), capture_output=True, check=True, timeout=330)
            evidence = json.loads(result.stdout)
            if (not isinstance(evidence, dict) or set(evidence) != {"status", "baseline"}
                    or not isinstance(evidence["baseline"], dict)
                    or evidence["baseline"].get("instance_id") != spec["instance_id"]):
                raise ValueError
            return evidence
        except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
            raise Lab01Error("Could not obtain a verified LAB-01 runner receipt.") from None

    def observe(self, spec):
        cloud = self._cloud()
        if (cloud["id"] != spec["instance_id"] or cloud["endpoint"] != spec["endpoint"]
                or cloud["can_ip_forward"] is not False):
            raise Lab01Error("GCE identity, endpoint or IP forwarding changed.")
        result = self._guest(spec, {
            "lab01_action": "observe", "lab01_instance_id": spec["instance_id"],
        })
        if result["status"] != "observed":
            raise Lab01Error("Unexpected LAB-01 observation status.")
        return {"cloud": cloud, "guest": result["baseline"]}

    def mutate(self, plan, private_key):
        spec = plan["spec"]
        variables = {
            "lab01_action": plan["action"], "lab01_instance_id": spec["instance_id"],
            "lab01_plan_digest": plan["digest"], "lab01_baseline": plan["observation"]["guest"],
            "lab01_ipv4_egress": bool(spec.get("ipv4_egress", False)),
            **{f"lab01_{key}": spec[key] for key in (
                "revision", "server_address", "peer_address", "peer_public_key", "server_public_key", "source_cidr",
            )},
        }
        if private_key is not None:
            variables["lab01_private_key"] = base64.b64encode(private_key).decode()
        return self._guest(spec, variables, expected_implementation=plan["implementation_digest"])
