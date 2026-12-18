"""Exercise real daemon restarts against an isolated mock dataplane."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from contextlib import contextmanager

BINARY = os.environ.get("ROUTERD", "target/debug/routerd")


@contextmanager
def daemon(directory, generations=True):
    with tempfile.TemporaryDirectory(dir=directory) as runtime:
        socket = Path(runtime) / "router.sock"
        cmd = [BINARY, "serve", "--mock", "--unix-socket", socket,
               "--no-auth", "--no-git-history", "--checkpoint", directory / "confirmed.cbor"]
        if generations:
            cmd.extend(["--generation-store", directory / "generations"])
        with subprocess.Popen(cmd, env={k: v for k, v in os.environ.items()
                                        if k != "GARDENWALL_AUTH_TOKEN"}) as proc:
            try:
                for _ in range(200):
                    if socket.exists():
                        break
                    if proc.poll() is not None:
                        raise RuntimeError("daemon exited during startup")
                    time.sleep(0.05)
                else:
                    raise TimeoutError("routerd startup timed out")

                def request(endpoint, data=None):
                    args = ["curl", "--max-time", "10", "--fail-with-body", "-sS",
                            "--unix-socket", socket, "http://localhost/api/v1/" + endpoint]
                    if data is not None:
                        args.extend(["-H", "Content-Type: application/json", "--data", json.dumps(data)])
                    return json.loads(subprocess.check_output(args))

                yield request
            finally:
                proc.kill()


with tempfile.TemporaryDirectory() as tmp:
    state = Path(tmp)
    with daemon(state) as api:
        socket, = state.glob("*/router.sock")
        ctl = [os.environ.get("ROUTERCTL", "target/debug/routerctl"), "--url", f"unix://{socket}"]
        snapshot = state / "export.cbor"
        snapshot.write_bytes(subprocess.check_output(ctl + ["export"]))
        module = "config/router.pkl"
        assert snapshot.read_bytes() == subprocess.check_output(
            ctl + ["validate", module, "--format", "cbor"])
        assert not json.loads(subprocess.check_output(ctl + ["diff", module]))["has_changes"]
        assert not api("status")["has_candidate"]
        subprocess.check_output(ctl + ["stage", snapshot])
        conflict = subprocess.run(ctl + ["apply", module], capture_output=True)
        assert conflict.returncode and b"already staged" in conflict.stderr
        assert api("status")["has_candidate"]
        subprocess.check_output(ctl + ["discard"])
        subprocess.check_output(ctl + ["apply", module, "--confirm-timeout", "60"])
        subprocess.check_output(ctl + ["confirm"])
    with daemon(state) as api:
        assert api("status")["revision"] == 2
        assert not api("status")["pending_confirm"]

with tempfile.TemporaryDirectory() as tmp:
    state = Path(tmp)
    with daemon(state, generations=False) as api:
        old = api("status")["running"]
        old["routing"]["asn"] = 65122
        api("candidate", {"config": old})
        api("commit", {})
    with daemon(state) as api:
        assert api("status")["running"] == old
        cfg = api("status")["running"]
        cfg["routing"]["asn"] = 65123
        cfg["network"] = {
            "routes": [{"interface": "wan0", "destination": "0.0.0.0/0",
                        "gateway": "203.0.113.1", "metric": 100}],
            "pools": [{"interface": "lan0", "start": "10.10.0.100", "end": "10.10.0.199",
                       "lease": 43200, "reservations": []}],
            "dns": ["lan0"], "dnssec": True, "forwarders": [], "records": [],
            "ntpServers": ["pool.ntp.org"], "ntpLan": [], "ipv6": [], "vlans": [],
            "forwards": [{"wan": "wan0", "lan": "lan0", "protocol": "tcp",
                          "port": 8443, "target": "10.10.0.5", "targetPort": 443}],
        }
        api("candidate", {"config": cfg})
        api("commit", {"confirm_timeout_secs": 60})
        api("confirm", {})
        history = api("history")
        assert history["current_revision"] == 2
        assert len({bytes.fromhex(r["generation_hash"]) for r in history["revisions"]}) == 2
    with daemon(state) as api:
        assert api("status")["running"] == cfg
        assert api("history") == history
        trial = api("status")["running"]
        trial["routing"]["asn"] = 65124
        trial["network"]["pools"][0]["lease"] = 3600
        trial["network"]["ntpLan"] = ["lan0"]
        trial["network"]["forwards"].clear()
        api("candidate", {"config": trial})
        api("commit", {"confirm_timeout_secs": 60})
        assert api("status")["pending_confirm"]
    with daemon(state) as api:
        assert api("status")["running"] == cfg
        assert not api("status")["pending_confirm"]
        assert api("history")["current_revision"] == 2
        assert not api("history")["revisions"][2]["confirmed"]
        api("rollback", {"revision": 1})
    with daemon(state) as api:
        assert api("status")["running"] == old
        snapshot = api("running")["config"]
        snapshot["routing"]["asn"] = 65125
        api("commit", {"config": snapshot})
        assert api("history")["current_revision"] == 4
    with daemon(state) as api:
        assert api("running")["config"] == snapshot
        api("rollback", {"revision": 2})
        assert api("status")["running"] == cfg
print("Checkpoint migration, confirmation, pending recovery, direct apply and persistent rollback passed")
