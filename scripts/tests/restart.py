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
def daemon(directory):
    with tempfile.TemporaryDirectory(dir=directory) as runtime:
        socket = Path(runtime) / "router.sock"
        cmd = [BINARY, "serve", "--mock", "--unix-socket", socket,
               "--no-auth", "--no-git-history", "--checkpoint", directory / "confirmed.json",
               "--config-dir", "config", "--config", "config/router.pkl"]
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
        cfg = api("status")["running"]
        cfg["routing"]["asn"] = 65123
        api("candidate", {"config": cfg})
        api("commit", {"confirm_timeout_secs": 60})
        api("confirm", {})
    with daemon(state) as api:
        assert api("status")["running"] == cfg
        trial = api("status")["running"]
        trial["routing"]["asn"] = 65124
        api("candidate", {"config": trial})
        api("commit", {"confirm_timeout_secs": 60})
        assert api("status")["pending_confirm"]
    with daemon(state) as api:
        assert api("status")["running"] == cfg
        assert not api("status")["pending_confirm"]
print("Confirmed configuration survived process termination and pending changes were discarded")
