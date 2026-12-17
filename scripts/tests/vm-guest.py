"""Runs only inside the disposable Gardenwall integration image."""
import json
from pathlib import Path
import subprocess
import time
import sys

if sys.argv[1:] == ["prepare"]:
    # Use the guest's predictable NIC names, regardless of QEMU PCI ordering.
    conf = Path("/var/lib/gardenwall/config")
    if not (conf / "router.pkl").exists():
        import shutil
        shutil.copytree("/usr/share/gardenwall/config", conf, dirs_exist_ok=True)
        interfaces = conf / "interfaces.pkl"
        devices = sorted(p.name for p in Path("/sys/class/net").iterdir() if (p / "device").exists())
        assert len(devices) == 2
        interfaces.write_text(interfaces.read_text().replace("eth0", devices[0]).replace("eth1", devices[1]))
    sys.exit(0)

SOCKET = Path("/run/gardenwall/test.sock")


def api(path, payload=None):
    args = ["curl", "-fsS", "--max-time", "40", "--unix-socket", SOCKET,
            "http://localhost/api/v1/" + path]
    if payload is not None:
        args.extend(["-H", "Content-Type: application/json", "-d", json.dumps(payload)])
    return json.loads(subprocess.check_output(args))


def wait_for(predicate):
    for _ in range(120):
        if SOCKET.exists():
            try:
                status = api("status")
                if predicate(status):
                    return status
            except subprocess.CalledProcessError:
                pass
        time.sleep(1)
    raise TimeoutError("routerd did not reach the expected state")


def stage(asn):
    cfg = api("status")["running"]
    cfg["routing"]["asn"] = asn
    api("candidate", {"config": cfg})


initial = wait_for(lambda status: status["stages"].get("nftables") == "ok")
base = initial["running"]["routing"]["asn"]
stage(base + 1)
api("commit", {"confirm_timeout_secs": 3})
wait_for(lambda status: status["pending_confirm"] is None and
         status["running"]["routing"]["asn"] == base)
stage(base + 2)
api("commit", {"confirm_timeout_secs": 60})
api("confirm", {})
subprocess.run(["systemctl", "restart", "gardenwall-routerd"], check=True)
restored = wait_for(lambda status: status["running"]["routing"]["asn"] == base + 2)
assert not restored["recovery_error"]
subprocess.run(["nft", "list", "table", "inet", "gardenwall_filter"], check=True)
subprocess.run(["ip", "route", "get", "10.10.0.2"], check=True)
subprocess.run(["systemctl", "is-active", "--quiet", "sshd.socket"], check=True)
assert subprocess.check_output(["systemctl", "show", "gardenwall-routerd", "-p", "NRestarts", "--value"]).strip() == b"0"
