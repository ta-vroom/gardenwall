"""Runs only inside the disposable Gardenwall integration image."""
import json
from pathlib import Path
import subprocess
import time
import sys
import socket

WAN = "http://10.0.2.2:18087"


def client():
    for _ in range(120):
        route = subprocess.getoutput("ip -4 route show default")
        if "via 10.10.0.1 " in route:
            break
        time.sleep(1)
    else:
        raise TimeoutError("No DHCP default route")
    device = route.split(" dev ")[1].split()[0]
    info = subprocess.check_output(["ip", "-j", "-4", "addr", "show", device])
    address = json.loads(info)[0]["addr_info"][0]
    print(f"LAN lease {address['local']}, route {route}", flush=True)
    assert address["prefixlen"] == 24
    assert address["local"].startswith("10.10.0.") and 100 <= int(address["local"].split(".")[-1]) <= 199
    assert "10.10.0.1" in subprocess.check_output(["resolvectl", "dns", device], text=True).split()
    for transport in ("+tcp", "+notcp"):
        result = subprocess.check_output(["dig", "@10.10.0.1", "+short", transport, "router.home.arpa.", "A"])
        assert result.strip() == b"10.10.0.1", result
    ptr = subprocess.check_output(["dig", "@10.10.0.1", "+short", "-x", "10.10.0.1"])
    assert ptr.strip() == b"router.home.arpa.", ptr
    subprocess.run(["ping", "-c1", "-W3", "10.10.0.1"], check=True)
    with socket.create_connection(("10.10.0.1", 2222), timeout=10) as ssh:
        assert ssh.recv(128).startswith(b"SSH-")
    # The router listens on this port. A refusal would indicate a missing listener.
    try:
        socket.create_connection(("10.10.0.1", 18088), timeout=3)
    except TimeoutError:
        pass
    else:
        raise AssertionError("firewall allowed a forbidden port")
    body = subprocess.check_output(["curl", "-fsS", "--max-time", "10", WAN + "/client"])
    assert body == b"routed"
    print("GARDENWALL_CLIENT_PASS", flush=True)


if Path("/sys/class/dmi/id/product_name").read_text().strip() == "GardenwallClient":
    client()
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
if subprocess.call(["systemctl", "is-active", "kea-dhcp4.service"]):
    subprocess.run(["ls", "-ldZ", "/etc/kea", "/etc/kea/kea-dhcp4.conf", "/var/lib/kea"])
    raise RuntimeError("Kea did not start")
subprocess.run(["systemctl", "is-active", "unbound.service"], check=True)
assert Path("/var/lib/unbound/root.key").is_file() and not Path("/var/lib/unbound/root.key").is_symlink()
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
history = api("history")
assert history["current_revision"] == 3
assert [r["confirmed"] for r in history["revisions"]] == [True, False, True]
assert len({bytes.fromhex(r["generation_hash"]) for r in history["revisions"]}) == 3
subprocess.run(["nft", "list", "table", "inet", "gardenwall_filter"], check=True)
subprocess.run(["ip", "route", "get", "10.10.0.2"], check=True)
subprocess.run(["systemctl", "is-active", "--quiet", "sshd.socket"], check=True)
assert subprocess.check_output(["systemctl", "show", "gardenwall-routerd", "-p", "NRestarts", "--value"]).strip() == b"0"

with socket.socket() as listener:
    listener.bind(("10.10.0.1", 18088))
    listener.listen()
    print("GARDENWALL_ROUTER_READY", flush=True)
    subprocess.run(["curl", "-fsS", "--max-time", "260", WAN + "/wait"], check=True)
