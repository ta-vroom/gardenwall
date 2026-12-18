"""Runs only inside the disposable Gardenwall integration image."""
import json
from pathlib import Path
import subprocess
import time
import sys
import socket
import runpy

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
    args = ["curl", "--fail-with-body", "-sS", "--max-time", "40", "--unix-socket", SOCKET,
            "http://localhost/api/v1/" + path]
    if payload is not None:
        args.extend(["-H", "Content-Type: application/json", "-d", json.dumps(payload)])
    result = subprocess.run(args, stdout=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(f"{path} failed: {result.stdout!r}")
    return json.loads(result.stdout)


def wait_for(predicate, attempts=120):
    for _ in range(attempts):
        if SOCKET.exists():
            try:
                status = api("status")
                if predicate(status):
                    return status
            except RuntimeError:
                pass
        time.sleep(1)
    raise TimeoutError("routerd did not reach the expected state")


def stage(asn, temporary=False):
    cfg = api("status")["running"]
    cfg["routing"]["asn"] = asn
    if temporary:
        network = cfg["network"]
        cfg["interfaces"]["guest"] = {"device": "guest20", "zone": "lan",
                                      "addresses": ["10.20.0.1/24"], "fastPath": False}
        cfg["interfaces"]["vpn"] = {"device": "gwtest", "zone": "lan",
                                    "addresses": ["10.22.0.1/24"], "fastPath": False}
        key = Path("/var/lib/gardenwall/secrets/test-key")
        key.parent.mkdir(mode=0o700, exist_ok=True)
        key.touch(mode=0o600)
        key.write_bytes(subprocess.check_output(["wg", "genkey"]))
        network["access"] = {
            "wireguard": {"interface": "vpn", "wan": "wan0", "privateKey": "test-key",
                          "port": 51820, "lanAccess": ["lan0"], "peers": [
                              {"publicKey": "I3O5z2jCoIYutpqEp124xpgt1IKRddOF7I36uElzHvU=",
                               "allowedIps": ["10.22.0.2/32"], "keepalive": 0}]},
            "sqm": {"interface": "wan0", "uploadKbps": 10000, "downloadKbps": 50000},
        }
        network["vlans"] = [{"interface": "guest", "parent": "lan0", "id": 20}]
        network["ipv6"] = [{"interface": "guest", "address": "fd12::1/64", "acceptRa": False,
                            "advertise": True, "subnetId": 0}]
        network["pools"].append({"interface": "guest", "start": "fd12::10", "end": "fd12::ff",
                                 "lease": 3600, "reservations": []})
        network["pools"][0]["lease"] = 3600
        network["records"].append({"hostname": "test.home.arpa", "address": "10.10.0.5"})
        network["ntpLan"] = ["lan0"]
        network["routes"] = [{"interface": "lan0", "destination": "172.18.1.0/24",
                              "gateway": "10.10.0.2", "metric": 100}]
        network["forwards"] = [{"wan": "wan0", "lan": "lan0", "protocol": "tcp",
                                "port": 8443, "target": "10.10.0.5", "targetPort": 443}]
    api("candidate", {"config": cfg})


def check_managed(temporary):
    pool = json.loads(Path("/etc/kea/kea-dhcp4.conf").read_text())["Dhcp4"]["subnet4"][0]
    assert pool["valid-lifetime"] == (3600 if temporary else 43200)
    assert ("test.home.arpa" in Path("/etc/unbound/conf.d/gardenwall.conf").read_text()) == temporary
    assert ("allow 10.10.0.0/24" in Path("/etc/chrony.conf").read_text()) == temporary
    nat = subprocess.check_output(["nft", "list", "table", "ip", "gardenwall_nat"])
    assert (b"dnat to 10.10.0.5:443" in nat) == temporary
    assert Path("/sys/class/net/guest20").exists() == temporary
    assert (subprocess.call(["systemctl", "is-active", "--quiet", "kea-dhcp6"]) == 0) == temporary
    assert Path("/sys/class/net/gwtest").exists() == temporary
    assert Path("/sys/class/net/gwifb0").exists() == temporary
    assert Path("/run/systemd/network/05-gw-test-key.key").exists() == temporary
    if temporary:
        assert subprocess.check_output(["wg", "show", "gwtest", "listen-port"]).strip() == b"51820"
        assert b"10.22.0.2/32" in subprocess.check_output(["wg", "show", "gwtest", "allowed-ips"])
        assert subprocess.check_output(["tc", "qdisc", "show"]).count(b"cake") >= 2
        assert b"fd12::1/64" in subprocess.check_output(["ip", "-6", "addr", "show", "dev", "guest20"])
    for _ in range(30):
        routes = subprocess.check_output(["ip", "-4", "route", "show", "172.18.1.0/24"])
        if (b"via 10.10.0.2" in routes) == temporary:
            return
        time.sleep(0.1)
    raise AssertionError(routes)


initial = wait_for(lambda status: status["stages"].get("nftables") == "ok")
if subprocess.call(["systemctl", "is-active", "kea-dhcp4.service"]):
    subprocess.run(["ls", "-ldZ", "/etc/kea", "/etc/kea/kea-dhcp4.conf", "/var/lib/kea"])
    raise RuntimeError("Kea did not start")
subprocess.run(["systemctl", "is-active", "unbound.service"], check=True)
assert Path("/var/lib/unbound/root.key").is_file() and not Path("/var/lib/unbound/root.key").is_symlink()
# Exercise the packaged PPPoE parser and module without contacting an ISP.
subprocess.run(["modprobe", "pppoe"], check=True)
options = runpy.run_path("/usr/libexec/gardenwall-access")["ppp_options"]
profile = Path("/run/test-ppp")
profile.write_text(options({"username": "example"}, initial["running"]["interfaces"]["wan0"]["device"], "dummy"))
subprocess.run(["pppd", "dryrun", "nodetach", "file", str(profile)], check=True)
profile.unlink()
assert api("telemetry")["traffic"]["links"]
lookup = api("diagnostics", {"tool": "route", "target": "10.10.0.2"})
assert lookup["success"] and "dev " + initial["running"]["interfaces"]["lan0"]["device"] in lookup["output"], lookup
assert api("diagnostics", {"tool": "route", "target": "::1"})["success"]
assert api("diagnostics", {"tool": "ping", "target": "127.0.0.1"})["success"]
base = initial["running"]["routing"]["asn"]
def bgpd_running():
    return b"bgpd" in subprocess.check_output(["vtysh", "-c", "show daemons"]).split()


assert not initial["running"]["routing"]["bgpEnabled"] and not bgpd_running()
check_managed(False)
# Each transition must be visible before the periodic 15-second sweep.
subprocess.run(["systemctl", "stop", "chronyd.service"], check=True)
wait_for(lambda s: "chronyd.service" in s["drift"], attempts=8)
subprocess.run(["systemctl", "start", "chronyd.service"], check=True)
wait_for(lambda s: "chronyd.service" not in s["drift"], attempts=8)
stage(base + 1, temporary=True)
api("commit", {"confirm_timeout_secs": 20})
check_managed(True)
time.sleep(2)
assert not any(k.startswith(("VLAN ", "IPv6 ", "route ")) for k in api("status")["drift"])
subprocess.run(["ip", "route", "del", "172.18.1.0/24", "metric", "100"], check=True)
wait_for(lambda s: "route 172.18.1.0/24 metric 100" in s["drift"], attempts=8)
wait_for(lambda status: status["pending_confirm"] is None and
         status["running"]["routing"]["asn"] == base)
check_managed(False)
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

assert restored["stages"]["FRR"] == "unchanged", restored["stages"]
cfg = restored["running"]
cfg["routing"].update(bgpEnabled=True, asn=65001, routerId="10.10.0.1")
api("candidate", {"config": cfg})
api("commit", {"confirm_timeout_secs": 180})
assert bgpd_running()
api("confirm", {})
cfg["routing"]["routerId"] = "10.10.0.3"
api("candidate", {"config": cfg})
api("commit", {"confirm_timeout_secs": 180})
assert api("status")["stages"]["FRR"] == "reloaded"
subprocess.run(["vtysh", "-c", "configure terminal", "-c", "router bgp 65001",
                "-c", "bgp router-id 10.10.0.9"], check=True)
wait_for(lambda status: "FRR runtime" in status["drift"])
api("rollback", {"revision": 3})
assert not bgpd_running()
assert b"router bgp" not in subprocess.check_output(["vtysh", "-c", "show running-config"])

# Only in this disposable guest, replace all remote transfer definitions with
# one local file transfer. No ESP, root partition or real release is updated.
source = Path("/var/lib/gw-test-source")
dest = Path("/var/lib/gw-test-target")
source.mkdir()
dest.mkdir()
(source / "test-2.raw").write_bytes(b"gardenwall update fixture")
(dest / "test-1.raw").write_bytes(b"previous")
for transfer in Path("/usr/lib").glob("sysupdate*.d/*.transfer"):
    mask = Path("/etc") / transfer.parent.name / transfer.name
    mask.parent.mkdir(exist_ok=True)
    mask.symlink_to("/dev/null")
test_transfer = Path("/etc/sysupdate.d/99-test.transfer")
test_transfer.write_text(f"""[Source]
Type=regular-file
Path={source}
MatchPattern=test-@v.raw

[Target]
Type=regular-file
Path={dest}
MatchPattern=test-@v.raw
InstancesMax=2
""")
updates = api("system/updates/check", {})
host = next(c for c in updates["components"] if c["component"] == "host")
assert host["available_version"] == "2", host
api("system/updates/apply", {"component": "host", "version": "2"})
for _ in range(60):
    job = api("system/updates")["active_job"]
    if job["state"] != "running":
        break
    time.sleep(1)
assert job["state"] == "completed", job
assert (dest / "test-2.raw").read_bytes() == (source / "test-2.raw").read_bytes()
assert api("system/status")["slot"]["staged_os_version"] == "2"

with socket.socket() as listener:
    listener.bind(("10.10.0.1", 18088))
    listener.listen()
    print("GARDENWALL_ROUTER_READY", flush=True)
    subprocess.run(["curl", "-fsS", "--max-time", "260", WAN + "/wait"], check=True)
