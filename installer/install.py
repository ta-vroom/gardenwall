#!/usr/bin/python3
"""Interactive deployment inside the Gardenwall AlmaLinux 10 installer only."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import termios
import time

MEDIA = Path(__file__).resolve().parent
MIB = 1024 * 1024
MIN_BYTES = 8 * 1024 * MIB
VAR = "4D21B016-B534-45C2-A9FB-5C16E091FD2D"
TYPES = {
    "esp": "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
    "signature": "41092B05-9FC8-4523-994F-2DEF0408B176",
    "verity": "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5",
    "root": "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709",
}
SIZES = {"esp": 512, "signature": 1, "verity": 32, "root": 2048}


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def layout(parts):
    # Retain the signed image's partition UUIDs. The UKI locates its root
    # and verity tree by the two halves of the root hash.
    lines = ["label: gpt", "unit: sectors"]
    for name, guid in TYPES.items():
        part = parts[name]
        if part["bytes"] > SIZES[name] * MIB:
            raise ValueError(f"{name} exceeds its reserved slot")
        attrs = '' if name == "esp" else ', attrs="GUID:60"'
        lines.append(f'size={SIZES[name]}MiB, type={guid}, uuid={part["uuid"]}, name="{part["name"]}"{attrs}')
    for name in ("signature", "verity", "root"):
        lines.append(f'size={SIZES[name]}MiB, type={TYPES[name]}, name="_empty"')
    lines.append(f'type={VAR}, name="var"')
    return "\n".join(lines) + "\n"


def eligible(d):
    return (d["type"] == "disk" and not d["ro"] and not d["rm"]
            and d["size"] >= MIN_BYTES and d["log-sec"] == 512
            and not d.get("children") and not d["fstype"] and not d["pttype"]
            and not any(d["mountpoints"] or [])
            and re.fullmatch(r"(sd|vd|xvd)[a-z]+|nvme[0-9]+n[0-9]+", d["name"]))


def disks():
    subprocess.run(["udevadm", "settle"], check=True)
    devices = json.loads(output("lsblk", "-Jb", "-o",
        "NAME,TYPE,SIZE,MODEL,SERIAL,RO,RM,FSTYPE,PTTYPE,LOG-SEC,MOUNTPOINTS,MAJ:MIN"))
    return {d["name"]: d for d in devices["blockdevices"] if eligible(d)}


def console_password():
    saved = termios.tcgetattr(sys.stdin)
    hidden = saved.copy()
    hidden[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, hidden)
        password = input("New root console password (12+ characters): ")
        if len(password) < 12 or password != input("\nRepeat password: "):
            raise ValueError("Passwords must match and contain at least 12 characters")
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, saved)
        print()
    return subprocess.check_output(["openssl", "passwd", "-6", "-stdin"],
                                   input=password + "\n", text=True).strip()


def network_config():
    devices = sorted(p.name for p in Path("/sys/class/net").iterdir()
                     if (p / "device").exists() and re.fullmatch(r"[A-Za-z0-9_.-]+", p.name))
    for name in devices:
        print(name, (Path("/sys/class/net") / name / "address").read_text().strip())
    wan = input("WAN interface name: ")
    lan = input("LAN interface name (10.10.0.1/24): ")
    if wan == lan or wan not in devices or lan not in devices:
        raise ValueError("Choose two different listed interfaces")
    return wan, lan


def digest(stream, length):
    h = hashlib.sha256()
    while length:
        chunk = stream.read(min(length, MIB))
        if not chunk:
            raise ValueError("Unexpected end of image")
        h.update(chunk)
        length -= len(chunk)
    return h.hexdigest()


def verify(parts):
    for name, part in parts.items():
        with gzip.open(MEDIA / (name + ".gz")) as stream:
            if digest(stream, part["bytes"]) != part["sha256"] or stream.read(1):
                raise ValueError(f"Corrupt {name} payload")


def provision(var, password, wan, lan):
    mount = Path("/run/gardenwall-state")
    mount.mkdir(exist_ok=True)
    subprocess.run(["mkfs.xfs", "-q", "-L", "var", var], check=True)
    subprocess.run(["mount", var, mount], check=True)
    try:
        (mount / "lib").mkdir(exist_ok=True)
        (mount / "lib").chmod(0o755)
        state = mount / "lib/gardenwall"
        config = state / "config"
        config.mkdir(parents=True)
        (state / "console-password").write_text(f"{password}\n")
        for source in (MEDIA / "config").glob("*.pkl"):
            text = source.read_text()
            if source.name == "interfaces.pkl":
                text = re.sub(r'device = "eth([01])"',
                              lambda m: f'device = "{(wan, lan)[int(m[1])]}"', text)
            (config / source.name).write_text(text)
    finally:
        subprocess.run(["umount", mount], check=True)


def install():
    if (not Path("/sys/firmware/efi").exists() or not Path("/run/install").is_dir()
            or "inst.ks=hd:LABEL=GW_INSTALL:/ks.cfg" not in Path("/proc/cmdline").read_text().split()):
        raise RuntimeError("Boot this installer through UEFI in Anaconda")
    os.umask(0o077)
    parts = json.loads((MEDIA / "manifest.json").read_text())
    table = layout(parts)
    print("\nGardenwall installer — AlmaLinux 10\n")
    print("Only blank fixed disks of at least 8 GiB with 512-byte sectors are eligible.")
    candidates = disks()
    if not candidates:
        raise ValueError("No eligible disks found")
    for name, d in candidates.items():
        print(f'{name}  {d["size"] / 1024**3:.1f} GiB  {d["model"] or ""}  {d["serial"] or ""}')
    name = input("Target disk name (Enter cancels): ").strip()
    if name not in candidates:
        raise ValueError("No eligible disk selected")
    wan, lan = network_config()
    password = console_password()
    target = "/dev/" + name
    print("Checking all payloads before writing...")
    verify(parts)
    print(f"WARNING: Installing replaces the contents of {target}.")
    if input(f"Type ERASE {name} to proceed: ") != "ERASE " + name:
        raise ValueError("Confirmation did not match")
    if disks().get(name) != candidates[name] or output("wipefs", "-n", "--noheadings", target):
        raise ValueError("Disk changed or contains a filesystem signature")
    if os.stat(target).st_rdev != os.makedev(*map(int, candidates[name]["maj:min"].split(":"))):
        raise ValueError("Target disk identity changed")
    subprocess.run(["sfdisk", "--lock=yes", "--wipe=never", "--wipe-partitions=never", target],
                   input=table, text=True, check=True)
    subprocess.run(["udevadm", "settle"], check=True)
    prefix = target + ("p" if name[-1].isdigit() else "")
    for index, key in enumerate(TYPES, 1):
        part = parts[key]
        path = prefix + str(index)
        print(f"Installing {key} on {path}...")
        with gzip.open(MEDIA / (key + ".gz")) as src, open(path, "r+b", buffering=0) as dst:
            shutil.copyfileobj(src, dst, MIB)
            os.fsync(dst.fileno())
            dst.seek(0)
            if digest(dst, part["bytes"]) != part["sha256"]:
                raise OSError(f"Read-back verification failed on {path}")
    provision(prefix + "8", password, wan, lan)
    os.sync()
    print("Gardenwall installed. Remove the installer after power-off and boot from the target disk.")


if __name__ == "__main__":
    try:
        install()
    except (Exception, KeyboardInterrupt) as exc:
        print(f"Installation stopped: {exc}")
        print("Powering off. Do not boot a partially written disk.")
    time.sleep(6)
