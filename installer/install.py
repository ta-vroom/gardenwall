#!/usr/bin/python3
"""Interactive deployment inside the Gardenwall AlmaLinux 10 installer only."""
import gzip
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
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


@contextmanager
def hidden_input():
    saved = termios.tcgetattr(sys.stdin)
    hidden = saved.copy()
    hidden[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, hidden)
        yield
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, saved)
        print()


def prompt_password(label):
    with hidden_input():
        password = input(f"New {label} (12+ characters): ")
        if len(password) < 12 or password != input("\nRepeat password: "):
            raise ValueError("Passwords must match and contain at least 12 characters")
    return password


def console_password():
    password = prompt_password("root console password")
    return subprocess.check_output(["openssl", "passwd", "-6", "-stdin"],
                                   input=password + "\n", text=True).strip()


def encryption():
    choices = ["password"]
    if Path("/dev/tpmrm0").exists():
        choices += ["tpm2", "tpm2-pin"]
        print("TPM detected. Enable Secure Boot with your signing certificate before enrollment.")
    devices = subprocess.run(["systemd-cryptenroll", "--fido2-device=list"],
                             text=True, capture_output=True)
    if devices.returncode == 0 and "/dev/hidraw" in devices.stdout:
        choices.append("fido2")
    if (MEDIA / "ssh-unlock").is_file():
        choices.append("ssh")
    choices.append("plain")
    default = "tpm2" if "tpm2" in choices else "password"
    print("LUKS2 /var options:", ", ".join(choices))
    print("Hardware options require the recovery key on first boot, then gardenwall-keys finish.")
    mode = input(f"Unlock method [{default}]: ").strip() or default
    if mode not in choices:
        raise ValueError("Unavailable unlock method")
    if mode == "plain":
        print("WARNING: persistent data will be unencrypted.")
        return mode, None, None
    password = prompt_password("disk passphrase") if mode in ("password", "ssh") else None
    recovery = "-".join(secrets.token_hex(2) for _ in range(10))
    print("Save offline. Anyone with this key can unlock the disk.")
    print("Recovery key:", recovery)
    with hidden_input():
        if not secrets.compare_digest(input("Retype recovery key: "), recovery):
            raise ValueError("Recovery key mismatch")
    print("\033[2J\033[H\033[3J", end="")
    return mode, recovery, password


def format_luks(device, recovery, password):
    # Only opaque file descriptors and disk names are visible in process listings.
    key = recovery.encode()
    subprocess.run(["cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
                    "--key-file", "-", device], input=key, check=True)
    if password:
        with os.fdopen(os.memfd_create("gardenwall"), "wb") as secret:
            secret.write(password.encode())
            secret.seek(0)
            fd = secret.fileno()
            subprocess.run(["cryptsetup", "luksAddKey", "--key-file", "-", device,
                            f"/proc/self/fd/{fd}"], pass_fds=(fd,), input=key, check=True)


@contextmanager
def state_device(device, recovery, password):
    if recovery is None:
        yield device
        return
    format_luks(device, recovery, password)
    subprocess.run(["cryptsetup", "open", "--key-file", "-", device, "gw-install"],
                   input=recovery.encode(), check=True)
    try:
        yield "/dev/mapper/gw-install"
    finally:
        subprocess.run(["cryptsetup", "close", "gw-install"], check=True)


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


def provision(var, password, wan, lan, mode):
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
        (state / "ports").write_text(f"{wan} {lan}\n")
        (state / "console-password").write_text(f"{password}\n")
        if mode in ("tpm2", "tpm2-pin", "fido2"):
            (state / "enroll").write_text(mode + "\n")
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
    mode, recovery, passphrase = encryption()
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
    with state_device(prefix + "8", recovery, passphrase) as device:
        provision(device, password, wan, lan, mode)
    os.sync()
    if mode in ("tpm2", "tpm2-pin", "fido2"):
        print("Unlock with the recovery key, then log in and run gardenwall-keys finish.")
    print("Gardenwall installed. Remove the installer after power-off and boot from the target disk.")


if __name__ == "__main__":
    try:
        install()
    except (Exception, KeyboardInterrupt) as exc:
        print(f"Installation stopped: {exc}")
        print("Powering off. Do not boot a partially written disk.")
    time.sleep(6)
