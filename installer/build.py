#!/usr/bin/env python3
"""Build a USB-writable UEFI Anaconda ISO from an Alma boot ISO and a signed Gardenwall disk."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from install import MIB, TYPES, layout

HERE = Path(__file__).resolve().parent


def run(*args):
    subprocess.run(args, check=True)


def payload(source, dest, tmp):
    disk = tmp / "disk.raw"
    run("zstd", "-qd", source, "-o", disk)
    gpt = json.loads(subprocess.check_output(["sfdisk", "--json", disk]))["partitiontable"]
    if gpt["label"] != "gpt" or gpt["sectorsize"] != 512:
        raise ValueError("Expected a 512-byte sector Gardenwall GPT image")
    parts = {}
    with disk.open("rb") as f:
        for key, guid in TYPES.items():
            part, = [p for p in gpt["partitions"] if p["type"].upper() == guid]
            if not re.fullmatch(r"[A-Za-z0-9_.+-]+", part["name"]):
                raise ValueError("Invalid partition label")
            size = part["size"] * 512
            f.seek(part["start"] * 512)
            sha = hashlib.sha256()
            with gzip.open(dest / (key + ".gz"), "wb", compresslevel=1) as out:
                remaining = size
                while remaining:
                    block = f.read(min(remaining, MIB))
                    if not block:
                        raise ValueError("Truncated disk image")
                    sha.update(block)
                    out.write(block)
                    remaining -= len(block)
            parts[key] = dict(name=part["name"], uuid=part["uuid"], bytes=size, sha256=sha.hexdigest())
    layout(parts)
    (dest / "manifest.json").write_text(json.dumps(parts, indent=2))
    root = tmp / "root.erofs"
    with gzip.open(dest / "root.gz") as inp, root.open("wb") as out:
        shutil.copyfileobj(inp, out, MIB)

    def read(path):
        return subprocess.check_output(["dump.erofs", "--cat", "--path=" + path, root])

    if b"/sysroot/etc/shadow" not in read("/usr/libexec/gardenwall-console-password"):
        raise ValueError("Rebuild Gardenwall with initrd console credential support")
    read("/usr/lib/systemd/system/gardenwall-shadow-label.service")
    read("/usr/lib/gardenwall/routerd-ebpf")
    read("/usr/bin/gardenwall-keys")
    files = subprocess.check_output(["dump.erofs", "--ls", "--path=/usr/lib/gardenwall", root])
    if b"ssh-unlock" in files:
        (dest / "ssh-unlock").touch()
    units = subprocess.check_output(["dump.erofs", "--ls", "--path=/usr/lib/systemd/system", root])
    if b"gardenwall-test.service" in units:
        raise ValueError("Refusing to package a VM test image")
    config = dest / "config"
    config.mkdir()
    for filename in ("router", "schema", "interfaces", "system", "firewall", "routing"):
        name = filename + ".pkl"
        (config / name).write_bytes(read("/usr/share/gardenwall/config/" + name))
    interfaces = (config / "interfaces.pkl").read_text()
    if not all(f'device = "eth{i}"' in interfaces for i in (0, 1)):
        raise ValueError("Installer expects factory eth0 and eth1 device mappings")


def build(alma, image, output):
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        tmp = Path(work)
        tree = tmp / "tree"
        tree.mkdir()
        run("bsdtar", "-xf", alma, "-C", tree, "EFI", "images/install.img", "images/pxeboot")
        grub = tree / "EFI/BOOT/grub.cfg"
        original = grub.read_text()
        if not re.search(r"AlmaLinux-10[-.]", original):
            raise ValueError("Use the official AlmaLinux 10 x86_64 boot ISO")
        grub.write_text((HERE / "grub.cfg").read_text())
        efi = tmp / "efi.img"
        run("mkfs.vfat", "-C", efi, "16384")
        run("mcopy", "-s", "-i", efi, tree / "EFI", "::/")
        dest = tree / "gardenwall"
        dest.mkdir()
        shutil.copy(HERE / "ks.cfg", tree)
        shutil.copy(HERE / "install.py", dest)
        payload(image, dest, tmp)
        result = tmp / "output.iso"
        run("xorriso", "-as", "mkisofs", "-R", "-J", "-V", "GW_INSTALL",
            "-append_partition", "2", "0xef", efi, "-appended_part_as_gpt",
            "-e", "--interval:appended_partition_2:all::", "-no-emul-boot",
            "-o", result, tree)
        result.rename(output)
    print("Created", output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("alma_boot_iso", "gardenwall_raw_zst", "output_iso"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    build(args.alma_boot_iso, args.gardenwall_raw_zst, args.output_iso)
