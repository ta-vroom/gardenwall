"""Black-box test using only a newly created sparse disk in an isolated VM."""
import argparse
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

import pexpect


def exercise(iso, tmp):
    firmware = next(p for p in (Path("/usr/share/edk2/x64"), Path("/usr/share/edk2-ovmf/x64"),
                                Path("/usr/share/OVMF")) if p.exists())
    code, variables = next((p, p.with_name(p.name.replace("CODE", "VARS")))
                           for p in [firmware / f"OVMF_CODE{s}.fd" for s in (".4m", "_4M", "")]
                           if p.is_file())
    shutil.copy(variables, tmp / "vars.fd")
    disk = tmp / "target.raw"
    with disk.open("xb") as f:
        f.truncate(10 * 1024**3)
    cpu = ["-enable-kvm", "-cpu", "host"] if os.access("/dev/kvm", os.W_OK) else ["-cpu", "max"]
    args = ["-machine", "q35", *cpu, "-m", "4096", "-smp", "2", "-no-reboot",
            "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={tmp}/vars.fd",
            "-drive", f"file={disk},format=raw,if=virtio",
            "-nic", "user,model=virtio-net-pci,restrict=on",
            "-nic", "user,model=virtio-net-pci,restrict=on"]
    password = secrets.token_hex(16)

    def start(extra, name):
        child = pexpect.spawn("qemu-system-x86_64", args + extra, timeout=480,
                              encoding="utf-8", codec_errors="replace")
        child.logfile_read = (tmp / name).open("w")
        return child

    with start(["-cdrom", str(iso), "-boot", "d"], "install.log") as vm:
        vm.expect_exact("serial console 115200")
        time.sleep(1)
        vm.send("\x1b[B")
        time.sleep(0.5)
        vm.send("\r")
        if vm.expect_exact(["Target disk name", "Installation stopped:"]):
            raise RuntimeError("Anaconda stopped before disk selection")
        vm.send("vda\r")
        vm.expect_exact("WAN interface name")
        devices = re.findall(r"(\w+) [0-9a-f]{2}:[0-9a-f:]{14}", vm.before)
        assert len(devices) == 2, devices
        vm.send(devices[0] + "\r")
        vm.expect_exact("LAN interface name")
        vm.send(devices[1] + "\r")
        vm.expect_exact("12+ characters")
        vm.send(password + "\r")
        vm.expect_exact("Repeat password")
        vm.send(password + "\r")
        vm.expect_exact("Type ERASE vda")
        vm.send("ERASE vda\r")
        if vm.expect_exact(["Gardenwall installed.", "Installation stopped:"]):
            raise RuntimeError("Anaconda installation stopped: " + vm.readline().strip())
        vm.expect(pexpect.EOF)
    partitions = json.loads(subprocess.check_output(["sfdisk", "-J", disk]))["partitiontable"]["partitions"]
    assert [p["name"] for p in partitions[4:]] == ["_empty"] * 3 + ["var"]
    with start([], "boot.log") as vm:
        vm.expect_exact("gardenwall login:")
        vm.send("root\r")
        vm.expect_exact("Password:")
        vm.send(password + "\r")
        if vm.expect([r"# ", "Login incorrect"]):
            raise RuntimeError("Installed password did not work")
        for check in (
            'test "$(getenforce)" = Enforcing',
            "ls -Z /etc/shadow | grep -q ':shadow_t:'",
            "systemctl is-active --quiet gardenwall-routerd",
            "systemctl is-active --quiet sshd.socket",
            "test -s /var/lib/gardenwall/confirmed.json",
            "nft list table inet gardenwall_filter",
        ):
            vm.send(check + " && echo check-'passed' || echo check-'failed'\r")
            if vm.expect_exact(["check-passed", "check-failed"]):
                raise RuntimeError(f"Installed system failed check: {check}")
        vm.send("systemctl poweroff\r")
        vm.expect(pexpect.EOF)
    print("Installed Gardenwall and verified the first boot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("iso", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="target") as directory:
        exercise(options.iso.resolve(strict=True), Path(directory).resolve())
