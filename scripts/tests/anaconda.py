"""Black-box test using only a newly created sparse disk in an isolated VM."""
import argparse
from contextlib import contextmanager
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


def exercise(iso, tmp, mode="password", cert=None):
    hardware = []
    if mode == "tpm2":
        if not cert:
            raise ValueError("Supply the test UKI signing certificate with --cert")
        sock = tmp / "tpm.sock"
        hardware = ["-chardev", f"socket,id=tpm,path={sock}", "-tpmdev", "emulator,id=t0,chardev=tpm",
                    "-device", "tpm-tis,tpmdev=t0"]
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
    args.extend(hardware)
    password = secrets.token_hex(16)
    disk_password = secrets.token_hex(16)

    @contextmanager
    def start(extra, name):
        # QEMU shuts swtpm down on poweroff. Reopen its persistent state per boot.
        tpm = None
        try:
            if hardware:
                tpm = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={tmp}",
                                        "--ctrl", f"type=unixio,path={sock}"])
                for _ in range(100):
                    if sock.exists():
                        break
                    time.sleep(0.05)
            with pexpect.spawn("qemu-system-x86_64", args + extra, timeout=480,
                               encoding="utf-8", codec_errors="replace") as child:
                child.logfile_read = (tmp / name).open("w")
                try:
                    yield child
                except (pexpect.TIMEOUT, pexpect.EOF) as error:
                    # pexpect exception strings include the previous console buffer.
                    raise RuntimeError(f"{name}: {type(error).__name__}") from None
        finally:
            if tpm:
                tpm.terminate()
                tpm.wait(timeout=10)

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
        vm.expect_exact("Unlock method")
        vm.logfile_read = None
        vm.send(mode + "\r")
        if mode == "password":
            vm.expect_exact("New disk passphrase")
            vm.send(disk_password + "\r")
            vm.expect_exact("Repeat password")
            vm.send(disk_password + "\r")
        if mode != "plain":
            vm.expect(r"Recovery key: ([a-f0-9-]{49})")
            recovery = vm.match[1]
            vm.expect_exact("Retype recovery key")
            vm.send(recovery + "\r")
        vm.expect_exact("Type ERASE vda")
        vm.logfile_read = (tmp / "install.log").open("a")
        vm.send("ERASE vda\r")
        if vm.expect_exact(["Gardenwall installed.", "Installation stopped:"]):
            raise RuntimeError("Anaconda installation stopped: " + vm.readline().strip())
        vm.expect(pexpect.EOF)
    partitions = json.loads(subprocess.check_output(["sfdisk", "-J", disk]))["partitiontable"]["partitions"]
    assert [p["name"] for p in partitions[4:]] == ["_empty"] * 3 + ["var"]
    if mode == "tpm2":
        secure = firmware / "OVMF_CODE.secboot.4m.fd"
        if not secure.is_file():
            raise FileNotFoundError(secure)
        subprocess.run(["virt-fw-vars", "-i", variables, "-o", tmp / "vars.fd",
                        "--enroll-cert", cert, "--no-microsoft", "--microsoft-kek", "none",
                        "--add-db", "fe95d10d-da1b-4669-91c0-917b7ab47c96", cert, "--sb"], check=True)
        args[1] = "q35,smm=on"
        args[args.index("-drive") + 1] = f"if=pflash,format=raw,readonly=on,file={secure}"
        args.extend(["-global", "driver=cfi.pflash01,property=secure,value=on"])
    def login(vm):
        vm.expect_exact("gardenwall login:")
        vm.send("root\r")
        vm.expect_exact("Password:")
        vm.send(password + "\r")
        if vm.expect([r"# ", "Login incorrect"]):
            raise RuntimeError("Installed password did not work")
    with start([], "boot.log") as vm:
        if mode != "plain":
            vm.expect(r"(?i)(please enter|passphrase|unlock disk)")
            vm.logfile_read = None
            time.sleep(1)
            vm.send((disk_password if mode == "password" else recovery) + "\r")
        login(vm)
        vm.logfile_read = (tmp / "checks.log").open("w")
        checks = [
            'test "$(getenforce)" = Enforcing',
            "ls -Z /etc/shadow | grep -q ':shadow_t:'",
            "systemctl is-active --quiet gardenwall-routerd",
            "systemctl is-active --quiet sshd.socket",
            "test -s /var/lib/gardenwall/generations/history.db",
            "test -s /var/lib/gardenwall/generations/manifest.key",
            "nft list table inet gardenwall_filter",
        ]
        if mode != "plain":
            checks.extend(["cryptsetup status var", "gardenwall-keys list"])
        for check in checks:
            vm.send(check + " && echo check-'passed' || echo check-'failed'\r")
            if vm.expect_exact(["check-passed", "check-failed"]):
                raise RuntimeError(f"Installed system failed check: {check}")
        if mode == "tpm2":
            vm.send("gardenwall-keys finish && echo enroll-'ok' || echo enroll-'failed'\r")
            if vm.expect([r"(?i)(passphrase|password|recovery key)", "enroll-failed"]):
                raise RuntimeError("TPM enrollment did not prompt")
            vm.logfile_read = None
            vm.send(recovery + "\r")
            if vm.expect_exact(["enroll-ok", "enroll-failed"]):
                raise RuntimeError("TPM enrollment failed")
        vm.send("systemctl poweroff\r")
        vm.expect(pexpect.EOF)
    if mode == "tpm2":
        with start([], "automatic.log") as vm:
            vm.expect_exact("secureboot: Secure boot enabled")
            login(vm)
            vm.send("cryptsetup status var && cryptsetup luksDump --dump-json-metadata /dev/disk/by-partlabel/var | grep -q systemd-tpm2 "
                    "&& echo tpm-'ready' || echo tpm-'failed'\r")
            if vm.expect_exact(["tpm-ready", "tpm-failed"]):
                raise RuntimeError("TPM slot missing after reboot")
            vm.send("systemctl poweroff\r")
            vm.expect(pexpect.EOF)
    print("Installed Gardenwall and verified the first boot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("iso", type=Path)
    parser.add_argument("--mode", choices=("plain", "password", "tpm2"), default="password")
    parser.add_argument("--cert", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="target") as directory:
        exercise(options.iso.resolve(strict=True), Path(directory).resolve(), options.mode, options.cert)
