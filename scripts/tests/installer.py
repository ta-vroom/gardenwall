"""Installer policy and partition layout tests. No block device access."""
from contextlib import nullcontext
import gzip
import hashlib
import json
import secrets
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "installer"))
import install


class InstallerTests(unittest.TestCase):
    def test_encryption_requires_recovery_confirmation(self):
        with patch.object(install, "hidden_input", return_value=nullcontext()), \
             patch.object(install, "prompt_password", return_value="test-passphrase"), \
             patch("builtins.input", side_effect=["password", "wrong"]), \
             patch("builtins.print"), patch("subprocess.run") as run:
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, "Recovery key mismatch"):
                install.encryption()

    def test_plain_does_not_run_cryptsetup(self):
        with patch("subprocess.run") as run, install.state_device("fixture", None, None) as target:
            self.assertEqual(target, "fixture")
            run.assert_not_called()

    @unittest.skipUnless(shutil.which("cryptsetup"), "cryptsetup unavailable")
    def test_luks_credentials_on_sparse_file(self):
        with tempfile.NamedTemporaryFile() as volume:
            volume.truncate(64 * install.MIB)
            keys = [secrets.token_hex(20), secrets.token_hex(16)]
            install.format_luks(volume.name, *keys)
            for key in keys:
                subprocess.run(["cryptsetup", "open", "--test-passphrase", "--key-file", "-",
                                volume.name], input=key.encode(), check=True)

    def test_rejects_occupied_and_unsuitable_disks(self):
        blank = {"name": "nvme0n1", "size": install.MIN_BYTES, "type": "disk",
                 "rm": False, "ro": False, "mountpoints": [None], "log-sec": 512,
                 "fstype": None, "pttype": None}
        self.assertTrue(install.eligible(blank))
        for key, value in (("ro", True), ("rm", True), ("size", 1000),
                           ("log-sec", 4096), ("fstype", "xfs"), ("pttype", "gpt"),
                           ("type", "part"), ("mountpoints", ["/run/install/repo"]),
                           ("children", [{"name": "nvme0n1p1"}]), ("name", "../../disk")):
            with self.subTest(key=key):
                self.assertFalse(install.eligible({**blank, key: value}))

    def test_preserves_active_uuids_and_allocates_update_slots(self):
        parts = {key: dict(uuid=str(uuid.uuid4()), bytes=install.MIB, name=key)
                 for key in install.TYPES}
        with tempfile.NamedTemporaryFile() as f:
            f.truncate(install.MIN_BYTES)
            subprocess.run(["sfdisk", "--quiet", f.name], text=True,
                           input=install.layout(parts), check=True)
            table = json.loads(subprocess.check_output(["sfdisk", "-J", f.name]))
        entries = table["partitiontable"]["partitions"]
        self.assertEqual([p["uuid"].lower() for p in entries[:4]],
                         [p["uuid"] for p in parts.values()])
        self.assertEqual([p["name"] for p in entries[4:]], ["_empty"] * 3 + ["var"])
        self.assertEqual([p["type"] for p in entries[1:4]], [p["type"] for p in entries[4:7]])
        self.assertEqual(entries[-1]["type"], install.VAR)
        parts["root"]["bytes"] = 3 * 1024**3
        with self.assertRaises(ValueError):
            install.layout(parts)

    def test_initrd_restores_only_root_and_locks_on_invalid_input(self):
        root = Path(__file__).resolve().parents[2]
        helper = (root / "image/mkosi.extra/usr/libexec/gardenwall-console-password").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            # This runs only against the test fixture, never the host password file.
            script = helper.replace("/sysroot/", tmp + "/")
            shadow = Path(tmp) / "etc/shadow"
            shadow.parent.mkdir()
            shadow.write_text("root:factory:123:0:99999:7:::\ndaemon:!:123::::::\n")
            shadow.chmod(0o600)
            path = Path(tmp) / "var/lib/gardenwall/console-password"
            path.parent.mkdir(parents=True)
            hashed = subprocess.check_output(["openssl", "passwd", "-6", "-stdin"],
                                             input="temporary test input", text=True).strip()
            path.write_text(hashed + "\n")
            subprocess.run(["sh", "-c", script], check=True)
            self.assertEqual(shadow.read_text(), f"root:{hashed}:123:0:99999:7:::\ndaemon:!:123::::::\n")
            self.assertEqual(shadow.stat().st_mode & 0o777, 0o600)
            for invalid in ("", "plain", hashed + "\n" + hashed, hashed + "\nother:password"):
                path.write_text(invalid)
                proc = subprocess.run(["sh", "-c", script], capture_output=True)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(shadow.read_text(), "root:!:123:0:99999:7:::\ndaemon:!:123::::::\n")

    def test_corrupt_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(install, "MEDIA", Path(tmp)):
            path = Path(tmp) / "root.gz"
            payload = b"test"
            parts = {"root": {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}}
            path.write_bytes(gzip.compress(payload))
            install.verify(parts)
            for invalid in [b"bad", b"evil", b"test-more"]:
                path.write_bytes(gzip.compress(invalid))
                with self.assertRaises(ValueError):
                    install.verify(parts)


if __name__ == "__main__":
    unittest.main()
