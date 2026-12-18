# Gardenwall Anaconda installer

This builds a bootable UEFI ISO using the AlmaLinux 10 x86_64 Anaconda runtime. A [Kickstart pre-installation script](ks.cfg) launches the [Gardenwall text installer](install.py) before package installation. It deploys the signed mkosi partitions directly and powers off. There is no RPM selection screen or graphical partition editor.

## Build

1. Download the [AlmaLinux 10 x86_64 boot ISO](https://repo.almalinux.org/almalinux/10/isos/x86_64/) and verify the signed CHECKSUM file against the AlmaLinux 10 signing key. Use only trusted media and a trusted Gardenwall build. Payload checks detect corruption and do not authenticate the ISO.
2. Install Python 3, libarchive (`bsdtar`), xorriso, dosfstools, mtools, util-linux (`sfdisk`), erofs-utils (`dump.erofs`) and zstd. Follow the [image build prerequisites](../README.md#os-image-build-mkosi). The live image requires the eBPF object.
3. From the repository root, build a current signed image and wrap it in the installer.

```bash
GARDENWALL_REQUIRE_EBPF=1 just build-image 1.0.0
just installer /path/to/AlmaLinux-10-x86_64-boot.iso 1.0.0
```

The output is `target/installer/gardenwall_1.0.0_installer.iso`. For custom paths use `python3 -B installer/build.py ALMA_BOOT.iso GARDENWALL.raw.zst OUTPUT.iso`. Existing output files are protected. Use a fresh filename for subsequent builds.

## Install

- Attach the ISO as virtual optical media or write it in raw image mode to a spare USB drive. Writing a USB drive replaces its contents. Boot in UEFI mode. [Add your signing certificate](keys.md) before booting Gardenwall with Secure Boot.
- Select the local keyboard/display entry or the serial entry (ttyS0, 115200 8N1). The local installer runs on virtual console 6. No network or package mirror is needed.
- Select a **blank** fixed SATA, SCSI, virtio or NVMe disk with at least 8 GiB and 512-byte logical sectors. Disks with partitions, mounted filesystems or detected signatures are excluded. The installer never clears an existing installation for you.
- Choose two distinct network interfaces by name and MAC, then set a root console password. The WAN requests DHCP. The LAN serves DHCP and DNS at `10.10.0.1/24`. Connect the LAN to an isolated network without another DHCP server. Review the [factory firewall](../README.md#factory-ipv4-network) before connecting the uplink. The console API defaults to loopback.
- Check the target name, model, serial and size. Only typing the displayed `ERASE <disk>` phrase authorizes a write. A cancellation or error powers the machine off. If a write was interrupted, inspect the disk before retrying.
- After the success message and power-off, remove the installer and boot from disk. Log in locally and check `systemctl status gardenwall-routerd` and `routerd ctl status`.

The GPT contains an EFI system partition, the original signed root, verity tree and signature with their UUIDs preserved, three matching `_empty` update partitions, and a persistent XFS `var` partition. Root slots are 2 GiB each. Choose LUKS2 or explicitly select plain storage. See [Secure Boot and unlock keys](keys.md) before installing. There is no upgrade path for existing disks.

The installed password hash is stored in the root-only file `/var/lib/gardenwall/console-password`. The initrd reapplies it to volatile `/etc` before switching to the installed system. A standalone `passwd` change lasts only until reboot. Protect the state disk and backups accordingly.

## Test safely

```bash
python3 -B scripts/tests/installer.py
just installer-test target/installer/gardenwall_1.0.0_installer.iso
```

The second command needs QEMU, OVMF, Python pexpect and 4 GiB of guest RAM. It creates a temporary 10 GiB sparse disk, drives the serial installation, checks the GPT and boots from that disk without the ISO. It never passes a host block device to QEMU.
