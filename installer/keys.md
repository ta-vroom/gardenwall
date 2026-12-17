# Gardenwall boot and storage keys

## Add a Secure Boot signer

Keep the signing key offline or on a protected builder. The default build generates
`image/mkosi.key` and `image/mkosi.crt` when missing. Preserve these across
builds. For an existing signing identity, supply the matching PEM key and
certificate before building. Use a dedicated Gardenwall identity. Keep test
and production trust separate, especially when building debug images.

Run `just secure-boot-key` to export the public certificate to
`target/secure-boot/Gardenwall.cer`. The command prints the SHA-256 fingerprint.
To add a second signer, use another certificate and a new output directory.

```sh
just secure-boot-key /media/public/next.crt target/next
```

1. Verify the fingerprint against a trusted copy. Copy **only the public file**
   to a FAT USB drive.
2. In firmware key management, append the certificate to the authorized
   signature database (`db`). Preserve existing entries, PK, KEK and dbx.
   Firmware names vary. Avoid options that clear keys, reset to factory state
   or replace a database. This image boots through systemd-boot directly.
   Importing only into shim's MOK database is insufficient.
3. Enable Secure Boot, boot the installed disk and verify with `bootctl status`.
   Do this before TPM enrollment. Verify the installer media separately. Booting
   an AlmaLinux loader with Secure Boot does not authenticate the custom
   Kickstart, scripts or disk payload. Use a trusted build and transfer channel.

If you control an already-enrolled Key Exchange Key, an offline signing station
with efitools can prepare an authenticated **append** update.

```sh
./scripts/secure-boot.sh next.crt target/next-auth KEK.crt KEK.key
```

Review the fingerprint and import `db-add.auth` using a firmware management
tool in append mode. The script never changes firmware. Keep the KEK private
key off the router. Enroll new signers before relying on them and retain the
old signer until rollback images have been retired.

## Encrypt persistent state

The installer leaves the ESP and signed system partitions readable. LUKS2
protects the XFS state partition, including configuration, history, the console
password hash and SSH host keys. This protects a powered-off disk. An intact
appliance configured for automatic unlock can still boot unattended.

Use a private console without recording or serial logging. Save the generated
recovery key offline and retype it before confirming disk writes. It is an
independent high-entropy LUKS passphrase. The root login password is separate.
Keep the recovery key available for every firmware or signing-policy change.

- **password** adds a separate passphrase immediately.
- **tpm2** and **tpm2-pin** require a detected TPM. Boot the installed disk
  with Secure Boot enabled and enter the recovery key at the disk prompt.
  After logging in, run `gardenwall-keys finish` and supply the recovery key
  again. The PIN option also prompts for a new TPM PIN.
- **fido2** requires a detected compatible token. Use the same first-boot
  procedure and touch the key when prompted.
- **ssh** uses passphrase unlock and requires the optional SSH image profile.
  Provide trusted public keys in
  `image/mkosi.images/initrd/mkosi.profiles/ssh-var-luks/mkosi.extra/etc/ssh/unlock_authorized_keys`
  before building. The profile starts an initrd SSH password agent on port
  2222. Its host key is ephemeral. Use only a trusted management network
  with independently verified host identity. Anyone with an authorized key
  can access the agent. Rebuild to change the allowlist.
- **plain** explicitly skips encryption.

Hardware enrollment is pending until `finish` succeeds. Test a reboot with the
recovery key available before putting the router into service. Use an attached
keyboard with the same layout used at installation.

## Add unlock credentials

Run locally as root on the installed system. Each enrollment uses interactive
prompts. Keep secrets out of command arguments and logs.

```sh
gardenwall-keys list
gardenwall-keys password
gardenwall-keys recovery-key
gardenwall-keys fido2
gardenwall-keys tpm2
gardenwall-keys tpm2-pin
```

Choose only the desired commands. Slots are independent alternatives.
A PIN cannot protect another slot that permits unattended unlock. The initrd
prefers TPM over FIDO2 when both are enrolled. Keep a tested manual recovery
credential. Adding a key does not revoke other keys.

TPM enrollment binds to PCR 7 and a signed PCR 11 policy. Updated UKIs need
PCR signatures from the same trusted policy signer. Firmware trust changes
can change PCR 7 and require recovery and re-enrollment. Preserve working
recovery credentials before rotating any signer. Signed policy alone does
not revoke vulnerable old images.

## Test

```sh
just installer-test target/installer/gardenwall_1.1.0_installer.iso
python3 -B scripts/tests/anaconda.py target/installer/gardenwall_1.1.0_installer.iso --mode plain
python3 -B scripts/tests/anaconda.py target/installer/gardenwall_1.1.0_installer.iso --mode tpm2 --cert image/mkosi.crt
```

The TPM test requires swtpm, virt-fw-vars and OVMF with Secure Boot support.
Use a disposable test signing certificate. It creates a separate UEFI
variable store and TPM state directory for the test.
