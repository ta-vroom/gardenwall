#!/usr/bin/env bash
# Offline public trust artifacts only. Never write firmware or copy a private key.
set -euo pipefail
umask 077
if (( $# != 2 && $# != 4 )); then
    echo "Usage: $0 SIGNER.crt NEW_DIRECTORY [KEK.crt KEK.key]" >&2
    exit 2
fi
cert=$1
dest=$2
openssl x509 -in "$cert" -noout -checkend 0 -subject -fingerprint -sha256
mkdir -- "$dest"
openssl x509 -in "$cert" -outform DER -out "$dest/Gardenwall.cer"
if (( $# == 4 )); then
    owner=$(cat /proc/sys/kernel/random/uuid)
    cert-to-efi-sig-list -g "$owner" "$cert" "$dest/Gardenwall.esl"
    sign-efi-sig-list -a -c "$3" -k "$4" db "$dest/Gardenwall.esl" "$dest/db-add.auth"
fi
echo "Prepared public trust files in $dest. Verify the fingerprint before appending to UEFI db."
