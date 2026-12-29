#!/usr/bin/env bash
# Verify the finished archive on the target architecture. Any keys generated
# here stay in this disposable extraction and never enter the published tar.
set -euo pipefail
image_dir=$(cd -- "$(dirname -- "$0")" && pwd)
source "$image_dir/alpine-guard.sh"
load_alpine_policy "$image_dir/alpine.lock"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
tar --zstd --numeric-owner --xattrs -xf "${1:?expected Alpine rootfs archive}" -C "$root"
check_alpine_rootfs "$root" "$(uname -m)"
test -L "$root/etc/runlevels/default/sshd"
mkdir -p "$root/run/sshd"
chroot "$root" /usr/bin/ssh-keygen -A
chroot "$root" /usr/sbin/sshd -t
chroot "$root" /usr/sbin/sshd -T > "$root/tmp/sshd-effective"
# OpenSSH versions differ in the casing of directive names in sshd -T.
grep -Fxi 'permitrootlogin yes' "$root/tmp/sshd-effective"
grep -Fxi 'passwordauthentication yes' "$root/tmp/sshd-effective"
