#!/usr/bin/env bash
# Offline fixtures only. No network, chroot, root or release credentials.
set -euo pipefail
cd "$(dirname "$0")"
source ./alpine-guard.sh
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
reject() {
    local name=$1
    shift
    if "$@" > "$tmp/result" 2>&1; then
        echo "Unexpected pass: $name" >&2
        exit 1
    fi
    echo "Rejected: $name"
}
for bad in '' '3.25 *' '3.25 10.6_p2-r0 extra' $'3.25 10.6_p2-r0\n3.24 10.3_p1-r2'; do
    printf '%s\n' "$bad" > "$tmp/invalid"
    reject "invalid policy" load_alpine_policy "$tmp/invalid"
done
load_alpine_policy alpine.lock
v=$ALPINE_OPENSSH_FIXED_VERSION
release=$ALPINE_BRANCH.1
sha=$(printf '%064d' 1)
root=$tmp/root
db=$root/lib/apk/db/installed
mkdir -p "$root"/{etc/ssh,etc/init.d,usr/sbin,sbin,lib/apk/db}
printf 'root:!:0:0:99999:7:::\n' > "$root/etc/shadow"
printf 'Port 22\n' > "$root/etc/ssh/sshd_config"
for path in sbin/openrc etc/init.d/sshd usr/sbin/sshd; do
    printf '#!/bin/sh\n' > "$root/$path"
    chmod 755 "$root/$path"
done
for arch in x86_64 aarch64; do
    file=alpine-minirootfs-$release-$arch.tar.gz
    check_alpine_release "$release" "$arch" "$file" "$sha"
    reject branch check_alpine_release 0.0.1 "$arch" "alpine-minirootfs-0.0.1-$arch.tar.gz" "$sha"
    reject filename check_alpine_release "$release" "$arch" "../$file" "$sha"
    reject digest check_alpine_release "$release" "$arch" "$file" bad
    echo "$release" > "$root/etc/alpine-release"
    check=(check_alpine_rootfs "$root" "$arch")
    record=$(printf 'P:openssh-server\nV:%s\nA:%s' "$v" "$arch")
    reject missing-db "${check[@]}"
    for version in 10.3_p1-r2 99.9_p1-r7 "" "${v}x"; do
        printf 'P:openssh-server\nV:%s\nA:%s\n' "$version" "$arch" > "$db"
        reject "unapproved '$version'" "${check[@]}"
    done
    printf 'P:openssh-server-common\nV:%s\nA:%s\n' "$v" "$arch" > "$db"
    reject lookalike "${check[@]}"
    printf 'P:openssh-server\nA:%s\n\nP:another\nV:%s\n' "$arch" "$v" > "$db"
    reject adjacent-version "${check[@]}"
    printf '%s\n\n%s\n' "$record" "$record" > "$db"
    reject duplicate-package "${check[@]}"
    printf '%s\nV:%s\n' "$record" "$v" > "$db"
    reject duplicate-version "${check[@]}"
    printf 'P:openssh-server\nV:%s\nA:other\n' "$v" > "$db"
    reject wrong-arch "${check[@]}"
    printf 'P:other\nV:1\n\n%s\n\nP:openssh-server-common\nV:1\n' "$record" > "$db"
    "${check[@]}"
    echo 0.0.1 > "$root/etc/alpine-release"
    reject rootfs-release "${check[@]}"
    echo "$release" > "$root/etc/alpine-release"
    for path in sbin/openrc etc/init.d/sshd usr/sbin/sshd etc/ssh/sshd_config etc/shadow; do
        mv "$root/$path" "$tmp/saved"
        reject "missing $path" "${check[@]}"
        mv "$tmp/saved" "$root/$path"
    done
    touch "$root/etc/ssh/ssh_host_ed25519_key"
    reject host-key "${check[@]}"
    rm "$root/etc/ssh/ssh_host_ed25519_key" "$db"
done
echo "Alpine policy tests passed"
