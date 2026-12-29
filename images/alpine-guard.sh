# shellcheck shell=bash
# Sourced by build.sh. Never source the lock as shell code or derive the
# expected version from the candidate rootfs.
load_alpine_policy() {
    local -a lines
    mapfile -t lines < "$1" || return 1
    if (( ${#lines[@]} != 1 )) ||
        [[ ! ${lines[0]} =~ ^([0-9]+\.[0-9]+)\ ([0-9]+\.[0-9]+_p[0-9]+-r[0-9]+)$ ]]; then
        echo "Expected one Alpine branch and exact OpenSSH APK version in $1" >&2
        return 1
    fi
    ALPINE_BRANCH=${BASH_REMATCH[1]}
    ALPINE_OPENSSH_FIXED_VERSION=${BASH_REMATCH[2]}
}

check_alpine_release() {
    local version=$1 arch=$2 file=$3 sha=$4
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ &&
       ${version%.*} == "$ALPINE_BRANCH" &&
       $file == "alpine-minirootfs-$version-$arch.tar.gz" &&
       $sha =~ ^[0-9a-f]{64}$ ]] || {
        echo "Invalid minirootfs metadata for v$ALPINE_BRANCH/$arch" >&2
        return 1
    }
}

check_alpine_rootfs() {
    local root=$1 arch=$2 db="$1/lib/apk/db/installed" installed path release
    release=$(cat "$root/etc/alpine-release") || return 1
    [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && ${release%.*} == "$ALPINE_BRANCH" ]] || {
        echo "Unexpected Alpine release '$release' for v$ALPINE_BRANCH/$arch" >&2
        return 1
    }
    [[ -s $db && -f $db && ! -L $db ]] || { echo "Missing or invalid APK database" >&2; return 1; }
    # Read whole records. Do not borrow a version from a neighbouring package.
    installed=$(LC_ALL=C awk -v arch="$arch" '
        BEGIN { RS=""; FS="\n" }
        {
            p=v=a=target=0
            for (i=1; i<=NF; i++) {
                if ($i ~ /^P:/) p++
                if ($i == "P:openssh-server") target++
                if ($i ~ /^V:/) { v++; version=substr($i,3) }
                if ($i ~ /^A:/) { a++; machine=substr($i,3) }
            }
            if (target) {
                found++
                if (p!=1 || v!=1 || a!=1 || machine!=arch || version !~ /^[0-9]+\.[0-9]+_p[0-9]+-r[0-9]+$/) bad=1
                print version
            }
        }
        END { if (found!=1 || bad) exit 1 }
    ' "$db") || { echo "Expected one valid openssh-server record for $arch" >&2; return 1; }
    printf 'Alpine v%s/%s openssh-server installed=%s expected=%s\n' \
        "$ALPINE_BRANCH" "$arch" "$installed" "$ALPINE_OPENSSH_FIXED_VERSION"
    if [[ $installed != "$ALPINE_OPENSSH_FIXED_VERSION" ]]; then
        echo "Refusing image. Review Alpine security fixes and both architectures before changing images/alpine.lock." >&2
        return 1
    fi
    for path in sbin/openrc etc/init.d/sshd usr/sbin/sshd; do
        [[ -f $root/$path && -x $root/$path ]] || { echo "Missing executable $path" >&2; return 1; }
    done
    [[ -s $root/etc/ssh/sshd_config && -f $root/etc/ssh/sshd_config ]] || {
        echo "Missing or empty sshd_config" >&2; return 1;
    }
    # BusyBox passwd may report an already locked account. Check the result.
    awk -F: '$1=="root" { n++; if ($2 ~ /^[!*]/) locked++ }
        END { exit !(n==1 && locked==1) }' "$root/etc/shadow" || {
        echo "Root account is not locked" >&2; return 1;
    }
    if compgen -G "$root/etc/ssh/ssh_host_*" >/dev/null; then
        echo "Refusing rootfs containing SSH host keys" >&2
        return 1
    fi
}
