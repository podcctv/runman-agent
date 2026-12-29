#!/usr/bin/env bash
# Validate the four GitHub assets. The separate production feed has its own
# two-entry schema and serial-qualified filenames.
set -euo pipefail
cd "${1:?usage: manifest.sh DIST}"
shopt -s nullglob
metadata=(rootfs-*.json)
assets=(rootfs-*.tar.zst)
(( ${#metadata[@]} == 4 && ${#assets[@]} == 4 )) || { echo "Expected four images" >&2; exit 1; }
for distro in alpine debian; do
    signal=SIGUSR2
    if [[ $distro == debian ]]; then signal=SIGRTMIN+4; fi
    for arch in amd64 arm64; do
        stem=rootfs-$distro-$arch
        asset=$stem.tar.zst
        [[ -f $asset && -s $asset && ! -L $asset && -f $stem.json && ! -L $stem.json ]] || {
            echo "Missing or invalid files for $stem" >&2
            exit 1
        }
        digest=$(sha256sum "$asset")
        bytes=$(stat -c %s "$asset")
        jq -es --arg id "$distro" --arg arch "$arch" --arg file "$asset" --arg sig "$signal" \
            --arg sha "${digest%% *}" --argjson size "$bytes" '
            length == 1 and (.[0] |
            .id == $id and .arch == $arch and .file == $file and .stop_signal == $sig and
            .size == $size and .sha256 == $sha and (.serial | test("^[A-Za-z0-9._-]+$")))
        ' "$stem.json" >/dev/null || { echo "Invalid metadata or checksum: $stem" >&2; exit 1; }
        if [[ $distro == alpine ]]; then
            listing=$(tar --zstd -tf "$asset")
            for path in etc/ssh/sshd_config etc/init.d/sshd sbin/openrc usr/sbin/sshd lib/apk/db/installed; do
                grep -Fxq "./$path" <<< "$listing" || { echo "$asset missing $path" >&2; exit 1; }
            done
            if grep -Eq '^(\./)?etc/ssh/ssh_host_' <<< "$listing"; then
                echo "SSH host key in $asset" >&2
                exit 1
            fi
        else
            zstd -qt "$asset"
        fi
    done
done
jq -es '
    if (map(.serial) | unique | length) != 1 then error("serial mismatch")
    elif (map(select(.id == "alpine") | .name) | unique | length) != 1 then error("Alpine release mismatch")
    else {version: 1, images: .} end
' "${metadata[@]}" > images.json.tmp
mv images.json.tmp images.json
jq -c '.images[] | {id, arch, serial, size}' images.json
