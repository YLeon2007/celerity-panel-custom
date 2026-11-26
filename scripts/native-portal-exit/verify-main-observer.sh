#!/usr/bin/env bash
# Run only the read-only observer against synthetic files and child processes.
set -euo pipefail
if (( $# > 1 )); then
    printf 'Usage: bash %s [git-snapshot]\n' "$0" >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
node=$(realpath -e -- "$(command -v node)")
deps=$(realpath -e -- "$root/node_modules")
parent=$(readlink /proc/self/ns/net)
out=$(mktemp -d "${TMPDIR:?}/c3-main-observer.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
mkdir "$out/src"
git -C "$root" archive "${1:-HEAD}" src scripts/native-portal-exit | tar -x -C "$out/src"
install -m 0755 "$out/src/scripts/native-portal-exit/observer-systemctl.py" "$out/systemctl"

# Bind a runtime and explicit executables, not the host's /etc, /run or /usr/bin.
umask 022
env -i PATH=/usr/bin:/usr/sbin unshare -Urn --fork --kill-child=SIGKILL /bin/sh -ec '
    ip link set lo up
    test "$(readlink /proc/self/ns/net)" != "$1"
    test "$(ip -o link show | wc -l)" -eq 1
    test -z "$(ip -4 route show default; ip -6 route show default)"
    printf "sandbox=private-netns interfaces=lo default-routes=none\n"
    src=$2 node=$3 deps=$4 manager=$5
    exec bwrap --unshare-pid --die-with-parent --new-session \
        --ro-bind /usr/lib /usr/lib --ro-bind-try /usr/lib64 /usr/lib64 --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --tmpfs /usr/lib/systemd --tmpfs /usr/lib/apt --tmpfs /usr/lib/dpkg \
        --ro-bind /usr/bin/sh /bin/sh --ro-bind /usr/bin/timeout /usr/bin/timeout \
        --ro-bind /usr/bin/env /usr/bin/env --ro-bind /usr/bin/python3 /usr/bin/python3 \
        --ro-bind /usr/bin/python3 /usr/local/bin/xray --ro-bind /usr/bin/python3 /usr/local/bin/cc-agent \
        --ro-bind "$manager" /usr/bin/systemctl --ro-bind "$node" /tools/node \
        --ro-bind "$src" /src --ro-bind "$deps" /deps \
        --proc /proc --dev /dev --tmpfs /run --tmpfs /work --tmpfs /tmp \
        --dir /usr/local/etc/xray --dir /etc/cc-agent \
        --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /work --setenv TMPDIR /tmp \
        --setenv NODE_PATH /deps --setenv C3_OBSERVER_PARENT_NETNS "$1" --chdir /work -- \
        /usr/bin/timeout -k 3s 35s /tools/node --test /src/scripts/native-portal-exit/main-observer.test.cjs /src/src/services/tests/rebuildMainAuthority.test.js
' fixture "$parent" "$out/src" "$node" "$deps" "$out/systemctl"
