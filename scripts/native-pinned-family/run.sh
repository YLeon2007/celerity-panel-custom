#!/bin/bash
# Fresh lo-only namespace and stock core binaries, as in native-mixed-family.
set -euo pipefail

if [[ $# != 5 ]]; then
    printf 'Usage (hermes-heavy scope): bash %s XRAY_26.3.27 XRAY_26.11.9 NODE NODE_MODULES EMPTY_PRIVATE_EVIDENCE_DIR\n' "$0" >&2
    exit 2
fi
for tool in unshare timeout bwrap ip ss python3; do command -v "$tool" >/dev/null; done
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
root=$(cd -- "$here/../.." && pwd -P)
old=$(realpath -e -- "$1")
new=$(realpath -e -- "$2")
node=$(realpath -e -- "$3")
deps=$(realpath -e -- "$4")
evidence=$(realpath -e -- "$5")
[[ -f "$old" && -x "$old" && -f "$new" && -x "$new" && -f "$node" && -x "$node" ]]
[[ -d "$deps/yaml" && -d "$deps/mongoose" && -d "$evidence" && -O "$evidence" ]]
[[ $(stat -c %a "$evidence") == 700 && -z $(ls -A -- "$evidence") ]]
parent=$(readlink /proc/self/ns/net)
IFS= read -r membership < /proc/self/cgroup
[[ $membership == 0::/*/hermes-heavy-*.scope ]] || { printf 'Expected replay heavy scope\n' >&2; exit 2; }
scope=$(realpath -e -- "/sys/fs/cgroup${membership#0::}")
[[ $scope == /sys/fs/cgroup/*/hermes-heavy-*.scope && $(stat -f -c %T -- "$scope") == cgroup2fs ]]
umask 077
ulimit -c 0
exec /usr/bin/env -i PATH=/usr/bin:/usr/sbin LC_ALL=C \
    timeout -k 4s 55s unshare -Urn --fork --kill-child=SIGKILL /bin/bash -euc '
    parent=$1 root=$2 here=$3 old=$4 new=$5 node=$6 deps=$7 evidence=$8 scope=$9
    [[ $(readlink /proc/self/ns/net) != "$parent" && $(ip -o link show | cut -d: -f2) == " lo" ]]
    ip link set lo up
    ip -6 address add 2001:db8:59::2/128 dev lo nodad
    ip -4 address add 192.0.2.59/32 dev lo

    # ss -e needs the cgroup2 mount for socket diagnostics. Show only this scope.
    exec bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts \
        --disable-userns --new-session --die-with-parent --cap-drop ALL \
        --ro-bind /usr/lib /usr/lib --symlink usr/lib /lib \
        --ro-bind /usr/lib64 /usr/lib64 --symlink usr/lib64 /lib64 \
        --ro-bind "$scope" /sys/fs/cgroup \
        --dev /dev --proc /proc --tmpfs /tmp --tmpfs /var/log/xray --chdir /tmp --clearenv \
        --setenv PATH /tools --setenv HOME /tmp --setenv LC_ALL C --setenv NODE_ENV production \
        --setenv ENCRYPTION_KEY offline-family-fixture-key-never-use --setenv SESSION_SECRET offline-family-fixture-cookie-never-use \
        --setenv PANEL_DOMAIN panel.example.test --setenv ACME_EMAIL test@example.test \
        --setenv GOMAXPROCS 2 --setenv XRAY_LOCATION_ASSET /tmp/assets \
        --tmpfs /app/logs --ro-bind "$root/src" /app/src --ro-bind "$deps" /app/node_modules \
        --ro-bind "$here" /app/scripts/native-pinned-family --bind "$evidence" /evidence \
        --ro-bind "$old" /tools/xray-old --ro-bind "$new" /tools/xray-new --ro-bind "$node" /tools/node \
        --ro-bind "$(realpath -e "$(command -v python3)")" /tools/python \
        --ro-bind "$(realpath -e "$(command -v ip)")" /tools/ip \
        --ro-bind "$(realpath -e "$(command -v ss)")" /tools/ss \
        -- /tools/python -IBSu /app/scripts/native-pinned-family/verify.py "$parent"
' pinned-family "$parent" "$root" "$here" "$old" "$new" "$node" "$deps" "$evidence" "$scope"
