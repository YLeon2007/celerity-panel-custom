#!/bin/bash
set -euo pipefail

if [[ $# != 4 && !( $# == 5 && $5 == publication ) ]]; then
    printf 'Usage: bash %s XRAY_26.3.27 XRAY_26.11.9 NODE NODE_MODULES [publication]\n' "$0" >&2
    exit 2
fi
for tool in unshare timeout bwrap ip ss openssl python3; do
    command -v "$tool" >/dev/null || { printf 'Missing tool: %s\n' "$tool" >&2; exit 2; }
done
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
root=$(cd -- "$here/../.." && pwd -P)
for file in "$1" "$2" "$3"; do
    [[ -f "$file" && -x "$file" ]] || { printf 'Missing executable fixture: %s\n' "$file" >&2; exit 2; }
done
[[ -d "$4/yaml" && -d "$4/mongoose" ]] || { printf 'Missing cached node_modules\n' >&2; exit 2; }
old=$(realpath -e -- "$1")
new=$(realpath -e -- "$2")
node=$(realpath -e -- "$3")
deps=$(realpath -e -- "$4")
parent=$(readlink /proc/self/ns/net)

umask 077
ulimit -c 0
exec /usr/bin/env -i PATH=/usr/bin:/usr/sbin LC_ALL=C \
    timeout -k 3s 50s unshare -Urn --fork --kill-child=SIGKILL /bin/bash -euc '
    parent=$1 root=$2 here=$3 old=$4 new=$5 node=$6 deps=$7
    [[ $(readlink /proc/self/ns/net) != "$parent" && $(ip -o link show | cut -d: -f2) == " lo" ]]
    ip link set lo up
    ip -6 address add 2001:db8:58::2/128 dev lo nodad
    ip -6 address add 2001:db8:58::3/128 dev lo nodad
    ip -4 address add 192.0.2.58/32 dev lo

    exec bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts \
        --disable-userns --new-session --die-with-parent --cap-drop ALL \
        --ro-bind /usr/lib /usr/lib --symlink usr/lib /lib \
        --ro-bind /usr/lib64 /usr/lib64 --symlink usr/lib64 /lib64 \
        --dev /dev --proc /proc --tmpfs /tmp --tmpfs /var/log/xray --chdir /tmp --clearenv \
        --setenv PATH /tools --setenv HOME /tmp --setenv LC_ALL C --setenv NODE_ENV production \
        --setenv ENCRYPTION_KEY offline-1658-synthetic-fixture-key-never-use --setenv SESSION_SECRET offline-1658-synthetic-fixture-cookie-never-use \
        --setenv PANEL_DOMAIN panel.example.test --setenv ACME_EMAIL test@example.test --setenv GOMAXPROCS 2 --setenv XRAY_LOCATION_ASSET /tmp/assets \
        --tmpfs /app/logs --ro-bind "$root/src" /app/src --ro-bind "$deps" /app/node_modules \
        --ro-bind "$here/compose.cjs" /app/compose.cjs --ro-bind "$here/verify.py" /app/verify.py \
        --ro-bind "$old" /tools/xray-old --ro-bind "$new" /tools/xray-new --ro-bind "$node" /tools/node \
        --ro-bind "$(realpath -e "$(command -v python3)")" /tools/python \
        --ro-bind "$(realpath -e "$(command -v ip)")" /tools/ip \
        --ro-bind "$(realpath -e "$(command -v ss)")" /tools/ss \
        --ro-bind "$(realpath -e "$(command -v openssl)")" /tools/openssl \
        -- /tools/python -IBSu /app/verify.py "$parent" "$8"
' mixed-family "$parent" "$root" "$here" "$old" "$new" "$node" "$deps" "${5:-mixed}"