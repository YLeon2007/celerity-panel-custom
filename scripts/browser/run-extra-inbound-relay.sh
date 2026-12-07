#!/usr/bin/env bash
# Offline fixture only: no panel entrypoint, services, installs or release A/B.
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
release=bd130c6a7f175ff01e4cb56fbb7bbd600ffe99f3
node=$(realpath "$(command -v node)")
deps=$(realpath "${1:?Supply the offline node_modules directory}")
[[ -d $deps && -x /usr/bin/firefox-esr ]]
run=$(mktemp -d "${TMPDIR:?Set TMPDIR to a private scratch directory}/relay-browser.XXXXXX")
trap 'rm -rf -- "$run"' EXIT
mkdir "$run/release" "$run/receipt"
git --no-replace-objects -C "$root" archive "$release" | tar --no-same-owner -x -C "$run/release"
printf 'N=0 release export: %s\n' "$release"
host_netns=$(readlink /proc/self/ns/net)
common=(--unshare-net --unshare-pid --die-with-parent --clearenv
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64
    --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --dir /tmp/home
    --setenv HOME /tmp/home --setenv TMPDIR /tmp --setenv PATH /usr/bin:/bin --setenv LANG C.UTF-8
    --ro-bind "$node" /node --ro-bind "$deps" /deps --setenv NODE_PATH /deps
    --ro-bind "$root/config.js" /app/config.js --ro-bind "$root/package.json" /app/package.json
    --ro-bind "$root/src" /app/src --ro-bind "$root/scripts" /app/scripts --chdir /app
    --setenv NODE_ENV production --setenv HOST_NETNS "$host_netns"
    --setenv RELAY_PREVIEW_FILE /receipt/preview.json)
check='test "$(readlink /proc/self/ns/net)" != "$HOST_NETNS"
test "$(ip -o link show | cut -d: -f2)" = " lo"
test -z "$(ip -4 route show; ip -6 route show)"
test -z "${C3_REBUILD_CHAIN_APPLY+x}"
'

bwrap "${common[@]}" --ro-bind "$run/release" /release --bind "$run/receipt" /receipt \
    --setenv RELAY_RELEASE_DIR /release --setenv PANEL_DOMAIN panel.fixture.invalid \
    --setenv ACME_EMAIL fixture@example.invalid --setenv ENCRYPTION_KEY 00000000000000000000000000000000 \
    --setenv SESSION_SECRET synthetic-fixture-session-secret \
    /bin/sh -ec "$check"'exec /node --test scripts/browser/test-extra-inbound-relay-mounted.cjs'

bwrap "${common[@]}" --ro-bind "$run/receipt" /receipt \
    --ro-bind "$root/browser-assets-wave8" /app/browser-assets-wave8 \
    --ro-bind "$root/views" /app/views --ro-bind "$root/public" /app/public /bin/sh -ec "$check"'
    firefox-esr --version
    exec /node --test scripts/test-extra-inbound-exit-browser.cjs
'
