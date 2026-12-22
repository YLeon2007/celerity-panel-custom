#!/usr/bin/env bash
# Render the stock page in a private loopback-only namespace. No panel process is started.
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
firefox=$(realpath "${1:?Supply the verified Firefox ESR executable}")
deps=$(realpath "${2:?Supply offline node_modules with ejs}")
node=$(realpath "$(command -v node)")
[[ -x $firefox && -f $deps/ejs/package.json ]]
run=$(mktemp -d "$root/.broadcast-browser.XXXXXX")
trap 'rm -rf -- "$run"' EXIT
mkdir "$run/home"
host_netns=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net /bin/sh -ec '
    ip link set dev lo up
    exec bwrap --ro-bind / / --unshare-pid --die-with-parent --dev /dev --proc /proc --tmpfs /run \
        --bind "$1" /tmp --clearenv --setenv TMPDIR /tmp --setenv HOME /tmp/home \
        --setenv PATH /usr/bin:/bin --setenv LANG C.UTF-8 --setenv NODE_PATH "$2" \
        --setenv C3_TEST_FIREFOX "$3" --setenv C3_BROWSER_HOST_NETNS "$4" --setenv C3_REQUIRE_F5 1 \
        --chdir "$5" /usr/bin/xvfb-run -a "$6" --test scripts/test-broadcast-updates-browser.cjs
' broadcast-browser "$run" "$deps" "$firefox" "$host_netns" "$root" "$node"
