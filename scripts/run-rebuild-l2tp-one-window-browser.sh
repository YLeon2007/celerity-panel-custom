#!/usr/bin/env bash
# Usage (after the Mongo slot): bash scripts/run-rebuild-l2tp-one-window-browser.sh FULL_COMMIT OFFLINE_NODE_MODULES
# Default: stock /usr/bin/firefox-esr, private Xvfb + xdotool F5. Explicit fallback:
# C3_BROWSER_RELOAD=bidi (real Firefox BiDi reload, NOT literal F5).
# If not installed, C3_FIREFOX_ESR_ROOT can point to an already verified, locally
# extracted Debian Firefox ESR package root (no package install or download here).
# C3_FIREFOX_FONTS can point to a local CJK font directory if system fonts lack zh-CN.
# C3_BROWSER_SCENARIOS=grant-readback selects only the three grant readback cases.
# C3_BROWSER_SCENARIOS=link-preview selects only the three blocked Install cases.
# Evidence is always a fresh private directory under C3_BROWSER_EVIDENCE_ROOT or TMPDIR.
set -euo pipefail
umask 077

if [[ $# != 2 || ! $1 =~ ^[0-9a-f]{40}$ ]]; then
    printf 'Usage: bash %s FULL_COMMIT OFFLINE_NODE_MODULES\n' "$0"
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
commit=$1
deps=$(realpath -e -- "$2")
node=$(realpath -e -- "$(command -v node)")
mode=${C3_BROWSER_RELOAD:-f5}
[[ $mode == f5 || $mode == bidi ]]
[[ $(git -C "$root" rev-parse HEAD) == "$commit" ]] || { printf 'Wrong checkout commit\n'; exit 2; }
git -C "$root" diff --quiet HEAD -- || { printf 'Tracked checkout bytes are dirty\n'; exit 2; }
[[ -f $deps/express/package.json && -f $deps/ejs/package.json ]]
[[ ! -e $root/node_modules && ! -L $root/node_modules ]] || { printf 'Use a checkout without a local node_modules shadowing the pinned offline directory\n'; exit 2; }

firefox=/usr/bin/firefox-esr
if [[ -n ${C3_FIREFOX_ESR_ROOT:-} ]]; then
    runtime=$(realpath -e -- "$C3_FIREFOX_ESR_ROOT/usr/lib/firefox-esr")
    firefox_path="$runtime/firefox-esr"
    firefox=/firefox-esr/firefox-esr
    runtime_mount=(--ro-bind "$runtime" /firefox-esr)
else
    firefox_path=/usr/bin/firefox-esr
    runtime=/usr/lib/firefox-esr
    runtime_mount=()
fi
[[ -x $firefox_path && -f $runtime/libxul.so ]] || { printf 'Offline Firefox ESR runtime unavailable: %s (or set C3_FIREFOX_ESR_ROOT)\n' "$firefox_path"; exit 2; }
if [[ -n ${C3_FIREFOX_SHA256:-} ]]; then
    printf '%s  %s\n' "$C3_FIREFOX_SHA256" "$firefox_path" | sha256sum --check --status
fi
if [[ $mode == f5 ]]; then
    for command in Xvfb xauth xdotool xdpyinfo mcookie; do command -v "$command" >/dev/null; done
fi
fonts_mount=()
if [[ -n ${C3_FIREFOX_FONTS:-} ]]; then
    fonts=$(realpath -e -- "$C3_FIREFOX_FONTS")
    [[ -d $fonts ]]
    fonts_mount=(--ro-bind "$fonts" /tmp/home/.local/share/fonts)
fi

host_net=$(readlink /proc/self/ns/net)
outbase=$(realpath -e -- "${C3_BROWSER_EVIDENCE_ROOT:-${TMPDIR:?set TMPDIR or C3_BROWSER_EVIDENCE_ROOT to private scratch}}")
case "$outbase/" in "$root/"*) printf 'Evidence must be outside the read-only source\n'; exit 2;; esac
out=$(mktemp -d "$outbase/c3-l2tp-one-window-firefox.XXXXXXXX")
printf 'Evidence (TAP, receipt.json, Firefox log and PNGs): %s\n' "$out"
{
    printf 'commit %s\ntree %s\nmode %s\n' "$commit" "$(git -C "$root" rev-parse HEAD^{tree})" "$mode"
    sha256sum -- "$node" "$firefox_path" "$runtime/libxul.so" "$deps/ejs/package.json" "$deps/express/package.json"
} > "$out/runtime.txt"

# New user/net namespaces; loopback is the only interface. The inner namespace
# keeps that netns and has its own mounts, process tree, /run and temporary HOME.
# No ambient DISPLAY, D-Bus, proxy, credentials, HOME, or writable source is inherited.
/usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/unshare --user --map-root-user --net /bin/bash -euc '
    /usr/bin/ip link set lo up
    test "$(/usr/bin/readlink /proc/self/ns/net)" != "$1"
    test "$(/usr/bin/ip -o link show | /usr/bin/cut -d : -f 2)" = " lo"
    test -z "$(/usr/bin/ip -4 route show)$(/usr/bin/ip -6 route show)"
    net=$1; shift
    exec /usr/bin/bwrap --unshare-all --share-net --die-with-parent --new-session \
        --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
        --ro-bind /etc/fonts /etc/fonts --ro-bind /etc/ld.so.cache /etc/ld.so.cache \
        --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
        --dev /dev --proc /proc --tmpfs /dev/shm --tmpfs /run --tmpfs /tmp \
        --dir /tmp/home --dir /tmp/runtime --dir /tmp/home/.local/share \
        --clearenv --setenv PATH /usr/bin:/bin --setenv LANG C.UTF-8 \
        --setenv HOME /tmp/home --setenv TMPDIR /tmp --setenv XDG_RUNTIME_DIR /tmp/runtime \
        --setenv NODE_PATH /deps --setenv C3_BROWSER_HOST_NETNS "$net" "$@"
' sandbox "$host_net" \
    --ro-bind "$root" /source --ro-bind "$deps" /deps --ro-bind "$node" /node --bind "$out" /evidence \
    --setenv C3_BROWSER_EVIDENCE /evidence --setenv C3_BROWSER_CHECKOUT "$commit" \
    --setenv C3_BROWSER_RELOAD "$mode" --setenv C3_TEST_FIREFOX "$firefox" \
    --setenv C3_BROWSER_SCENARIOS "${C3_BROWSER_SCENARIOS:-}" \
    "${runtime_mount[@]}" "${fonts_mount[@]}" --chdir /source \
    /bin/bash -euc '
        chmod 700 "$XDG_RUNTIME_DIR"
        [[ -n $(/usr/bin/fc-list :lang=zh-cn) ]] || { printf "No local zh-CN font; set C3_FIREFOX_FONTS\n"; exit 2; }
        if [[ $C3_BROWSER_RELOAD != f5 ]]; then exec "$@"; fi
        # Private /tmp and netns give this invocation its own X socket on :99.
        umask 077
        export DISPLAY=:99 XAUTHORITY=/tmp/home/.Xauthority
        touch "$XAUTHORITY"
        /usr/bin/xauth add "$DISPLAY" MIT-MAGIC-COOKIE-1 "$(/usr/bin/mcookie)"
        /usr/bin/Xvfb "$DISPLAY" -screen 0 1680x1200x24 -nolisten tcp -auth "$XAUTHORITY" > /evidence/xvfb.log 2>&1 &
        xvfb=$!
        trap '\''kill -TERM "$xvfb" 2>/dev/null || :; wait "$xvfb" || :'\'' EXIT
        ready=0
        for ((i=0; i<100; i++)); do
            kill -0 "$xvfb" || break
            if /usr/bin/xdpyinfo > /dev/null 2> /evidence/x11-probe.stderr; then ready=1; break; fi
            sleep 0.05
        done
        [[ $ready == 1 ]] || { printf "Private Xvfb did not become ready\n"; exit 2; }
        "$@"
    ' browser /node --test scripts/test-rebuild-l2tp-one-window-browser.cjs | tee "$out/browser.tap"
