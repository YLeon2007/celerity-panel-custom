#!/bin/bash
# Opt-in only. Run native children under the stock namespace fixture layout.
set -euo pipefail
umask 077
if (($# < 5)); then
    printf 'Usage: bash %s EVIDENCE_DIR AGENT_1.6.1 CORE_VERSION XRAY NATIVE_PROOF [ROW ...]\n' "$0" >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
out=$(realpath -m -- "$1")
agent=$(realpath -e -- "$2") version=$3 core=$(realpath -e -- "$4") proof=$(realpath -e -- "$5")
shift 5
case "$version" in
    26.3.27) xsha=8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed ;;
    26.11.9) xsha=e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d ;;
    *) exit 2 ;;
esac
if (($# == 0)); then
    set -- roundtrip config-drift port-conflict stop-agent capture replace-main replace-agent restart-xray start-agent reconcile terminal-reply-loss
fi
mkdir -m 0700 -- "$out"
install -m 0555 -- "$agent" "$out/agent"
install -m 0555 -- "$proof" "$out/proof"
asha=e4d1f39f3b61b5007f1c13b97edced139af5604f135746254c73ad803b593580
printf '%s  %s\n' "$asha" "$agent" "$asha" "$out/agent" "$xsha" "$core" > "$out/binaries.sha256"
psha=$(sha256sum "$proof" | cut -d' ' -f1)
printf '%s  %s\n' "$psha" "$proof" "$psha" "$out/proof" >> "$out/binaries.sha256"
sha256sum -c --strict "$out/binaries.sha256" > "$out/pins-before.log"
# The native test and helper source closure is mounted read-only below.
src=$root/src/services
inputs=("$src"/rebuildMembership*.py "$src"/rebuildTransitMain{Window,Session,Runtime}.py
        "$src"/tests/rebuild{TransitMainWindowHost,TransitMainWindowNative,MembershipWindowNative}.py)
sha256sum "$0" "${inputs[@]}" "$root/scripts/native-xray-main-proof/proof.go" > "$out/inputs.sha256"
parent=$(readlink /proc/self/ns/net)
failed=0
for row in "$@"; do
    case "$row" in
        roundtrip|config-drift|port-conflict|stop-agent|capture|replace-main|replace-agent|restart-xray|start-agent|reconcile|terminal-reply-loss) ;;
        *) exit 2 ;;
    esac
    args=()
    for f in "${inputs[@]}"; do args+=(--ro-bind "$f" "/src/services/${f#"$src/"}"); done
    set +e
    env -i PATH=/usr/bin:/usr/sbin unshare -Urn --fork --kill-child=SIGKILL /bin/sh -ec '
        test "$(ip -o link show | wc -l)" -eq 1
        ip link set lo up
        agent=$1 core=$2 proof=$3 parent=$4 row=$5
        shift 5
        exec bwrap --unshare-pid --die-with-parent --new-session \
            --ro-bind /usr/bin /usr/bin --ro-bind /usr/sbin /usr/sbin --ro-bind /usr/lib /usr/lib \
            --ro-bind /usr/lib64 /usr/lib64 --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
            --symlink usr/bin /bin --dev /dev --proc /proc --tmpfs /work \
            --dir /etc/cc-agent --dir /usr/local/etc/xray --ro-bind "$agent" /usr/local/bin/cc-agent \
            --ro-bind "$core" /usr/local/bin/xray --symlink /usr/local/bin/xray /tools/xray \
            --ro-bind "$proof" /tools/proof "$@" \
            --clearenv --setenv PATH /usr/local/bin --setenv HOME /work --setenv TMPDIR /work \
            --setenv PYTHONPATH /src/services --setenv C3_CUTOVER_PARENT_NETNS "$parent" \
            --chdir /work -- /usr/bin/timeout -k 3 115 /usr/bin/python3 -B \
            /src/services/tests/rebuildMembershipWindowNative.py "$row"
    ' fixture "$out/agent" "$core" "$out/proof" "$parent" "$row" "${args[@]}" > "$out/$row.log" 2>&1
    rc=$?
    set -e
    printf '%s %s exit=%s\n' "$version" "$row" "$rc" | tee -a "$out/waits.log"
    if ((rc != 0)); then failed=1; fi
done
sha256sum -c --strict "$out/binaries.sha256" "$out/inputs.sha256" > "$out/pins-after.log"
exit "$failed"
