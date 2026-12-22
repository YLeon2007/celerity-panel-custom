#!/bin/bash
# Usage: bash <this-script> COMMIT NODE MONGOD REDIS_SERVER REDIS_LIB_DIR NODE_MODULES
# All inputs are local. Deploys nothing; does not run the panel entry point or cron.
set -euo pipefail
umask 077
ulimit -c 0
[[ $# == 6 ]] || { printf '%s\n' 'usage: COMMIT NODE MONGOD REDIS_SERVER REDIS_LIB_DIR NODE_MODULES' >&2; exit 64; }
[[ $1 =~ ^[0-9a-f]{40}$ ]] || exit 64
source_sha=$1
node=$(realpath -e -- "$2"); mongod=$(realpath -e -- "$3"); redis=$(realpath -es -- "$4")
redis_lib=$(realpath -e -- "$5"); deps=$(realpath -e -- "$6")
[[ -x $node && -x $mongod && -x $redis && -d $redis_lib && ${deps##*/} == node_modules ]]
repo=$(git -C "$(dirname -- "$0")" rev-parse --show-toplevel)
[[ $(git -C "$repo" rev-parse --verify "$source_sha^{commit}") == "$source_sha" ]]
fixture=src/routes/panel/tests/rebuildL2tpOneWindowMongo.test.js
launcher=src/routes/panel/tests/run-rebuild-l2tp-one-window-mongo.sh
git -C "$repo" cat-file -e "$source_sha:$fixture"
# The launcher must also be the committed version selected for this run.
git -C "$repo" show "$source_sha:$launcher" | cmp - "$0"
parent_net=$(readlink /proc/self/ns/net)
parent_pid=$(readlink /proc/self/ns/pid)
parent_mnt=$(readlink /proc/self/ns/mnt)
out=$(mktemp -d "${TMPDIR:?require private scratch}/c3-l2tp-mongo.XXXXXXXX")
printf '%s\n' "$out"
mkdir "$out/app" "$out/app/node_modules" "$out/app/logs"
git -C "$repo" archive --format=tar "$source_sha" > "$out/source.tar"
tar -xf "$out/source.tar" -C "$out/app"
printf '%s\n' "$source_sha" > "$out/source-sha"
sha256sum -- "$out/source.tar" "$out/app/package-lock.json" "$node" "$mongod" "$redis" > "$out/inputs.sha256"
printf '%s\n' "$deps" > "$out/dependency-source"
set +e
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 TZ=UTC \
    /usr/bin/timeout -k 8s 150s /usr/bin/unshare --user --map-root-user --net -- /bin/bash -euc '
        ip link set lo up
        exec /usr/bin/bwrap --ro-bind / / --tmpfs /mnt --dir /mnt/proof \
            --ro-bind "$1/app" /mnt/proof/app --ro-bind "$2" /mnt/proof/app/node_modules \
            --tmpfs /mnt/proof/app/logs --tmpfs /mnt/proof/tmp --tmpfs /mnt/proof/home \
            --ro-bind "$3" /mnt/proof/node --ro-bind "$4" /mnt/proof/mongod \
            --ro-bind "$5" /mnt/proof/redis-server --ro-bind "$6" /mnt/proof/redis-lib \
            --tmpfs /tmp --tmpfs /run --proc /proc --dev /dev --unshare-pid \
            --die-with-parent --new-session --chdir /mnt/proof/app --setenv HOME /mnt/proof/home \
            --setenv TMPDIR /mnt/proof/tmp --setenv C3_L2TP_MONGO_PARENT_NET "$7" \
            --setenv C3_L2TP_MONGO_PARENT_PID "$8" --setenv C3_L2TP_MONGO_PARENT_MNT "$9" \
            --setenv C3_L2TP_ONE_WINDOW_MONGO 1 --setenv NODE_ENV production \
            --setenv PANEL_DOMAIN panel.fixture.invalid --setenv PANEL_IP_WHITELIST 127.0.0.1 \
            --setenv ACME_EMAIL admin@fixture.invalid --setenv SESSION_COOKIE_SECURE false \
            --setenv SESSION_SECRET synthetic-local-mount-session-only \
            --setenv ENCRYPTION_KEY 0000000000000000000000000000000000000000000000000000000000000000 \
            --setenv MONGO_URI mongodb://127.0.0.1:1/forbidden --setenv C3_REBUILD_ENABLED true \
            --setenv C3_REBUILD_L2TP_INSTALL_ENABLED true --setenv LOG_LEVEL error \
            -- /bin/bash -euc '\''
                test "$(ip -o link show | wc -l)" -eq 1
                test -z "$(ip -4 route show)$(ip -6 route show)"
                ip -o link show lo | /bin/grep -F "<LOOPBACK,UP,LOWER_UP>" >/dev/null
                test ! -e .env; test ! -S /run/systemd/private
                exec /mnt/proof/node --test --test-concurrency=1 --test-reporter=tap "$1"
            '\'' bash "${10}"
    ' bash "$out" "$deps" "$node" "$mongod" "$redis" "$redis_lib" "$parent_net" "$parent_pid" "$parent_mnt" "$fixture" \
    > "$out/complete.tap" 2> "$out/suite.stderr"
rc=$?
set -e
printf '%s\n' "$rc" > "$out/exit"
sha256sum -- "$out/complete.tap" "$out/suite.stderr" > "$out/results.sha256"
exit "$rc"
