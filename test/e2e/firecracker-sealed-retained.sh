#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A test owner for an isolated, pre-initialized filesystem store. This
# exercises the runtime RPC contract without writing to a live ADX catalog.
set -euo pipefail
: "${SOCKET:?}" "${EROFS_ROOTFS:?}" "${CHECKPOINT_ROOT:?}" "${SEALED_SCRATCH:?}"
test -f "$CHECKPOINT_ROOT/store-scope"
test -d "$CHECKPOINT_ROOT/artifacts"
request=$(mktemp)
id="sbox-$(cat /proc/sys/kernel/random/uuid)"
declare -a images=()
declare -A active=()
rpc() { checkpoint-restore --socket "$SOCKET" --retain-inputs "$@"; }
guest() { sbox --address "$SOCKET" --timeout 30s exec "$@"; }
release() {
    sbox --address "$SOCKET" --timeout 30s delete "$1" || return 1
    unset 'active[$1]'
}
cleanup() {
    for vm in "${!active[@]}"; do release "$vm" || true; done
    if (( ${#active[@]} == 0 )); then
        for dir in "${images[@]}"; do rm -rf -- "$dir"; done
    else
        echo "Unconfirmed consumer. Retaining inputs for $id" >&2
    fi
    rm -f -- "$request"
}
trap cleanup EXIT
capture() {
    local dir="$CHECKPOINT_ROOT/artifacts/$(cat /proc/sys/kernel/random/uuid)"
    mkdir -m 0700 "$dir"
    images+=("$dir")
    rpc --action checkpoint --sandbox-id "$1" --checkpoint-dir "$dir" --leave-running="${4:-true}"
    test "$(jq -r .snapshot_type "$dir/manifest.json")" = "$2"
    if [[ -n ${EXPECT_DAX_VERITY:-} ]]; then
        jq -e --arg digest "$EXPECT_DAX_VERITY" \
            '.version == 3 and .dax_root.device == "virtio-pmem" and
             .dax_root.read_only == true and .dax_root.fsverity_sha256 == $digest' \
            "$dir/manifest.json" >/dev/null
    fi
    jq -e --arg id "$1" --arg out "${dir##*/}" --arg origin "${3:-}" \
        --arg scope "fs:$(cat "$CHECKPOINT_ROOT/store-scope")" \
        '.version == 1 and .execution == $id and .output == $out and .scope == $scope
        and .retained == (if $origin == "" then [] else [$origin] end)
        and .released == [] and .deferred_reclamation == true' \
        "$dir/checkpoint-dependencies.json" >/dev/null
}
restore() {
    active[$2]=1
    rpc --action restore --request-file "$request" --checkpoint-dir "${images[$1]}" --target-id "$2"
    test "$(guest "$2" /bin/cat /var/value)" = "$3"
}
no_pins() { test -z "$(ls -A "$SEALED_SCRATCH")"; }
sample() {
    # Supply the two mount roots for client-level counters when available.
    if [[ -n ${PUBLISH_MOUNT:-} && -n ${READ_MOUNT:-} ]]; then
        sleep 0.5
        cat "$PUBLISH_MOUNT/.stats" >"$STATS_DIR/$1.pub"
        cat "$READ_MOUNT/.stats" >"$STATS_DIR/$1.read"
    fi
}
no_pins
active[$id-a]=1
rpc --action start --runtime firecracker --rootfs "$EROFS_ROOTFS" --sandbox-id "$id-a" \
    --request-file "$request" --memory-mb 256 --storage-mb 64 --workload-cmd 'sleep 600'
for gen in 0 1 2; do
    guest "$id-a" /bin/sh -ec "echo $gen >/var/value; sync"
    kind=Diff
    if (( gen == 0 )); then kind=Full; fi
    capture "$id-a" "$kind"
done
release "$id-a"
rm -rf -- "${images[0]}" "${images[1]}"
no_pins
sample 00-before
restore 2 "$id-b" 2
sample 01-restore
guest "$id-b" /bin/sh -ec 'echo private >/var/value; sync'
sample 02-write
restore 2 "$id-c" 2
test "$(guest "$id-b" /bin/cat /var/value)" = private
sample 03-sibling
no_pins
release "$id-c"
capture "$id-b" Diff "${images[2]##*/}"
capture "$id-b" Diff "" false
release "$id-b"
rm -rf -- "${images[2]}"
no_pins
restore 3 "$id-d" private
release "$id-d"
restore 4 "$id-e" private
release "$id-e"
echo "PASS retained restores, local writes, independent generations and last-reader release"
