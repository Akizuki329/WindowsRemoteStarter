#!/bin/sh
set -eu
umask 077

control=$WRS_UPDATE_DIR
state=${control%/*}
active=$state/wrs-nas
pending=$control/pending
server_pid=''
job_pid=''
stage=''

publish() {
    printf '%s\n' "$1" > "$control/status.tmp"
    mv -f "$control/status.tmp" "$control/status"
}

stop_server() {
    if [ -n "$server_pid" ]; then
        kill -TERM "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        server_pid=''
    fi
}

shutdown() {
    if [ -n "$job_pid" ]; then kill -TERM "$job_pid" 2>/dev/null || true; fi
    stop_server
    exit 0
}

build_candidate() (
    export HOME="$stage" GOPATH="$state/go" GOCACHE="$state/go-cache"
    export GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https
    if [ -n "${WRS_UPDATE_PROXY:-}" ]; then
        export HTTPS_PROXY="$WRS_UPDATE_PROXY" https_proxy="$WRS_UPDATE_PROXY"
    fi
    timeout -k 10 180 git clone --depth=1 --single-branch \
        --branch "$WRS_SOURCE_REF" -- "$WRS_SOURCE_REPO" "$stage/source" || return 1
    commit=$(git -C "$stage/source" rev-parse HEAD) || return 1
    current_version=$("$current" -version) || return 1
    if [ "${current_version##*-}" = "$(printf '%.7s' "$commit")" ]; then
        return 0
    fi
    timeout -k 10 900 build.sh "$stage/source" "$stage/wrs-nas" "$commit"
)

ready() {
    expected=$1
    listen=${WRS_LISTEN:-:8443}
    port=${listen##*:}
    for attempt in $(seq 1 20); do
        if ! kill -0 "$server_pid" 2>/dev/null; then return 1; fi
        if curl --noproxy '*' -kfsS --max-time 1 "https://127.0.0.1:$port/api/v1/version" 2>/dev/null |
            grep -Fq "\"version\":\"$expected\""; then
            return 0
        fi
        sleep 1
    done
    return 1
}

mkdir -p "$control"
trap shutdown TERM INT
# A canceled build never replaces the active binary. Clean up its staging directory.
for stale in "$state"/stage.*; do
    if [ -d "$stale" ]; then rm -rf -- "$stale"; fi
done
if [ -d "$pending" ]; then
    publish interrupted
    rmdir "$pending"
fi

current=/usr/local/bin/wrs-nas
if [ -x "$active" ]; then current=$active; fi
"$current" -config /config/config.yaml "$@" &
server_pid=$!

while kill -0 "$server_pid" 2>/dev/null; do
    if [ ! -d "$pending" ]; then
        sleep 1 &
        wait "$!"
        continue
    fi

    stage=$(mktemp -d "$state/stage.XXXXXX")
    result=build_failed
    echo "Checking for WRS updates on $WRS_SOURCE_REF"
    # Run the builder separately so TERM can reach the supervisor while it waits.
    build_candidate &
    job_pid=$!
    if wait "$job_pid"; then
        result=up_to_date
        if [ -x "$stage/wrs-nas" ]; then
            result=start_failed
            if expected=$("$stage/wrs-nas" -version); then
                stop_server
                "$stage/wrs-nas" -config /config/config.yaml "$@" &
                server_pid=$!
                if ready "$expected" && mv -f "$stage/wrs-nas" "$active"; then
                    current=$active
                    result=updated
                else
                    stop_server
                    "$current" -config /config/config.yaml "$@" &
                    server_pid=$!
                fi
            fi
        fi
    fi
    job_pid=''
    rm -rf -- "$stage"
    publish "$result"
    rmdir "$pending"
    echo "WRS update result: $result"
done

wait "$server_pid"
