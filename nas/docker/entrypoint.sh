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
    unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
    cache=$state/source.git
    git init --quiet --bare "$cache" || return 2
    # Fetch into the persistent object store. Only the Git command uses the
    # forward proxy, and a failed fetch never selects an older FETCH_HEAD.
    attempt=1
    until timeout -k 10 120 git --git-dir="$cache" -c http.proxy="${WRS_UPDATE_PROXY:-}" \
        fetch --depth=1 --no-tags -- "$WRS_SOURCE_REPO" "$WRS_SOURCE_REF"; do
        [ "$attempt" -lt 3 ] || return 2
        sleep "$attempt"
        attempt=$((attempt + 1))
    done
    commit=$(git --git-dir="$cache" rev-parse --verify 'FETCH_HEAD^{commit}') || return 2
    git --git-dir="$cache" update-ref refs/wrs/last-fetch "$commit" || return 2
    current_version=$("$current" -version) || return 1
    if [ "${current_version##*-}" = "$(printf '%.7s' "$commit")" ]; then
        return 0
    fi
    mkdir "$stage/source" || return 1
    git --git-dir="$cache" archive -o "$stage/source.tar" "$commit" || return 1
    tar -xf "$stage/source.tar" -C "$stage/source" || return 1
    timeout -k 10 900 build.sh "$stage/source" "$stage/wrs-nas" "$commit" || return 1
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
        else
            # No NAS rebuild, but a Windows release may have been published.
            kill -HUP "$server_pid"
        fi
    elif [ "$?" -eq 2 ]; then
        result=git_failed
    fi
    job_pid=''
    rm -rf -- "$stage"
    publish "$result"
    rmdir "$pending"
    echo "WRS update result: $result"
done

wait "$server_pid"
