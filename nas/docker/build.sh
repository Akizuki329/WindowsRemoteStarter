#!/bin/sh
set -eu

source_dir=$1
output=$2
commit=${3:-}
release=$(tr -d ' \t\r\n' < "$source_dir/__version__")
printf '%s\n' "$release" | grep -Eq '^V[0-9]+(\.[0-9]+)+$'

if [ -z "$commit" ]; then
    # Build contexts may retain only the Git metadata needed to find HEAD.
    commit=$(git -C "$source_dir" rev-parse HEAD 2>/dev/null || true)
    if [ -z "$commit" ] && [ -f "$source_dir/.git/HEAD" ]; then
        commit=$(cat "$source_dir/.git/HEAD")
        case "$commit" in
            'ref: '*)
                ref=${commit#ref: }
                if [ -f "$source_dir/.git/$ref" ]; then
                    commit=$(cat "$source_dir/.git/$ref")
                elif [ -f "$source_dir/.git/packed-refs" ]; then
                    commit=$(awk -v ref="$ref" '$2 == ref {print $1; exit}' "$source_dir/.git/packed-refs")
                else
                    commit=''
                fi
                ;;
        esac
    fi
fi
commit=$(printf '%.7s' "$commit")
# A workspace build may differ from HEAD. Never match a remote commit on update.
if [ -n "$commit" ] && [ "$commit" != local ]; then
    printf '%s\n' "$commit" | grep -Eq '^[a-f0-9]{7}$'
fi

cd "$source_dir/nas"
echo "Building WRS NAS ${release}${commit:+-$commit}"
CGO_ENABLED=0 GOOS=linux go build -mod=readonly -buildvcs=false -trimpath \
    -ldflags="-s -w -X wrs-nas/internal/version.Release=$release -X wrs-nas/internal/version.Commit=$commit" \
    -o "$output" ./cmd/server
