#!/usr/bin/env bash

# by Lee Baird (@discoverscripts)

# Put Discover file modes back to the agreed standard.
# Directories are 755. Shell scripts are 755.
# The Python programs listed below are 755.
# The .githooks programs are 755.
# Every other tracked file is 644, including misc/nessus-report.py.
#
# Usage:
#   misc/normalize-permissions.sh
#   misc/normalize-permissions.sh --quiet

set -euo pipefail

QUIET=0

if [ "${1:-}" = "--quiet" ]; then
    QUIET=1
fi

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

changed=0

fix_mode() {
    local path=$1
    local mode=$2
    local now

    now=$(stat -c '%a' -- "$path")

    if [ "$now" != "$mode" ]; then
        chmod "$mode" -- "$path"
        changed=1
    fi
}

executable() {
    case "$1" in
        *.sh) return 0 ;;
        .githooks/post-checkout|.githooks/post-merge|.githooks/post-rewrite) return 0 ;;
        dev/lib/open-redirect-scanner/engine.py) return 0 ;;
        dev/lib/sensitive-scanner/engine.py) return 0 ;;
        dev/lib/sensitive-scanner/filescan.py) return 0 ;;
        dev/lib/waf-detect/wafw00f_run.py) return 0 ;;
        dev/lib/web-api-scanner/msf_parse.py) return 0 ;;
        misc/host-scan-statusd.py) return 0 ;;
        notes/build.py) return 0 ;;
    esac

    return 1
}

while IFS= read -r dir; do
    fix_mode "$dir" 755
done < <(find . -path ./.git -prune -o -type d -print)

while IFS= read -r -d '' file; do

    if executable "$file"; then
        fix_mode "$file" 755
        have=$(git ls-files -s -- "$file" | awk '{print $1}')

        if [ -n "$have" ] && [ "$have" != "100755" ]; then
            git update-index --chmod=+x -- "$file"
            changed=1
        fi
    else
        fix_mode "$file" 644
        have=$(git ls-files -s -- "$file" | awk '{print $1}')

        if [ "$have" = "100755" ]; then
            git update-index --chmod=-x -- "$file"
            changed=1
        fi
    fi

done < <(git ls-files -z)

if [ "$QUIET" -eq 0 ]; then
    if [ "$changed" -eq 1 ]; then
        echo "Reset file modes."
    fi
fi
