#!/bin/sh
set -eu
umask 077

case "${#}:${3-}" in
    2:) port=40917 ;;
    3:--candidate) port=40920 ;;
    *)
        echo 'Usage: launch.sh PRIVATE_ROOT EXPECTED_TREE [--candidate]' >&2
        exit 2
        ;;
esac

release=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
cd "$release"
if [ "$(/usr/bin/git rev-parse 'HEAD^{tree}')" != "$2" ] ||
   [ -n "$(/usr/bin/git status --porcelain --untracked-files=all)" ]; then
    echo 'The Unified AIOA release must match its reviewed Git tree.' >&2
    exit 1
fi

export AIOA_MODULAR_CODING=1
exec /usr/bin/python3 -B -m runtime.webapp --modular-question LIVE --modular-web-agent \
    --host 127.0.0.1 --port "$port" --state-dir "$1/state" --coding-workspace "$1/workspace"
