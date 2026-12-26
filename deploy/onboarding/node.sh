#!/usr/bin/env sh
# Everything after the install: ./node.sh doctor | next-steps | start | stop | status | pause | resume | rollback | models
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PYTHONPATH="$here${PYTHONPATH:+:$PYTHONPATH}" PYTHONDONTWRITEBYTECODE=1 exec python3 -m onboard "$@"
