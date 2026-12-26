#!/usr/bin/env sh
# One command to install a TrueOpen GPU node. It only finds python3 and hands
# over to onboard/cli.py; every decision is made there. Nothing is downloaded
# or changed before the machine has been checked.
#   ./install.sh --operator trueopen1... --network networks/testnet.json --public-host 203.0.113.7
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if ! command -v python3 >/dev/null 2>&1; then
	echo "缺少 python3。请先安装：apt-get install -y python3" >&2
	echo "python3 is missing. Install it first: apt-get install -y python3" >&2
	exit 2
fi
PYTHONPATH="$here${PYTHONPATH:+:$PYTHONPATH}" PYTHONDONTWRITEBYTECODE=1 exec python3 -m onboard install "$@"
