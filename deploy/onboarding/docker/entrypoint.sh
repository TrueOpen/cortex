#!/usr/bin/env bash
# Installs into /data on the first start, then waits until the node is
# registered on chain and runs it in the foreground.
#   TRUEOPEN_OPERATOR, TRUEOPEN_PUBLIC_HOST   required
#   TRUEOPEN_NETWORK_FILE (default /data/network.json) or TRUEOPEN_NETWORK_JSON
#   TRUEOPEN_PUBLIC_PORT, TRUEOPEN_MODELS, TRUEOPEN_PORT_BASE, TRUEOPEN_ACCEPT_ASK_FIRST=1   optional
set -euo pipefail
here=/opt/onboarding
root=/data/node
[ $# -eq 0 ] || exec "$here/node.sh" "$@"
: "${TRUEOPEN_OPERATOR:?set TRUEOPEN_OPERATOR to your operator address}"
: "${TRUEOPEN_PUBLIC_HOST:?set TRUEOPEN_PUBLIC_HOST to the address reachable from outside}"
network=${TRUEOPEN_NETWORK_FILE:-/data/network.json}
[ -z "${TRUEOPEN_NETWORK_JSON:-}" ] || printf '%s\n' "$TRUEOPEN_NETWORK_JSON" > "$network"
args=(--root "$root" --network "$network" --operator "$TRUEOPEN_OPERATOR" --public-host "$TRUEOPEN_PUBLIC_HOST" --bin-dir "$here/bin")
[ -z "${TRUEOPEN_PUBLIC_PORT:-}" ] || args+=(--public-port "$TRUEOPEN_PUBLIC_PORT")
[ -z "${TRUEOPEN_MODELS:-}" ] || args+=(--models "$TRUEOPEN_MODELS")
[ -z "${TRUEOPEN_PORT_BASE:-}" ] || args+=(--port-base "$TRUEOPEN_PORT_BASE")
[ "${TRUEOPEN_ACCEPT_ASK_FIRST:-}" != 1 ] || args+=(--accept-ask-first)
# A new container has no service user yet; the numeric owner of the files in
# /data must stay the same, so the installer runs again and sets it.
"$here/install.sh" "${args[@]}"
stop=0
trap 'stop=1' TERM INT
while [ "$stop" = 0 ]; do
	"$here/node.sh" start --root "$root" --foreground &
	child=$!
	trap 'stop=1; kill -TERM "$child" 2>/dev/null || true' TERM INT
	rc=0
	wait "$child" || rc=$?
	while kill -0 "$child" 2>/dev/null; do wait "$child" || rc=$?; done
	[ "$stop" = 0 ] || break
	echo "未启动或已退出（$rc），60 秒后重试。/ Not started, or ended ($rc); trying again in 60 s."
	sleep 60 & wait $! || true
done
