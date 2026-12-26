#!/usr/bin/env bash
# Lium: start command of a template that uses the image from ../../docker.
# Template settings: a volume at /data (the container disk is lost with the
# pod), one mapped TCP port to 18464, and the variables below.
# A pod restarts with the host: the installer then finds everything in /data,
# checks the hashes again and starts the node.
set -euo pipefail
: "${TRUEOPEN_OPERATOR:?}" "${TRUEOPEN_PUBLIC_HOST:?}" "${TRUEOPEN_PUBLIC_PORT:?}"
mountpoint -q /data || { echo "没有挂数据卷到 /data，重启会丢失密钥，停止。/ No volume at /data; a restart would lose the keys. Stopping." >&2; exit 2; }
exec /opt/onboarding/docker/entrypoint.sh
