#!/usr/bin/env bash
# Directly runnable after extraction; the target never invokes npm or Go.
set -euo pipefail
bundle="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
export SENTINEL_OFFLINE=1
export SENTINEL_DATA_DIR="${SENTINEL_DATA_DIR:-$bundle/data}"
export SENTINEL_WEBUI_DIST="$bundle/app/apps/webui/dist"
export SENTINEL_AGENT_DOWNLOADS="$bundle/agent-downloads"
exec "$bundle/runtime/node/bin/node" "$bundle/app/apps/server/dist/index.js" "$@"
