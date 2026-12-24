#!/usr/bin/env bash
# Install / update the passwdCask AFP status-bar extension into pi.
#
# Source: scripts/pi/afp-status.ts (copied or symlinked into a pi discovery dir).
# Target: ${PI_AGENT_DIR:-$HOME/.pi/agent}/extensions/afp-status.ts   (global, default)
#         $PWD/.pi/extensions/afp-status.ts                           (--project)
#
# Usage:
#   scripts/install-pi-ext.sh               # copy into global pi extensions dir
#   scripts/install-pi-ext.sh --symlink     # symlink instead (follows git pull)
#   scripts/install-pi-ext.sh --project     # project-local .pi/extensions
#   scripts/install-pi-ext.sh --uninstall   # remove from target dir (add --project to scope)
#   scripts/install-pi-ext.sh --help
#
# After installing: run `/reload` inside pi (or restart pi). The footer shows
# `AFP 5h X% (used/total) · wk Y%`; `/afp` forces a refresh with details.
# Runtime requirements: `arkcli` (logged in) + `jq` for scripts/afp.sh; the
# extension itself calls arkcli via pi.exec and parses JSON with plain JS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC="$SCRIPT_DIR/pi/afp-status.ts"

MODE="copy"
SCOPE="global"
ACTION="install"

usage() {
    sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --symlink) MODE="symlink" ;;
        --copy) MODE="copy" ;;
        --project) SCOPE="project" ;;
        --global) SCOPE="global" ;;
        --uninstall) ACTION="uninstall" ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1 (try --help)" >&2; exit 2 ;;
    esac
    shift
done

if [ ! -f "$SRC" ]; then
    echo "missing source: $SRC" >&2
    exit 1
fi

if [ "$SCOPE" = "project" ]; then
    DEST_DIR="$PWD/.pi/extensions"
else
    DEST_DIR="${PI_AGENT_DIR:-$HOME/.pi/agent}/extensions"
fi
DEST="$DEST_DIR/afp-status.ts"

if [ "$ACTION" = "uninstall" ]; then
    if [ -e "$DEST" ] || [ -L "$DEST" ]; then
        rm -f "$DEST"
        echo "removed: $DEST"
    else
        echo "not installed: $DEST"
    fi
    echo "Run /reload inside pi to drop the extension from the running session."
    exit 0
fi

mkdir -p "$DEST_DIR"
if [ "$MODE" = "symlink" ]; then
    ln -sfn "$SRC" "$DEST"
else
    cp "$SRC" "$DEST"
fi

printf 'installed (%s): %s -> %s\n' "$MODE" "$DEST" "$SRC"

# Runtime prerequisites (warn only; installation itself is file-level).
if ! command -v arkcli >/dev/null 2>&1; then
    echo "WARN: arkcli not found in PATH — status will show 'AFP ?' until it is available." >&2
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "NOTE: jq is only needed by scripts/afp.sh (GitHub Actions / CLI 判停), not by the extension." >&2
fi

cat <<EOF

Next:
  1. In pi run:  /reload     (or restart pi)
  2. Footer should show:     AFP 5h X% (used/total) · wk Y%
  3. Force refresh + detail: /afp
  Optional CLI check:        bash $SCRIPT_DIR/afp.sh

Notes:
  - Extension refreshes on session_start / turn_end / agent_settled /
    tool_execution_end and every 60s (read-only arkcli call, no model quota).
  - Re-run this script after updating the repo (copy mode), or use --symlink.
  - Rules: $REPO_DIR/docs/AGENT_RULES.md
EOF
