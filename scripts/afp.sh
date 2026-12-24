#!/usr/bin/env bash
# Monitor Agent Plan personal (small tier) 5h AFP usage.
#
# Usage:  scripts/afp.sh [--threshold N]      (default threshold: 75, env AFP_THRESHOLD)
# Output: one line "5h AFP: 18.36% (367.29/2000 AFP) reset_at=... tier=small" on stderr,
#         plus a machine-readable JSON summary on stdout.
# Exit:   0 below threshold, 2 at/above threshold (handover time), 1 query/parse failure.
#
# Rules: docs/AGENT_RULES.md. Requires `arkcli` logged in (auth: SSO) and `jq`.
set -uo pipefail

THRESHOLD="${AFP_THRESHOLD:-75}"
if [ "${1:-}" = "--threshold" ] && [ -n "${2:-}" ]; then
    THRESHOLD="$2"
fi

RAW_JSON="$(mktemp -t passcask_afp_raw)"
trap 'rm -f "$RAW_JSON"' EXIT

ARKCLI_NO_UPDATE_NOTIFIER=1 \
ARKCLI_CALLER_TYPE=ai_agent \
ARKCLI_CALLER_NAME=pi \
ARKCLI_SKILL_NAME=arkcli-usage \
arkcli usage plan --product agent-plan --format json >"$RAW_JSON" 2>/dev/null
rc=$?
if [ $rc -ne 0 ]; then
    echo "AFP query failed (arkcli exit $rc)" >&2
    exit 1
fi

SUMMARY="$(jq -er --argjson threshold "$THRESHOLD" '
  .items[]
  | select(.product == "agent-plan" and .edition == "personal")
  | . as $item
  | (.periods[] | select(.label == "5h")) as $p5
  | [(.periods[] | select(.label != "5h")
      | {label, used, total, percent, reset_at})] as $other
  | {
      tier: $item.tier,
      tier_small: ($item.tier == "small"),
      label: "5h",
      used: $p5.used,
      total: $p5.total,
      percent: $p5.percent,
      reset_at: $p5.reset_at,
      other_periods: $other,
      threshold: $threshold,
      at_or_above_threshold: ($p5.percent >= $threshold),
      updated: (now | todateiso8601)
    }
' "$RAW_JSON" 2>/dev/null)"

if [ -z "$SUMMARY" ] || [ "$SUMMARY" = "null" ]; then
    echo "AFP parse failed: agent-plan personal 5h period not found" >&2
    exit 1
fi

printf '%s\n' "$SUMMARY"

PCT="$(printf '%s' "$SUMMARY" | jq -r '.percent')"
USED="$(printf '%s' "$SUMMARY" | jq -r '.used')"
TOTAL="$(printf '%s' "$SUMMARY" | jq -r '.total')"
RESET="$(printf '%s' "$SUMMARY" | jq -r '.reset_at')"
TIER="$(printf '%s' "$SUMMARY" | jq -r '.tier')"
OVER="$(printf '%s' "$SUMMARY" | jq -r '.at_or_above_threshold')"

printf '5h AFP: %.2f%% (%s/%s AFP) reset_at=%s tier=%s threshold=%s%%\n' \
    "$PCT" "$USED" "$TOTAL" "$RESET" "$TIER" "$THRESHOLD" >&2

if [ "$OVER" = "true" ]; then
    exit 2
fi
exit 0
