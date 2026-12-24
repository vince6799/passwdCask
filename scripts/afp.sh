#!/usr/bin/env bash
# Monitor Agent Plan personal (small tier) AFP usage — dual window:
#   5h window  (task pacing)   +  weekly window (hard cap protection)
#
# Usage:  scripts/afp.sh
# Env thresholds (defaults):
#   AFP_HARD=85         5h >= 85%  -> HARD STOP (write HANDOVER, end)
#   AFP_SOFT=75         5h >= 75%  -> SOFT: finish current micro-task to clean state,
#                                    no new micro-task (write/refresh HANDOVER)
#   AFP_WEEKLY_SOFT=88  weekly >= 88% -> soft warn (same handling)
#   AFP_WEEKLY_HARD=95  weekly >= 95% -> HARD STOP
#
# Output: JSON summary on stdout, one-line human summary on stderr.
# Exit: 0 ok, 2 soft warn (finish current, prepare handover), 3 hard stop (handover + end), 1 error.
# Rules: docs/AGENT_RULES.md. Requires `arkcli` logged in (SSO) and `jq`.
set -uo pipefail

HARD="${AFP_HARD:-85}"
SOFT="${AFP_SOFT:-75}"
WK_SOFT="${AFP_WEEKLY_SOFT:-88}"
WK_HARD="${AFP_WEEKLY_HARD:-95}"

RAW_JSON="$(mktemp -t passwdcask_afp_raw)"
trap 'rm -f "$RAW_JSON"' EXIT

ARKCLI_NO_UPDATE_NOTIFIER=1 \
ARKCLI_CALLER_TYPE=ai_agent \
ARKCLI_CALLER_NAME=pi \
ARKCLI_SKILL_NAME=arkcli-usage \
arkcli usage plan --product agent-plan --format json >"$RAW_JSON" 2>/dev/null
rc=$?
if [ $rc -ne 0 ]; then
    echo "AFP query failed (arkcli exit $rc); login/timeout? see docs/AGENT_RULES.md §1 fallback" >&2
    exit 1
fi

SUMMARY="$(jq -er \
  --argjson hard "$HARD" --argjson soft "$SOFT" \
  --argjson wk_hard "$WK_HARD" --argjson wk_soft "$WK_SOFT" '
  .items[]
  | select(.product == "agent-plan" and .edition == "personal")
  | . as $item
  | (.periods[] | select(.label == "5h")) as $p5
  | ((.periods[] | select(.label == "weekly")) // null) as $wk
  | ((.periods[] | select(.label == "monthly")) // null) as $mo
  | {
      tier: $item.tier,
      tier_small: ($item.tier == "small"),
      five_hour: {
        used: $p5.used, total: $p5.total, percent: $p5.percent, reset_at: $p5.reset_at
      },
      weekly: (if $wk then {used: $wk.used, total: $wk.total, percent: $wk.percent, reset_at: $wk.reset_at} else null end),
      monthly: (if $mo then {used: $mo.used, total: $mo.total, percent: $mo.percent, reset_at: $mo.reset_at} else null end),
      thresholds: {hard: $hard, soft: $soft, weekly_hard: $wk_hard, weekly_soft: $wk_soft},
      level: (
        if ($p5.percent >= $hard) or ($wk != null and $wk.percent >= $wk_hard) then "hard"
        elif ($p5.percent >= $soft) or ($wk != null and $wk.percent >= $wk_soft) then "soft"
        else "ok" end
      ),
      reasons: [
        (if $p5.percent >= $hard then "5h >= hard" else empty end),
        (if $p5.percent >= $soft and $p5.percent < $hard then "5h >= soft" else empty end),
        (if $wk != null and $wk.percent >= $wk_hard then "weekly >= hard" else empty end),
        (if $wk != null and $wk.percent >= $wk_soft and $wk.percent < $wk_hard then "weekly >= soft" else empty end)
      ],
      updated: (now | todateiso8601)
    }
' "$RAW_JSON" 2>/dev/null)"

if [ -z "$SUMMARY" ] || [ "$SUMMARY" = "null" ]; then
    echo "AFP parse failed: agent-plan personal 5h period not found" >&2
    exit 1
fi

printf '%s\n' "$SUMMARY"

jq -r '
  "5h AFP: \(.five_hour.percent | floor)% (\(.five_hour.used)/\(.five_hour.total)) reset \(.five_hour.reset_at)" +
  (if .weekly then " | weekly: \(.weekly.percent | floor)% reset \(.weekly.reset_at)" else "" end) +
  " | level=\(.level) tier=\(.tier)"
' <<<"$SUMMARY" >&2

LEVEL="$(printf '%s' "$SUMMARY" | jq -r '.level')"
case "$LEVEL" in
    hard) exit 3 ;;
    soft) exit 2 ;;
    *) exit 0 ;;
esac
