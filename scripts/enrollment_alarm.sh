#!/usr/bin/env bash
# Alarm on real hardware-enrollment failure of a running awsign service.
# Usage: enrollment_alarm.sh <URL of /health/enrollment>
# (https for a deployment; http is accepted on purpose for a local check.)
# Exit 0: the service answered 200, reports no metadata reload error, and its
#   loaded metadata has at least the alarm window left (alarm_window.sh).
# Exit 1: anything else (no answer, non-200 such as 503, reload_error, or
#   under the alarm window left: a landed renewal that was never installed).
# The seven-day expiry warning is not an alarm: the intermediate CRL is valid
# for seven days, so every fresh pin starts inside it (docs/deployment.md).
set -uo pipefail
. "$(dirname "$0")/alarm_window.sh" 2>/dev/null || {
  printf 'alarm_window.sh not found beside %s: run it from a checkout, or copy both files\n' "$0" >&2
  exit 1
}
url=${1:?usage: enrollment_alarm.sh <URL of /health/enrollment>}
body=$(mktemp)
trap 'rm -f "$body"' EXIT
code=$(curl -sS --max-time 20 --proto '=https,http' -o "$body" -w '%{http_code}' "$url") || code=000
if [ "$code" != 200 ]; then
  printf 'enrollment not ready: HTTP %s from %s\n' "$code" "$url" >&2
  head -c 2048 "$body" >&2 2>/dev/null && printf '\n' >&2
  exit 1
fi
if ! reload_error=$(jq -r '.metadata.reload_error // empty' "$body" 2>/dev/null); then
  printf 'enrollment health body from %s is not JSON\n' "$url" >&2
  exit 1
fi
if [ -n "$reload_error" ]; then
  printf 'metadata reload failed (%s) at %s; the previous pin serves until its own deadline\n' "$reload_error" "$url" >&2
  exit 1
fi
remaining=$(jq -r '.metadata.seconds_remaining // empty' "$body")
if [ -n "$remaining" ] && [ "$remaining" -lt "$ALARM_WINDOW_SECONDS" ]; then
  printf 'metadata at %s expires in %s seconds (under %s seconds): install the reviewed renewal\n' "$url" "$remaining" "$ALARM_WINDOW_SECONDS" >&2
  exit 1
fi
printf 'enrollment ready: %s\n' "$(jq -c '.metadata | {sequence, valid_until, seconds_remaining, warning}' "$body")"
