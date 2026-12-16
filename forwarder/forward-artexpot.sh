#!/usr/bin/env bash
#
# forward-artexpot.sh
# Tails ArtexPot's session log and ships each JSON line to Splunk's HTTP Event Collector.
#
# Usage:
#   export HEC_TOKEN="your-hec-token-here"   # do NOT hardcode a token in a committed file
#   sudo -v && sudo -E ./forward-artexpot.sh &
#
# Notes:
#   - Reads a root-owned file, so it needs sudo.
#   - Each line of sessions.jsonl is already JSON, so it is embedded as the "event"
#     value (not a string) to preserve field extraction in Splunk.

set -euo pipefail

TOKEN="${HEC_TOKEN:?Set HEC_TOKEN in the environment before running}"
HEC="${HEC_URL:-https://localhost:8088/services/collector/event}"
FILE="${ARTEXPOT_LOG:-/var/lib/docker/volumes/artexpot_shell-logs/_data/sessions.jsonl}"
INDEX="${SPLUNK_INDEX:-artexpot}"
SOURCETYPE="${SPLUNK_SOURCETYPE:-artexpot:sessions}"

tail -n +1 -F "$FILE" | while IFS= read -r line; do
  [ -z "$line" ] && continue
  curl -k -s "$HEC" \
    -H "Authorization: Splunk $TOKEN" \
    -d "{\"index\":\"$INDEX\",\"sourcetype\":\"$SOURCETYPE\",\"event\":$line}" >/dev/null
done
