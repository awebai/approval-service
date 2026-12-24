# Sourced by scripts/enrollment_alarm.sh and .github/workflows/metadata-pin.yml.
# Under this many seconds before the metadata cutoff, a renewal that is not yet
# landed or deployed is an alarm (docs/deployment.md).
ALARM_WINDOW_SECONDS=$((72 * 60 * 60))
