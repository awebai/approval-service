#!/bin/sh
# The image's start. The service runs as the image's awsign user. The metadata
# disk is mounted at /var/lib/awsign by the platform, owned as the platform
# decides: this script states what it found, and makes the disk usable only by
# the one act that needs root, before migrating and serving. It never stops the
# start over the disk: unusable metadata leaves hardware enrolment paused
# (/health/enrollment 503) while passkeys, sign-in and approvals work.
set -eu
disk=/var/lib/awsign
service_uid=$(id -u awsign)
service_gid=$(id -g awsign)
service_home=$(getent passwd awsign | cut -d: -f6)
secrets_gid=1000 # the group Render gives secret files
serve='awsign migrate && exec awsign serve --bind 0.0.0.0 --port "$PORT"'
uid=$(id -u)
found="uid=$uid gid=$(id -g) groups=$(id -G | tr ' ' ,) disk=$(stat -c '%u:%g %a' "$disk")"
if [ "$uid" -eq 0 ]; then
  # Root becomes the service user, with the secrets group, and gives up root.
  run="setpriv --reuid=$service_uid --regid=$service_gid --groups=$secrets_gid --inh-caps=-all --bounding-set=-all --no-new-privs"
  runs_as=$service_uid
else
  run="setpriv --no-new-privs"
  runs_as=$uid
fi
writable() { $run sh -c 'test -w "$1" && test -x "$1"' check "$disk"; }
report() { echo "awsign-start: $found action=$1"; }
if writable; then
  report none
else
  if [ "$uid" -eq 0 ]; then
    # The one act as root: the mount point, not what is under it. A refusal
    # (read-only or root-squashed disk) is reported below, never fatal.
    chown "$service_uid:$service_gid" "$disk" 2>/dev/null || true
  fi
  if [ "$uid" -eq 0 ] && writable; then
    report chown
  else
    report "unwritable: uid $runs_as cannot write $disk; hardware enrolment stays paused (/health/enrollment 503)"
  fi
fi
if [ "$uid" -eq 0 ]; then
  # setpriv keeps root's environment: give the service its own home, whatever
  # the platform set, so nothing falls back to root's.
  export HOME="$service_home"
fi
exec $run sh -c "$serve"
