#!/bin/sh
# The image's start. The service runs as UID/GID 10001. The metadata disk is
# mounted at /var/lib/awsign by the platform, owned as the platform decides:
# this script states what it found, and makes the disk usable only by the one
# act that needs root, before migrating and serving. It never stops the
# start over the disk: unusable metadata leaves hardware enrolment paused
# (/health/enrollment 503) while passkeys, sign-in and approvals work.
set -eu
disk=/var/lib/awsign
serve='awsign migrate && exec awsign serve --bind 0.0.0.0 --port "$PORT"'
uid=$(id -u)
found="uid=$uid gid=$(id -g) groups=$(id -G | tr ' ' ,) disk=$(stat -c '%u:%g %a' "$disk")"
if [ "$uid" -eq 0 ]; then
  # As the service user, with group 1000: the group Render gives secret files.
  as_service="setpriv --reuid=10001 --regid=10001 --groups=1000 --inh-caps=-all --bounding-set=-all --no-new-privs"
  writable() { $as_service sh -c 'test -w "$1" && test -x "$1"' check "$disk"; }
  if writable; then
    echo "awsign-start: $found action=none"
  else
    # The one act as root: the mount point, not what is under it. A refusal
    # (read-only or root-squashed disk) is reported below, never fatal.
    chown 10001:10001 "$disk" 2>/dev/null || true
    if writable; then
      echo "awsign-start: $found action=chown"
    else
      echo "awsign-start: $found action=unwritable: uid 10001 cannot write $disk; hardware enrolment stays paused (/health/enrollment 503)"
    fi
  fi
  # setpriv keeps root's environment: give the service its own home, whatever
  # the platform set, so nothing falls back to root's.
  HOME=/home/awsign exec $as_service sh -c "$serve"
fi
if test -w "$disk" && test -x "$disk"; then
  echo "awsign-start: $found action=none"
else
  echo "awsign-start: $found action=unwritable: uid $uid cannot write $disk; hardware enrolment stays paused (/health/enrollment 503)"
fi
exec setpriv --no-new-privs sh -c "$serve"
