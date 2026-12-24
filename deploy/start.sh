#!/bin/sh
# The image's start. Root does one thing: give the metadata disk's mount point
# to the service user, because a Render disk mounts root-owned over the
# directory the image created. Then the process becomes UID/GID 10001 for good,
# with no capabilities and no way back, before migrating and serving.
# Supplementary group 1000 is the group Render gives its secret files (0640
# root:1000), so the database URL file stays readable.
set -eu
chown 10001:10001 /var/lib/awsign
exec setpriv --reuid=10001 --regid=10001 --groups=1000 \
  --inh-caps=-all --bounding-set=-all --no-new-privs \
  sh -c 'awsign migrate && exec awsign serve --bind 0.0.0.0 --port "$PORT"'
