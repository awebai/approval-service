# Hosted awsign on Render: the operator's page

This page is everything needed to run the hosted approval service, awsign, on
Render. It names every file and setting to create, never a secret value. The
service's settings are recorded in [`render.yaml`](../render.yaml); where this
page and `render.yaml` disagree, `render.yaml` is right: report the difference.
What the process does with each setting is in [deployment.md](deployment.md).

awsign holds no signing key, sends no mail and needs no registry credential.
Its only secret is its database URL.

## 1. What runs

One Render **web service**, image-backed:

| Field | Value |
| --- | --- |
| Name | `awsign` |
| Source | Existing image: `ghcr.io/awebai/awsign@sha256:<digest>`, the digest the release record gives for tag `vX.Y.Z` ([section 8](#8-the-release-to-deploy)). |
| Region | Virginia |
| Plan | Starter, one instance |
| Start command | Empty: the image's own. |
| Pre-deploy command | Empty: the image migrates before each start (below). |
| Health check path | `/health` |
| Auto-deploy | Off. Deploys are by digest only. |
| Disk | `awsign-metadata`, mounted at `/var/lib/awsign`, 1 GB ([section 6](#6-hardware-grading-and-the-metadata-disk)) |
| Custom domain | `<awsign-host>` ([section 2](#2-the-address)) |

The image's command is `awsign-start` (`deploy/start.sh`). It first logs one
line, `awsign-start: uid=… gid=… groups=… disk=<owner>:<group> <mode>
action=…`, stating what Render gave it and what it did:

- `action=none`: the disk is already writable by the service user;
- `action=chown`: it started as root and the disk was not: it ran one
  command as root, `chown 10001:10001 /var/lib/awsign` (the mount point only);
- `action=unwritable`: the service user cannot write the disk, either because
  it did not start as root or because the chown was refused or did not help
  (a read-only disk). It still serves; hardware enrolment stays paused
  (`/health/enrollment` 503).

Started as root, it then becomes UID and GID 10001, with group 1000 (the
group of Render's secret files), no capabilities and no way back; started as
10001 it stays so. Then `awsign migrate && exec awsign serve --bind 0.0.0.0
--port "$PORT"`. Nothing else ever runs as root. Every start
applies pending migrations first, as its own command, and the server then
refuses to start on any schema but the current one. A migration that fails stops the start; the previous deploy keeps
serving only if Render has not yet stopped it, so read section 8's warning
about disks.

Render sets `PORT`; the image listens on it on every interface. Render never
builds this service: it pulls the released image by digest.

A disk ties the service to one instance, and every deploy stops the old
instance before the new one starts: each deploy is a short outage, and a
failed deploy is an outage until it is rolled back.

## 2. The address

`<awsign-host>` stands for the one host the service is reached at. It is
Juan's decision and is not made yet (`awsign.com` and `awsign.org` are both
held). Replace the placeholder in `render.yaml` before the first deployment.

**The address is decided once.** `AWSIGN_RP_ID` is the WebAuthn relying party:
every enrolled key and every enrolment binding names it, and changing it
invalidates every enrolment, so each person enrols again. `AWSIGN_ORIGIN` is
`https://` and that host, with no port and no path. Neither has a default: the
service refuses to start without both, so no address is built into the image.

| Host | Serves | DNS record |
| --- | --- | --- |
| `<awsign-host>` | The approval pages, the requester API (`/v1/*`), `/health` | at Porkbun, where both candidate domains are: for a subdomain a `CNAME` to the service's `onrender.com` host; for an apex an `ALIAS` to it, or the `A` record Render's custom-domain page gives |

For an apex host Render also adds `www.<awsign-host>` as a redirect entry. It
stays unverified until it has its own record: add a `www` `CNAME` to the
`onrender.com` host, or delete that entry in Render.

## 3. Database

One Render PostgreSQL instance, `awsign-db`, database `awsign`, in Virginia:
plan `basic_256mb` (as Secrets and Logs), PostgreSQL 17, 5 GB, with
point-in-time recovery. **External access: none** (an empty IP allow list),
set when the database is created: otherwise Render opens a new database to
the internet. The service reaches it by its internal URL. Use the instance's own role; nothing else to
create. The service keeps its tables in schema `awsign` (the default of
`AWSIGN_DATABASE_SCHEMA`), created by the first `awsign migrate`.

It holds enrolled public keys and their bindings, pending enrolments and
their registration material until activation, pending and decided approval
requests, and sessions. It holds no private key. Terminal act bytes and
expired assertion slots are erased by the service's expiry worker.

A released migration never changes; every schema change is a new ordered
migration. A rollback re-points the image; it does not undo a migration.

## 4. Settings

Environment values, exactly as `render.yaml` lists them. Set nothing else.

| Setting | Value | From |
| --- | --- | --- |
| `AWSIGN_ORIGIN` | `https://<awsign-host>` | the decided address ([section 2](#2-the-address)) |
| `AWSIGN_RP_ID` | `<awsign-host>` | the decided address |
| `AWSIGN_DATABASE_URL_FILE` | `/etc/secrets/awsign-database-url` | fixed path |
| `AWID_REGISTRY_URL` | `https://api.awdid.org` | fixed: the registry the new product's organisations are registered at; read with no credential |
| `AWSIGN_GRADING` | `hardware` | fixed ([section 6](#6-hardware-grading-and-the-metadata-disk)) |
| `AWSIGN_MDS_CACHE` | `/var/lib/awsign/mds` | fixed path on the disk |
| `AWSIGN_TRUSTED_PROXY_IPS` | `10.0.0.0/8` and Cloudflare's published ranges, the list in `render.yaml` | fixed ([section 5](#5-client-addresses-behind-renders-proxy)) |

Leave unset, so their defaults stand: `AWSIGN_DATABASE_SCHEMA` (`awsign`),
`AWSIGN_DATABASE_POOL_MAX` (10), `AWSIGN_REQUESTS_PER_IP_PER_MINUTE` (600 per
process, except during section 7's read-back). Never set `AWSIGN_DATABASE_URL`
as an environment value: setting it and `AWSIGN_DATABASE_URL_FILE` together
refuses startup.

**Request bodies are never logged.** The process writes no access log and logs
no request parameters. Render's request log records method, path, status and
the client address, never a body. Put no other proxy or log drain in front of
the service that records bodies: an approval request body carries the act a
person approves.

## 5. Client addresses behind Render's proxy

The service bounds `/v1/*` attempts per client address (600 a minute) and
browser ceremonies per address (60 a minute). Which address is "the client"
is set by `AWSIGN_TRUSTED_PROXY_IPS`: the service takes the rightmost
`X-Forwarded-For` entry that is not in that list, and only when the TCP peer
itself is in it.

What is known of Render's path (Render documents none of it):

- The TCP peer is a Render-internal `10.x` address that changes from request
  to request, so no single proxy address can be listed.
- Render's balancer appends the address that connected to it to
  `X-Forwarded-For`; it does not replace the header, so a caller-written
  leftmost entry survives.
- Render's edge is Cloudflare, which appends the caller's address; a forged
  `CF-Connecting-IP` is refused at the edge.

So the list is Render's internal range and Cloudflare's published ranges
(<https://www.cloudflare.com/ips/>, copied into `render.yaml` on 24 Dec 2026).
Skipping those from the right leaves the address that connected to
Cloudflare; anything the caller wrote further left is never reached. A caller
that reaches the balancer without Cloudflare is keyed on the address the
balancer appended.

With the default (`127.0.0.1,::1`) every caller would share one budget,
because the peer is always Render's balancer; an empty value does the same.

Limits: a request sent from inside Cloudflare (a Worker) has only trusted
entries to its right and is keyed on its leftmost entry, which it chose; and
an IPv6 caller can rotate addresses within its prefix; and `10.0.0.0/8` lets
any service in our Render workspace choose its own key with a forged
`X-Forwarded-For`. All three only multiply that caller's budget; the per-requester budget, keyed on the signing key, still
applies. When Cloudflare changes its ranges, update `render.yaml` and redeploy.

**This is a hypothesis until section 7's read-back passes.**

## 6. Hardware grading and the metadata disk

`AWSIGN_GRADING=hardware` grades a security key as `certified_hardware` only
when its attestation verifies against the FIDO metadata the service has
loaded; a key without attestation is graded as a passkey. The metadata pin is
the file packaged in the image (`src/approval_service/data/mds-pin-v1.json`
at the release's commit). The artifacts it names are cached on the Render disk
`awsign-metadata` at `/var/lib/awsign`:

| Setting | Value |
| --- | --- |
| `AWSIGN_GRADING` | `hardware` |
| `AWSIGN_MDS_CACHE` | `/var/lib/awsign/mds`: directory 0700, files 0600, created by the service |

`AWSIGN_MDS_MANIFEST` is not set: without it the service uses the packaged
pin. Without `AWSIGN_MDS_CACHE` the cache falls back to the home directory,
which every deploy discards. The disk survives deploys and Render snapshots it
daily.

### At every start, the service installs the packaged pin itself

No shell and no separate step. At start the service verifies the packaged pin
with the ordinary loader (`approval_service.metadata_cache`) and fills the
cache: the pin's blob and root, by digest, and GlobalSign's CRLs, fetched from
their fixed routes and checked by their signature chain to the pinned root. A
blob already on the disk is used without a download. If anything fails, the
service logs `metadata load failed (<reason>)` and serves anyway: `/health`
200, `/health/enrollment` 503, and sign-in, approvals and passkey enrolment
continue. Only hardware-attested enrolment waits.

While it runs, the service fetches the CRLs again every hour. A CRL route that
is down keeps the CRL already installed, which stays valid until its own
`nextUpdate`. The disk holds what makes this safe across deploys: the installed
sequence, the installed CRL numbers (`installed-crls.json`) and an audit line
for each CRL installed (`crl-audit.jsonl`). Never delete or edit the disk's
contents; restore it from Render's snapshot instead.

Warnings start seven days before the blob or a certificate expires and three
days before a CRL does (`metadata_expiring`, and exit 2 from `--check`). A
warning is not an alarm.

### FIDO's 429

FIDO answers `429 Too Many Requests` to repeated blob downloads from one
address (observed twice from one host on 24 Dec 2026). A new pin's blob is not
yet on the disk, so the first start of a release that carries a new pin
downloads it. On a 429 the service stays up with `/health/enrollment` 503 and
tries again by itself. Do not redeploy to retry: each start is another
download. Until approval-service's reload backoff change lands, the service
retries each minute; after it lands, once an hour.

### Renewing the pin

1. The approval-service maintainer lands the renewal through the
   `metadata-pin` workflow's pull request (deployment.md). It follows FIDO's
   blob, about monthly.
2. A release is cut from a commit of main that contains it
   ([section 8](#8-the-release-to-deploy)).
3. That release is deployed by digest. The deploy is stop-first, so the
   service is down for about a minute.
4. Read back: `https://<awsign-host>/health/enrollment` answers 200 with
   `metadata.sequence` equal to the pin's `minimum_sequence` at the release's
   commit, and no `metadata.reload_error`.

Roll forward, never back past a pin release. The disk keeps the installed
sequence, and an older image whose packaged pin is below it is refused
(`metadata_rollback`): enrolment stays at 503 until a newer release is
deployed.

### Until approval-service PR 19 is deployed: one day, seven days

Before PR 19, a pin names the exact bytes of GlobalSign's CRLs, and GlobalSign
reissues the intermediate CRL every day, valid for seven days. So an image
starts cleanly only if it is deployed before the next reissue (around 05:40
UTC) after its pin was made. After that, only a disk that already holds those
bytes can load it. The pin's `valid_until` is at most seven days ahead, so
the alarm fires from day four (seven days less the window in
`scripts/alarm_window.sh`), and the seven-day warning is on
from the first day. The first deployment then needs a pin landed, released
and deployed on the same day, and each renewal after it does too. Once PR 19
is deployed, this section no longer applies and is removed.

### The alarm

The alarm is any of these on `https://<awsign-host>/health/enrollment`, read
at least hourly from outside Render: a non-200 answer, a `metadata.reload_error`
in its body, or `metadata.seconds_remaining` inside the alarm window
(`scripts/alarm_window.sh`: a renewal not yet deployed). `scripts/enrollment_alarm.sh https://<awsign-host>/health/enrollment`
applies exactly that rule. Render's own health check reads only `/health` and
tells nobody. deployment.md's hourly `metadata_cache --check` cannot run as a
Render cron job, because a cron job cannot mount the service's disk. The
`/health/enrollment` probe covers the same deadlines, because the service
re-checks its snapshot against its own clock.

**What runs the probe and who receives the alarm is Juan's decision, and it
is not made yet. The service is not called up until this line names both.**

## 7. Order of first deployment

1. The address is decided, and `render.yaml`'s placeholders are replaced in a
   reviewed change.
2. The database ([section 3](#3-database)).
3. The secret file `awsign-database-url`: the database instance's internal
   connection URL, read from Render's connection-info API and copied in memory
   straight into the secret file. Never write it anywhere else: not to a local
   file, a log or a message.
4. The web service with the settings above, from the release image by digest
   (the package made public first, [section 8](#8-the-release-to-deploy)),
   created with its disk: a Render disk is created with its service. Its first
   start migrates and serves: `/health` 200. Read the `awsign-start:` line in
   its log and record it with the deploy: it is what Render actually does
   with the image's user and the disk (section 1). `action=unwritable` means
   the metadata cannot install: stop and report. If the secret file is missing or
   not readable by the service's user (UID 10001), the start refuses with
   `AWSIGN_DATABASE_URL_FILE cannot be read` in the log: fix the file, never
   the user.
5. The metadata pin installs itself at that start, from the image, into the
   disk ([section 6](#6-hardware-grading-and-the-metadata-disk)):
   `/health/enrollment` answers 200 once it has; 503 if it could not.
6. The custom domain and its DNS record ([section 2](#2-the-address)); wait
   until Render shows it verified.
7. Read back, below.

### Read back

Each of these must hold before the service is called up.

- `https://<awsign-host>/health` answers 200, with `enrollment_ready` true.
- `https://<awsign-host>/health/enrollment` answers 200. A 503 means the
  hardware metadata is not loaded: section 6.
- `https://<awsign-host>/` serves the approval page, with
  `Content-Security-Policy` and `Cache-Control: no-store` headers.
- **The service user owns the disk.** `/health/enrollment` answering 200 with
  `metadata.sequence` equal to the packaged pin's `minimum_sequence` proves the process,
  as UID 10001, wrote the disk (section 6). A 503 with a logged
  `metadata load failed (PermissionError)`, or an `action=unwritable` start line, means it could not: stop and
  report. Never run the service as root, and never switch to `passkey_only`
  to get past it.
- **Client address.** Set `AWSIGN_REQUESTS_PER_IP_PER_MINUTE` to `5` and
  deploy. Then, within one minute:
  1. From one machine, send six requests, each with different forged headers:

     ```sh
     for n in 1 2 3 4 5 6; do
       curl -s -o /dev/null -w '%{http_code}\n' \
         -H "X-Forwarded-For: 192.0.2.$n" -H "True-Client-IP: 192.0.2.$n" \
         -H "X-Real-IP: 192.0.2.$n" "https://<awsign-host>/v1/read-back"
     done
     ```

     Expected: `404` five times, then `429`. Forged headers do not give a
     caller a new budget.
  2. At once, from a second machine with a different public address (a
     one-off job on another Render service):
     `curl -s -o /dev/null -w '%{http_code}\n' https://<awsign-host>/v1/read-back`.
     Expected: `404`. Callers do not share one budget.

  Then unset `AWSIGN_REQUESTS_PER_IP_PER_MINUTE` and deploy again. The check
  costs these two extra stop-first deploys, each a short outage. If step 1
  ends in `404`, a forged header chooses the key: set
  `AWSIGN_TRUSTED_PROXY_IPS` to empty (one shared budget) and report. If step 2
  answers `429`, every caller shares the balancer's budget: report the
  difference; the service is still safe, only its limit is shared.
- An enrolment and an approval, once, by a person of a test organisation, as
  the smoke does ([section 9](#9-the-smoke)).

## 8. The release to deploy

Deploy only a released image, by digest, never a branch. A release is a
`vX.Y.Z` tag on a commit of main whose `pyproject.toml` version is `X.Y.Z`.
The tag publishes `ghcr.io/awebai/awsign:X.Y.Z`, a linux/amd64 and linux/arm64
index, through `.github/workflows/image-release.yml`, whose run summary is the
release record: the image digest, the tag and the commit. Check the image
before deploying it:

The package must be public before the service is created (below). Either
check reads the registry, not a local image store; there must be exactly
`linux/amd64` and `linux/arm64`, each labelled with the record's commit.

With Docker:

```sh
docker buildx imagetools inspect 'ghcr.io/awebai/awsign@sha256:<digest>' \
  --format '{{range $platform, $image := .Image}}{{$platform}} {{index $image.Config.Labels "org.opencontainers.image.revision"}}{{"\n"}}{{end}}'
```

Without Docker, anonymously against GHCR's registry API: fetch an anonymous
pull token from `https://ghcr.io/token?scope=repository:awebai/awsign:pull`;
`GET https://ghcr.io/v2/awebai/awsign/manifests/sha256:<digest>` (accepting
the OCI index and Docker manifest-list types) and check its
`Docker-Content-Digest` header is the record's digest; for each platform's
manifest, `GET` it, then its `config` blob, and read
`config.Labels["org.opencontainers.image.revision"]`. Then write the digest into `render.yaml` in a reviewed
change: that file and the release record must name the same image.

The first publication creates the `awsign` package in the organisation's
registry as private; its owner makes it public once, before step 4 of
section 7, so Render and the check above need no registry credential.

**Upgrade** to a later tag: point the service at the new digest. The new
instance migrates before it serves. A rollback re-points to the earlier
digest; it does not undo a migration, so an image older than the database's
schema refuses to start.

## 9. The smoke

`smoke/` starts the image from these settings with a real AWID registry and
PostgreSQL behind a proxy that forwards as Render is believed to (section 5),
enrols one person's key and approves one act in Chromium, and keeps a picture
of each screen a person sees. It runs on the gate's container host, never on
a workstation: [smoke/README.md](../smoke/README.md).

## 10. Not supported yet

- **More than one instance.** Rate windows and caches are per process, and the
  disk binds the service to one instance.
- **Email-level approvals.** The service sends no mail; `email` is invalid
  configuration at every enforcer.
- **Another registry.** The service reads one AWID registry; an organisation
  registered elsewhere cannot use this deployment.
- **A monitor of `/health/enrollment`.** None exists; section 6's owner
  provides it.
