# The image smoke

`smoke/run.sh` builds the awsign image from this checkout and starts it from
`render.yaml`'s settings, as Render would, then enrols one person's key and
approves one act. It runs on the gate's container host only: never a local
Docker build on a workstation.

```sh
AWSIGN_SMOKE_ARTIFACTS=<new directory> smoke/run.sh
```

What it starts, on two private Docker networks it creates:

- PostgreSQL 17 and Redis 7, pinned by digest;
- the awsign image, with every `render.yaml` setting except the three the
  deployment fills in: `AWSIGN_ORIGIN` and `AWSIGN_RP_ID` (`https://localhost:<port>`
  and `localhost`) and `AWID_REGISTRY_URL` (the private registry). `PORT` is
  `10000`, as Render sets it. The database URL is a mounted secret file and the
  disk a Docker volume at the descriptor's mount path;
- nginx, terminating TLS and forwarding as Render is believed to
  (docs/HOSTED.md, section 5): the caller's chain, the caller, then a Cloudflare
  edge address, from a peer on a `10.x` network;
- in the harness process, a real AWID registry (`awid-service` from the lock)
  with its CoreDNS zone.

Chromium, with a WebAuthn virtual authenticator, is the person; the harness is
the issuer and the requester over the signed API. The steps, each screen kept
under `screens/` at 390 and 1280 pixels wide (`NN-name-390.png`, `NN-name-1280.png`):

1. an enrolment link that names no enrolment: refused;
2. an attested key while hardware metadata is not loaded: refused with
   `snapshot_unavailable` (the virtual authenticator always attests);
3. a passkey that answers attestation `none`, as synced platform passkeys do:
   the harness passes the service's registration options on with
   `attestation: "none"` and changes nothing else; it is graded `passkey_uv`;
4. the person confirms the enrolment the issuer prepared;
5. sign-in before the issuer activates: refused;
6. after activation, the person signs in and approves one `human.add` request;
   the harness polls the receipt and verifies it for effect against the
   registry;
7. client addresses: the descriptor's per-address budget of `/v1/*` attempts
   with forged `X-Forwarded-For`, `True-Client-IP` and `X-Real-IP` ends in
   `429`, and a second caller on another address still gets `404`.

It also asserts `/health` is 200 and `/health/enrollment` is 503, since no
metadata is installed. Artifacts: `harness.log`, `settings.json`,
`health.json`, `screens/*.png`, each container's log, `teardown.json` (every
container, network, volume and image the run created, and whether it was
removed) and, on failure, `failure.txt`. The exit status is 0 only when the
journey passed and teardown removed everything.
