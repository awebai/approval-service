"""Start the awsign image from render.yaml's settings; enrol and approve once.

Run from the repository root on the gate's container host, never on a
workstation (smoke/README.md). It builds the image from this checkout, starts
private PostgreSQL and Redis containers, a real AWID registry with its CoreDNS
zone, and a TLS proxy that forwards as Render is believed to (docs/HOSTED.md,
section 5). Chromium, with a WebAuthn virtual authenticator, plays the person;
the harness plays the issuer and the requester over the signed API. Every
screen the person sees is kept as a picture. Everything the run starts it
removes, and the teardown record says so.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import traceback
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import httpx
import uvicorn
import yaml
from awid.db_config import build_database_config
from awid.did import (
    did_from_public_key,
    generate_keypair,
    stable_id_from_did_key,
)
from awid.id_certificates import id_certificate_id
from awid.registry import RegistryClient
from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app as create_registry
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.x509.oid import NameOID
from nacl.signing import SigningKey
from pgdbm import AsyncDatabaseManager
from playwright.async_api import async_playwright
from redis.asyncio import Redis

from approval_service.answers import assemble_receipt, read_answer
from approval_service.canonical import canonical
from approval_service.definitions import definition_ref
from approval_service.encoding import decode, encode
from approval_service.metadata_cache import default_manifest
from approval_service.registration import check_registration
from approval_service.seams import commitment, http_authorization
from approval_service.trust import read_trust
from approval_service.verify import verify_for_effect
from approval_service.wire import SCHEMA, domain
from integration.real_stack import dns_zone
from integration.test_enrollment import confirmation_request, sign_binding
from integration.test_signed_journey import (
    certificate_for,
    commit_identity,
)

IMAGES = {
    "postgres": "postgres:17@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9",
    "redis": "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
    "proxy": "nginx:1.29.3-alpine@sha256:b3c656d55d7ad751196f21b7fd2e8d4da9cb430e32f646adcf92441b72f82b14",
    "curl": "curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40",
}
# A Cloudflare edge address (cloudflare.com/ips): the proxy appends it as
# Render's balancer appends the edge that connected to it.
EDGE = "173.245.48.7"
RENDER_PORT = "10000"  # Render's default PORT
NONCE_SECRET = b"smoke-enforcer-nonce-key"
TIMEOUT = 60

ARTIFACTS = Path(os.environ.get("AWSIGN_SMOKE_ARTIFACTS", ROOT / "smoke-artifacts"))
RUN = "awsign-smoke-" + uuid4().hex[:8]
owned: list[tuple[str, str]] = []  # (kind, name), removed in reverse order


def log(message):
    line = f"{datetime.now(UTC):%H:%M:%S} {message}"
    print(line, flush=True)
    with (ARTIFACTS / "harness.log").open("a") as out:
        out.write(line + "\n")


def docker(*args, check=True, capture=True):
    result = subprocess.run(
        ["docker", *args],
        check=False,
        capture_output=capture,
        text=True,
        timeout=1800,
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


PROBE = """
import sys, urllib.error, urllib.request
try:
    print(urllib.request.urlopen(sys.argv[1], timeout=4).status)
except urllib.error.HTTPError as error:
    print(error.code)
"""


def local_status(container, path):
    """An HTTP status read inside a service container, without its proxy."""
    return docker(
        "exec",
        container,
        "python",
        "-c",
        PROBE,
        f"http://127.0.0.1:{RENDER_PORT}{path}",
        check=False,
    )


def start_line(container):
    """The start script's one line: what the platform gave it, what it did."""
    lines = docker("logs", container).splitlines()
    return next(line for line in lines if line.startswith("awsign-start: "))


def own(kind, name):
    owned.append((kind, name))
    return name


def free_port():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return reservation.getsockname()[1]


def published(container, port):
    return int(
        docker("port", container, f"{port}/tcp").splitlines()[0].rsplit(":", 1)[1]
    )


def network(name, subnet):
    docker("network", "create", "--subnet", subnet, name)
    own("network", name)
    return docker(
        "network", "inspect", name, "--format", "{{(index .IPAM.Config 0).Gateway}}"
    )


async def wait_for(check, what):
    async with asyncio.timeout(TIMEOUT):
        while True:
            try:
                if await check():
                    return
            except (OSError, httpx.HTTPError):
                pass
            await asyncio.sleep(0.5)
    raise AssertionError(f"{what} did not become ready")


def tls_material(directory):
    """A private CA and a localhost leaf, so Chromium sees a valid certificate."""
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "awsign smoke CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now.replace(year=now.year + 1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now.replace(year=now.year + 1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    directory.mkdir(mode=0o755)
    (directory / "cert.pem").write_bytes(
        leaf.public_bytes(serialization.Encoding.PEM)
        + ca.public_bytes(serialization.Encoding.PEM)
    )
    (directory / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (directory / "key.pem").chmod(0o644)  # nginx reads it as its own user
    spki = base64.b64encode(
        hashlib.sha256(
            leaf.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).digest()
    ).decode()
    return ca.public_bytes(serialization.Encoding.PEM).decode(), spki


NGINX = """events {}
http {
  access_log off;
  server {
    listen 8443 ssl;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    resolver 127.0.0.11 valid=5s;
    location / {
      set $upstream http://awsign:%s;
      proxy_pass $upstream;
      proxy_set_header Host $http_host;
      proxy_set_header X-Forwarded-Proto https;
      # The caller's own chain, then the caller as Cloudflare appends it,
      # then the edge as Render's balancer appends it.
      proxy_set_header X-Forwarded-For "$proxy_add_x_forwarded_for, %s";
    }
  }
}
"""


def descriptor_settings(origin, rp_id, registry_url):
    """render.yaml's environment, with only the deployment's own values filled in."""
    service = yaml.safe_load((ROOT / "render.yaml").read_text())["services"][0]
    env = {item["key"]: item["value"] for item in service["envVars"]}
    assert env["AWSIGN_ORIGIN"] == "https://<awsign-host>", env["AWSIGN_ORIGIN"]
    assert env["AWSIGN_RP_ID"] == "<awsign-host>", env["AWSIGN_RP_ID"]
    assert env["AWID_REGISTRY_URL"] == "https://api.awdid.org"
    env["AWSIGN_ORIGIN"] = origin
    env["AWSIGN_RP_ID"] = rp_id
    env["AWID_REGISTRY_URL"] = registry_url  # the private registry, never production
    return env, service


@asynccontextmanager
async def registry(bind, dsn, redis_url, controllers, directory):
    """A real AWID registry, reachable by the awsign container at the gateway."""
    pool = await AsyncDatabaseManager.create_shared_pool(
        build_database_config(
            connection_string=dsn, min_connections=1, max_connections=5
        )
    )
    infra = AwidDatabaseInfra(schema="awid_smoke")
    redis = Redis.from_url(redis_url, decode_responses=True)
    sock = socket.socket()
    sock.bind((bind, 0))
    sock.listen()
    origin = f"http://{bind}:{sock.getsockname()[1]}"
    await infra.initialize(shared_pool=pool)
    app = create_registry(db_infra=infra, redis=redis)
    app.state.awid_public_origins = (origin,)
    server = uvicorn.Server(
        uvicorn.Config(app, log_level="warning", access_log=False, lifespan="on")
    )
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        async with dns_zone(directory / "dns", controllers):
            await wait_for(lambda: asyncio.sleep(0, server.started), "registry")
            client = RegistryClient(registry_url=origin)
            for name, (private, public) in controllers.items():
                await client.register_namespace(
                    name, did_from_public_key(public), private
                )
            yield origin, client
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, 10)
        await redis.aclose()
        await infra.close()
        await pool.close()


class Signed:
    """The signed requester API, as an issuer or requester calls it."""

    def __init__(self, client, origin):
        self.client, self.origin = client, origin

    async def __call__(self, purpose, body, seed, descriptor, *, status=200):
        raw = canonical(body)
        auth = http_authorization(
            raw,
            seed=seed,
            requester=descriptor,
            origin=self.origin,
            purpose=purpose,
            issued_at=int(time.time()),
        )
        response = await self.client.post(
            SCHEMA["x-http"]["routes"][purpose],
            content=raw,
            headers={"Authorization": auth, "Content-Type": "application/json"},
        )
        assert response.status_code == status, (purpose, response.text)
        return response.json()


def intent_for(certificate, identity_key, seed, origin, rp_id):
    org = certificate["certificate"]["domain"]
    body = {
        "version": 1,
        "purpose": "enroll_person",
        "organisation": org,
        "person": certificate["certificate"]["id"],
        "pending_certificate": certificate,
        "identity_key": identity_key,
        "requester": {
            "kind": "namespace_controller",
            "namespace": org,
            "key": certificate["certificate"]["issuer_key"],
        },
        "origin": origin,
        "rp_id": rp_id,
        "challenge": encode(secrets.token_bytes(32)),
        "not_before": int(time.time()) - 1,
        "deadline": int(time.time()) + 900,
    }
    signature = SigningKey(seed).sign(domain("enrollment_intent") + canonical(body))
    return {"intent": body, "signature": encode(signature.signature)}


# The widths every state is pictured at: a phone and a desk.
WIDTHS = (390, 1280)


class Screens:
    def __init__(self, page):
        self.page, self.n = page, 0

    async def keep(self, name):
        """One full-page shot of the state at a phone's width and one at a desk's, then the size it had."""
        self.n += 1
        size = self.page.viewport_size
        for width in WIDTHS:
            await self.page.set_viewport_size(
                {"width": width, "height": size["height"]}
            )
            path = ARTIFACTS / "screens" / f"{self.n:02d}-{name}-{width}.png"
            await self.page.screenshot(path=str(path), full_page=True)
        await self.page.set_viewport_size(size)
        status = await self.page.locator("#status").text_content()
        log(f"screen {self.n:02d}-{name}: status {status!r}")
        return status


async def status_after(page, button):
    before = await page.locator("#status").text_content()
    await page.locator(button).click()
    async with asyncio.timeout(TIMEOUT):
        while (await page.locator("#status").text_content()) == before:
            await asyncio.sleep(0.2)


async def failure_after(page, button=None):
    """A refusal is shown in #failure, its code under Technical details; the code is returned."""
    if button is not None:
        await page.locator(button).click()
    await page.locator("#failure").wait_for(timeout=TIMEOUT * 1000)
    return await page.locator("#failure code").text_content()


async def journey(stack: AsyncExitStack):
    work = ARTIFACTS / "work"
    work.mkdir(parents=True)
    (ARTIFACTS / "screens").mkdir()
    commit = (
        await asyncio.to_thread(
            subprocess.check_output, ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        )
    ).strip()
    log(f"run {RUN} at {commit}")

    # The image, built here from this checkout, never pushed.
    image = own("image", f"{RUN}:{commit[:12]}")
    docker(
        "build",
        "--build-arg",
        f"SOURCE_COMMIT={commit}",
        "-t",
        image,
        str(ROOT),
        capture=False,
    )
    assert (
        docker(
            "image",
            "inspect",
            image,
            "--format",
            '{{index .Config.Labels "org.opencontainers.image.revision"}}',
        )
        == commit
    )

    # Two networks, as on Render: callers reach the proxy on one; the proxy
    # reaches the service on a 10.x network, inside AWSIGN_TRUSTED_PROXY_IPS.
    octet = secrets.randbelow(200) + 20
    callers = network(f"{RUN}-callers", f"192.168.{octet}.0/24")
    internal_gateway = network(
        f"{RUN}-internal", f"10.{octet}.{secrets.randbelow(250)}.0/24"
    )
    log(f"callers gateway {callers}, internal gateway {internal_gateway}")

    for name, ref in (("postgres", IMAGES["postgres"]), ("redis", IMAGES["redis"])):
        extra = (
            [
                "-e",
                "POSTGRES_USER=smoke",
                "-e",
                "POSTGRES_PASSWORD=smoke",
                "-e",
                "POSTGRES_DB=smoke",
            ]
            if name == "postgres"
            else []
        )
        docker(
            "run",
            "-d",
            "--name",
            own("container", f"{RUN}-{name}"),
            "--network",
            f"{RUN}-internal",
            "--network-alias",
            name,
            "-p",
            "127.0.0.1::" + ("5432" if name == "postgres" else "6379"),
            *extra,
            ref,
        )
    pg_port = published(f"{RUN}-postgres", 5432)
    redis_port = published(f"{RUN}-redis", 6379)
    dsn = f"postgresql://smoke:smoke@127.0.0.1:{pg_port}/smoke"

    async def postgres_ready():
        probe = await asyncio.create_subprocess_exec(
            "docker",
            "exec",
            f"{RUN}-postgres",
            "pg_isready",
            "-U",
            "smoke",
            "-d",
            "smoke",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        return await probe.wait() == 0

    await wait_for(postgres_ready, "postgres")

    # Organisation, its controller, and the person who will approve.
    root_seed, root_public = generate_keypair()
    organisation = "smoke-" + uuid4().hex[:10] + ".example.test"
    person_seed, person_public = generate_keypair()
    person_key = did_from_public_key(person_public)
    person = stable_id_from_did_key(person_key)
    certificate = certificate_for(person, organisation, root_seed)

    origin_port = free_port()
    origin = f"https://localhost:{origin_port}"
    rp_id = "localhost"
    registry_origin, registry_client = await stack.enter_async_context(
        registry(
            internal_gateway,
            dsn,
            f"redis://127.0.0.1:{redis_port}/0",
            {organisation: (root_seed, root_public)},
            work,
        )
    )
    env, service = descriptor_settings(origin, rp_id, registry_origin)
    (ARTIFACTS / "settings.json").write_text(
        json.dumps(
            {
                "render_yaml": {k: v for k, v in env.items()},
                "health_check_path": service["healthCheckPath"],
            },
            indent=2,
        )
    )

    # The database URL as a secret file; the disk as a volume, as on Render:
    # mounted without the image's directory copied in, so it starts root-owned.
    secrets_dir = work / "secrets"
    secrets_dir.mkdir(mode=0o755)
    url_file = secrets_dir / "awsign-database-url"
    url_file.write_text("postgresql://smoke:smoke@postgres:5432/smoke\n")
    url_file.chmod(0o644)
    disk = own("volume", f"{RUN}-disk")
    docker("volume", "create", disk)
    settings = [arg for key, value in env.items() for arg in ("-e", f"{key}={value}")]
    # The packaged pin's hosts resolve nowhere, so its install fails the same
    # way on every run, whatever day the pin was made: no metadata, as on a
    # first start that cannot reach FIDO.
    artifacts = default_manifest()["artifacts"]
    unreachable = sorted(
        {
            urlsplit(spec["url"]).hostname
            for spec in (artifacts["blob"], artifacts["root"], *artifacts["crls"])
        }
    )
    settings += [
        arg for host in unreachable for arg in ("--add-host", f"{host}:0.0.0.0")
    ]
    docker(
        "run",
        "-d",
        "--name",
        own("container", f"{RUN}-awsign"),
        "--network",
        f"{RUN}-internal",
        "--network-alias",
        "awsign",
        "-e",
        f"PORT={RENDER_PORT}",
        # A platform that starts the image as root may give it root's home.
        "-e",
        "HOME=/root",
        *settings,
        "-v",
        f"{url_file}:/etc/secrets/awsign-database-url:ro",
        "--mount",
        f"type=volume,src={disk},dst={service['disk']['mountPath']},volume-nocopy",
        image,
    )

    tls_dir = work / "tls"
    ca_pem, spki = tls_material(tls_dir)
    (work / "nginx.conf").write_text(NGINX % (RENDER_PORT, EDGE))
    # Published while on the callers' network only, so the published port
    # reaches the proxy from that network; then joined to the service's.
    docker(
        "run",
        "-d",
        "--name",
        own("container", f"{RUN}-proxy"),
        "--network",
        f"{RUN}-callers",
        "-p",
        f"127.0.0.1:{origin_port}:8443",
        "-v",
        f"{work / 'nginx.conf'}:/etc/nginx/nginx.conf:ro",
        "-v",
        f"{tls_dir}:/etc/nginx/tls:ro",
        IMAGES["proxy"],
    )
    docker("network", "connect", f"{RUN}-internal", f"{RUN}-proxy")

    tls_context = __import__("ssl").create_default_context(cadata=ca_pem)
    client = await stack.enter_async_context(
        httpx.AsyncClient(
            base_url=origin, verify=tls_context, trust_env=False, timeout=30
        )
    )

    async def health():
        return (await client.get("/health")).status_code == 200

    await wait_for(health, "awsign behind the proxy")
    health_body = (await client.get("/health")).json()
    enrollment_status = (await client.get("/health/enrollment")).status_code
    log(
        f"/health 200 {json.dumps(health_body)}; /health/enrollment {enrollment_status}"
    )
    (ARTIFACTS / "health.json").write_text(
        json.dumps(
            {"health": health_body, "health_enrollment_status": enrollment_status},
            indent=2,
        )
    )
    # Hardware grading with no installed metadata: attested enrolment paused.
    assert enrollment_status == 503 and health_body["enrollment_ready"] is False
    # The process runs as the service user, which owns the disk and wrote the
    # metadata cache into it at start (the image's packaged pin; the fetch
    # itself fails here, its hosts made unreachable above).
    mount = service["disk"]["mountPath"]
    owners = docker(
        "exec",
        "-u",
        "0",
        f"{RUN}-awsign",
        "stat",
        "-c",
        "%n %u:%g",
        "/proc/1",
        mount,
        f"{mount}/mds",
    )
    log(f"owners: {owners}")
    (ARTIFACTS / "owners.txt").write_text(owners + "\n")
    assert [line.split()[1] for line in owners.splitlines()] == ["10001:10001"] * 3, (
        owners
    )
    # Started as root with root's HOME, the service still runs with its own.
    home = docker(
        "exec",
        "-u",
        "0",
        f"{RUN}-awsign",
        "sh",
        "-c",
        "tr '\\0' '\\n' < /proc/1/environ",
    )
    assert "HOME=/home/awsign" in home.splitlines(), "service HOME is not its own"
    starts = {"root-owned disk, root start": start_line(f"{RUN}-awsign")}
    assert " action=chown" in starts["root-owned disk, root start"], starts

    # The start on the two other disks a platform may hand it (deploy/start.sh):
    # one already writable by the service user; one it cannot write, when the
    # platform starts the image as 10001. Both must serve.
    async def side_case(label, nocopy, user, readonly=False):
        volume = own("volume", f"{RUN}-disk-{label}")
        docker("volume", "create", volume)
        name = own("container", f"{RUN}-awsign-{label}")
        docker(
            "run",
            "-d",
            "--name",
            name,
            "--network",
            f"{RUN}-internal",
            "-e",
            f"PORT={RENDER_PORT}",
            *settings,
            "-v",
            f"{url_file}:/etc/secrets/awsign-database-url:ro",
            "--mount",
            f"type=volume,src={volume},dst={mount}"
            + (",volume-nocopy" if nocopy else "")
            + (",readonly" if readonly else ""),
            *user,
            image,
        )

        async def up():
            return await asyncio.to_thread(local_status, name, "/health") == "200"

        await wait_for(up, f"awsign ({label})")
        return name, await asyncio.to_thread(local_status, name, "/health/enrollment")

    name, enrolment = await side_case("writable", nocopy=False, user=())
    starts["writable disk, root start"] = start_line(name)
    assert " action=none" in starts["writable disk, root start"], starts
    assert enrolment == "503", enrolment
    name, enrolment = await side_case(
        "unwritable", nocopy=True, user=("--user", "10001:10001")
    )
    starts["root-owned disk, start as 10001"] = start_line(name)
    assert " action=unwritable" in starts["root-owned disk, start as 10001"], starts
    assert enrolment == "503", enrolment
    name, enrolment = await side_case("readonly", nocopy=True, user=(), readonly=True)
    starts["read-only disk, root start"] = start_line(name)
    assert " action=unwritable" in starts["read-only disk, root start"], starts
    assert enrolment == "503", enrolment
    log(f"starts: {json.dumps(starts)}")
    (ARTIFACTS / "starts.json").write_text(json.dumps(starts, indent=2))
    signed = Signed(client, origin)
    empty = {"team_certificate": None, "id_chain": []}

    playwright = await stack.enter_async_context(async_playwright())
    browser = await playwright.chromium.launch(
        headless=True, args=[f"--ignore-certificate-errors-spki-list={spki}"]
    )
    stack.push_async_callback(browser.close)
    page = await browser.new_page(viewport={"width": 900, "height": 900})
    screens = Screens(page)
    cdp = await page.context.new_cdp_session(page)
    await cdp.send("WebAuthn.enable")

    async def authenticator():
        found = await cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        return found["authenticatorId"]

    # 1. An enrolment link that names no enrolment.
    # The page opens the link at once, so the refusal comes without a click.
    await page.goto(f"{origin}/enroll#{encode(secrets.token_bytes(16))}")
    await failure_after(page)
    await screens.keep("refused-unknown-enrolment-link")

    intent = intent_for(certificate, person_key, root_seed, origin, rp_id)
    started = await signed(
        "enrollment_start",
        {"version": 1, "intent": intent, "admission": empty},
        root_seed,
        intent["intent"]["requester"],
    )
    read_answer("enrollment_start", started, status=200, intent=intent)
    locator = started["locator"]

    # 2. An attested security key, refused while hardware metadata is not loaded.
    attested = await authenticator()
    await page.goto(f"{origin}/enroll#{locator}")
    await page.locator("#register").wait_for(timeout=TIMEOUT * 1000)
    await screens.keep("enroll-page")
    status = await failure_after(page, "#register")
    await screens.keep("refused-attested-key-without-metadata")
    assert "snapshot_unavailable" in status, status
    await cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": attested})

    # 3. A passkey that returns no attestation, as synced platform passkeys do.
    # The page asks for direct attestation; the virtual device always attests,
    # so the request is passed on with attestation "none", which is what such
    # a passkey answers. Nothing else in the service's answer is changed.
    async def none_attestation(route):
        response = await route.fetch()
        body = await response.json()
        body["public_key"]["attestation"] = "none"
        await route.fulfill(response=response, json=body)

    await page.route("**/browser/enrollment/options", none_attestation)
    await authenticator()
    await page.goto(f"{origin}/enroll#{locator}")
    await status_after(page, "#register")
    await screens.keep("key-registered")
    await page.unroute("**/browser/enrollment/options")

    material = read_answer(
        "enrollment_material",
        await signed(
            "enrollment_material",
            {"version": 1, "intent": intent, "admission": empty},
            root_seed,
            intent["intent"]["requester"],
        ),
        status=200,
        intent=intent,
    )
    assert len(material["registrations"]) == 1, material
    entry = check_registration(
        material["registrations"][0]["registration"],
        expected_challenge=decode(intent["intent"]["challenge"]),
        origin=origin,
        rp_id=rp_id,
        snapshot=None,
        now=datetime.now(UTC),
    ).binding_entry()
    assert entry["grade"] == "passkey_uv", entry
    binding = sign_binding(
        intent, Ed25519PrivateKey.from_private_bytes(root_seed), [entry]
    )
    confirmation = confirmation_request(intent, binding)
    confirm = {
        "version": 1,
        "intent": intent,
        "binding": binding,
        "request_bytes": encode(canonical(confirmation)),
        "admission": empty,
    }
    answer = await signed(
        "enrollment_confirm", confirm, root_seed, intent["intent"]["requester"]
    )
    assert answer["state"] == "pending", answer

    # 4. The person confirms the enrolment the issuer prepared: the same link now opens on it.
    await page.goto(f"{origin}/enroll#{locator}")
    await page.get_by_text("Confirm with your key").wait_for(timeout=TIMEOUT * 1000)
    await screens.keep("confirm-enrolment")
    await status_after(page, "text=Confirm with your key")
    await screens.keep("enrolment-confirmed")
    answer = await signed(
        "enrollment_confirm", confirm, root_seed, intent["intent"]["requester"]
    )
    assert answer["state"] == "approved", answer
    creation = assemble_receipt(
        canonical(confirmation), answer, locator=locator, intent=intent
    )

    # 5. Sign-in before the issuer activates the enrolment.
    await page.goto(origin + "/")
    await screens.keep("sign-in-page")
    await failure_after(page, "#login")
    await screens.keep("refused-sign-in-before-activation")

    await commit_identity(registry_client, certificate, person_seed)
    evidence = {
        "version": 1,
        "kind": "human",
        "organisation": organisation,
        "subject": {
            "id": person,
            "certificate": id_certificate_id(certificate["certificate"]),
            "key": person_key,
        },
        "issuer": binding["binding"]["issuer"],
        "binding_commitment": commitment("binding_commitment", binding),
        "creation": {
            "credential": entry["id"],
            "grade": entry["grade"],
            "receipt_commitment": commitment("receipt_commitment", creation),
        },
    }
    signed_evidence = {
        "evidence": evidence,
        "signature": encode(
            SigningKey(root_seed)
            .sign(domain("identity_evidence") + canonical(evidence))
            .signature
        ),
    }
    answer = await signed(
        "enrollment_activate",
        {
            "version": 1,
            "intent": intent,
            "binding": binding,
            "creation_receipt": creation,
            "evidence": signed_evidence,
            "id_chain": [certificate],
        },
        root_seed,
        intent["intent"]["requester"],
    )
    assert answer["state"] == "active", answer

    # 6. The requester asks the person to approve one act.
    caller = {"kind": "identity", "id": person, "key": person_key}
    admission = {"team_certificate": None, "id_chain": [certificate]}
    _target_seed, target_public = generate_keypair()
    target_key = did_from_public_key(target_public)
    target = stable_id_from_did_key(target_key)
    target_certificate = certificate_for(target, organisation, root_seed)
    request = {
        "version": 1,
        "purpose": "act_approval",
        "organisation": organisation,
        "approver": person,
        "requester": caller,
        "enforcer": {"audience": "https://holder.example.test"},
        "definition": definition_ref("human.add"),
        "act": {
            "operation": "human.add",
            "target": {
                "person": target,
                "certificate": id_certificate_id(target_certificate["certificate"]),
                "identity_key": target_key,
            },
            "expected_revision": 0,
        },
        "not_before": int(time.time()) - 1,
        "deadline": int(time.time()) + 300,
        "nonce": {"kid": "smoke", "value": ""},
    }
    request["nonce"]["value"] = encode(
        hmac.digest(NONCE_SECRET, domain("nonce") + canonical(request), "sha256")
    )
    submit = {
        "version": 1,
        "request_bytes": encode(canonical(request)),
        "admission": admission,
    }
    submitted = await signed("submit", submit, person_seed, caller)

    await page.goto(origin + "/")
    await status_after(page, "#login")
    await page.get_by_role("button", name="Approve").wait_for(timeout=TIMEOUT * 1000)
    # A signed-in person is not offered sign-in again.
    assert await page.locator("#login").is_hidden(), (
        "sign-in button shown when signed in"
    )
    await screens.keep("approval-pending")
    await page.get_by_role("button", name="Approve").click()
    await page.get_by_role("button", name="Approve").wait_for(
        state="detached", timeout=TIMEOUT * 1000
    )
    await screens.keep("approved")

    polled = await signed(
        "poll",
        {**submit, "locator": submitted["locator"], "digest": submitted["digest"]},
        person_seed,
        caller,
    )
    receipt = assemble_receipt(canonical(request), polled, locator=submitted["locator"])
    trust = await read_trust(
        registry_client,
        [certificate],
        person=person,
        identity_key=person_key,
        organisation=organisation,
    )
    checked = verify_for_effect(
        receipt,
        expected_request=request,
        presenter=caller,
        now=int(time.time()),
        trust=trust,
        required_grade="passkey_uv",
        nonce_keys={"smoke": NONCE_SECRET},
    )
    assert checked.person == person and checked.digest == submitted["digest"]
    log(f"approval receipt verified for effect: digest {checked.digest}")

    # 7. Client addresses through the proxy (docs/HOSTED.md, section 5). Last,
    # because it spends this caller's budget for the rest of the minute.
    budget = int(env.get("AWSIGN_REQUESTS_PER_IP_PER_MINUTE", "600"))
    codes = []
    for n in range(budget + 1):
        forged = f"192.0.2.{n % 250 + 1}"
        response = await client.get(
            "/v1/read-back",
            headers={
                "X-Forwarded-For": forged,
                "True-Client-IP": forged,
                "X-Real-IP": forged,
            },
        )
        codes.append(response.status_code)
    networks = json.loads(
        docker(
            "inspect", f"{RUN}-proxy", "--format", "{{json .NetworkSettings.Networks}}"
        )
    )
    proxy_ip = networks[f"{RUN}-callers"]["IPAddress"]
    other = docker(
        "run",
        "--rm",
        "--network",
        f"{RUN}-callers",
        IMAGES["curl"],
        "-sk",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--resolve",
        f"localhost:8443:{proxy_ip}",
        "https://localhost:8443/v1/read-back",
    )
    log(
        f"read-back: first {budget} {sorted(set(codes[:budget]))}, then {codes[budget]}; second caller {other}"
    )
    assert set(codes[:budget]) == {404} and codes[budget] == 429, (
        "forged headers changed the key"
    )
    assert other == "404", "callers share one budget"


def teardown():
    record = []
    for kind, name in reversed(owned):
        command = {
            "container": ["rm", "-f", name],
            "network": ["network", "rm", name],
            "volume": ["volume", "rm", "-f", name],
            "image": ["image", "rm", "-f", name],
        }[kind]
        if kind == "container":
            logs = subprocess.run(
                ["docker", "logs", name], check=False, capture_output=True, text=True
            )
            (ARTIFACTS / f"{name}.log").write_text(logs.stdout + logs.stderr)
        result = subprocess.run(
            ["docker", *command], check=False, capture_output=True, text=True
        )
        record.append(
            {
                "kind": kind,
                "name": name,
                "removed": result.returncode == 0,
                "error": result.stderr.strip() or None,
            }
        )
    (ARTIFACTS / "teardown.json").write_text(json.dumps(record, indent=2))
    return all(item["removed"] for item in record)


async def main():
    ARTIFACTS.mkdir(parents=True, exist_ok=False)
    ok = False
    try:
        async with AsyncExitStack() as stack:
            await journey(stack)
        ok = True
    except BaseException:  # noqa: BLE001 — record every failure, then tear down.
        (ARTIFACTS / "failure.txt").write_text(traceback.format_exc())
        log("FAILED: see failure.txt")
    finally:
        clean = teardown()
        log(f"teardown {'complete' if clean else 'INCOMPLETE'}")
    log("PASS" if ok and clean else "FAIL")
    return 0 if ok and clean else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
