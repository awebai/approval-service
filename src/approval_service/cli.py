"""Process entry point. Database migration is an explicit operator command."""

import argparse
import asyncio
import logging
import os
import time
from pathlib import Path

logger = logging.getLogger(__name__)

import uvicorn
from awid.registry import RegistryClient

from .grading import EnrollmentGrading
from .http import create_app
from .public import PublicReader
from .store import Store


def setting(name):
    """A required value from NAME, or from the file NAME_FILE names; never both."""
    value, path = os.environ.get(name), os.environ.get(name + "_FILE")
    if value is not None and path is not None:
        raise SystemExit(f"Set {name} or {name}_FILE, not both")
    if path is not None:
        try:
            value = Path(path).read_text().removesuffix("\n")
        except OSError as exc:
            raise SystemExit(f"{name}_FILE cannot be read: {exc.strerror}") from exc
    if not value:
        raise SystemExit(f"{name} is required")
    return value


def server_config(app, *, bind, port, trusted_proxy_ips):
    # The client is the rightmost X-Forwarded-For entry outside the trusted
    # addresses and networks; the peer when it is not itself trusted.
    return uvicorn.Config(
        app,
        host=bind,
        port=port,
        access_log=False,
        log_level="info",
        proxy_headers=True,
        forwarded_allow_ips=trusted_proxy_ips,
    )


async def operate(args):
    if args.command == "serve":
        # The address is decided once: it is written into every enrolment.
        origin = setting("AWSIGN_ORIGIN")
        rp_id = setting("AWSIGN_RP_ID")
    store = Store(
        setting("AWSIGN_DATABASE_URL"),
        schema=os.environ.get("AWSIGN_DATABASE_SCHEMA", "awsign"),
        min_connections=1,
        max_connections=int(os.environ.get("AWSIGN_DATABASE_POOL_MAX", "10")),
    )
    await store.connect()
    try:
        if args.command == "migrate":
            await store.migrate()
            return
        # Refuse startup without the current schema; a server never applies it.
        await store.require_current_schema()
        grading = await asyncio.to_thread(
            EnrollmentGrading.load,
            mode=os.environ.get("AWSIGN_GRADING", "hardware"),
            manifest_path=os.environ.get("AWSIGN_MDS_MANIFEST"),
            cache_dir=Path(
                os.environ.get(
                    "AWSIGN_MDS_CACHE", str(Path.home() / ".cache/awsign/mds")
                )
            ),
        )
        registry = RegistryClient(
            registry_url=os.environ.get("AWID_REGISTRY_URL", "https://api.awid.ai")
        )
        if not callable(getattr(registry, "get_team_certificate_status_fresh", None)):
            raise TypeError(
                "This AWID SDK lacks the public exact-certificate status reader; install the post-adcl.2 AWID release"
            )
        app = create_app(
            store,
            public=PublicReader(registry),
            origin=origin,
            rp_id=rp_id,
            grading=grading,
            requests_per_ip=int(
                os.environ.get("AWSIGN_REQUESTS_PER_IP_PER_MINUTE", "600")
            ),
        )

        async def cleanup():
            while True:
                await asyncio.sleep(30)
                try:
                    now = int(time.time())
                    await store.cleanup(now)
                    await app.state.enrollments.cleanup(now)
                except Exception as error:  # noqa: BLE001 — keep the bounded expiry worker alive, log no parameters.
                    logger.error(
                        "awsign expiry cleanup failed (%s)", type(error).__name__
                    )

        worker = asyncio.create_task(cleanup())
        try:
            await uvicorn.Server(
                server_config(
                    app,
                    bind=args.bind,
                    port=args.port,
                    trusted_proxy_ips=os.environ.get(
                        "AWSIGN_TRUSTED_PROXY_IPS", "127.0.0.1,::1"
                    ),
                )
            ).serve()
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
    finally:
        await store.close()


def main():
    parser = argparse.ArgumentParser(prog="awsign")
    parser.add_argument("command", choices=["migrate", "serve"])
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8030)
    asyncio.run(operate(parser.parse_args()))
