"""Process entry point. Database migration is an explicit operator command."""

import argparse
import asyncio
import logging
import os
import time
from dataclasses import dataclass, replace
from pathlib import Path

logger = logging.getLogger(__name__)

import uvicorn
from awid.registry import RegistryClient

from .grading import EnrollmentGrading
from .http import REQUESTS_PER_IP, create_app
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


@dataclass(frozen=True)
class Settings:
    """Every AWSIGN_ value (and AWID_REGISTRY_URL), read once, with its default.

    migrate reads only the database's; the rest are serve's, None otherwise.
    """

    database_url: str
    database_schema: str
    database_pool_max: int
    origin: str | None = None
    rp_id: str | None = None
    grading: str | None = None
    mds_manifest: str | None = None
    mds_cache: Path | None = None
    registry_url: str | None = None
    requests_per_ip: int | None = None
    trusted_proxy_ips: str | None = None

    @classmethod
    def read(cls, *, serving):
        env = os.environ.get
        database = cls(
            database_url=setting("AWSIGN_DATABASE_URL"),
            database_schema=env("AWSIGN_DATABASE_SCHEMA", "awsign"),
            database_pool_max=int(env("AWSIGN_DATABASE_POOL_MAX", "10")),
        )
        if not serving:
            return database
        return replace(
            database,
            # The address is decided once: it is written into every enrolment.
            origin=setting("AWSIGN_ORIGIN"),
            rp_id=setting("AWSIGN_RP_ID"),
            grading=env("AWSIGN_GRADING", "hardware"),
            mds_manifest=env("AWSIGN_MDS_MANIFEST"),
            mds_cache=Path(
                env("AWSIGN_MDS_CACHE", str(Path.home() / ".cache/awsign/mds"))
            ),
            registry_url=env("AWID_REGISTRY_URL", "https://api.awid.ai"),
            requests_per_ip=int(
                env("AWSIGN_REQUESTS_PER_IP_PER_MINUTE", str(REQUESTS_PER_IP))
            ),
            trusted_proxy_ips=env("AWSIGN_TRUSTED_PROXY_IPS", "127.0.0.1,::1"),
        )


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
    settings = Settings.read(serving=args.command == "serve")
    store = Store(
        settings.database_url,
        schema=settings.database_schema,
        min_connections=1,
        max_connections=settings.database_pool_max,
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
            mode=settings.grading,
            manifest_path=settings.mds_manifest,
            cache_dir=settings.mds_cache,
        )
        registry = RegistryClient(registry_url=settings.registry_url)
        if not callable(getattr(registry, "get_team_certificate_status_fresh", None)):
            raise TypeError(
                "This AWID SDK lacks the public exact-certificate status reader; install the post-adcl.2 AWID release"
            )
        app = create_app(
            store,
            public=PublicReader(registry),
            origin=settings.origin,
            rp_id=settings.rp_id,
            grading=grading,
            requests_per_ip=settings.requests_per_ip,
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
                    trusted_proxy_ips=settings.trusted_proxy_ips,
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
