"""Fetch, pin and verify metadata into private storage OUTSIDE the repository.

The hosted process uses this same loader before installing its Snapshot. Its
manifest is trusted operator configuration, never an HTTP request parameter.
No FIDO blob is distributed with the code. Expired inputs fail, never downgrade.

The blob and root are pinned by digest. CRLs are named only by their fixed
routes: each load fetches them, verifies each under the pinned chain, and
installs one only if its CRL number and thisUpdate do not go back. When a
route is unavailable or its CRL is refused, the installed CRL stays in use
until its own nextUpdate. Every installed CRL is appended to crl-audit.jsonl.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import logging
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .metadata import (
    MetadataRefused,
    crl_facts,
    load_snapshot,
    metadata_health,
    verify_chain,
)

logger = logging.getLogger(__name__)


class CacheRefused(ValueError):
    pass


def default_manifest():
    return json.loads(
        files("approval_service").joinpath("data/mds-pin-v1.json").read_text()
    )


def _cache(path):
    path = Path(path)
    if path.is_symlink():
        raise CacheRefused("cache_symlink")
    resolved = path.resolve()
    source = Path(__file__).resolve().parents[2]
    if resolved.is_relative_to(source):
        raise CacheRefused("cache_must_be_outside_repository")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
        raise CacheRefused("cache_permissions")
    return resolved


@contextmanager
def _lock(cache):
    fd = os.open(cache / "metadata.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _atomic(path, raw):
    fd, name = tempfile.mkstemp(prefix=".metadata-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as inp:
        if not stat.S_ISREG(os.fstat(inp.fileno()).st_mode):
            raise CacheRefused("cache_file_type")
        raw = inp.read(limit + 1)
    if len(raw) > limit:
        raise CacheRefused("artifact_too_large")
    return raw


def _download(client, spec):
    """Bounded HTTPS fetch from trusted operator URLs; not yet a trusted artifact."""
    limit = spec["max_bytes"]
    if type(limit) is not int or not 1 <= limit <= 33554432:
        raise CacheRefused("artifact_pin_invalid")
    uri = urlsplit(spec["url"])
    if (
        uri.scheme != "https"
        or not uri.hostname
        or uri.username
        or uri.password
        or uri.fragment
    ):
        raise CacheRefused("artifact_url_invalid")
    chunks = []
    size = 0
    with client.stream("GET", spec["url"]) as response:
        response.raise_for_status()
        for chunk in response.iter_bytes(65536):
            size += len(chunk)
            if size > limit:
                raise CacheRefused("artifact_too_large")
            chunks.append(chunk)
    return b"".join(chunks)


def _artifact(client, cache, spec):
    digest = spec["sha256"]
    limit = spec["max_bytes"]
    if (
        not isinstance(digest, str)
        or not re.fullmatch("[0-9a-f]{64}", digest)
        or type(limit) is not int
        or not 1 <= limit <= 33554432
    ):
        raise CacheRefused("artifact_pin_invalid")
    target = cache / (digest + ".artifact")
    if target.exists():
        raw = _read(target, limit)
    else:
        raw = _download(client, spec)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise CacheRefused("artifact_pin_mismatch")
        _atomic(target, raw)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise CacheRefused("artifact_pin_mismatch")
    return raw


def _crl_specs(artifacts):
    crls = artifacts["crls"]
    if not isinstance(crls, list) or not 1 <= len(crls) <= 4:
        raise CacheRefused("manifest_invalid")
    for spec in crls:
        if not isinstance(spec, dict) or set(spec) != {"url", "max_bytes"}:
            raise CacheRefused("manifest_invalid")
    if len({spec["url"] for spec in crls}) != len(crls):
        raise CacheRefused("manifest_invalid")
    return crls


def _installed_crls(cache):
    path = cache / "installed-crls.json"
    state = json.loads(_read(path, 65536)) if path.exists() else {}
    if not isinstance(state, dict) or not all(
        isinstance(v, dict)
        and set(v) == {"sha256", "number", "this_update"}
        and re.fullmatch("[0-9a-f]{64}", str(v["sha256"]))
        and type(v["number"]) is int
        and isinstance(v["this_update"], str)
        for v in state.values()
    ):
        raise CacheRefused("installed_crls_invalid")
    return state


def _audit(cache, url, fact, now):
    record = {
        "installed_at": now.isoformat(),
        "url": url,
        "sha256": fact.sha256,
        "issuer": fact.issuer,
        "number": fact.number,
        "this_update": fact.this_update.isoformat(),
        "next_update": fact.next_update.isoformat(),
    }
    fd = os.open(
        cache / "crl-audit.jsonl",
        os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(fd, "a") as out:
        out.write(json.dumps(record, sort_keys=True) + "\n")
        out.flush()
        os.fsync(out.fileno())
    logger.info("installed CRL %s", json.dumps(record, sort_keys=True))


def _select_crl(client, cache, spec, installed, chain, now):
    """Return (raw, fact, changed): a fresh verified CRL, else the installed one."""
    try:
        raw = _download(client, spec)
    except (httpx.HTTPError, CacheRefused) as error:
        logger.warning("CRL route unavailable %s (%s)", spec["url"], type(error).__name__)
        raw = None
    if raw is not None:
        try:
            fact = crl_facts(raw, chain, now=now)
            if installed is not None:
                if fact.number < installed["number"] or fact.this_update < (
                    datetime.fromisoformat(installed["this_update"])
                ):
                    raise MetadataRefused("crl_rollback")
                if fact.number == installed["number"] and (
                    fact.sha256 != installed["sha256"]
                ):
                    raise MetadataRefused("crl_number_reused")
            return raw, fact, installed is None or fact.sha256 != installed["sha256"]
        except MetadataRefused as refusal:
            # Not a network failure: the route served a CRL that must not be used.
            logger.error("CRL refused %s (%s)", spec["url"], refusal)
    if installed is None:
        raise MetadataRefused("metadata_revocation_unavailable")
    raw = _read(cache / (installed["sha256"] + ".artifact"), spec["max_bytes"])
    if hashlib.sha256(raw).hexdigest() != installed["sha256"]:
        raise CacheRefused("artifact_pin_mismatch")
    return raw, crl_facts(raw, chain, now=now), False


def fetch_and_pin(cache_dir, *, manifest=None, now=None):
    """Return a fully verified Snapshot, preserving a monotonic installed sequence.

    Runtime uses the host clock. Explicit as-of input is for historical checks;
    callers must never take it from an enrollment request. Disk hits still pass
    hash, chain, CRL, signature and deadline verification before installation.
    """
    manifest = default_manifest() if manifest is None else manifest
    now = datetime.now(UTC) if now is None else now
    cache = _cache(cache_dir)
    if (
        type(manifest.get("version")) is not int
        or manifest["version"] != 1
        or type(manifest.get("minimum_sequence")) is not int
        or manifest["minimum_sequence"] < 0
    ):
        raise CacheRefused("manifest_invalid")
    with _lock(cache):
        sequence_path = cache / "installed-sequence.json"
        installed = (
            json.loads(_read(sequence_path, 1024))
            if sequence_path.exists()
            else {"sequence": 0}
        )
        if (
            set(installed) != {"sequence"}
            or type(installed["sequence"]) is not int
            or installed["sequence"] < 0
        ):
            raise CacheRefused("installed_sequence_invalid")
        artifacts = manifest["artifacts"]
        if set(artifacts) != {"blob", "root", "crls"}:
            raise CacheRefused("manifest_invalid")
        specs = _crl_specs(artifacts)
        crl_state = _installed_crls(cache)
        with httpx.Client(timeout=15, follow_redirects=False) as client:
            blob = _artifact(client, cache, artifacts["blob"])
            root = _artifact(client, cache, artifacts["root"])
            *_, chain = verify_chain(
                blob=blob,
                root_der=root,
                blob_sha256=artifacts["blob"]["sha256"],
                root_sha256=artifacts["root"]["sha256"],
                now=now,
            )
            selected = [
                _select_crl(client, cache, spec, crl_state.get(spec["url"]), chain, now)
                for spec in specs
            ]
        snapshot = load_snapshot(
            blob=blob,
            root_der=root,
            crls=[raw for raw, _fact, _changed in selected],
            blob_sha256=artifacts["blob"]["sha256"],
            root_sha256=artifacts["root"]["sha256"],
            minimum_sequence=max(manifest["minimum_sequence"], installed["sequence"]),
            now=now,
        )
        for spec, (raw, fact, changed) in zip(specs, selected, strict=True):
            if changed:
                _atomic(cache / (fact.sha256 + ".artifact"), raw)
                crl_state[spec["url"]] = {
                    "sha256": fact.sha256,
                    "number": fact.number,
                    "this_update": fact.this_update.isoformat(),
                }
                _audit(cache, spec["url"], fact, now)
        _atomic(
            cache / "installed-crls.json", json.dumps(crl_state, sort_keys=True).encode()
        )
        _atomic(sequence_path, json.dumps({"sequence": snapshot.sequence}).encode())
        return snapshot


def main():
    parser = argparse.ArgumentParser(
        description="Fetch and verify pinned FIDO metadata outside the repository"
    )
    parser.add_argument("--cache-dir", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 2 inside the warning window (seven days for the blob and "
        "certificates, three days for a CRL)",
    )
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text()) if args.manifest else None
    snapshot = fetch_and_pin(args.cache_dir, manifest=manifest)
    report = metadata_health(snapshot, now=datetime.now(UTC))
    print(json.dumps(report))
    if args.check and report["warning"] is not None:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
