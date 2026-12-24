"""CRLs verified by chain from fixed routes: real HTTPS, real X509 signatures."""

import json
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from test_metadata_cache import manifest
from vendor import NOW, Vendor, metadata_crl, metadata_signer, signed_metadata

from approval_service.metadata import MetadataRefused, load_snapshot
from approval_service.metadata_cache import fetch_and_pin
from approval_service.metadata_update import propose_pin


def audit(cache):
    path = cache / "crl-audit.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def installed(cache):
    return json.loads((cache / "installed-crls.json").read_text())


def test_newer_crl_from_the_route_is_installed_and_audited(transport, tmp_path):
    config = manifest(transport)
    route = config["artifacts"]["crls"][0]["url"]
    cache = tmp_path / "cache"
    transport[1]["/crl"] = metadata_crl(number=1)
    fetch_and_pin(cache, manifest=config, now=NOW)
    newer = metadata_crl(number=2, last_update=NOW - timedelta(hours=1))
    transport[1]["/crl"] = newer
    snapshot = fetch_and_pin(cache, manifest=config, now=NOW)
    assert [c.number for c in snapshot.crls] == [2]
    assert installed(cache)[route]["number"] == 2
    records = audit(cache)
    assert [r["number"] for r in records] == [1, 2]
    assert records[1]["url"] == route
    assert records[1]["issuer"] == "CN=Test metadata root"
    assert set(records[1]) == {
        "installed_at", "url", "sha256", "issuer", "number", "this_update", "next_update"
    }


@pytest.mark.parametrize("fault", ["lower_number", "earlier_this_update", "number_reused"])
def test_crl_never_goes_backwards_and_the_installed_one_stays(
    transport, tmp_path, fault, caplog
):
    config = manifest(transport)
    cache = tmp_path / "cache"
    first = metadata_crl(number=5)
    transport[1]["/crl"] = first
    fetch_and_pin(cache, manifest=config, now=NOW)
    transport[1]["/crl"] = {
        "lower_number": lambda: metadata_crl(number=4),
        "earlier_this_update": lambda: metadata_crl(
            number=6, last_update=NOW - timedelta(days=2)
        ),
        # ECDSA signatures differ per signing: same number, different bytes.
        "number_reused": lambda: metadata_crl(number=5),
    }[fault]()
    snapshot = fetch_and_pin(cache, manifest=config, now=NOW)
    assert [c.number for c in snapshot.crls] == [5]
    assert snapshot.crls[0].sha256 == installed(cache)[config["artifacts"]["crls"][0]["url"]]["sha256"]
    expected = "crl_number_reused" if fault == "number_reused" else "crl_rollback"
    assert any(expected in r.getMessage() and r.levelname == "ERROR" for r in caplog.records)
    assert len(audit(cache)) == 1


def test_unavailable_route_keeps_the_installed_crl_until_its_own_deadline(
    transport, tmp_path
):
    config = manifest(transport)
    cache = tmp_path / "cache"
    transport[1]["/crl"] = metadata_crl(number=1)
    fetch_and_pin(cache, manifest=config, now=NOW)
    transport[1]["/crl"] = (503, {})
    assert fetch_and_pin(cache, manifest=config, now=NOW).crls[0].number == 1
    # Past nextUpdate with no replacement: closed, and not reported as revoked.
    with pytest.raises(MetadataRefused, match="crl_expired"):
        fetch_and_pin(cache, manifest=config, now=NOW + timedelta(days=7))


def test_no_crl_ever_installed_and_route_down_refuses(transport, tmp_path):
    config = manifest(transport)
    transport[1]["/crl"] = (404, {})
    with pytest.raises(MetadataRefused, match="metadata_revocation_unavailable"):
        fetch_and_pin(tmp_path / "cache", manifest=config, now=NOW)


def test_manifest_crl_entries_name_routes_only(transport, tmp_path):
    from approval_service.metadata_cache import CacheRefused

    config = manifest(transport)
    config["artifacts"]["crls"][0]["sha256"] = "0" * 64
    with pytest.raises(CacheRefused, match="manifest_invalid"):
        fetch_and_pin(tmp_path / "cache", manifest=config, now=NOW)


def test_a_new_crl_alone_creates_no_pin_diff(transport, tmp_path):
    current = manifest(transport)
    current.update(
        retrieved_at=NOW.isoformat(),
        next_update="2026-11-16",
        valid_until="2026-11-16T00:00:00Z",
    )
    transport[1]["/crl"] = metadata_crl(number=9)
    assert propose_pin(current, cache_dir=tmp_path / "cache", now=NOW) == current


def _inputs(crl):
    kwargs = signed_metadata([Vendor().entry()])
    kwargs["crls"] = [crl]
    return kwargs


def _idp():
    return x509.IssuingDistributionPoint(
        full_name=[x509.UniformResourceIdentifier("https://localhost/crl")],
        relative_name=None,
        only_contains_user_certs=False,
        only_contains_ca_certs=False,
        only_some_reasons=None,
        indirect_crl=False,
        only_contains_attribute_certs=False,
    )


@pytest.mark.parametrize(
    ("crl", "code"),
    [
        (lambda: metadata_crl(number=None), "crl_extension_missing"),
        (
            lambda: metadata_crl(authority_key=ec.generate_private_key(ec.SECP256R1())),
            "crl_key_identifier",
        ),
        (lambda: metadata_crl(algorithm=hashes.SHA224()), "crl_signature_algorithm"),
        (lambda: metadata_crl(extensions=[(_idp(), True)]), "crl_scope_unsupported"),
        (
            lambda: metadata_crl(extensions=[(x509.DeltaCRLIndicator(1), True)]),
            "crl_scope_unsupported",
        ),
        (
            lambda: metadata_crl(
                extensions=[
                    (
                        x509.UnrecognizedExtension(
                            x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"
                        ),
                        True,
                    )
                ]
            ),
            "crl_critical_extension",
        ),
        (
            lambda: metadata_crl(
                revoked=[12345],
                entry_extensions=[
                    (
                        x509.CertificateIssuer([x509.DNSName("other.example")]),
                        True,
                    )
                ],
            ),
            "crl_critical_extension",
        ),
        (
            lambda: metadata_crl(
                last_update=NOW + timedelta(minutes=10),
                next_update=NOW + timedelta(days=7),
            ),
            "crl_not_yet_valid",
        ),
        (
            lambda: metadata_crl(
                last_update=NOW - timedelta(days=8),
                next_update=NOW - timedelta(seconds=1),
            ),
            "crl_expired",
        ),
        (lambda: b"not a CRL", "crl_invalid"),
    ],
)
def test_crl_refusals(crl, code):
    with pytest.raises(MetadataRefused, match=code):
        load_snapshot(**_inputs(crl()))


def test_clock_skew_tolerates_a_just_issued_crl():
    crl = metadata_crl(last_update=NOW + timedelta(minutes=4))
    assert load_snapshot(**_inputs(crl)).crls[0].number == 1


def test_revoked_signer_is_revoked_not_unavailable():
    _root, signer, _key, _root_key = metadata_signer(NOW)
    with pytest.raises(MetadataRefused, match="metadata_signer_revoked"):
        load_snapshot(**_inputs(metadata_crl(revoked=[signer.serial_number])))


def test_every_link_needs_one_crl_of_its_own_issuer():
    crl = metadata_crl()
    with pytest.raises(MetadataRefused, match="crl_issuer_duplicate"):
        load_snapshot(**{**_inputs(crl), "crls": [crl, metadata_crl(number=2)]})
    with pytest.raises(MetadataRefused, match="metadata_revocation_unavailable"):
        load_snapshot(**{**_inputs(crl), "crls": []})
