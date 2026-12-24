"""Offline, pinned FIDO MDS input. No network call occurs during enrollment."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.resources import files

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtensionOID, SignatureAlgorithmOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

POLICY = json.loads(
    files("approval_service").joinpath("data/mds-policy-v1.json").read_text()
)


METADATA_WARNING_SECONDS = 7 * 86400
# CRLs are fetched from their fixed routes by the process itself; warn when a
# revocation input has three days left without a successful refresh, the same
# 72 hours at which scripts/enrollment_alarm.sh alarms.
REVOCATION_WARNING_SECONDS = 3 * 86400
CRL_CLOCK_SKEW = timedelta(minutes=5)
CRL_SIGNATURE_ALGORITHMS = frozenset(
    {
        SignatureAlgorithmOID.RSA_WITH_SHA256,
        SignatureAlgorithmOID.RSA_WITH_SHA384,
        SignatureAlgorithmOID.RSA_WITH_SHA512,
        SignatureAlgorithmOID.ECDSA_WITH_SHA256,
        SignatureAlgorithmOID.ECDSA_WITH_SHA384,
        SignatureAlgorithmOID.ECDSA_WITH_SHA512,
    }
)
# The only CRL extensions this verifier understands; any other critical one
# refuses the CRL. Delta and issuing-distribution-point CRLs are refused.
CRL_EXTENSIONS = frozenset(
    {ExtensionOID.CRL_NUMBER, ExtensionOID.AUTHORITY_KEY_IDENTIFIER}
)


def metadata_health(snapshot, *, now):
    """One operator warning rule, shared by the service and its monitor CLI."""
    remaining = int((snapshot.valid_until - now).total_seconds())
    warning = (
        "metadata_expired"
        if remaining <= 0
        else "metadata_expiring"
        if (snapshot.pin_until - now).total_seconds() <= METADATA_WARNING_SECONDS
        or (snapshot.revocation_until - now).total_seconds()
        <= REVOCATION_WARNING_SECONDS
        else None
    )
    return {
        "sequence": snapshot.sequence,
        "digest": snapshot.digest,
        "next_update": snapshot.next_update.isoformat(),
        "valid_until": snapshot.valid_until.isoformat(),
        "revocation_until": snapshot.revocation_until.isoformat(),
        "seconds_remaining": remaining,
        "warning": warning,
    }


class MetadataRefused(ValueError):
    pass


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise MetadataRefused("duplicate_metadata_member")
        out[key] = value
    return out


def _json(raw):
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_pairs,
        parse_constant=lambda s: (_ for _ in ()).throw(
            MetadataRefused("invalid_number")
        ),
    )


def _url64(raw):
    value = base64.b64decode(
        raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True
    )
    if base64.urlsafe_b64encode(value).rstrip(b"=") != raw:
        raise MetadataRefused("metadata_encoding")
    return value


def _effective(report, now):
    date = report.get("effectiveDate")
    return not date or datetime.fromisoformat(date).replace(tzinfo=UTC) <= now


def _withdrawal_scope(report):
    scoped = report.get("batchCertificate") or report.get("certificate")
    return base64.b64decode(scoped, validate=True) if scoped else None


@dataclass(frozen=True)
class CrlFacts:
    sha256: str
    issuer: str
    covers: int
    number: int
    this_update: datetime
    next_update: datetime


@dataclass(frozen=True)
class Snapshot:
    digest: str
    sequence: int
    next_update: datetime
    entries: tuple[dict, ...]
    by_aaguid: dict[str, dict]
    valid_until: datetime
    # Blob and certificate deadlines only: what a reviewed pin records.
    pin_until: datetime
    # Earliest nextUpdate of the CRLs this snapshot was checked against.
    revocation_until: datetime
    crls: tuple[CrlFacts, ...] = ()

    def has_effective_withdrawal(self, aaguid, *, now, certificate_hashes):
        """Check explicit withdrawals for an inventoried model and verified chain."""
        if now >= min(self.next_update, self.valid_until):
            raise MetadataRefused("metadata_expired")
        reports = self.by_aaguid.get(aaguid.lower(), {}).get("statusReports", [])
        try:
            for report in reports:
                if report.get("status") not in POLICY["withdrawals"]:
                    continue
                if not _effective(report, now):
                    continue
                scope = _withdrawal_scope(report)
                if scope is None or hashlib.sha256(scope).digest() in certificate_hashes:
                    return True
        except (AttributeError, TypeError, ValueError) as exc:
            raise MetadataRefused("metadata_withdrawal_invalid") from exc
        return False

    def model(self, aaguid, *, now, attestation_chain=(), authenticator_version=None):
        """Return one eligible model, or None (only passkey grade is established)."""
        if now >= min(self.next_update, self.valid_until):
            return None
        entry = self.by_aaguid.get(aaguid.lower())
        if entry is None:
            return None
        statement = entry.get("metadataStatement")
        if not isinstance(statement, dict):
            return None
        certified = False
        for report in entry.get("statusReports", []):
            status = report.get("status")
            try:
                if not _effective(report, now):
                    continue
            except ValueError:
                return None
            if status in POLICY["certifications"]:
                minimum = report.get("authenticatorVersion")
                if minimum is not None:
                    if type(minimum) is not int or authenticator_version is None:
                        return None
                    if authenticator_version < minimum:
                        continue
                certified = True
            elif status in POLICY["withdrawals"]:
                try:
                    scope = _withdrawal_scope(report)
                except ValueError:
                    return None
                if scope is not None:
                    if not attestation_chain:
                        return None
                    if scope not in attestation_chain:
                        continue
                # An incident against N does not establish safety of older
                # firmware. Without a certificate scope this withdraws the model.
                return None
            elif status not in POLICY["other_known"]:
                # Unsupported eligibility information cannot establish this grade.
                return None
        if not certified or not statement.get("attestationRootCertificates"):
            return None
        return entry


def _crl_version_2(crl):
    # tbsCertList is a SEQUENCE whose first element, for v2, is INTEGER 1.
    tbs = crl.tbs_certlist_bytes
    start = 2 if tbs[1] < 0x80 else 2 + (tbs[1] & 0x7F)
    return tbs[0] == 0x30 and tbs[start : start + 3] == b"\x02\x01\x01"


def crl_facts(raw, chain, *, now):
    """Verify one CRL fetched from a fixed route against the verified chain.

    The route is trusted operator input; the bytes are not. Its issuer must be
    a CA on the chain built to the pinned root, by name, key identifier and
    signature. Expiry is its own refusal, never "not revoked".
    """
    try:
        crl = x509.load_der_x509_crl(raw)
        revoked = list(crl)
    except ValueError as exc:
        raise MetadataRefused("crl_invalid") from exc
    if not _crl_version_2(crl):
        raise MetadataRefused("crl_version")
    if crl.signature_algorithm_oid not in CRL_SIGNATURE_ALGORITHMS:
        raise MetadataRefused("crl_signature_algorithm")
    covers = [i for i, ca in enumerate(chain) if i and ca.subject == crl.issuer]
    if len(covers) != 1:
        raise MetadataRefused("crl_issuer_unknown")
    ca = chain[covers[0]]
    try:
        authority = crl.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
        subject = ca.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound as exc:
        raise MetadataRefused("crl_extension_missing") from exc
    if authority is None or authority != subject:
        raise MetadataRefused("crl_key_identifier")
    if not crl.is_signature_valid(ca.public_key()):
        raise MetadataRefused("crl_signature")
    for ext in crl.extensions:
        if isinstance(
            ext.value, (x509.DeltaCRLIndicator, x509.IssuingDistributionPoint)
        ):
            raise MetadataRefused("crl_scope_unsupported")
        if ext.critical and ext.oid not in CRL_EXTENSIONS:
            raise MetadataRefused("crl_critical_extension")
    # A critical entry extension (certificate issuer, for one) is not understood.
    if any(ext.critical for entry in revoked for ext in entry.extensions):
        raise MetadataRefused("crl_critical_extension")
    this_update, next_update = crl.last_update_utc, crl.next_update_utc
    if next_update is None:
        raise MetadataRefused("crl_next_update_missing")
    if this_update > now + CRL_CLOCK_SKEW:
        raise MetadataRefused("crl_not_yet_valid")
    if now >= next_update:
        raise MetadataRefused("crl_expired")
    return CrlFacts(
        hashlib.sha256(raw).hexdigest(),
        crl.issuer.rfc4514_string(),
        covers[0],
        number,
        this_update,
        next_update,
    )


def verify_chain(*, blob, root_der, blob_sha256, root_sha256, now):
    """Check the pins and build the blob signer's chain to the pinned root."""
    try:
        if (
            now.tzinfo is None
            or not isinstance(blob, bytes)
            or len(blob) > 32 * 1024 * 1024
        ):
            raise MetadataRefused("metadata_size_or_clock")
        if (
            hashlib.sha256(blob).hexdigest() != blob_sha256
            or hashlib.sha256(root_der).hexdigest() != root_sha256
        ):
            raise MetadataRefused("metadata_pin_mismatch")
        header64, payload64, signature64 = blob.strip().split(b".")
        header = _json(_url64(header64))
        if header.get("alg") != "RS256" or header.get("x5u") or header.get("crit"):
            raise MetadataRefused("metadata_header_unsupported")
        chain_data = header.get("x5c")
        if not isinstance(chain_data, list) or not 1 <= len(chain_data) <= 6:
            raise MetadataRefused("metadata_chain_missing")
        certificates = [
            x509.load_der_x509_certificate(base64.b64decode(value, validate=True))
            for value in chain_data
        ]
        root = x509.load_der_x509_certificate(root_der)
        chain = (
            PolicyBuilder()
            .store(Store([root]))
            .time(now)
            .max_chain_depth(5)
            .build_server_verifier(x509.DNSName("mds.fidoalliance.org"))
            .verify(certificates[0], certificates[1:])
        )
        return header64, payload64, signature64, chain
    except MetadataRefused:
        raise
    except (ValueError, KeyError, TypeError, UnicodeError, VerificationError) as exc:
        raise MetadataRefused("metadata_invalid") from exc


def load_snapshot(
    *, blob, root_der, crls, blob_sha256, root_sha256, minimum_sequence, now
):
    """Verify supplied public artifacts before allowing any model lookup.

    Every CRL must verify, and every non-root certificate on the path must be
    checked against exactly one CRL of its own issuer.
    """
    header64, payload64, signature64, chain = verify_chain(
        blob=blob,
        root_der=root_der,
        blob_sha256=blob_sha256,
        root_sha256=root_sha256,
        now=now,
    )
    try:
        facts = tuple(crl_facts(raw, chain, now=now) for raw in crls)
        by_issuer = {}
        for fact, raw in zip(facts, crls, strict=True):
            if fact.covers in by_issuer:
                raise MetadataRefused("crl_issuer_duplicate")
            by_issuer[fact.covers] = x509.load_der_x509_crl(raw)
        for index, certificate in enumerate(chain[:-1]):
            crl = by_issuer.get(index + 1)
            if crl is None:
                raise MetadataRefused("metadata_revocation_unavailable")
            if (
                crl.get_revoked_certificate_by_serial_number(certificate.serial_number)
                is not None
            ):
                raise MetadataRefused("metadata_signer_revoked")
        key = chain[0].public_key()
        if not isinstance(key, rsa.RSAPublicKey):
            raise MetadataRefused("metadata_signer_algorithm")
        key.verify(
            _url64(signature64),
            header64 + b"." + payload64,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        body = _json(_url64(payload64))
        sequence = body.get("no")
        if type(sequence) is not int or sequence < minimum_sequence:
            raise MetadataRefused("metadata_rollback")
        next_update = datetime.strptime(body["nextUpdate"], "%Y-%m-%d").replace(
            tzinfo=UTC
        )
        if now >= next_update:
            raise MetadataRefused("metadata_expired")
        entries = body.get("entries")
        if not isinstance(entries, list) or not entries or len(entries) > 10000:
            raise MetadataRefused("metadata_entries_invalid")
        index = {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise MetadataRefused("metadata_entry_invalid")
            aaguid = entry.get("aaguid")
            if aaguid:
                name = aaguid.lower()
                if name in index:
                    raise MetadataRefused("metadata_model_duplicate")
                index[name] = entry
        pin_until = min(next_update, *(c.not_valid_after_utc for c in chain))
        revocation_until = min(fact.next_update for fact in facts)
        return Snapshot(
            blob_sha256,
            sequence,
            next_update,
            tuple(entries),
            index,
            min(pin_until, revocation_until),
            pin_until,
            revocation_until,
            facts,
        )
    except MetadataRefused:
        raise
    except (
        ValueError,
        KeyError,
        TypeError,
        UnicodeError,
        InvalidSignature,
        VerificationError,
    ) as exc:
        raise MetadataRefused("metadata_invalid") from exc
