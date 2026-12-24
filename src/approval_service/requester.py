"""Admission to a pending list, never authority to perform an application act.

The public registry key here is for this admission check ONLY. An enforcer's
membership/role decision uses the team key it has admitted independently.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
from dataclasses import dataclass

from awid.team_certificate import (
    TeamCertificateError,
    check_team_certificate,
    decode_team_certificate,
    verify_team_certificate_signature,
)
from awid.team_ids import parse_team_id
from jsonschema import ValidationError

from .canonical import canonical
from .verify import Refused, check_team_id
from .wire import validate


@dataclass(frozen=True)
class CertificateObservation:
    # These path selectors are set by the trusted reader, not by response JSON.
    team_id: str
    certificate_id: str
    status: dict | None
    acquired_at: int

    @property
    def observed_at(self):
        return self.acquired_at


@dataclass(frozen=True)
class AdmittedRequester:
    descriptor_bytes: bytes
    key: str
    observed_at: int

    @property
    def commitment(self):
        return hashlib.sha256(self.descriptor_bytes).hexdigest()


@dataclass(frozen=True)
class KeyObservation:
    """Fresh public key-mapping/enrollment facts from the configured registry.

    A missing mapping may carry known not-enrolled status for creation checks;
    it never proves possession or admits a pending personal requester.
    """

    person: str
    current_key: str | None
    committed: bool | None
    observed_at: int


def admit_enrollment_target(
    intent, descriptor, *, issuer_key, observation, origin, rp_id, now, purpose
):
    """Issuer-authorized pending enrollment, never admission for an act.

    Both service and holder callers supply their trusted route purpose and
    configured site. The enclosing handler also enforces its row lifetime and
    terminal state; this result cannot be reused as ordinary ID admission.
    """
    from .seams import check_enrollment_intent

    if purpose not in {
        "enrollment_start",
        "enrollment_material",
        "enrollment_confirm",
        "enrollment_activate",
        "holder_binding",
        "holder_finish",
        "holder_activate",
    }:
        raise Refused("enrollment_scope_invalid")
    try:
        validate("enrollment_intent", intent)
        validate("requester", descriptor)
    except (ValueError, TypeError, ValidationError) as exc:
        raise Refused("enrollment_invalid") from exc
    i = intent["intent"]
    expected = {"kind": "identity", "id": i["person"], "key": i["identity_key"]}
    if (
        descriptor != expected
        or i["requester"] != expected
        or i["purpose"] != "enroll_person"
        or "previous_binding_commitment" in i
    ):
        raise Refused("requester_mismatch")
    if not 0 <= now - observation.observed_at <= 60:
        raise Refused("status_unavailable")
    if (
        observation.person != i["person"]
        or observation.current_key != i["identity_key"]
    ):
        raise Refused("requester_mismatch")
    if observation.committed is not False:
        raise Refused("requester_pending_invalid")
    check_enrollment_intent(
        intent,
        issuer_key=issuer_key,
        requester=descriptor,
        origin=origin,
        rp_id=rp_id,
        now=now,
    )
    return AdmittedRequester(
        canonical(descriptor), descriptor["key"], observation.observed_at
    )


def admit_team_member(
    descriptor, *, organisation, certificate_header, observation, now
):
    """A valid global member admitted to this org's team may ask, too."""
    try:
        validate("requester", descriptor)
        if descriptor["kind"] != "team_member":
            raise Refused("requester_kind_invalid")
        if (
            type(now) is not int
            or type(observation.acquired_at) is not int
            or not 0 <= now - observation.acquired_at <= 60
        ):
            raise Refused("requester_status_unavailable")
        team_id = descriptor["team_id"]
        check_team_id(
            team_id,
            organisation,
            noncanonical="requester_namespace_mismatch",
            other_organisation="requester_namespace_mismatch",
        )
        if (observation.team_id, observation.certificate_id) != (
            team_id,
            descriptor["certificate_id"],
        ):
            raise Refused("requester_status_mismatch")
        status = observation.status
        if not isinstance(status, dict) or status.get("team_id") != team_id:
            raise Refused("requester_status_unavailable")
        if (
            status.get("status") != "active"
            or status.get("revoked_at", "missing") is not None
        ):
            raise Refused("requester_certificate_inactive")
        certificate = check_team_certificate(
            certificate_header,
            subject_did_key=descriptor["key"],
            team_did_key=status["team_did_key"],
            revoked_certificate_ids=set(),
            registered_certificate_ids={descriptor["certificate_id"]},
        )
        if certificate["team_id"] != team_id:
            raise Refused("requester_certificate_mismatch")
        return AdmittedRequester(
            canonical(descriptor), descriptor["key"], observation.acquired_at
        )
    except Refused:
        raise
    except (
        ValueError,
        TypeError,
        KeyError,
        ValidationError,
        TeamCertificateError,
    ) as exc:
        raise Refused("requester_certificate_invalid") from exc


def asked_by(request, admission):
    """Who asked, in a person's words: a team member's alias and team, or nothing.

    Read from the team certificate admission verified for this exact request (the
    admission is stored beside it, and the admission cache is keyed on it). Only a
    team member's certificate is verified; any other requester shows nothing.
    """
    descriptor = request["requester"]
    if descriptor["kind"] != "team_member" or admission is None:
        return None
    certificate = decode_team_certificate(admission["team_certificate"])
    if (
        certificate["team_id"],
        certificate["certificate_id"],
        certificate["member_did_key"],
    ) != (descriptor["team_id"], descriptor["certificate_id"], descriptor["key"]):
        raise Refused("requester_certificate_mismatch")
    _domain, name = parse_team_id(descriptor["team_id"])
    return {"alias": certificate["alias"], "team": name}


def prepare_team_member(descriptor, *, organisation, certificate_header, team_key=None):
    """Validate selectors before discovery; use an already-known key locally.

    A certificate carries no team key. First use needs one guarded public read;
    a cached key can reject a bad signature before any further registry work.
    This preflight never establishes membership or effect authority.
    """
    try:
        validate("requester", descriptor)
        if descriptor["kind"] != "team_member":
            raise Refused("requester_kind_invalid")
        domain, name = check_team_id(
            descriptor["team_id"],
            organisation,
            noncanonical="requester_namespace_mismatch",
            other_organisation="requester_namespace_mismatch",
        )
        certificate = decode_team_certificate(certificate_header)
        if type(certificate.get("version")) is not int or certificate["version"] != 1:
            raise Refused("requester_certificate_invalid")
        for field in (
            "certificate_id",
            "team_id",
            "member_did_key",
            "alias",
            "signature",
        ):
            if (
                not isinstance(certificate.get(field), str)
                or not certificate[field].strip()
            ):
                raise Refused("requester_certificate_invalid")
        if (
            certificate["team_id"],
            certificate["certificate_id"],
            certificate["member_did_key"],
        ) != (descriptor["team_id"], descriptor["certificate_id"], descriptor["key"]):
            raise Refused("requester_certificate_mismatch")
        signature = certificate["signature"]
        raw = base64.b64decode(signature + "=" * (-len(signature) % 4), validate=True)
        if len(raw) != 64 or base64.b64encode(raw).decode().rstrip("=") != signature:
            raise Refused("requester_certificate_invalid")
        if team_key is not None:
            verify_team_certificate_signature(certificate, team_key)
        return domain, name
    except Refused:
        raise
    except (
        ValueError,
        TypeError,
        KeyError,
        binascii.Error,
        ValidationError,
        TeamCertificateError,
    ) as exc:
        raise Refused("requester_certificate_invalid") from exc


async def read_team_member(registry, descriptor, *, organisation, certificate_header):
    """One public exact status read. Requires the post-adcl.2 AWID SDK method.

    No GET team, private team credential, protection field or registry override.
    The service's installed SDK must supply this method. The service reader
    caches its observations (including misses) and the discovered team key.
    """
    try:
        domain, name = prepare_team_member(
            descriptor, organisation=organisation, certificate_header=certificate_header
        )
        # Stamp before the awaited read so its time cannot renew observation age.
        acquired = int(time.time())
        status = await registry.get_team_certificate_status_fresh(
            domain, name, descriptor["certificate_id"]
        )
        observation = CertificateObservation(
            descriptor["team_id"], descriptor["certificate_id"], status, acquired
        )
        return admit_team_member(
            descriptor,
            organisation=organisation,
            certificate_header=certificate_header,
            observation=observation,
            now=int(time.time()),
        )
    except (ValidationError, ValueError, KeyError, TypeError) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused("requester_invalid") from exc
