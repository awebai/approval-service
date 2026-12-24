"""Held owner-act and apps.govern approval requests against their definitions.

Each owner-act case starts from an aweb `aweb.owner-act/1` vector case (aweb
docs/vectors/owner-act-v1.json, passed as the one argument) and carries its
exact signing bytes, so `signing_sha256` and the facts are those of a real
owner act. Expected results are written by hand here, never by calling the
checker. Refuse to overwrite the corpus.

    uv run python scripts/create_owner_act_definition_vectors.py PATH/owner-act-v1.json
"""

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from approval_service.definitions import definition_ref

root = Path(__file__).resolve().parents[1]
path = root / "vectors/owner-act-definitions-v1.json"
if path.exists():
    raise SystemExit("refuse to overwrite owner-act definition corpus")
source = json.loads(Path(sys.argv[1]).read_text())
owner_acts = {c["name"]: c for c in source["positive_cases"]}

ORGANISATION = "example.com"
PERSON = "did:aw:2Zf4Lq8m3VYb9nKc5RjTs7Hd"
REQUESTER = {
    "kind": "identity",
    "id": PERSON,
    "key": "did:key:z6MktFovzcapNZyZBWzFJpCXf26B8XLKdXtwfwnXXFebPgzM",
}


def request(definition, operation, target):
    return {
        "version": 1,
        "purpose": "act_approval",
        "organisation": ORGANISATION,
        "approver": PERSON,
        "requester": REQUESTER,
        "enforcer": {"audience": "https://app.aweb.example"},
        "definition": definition_ref(definition),
        "act": {"operation": operation, "target": target, "expected_revision": 3},
        "not_before": 1792497600,
        "deadline": 1792497900,
        "nonce": {"kid": "k1", "value": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
    }


def owner_target(name, facts):
    act = owner_acts[name]
    raw = base64.urlsafe_b64decode(act["signing_bytes_b64url"] + "==")
    subject = act["act"]["subject"]
    return {
        "team_id": act["act"]["team_id"],
        "act": act["act"]["act"],
        "aud": act["act"]["aud"],
        "signing_sha256": hashlib.sha256(raw).hexdigest(),
        "app_id": subject["app_id"],
        "origin": subject.get("origin", act["act"]["aud"]),
        "facts": facts,
    }, act["signing_bytes_b64url"]


def hook_facts(name, *, digest):
    subject = owner_acts[name]["act"]["subject"]
    keys = ["binding_id", "hook", "kind", "catalog_id", "catalog_version"]
    facts = {k: subject[k] for k in keys}
    if digest:
        facts["digest"] = subject["digest"]
    return facts


def designate_facts(name, **extra):
    subject = owner_acts[name]["act"]["subject"]
    fingerprint = subject["credential_sha256"][:16]
    return {
        "role": subject["role"],
        "label": {"secrets.owner": "Secrets owner", "logs.reader": "Logs reader"}[
            subject["role"]
        ],
        "principal_address": "example.com/ana",
        "principal_kind": "human",
        "credential_kind": "passkey",
        "credential_fingerprint": " ".join(
            fingerprint[i : i + 4] for i in range(0, 16, 4)
        ),
        **extra,
    }


cases = []


def owner_case(case_id, name, facts, display):
    target, raw = owner_target(name, facts)
    cases.append(
        {
            "id": case_id,
            "owner_act_case": name,
            "owner_act_signing_bytes_b64url": raw,
            "request": request("owner_act.sign", "owner_act.sign", target),
            "accept": True,
            "display": display,
        }
    )


owner_case(
    "activate-registration",
    "activate_registration",
    hook_facts("activate_registration", digest=True),
    {
        "heading": "Send logs.example.com the record of every use of a secret in demo?",
        "consequence": "demo at example.com will start sending logs.example.com the record of every use of a secret, from now on. You can stop it later.",
        "action": "Start sending",
    },
)
owner_case(
    "revoke-registration",
    "revoke_registration",
    hook_facts("revoke_registration", digest=False),
    {
        "heading": "Stop sending logs.example.com the record of every use of a secret in demo?",
        "consequence": "logs.example.com will no longer receive the record of every use of a secret in demo at example.com. Parts of the app may stop working for this team until you turn it on again. Only you can turn it on again.",
        "action": "Stop sending",
    },
)
owner_case(
    "designate-human-reader",
    "designate_human_reader",
    designate_facts("designate_human_reader"),
    {
        "heading": "Make example.com/ana Logs reader at logs.example.com for demo?",
        "consequence": "example.com/ana will be Logs reader for demo at example.com, using one passkey. This cannot be taken back yet.",
        "action": "Make example.com/ana Logs reader",
        "check_code": {
            "label": "Check code",
            "value": "9ce0 c026 4c91 4601",
            "note": "It must match the code logs.example.com shows. If it does not, cancel.",
        },
    },
)
owner_case(
    "designate-human-owner-with-notice-contact",
    "designate_human_owner_with_notice_contact",
    designate_facts(
        "designate_human_owner_with_notice_contact",
        notice_contact="security@example.com",
        credential_kind="security_key",
    ),
    {
        "heading": "Make example.com/ana Secrets owner at secrets.example.com for demo?",
        "consequence": "example.com/ana will be Secrets owner for demo at example.com, using one security key. This cannot be taken back yet.",
        "action": "Make example.com/ana Secrets owner",
        "check_code": {
            "label": "Check code",
            "value": "9ce0 c026 4c91 4601",
            "note": "It must match the code secrets.example.com shows. If it does not, cancel.",
        },
    },
)
cases.append(
    {
        "id": "apps-govern-assign",
        "request": request(
            "apps_govern.assign",
            "apps_govern.assign",
            {
                "organisation": ORGANISATION,
                "holder_did_aw": "did:aw:3Ag5Mr9n4WZc1oLd6SkUt8Je",
                "holder_address": "example.com/ben",
            },
        ),
        "accept": True,
        "display": {
            "heading": "Let example.com/ben approve what apps may do in example.com?",
            "consequence": "example.com/ben will approve what apps may do in every team of example.com. You will no longer be able to. example.com/ben can hand this on to someone else.",
            "action": "Hand it to example.com/ben",
        },
    }
)


def refused(case_id, base_id, change, code="definition_invalid"):
    base = next(c for c in cases if c["id"] == base_id)
    r = copy.deepcopy(base["request"])
    change(r)
    cases.append({"id": case_id, "request": r, "accept": False, "expected_error": code})


def target(r):
    return r["act"]["target"]


refused(
    "revoke-carries-digest",
    "revoke-registration",
    lambda r: target(r)["facts"].update(digest="sha256:" + "0" * 64),
)
refused(
    "activate-without-digest",
    "activate-registration",
    lambda r: target(r)["facts"].pop("digest"),
)
refused(
    "act-not-in-this-version",
    "revoke-registration",
    lambda r: target(r).update(act="hook-binding.activate-set"),
)
refused(
    "designate-names-an-agent",
    "designate-human-reader",
    lambda r: target(r)["facts"].update(principal_kind="agent"),
)
refused(
    "designate-with-revoke-facts",
    "designate-human-reader",
    lambda r: target(r).update(
        facts=next(c for c in cases if c["id"] == "revoke-registration")["request"][
            "act"
        ]["target"]["facts"]
    ),
)
refused(
    "free-form-target-member",
    "activate-registration",
    lambda r: target(r).update(note="please approve"),
)
refused(
    "free-form-fact",
    "designate-human-reader",
    lambda r: target(r)["facts"].update(note="please approve"),
)
refused(
    "uppercase-signing-hash",
    "activate-registration",
    lambda r: target(r).update(signing_sha256=target(r)["signing_sha256"].upper()),
)
refused(
    "noncanonical-team-id",
    "activate-registration",
    lambda r: target(r).update(team_id="Demo:example.com"),
)
refused(
    "insecure-audience",
    "activate-registration",
    lambda r: target(r).update(aud="http://aweb.example.com"),
)
refused(
    "fingerprint-not-grouped",
    "designate-human-reader",
    lambda r: target(r)["facts"].update(credential_fingerprint="9ce0c0264c914601"),
)
refused(
    "missing-expected-revision",
    "activate-registration",
    lambda r: r["act"].pop("expected_revision"),
)
refused(
    "operation-is-the-action-name",
    "activate-registration",
    lambda r: r["act"].update(operation="team.owner_act.sign"),
)
refused(
    "holder-is-a-did-key",
    "apps-govern-assign",
    lambda r: target(r).update(holder_did_aw=REQUESTER["key"]),
)
refused(
    "team-of-another-organisation",
    "activate-registration",
    lambda r: target(r).update(team_id="backend:other.example"),
    "team_organisation_mismatch",
)
refused(
    "assignment-names-another-organisation",
    "apps-govern-assign",
    lambda r: target(r).update(organisation="other.example"),
    "target_organisation_mismatch",
)
refused(
    "definition-hash-mismatch",
    "activate-registration",
    lambda r: r["definition"].update(sha256="0" * 64),
    "definition_mismatch",
)

path.write_text(
    json.dumps(
        {
            "source": "aweb docs/vectors/owner-act-v1.json at 63c8ea96",
            "cases": cases,
        },
        indent=2,
        ensure_ascii=False,
    )
    + "\n"
)
