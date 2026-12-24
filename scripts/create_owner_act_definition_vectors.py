"""Held owner-act approval requests against their definitions.

Each owner-act case starts from an aweb `aweb.owner-act/1` vector case (aweb
docs/vectors/owner-act-v1.json, the first argument, and for
`hook-binding.activate-set` docs/vectors/owner-act-set-v1.json, the second)
and carries its exact signing bytes, so `signing_sha256` and the facts are
those of a real owner act. Expected results are written by hand here, never by calling the
checker. Refuse to overwrite the corpus.

    uv run python scripts/create_owner_act_definition_vectors.py \
        PATH/owner-act-v1.json PATH/owner-act-set-v1.json
"""

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from approval_service.canonical import canonical
from approval_service.definitions import definition_ref

root = Path(__file__).resolve().parents[1]
path = root / "vectors/owner-act-definitions-v1.json"
if path.exists():
    raise SystemExit("refuse to overwrite owner-act definition corpus")
source = json.loads(Path(sys.argv[1]).read_text())
owner_acts = {c["name"]: c for c in source["positive_cases"]}
set_source = json.loads(Path(sys.argv[2]).read_text())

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


def set_target(act, raw):
    return {
        "team_id": act["team_id"],
        "act": act["act"],
        "aud": act["aud"],
        "signing_sha256": hashlib.sha256(raw).hexdigest(),
        "facts": act["subject"],
    }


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
    "activate-production",
    "activate_production",
    hook_facts("activate_production", digest=True),
    {
        "heading": "Let secrets.example.com write the record of every use of a secret in demo?",
        "consequence": "secrets.example.com will add the record of every use of a secret to the records of demo at example.com, from now on. Nothing is sent to secrets.example.com. You can stop it later.",
        "action": "Let it write",
    },
)
owner_case(
    "revoke-registration",
    "revoke_registration",
    hook_facts("revoke_registration", digest=False),
    {
        "heading": "Stop sending logs.example.com the record of every use of a secret in demo?",
        "consequence": "logs.example.com will no longer receive the record of every use of a secret in demo at example.com. Parts of the app may stop working for this team. It stays off until it is approved again.",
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

# The set act names no single app: its facts are the subject, verbatim.
SET_DISPLAY = {
    "heading": "Activate these hook bindings in demo?",
    "consequence": "Every pending hook binding of the installations below starts in demo at example.com, all together or none. If any of them has changed since this was asked, none starts.",
    "action": "Activate all",
}
for owner_act in set_source["positive_cases"]:
    raw = owner_act["signing_bytes_b64url"]
    subject = owner_act["act"]["subject"]
    cases.append(
        {
            "id": "activate-set-" + owner_act["name"].replace("_", "-"),
            "owner_act_set_case": owner_act["name"],
            "owner_act_signing_bytes_b64url": raw,
            "request": request(
                "owner_act.sign",
                "owner_act.sign",
                set_target(owner_act["act"], base64.urlsafe_b64decode(raw + "==")),
            ),
            "accept": True,
            "display": {
                **SET_DISPLAY,
                "fields": [
                    {"label": "Organization", "value": "example.com"},
                    {"label": "Team", "value": "demo"},
                    {
                        "label": "Installations",
                        "value": ", ".join(subject["installation_ids"]),
                    },
                    {"label": "Hook bindings", "value": str(subject["binding_count"])},
                    {"label": "Bindings digest", "value": subject["bindings_sha256"]},
                ],
            },
        }
    )
# aweb refuses these subjects before signing; so does the definition.
for owner_act in set_source["subject_refusals"]:
    act = owner_act["act"]
    cases.append(
        {
            "id": "activate-set-" + owner_act["name"].replace("_", "-"),
            "owner_act_set_case": owner_act["name"],
            "request": request(
                "owner_act.sign",
                "owner_act.sign",
                set_target(act, b"aweb.owner-act/1\n" + canonical(act)),
            ),
            "accept": False,
            "expected_error": "definition_invalid",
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
    lambda r: target(r).update(act="app-role.revoke"),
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
    "team-of-another-organisation",
    "activate-registration",
    lambda r: target(r).update(team_id="backend:other.example"),
    "team_organisation_mismatch",
)
refused(
    "activate-set-names-an-app",
    "activate-set-one-installation",
    lambda r: target(r).update(app_id="secrets"),
)
refused(
    "activate-set-with-binding-facts",
    "activate-set-one-installation",
    lambda r: target(r).update(
        facts=next(c for c in cases if c["id"] == "activate-registration")["request"][
            "act"
        ]["target"]["facts"]
    ),
)
refused(
    "activate-set-team-of-another-organisation",
    "activate-set-one-installation",
    lambda r: target(r).update(team_id="backend:other.example"),
    "team_organisation_mismatch",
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
            "source": "aweb docs/vectors/owner-act-v1.json at 63c8ea96; docs/vectors/owner-act-set-v1.json at 7ec6e6a01b",
            "cases": cases,
        },
        indent=2,
        ensure_ascii=False,
    )
    + "\n"
)
