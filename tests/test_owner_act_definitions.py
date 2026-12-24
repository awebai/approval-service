"""Held owner-act definitions: schema, display and gate."""

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from test_gate import gate

from approval_service.canonical import parse
from approval_service.definitions import check_definition, definition, render_display
from approval_service.encoding import decode
from approval_service.gate import ACTIONS, Policy
from approval_service.verify import Refused

CASES = json.loads(
    (Path(__file__).parents[1] / "vectors/owner-act-definitions-v1.json").read_text()
)["cases"]
ACCEPTED = [c for c in CASES if c["accept"]]
ENFORCER = json.loads(
    (Path(__file__).parents[1] / "vectors/enforcer-requester-v1.json").read_text()
)["cases"]
ROOT_AGENT = json.loads(
    (Path(__file__).parents[1] / "vectors/root-agent-v1.json").read_text()
)["cases"]
# human.enrollment.replace is pinned only as signed request bytes, inside a transition receipt.
REPLACE = [
    {
        "id": c["id"],
        "request": parse(
            decode(c["activation"]["transition_receipt"]["request_bytes"])
        ),
    }
    for c in json.loads(
        (Path(__file__).parents[1] / "vectors/enrollment-lifecycle-v1.json").read_text()
    )["cases"]
    if c["id"] == "lifecycle-unbroken"
]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_requests_against_the_bundled_definitions(case):
    if case["accept"]:
        assert (
            check_definition(case["request"])["id"]
            == case["request"]["definition"]["id"]
        )
    else:
        with pytest.raises(Refused, match="^" + case["expected_error"] + "$"):
            check_definition(case["request"])


@pytest.mark.parametrize(
    "case", [c for c in ACCEPTED if "owner_act_case" in c], ids=lambda c: c["id"]
)
def test_owner_act_cases_commit_to_the_real_owner_act(case):
    raw = base64.urlsafe_b64decode(case["owner_act_signing_bytes_b64url"] + "==")
    assert raw.startswith(b"aweb.owner-act/1\n")
    act = parse(raw[len(b"aweb.owner-act/1\n") :])
    target = case["request"]["act"]["target"]
    assert target["signing_sha256"] == hashlib.sha256(raw).hexdigest()
    assert (target["team_id"], target["act"], target["aud"]) == (
        act["team_id"],
        act["act"],
        act["aud"],
    )
    subject, facts = act["subject"], target["facts"]
    assert target["app_id"] == subject["app_id"]
    for name in ("binding_id", "hook", "kind", "catalog_id", "catalog_version", "role"):
        if name in facts:
            assert facts[name] == subject[name]
    if "digest" in facts:
        assert facts["digest"] == subject["digest"]
    if "credential_fingerprint" in facts:
        assert (
            facts["credential_fingerprint"].replace(" ", "")
            == (subject["credential_sha256"][:16])
        )


@pytest.mark.parametrize("case", ACCEPTED, ids=lambda c: c["id"])
def test_display_is_filled_only_from_the_checked_act(case):
    rendered = render_display(case["request"])
    for key, value in case["display"].items():
        assert rendered[key] == value
    assert "check_code" in rendered or "check_code" not in case["display"]
    assert all("{" not in field["value"] for field in rendered["fields"])
    assert (
        rendered["technical_fields"]
        == definition(case["request"]["definition"]["id"])["display"][
            "technical_fields"
        ]
    )


def test_every_owner_act_in_the_schema_has_its_own_words_and_no_other():
    owner = definition("owner_act.sign")
    acts = {
        branch["properties"]["act"]["const"]
        for branch in owner["act_schema"]["properties"]["target"]["oneOf"]
    }
    assert set(owner["display"]["acts"]) == acts
    for name in ("hook-binding.activate", "hook-binding.revoke"):
        kinds = next(
            b
            for b in owner["act_schema"]["properties"]["target"]["oneOf"]
            if b["properties"]["act"]["const"] == name
        )["properties"]["facts"]["properties"]["kind"]["enum"]
        assert set(owner["display"]["acts"][name]["kinds"]) == set(kinds)
    hooks = next(
        b
        for b in owner["act_schema"]["properties"]["target"]["oneOf"]
        if b["properties"]["act"]["const"] == "hook-binding.activate"
    )["properties"]["facts"]["properties"]["hook"]["enum"]
    assert set(owner["display"]["values"]["hook"]["labels"]) == set(hooks)


def test_an_unchecked_act_is_never_rendered():
    r = copy.deepcopy(ACCEPTED[0]["request"])
    r["act"]["target"]["facts"]["hook"] = "{organization}"
    with pytest.raises(Refused, match="definition_invalid"):
        render_display(r)


def test_an_enrolment_confirmation_reads_as_a_question_about_your_keys():
    r = next(c for c in ENFORCER if c["id"] == "creation-is-not-effect")["request"]
    shown = render_display(r)
    assert shown["heading"] == "Confirm your approval keys for customer.example?"
    assert shown["consequence"] == (
        "The keys you just registered become the keys you approve with in customer.example."
    )
    assert shown["action"] == "Confirm with your key"
    assert shown["fields"] == [{"label": "Organization", "value": "customer.example"}]


# The gate's own mapping, read from definition to configured action.
ACTION_FOR = {definition: action for action, definition in ACTIONS.items()}


def policy(require):
    section = {"service": "https://awsign.example"}
    if require:
        section["require"] = require
    return Policy.from_section(section)


def test_the_gate_proceeds_unconfigured_and_asks_a_person_when_configured():
    request = ACCEPTED[0]["request"]
    action = ACTION_FOR[request["definition"]["id"]]
    assert gate(policy({}), request=request).evaluate(action, request=request) is None
    status, packet = gate(policy({action: "passkey"}), request=request).evaluate(
        action, request=request
    )
    assert status == 428 and packet["status"] == "needs_human"
    assert parse(decode(packet["request_bytes"])) == request


def test_the_gate_refuses_one_action_for_another_act():
    owner = ACCEPTED[0]["request"]
    human = ENFORCER[0]["request"]
    every = policy({action: "passkey" for action in ACTIONS})
    for request, action in (
        (owner, "organisation.human.add"),
        (human, "team.owner_act.sign"),
    ):
        with pytest.raises(Refused, match="approval_act_mismatch"):
            gate(every, request=request).evaluate(action, request=request)


def test_a_production_reads_as_the_app_writing_not_the_team_sending():
    r = copy.deepcopy(
        next(c for c in ACCEPTED if c["id"] == "revoke-registration")["request"]
    )
    r["act"]["target"]["facts"]["kind"] = "production"
    rendered = render_display(r)
    assert rendered["heading"].startswith("Stop logs.example.com writing ")
    assert rendered["action"] == "Stop it writing"


@pytest.mark.parametrize(
    "case", [c for c in ACCEPTED if "owner_act_set_case" in c], ids=lambda c: c["id"]
)
def test_set_cases_commit_to_the_real_set_owner_act(case):
    raw = base64.urlsafe_b64decode(case["owner_act_signing_bytes_b64url"] + "==")
    assert raw.startswith(b"aweb.owner-act/1\n")
    act = parse(raw[len(b"aweb.owner-act/1\n") :])
    target = case["request"]["act"]["target"]
    assert act["act"] == "hook-binding.activate-set"
    assert target["signing_sha256"] == hashlib.sha256(raw).hexdigest()
    assert (target["team_id"], target["act"], target["aud"]) == (
        act["team_id"],
        act["act"],
        act["aud"],
    )
    # One approval for many apps' bindings: the set names no single app.
    assert "app_id" not in target and "origin" not in target
    assert target["facts"] == act["subject"]


def test_a_set_reads_its_count_and_installations_from_the_checked_act():
    case = next(c for c in ACCEPTED if c["id"] == "activate-set-two-installations")
    rendered = render_display(case["request"])
    facts = case["request"]["act"]["target"]["facts"]
    assert rendered["fields"][2:] == [
        {"label": "Installations", "value": ", ".join(facts["installation_ids"])},
        {"label": "Hook bindings", "value": str(facts["binding_count"])},
        {"label": "Bindings digest", "value": facts["bindings_sha256"]},
    ]
    for wrong in (True, "3"):
        r = copy.deepcopy(case["request"])
        r["act"]["target"]["facts"]["binding_count"] = wrong
        with pytest.raises(Refused, match="definition_invalid"):
            render_display(r)


@pytest.mark.parametrize(
    ("cases", "case_id", "worded"),
    [
        (ENFORCER, "presentation-exact-caller", False),
        (ROOT_AGENT, "holder-issue-two-teams", False),
        (REPLACE, "lifecycle-unbroken", False),
        (ENFORCER, "creation-is-not-effect", True),
        (CASES, "designate-human-reader", True),
    ],
    ids=[
        "human.add",
        "agent.root.authorize",
        "human.enrollment.replace",
        "enrollment.confirm",
        "owner_act.sign",
    ],
)
def test_every_definition_renders_one_shape(cases, case_id, worded):
    """The page reads one shape. A definition whose words wait for a decision gives its
    fixed heading and consequence, no action words, no facts, and its id as reference."""
    request = next(c for c in cases if c["id"] == case_id)["request"]
    rendered = render_display(request)
    assert {
        "heading",
        "consequence",
        "action",
        "fields",
        "reference",
        "technical_fields",
    } <= set(rendered)
    if worded:
        return
    fixed = definition(request["definition"]["id"])["display"]
    assert rendered == {
        "heading": fixed["heading"],
        "consequence": fixed["consequence"],
        "action": None,
        "fields": [],
        "reference": request["definition"]["id"],
        "technical_fields": fixed["technical_fields"],
    }
