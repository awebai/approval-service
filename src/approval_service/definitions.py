"""Bundled exact act/display definitions; no network or requester-authored copy."""

import copy
import hashlib
import re
from urllib.parse import urlsplit

from awid.did import public_key_from_did, validate_stable_id
from awid.team_ids import build_team_id, parse_team_id
from jsonschema import ValidationError

from .canonical import canonical
from .verify import Refused
from .wire import SCHEMA, WireValidator, validate


def definition(identifier):
    value = SCHEMA["x-act-definitions"].get(identifier)
    if value is None:
        raise Refused("definition_unavailable")
    return copy.deepcopy(value)


def definition_ref(identifier):
    value = definition(identifier)
    return {
        "id": identifier,
        "version": value["version"],
        "sha256": hashlib.sha256(canonical(value)).hexdigest(),
    }


def check_definition(request):
    try:
        validate("request", request)
        value = definition(request["definition"]["id"])
        if canonical(request["definition"]) != canonical(definition_ref(value["id"])):
            raise Refused("definition_mismatch")
        if request["purpose"] != value["purpose"]:
            raise Refused("purpose_invalid")
        WireValidator(value["act_schema"]).validate(request["act"])
        if value["id"] == "agent.root.authorize":
            target = request["act"]["target"]
            if validate_stable_id(target["person"]) != target["person"]:
                raise ValueError("noncanonical person ID")
            root_id = target["root_id"]
            if root_id.startswith("did:aw:"):
                if validate_stable_id(root_id) != root_id:
                    raise ValueError("noncanonical root ID")
            else:
                public_key_from_did(root_id)
            public_key_from_did(target["root_key"])
            if root_id.startswith("did:key:") and target["root_key"] != root_id:
                raise Refused("root_key_mismatch")
            if target["teams"] != sorted(target["teams"]):
                raise ValueError("teams must be sorted")
            for team in target["teams"]:
                domain, name = parse_team_id(team)
                if build_team_id(domain, name) != team:
                    raise ValueError("noncanonical team ID")
                if domain != request["organisation"]:
                    raise Refused("root_team_organisation_mismatch")
        if value["id"] == "owner_act.sign":
            # The words name the team "at" the organisation that gates the act.
            team = request["act"]["target"]["team_id"]
            domain, name = parse_team_id(team)
            if build_team_id(domain, name) != team:
                raise ValueError("noncanonical team ID")
            if domain != request["organisation"]:
                raise Refused("team_organisation_mismatch")
            facts = request["act"]["target"]["facts"]
            # owner-act.md: a set's installations are distinct and ascending.
            if "installation_ids" in facts:
                ids = facts["installation_ids"]
                if ids != sorted(ids):
                    raise ValueError("installation_ids must be sorted")
        return value
    except Refused:
        raise
    except (ValueError, TypeError, KeyError, ValidationError) as exc:
        raise Refused("definition_invalid") from exc


_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def _value(spec, request):
    value = request
    for part in spec["from"].split("."):
        value = value[part]
    part = spec.get("part")
    if part == "list":
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise TypeError("display list must hold strings")
        return ", ".join(value)
    if part == "number":
        if type(value) is not int:
            raise TypeError("display number must be an integer")
        return str(value)
    if not isinstance(value, str):
        raise TypeError("display value must be a string")
    if part == "team_name":
        value = value.split(":", 1)[0]
    elif part == "host":
        value = urlsplit(value).netloc
    elif part is not None:
        raise ValueError("unknown display part")
    labels = spec.get("labels")
    return value if labels is None else labels[value]


def render_display(request):
    """Check the request, then give the words a person reads, filled only from the checked act.

    Every template and label is inside the hashed bundled definition, so the
    requester writes no text. Every definition gives the same shape. One without
    display values (its words wait for a decision) has a fixed heading and
    consequence, no action words (action is None), no facts, and its id as its
    reference.
    """
    value = check_definition(request)
    display = value["display"]
    if "values" not in display:
        return {
            "heading": display["heading"],
            "consequence": display["consequence"],
            "action": None,
            "fields": [],
            "reference": value["id"],
            "technical_fields": display["technical_fields"],
        }
    try:
        entry = display
        if "acts" in display:
            entry = display["acts"][request["act"]["target"]["act"]]
        if "kinds" in entry:
            # A hook binding's words depend on which way its records flow.
            entry = entry["kinds"][request["act"]["target"]["facts"]["kind"]]
        specs = display["values"]

        def value(name):
            # Only the names this act's words use: facts differ between acts.
            return _value(specs[name], request)

        def fill(template):
            return _PLACEHOLDER.sub(lambda m: value(m.group(1)), template)

        rendered = {
            "heading": fill(entry["heading"]),
            "consequence": fill(entry["consequence"]),
            "action": fill(entry["action"]),
            "fields": [
                {"label": specs[name]["label"], "value": value(name)}
                for name in entry["fields"]
            ],
            "reference": fill(display["reference"]),
            "technical_fields": display["technical_fields"],
        }
        if "check_code" in entry:
            name = entry["check_code"]
            rendered["check_code"] = {
                "label": specs[name]["label"],
                "value": value(name),
                "note": fill(entry["check_note"]),
            }
        return rendered
    except (KeyError, TypeError, ValueError) as exc:
        raise Refused("definition_invalid") from exc
