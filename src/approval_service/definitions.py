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
        if (
            value["id"] == "apps_govern.assign"
            and request["act"]["target"]["organisation"] != request["organisation"]
        ):
            raise Refused("target_organisation_mismatch")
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
    if not isinstance(value, str):
        raise TypeError("display value must be a string")
    part = spec.get("part")
    if part == "team_name":
        value = value.split(":", 1)[0]
    elif part == "host":
        value = urlsplit(value).netloc
    elif part is not None:
        raise ValueError("unknown display part")
    labels = spec.get("labels")
    return value if labels is None else labels[value]


def render_display(request):
    """The words a person reads, filled only from the checked act.

    Every template and label is inside the hashed bundled definition, so the
    requester writes no text. A definition without display values has a fixed
    display and is returned unchanged.
    """
    display = check_definition(request)["display"]
    if "values" not in display:
        return display
    try:
        entry = display
        if "acts" in display:
            entry = display["acts"][request["act"]["target"]["act"]]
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
