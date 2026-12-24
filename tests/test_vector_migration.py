"""The enrollment.confirm migration changed the frozen corpora only where it may.

vectors/migrations/enrollment-confirm-v1.json holds the old value of every leaf
scripts/migrate_enrollment_confirm_vectors.py changed, and each original file's
sha256. Putting the old values back must give the original bytes, so nothing
else changed; and each changed leaf must be one the definition hash or the three
replaced credential keys derive (signatures, digests, commitments, nonces), or a
container whose decoded content changed only in such leaves.
"""

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1] / "vectors"
RECORD = json.loads((ROOT / "migrations/enrollment-confirm-v1.json").read_text())
SCHEMA = json.loads(
    (Path(__file__).parents[1] / "src/approval_service/data/format-v1.json").read_text()
)
DOMAINS = [v.encode() for v in SCHEMA["x-domains"].values()]

# Leaves derived from the definition hash or a replaced key, by (parent, name).
DERIVED = {
    ("definition", "sha256"),
    (None, "enrollment.confirm@1"),
    ("credentials", "key"),
    ("nonce", "value"),
    ("assertion", "signature"),
    ("binding", "signature"),
    ("evidence", "signature"),
    ("previous_evidence", "signature"),
    (None, "signature"),  # the requester's HTTP proof, inside its packet
    ("proof", "body_sha256"),
    ("expected_preimage", "body_sha256"),  # the same proof, as its signing preimage
    ("answer", "digest"),  # a service answer names the request by its digest
    (None, "challenge"),  # inside a WebAuthn client data
    ("evidence", "binding_commitment"),
    ("target", "binding_commitment"),
    ("creation", "receipt_commitment"),
    ("enrollment", "confirmation_receipt_commitment"),
    ("transition", "confirmation_receipt_commitment"),
    ("transition", "previous_evidence_commitment"),
    ("cases", "expected_digest"),
}


def unb64(text):
    text = text.removeprefix("Awsign ")
    try:
        data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        return None
    prefix = next((d for d in DOMAINS if data.startswith(d)), b"")
    try:
        return json.loads(data[len(prefix) :])
    except (ValueError, UnicodeDecodeError):
        return None


def changed_leaves(old, new, path):
    if isinstance(old, dict):
        assert isinstance(new, dict) and old.keys() == new.keys(), path
        for k in old:
            yield from changed_leaves(old[k], new[k], path + [k])
    elif isinstance(old, list):
        assert isinstance(new, list) and len(old) == len(new), path
        for i, (a, b) in enumerate(zip(old, new, strict=True)):
            yield from changed_leaves(a, b, path + [i])
    elif old != new:
        inner_old = unb64(old) if isinstance(old, str) else None
        inner_new = unb64(new) if isinstance(new, str) else None
        if isinstance(inner_old, (dict, list)) and isinstance(inner_new, (dict, list)):
            # A container (request bytes, client data, an HTTP packet): look inside.
            yield from changed_leaves(inner_old, inner_new, path + ["(decoded)"])
        else:
            yield path


def kind(path):
    names = [p for p in path if isinstance(p, str) and p != "(decoded)"]
    parent = names[-2] if len(names) > 1 else None
    if (parent, names[-1]) in DERIVED:
        return parent, names[-1]
    return None, names[-1]


@pytest.mark.parametrize("name", sorted(RECORD["files"]))
def test_putting_the_old_values_back_gives_the_original_file(name):
    entry = RECORD["files"][name]
    old = json.loads((ROOT / name).read_text())
    for change in entry["changes"]:
        holder = old
        for step in change["path"][:-1]:
            holder = holder[step]
        holder[change["path"][-1]] = change["old"]
    text = json.dumps(old, indent=2, ensure_ascii=False) + "\n"
    assert hashlib.sha256(text.encode()).hexdigest() == entry["original_sha256"]


@pytest.mark.parametrize("name", sorted(RECORD["files"]))
def test_every_changed_leaf_derives_from_the_hash_or_a_replaced_key(name):
    new = json.loads((ROOT / name).read_text())
    old = copy.deepcopy(new)
    for change in RECORD["files"][name]["changes"]:
        holder = old
        for step in change["path"][:-1]:
            holder = holder[step]
        holder[change["path"][-1]] = change["old"]
    leaves = list(changed_leaves(old, new, []))
    assert leaves
    for path in leaves:
        assert kind(path) in DERIVED, path


def test_no_case_was_dropped_or_added():
    counts = {
        name: len(json.loads((ROOT / f"{name}-v1.json").read_text())["cases"])
        for name in (
            "requester-service",
            "issuer-service-enrollment",
            "enforcer-requester",
        )
    }
    assert counts == {
        "requester-service": 43,
        "issuer-service-enrollment": 54,
        "enforcer-requester": 13,
    }
